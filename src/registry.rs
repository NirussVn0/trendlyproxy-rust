//! Private, file-backed instance catalog. The daemon owns process and socket
//! state; the registry only records desired state and reserved port numbers.
#[path = "endpoint_pins.rs"]
mod endpoint_pins;
pub(crate) use endpoint_pins::{EndpointPinError, EndpointPins};
#[path = "group_store.rs"]
pub(crate) mod group_store;
#[path = "providers.rs"]
pub(crate) mod providers;

#[cfg(windows)]
use crate::platform_fs;
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File, TryLockError};
#[cfg(unix)]
use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const CATALOG: &str = "registry.toml";
const CONFIGS: &str = "configs";
const SCHEMA_VERSION: u8 = 1;
const MAX_PROFILES: usize = 128;
const MAX_RETIRED: usize = 1024;
const MAX_ENTRIES_SCANNED: usize = 4096;
const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_CATALOG_BYTES: usize = 128 * 1024;
const MAX_TAGS: usize = 16;
const MAX_TAG_BYTES: usize = 32;
const PORTS: std::ops::RangeInclusive<u16> = 20000..=21999;
const LOCK_TIMEOUT: Duration = Duration::from_secs(3);
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Instance {
    pub id: String,
    pub name: String,
    pub group: String,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub config_path: PathBuf,
    pub socks_port: u16,
    pub http_port: u16,
    pub info_port: u16,
    pub desired_running: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportPreview {
    pub id: String,
    pub name: String,
    pub group: String,
    pub socks_port: u16,
    pub http_port: u16,
    pub info_port: u16,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    name: String,
    group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    socks_port: u16,
    http_port: u16,
    info_port: u16,
    desired_running: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    auto_restarts: Vec<u64>,
}

impl Entry {
    fn view(&self, root: &Path) -> Instance {
        Instance {
            id: self.id.clone(),
            name: self.name.clone(),
            group: self.group.clone(),
            country: self.country.clone(),
            tags: self.tags.clone(),
            config_path: config_path(root, &self.id),
            socks_port: self.socks_port,
            http_port: self.http_port,
            info_port: self.info_port,
            desired_running: self.desired_running,
        }
    }

    fn ports(&self) -> [u16; 3] {
        [self.socks_port, self.http_port, self.info_port]
    }

    fn preview(&self) -> ImportPreview {
        ImportPreview {
            id: self.id.clone(),
            name: self.name.clone(),
            group: self.group.clone(),
            socks_port: self.socks_port,
            http_port: self.http_port,
            info_port: self.info_port,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    version: u8,
    entries: Vec<Entry>,
    // Never reuse a retired ID: a stale UI selection cannot target a new profile.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired: Vec<String>,
}

impl Catalog {
    fn empty() -> Self {
        Self {
            version: SCHEMA_VERSION,
            entries: Vec::new(),
            retired: Vec::new(),
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == SCHEMA_VERSION,
            "unsupported registry version"
        );
        ensure!(
            self.entries.len() <= MAX_PROFILES,
            "registry exceeds instance limit"
        );
        ensure!(
            self.retired.len() <= MAX_RETIRED,
            "retired ID limit exceeded"
        );
        let mut ids = BTreeSet::new();
        for id in &self.retired {
            ensure!(valid_id(id) && ids.insert(id), "invalid retired ID");
        }
        let mut ports = BTreeSet::new();
        for entry in &self.entries {
            ensure!(
                valid_id(&entry.id)
                    && valid_label(&entry.name)
                    && valid_label(&entry.group)
                    && entry.country.as_deref().is_none_or(valid_label)
                    && valid_tags(&entry.tags),
                "invalid instance metadata in registry"
            );
            ensure!(ids.insert(&entry.id), "duplicate instance ID in registry");
            ensure!(
                entry.auto_restarts.len() <= 5
                    && entry.auto_restarts.windows(2).all(|p| p[0] <= p[1]),
                "invalid auto-restart history"
            );
            for port in entry.ports() {
                ensure!(
                    PORTS.contains(&port) && ports.insert(port),
                    "invalid or duplicate TCP port in registry"
                );
            }
        }
        Ok(())
    }
}

pub enum AutoRestart {
    Allowed,
    Wait(u64),
    Stopped,
}
#[cfg(unix)]
type Owner = u32;
#[cfg(windows)]
type Owner = &'static platform_fs::UserIdentity;

pub struct Registry {
    root: PathBuf,
    uid: Owner,
}

#[derive(PartialEq, Eq)]
struct ImportPlan {
    entry: Entry,
    raw_text: String,
    normalized: Option<String>,
}
// Not serializable or Debug: contains private configuration bytes in memory.
// Daemon retains at most one outstanding ticket and expires/replaces it.
pub struct PreviewTicket {
    plans: Vec<ImportPlan>,
    pins: EndpointPins,
}

impl PreviewTicket {
    pub(crate) fn matches_pins(&self, pins: &EndpointPins) -> bool {
        &self.pins == pins
    }
}

impl Registry {
    /// The path names a user-owned private directory, not the catalog file.
    /// No configuration is read or created outside this directory on open.
    #[cfg(test)]
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_claimed(path, |_| Ok(())).map(|(registry, ())| registry)
    }

    /// Prepare the private root, then acquire the caller's ownership guard
    /// before the catalog or managed configs can be opened or initialized.
    pub(crate) fn open_claimed<T>(
        path: &Path,
        claim: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<(Self, T)> {
        // SAFETY: geteuid takes no arguments and has no pointer/lifetime contract.
        #[cfg(unix)]
        let uid = unsafe { libc::geteuid() };
        #[cfg(windows)]
        let uid = platform_fs::current_user()?;
        let root = trusted_directory(path, uid, true)?;
        private_dir(&root, uid)?;
        let ownership = claim(&root)?;
        let registry = Self { root, uid };
        let _lock = registry.open_lock(true)?;
        let configs = registry.root.join(CONFIGS);
        let existing = registry.read_catalog()?;
        if existing.is_none() {
            create_dir_private(&configs)?;
            private_dir(&configs, uid)?;
            ensure!(
                fs::read_dir(&configs)
                    .context("inspect managed configurations")?
                    .next()
                    .is_none(),
                "registry is missing while managed configurations exist; recovery is required"
            );
            registry.publish(&Catalog::empty(), &mut PendingCopies::default())?;
        } else {
            private_dir(&configs, uid)?;
        }
        Ok((registry, ownership))
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Atomically makes all copied profiles visible in the catalog. Provisional
    /// TCP allocations avoid registry collisions; real binds are checked at start.
    pub fn import_dir(&self, path: &Path, group: &str) -> Result<Vec<Instance>> {
        self.import_checked(path, group, None)
    }
    pub fn import_confirmed(
        &self,
        path: &Path,
        group: &str,
        ticket: PreviewTicket,
    ) -> Result<Vec<Instance>> {
        self.import_checked(path, group, Some(ticket))
    }
    fn import_checked(
        &self,
        path: &Path,
        group: &str,
        ticket: Option<PreviewTicket>,
    ) -> Result<Vec<Instance>> {
        let _lock = self.lock()?;
        let mut catalog = self.catalog()?;
        let default_pins = EndpointPins::default();
        let pins = ticket.as_ref().map_or(&default_pins, |ticket| &ticket.pins);
        let plans = self.plan_import(&catalog, path, group, pins)?;
        if let Some(ticket) = ticket {
            ensure!(
                plans == ticket.plans,
                "preview changed; preview again before import"
            );
        }
        let mut result = Vec::with_capacity(plans.len());
        let mut copies = PendingCopies::default();
        for plan in plans {
            let mut file = copies
                .create(config_path(&self.root, &plan.entry.id))
                .context("create private configuration copy (existing files are never replaced)")?;
            let config = plan.normalized.as_ref().unwrap_or(&plan.raw_text);
            file.write_all(config.as_bytes())
                .context("write configuration copy")?;
            file.sync_all().context("sync configuration copy")?;
            result.push(plan.entry.view(&self.root));
            catalog.entries.push(plan.entry);
        }
        #[cfg(unix)]
        sync_dir(&self.root.join(CONFIGS)).context("sync configuration directory")?;
        catalog.entries.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        self.publish(&catalog, &mut copies)?;
        Ok(result)
    }

    /// Validate an entire batch without creating records, copying profiles or
    /// reserving ports. Import always revalidates against the current catalog.
    #[cfg(all(test, unix))]
    pub fn preview_dir(&self, path: &Path, group: &str) -> Result<Vec<ImportPreview>> {
        self.preview_ticket(path, group).map(|(rows, _)| rows)
    }
    #[cfg(test)]
    pub fn preview_ticket(
        &self,
        path: &Path,
        group: &str,
    ) -> Result<(Vec<ImportPreview>, PreviewTicket)> {
        self.preview_ticket_with_pins(path, group, EndpointPins::default())
    }

    pub(crate) fn preview_ticket_with_pins(
        &self,
        path: &Path,
        group: &str,
        pins: EndpointPins,
    ) -> Result<(Vec<ImportPreview>, PreviewTicket)> {
        let _lock = self.lock()?;
        let catalog = self.catalog()?;
        let plans = self.plan_import(&catalog, path, group, &pins)?;
        let rows = plans.iter().map(|plan| plan.entry.preview()).collect();
        Ok((rows, PreviewTicket { plans, pins }))
    }

    fn plan_import(
        &self,
        catalog: &Catalog,
        path: &Path,
        group: &str,
        pins: &EndpointPins,
    ) -> Result<Vec<ImportPlan>> {
        ensure!(valid_label(group), "invalid group label");
        private_dir(&self.root.join(CONFIGS), self.uid)?;
        let remaining = MAX_PROFILES - catalog.entries.len();
        let inputs = scan_configs(path, self.uid, remaining)?;
        let mut ids: BTreeSet<_> = catalog
            .entries
            .iter()
            .map(|entry| entry.id.clone())
            .chain(catalog.retired.iter().cloned())
            .collect();
        let occupied: BTreeSet<_> = catalog.entries.iter().flat_map(Entry::ports).collect();
        let mut available = PORTS.filter(|port| !occupied.contains(port));
        let mut policy = ProfileSet::default();
        for entry in &catalog.entries {
            let text = self.read_copy(&entry.id)?;
            policy.insert(&text)?;
        }

        let mut plans = Vec::with_capacity(inputs.len());
        let mut used_pins = BTreeSet::new();
        for input in inputs {
            ensure!(
                !catalog.retired.contains(&input.id),
                "retired ID; choose a new filename before import"
            );
            ensure!(ids.insert(input.id.clone()), "duplicate instance ID");
            let normalized = pins.normalize(&input.text, &mut used_pins)?;
            let config = normalized.as_ref().unwrap_or(&input.text);
            ensure!(
                config.len() <= MAX_CONFIG_BYTES,
                "normalized profile exceeds size limit"
            );
            policy.insert(config)?;
            match fs::symlink_metadata(config_path(&self.root, &input.id)) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("check managed configuration destination"),
                Ok(_) => bail!(
                    "managed configuration destination already exists; check for an orphaned copy"
                ),
            }
            let mut allocate = || available.next().context("registry TCP ports exhausted");
            plans.push(ImportPlan {
                entry: Entry {
                    id: input.id,
                    name: input.name,
                    group: group.to_owned(),
                    country: None,
                    tags: Vec::new(),
                    socks_port: allocate()?,
                    http_port: allocate()?,
                    info_port: allocate()?,
                    desired_running: false,
                    auto_restarts: Vec::new(),
                },
                raw_text: input.text,
                normalized,
            });
        }
        pins.verify_used(&used_pins)?;
        Ok(plans)
    }

    /// List metadata even if an individual copy became unusable. This allows
    /// operators to see and persist manual Stop without re-importing secrets.
    pub fn list(&self) -> Result<Vec<Instance>> {
        let _lock = self.lock()?;
        Ok(self
            .catalog()?
            .entries
            .iter()
            .map(|entry| entry.view(&self.root))
            .collect())
    }

    /// Metadata-only lookup for an already running pinned process. Do not read
    /// or parse its private key on every new group client admission.
    pub(crate) fn get_metadata(&self, id: &str) -> Result<Instance> {
        let _lock = self.lock()?;
        let catalog = self.catalog()?;
        let entry = catalog
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .context("instance not found")?;
        Ok(entry.view(&self.root))
    }

    pub fn get(&self, id: &str) -> Result<Instance> {
        let _lock = self.lock()?;
        let catalog = self.catalog()?;
        let entry = catalog
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .context("instance not found")?;
        private_dir(&self.root.join(CONFIGS), self.uid)?;
        Profile::parse(&self.read_copy(id)?)?;
        Ok(entry.view(&self.root))
    }

    /// Reserve an automatic recovery/restore attempt durably before spawn.
    /// Clock rollback is conservative: future timestamps block new attempts.
    pub fn reserve_auto_restart(&self, id: &str, now: u64) -> Result<AutoRestart> {
        let _lock = self.lock()?;
        let mut catalog = self.catalog()?;
        let entry = catalog
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .context("instance not found")?;
        if !entry.desired_running {
            return Ok(AutoRestart::Stopped);
        }
        if entry.auto_restarts.last().is_some_and(|at| *at > now) {
            return Ok(AutoRestart::Wait(300));
        }
        entry
            .auto_restarts
            .retain(|at| now.saturating_sub(*at) < 900);
        if entry.auto_restarts.len() >= 5 {
            let wait = entry.auto_restarts[0]
                .saturating_add(900)
                .saturating_sub(now)
                .max(1);
            return Ok(AutoRestart::Wait(wait));
        }
        entry.auto_restarts.push(now);
        self.publish(&catalog, &mut PendingCopies::default())?;
        Ok(AutoRestart::Allowed)
    }

    pub fn set_desired(&self, id: &str, running: bool) -> Result<()> {
        let _lock = self.lock()?;
        let mut catalog = self.catalog()?;
        let index = catalog
            .entries
            .iter()
            .position(|entry| entry.id == id)
            .context("instance not found")?;
        if running {
            self.validate_start(&catalog, id)?;
        }
        let entry = &mut catalog.entries[index];
        if entry.desired_running != running {
            entry.desired_running = running;
            self.publish(&catalog, &mut PendingCopies::default())?;
        }
        Ok(())
    }

    /// Edit display metadata without moving or rewriting the managed profile.
    /// Omitted fields remain unchanged. Empty country or tags clears that field.
    pub fn edit(
        &self,
        id: &str,
        name: Option<&str>,
        group: Option<&str>,
        country: Option<&str>,
        tags: Option<Vec<String>>,
    ) -> Result<Instance> {
        ensure!(name.is_none_or(valid_label), "invalid instance name");
        ensure!(group.is_none_or(valid_label), "invalid group label");
        ensure!(
            country.is_none_or(|value| value.is_empty() || valid_label(value)),
            "invalid country label"
        );
        ensure!(
            tags.as_deref().is_none_or(valid_tags),
            "invalid or duplicate tags"
        );

        let _lock = self.lock()?;
        let mut catalog = self.catalog()?;
        let entry = catalog
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .context("instance not found")?;
        let mut changed = false;
        if let Some(name) = name.filter(|name| *name != entry.name) {
            entry.name = name.to_owned();
            changed = true;
        }
        if let Some(group) = group.filter(|group| *group != entry.group) {
            entry.group = group.to_owned();
            changed = true;
        }
        if let Some(country) = country {
            let country = (!country.is_empty()).then_some(country);
            if entry.country.as_deref() != country {
                entry.country = country.map(str::to_owned);
                changed = true;
            }
        }
        if let Some(tags) = tags.filter(|tags| *tags != entry.tags) {
            entry.tags = tags;
            changed = true;
        }
        let edited = entry.view(&self.root);
        if changed {
            self.publish(&catalog, &mut PendingCopies::default())?;
        }
        Ok(edited)
    }

    /// Caller also checks that the daemon has no live child for this instance.
    pub fn remove(&self, id: &str) -> Result<()> {
        let _lock = self.lock()?;
        let Some((path, copy)) = self.unpublish(id)? else {
            return Ok(());
        };
        // Verify the previously inspected file just before unlinking. The
        // locked, private directory is trusted against unmanaged writers.
        #[cfg(unix)]
        {
            let original = copy
                .metadata()
                .context("record removed; inspect original configuration")?;
            let current = fs::symlink_metadata(&path)
                .context("record removed; cannot verify configuration path for cleanup")?;
            ensure!(
                current.is_file()
                    && current.dev() == original.dev()
                    && current.ino() == original.ino()
                    && current.uid() == self.uid
                    && current.nlink() == 1
                    && current.mode() & 0o7777 == 0o600,
                "record removed; configuration changed, so the copy was not deleted"
            );
        }
        #[cfg(windows)]
        platform_fs::same_private_file(&path, &copy)
            .context("record removed; configuration changed, so the copy was not deleted")?;
        fs::remove_file(path)
            .context("record removed; could not delete its private configuration")?;
        #[cfg(unix)]
        sync_dir(&self.root.join(CONFIGS)).context(
            "record removed; configuration directory sync failed, check for an orphaned copy",
        )?;
        Ok(())
    }

    // Requires the registry lock. Publish before unlinking the copy.
    // Interruption may leave an unpublished orphan. Windows syncs file
    // contents but does not promise POSIX directory-entry crash durability.
    fn unpublish(&self, id: &str) -> Result<Option<(PathBuf, File)>> {
        let mut catalog = self.catalog()?;
        let index = catalog
            .entries
            .iter()
            .position(|entry| entry.id == id)
            .context("instance not found")?;
        ensure!(
            !catalog.entries[index].desired_running,
            "stop the instance before removing it"
        );
        private_dir(&self.root.join(CONFIGS), self.uid)?;
        let path = config_path(&self.root, &catalog.entries[index].id);
        let copy = match open_regular(&path) {
            Ok(file) => {
                #[cfg(unix)]
                private_file(&file, self.uid)?;
                Some((path, file))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).context("verify private configuration before removing");
            }
        };
        ensure!(
            catalog.retired.len() < MAX_RETIRED,
            "retired ID limit; migration required before removal"
        );
        catalog.retired.push(catalog.entries[index].id.clone());
        catalog.entries.remove(index);
        self.publish(&catalog, &mut PendingCopies::default())?;
        Ok(copy)
    }

    fn lock(&self) -> Result<File> {
        self.open_lock(false)
    }

    fn open_lock(&self, create: bool) -> Result<File> {
        private_dir(&self.root, self.uid)?;
        #[cfg(unix)]
        let file = {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(create)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(self.root.join("registry.lock"))
                .context("open registry lock")?;
            private_file(&file, self.uid)?;
            file
        };
        #[cfg(windows)]
        let file = platform_fs::open_private_lock(&self.root.join("registry.lock"), create)
            .context("open registry lock")?;
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) if started.elapsed() < LOCK_TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TryLockError::WouldBlock) => bail!("registry busy; retry shortly"),
                Err(TryLockError::Error(error)) => return Err(error).context("lock registry"),
            }
        }
    }

    fn catalog(&self) -> Result<Catalog> {
        self.read_catalog()?
            .context("registry is missing; recovery is required")
    }

    fn read_catalog(&self) -> Result<Option<Catalog>> {
        let file = match open_regular(&self.root.join(CATALOG)) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("open registry catalog"),
        };
        #[cfg(unix)]
        private_file(&file, self.uid)?;
        let text = read_bounded(file, MAX_CATALOG_BYTES).context("read registry catalog")?;
        // TOML parser diagnostics can quote the input; don't wrap that error.
        let catalog: Catalog =
            toml::from_str(&text).map_err(|_| anyhow!("invalid registry catalog"))?;
        catalog.validate()?;
        Ok(Some(catalog))
    }

    fn read_copy(&self, id: &str) -> Result<String> {
        let file =
            open_regular(&config_path(&self.root, id)).context("open managed configuration")?;
        #[cfg(unix)]
        private_file(&file, self.uid)?;
        read_bounded(file, MAX_CONFIG_BYTES).context("read managed configuration")
    }

    fn validate_start(&self, catalog: &Catalog, id: &str) -> Result<()> {
        private_dir(&self.root.join(CONFIGS), self.uid)?;
        let text = self.read_copy(id)?;
        let selected = Profile::parse(&text)?;
        for entry in catalog.entries.iter().filter(|entry| entry.id != id) {
            // Other invalid copies cannot pass their own Start. They should
            // not prevent an unrelated healthy record from starting.
            let Ok(text) = self.read_copy(&entry.id) else {
                continue;
            };
            let Ok(other) = Profile::parse(&text) else {
                continue;
            };
            ensure!(
                selected.local_key != other.local_key || selected.peers.is_disjoint(&other.peers),
                "duplicate WireGuard identity (local key and peer)"
            );
            ensure!(
                selected.listen_port.is_none() || selected.listen_port != other.listen_port,
                "duplicate fixed WireGuard ListenPort"
            );
        }
        Ok(())
    }

    fn publish(&self, catalog: &Catalog, copies: &mut PendingCopies) -> Result<()> {
        let text = toml::to_string(catalog).map_err(|_| anyhow!("encode registry catalog"))?;
        ensure!(
            text.len() <= MAX_CATALOG_BYTES,
            "registry catalog exceeds size limit"
        );
        let mut temp = PendingCopies::default();
        let (path, mut file) = loop {
            let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = self
                .root
                .join(format!(".registry-{}-{seq}.tmp", std::process::id()));
            match temp.create(path.clone()) {
                Ok(file) => break (path, file),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error).context("create temporary registry catalog"),
            }
        };
        file.write_all(text.as_bytes())
            .context("write registry catalog")?;
        file.sync_all().context("sync registry catalog")?;
        #[cfg(unix)]
        fs::rename(path, self.root.join(CATALOG)).context("replace registry catalog")?;
        #[cfg(windows)]
        {
            drop(file);
            platform_fs::replace_same_directory(&path, &self.root.join(CATALOG))
                .context("replace registry catalog")?;
        }

        // The new catalog is visible after rename even if directory sync fails.
        // Do not remove the referenced copies or report a rollback in that case.
        temp.0.clear();
        copies.0.clear();
        #[cfg(unix)]
        sync_dir(&self.root)
            .context("registry replaced, but directory sync failed; re-open before retrying")?;
        // On Windows the file contents were flushed before same-volume
        // publication. We have no equivalent supported directory-entry flush.
        Ok(())
    }
}

#[derive(Default)]
struct PendingCopies(Vec<PathBuf>);

impl PendingCopies {
    #[cfg(unix)]
    fn create(&mut self, path: PathBuf) -> std::io::Result<File> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        self.0.push(path);
        // The create mode can be narrowed by umask; this handle refers to a
        // newly created file, not to any pre-existing user data.
        if file.metadata()?.mode() & 0o7777 != 0o600 {
            file.set_permissions(Permissions::from_mode(0o600))?;
        }
        Ok(file)
    }

    #[cfg(windows)]
    fn create(&mut self, path: PathBuf) -> std::io::Result<File> {
        let file = platform_fs::create_private_file(&path)?;
        self.0.push(path);
        Ok(file)
    }
}

impl Drop for PendingCopies {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn config_path(root: &Path, id: &str) -> PathBuf {
    root.join(CONFIGS).join(format!("{id}.conf"))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && (id.as_bytes()[0].is_ascii_lowercase() || id.as_bytes()[0].is_ascii_digit())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label.trim() == label
        && label.as_bytes()[0].is_ascii_alphanumeric()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.'))
}

fn valid_tags(tags: &[String]) -> bool {
    let mut distinct = BTreeSet::new();
    tags.len() <= MAX_TAGS
        && tags.iter().all(|tag| {
            tag.len() <= MAX_TAG_BYTES
                && valid_label(tag)
                && distinct.insert(tag.to_ascii_lowercase())
        })
}

#[cfg(unix)]
fn open_dir(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(unix)]
fn open_regular(path: &Path) -> std::io::Result<File> {
    // O_NONBLOCK avoids hanging on a FIFO before its type can be rejected.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> std::io::Result<()> {
    open_dir(path)?.sync_all()
}

#[cfg(unix)]
fn create_dir_private(path: &Path) -> Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                sync_dir(parent).context("sync new directory parent")?;
            }
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("create private directory"),
    }
    Ok(())
}

#[cfg(unix)]
fn trusted_directory(path: &Path, uid: u32, create: bool) -> Result<PathBuf> {
    ensure!(!path.as_os_str().is_empty(), "directory path is empty");
    let absolute = std::path::absolute(path).context("resolve directory")?;
    ensure!(
        !absolute.components().any(|c| c == Component::ParentDir),
        "directory path cannot contain parent traversal"
    );
    // Rebuilding from components removes trailing slash/period aliases that
    // would otherwise cause the kernel to follow a final symlink.
    let absolute: PathBuf = absolute.components().collect();
    // Only root or this UID may own an ancestor. Sticky directories such
    // as /tmp are allowed; a child must independently pass the same check.
    let ancestors: Vec<_> = absolute.ancestors().collect();
    for ancestor in ancestors.into_iter().rev() {
        if create {
            create_dir_private(ancestor)?;
        }
        let meta = open_dir(ancestor)
            .and_then(|file| file.metadata())
            .context("open directory without following symlinks")?;
        let mode = meta.mode();
        ensure!(
            (meta.uid() == uid || meta.uid() == 0) && (mode & 0o022 == 0 || mode & 0o1000 != 0),
            "directory or ancestor is not trusted"
        );
    }
    Ok(absolute)
}

#[cfg(unix)]
fn private_dir(path: &Path, uid: u32) -> Result<()> {
    let meta = open_dir(path)
        .and_then(|file| file.metadata())
        .context("open registry directory")?;
    ensure!(
        meta.uid() == uid && meta.mode() & 0o7777 == 0o700,
        "registry directories must be owned by the current user and mode 0700"
    );
    Ok(())
}

#[cfg(unix)]
fn private_file(file: &File, uid: u32) -> Result<()> {
    let meta = file.metadata().context("inspect private file")?;
    ensure!(
        meta.is_file() && meta.uid() == uid && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600,
        "registry files must be singly-linked, owned by the current user and mode 0600"
    );
    Ok(())
}

#[cfg(windows)]
fn open_regular(path: &Path) -> std::io::Result<File> {
    platform_fs::open_private_file(path, false)
}

#[cfg(windows)]
fn trusted_directory(path: &Path, _uid: Owner, create: bool) -> Result<PathBuf> {
    platform_fs::trusted_directory(path, create).context("verify local Windows directory")
}

#[cfg(windows)]
fn create_dir_private(path: &Path) -> Result<()> {
    platform_fs::create_private_dir(path).context("create private Windows directory")?;
    Ok(())
}

#[cfg(windows)]
fn private_dir(path: &Path, _uid: Owner) -> Result<()> {
    platform_fs::private_dir(path).context("verify private Windows directory")?;
    Ok(())
}

fn read_bounded(file: File, max: usize) -> Result<String> {
    ensure!(
        file.metadata()?.len() <= max as u64,
        "file exceeds size limit"
    );
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= max,
        "file is empty or exceeds size limit"
    );
    String::from_utf8(bytes).map_err(|_| anyhow!("expected UTF-8 file"))
}

struct Import {
    id: String,
    name: String,
    text: String,
}

fn scan_configs(path: &Path, uid: Owner, remaining: usize) -> Result<Vec<Import>> {
    let path = trusted_directory(path, uid, false)?;
    let mut result = Vec::new();
    for (count, item) in fs::read_dir(path)
        .context("read import directory")?
        .enumerate()
    {
        ensure!(
            count < MAX_ENTRIES_SCANNED,
            "import directory scan limit exceeded"
        );
        let path = item.context("read import directory entry")?.path();
        if !path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
        {
            continue;
        }
        ensure!(result.len() < remaining, "registry instance limit exceeded");
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("invalid configuration filename")?;
        ensure!(valid_label(name), "invalid configuration filename");
        let id = name.to_ascii_lowercase().replace([' ', '.'], "-");
        ensure!(valid_id(&id), "invalid configuration ID");
        #[cfg(unix)]
        let file =
            open_regular(&path).context("open import configuration without following symlinks")?;
        #[cfg(windows)]
        let file = platform_fs::open_source_file(&path).context(
            "open trusted Windows import configuration without following reparse points",
        )?;
        let text = read_bounded(file, MAX_CONFIG_BYTES).context("read import configuration")?;
        result.push(Import {
            id,
            name: name.to_owned(),
            text,
        });
    }
    ensure!(!result.is_empty(), "no .conf files to import");
    result.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    Ok(result)
}

#[derive(Default)]
struct ProfileSet {
    // Kept only while validating a batch; never serialized or formatted.
    identities: BTreeSet<(String, String)>,
    listen_ports: BTreeSet<u16>,
}

#[derive(Default)]
struct Peer<'a> {
    key: Option<&'a str>,
    endpoint: bool,
    allowed: bool,
    psk: bool,
    keepalive: bool,
}

impl ProfileSet {
    fn insert(&mut self, text: &str) -> Result<()> {
        let profile = Profile::parse(text)?;
        for peer in profile.peers {
            ensure!(
                self.identities
                    .insert((profile.local_key.to_owned(), peer.to_owned())),
                "duplicate WireGuard identity (local key and peer)"
            );
        }
        if let Some(port) = profile.listen_port {
            ensure!(
                self.listen_ports.insert(port),
                "duplicate fixed WireGuard ListenPort"
            );
        }
        Ok(())
    }
}

struct Profile<'a> {
    local_key: &'a str,
    peers: BTreeSet<&'a str>,
    listen_port: Option<u16>,
}

impl<'a> Profile<'a> {
    fn parse(text: &'a str) -> Result<Self> {
        let invalid = || anyhow!("invalid or unsupported WireGuard profile");
        let mut interface = false;
        let mut private = None;
        let mut addresses = false;
        let mut listen_port = None;
        let mut mtu = None;
        let mut peers = Vec::<Peer<'_>>::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if line.starts_with('[') {
                let name = line
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .ok_or_else(invalid)?
                    .trim();
                if name.eq_ignore_ascii_case("interface") && !interface {
                    interface = true;
                } else if name.eq_ignore_ascii_case("peer") && interface && peers.len() < 16 {
                    peers.push(Peer::default());
                } else {
                    return Err(invalid());
                }
                continue;
            }
            let (key, value) = line.split_once('=').ok_or_else(invalid)?;
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            if let Some(peer) = peers.last_mut() {
                match key.as_str() {
                    "publickey" if peer.key.is_none() && key_shape(value) => peer.key = Some(value),
                    "endpoint" if !peer.endpoint => {
                        ensure!(
                            value
                                .parse::<SocketAddr>()
                                .is_ok_and(|addr| addr.port() > 0),
                            "WireGuard Endpoint must be an IP literal with a nonzero port"
                        );
                        peer.endpoint = true;
                    }
                    "allowedips" if ip_list(value, true) => peer.allowed = true,
                    "presharedkey" if !peer.psk && key_shape(value) => peer.psk = true,
                    "persistentkeepalive" if !peer.keepalive && value.parse::<u16>().is_ok() => {
                        peer.keepalive = true
                    }
                    _ => return Err(invalid()),
                }
            } else if interface {
                match key.as_str() {
                    "privatekey" if private.is_none() && key_shape(value) => private = Some(value),
                    "address" if ip_list(value, true) => addresses = true,
                    "dns" if ip_list(value, false) => {}
                    "listenport" if listen_port.is_none() => {
                        let port: u16 = value.parse().map_err(|_| invalid())?;
                        ensure!(
                            port == 0 || port >= 1024,
                            "managed ListenPort must be zero or non-privileged"
                        );
                        listen_port = Some(port);
                    }
                    "mtu" if mtu.is_none() => {
                        let value: u16 = value.parse().map_err(|_| invalid())?;
                        ensure!(
                            (576..=9000).contains(&value),
                            "WireGuard MTU outside supported range"
                        );
                        mtu = Some(value);
                    }
                    _ => return Err(invalid()),
                }
            } else {
                return Err(invalid());
            }
        }
        let private = private.ok_or_else(invalid)?;
        ensure!(
            addresses && !peers.is_empty(),
            "invalid or incomplete WireGuard profile"
        );
        let mut unique_peers = BTreeSet::new();
        for peer in peers {
            let public = peer.key.ok_or_else(invalid)?;
            ensure!(
                peer.endpoint && peer.allowed,
                "invalid or incomplete WireGuard peer"
            );
            ensure!(unique_peers.insert(public), "duplicate WireGuard peer");
        }
        Ok(Self {
            local_key: private,
            peers: unique_peers,
            listen_port: listen_port.filter(|p| *p != 0),
        })
    }
}

fn ip_list(value: &str, allow_prefix: bool) -> bool {
    !value.is_empty()
        && value
            .split(',')
            .map(str::trim)
            .all(|item| match item.split_once('/') {
                Some((ip, prefix)) if allow_prefix => ip.trim().parse::<IpAddr>().is_ok_and(|ip| {
                    prefix
                        .trim()
                        .parse::<u8>()
                        .is_ok_and(|p| p <= if ip.is_ipv4() { 32 } else { 128 })
                }),
                Some(_) => false,
                None => item.parse::<IpAddr>().is_ok(),
            })
}

/// Validate only canonical padded base64 for a 32-byte key. The pinned engine
/// decodes and uses the actual key. No comparisons or diagnostics reveal it.
fn key_shape(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 44
        && b[43] == b'='
        && b[..43]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        && b"AEIMQUYcgkosw048".contains(&b[42])
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn source(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        fs::create_dir(&dir).unwrap();
        dir
    }

    // Non-connecting, key-shaped inputs; never a real provider profile.
    fn profile(key_marker: char, port: u16, endpoint: &str) -> String {
        let key = key_marker.to_string().repeat(43);
        let peer = "E".repeat(43);
        format!(
            "[Interface]\nPrivateKey = {key}=\nAddress = 192.0.2.5/32\nListenPort = {port}\nDNS = 192.0.2.53\n\n[Peer]\nPublicKey = {peer}=\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\n"
        )
    }

    fn write_example(dir: &Path, id: &str, key_marker: char, port: u16) {
        fs::write(
            dir.join(format!("{id}.conf")),
            profile(key_marker, port, "192.0.2.10:51820"),
        )
        .unwrap();
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    #[test]
    fn import_three_profiles_keeps_metadata_and_private_copies_durable() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let input = source(root.path(), "input");
        for (id, key) in [("gamma", 'A'), ("Alpha", 'I'), ("beta", 'M')] {
            write_example(&input, id, key, 0);
        }
        let registry = Registry::open(&state).unwrap();
        assert!(registry.list().unwrap().is_empty());
        let imported = registry.import_dir(&input, "lab").unwrap();
        assert_eq!(
            imported.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            ["alpha", "beta", "gamma"]
        );
        assert_eq!(imported[0].name, "Alpha");
        assert_eq!(mode(&state), 0o700);
        let mut ports = std::collections::BTreeSet::new();
        for instance in &imported {
            assert!(!instance.desired_running);
            assert_eq!(instance.group, "lab");
            assert!(instance.config_path.starts_with(&state));
            assert_eq!(mode(&instance.config_path), 0o600);
            for port in [instance.socks_port, instance.http_port, instance.info_port] {
                assert!(port != 0 && ports.insert(port));
            }
        }
        let metadata = fs::read_to_string(state.join("registry.toml")).unwrap();
        assert!(!metadata.contains("PrivateKey"));
        assert!(!metadata.contains(&"I".repeat(43)));
        assert_eq!(mode(&state.join("registry.toml")), 0o600);
        registry.set_desired("alpha", true).unwrap();
        let reopened = Registry::open(&state).unwrap();
        assert!(reopened.get("alpha").unwrap().desired_running);
        assert!(!reopened.get("beta").unwrap().desired_running);
        reopened.set_desired("alpha", false).unwrap();
        assert!(!registry.get("alpha").unwrap().desired_running);
    }

    #[test]
    fn a_batch_with_a_bad_profile_leaves_no_records_and_redacts_the_input() {
        let root = tempfile::tempdir().unwrap();
        let registry = Registry::open(&root.path().join("state")).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        let marker = "SHOULD_NOT_LEAK";
        fs::write(
            input.join("beta.conf"),
            format!("[Interface]\nPrivateKey = {marker}"),
        )
        .unwrap();
        let error = registry.import_dir(&input, "lab").unwrap_err();
        assert!(!format!("{error:#}").contains(marker));
        assert!(registry.list().unwrap().is_empty());
        assert_eq!(
            fs::read_dir(root.path().join("state/configs"))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn rejects_reused_identity_and_fixed_udp_port_even_with_renamed_files() {
        let root = tempfile::tempdir().unwrap();
        let registry = Registry::open(&root.path().join("state")).unwrap();
        let input = source(root.path(), "initial");
        write_example(&input, "alpha", 'A', 51820);
        registry.import_dir(&input, "lab").unwrap();
        let renamed = source(root.path(), "renamed");
        fs::write(
            renamed.join("beta.conf"),
            profile('A', 51822, "192.0.2.11:51820").replace("PrivateKey =", "privateKEY   ="),
        )
        .unwrap();
        let err = registry.import_dir(&renamed, "lab").unwrap_err();
        assert!(err.to_string().contains("identity"));
        let fixed_port = source(root.path(), "fixed-port");
        write_example(&fixed_port, "gamma", 'I', 51820);
        let err = registry.import_dir(&fixed_port, "lab").unwrap_err();
        assert!(err.to_string().contains("ListenPort"));
        assert_eq!(registry.list().unwrap().len(), 1);
    }

    #[test]
    fn no_follow_for_registry_and_input_config() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let registry = Registry::open(&state).unwrap();
        let alias = root.path().join("alias");
        symlink(&state, &alias).unwrap();
        assert!(Registry::open(&alias).is_err());
        // O_NOFOLLOW is insufficient if a trailing slash makes the last
        // component part of the directory traversal.
        assert!(Registry::open(&alias.join("")).is_err());

        let input = source(root.path(), "input");
        let outside = source(root.path(), "outside");
        write_example(&outside, "alpha", 'A', 0);
        symlink(outside.join("alpha.conf"), input.join("alpha.conf")).unwrap();
        assert!(registry.import_dir(&input, "lab").is_err());
        assert!(registry.list().unwrap().is_empty());
        fs::remove_file(input.join("alpha.conf")).unwrap();
        write_example(&input, "alpha", 'A', 0);
        let record = registry.import_dir(&input, "lab").unwrap().remove(0);
        fs::remove_file(&record.config_path).unwrap();
        symlink(outside.join("alpha.conf"), &record.config_path).unwrap();
        assert!(registry.get("alpha").is_err());
    }

    #[test]
    fn start_rejects_edited_conflicts_but_stop_and_unrelated_start_still_work() {
        let root = tempfile::tempdir().unwrap();
        let registry = Registry::open(&root.path().join("state")).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 51820);
        write_example(&input, "beta", 'I', 0);
        registry.import_dir(&input, "lab").unwrap();
        let beta = registry.get("beta").unwrap();
        fs::write(&beta.config_path, profile('A', 0, "192.0.2.10:51820")).unwrap();
        assert!(registry.set_desired("beta", true).is_err());
        fs::write(&beta.config_path, profile('I', 51820, "192.0.2.10:51820")).unwrap();
        assert!(registry.set_desired("beta", true).is_err());
        assert!(!registry.get("beta").unwrap().desired_running);

        fs::write(&beta.config_path, profile('I', 0, "192.0.2.10:51820")).unwrap();
        registry.set_desired("beta", true).unwrap();
        fs::write(&beta.config_path, b"corrupted").unwrap();
        registry.set_desired("alpha", true).unwrap();
        registry.set_desired("beta", false).unwrap();
        assert!(
            !registry
                .list()
                .unwrap()
                .iter()
                .find(|entry| entry.id == "beta")
                .unwrap()
                .desired_running
        );
    }

    #[test]
    fn rejects_large_profiles_and_hostnames_without_resolving_them() {
        let root = tempfile::tempdir().unwrap();
        let registry = Registry::open(&root.path().join("state")).unwrap();
        let input = source(root.path(), "input");
        fs::write(input.join("alpha.conf"), vec![b'a'; 64 * 1024 + 1]).unwrap();
        assert!(registry.import_dir(&input, "lab").is_err());
        fs::write(
            input.join("alpha.conf"),
            profile('A', 0, "example.invalid:51820"),
        )
        .unwrap();
        let err = registry.import_dir(&input, "lab").unwrap_err();
        assert!(err.to_string().contains("IP literal"));
        assert!(!format!("{err:#}").contains("example.invalid"));
    }

    #[test]
    fn existing_orphan_copy_is_untouched_and_does_not_leave_a_partial_import() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let registry = Registry::open(&state).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        write_example(&input, "beta", 'I', 0);
        let orphan = state.join("configs/beta.conf");
        fs::write(&orphan, b"not a TrendProxy-managed record").unwrap();
        assert!(registry.import_dir(&input, "lab").is_err());
        assert_eq!(
            fs::read(&orphan).unwrap(),
            b"not a TrendProxy-managed record"
        );
        assert!(!state.join("configs/alpha.conf").exists());
        assert!(registry.list().unwrap().is_empty());
    }

    #[test]
    fn corrupt_metadata_is_not_replaced_with_an_empty_registry() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let _ = Registry::open(&state).unwrap();
        let catalog = state.join("registry.toml");
        let malformed = b"[PRIVATE_WITH_INVALID_TOML";
        fs::write(&catalog, malformed).unwrap();
        let error = Registry::open(&state).err().unwrap();
        assert!(!format!("{error:#}").contains("PRIVATE_WITH_INVALID_TOML"));
        assert_eq!(fs::read(&catalog).unwrap(), malformed);
    }

    #[test]
    fn concurrent_imports_use_a_single_port_namespace() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let initial = Registry::open(&state).unwrap();
        let input_a = source(root.path(), "input-a");
        let input_b = source(root.path(), "input-b");
        write_example(&input_a, "alpha", 'A', 0);
        write_example(&input_b, "beta", 'I', 0);
        let first = Registry::open(&state).unwrap();
        let second = Registry::open(&state).unwrap();
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| first.import_dir(&input_a, "lab").unwrap());
            let b = scope.spawn(|| second.import_dir(&input_b, "lab").unwrap());
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a[0].socks_port, b[0].socks_port);
        assert_eq!(initial.list().unwrap().len(), 2);
    }

    #[test]
    fn preview_does_not_publish_or_reserve_ports_and_import_revalidates() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let registry = Registry::open(&state).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        let catalog_before = fs::read(state.join(CATALOG)).unwrap();
        let preview = registry.preview_dir(&input, "lab").unwrap();
        assert_eq!(preview.len(), 1);
        assert_eq!(preview[0].id, "alpha");
        assert_eq!(preview[0].group, "lab");
        assert_ne!(preview[0].http_port, preview[0].socks_port);
        assert_ne!(preview[0].info_port, preview[0].socks_port);
        assert_eq!(fs::read(state.join(CATALOG)).unwrap(), catalog_before);
        assert!(registry.list().unwrap().is_empty());
        assert_eq!(fs::read_dir(state.join(CONFIGS)).unwrap().count(), 0);

        let other = source(root.path(), "other");
        write_example(&other, "beta", 'I', 0);
        let beta = registry.import_dir(&other, "lab").unwrap().remove(0);
        assert_eq!(beta.socks_port, preview[0].socks_port);
        fs::write(input.join("alpha.conf"), b"edited after preview").unwrap();
        assert!(registry.import_dir(&input, "lab").is_err());
        assert_eq!(registry.list().unwrap().len(), 1);

        write_example(&input, "alpha", 'A', 0);
        let latest = registry.preview_dir(&input, "lab").unwrap().remove(0);
        let imported = registry.import_dir(&input, "lab").unwrap().remove(0);
        assert_ne!(latest.socks_port, preview[0].socks_port);
        assert_eq!(imported.socks_port, latest.socks_port);
        assert_eq!(imported.http_port, latest.http_port);
        assert_eq!(imported.info_port, latest.info_port);

        // Preview on an already-open registry must not recreate an
        // externally removed lock file.
        let lock = state.join("registry.lock");
        fs::remove_file(&lock).unwrap();
        assert!(registry.preview_dir(&input, "lab").is_err());
        assert!(!lock.exists());
    }

    #[test]
    fn preview_detects_batch_conflicts_and_redacts_invalid_content() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let registry = Registry::open(&state).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        write_example(&input, "ALPHA", 'I', 0);
        assert!(
            registry
                .preview_dir(&input, "lab")
                .unwrap_err()
                .to_string()
                .contains("duplicate instance ID")
        );
        fs::remove_file(input.join("ALPHA.conf")).unwrap();
        write_example(&input, "beta", 'A', 0);
        assert!(
            registry
                .preview_dir(&input, "lab")
                .unwrap_err()
                .to_string()
                .contains("duplicate WireGuard identity")
        );
        fs::write(input.join("beta.conf"), b"secret INVALID_PRIVATE_MARKER").unwrap();
        let error = registry.preview_dir(&input, "lab").unwrap_err();
        assert!(!format!("{error:#}").contains("INVALID_PRIVATE_MARKER"));
        assert!(registry.list().unwrap().is_empty());
        assert_eq!(fs::read_dir(state.join(CONFIGS)).unwrap().count(), 0);
    }

    #[test]
    fn edit_keeps_original_profile_and_supports_legacy_missing_fields() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let registry = Registry::open(&state).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        let before = registry.import_dir(&input, "lab").unwrap().remove(0);
        // A pre-G2 document contains neither field.
        let catalog = state.join(CATALOG);
        let existing = fs::read_to_string(&catalog).unwrap();
        let legacy = existing
            .lines()
            .filter(|line| !line.starts_with("country") && !line.starts_with("tags"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&catalog, legacy).unwrap();
        let legacy_item = Registry::open(&state).unwrap().get("alpha").unwrap();
        assert_eq!(legacy_item.country, None);
        assert!(legacy_item.tags.is_empty());

        let config = fs::read(&before.config_path).unwrap();
        let tags = vec!["daily".to_owned(), "priority".to_owned()];
        let edited = registry
            .edit(
                "alpha",
                Some("US East"),
                Some("office"),
                Some("US"),
                Some(tags.clone()),
            )
            .unwrap();
        assert_eq!(edited.id, "alpha");
        assert_eq!(edited.name, "US East");
        assert_eq!(edited.group, "office");
        assert_eq!(edited.country.as_deref(), Some("US"));
        assert_eq!(edited.tags, tags);
        assert_eq!(edited.config_path, before.config_path);
        assert_eq!(edited.socks_port, before.socks_port);
        assert_eq!(edited.http_port, before.http_port);
        assert_eq!(edited.info_port, before.info_port);
        assert_eq!(fs::read(&edited.config_path).unwrap(), config);

        let unchanged = fs::read(&catalog).unwrap();
        assert!(
            registry
                .edit(
                    "alpha",
                    None,
                    None,
                    None,
                    Some(vec!["AA".into(), "aa".into()])
                )
                .is_err()
        );
        assert!(
            registry
                .edit("alpha", None, None, None, Some(vec!["a".repeat(33)]))
                .is_err()
        );
        assert!(
            registry
                .edit(
                    "alpha",
                    None,
                    None,
                    None,
                    Some((0..=MAX_TAGS).map(|n| format!("tag-{n}")).collect())
                )
                .is_err()
        );
        assert!(
            registry
                .edit("alpha", Some("escape\x1b"), None, None, None)
                .is_err()
        );
        assert_eq!(fs::read(&catalog).unwrap(), unchanged);
        let reopened = Registry::open(&state).unwrap();
        assert_eq!(reopened.get("alpha").unwrap().tags, tags);
        let cleared = reopened
            .edit("alpha", None, None, Some(""), Some(Vec::new()))
            .unwrap();
        assert_eq!(cleared.country, None);
        assert!(cleared.tags.is_empty());
    }

    #[test]
    fn remove_refuses_desired_running_and_leaves_other_files_untouched() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let registry = Registry::open(&state).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        write_example(&input, "beta", 'I', 0);
        let items = registry.import_dir(&input, "lab").unwrap();
        let alpha = &items[0];
        let beta = &items[1];
        let unchanged = fs::read(&beta.config_path).unwrap();
        let unrelated = state.join(CONFIGS).join("unrelated.conf");
        fs::write(&unrelated, b"unmanaged").unwrap();
        registry.set_desired("alpha", true).unwrap();
        assert!(registry.remove("alpha").is_err());
        assert!(alpha.config_path.exists());
        assert!(registry.get("alpha").unwrap().desired_running);
        registry.set_desired("alpha", false).unwrap();

        registry.remove("alpha").unwrap();
        assert!(!alpha.config_path.exists());
        assert!(registry.get("alpha").is_err());
        assert_eq!(fs::read(&beta.config_path).unwrap(), unchanged);
        assert_eq!(fs::read(&unrelated).unwrap(), b"unmanaged");
        assert_eq!(Registry::open(&state).unwrap().list().unwrap().len(), 1);
    }

    #[test]
    fn interrupted_remove_leaves_a_private_orphan_not_a_live_record() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let registry = Registry::open(&state).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        let item = registry.import_dir(&input, "lab").unwrap().remove(0);
        let config = fs::read(&item.config_path).unwrap();
        {
            let _lock = registry.lock().unwrap();
            // Simulate exiting after the catalog commit and before unlinking.
            let pending = registry.unpublish("alpha").unwrap();
            assert!(pending.is_some());
            drop(pending);
        }
        let reopened = Registry::open(&state).unwrap();
        assert!(reopened.list().unwrap().is_empty());
        assert!(reopened.preview_dir(&input, "lab").is_err());
        assert!(reopened.import_dir(&input, "lab").is_err());
        assert_eq!(fs::read(&item.config_path).unwrap(), config);
        assert_eq!(mode(&item.config_path), 0o600);
    }

    #[test]
    fn remove_refuses_linked_copy_without_unpublishing_or_touching_target() {
        let root = tempfile::tempdir().unwrap();
        let registry = Registry::open(&root.path().join("state")).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        write_example(&input, "beta", 'I', 0);
        let items = registry.import_dir(&input, "lab").unwrap();
        let alpha = &items[0].config_path;
        let beta = &items[1].config_path;
        let untouched = fs::read(beta).unwrap();
        fs::remove_file(alpha).unwrap();
        symlink(beta, alpha).unwrap();
        assert!(registry.remove("alpha").is_err());
        assert!(fs::symlink_metadata(alpha).unwrap().is_symlink());
        assert_eq!(registry.list().unwrap().len(), 2);
        assert_eq!(fs::read(beta).unwrap(), untouched);

        fs::remove_file(alpha).unwrap();
        fs::hard_link(beta, alpha).unwrap();
        assert!(registry.remove("alpha").is_err());
        assert_eq!(fs::metadata(alpha).unwrap().nlink(), 2);
        assert_eq!(registry.list().unwrap().len(), 2);
        assert_eq!(fs::read(beta).unwrap(), untouched);
    }
    #[test]
    fn confirmed_import_rejects_added_or_modified_files_without_writing() {
        let root = tempfile::tempdir().unwrap();
        let registry = Registry::open(&root.path().join("state")).unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        let (_, ticket) = registry.preview_ticket(&input, "lab").unwrap();
        write_example(&input, "beta", 'I', 0);
        assert!(registry.import_confirmed(&input, "lab", ticket).is_err());
        assert!(registry.list().unwrap().is_empty());
        fs::remove_file(input.join("beta.conf")).unwrap();
        let (_, ticket) = registry.preview_ticket(&input, "lab").unwrap();
        write_example(&input, "alpha", 'M', 0);
        assert!(registry.import_confirmed(&input, "lab", ticket).is_err());
        assert!(registry.list().unwrap().is_empty());
        let (_, ticket) = registry.preview_ticket(&input, "lab").unwrap();
        assert_eq!(
            registry
                .import_confirmed(&input, "lab", ticket)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn deleted_id_cannot_point_stale_commands_at_replacement() {
        let root = tempfile::tempdir().unwrap();
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        let state = root.path().join("state");
        let registry = Registry::open(&state).unwrap();
        registry.import_dir(&input, "lab").unwrap();
        registry.remove("alpha").unwrap();
        let reopened = Registry::open(&state).unwrap();
        write_example(&input, "alpha", 'I', 0);
        assert!(reopened.import_dir(&input, "lab").is_err());
        assert!(reopened.list().unwrap().is_empty());
        fs::rename(input.join("alpha.conf"), input.join("alpha-new.conf")).unwrap();
        assert_eq!(
            reopened.import_dir(&input, "lab").unwrap()[0].id,
            "alpha-new"
        );
    }
    #[test]
    fn restart_budget_survives_registry_reopen_and_manual_stop() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let input = source(root.path(), "input");
        write_example(&input, "alpha", 'A', 0);
        let registry = Registry::open(&state).unwrap();
        registry.import_dir(&input, "lab").unwrap();
        registry.set_desired("alpha", true).unwrap();
        for i in 0..5 {
            assert!(matches!(
                registry.reserve_auto_restart("alpha", 1000 + i).unwrap(),
                AutoRestart::Allowed
            ));
        }
        let registry = Registry::open(&state).unwrap();
        assert!(matches!(
            registry.reserve_auto_restart("alpha", 1005).unwrap(),
            AutoRestart::Wait(895)
        ));
        assert!(matches!(
            registry.reserve_auto_restart("alpha", 999).unwrap(),
            AutoRestart::Wait(_)
        ));
        registry.set_desired("alpha", false).unwrap();
        assert!(matches!(
            registry.reserve_auto_restart("alpha", 1100).unwrap(),
            AutoRestart::Stopped
        ));
        registry.set_desired("alpha", true).unwrap();
        assert!(matches!(
            registry.reserve_auto_restart("alpha", 1100).unwrap(),
            AutoRestart::Wait(_)
        ));
        assert!(matches!(
            registry.reserve_auto_restart("alpha", 1900).unwrap(),
            AutoRestart::Allowed
        ));
    }
}
