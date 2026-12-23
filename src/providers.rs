//! Provider metadata and custom upstreams live outside the v1 WireGuard
//! catalog. No provider API, OS route changes, or DNS resolution occurs here.
//!
//! Only the local owner supplies a configuration. Authentication data is
//! readable by the daemon, never part of the serialized public metadata.

use super::{
    MAX_ENTRIES_SCANNED, MAX_PROFILES, NEXT_TEMP, Owner, PendingCopies, Registry,
    create_dir_private, open_regular, private_dir, read_bounded, trusted_directory, valid_id,
    valid_label,
};
#[cfg(unix)]
use super::{private_file, sync_dir};
#[cfg(windows)]
use crate::platform_fs;
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fs::DirBuilder;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{ErrorKind, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

const LABELS: &str = "providers-v2.toml";
const UPSTREAMS: &str = "upstreams-v2";
const METADATA: &str = "metadata.toml";
const CREDENTIAL: &str = "credential.toml";
const SCHEMA: u8 = 1;
const LABEL_MAX: usize = 16 * 1024;
const METADATA_MAX: usize = 2048;
const CREDENTIAL_MAX: usize = 2048;
const DRAFT_MAX: usize = METADATA_MAX + CREDENTIAL_MAX;
const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const PROOF_TTL: Duration = Duration::from_secs(120);
const RECORD_PREFIX: &str = "proxy-";
const PENDING_PREFIX: &str = ".pending-";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProviderLabel {
    Surfshark,
    Mullvad,
    Proton,
    Custom,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UpstreamProtocol {
    Socks5,
    HttpConnect,
}

/// Public sidecar summary. There is no secret-bearing Serialize, Debug, or
/// Clone implementation on the draft or verification handle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpstreamMetadata {
    pub id: String,
    pub name: String,
    pub group: String,
    pub protocol: UpstreamProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_ip: Option<IpAddr>,
    pub credentialed: bool,
    #[serde(default)]
    pub desired_running: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LabelCatalog {
    version: u8,
    wireguard: BTreeMap<String, ProviderLabel>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredUpstream {
    version: u8,
    metadata: UpstreamMetadata,
}

/// Serialization is confined to the owner-private credential file.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SecretAuth {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftFile {
    id: String,
    name: String,
    group: String,
    protocol: UpstreamProtocol,
    host: String,
    port: u16,
    bootstrap_ip: Option<IpAddr>,
    username: Option<String>,
    password: Option<String>,
}

pub(crate) struct UpstreamDraft {
    metadata: UpstreamMetadata,
    address: SocketAddr,
    auth: Option<SecretAuth>,
}

pub(crate) struct VerifiedUpstream {
    draft: UpstreamDraft,
    verified_at: Instant,
}

impl UpstreamDraft {
    // Explicit fields keep the one secret input out of the metadata type.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        id: String,
        name: String,
        group: String,
        protocol: UpstreamProtocol,
        host: String,
        port: u16,
        bootstrap_ip: Option<IpAddr>,
        auth: Option<(String, String)>,
    ) -> Result<Self> {
        let metadata = UpstreamMetadata {
            id,
            name,
            group,
            protocol,
            host,
            port,
            bootstrap_ip,
            credentialed: auth.is_some(),
            desired_running: false,
        };
        let auth = auth.map(|(username, password)| SecretAuth { username, password });
        Self::from_parts(metadata, auth)
    }

    fn from_parts(metadata: UpstreamMetadata, auth: Option<SecretAuth>) -> Result<Self> {
        let address = validate_metadata(&metadata)?;
        ensure!(
            metadata.credentialed == auth.is_some(),
            "upstream credentials do not match metadata"
        );
        if let Some(auth) = &auth {
            ensure!(
                credential_field(&auth.username)
                    && credential_field(&auth.password)
                    && (metadata.protocol != UpstreamProtocol::HttpConnect
                        || !auth.username.contains(':')),
                "invalid upstream credentials"
            );
        }
        Ok(Self {
            metadata,
            address,
            auth,
        })
    }

    /// The input is a local UTF-8 TOML file. Owner-only ACL/mode, no symlink,
    /// hardlink or untrusted mutable ancestor. Do not log or return its bytes.
    pub(crate) fn from_private_file(registry: &Registry, path: &Path) -> Result<Self> {
        let path = std::path::absolute(path).context("resolve upstream input path")?;
        let parent = path.parent().context("upstream input must be a file")?;
        let basename = path.file_name().context("upstream input must be a file")?;
        let parent = trusted_directory(parent, registry.uid, false)?;
        let file = checked_file(&parent.join(basename), registry.uid)?
            .context("upstream input file is missing")?;
        let text = read_bounded(file, DRAFT_MAX).context("read private upstream input")?;
        let fields: DraftFile =
            toml::from_str(&text).map_err(|_| anyhow!("invalid upstream input file"))?;
        let auth = match (fields.username, fields.password) {
            (Some(user), Some(pass)) => Some((user, pass)),
            (None, None) => None,
            _ => bail!("upstream authentication requires both username and password"),
        };
        Self::new(
            fields.id,
            fields.name,
            fields.group,
            fields.protocol,
            fields.host,
            fields.port,
            fields.bootstrap_ip,
            auth,
        )
    }

    pub(crate) fn metadata(&self) -> &UpstreamMetadata {
        &self.metadata
    }

    pub(crate) fn socket_addr(&self) -> SocketAddr {
        self.address
    }

    pub(crate) fn protocol(&self) -> UpstreamProtocol {
        self.metadata.protocol
    }

    pub(crate) fn credentials(&self) -> Option<(&str, &str)> {
        self.auth
            .as_ref()
            .map(|a| (a.username.as_str(), a.password.as_str()))
    }

    /// The manager supplies the real data-path check through this exact
    /// upstream. The proof cannot be forged from CLI/user input. No registry
    /// lock is held during I/O. The callback must prove tunneled traffic, not
    /// just socket/PID availability; errors never quote its output.
    pub(crate) async fn verify(
        self,
        probe: impl AsyncFnOnce(&Self) -> Result<()>,
    ) -> Result<VerifiedUpstream> {
        match tokio::time::timeout(PROBE_TIMEOUT, probe(&self)).await {
            Ok(Ok(())) => Ok(VerifiedUpstream {
                draft: self,
                verified_at: Instant::now(),
            }),
            Ok(Err(_)) => bail!("upstream data path verification failed"),
            Err(_) => bail!("upstream data path verification timed out"),
        }
    }
}

fn credential_field(s: &str) -> bool {
    (1..=255).contains(&s.len()) && s.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn valid_hostname(host: &str) -> bool {
    // A hostname is a display label and never resolved by this component.
    // Require an ASCII DNS name and an independent explicit bootstrap IP.
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn validate_metadata(meta: &UpstreamMetadata) -> Result<SocketAddr> {
    ensure!(
        valid_id(&meta.id) && valid_label(&meta.name) && valid_label(&meta.group),
        "invalid upstream ID, name or group"
    );
    ensure!(meta.port > 0, "upstream port must be nonzero");
    let ip = match meta.host.parse::<IpAddr>() {
        Ok(ip) => {
            ensure!(
                meta.bootstrap_ip
                    .is_none_or(|pin| pin.to_canonical() == ip.to_canonical()),
                "upstream literal address and bootstrap IP disagree"
            );
            ip
        }
        Err(_) => {
            ensure!(valid_hostname(&meta.host), "invalid upstream host");
            meta.bootstrap_ip
                .context("upstream hostname requires an explicit bootstrap IP")?
        }
    }
    .to_canonical();
    ensure!(
        !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.octets()[0] == 0)
            && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()),
        "upstream address is not supported"
    );
    Ok(SocketAddr::new(ip, meta.port))
}

pub(crate) struct ProviderStore<'a> {
    registry: &'a Registry,
}

impl<'a> ProviderStore<'a> {
    pub(crate) fn new(registry: &'a Registry) -> Self {
        Self { registry }
    }

    pub(crate) fn wireguard_labels(&self) -> Result<BTreeMap<String, ProviderLabel>> {
        let _lock = self.registry.lock()?;
        let mut labels = self.read_labels()?;
        let active = self.active_wireguard_ids()?;
        labels.wireguard.retain(|id, _| active.contains(id));
        Ok(labels.wireguard)
    }

    /// Label only already imported entries. Independent from v1 import:
    /// callers must not claim an import was undone if labeling fails.
    pub(crate) fn label_wireguard(&self, ids: &[String], label: ProviderLabel) -> Result<()> {
        ensure!(
            !ids.is_empty() && ids.len() <= MAX_PROFILES,
            "invalid provider label batch"
        );
        let _lock = self.registry.lock()?;
        let active = self.active_wireguard_ids()?;
        ensure!(
            ids.iter().all(|id| active.contains(id)),
            "provider label requires an existing WireGuard instance"
        );
        let mut labels = self.read_labels()?;
        let before = labels.wireguard.clone();
        labels.wireguard.retain(|id, _| active.contains(id));
        for id in ids {
            labels.wireguard.insert(id.clone(), label);
        }
        if labels.wireguard != before {
            let text = toml::to_string(&labels).map_err(|_| anyhow!("encode provider labels"))?;
            ensure!(text.len() <= LABEL_MAX, "provider labels exceed size limit");
            let root = self.registry.root();
            replace_private(root, LABELS, &text, "provider labels")?;
        }
        Ok(())
    }

    pub(crate) fn list_upstreams(&self) -> Result<Vec<UpstreamMetadata>> {
        let _lock = self.registry.lock()?;
        let Some(root) = self.upstream_root(false)? else {
            return Ok(Vec::new());
        };
        let ids = self.upstream_ids(&root)?;
        // Metadata inventory is not a health signal. Don't open credentials
        // here: a missing/invalid credential must block only that member's
        // load/probe, not hide a healthy backup from the selector.
        ids.iter().map(|id| self.read_metadata(&root, id)).collect()
    }

    // Inventory only the bounded record names; even damaged metadata
    // must remain fenceable before a durable Stop is attempted.
    pub(crate) fn contains_upstream(&self, id: &str) -> Result<bool> {
        if !valid_id(id) {
            return Ok(false);
        }
        let _lock = self.registry.lock()?;
        let Some(root) = self.upstream_root(false)? else {
            return Ok(false);
        };
        Ok(self.upstream_ids(&root)?.contains(id))
    }

    pub(crate) fn load_upstream(&self, id: &str) -> Result<UpstreamDraft> {
        ensure!(valid_id(id), "invalid upstream ID");
        let _lock = self.registry.lock()?;
        let root = self.upstream_root(false)?.context("upstream not found")?;
        self.load_at(&root, id)
    }

    /// Start validates the saved credential but still needs a current traffic
    /// probe at the router. Stop remains durable even if the credential file
    /// became broken: only valid metadata is required to record a denial.
    pub(crate) fn set_running(&self, id: &str, running: bool) -> Result<UpstreamMetadata> {
        ensure!(valid_id(id), "invalid upstream ID");
        let _lock = self.registry.lock()?;
        let root = self.upstream_root(false)?.context("upstream not found")?;
        let mut metadata = if running {
            self.load_at(&root, id)?.metadata
        } else {
            self.read_metadata(&root, id)?
        };
        if metadata.desired_running != running {
            metadata.desired_running = running;
            let encoded = encode_metadata(&metadata)?;
            replace_private(
                &record_path(&root, id),
                METADATA,
                &encoded,
                "upstream desired state",
            )?;
        }
        Ok(metadata)
    }

    fn load_at(&self, root: &Path, id: &str) -> Result<UpstreamDraft> {
        let (meta, secret) = self.read_record(root, id)?;
        let secret = secret
            .map(|file| {
                let text = read_bounded(file, CREDENTIAL_MAX)
                    .context("read private upstream credentials")?;
                toml::from_str(&text).map_err(|_| anyhow!("invalid upstream credential file"))
            })
            .transpose()?;
        UpstreamDraft::from_parts(meta, secret)
    }

    /// Single-use proof, same immutable tested draft. A new record appears
    /// only after atomic publication of both metadata and separate secret.
    pub(crate) fn save(&self, verified: VerifiedUpstream) -> Result<UpstreamMetadata> {
        let _lock = self.registry.lock()?;
        ensure!(
            verified.verified_at.elapsed() <= PROOF_TTL,
            "upstream verification expired; test it again"
        );
        let draft = verified.draft;
        let root = self
            .upstream_root(true)?
            .context("upstream store unavailable")?;
        let ids = self.upstream_ids(&root)?;
        ensure!(
            ids.len() < MAX_PROFILES,
            "upstream store exceeds profile limit"
        );
        let dest = record_path(&root, &draft.metadata.id);
        match fs::symlink_metadata(&dest) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("check upstream destination"),
            Ok(_) => bail!("upstream ID already exists; existing records are never replaced"),
        }

        let encoded = encode_metadata(&draft.metadata)?;
        let secret = draft
            .auth
            .as_ref()
            .map(|auth| {
                toml::to_string(auth).map_err(|_| anyhow!("encode private upstream credentials"))
            })
            .transpose()?;
        ensure!(
            secret
                .as_ref()
                .is_none_or(|text| text.len() <= CREDENTIAL_MAX),
            "upstream credential exceeds size limit"
        );
        let stage = Stage::new(&root)?;
        private_dir(&stage.path, self.registry.uid)?;
        stage.write(METADATA, &encoded)?;
        if let Some(secret) = secret {
            stage.write(CREDENTIAL, &secret)?;
        }
        #[cfg(unix)]
        sync_dir(&stage.path).context("sync upstream staging directory")?;
        // The shared registry lock serializes all managed publications. The
        // existing owner-private-directory threat boundary excludes external
        // writers with the same user identity/root/SYSTEM.
        fs::rename(&stage.path, dest).context("publish verified upstream record")?;
        // Stage cleanup can only reach its original temporary location.
        #[cfg(unix)]
        sync_dir(&root).context(
            "upstream record was published, but directory sync failed; re-open before retrying",
        )?;
        Ok(draft.metadata)
    }

    fn read_labels(&self) -> Result<LabelCatalog> {
        let Some(file) = checked_file(&self.registry.root().join(LABELS), self.registry.uid)?
        else {
            return Ok(LabelCatalog {
                version: SCHEMA,
                wireguard: BTreeMap::new(),
            });
        };
        let text = read_bounded(file, LABEL_MAX).context("read provider labels")?;
        let labels: LabelCatalog =
            toml::from_str(&text).map_err(|_| anyhow!("invalid provider label catalog"))?;
        ensure!(
            labels.version == SCHEMA
                && labels.wireguard.len() <= MAX_PROFILES
                && labels.wireguard.keys().all(|id| valid_id(id)),
            "invalid provider label schema or records"
        );
        Ok(labels)
    }

    fn active_wireguard_ids(&self) -> Result<BTreeSet<String>> {
        Ok(self
            .registry
            .catalog()?
            .entries
            .into_iter()
            .map(|entry| entry.id)
            .collect())
    }

    fn upstream_root(&self, create: bool) -> Result<Option<PathBuf>> {
        let root = self.registry.root().join(UPSTREAMS);
        match fs::symlink_metadata(&root) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                create_dir_private(&root)?;
            }
            Err(error) => return Err(error).context("inspect upstream directory"),
        }
        private_dir(&root, self.registry.uid)?;
        Ok(Some(root))
    }

    fn upstream_ids(&self, root: &Path) -> Result<BTreeSet<String>> {
        let mut ids = BTreeSet::new();
        for (n, item) in fs::read_dir(root)
            .context("read upstream directory")?
            .enumerate()
        {
            ensure!(
                n < MAX_ENTRIES_SCANNED,
                "upstream directory scan limit exceeded"
            );
            let item = item.context("read upstream directory entry")?;
            let name = item.file_name();
            let name = name.to_str().context("invalid upstream entry name")?;
            if name
                .strip_prefix(PENDING_PREFIX)
                .is_some_and(is_pending_suffix)
            {
                // An interruption can leave an unreferenced private stage.
                // Never infer a committed upstream or auto-delete from it.
                private_dir(&item.path(), self.registry.uid)?;
                continue;
            }
            let id = name
                .strip_prefix(RECORD_PREFIX)
                .filter(|id| valid_id(id))
                .context("invalid upstream entry name")?;
            ensure!(
                ids.len() < MAX_PROFILES && ids.insert(id.to_owned()),
                "invalid or too many upstream records"
            );
        }
        Ok(ids)
    }

    fn read_metadata(&self, root: &Path, id: &str) -> Result<UpstreamMetadata> {
        let record = record_path(root, id);
        private_dir(&record, self.registry.uid)?;
        let file = checked_file(&record.join(METADATA), self.registry.uid)?
            .context("upstream metadata is missing")?;
        let text = read_bounded(file, METADATA_MAX).context("read upstream metadata")?;
        let stored: StoredUpstream =
            toml::from_str(&text).map_err(|_| anyhow!("invalid upstream metadata"))?;
        ensure!(
            stored.version == SCHEMA && stored.metadata.id == id,
            "invalid upstream schema or record ID"
        );
        validate_metadata(&stored.metadata)?;
        Ok(stored.metadata)
    }

    fn read_record(&self, root: &Path, id: &str) -> Result<(UpstreamMetadata, Option<File>)> {
        let meta = self.read_metadata(root, id)?;
        let secret = checked_file(&record_path(root, id).join(CREDENTIAL), self.registry.uid)?;
        ensure!(
            meta.credentialed == secret.is_some(),
            "upstream metadata and credential file disagree"
        );
        if let Some(file) = &secret {
            let len = file
                .metadata()
                .context("inspect private upstream credentials")?
                .len();
            ensure!(
                (1..=CREDENTIAL_MAX as u64).contains(&len),
                "invalid upstream credential size"
            );
        }
        Ok((meta, secret))
    }
}

fn encode_metadata(meta: &UpstreamMetadata) -> Result<String> {
    let text = toml::to_string(&StoredUpstream {
        version: SCHEMA,
        metadata: meta.clone(),
    })
    .map_err(|_| anyhow!("encode upstream metadata"))?;
    ensure!(
        text.len() <= METADATA_MAX,
        "upstream metadata exceeds size limit"
    );
    Ok(text)
}

// All callers hold the registry lock and have already verified any existing
// file. Power-loss semantics match the v1 private store on each OS.
fn replace_private(root: &Path, name: &str, text: &str, purpose: &'static str) -> Result<()> {
    let mut temp = PendingCopies::default();
    let (path, mut file) = loop {
        let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = root.join(format!(".providers-{}-{seq}.tmp", std::process::id()));
        match temp.create(path.clone()) {
            Ok(file) => break (path, file),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).with_context(|| format!("stage {purpose}")),
        }
    };
    file.write_all(text.as_bytes())
        .with_context(|| format!("write {purpose}"))?;
    file.sync_all().with_context(|| format!("sync {purpose}"))?;
    drop(file);
    let dest = root.join(name);
    #[cfg(unix)]
    fs::rename(&path, &dest).with_context(|| format!("publish {purpose}"))?;
    #[cfg(windows)]
    platform_fs::replace_same_directory(&path, &dest)
        .with_context(|| format!("publish {purpose}"))?;
    temp.0.clear();
    #[cfg(unix)]
    sync_dir(root).with_context(|| {
        format!("{purpose} published but directory sync failed; re-open before retrying")
    })?;
    Ok(())
}

fn is_pending_suffix(suffix: &str) -> bool {
    suffix
        .split_once('-')
        .is_some_and(|(pid, seq)| pid.parse::<u32>().is_ok() && seq.parse::<u64>().is_ok())
}

fn record_path(root: &Path, id: &str) -> PathBuf {
    root.join(format!("{RECORD_PREFIX}{id}"))
}

fn checked_file(path: &Path, owner: Owner) -> Result<Option<File>> {
    #[cfg(windows)]
    let _ = owner;
    match open_regular(path) {
        Ok(file) => {
            #[cfg(unix)]
            private_file(&file, owner)?;
            Ok(Some(file))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("open private provider file"),
    }
}

struct Stage {
    path: PathBuf,
}

impl Stage {
    fn new(root: &Path) -> Result<Self> {
        loop {
            let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!("{PENDING_PREFIX}{}-{seq}", std::process::id()));
            #[cfg(unix)]
            let created = DirBuilder::new().mode(0o700).create(&path).map(|()| true);
            #[cfg(windows)]
            let created = platform_fs::create_private_dir(&path);
            match created {
                Ok(true) => return Ok(Self { path }),
                Ok(false) => continue,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).context("stage private upstream record"),
            }
        }
    }

    fn write(&self, name: &str, text: &str) -> Result<()> {
        let mut copies = PendingCopies::default();
        let mut file = copies
            .create(self.path.join(name))
            .context("stage private upstream file")?;
        file.write_all(text.as_bytes())
            .context("write private upstream file")?;
        file.sync_all().context("sync private upstream file")?;
        drop(file);
        copies.0.clear();
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        // Only paths created by this operation; never recurse or touch a
        // committed record even when post-publication sync reports an error.
        let _ = fs::remove_file(self.path.join(METADATA));
        let _ = fs::remove_file(self.path.join(CREDENTIAL));
        let _ = fs::remove_dir(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::{
        fs::Permissions,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    const USER: &str = "synthetic-user-do-not-print";
    const PASS: &str = "synthetic-pass-do-not-print";

    fn private_file_at(path: &Path, contents: &[u8]) {
        let mut copies = PendingCopies::default();
        copies
            .create(path.to_owned())
            .unwrap()
            .write_all(contents)
            .unwrap();
        copies.0.clear();
    }

    fn draft(id: &str, auth: bool) -> UpstreamDraft {
        UpstreamDraft::new(
            id.into(),
            "Office proxy".into(),
            "lab".into(),
            UpstreamProtocol::Socks5,
            "proxy.example.invalid".into(),
            1080,
            Some("192.0.2.20".parse().unwrap()),
            auth.then(|| (USER.to_owned(), PASS.to_owned())),
        )
        .unwrap()
    }

    #[test]
    fn standard_wireguard_import_and_labels_are_additive() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let input = tmp.path().join("input");
        create_dir_private(&input).unwrap();
        // Synthetic format samples. None claims account/API or live provider
        // validation. Every address is a documentation/benchmark address.
        let profiles = [
            (
                "surfshark-sample",
                'A',
                "192.0.2.4/32",
                "192.0.2.53",
                "192.0.2.10:51820",
                "PersistentKeepalive = 25\n",
                ProviderLabel::Surfshark,
            ),
            (
                "mullvad-sample",
                'E',
                "192.0.2.5/32, 2001:db8::5/128",
                "192.0.2.53",
                "[2001:db8::1]:51820",
                "",
                ProviderLabel::Mullvad,
            ),
            (
                "proton-sample",
                'I',
                "192.0.2.6/32",
                "192.0.2.53, 2001:db8::53",
                "192.0.2.12:51820",
                "PersistentKeepalive = 20\n",
                ProviderLabel::Proton,
            ),
            (
                "custom-sample",
                'M',
                "192.0.2.7/32",
                "192.0.2.53",
                "192.0.2.13:51820",
                "",
                ProviderLabel::Custom,
            ),
        ];
        for (name, key, address, dns, endpoint, extra, _) in profiles {
            let text = format!(
                "[Interface]\nPrivateKey = {}=\nAddress = {address}\nDNS = {dns}\nMTU = 1420\n\n[Peer]\nPublicKey = {}=\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\n{extra}",
                key.to_string().repeat(43),
                "U".repeat(43)
            );
            private_file_at(&input.join(format!("{name}.conf")), text.as_bytes());
        }
        let registry = Registry::open(&state).unwrap();
        let imported = registry.import_dir(&input, "lab").unwrap();
        assert_eq!(imported.len(), 4);
        let before = fs::read(state.join("registry.toml")).unwrap();
        let store = ProviderStore::new(&registry);
        assert!(store.wireguard_labels().unwrap().is_empty());
        for (id, _, _, _, _, _, label) in profiles {
            store.label_wireguard(&[id.to_owned()], label).unwrap();
        }
        assert_eq!(fs::read(state.join("registry.toml")).unwrap(), before);
        assert_eq!(store.wireguard_labels().unwrap().len(), 4);
        let stored = fs::read_to_string(state.join(LABELS)).unwrap();
        assert!(!stored.contains("PrivateKey"));
        assert!(!stored.contains(&"E".repeat(43)));

        let reopened = Registry::open(&state).unwrap();
        let store = ProviderStore::new(&reopened);
        let labels = store.wireguard_labels().unwrap();
        assert_eq!(labels["mullvad-sample"], ProviderLabel::Mullvad);
        assert!(
            store
                .label_wireguard(
                    &["mullvad-sample".into(), "missing".into()],
                    ProviderLabel::Custom
                )
                .is_err()
        );
        assert_eq!(store.wireguard_labels().unwrap(), labels);
        reopened.remove("mullvad-sample").unwrap();
        assert!(
            !store
                .wireguard_labels()
                .unwrap()
                .contains_key("mullvad-sample")
        );
        assert!(
            store
                .label_wireguard(&["mullvad-sample".into()], ProviderLabel::Custom)
                .is_err()
        );
    }

    #[test]
    fn invalid_endpoint_and_auth_are_refused_without_dns() {
        let new = |host: &str, port, pin, auth| {
            UpstreamDraft::new(
                "office".into(),
                "Office".into(),
                "lab".into(),
                UpstreamProtocol::HttpConnect,
                host.into(),
                port,
                pin,
                auth,
            )
        };
        assert!(new("x.example.invalid", 8888, None, None).is_err());
        assert!(new("127.0.0.1", 0, None, None).is_err());
        assert!(new("127.0.0.1", 8888, Some("127.0.0.2".parse().unwrap()), None).is_err());
        assert!(new("0.0.0.0", 8888, None, None).is_err());
        assert!(
            new(
                "https://x.example.invalid/secret",
                8888,
                Some("192.0.2.1".parse().unwrap()),
                None
            )
            .is_err()
        );
        let error = new(
            "127.0.0.1",
            8888,
            None,
            Some((USER.into(), format!("{PASS}\r\n"))),
        )
        .err()
        .unwrap();
        assert!(!format!("{error:#}").contains(PASS));
        assert!(!format!("{error:#}").contains(USER));
        assert!(
            new(
                "127.0.0.1",
                8888,
                None,
                Some(("ambiguous:user".into(), PASS.into()))
            )
            .is_err()
        );
        assert_eq!(
            draft("office", false).socket_addr(),
            "192.0.2.20:1080".parse::<SocketAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn rejected_or_expired_probe_never_saves() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&tmp.path().join("state")).unwrap();
        let store = ProviderStore::new(&registry);
        let error = draft("office", true)
            .verify(async |_| Err(anyhow!("rejected {PASS}")))
            .await
            .err()
            .unwrap();
        assert!(!format!("{error:#}").contains(PASS));
        assert!(store.list_upstreams().unwrap().is_empty());
        assert!(!registry.root().join(UPSTREAMS).exists());

        let mut stale = draft("office", true)
            .verify(async |_| Ok(()))
            .await
            .unwrap();
        stale.verified_at = stale
            .verified_at
            .checked_sub(PROOF_TTL + Duration::from_secs(1))
            .unwrap();
        assert!(store.save(stale).is_err());
        assert!(!registry.root().join(UPSTREAMS).exists());
    }

    #[tokio::test]
    async fn verified_snapshot_separates_auth_and_refuses_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&tmp.path().join("state")).unwrap();
        let store = ProviderStore::new(&registry);
        let verified = draft("office", true)
            .verify(async |d| {
                assert_eq!(d.credentials(), Some((USER, PASS)));
                assert_eq!(d.protocol(), UpstreamProtocol::Socks5);
                assert_eq!(d.socket_addr(), "192.0.2.20:1080".parse::<SocketAddr>()?);
                Ok(())
            })
            .await
            .unwrap();
        let view = store.save(verified).unwrap();
        assert!(view.credentialed);
        let data = serde_json::to_string(&view).unwrap();
        assert!(!data.contains(USER));
        assert!(!data.contains(PASS));
        let prefix = registry.root().join(UPSTREAMS);
        let record = record_path(&prefix, "office");
        let meta = fs::read(record.join(METADATA)).unwrap();
        let secret = fs::read(record.join(CREDENTIAL)).unwrap();
        assert!(!String::from_utf8_lossy(&meta).contains(PASS));

        let second = draft("office", false)
            .verify(async |_| Ok(()))
            .await
            .unwrap();
        assert!(store.save(second).is_err());
        assert_eq!(fs::read(record.join(METADATA)).unwrap(), meta);
        assert_eq!(fs::read(record.join(CREDENTIAL)).unwrap(), secret);
        assert_eq!(fs::read_dir(&prefix).unwrap().count(), 1);

        let reopened = Registry::open(registry.root()).unwrap();
        let store = ProviderStore::new(&reopened);
        assert_eq!(store.list_upstreams().unwrap(), vec![view]);
        assert_eq!(
            store.load_upstream("office").unwrap().credentials(),
            Some((USER, PASS))
        );
        let backup = draft("fallback", false)
            .verify(async |_| Ok(()))
            .await
            .unwrap();
        store.save(backup).unwrap();
        fs::remove_file(record.join(CREDENTIAL)).unwrap();
        assert_eq!(store.list_upstreams().unwrap().len(), 2);
        assert!(store.load_upstream("office").is_err());
        assert!(store.load_upstream("fallback").is_ok());
    }

    #[tokio::test]
    async fn desired_stop_persists_even_if_the_credential_disappears() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&tmp.path().join("state")).unwrap();
        let store = ProviderStore::new(&registry);
        let verified = draft("office", true)
            .verify(async |_| Ok(()))
            .await
            .unwrap();
        let initial = store.save(verified).unwrap();
        assert!(!initial.desired_running);
        assert!(store.set_running("office", true).unwrap().desired_running);
        let root = registry.root().join(UPSTREAMS);
        let secret = record_path(&root, "office").join(CREDENTIAL);
        let before = fs::read(&secret).unwrap();
        let reopened = Registry::open(registry.root()).unwrap();
        let store = ProviderStore::new(&reopened);
        assert!(
            store
                .load_upstream("office")
                .unwrap()
                .metadata()
                .desired_running
        );
        assert_eq!(fs::read(&secret).unwrap(), before);
        fs::remove_file(&secret).unwrap();
        assert!(!store.set_running("office", false).unwrap().desired_running);
        assert!(store.set_running("office", true).is_err());
        private_file_at(&secret, &before);
        let reopened = Registry::open(registry.root()).unwrap();
        let store = ProviderStore::new(&reopened);
        assert!(
            !store
                .load_upstream("office")
                .unwrap()
                .metadata()
                .desired_running
        );
    }

    #[tokio::test]
    async fn malformed_committed_metadata_is_not_replaced_or_leaked() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&tmp.path().join("state")).unwrap();
        let store = ProviderStore::new(&registry);
        let receipt = draft("office", false)
            .verify(async |_| Ok(()))
            .await
            .unwrap();
        store.save(receipt).unwrap();
        let path = record_path(&registry.root().join(UPSTREAMS), "office").join(METADATA);
        fs::write(&path, format!("{PASS} malformed =")).unwrap();
        let error = store.list_upstreams().unwrap_err();
        assert!(!format!("{error:#}").contains(PASS));
        let receipt = draft("office", true)
            .verify(async |_| Ok(()))
            .await
            .unwrap();
        assert!(store.save(receipt).is_err());
        assert_eq!(
            fs::read_to_string(path).unwrap(),
            format!("{PASS} malformed =")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn private_files_reject_loose_modes_hardlinks_and_symlinks() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&tmp.path().join("state")).unwrap();
        let store = ProviderStore::new(&registry);
        let receipt = draft("office", true)
            .verify(async |_| Ok(()))
            .await
            .unwrap();
        store.save(receipt).unwrap();
        let prefix = registry.root().join(UPSTREAMS);
        let record = record_path(&prefix, "office");
        let secret = record.join(CREDENTIAL);
        let mode = |path: &Path| fs::symlink_metadata(path).unwrap().mode() & 0o7777;
        assert_eq!(mode(&prefix), 0o700);
        assert_eq!(mode(&record), 0o700);
        assert_eq!(mode(&record.join(METADATA)), 0o600);
        assert_eq!(mode(&secret), 0o600);
        fs::set_permissions(&secret, Permissions::from_mode(0o644)).unwrap();
        assert!(store.load_upstream("office").is_err());
        fs::set_permissions(&secret, Permissions::from_mode(0o600)).unwrap();

        let alias = tmp.path().join("alias");
        fs::hard_link(&secret, &alias).unwrap();
        assert!(store.load_upstream("office").is_err());
        fs::remove_file(&alias).unwrap();

        fs::rename(&secret, &alias).unwrap();
        symlink(&alias, &secret).unwrap();
        assert!(store.load_upstream("office").is_err());
        let external = fs::read(&alias).unwrap();
        symlink(&record, record_path(&prefix, "unsafe")).unwrap();
        assert!(store.load_upstream("unsafe").is_err());
        assert_eq!(fs::read(&alias).unwrap(), external);
    }

    #[tokio::test]
    async fn source_file_is_private_and_verified_snapshot_cannot_be_changed_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&tmp.path().join("state")).unwrap();
        let path = tmp.path().join("setup.toml");
        private_file_at(&path, format!(
            "id = \"office\"\nname = \"Office\"\ngroup = \"lab\"\nprotocol = \"http_connect\"\nhost = \"192.0.2.1\"\nport = 3128\nusername = \"{USER}\"\npassword = \"{PASS}\"\n"
        ).as_bytes());
        let verified = UpstreamDraft::from_private_file(&registry, &path)
            .unwrap()
            .verify(async |_| Ok(()))
            .await
            .unwrap();
        fs::write(&path, format!("malformed {PASS}")).unwrap();
        let error = UpstreamDraft::from_private_file(&registry, &path)
            .err()
            .unwrap();
        assert!(!format!("{error:#}").contains(PASS));
        let store = ProviderStore::new(&registry);
        let view = store.save(verified).unwrap();
        assert_eq!(view.protocol, UpstreamProtocol::HttpConnect);
        assert_eq!(
            store.load_upstream("office").unwrap().credentials(),
            Some((USER, PASS))
        );

        #[cfg(unix)]
        {
            // Even auth-free input follows the single owner, no-link rule.
            fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
            assert!(UpstreamDraft::from_private_file(&registry, &path).is_err());
            let alias = tmp.path().join("draft-alias.toml");
            std::os::unix::fs::symlink(&path, &alias).unwrap();
            assert!(UpstreamDraft::from_private_file(&registry, &alias).is_err());
        }
    }
}
