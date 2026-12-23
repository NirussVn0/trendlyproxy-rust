//! Versioned group sidecar: keep the v1 instance catalog untouched. Only the
//! daemon owns policy writes; preserve the same owner-only file boundary.
use super::*;
use crate::group_policy::{GroupPolicy, PolicyState};

const GROUP_FILE: &str = "groups-v2.json";
const GROUP_LIMIT: usize = 64;
const GROUP_BYTES: usize = 256 * 1024;
const GROUP_PORTS: std::ops::RangeInclusive<u16> = 22000..=22999;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredGroup {
    pub policy: GroupPolicy,
    pub socks_port: u16,
    pub http_port: u16,
    pub state: PolicyState,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupCatalog {
    version: u8,
    groups: Vec<StoredGroup>,
}

impl Default for GroupCatalog {
    fn default() -> Self {
        Self {
            version: 2,
            groups: Vec::new(),
        }
    }
}
impl GroupCatalog {
    pub(crate) fn entries(&self) -> &[StoredGroup] {
        &self.groups
    }
    pub(crate) fn get(&self, name: &str) -> Option<&StoredGroup> {
        self.groups.iter().find(|g| g.policy.group == name)
    }
    pub(crate) fn put(&mut self, record: StoredGroup) -> Result<()> {
        let mut proposed = self.clone();
        if let Some(existing) = proposed
            .groups
            .iter_mut()
            .find(|g| g.policy.group == record.policy.group)
        {
            ensure!(
                existing.socks_port == record.socks_port && existing.http_port == record.http_port,
                "existing group ports are stable; remove group before changing them"
            );
            *existing = record;
        } else {
            proposed.groups.push(record);
        }
        proposed.validate()?;
        *self = proposed;
        Ok(())
    }
    pub(crate) fn remove(&mut self, name: &str) -> Result<()> {
        let old = self.groups.len();
        self.groups.retain(|g| g.policy.group != name);
        ensure!(self.groups.len() != old, "unknown group endpoint");
        Ok(())
    }
    fn validate(&self) -> Result<()> {
        ensure!(self.version == 2, "unsupported group sidecar version");
        ensure!(self.groups.len() <= GROUP_LIMIT, "group limit exceeded");
        let mut names = BTreeSet::new();
        let mut ports = BTreeSet::new();
        for row in &self.groups {
            row.policy.validate()?;
            row.state.validate(&row.policy)?;
            ensure!(names.insert(&row.policy.group), "duplicate group");
            for p in [row.socks_port, row.http_port] {
                ensure!(
                    GROUP_PORTS.contains(&p) && ports.insert(p),
                    "duplicate or invalid group port (22000-22999)"
                );
            }
        }
        Ok(())
    }
}

impl Registry {
    pub(crate) fn setup_dismissed(&self) -> Result<bool> {
        let _lock = self.lock()?;
        let file = match open_regular(&self.root.join("setup-v2.done")) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(_) => bail!("open setup preference failed"),
        };
        #[cfg(unix)]
        private_file(&file, self.uid)?;
        ensure!(
            file.metadata()?.len() == 0,
            "invalid setup preference marker"
        );
        Ok(true)
    }
    pub(crate) fn dismiss_setup(&self) -> Result<()> {
        let _lock = self.lock()?;
        let marker = self.root.join("setup-v2.done");
        match open_regular(&marker) {
            Ok(file) => {
                #[cfg(unix)]
                private_file(&file, self.uid)?;
                ensure!(
                    file.metadata()?.len() == 0,
                    "invalid setup preference marker"
                );
                return Ok(());
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => bail!("open setup preference failed"),
        }
        let mut pending = PendingCopies::default();
        let file = pending.create(marker).context("create setup preference")?;
        file.sync_all().context("sync setup preference")?;
        pending.0.clear();
        #[cfg(unix)]
        sync_dir(&self.root).context("setup preference visibility uncertain")?;
        Ok(())
    }
    pub(crate) fn load_groups(&self) -> Result<GroupCatalog> {
        let _lock = self.lock()?;
        let file = match open_regular(&self.root.join(GROUP_FILE)) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(GroupCatalog::default()),
            Err(_) => bail!("open group sidecar failed"),
        };
        #[cfg(unix)]
        private_file(&file, self.uid)?;
        let text = read_bounded(file, GROUP_BYTES)?;
        let groups: GroupCatalog =
            serde_json::from_str(&text).map_err(|_| anyhow!("invalid group sidecar"))?;
        groups.validate()?;
        Ok(groups)
    }

    pub(crate) fn save_groups(&self, groups: &GroupCatalog) -> Result<()> {
        let _lock = self.lock()?;
        groups.validate()?;
        // Reject a damaged or untrusted existing file rather than overwriting it.
        let path = self.root.join(GROUP_FILE);
        match open_regular(&path) {
            Ok(file) => {
                #[cfg(unix)]
                private_file(&file, self.uid)?;
                let text = read_bounded(file, GROUP_BYTES)?;
                let old: GroupCatalog =
                    serde_json::from_str(&text).map_err(|_| anyhow!("invalid group sidecar"))?;
                old.validate()?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => bail!("open group sidecar failed"),
        }
        let text = serde_json::to_string(groups).map_err(|_| anyhow!("encode group sidecar"))?;
        ensure!(text.len() <= GROUP_BYTES, "group sidecar exceeds limit");
        let mut pending = PendingCopies::default();
        let (temp, mut file) = loop {
            let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let temp = self
                .root
                .join(format!(".groups-{}-{seq}.tmp", std::process::id()));
            match pending.create(temp.clone()) {
                Ok(file) => break (temp, file),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(_) => bail!("create group sidecar failed"),
            }
        };
        file.write_all(text.as_bytes())
            .context("write group sidecar")?;
        file.sync_all().context("sync group sidecar")?;
        drop(file);
        #[cfg(unix)]
        fs::rename(&temp, &path).context("replace group sidecar")?;
        #[cfg(windows)]
        platform_fs::replace_same_directory(&temp, &path).context("replace group sidecar")?;
        pending.0.clear();
        #[cfg(unix)]
        sync_dir(&self.root)
            .context("group sidecar replaced; durability uncertain; restart daemon")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group_policy::Mode;
    fn row(name: &str, port: u16) -> StoredGroup {
        StoredGroup {
            policy: GroupPolicy {
                group: name.to_owned(),
                preferred: None,
                mode: Mode::Manual,
                allow_failover: false,
                paused: false,
            },
            socks_port: port,
            http_port: port + 1,
            state: PolicyState::default(),
        }
    }
    #[test]
    fn group_sidecar_roundtrip_does_not_modify_v1() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("state")).unwrap();
        let before = fs::read(registry.root.join(CATALOG)).unwrap();
        let mut groups = registry.load_groups().unwrap();
        groups.put(row("work", 22000)).unwrap();
        registry.save_groups(&groups).unwrap();
        let restored = registry.load_groups().unwrap();
        assert_eq!(restored.entries()[0].socks_port, 22000);
        assert_eq!(before, fs::read(registry.root.join(CATALOG)).unwrap());
        assert!(groups.put(row("work", 22002)).is_err());
        assert!(groups.put(row("else", 22001)).is_err());
        assert!(groups.put(row("outside", 20000)).is_err());
        assert_eq!(groups.entries().len(), 1);
    }
    #[test]
    fn durable_setup_dismissal_is_idempotent_separate_from_v1() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let reg = Registry::open(&state).unwrap();
        let before = fs::read(reg.root.join(CATALOG)).unwrap();
        assert!(!reg.setup_dismissed().unwrap());
        reg.dismiss_setup().unwrap();
        reg.dismiss_setup().unwrap();
        let restored = Registry::open(&state).unwrap();
        assert!(restored.setup_dismissed().unwrap());
        assert_eq!(before, fs::read(reg.root.join(CATALOG)).unwrap());
    }
    #[test]
    fn corrupt_sidecar_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Registry::open(&dir.path().join("state")).unwrap();
        let mut groups = registry.load_groups().unwrap();
        groups.put(row("work", 22000)).unwrap();
        registry.save_groups(&groups).unwrap();
        let path = registry.root.join(GROUP_FILE);
        fs::write(&path, b"bad").unwrap();
        assert!(registry.load_groups().is_err());
        assert!(registry.save_groups(&groups).is_err());
        assert_eq!(fs::read(path).unwrap(), b"bad");
    }
}
