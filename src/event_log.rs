//! Bounded private history of manager-defined events only, never engine output.
#[cfg(windows)]
use crate::platform_fs;
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::fs::{self, File, TryLockError};
#[cfg(unix)]
use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
#[cfg(windows)]
use std::io::{Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SECONDS_PER_DAY: u64 = 86_400;
const RETENTION_DAYS: u64 = 30;
const MAX_LOG_BYTES: usize = 8 * 1024;
const MAX_EVENT_BYTES: usize = 128;
const MAX_RECENT: usize = 100;
// Also bound churn from deleting/recreating profile IDs during one day.
const MAX_LOG_FILES: usize = 128 * RETENTION_DAYS as usize;
const MAX_DIRECTORY_ENTRIES: usize = 8192;
const MAX_DAY: u64 = 9_999_999_999;
const LOCK_TIMEOUT: Duration = Duration::from_secs(1);
const FILE_PREFIX: &str = "event-v1-";
const HEADER: &str = "trendproxy events v1\n";
const LOCK: &str = "events.lock";

#[cfg(unix)]
type Owner = u32;
#[cfg(windows)]
type Owner = &'static platform_fs::UserIdentity;

pub struct EventLog {
    dir: PathBuf,
    uid: Owner,
}

impl EventLog {
    /// The caller has already validated the state directory's ancestry.
    pub fn open(state: &Path) -> Result<Self> {
        Self::open_at(state, current_seconds()?)
    }

    /// A manager-defined static event, not an engine's stdout/stderr or fields
    /// interpolated from a profile. Full daily files reject new entries.
    pub fn append(&self, id: &str, event: &'static str) -> Result<()> {
        self.append_at(id, event, current_seconds()?)
    }

    /// At most 100 records from the last 30 UTC calendar days, oldest of those
    /// entries first. Each record is "<unix seconds> <event>".
    pub fn recent(&self, id: &str) -> Result<Vec<String>> {
        self.recent_at(id, current_seconds()?)
    }

    pub fn prune(&self) -> Result<()> {
        self.prune_at(current_seconds()?)
    }

    fn open_at(state: &Path, now: u64) -> Result<Self> {
        let day = utc_day(now)?;
        #[cfg(unix)]
        let (state, uid) = {
            let absolute =
                std::path::absolute(state).context("resolve state directory for logs")?;
            ensure!(
                !absolute.components().any(|c| c == Component::ParentDir),
                "event log state path cannot contain parent traversal"
            );
            // Remove dangling trailing separators before O_NOFOLLOW.
            let state: PathBuf = absolute.components().collect();
            // SAFETY: geteuid is a read-only POSIX query with no arguments.
            (state, unsafe { libc::geteuid() })
        };
        #[cfg(windows)]
        let (state, uid) = (
            platform_fs::trusted_directory(state, false)
                .context("verify Windows state directory")?,
            platform_fs::current_user()?,
        );
        let state_fd = private_dir(&state, uid)?;
        let dir = state.join("events");
        #[cfg(unix)]
        {
            let created = match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => true,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => false,
                Err(error) => return Err(error).context("create private event directory"),
            };
            private_dir(&dir, uid)?;
            if created {
                state_fd.sync_all().context("sync event directory entry")?;
            }
        }
        #[cfg(windows)]
        {
            platform_fs::create_private_dir(&dir)
                .context("create private Windows event directory")?;
            private_dir(&dir, uid)?;
            drop(state_fd);
        }

        let log = Self { dir, uid };
        let _lock = log.lock(true)?;
        log.prune_locked(day)?;
        Ok(log)
    }

    fn append_at(&self, id: &str, event: &'static str, now: u64) -> Result<()> {
        ensure!(valid_id(id), "invalid instance ID");
        ensure!(valid_event(event), "invalid static manager event");
        let day = utc_day(now)?;
        let _lock = self.lock(false)?;
        let path = self.dir.join(log_name(day, id));

        // Reuse existing daily files without scanning the whole directory on
        // each transition. New daily files prune and check the global quota.
        let (mut file, before, new) = match self.open_log(&path, true)? {
            Some(file) => {
                let old = read_log(&file, day)?;
                (file, old.len(), false)
            }
            None => {
                ensure!(
                    self.prune_locked(day)? < MAX_LOG_FILES,
                    "event log file quota reached"
                );
                #[cfg(unix)]
                let file = {
                    let file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&path)
                        .context("create daily event log")?;
                    if let Err(error) = file
                        .set_permissions(Permissions::from_mode(0o600))
                        .map_err(anyhow::Error::from)
                        .and_then(|()| check_private_file(&file, self.uid))
                    {
                        let _ = fs::remove_file(&path);
                        return Err(error).context("prepare private daily event log");
                    }
                    file
                };
                #[cfg(windows)]
                let file = platform_fs::create_private_file(&path)
                    .context("create private Windows daily event log")?;
                (file, 0, true)
            }
        };

        let prefix = if new { HEADER } else { "" };
        let record = format!("{prefix}{now} {event}\n");
        ensure!(
            before + record.len() <= MAX_LOG_BYTES,
            "daily event log size limit reached"
        );
        // On Windows use a regular read/write handle under the exclusive
        // lock. Append-only handles lack the write-data right for rollback.
        #[cfg(windows)]
        file.seek(SeekFrom::End(0))
            .context("seek to event log end")?;
        if let Err(error) = file.write_all(record.as_bytes()) {
            let cleanup = if new {
                #[cfg(unix)]
                {
                    fs::remove_file(&path).and_then(|()| {
                        private_dir(&self.dir, self.uid)
                            .map_err(std::io::Error::other)?
                            .sync_all()
                    })
                }
                #[cfg(windows)]
                {
                    drop(file);
                    fs::remove_file(&path)
                }
            } else {
                file.set_len(before as u64).and_then(|()| file.sync_all())
            };
            if cleanup.is_err() {
                bail!("append failed and event log rollback could not be confirmed");
            }
            return Err(error).context("append manager event");
        }
        file.sync_all()
            .context("event written, but log sync failed")?;
        #[cfg(unix)]
        if new {
            private_dir(&self.dir, self.uid)?
                .sync_all()
                .context("event written, but directory sync failed")?;
        }
        Ok(())
    }

    fn recent_at(&self, id: &str, now: u64) -> Result<Vec<String>> {
        ensure!(valid_id(id), "invalid instance ID");
        let day = utc_day(now)?;
        let _lock = self.lock(false)?;
        let mut records = Vec::with_capacity(MAX_RECENT);
        for date in (oldest_day(day)..=day).rev() {
            let path = self.dir.join(log_name(date, id));
            if let Some(file) = self.open_log(&path, false)? {
                let text = read_log(&file, date)?;
                let body = text.strip_prefix(HEADER).ok_or_else(invalid_log)?;
                records.extend(
                    body.split_terminator('\n')
                        .rev()
                        .take(MAX_RECENT - records.len())
                        .map(str::to_owned),
                );
                if records.len() == MAX_RECENT {
                    break;
                }
            }
        }
        records.reverse();
        Ok(records)
    }

    fn prune_at(&self, now: u64) -> Result<()> {
        let day = utc_day(now)?;
        let _lock = self.lock(false)?;
        self.prune_locked(day).map(|_| ())
    }

    fn prune_locked(&self, day: u64) -> Result<usize> {
        let mut retained = 0;
        let mut removed = false;
        let mut issue = None;
        for (index, entry) in fs::read_dir(&self.dir)
            .context("scan event directory")?
            .enumerate()
        {
            if index == MAX_DIRECTORY_ENTRIES {
                issue.get_or_insert_with(|| anyhow!("event directory scan limit reached"));
                break;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    issue.get_or_insert(anyhow::Error::from(error));
                    continue;
                }
            };
            let Some(date) = filename_day(&entry.file_name()) else {
                continue;
            };
            if date >= oldest_day(day) {
                retained += 1;
                continue;
            }

            match self.prune_one(&entry.path(), date) {
                Ok(deleted) => removed |= deleted,
                Err(error) => {
                    // An unsafe or malformed reserved filename is reported
                    // and preserved. Continue pruning other safe files.
                    issue.get_or_insert(error);
                }
            }
        }
        #[cfg(windows)]
        let _ = removed;
        #[cfg(unix)]
        if removed {
            private_dir(&self.dir, self.uid)?
                .sync_all()
                .context("sync event log deletions")?;
        }
        if let Some(issue) = issue {
            return Err(issue).context("some event files could not be safely pruned");
        }
        Ok(retained)
    }

    fn prune_one(&self, path: &Path, day: u64) -> Result<bool> {
        let Some(file) = self.open_log(path, false)? else {
            return Ok(false);
        };
        read_log(&file, day)?;
        #[cfg(unix)]
        {
            let original = file.metadata().context("inspect expired event log")?;
            let current = fs::symlink_metadata(path).context("verify expired event log path")?;
            ensure!(
                original.dev() == current.dev()
                    && original.ino() == current.ino()
                    && private_file_metadata(&current, self.uid),
                "expired event log changed; preserved it"
            );
        }
        #[cfg(windows)]
        platform_fs::same_private_file(path, &file)
            .context("expired event log changed; preserved it")?;
        fs::remove_file(path).context("remove expired event file")?;
        Ok(true)
    }

    fn open_log(&self, path: &Path, append: bool) -> Result<Option<File>> {
        #[cfg(unix)]
        let file = OpenOptions::new()
            .read(true)
            .append(append)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path);
        #[cfg(windows)]
        let file = platform_fs::open_private_file(path, append);
        match file {
            Ok(file) => {
                #[cfg(unix)]
                check_private_file(&file, self.uid)?;
                Ok(Some(file))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).context("open private daily event log"),
        }
    }

    fn lock(&self, create: bool) -> Result<File> {
        private_dir(
            self.dir.parent().context("missing event state directory")?,
            self.uid,
        )?;
        private_dir(&self.dir, self.uid)?;
        #[cfg(unix)]
        let file = {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(create)
                .truncate(false)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .mode(0o600)
                .open(self.dir.join(LOCK))
                .context("open private event lock")?;
            check_private_file(&file, self.uid)?;
            file
        };
        #[cfg(windows)]
        let file = platform_fs::open_private_lock(&self.dir.join(LOCK), create)
            .context("open private Windows event lock")?;
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) if started.elapsed() < LOCK_TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TryLockError::WouldBlock) => bail!("event log busy"),
                Err(TryLockError::Error(error)) => return Err(error).context("lock event log"),
            }
        }
    }
}

fn current_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn utc_day(seconds: u64) -> Result<u64> {
    let day = seconds / SECONDS_PER_DAY;
    ensure!(
        day <= MAX_DAY,
        "system clock outside supported event log range"
    );
    Ok(day)
}

fn oldest_day(today: u64) -> u64 {
    today.saturating_sub(RETENTION_DAYS - 1)
}

fn log_name(day: u64, id: &str) -> String {
    format!("{FILE_PREFIX}{day:010}-{id}.log")
}

fn filename_day(name: &std::ffi::OsStr) -> Option<u64> {
    let (date, id) = name
        .to_str()?
        .strip_prefix(FILE_PREFIX)?
        .strip_suffix(".log")?
        .split_once('-')?;
    if date.len() != 10 || !date.bytes().all(|b| b.is_ascii_digit()) || !valid_id(id) {
        return None;
    }
    date.parse().ok()
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && (id.as_bytes()[0].is_ascii_lowercase() || id.as_bytes()[0].is_ascii_digit())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn valid_event(event: &str) -> bool {
    !event.is_empty()
        && event.len() <= MAX_EVENT_BYTES
        && event == event.trim()
        && event.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b'.' | b',' | b':' | b';' | b'_' | b'-' | b'(' | b')'
                )
        })
}

#[cfg(unix)]
fn private_dir(path: &Path, uid: u32) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .context("open private event directory")?;
    let meta = file.metadata().context("inspect private event directory")?;
    ensure!(
        meta.uid() == uid && meta.mode() & 0o7777 == 0o700,
        "event directories must be owned by the current user and mode 0700"
    );
    Ok(file)
}

#[cfg(unix)]
fn private_file_metadata(meta: &fs::Metadata, uid: u32) -> bool {
    meta.is_file() && meta.uid() == uid && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600
}

#[cfg(unix)]
fn check_private_file(file: &File, uid: u32) -> Result<()> {
    ensure!(
        private_file_metadata(&file.metadata().context("inspect private event file")?, uid),
        "event files must be singly-linked, owned by the current user and mode 0600"
    );
    Ok(())
}

#[cfg(windows)]
fn private_dir(path: &Path, _uid: Owner) -> Result<File> {
    platform_fs::private_dir(path).context("verify private Windows event directory")
}

fn invalid_log() -> anyhow::Error {
    anyhow!("invalid event log format")
}

fn read_log(file: &File, day: u64) -> Result<String> {
    ensure!(
        file.metadata()?.len() <= MAX_LOG_BYTES as u64,
        "event log exceeds size limit"
    );
    let mut bytes = Vec::new();
    file.take(MAX_LOG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .context("read event file")?;
    ensure!(bytes.len() <= MAX_LOG_BYTES, "event log exceeds size limit");
    let text = String::from_utf8(bytes).map_err(|_| invalid_log())?;
    let body = text.strip_prefix(HEADER).ok_or_else(invalid_log)?;
    ensure!(text.ends_with('\n'), "event log has an incomplete record");
    for line in body.split_terminator('\n') {
        let (time, event) = line.split_once(' ').ok_or_else(invalid_log)?;
        ensure!(
            time.bytes().all(|b| b.is_ascii_digit())
                && time
                    .parse::<u64>()
                    .is_ok_and(|time| time / SECONDS_PER_DAY == day)
                && valid_event(event),
            "invalid event log record"
        );
    }
    Ok(text)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
    };

    const TODAY: u64 = 20_800;
    const NOW: u64 = TODAY * 86_400 + 42;

    fn private_state() -> tempfile::TempDir {
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
        state
    }

    #[test]
    fn per_instance_history_persists_with_private_files() {
        let state = private_state();
        let log = EventLog::open_at(state.path(), NOW).unwrap();
        log.append_at("alpha", "engine started", NOW).unwrap();
        log.append_at("beta", "other instance", NOW).unwrap();
        log.append_at("alpha", "engine ready (process only)", NOW + 1)
            .unwrap();

        let reopened = EventLog::open_at(state.path(), NOW + 2).unwrap();
        assert_eq!(
            reopened.recent_at("alpha", NOW + 2).unwrap(),
            [
                format!("{NOW} engine started"),
                format!("{} engine ready (process only)", NOW + 1),
            ]
        );
        assert_eq!(reopened.recent_at("beta", NOW).unwrap().len(), 1);
        assert!(reopened.recent_at("not-present", NOW).unwrap().is_empty());
        let dir = state.path().join("events");
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(dir.join(log_name(TODAY, "alpha")))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dir.join("events.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn expires_old_days_and_preserves_unrelated_files() {
        let state = private_state();
        let expired = (TODAY - 30) * 86_400 + 99;
        let kept = (TODAY - 29) * 86_400 + 99;
        let log = EventLog::open_at(state.path(), expired).unwrap();
        log.append_at("alpha", "about to expire", expired).unwrap();
        log.append_at("alpha", "oldest kept", kept).unwrap();
        let dir = state.path().join("events");
        let unrelated = dir.join("release-notes.txt");
        fs::write(&unrelated, b"unrelated").unwrap();
        let lookalike = dir.join(log_name(TODAY - 200, "does-not-have-log-header"));
        fs::write(&lookalike, b"not a managed event log").unwrap();
        fs::set_permissions(&lookalike, fs::Permissions::from_mode(0o600)).unwrap();

        assert!(log.prune_at(NOW).is_err());
        assert!(!dir.join(log_name(TODAY - 30, "alpha")).exists());
        assert_eq!(fs::read(&unrelated).unwrap(), b"unrelated");
        assert_eq!(fs::read(&lookalike).unwrap(), b"not a managed event log");
        fs::remove_file(&lookalike).unwrap();
        log.append_at("alpha", "today", NOW).unwrap();
        assert_eq!(
            log.recent_at("alpha", NOW).unwrap(),
            [format!("{kept} oldest kept"), format!("{NOW} today")]
        );
        log.prune_at(NOW + 86_400).unwrap();
        assert!(!dir.join(log_name(TODAY - 29, "alpha")).exists());
        assert_eq!(log.recent_at("alpha", NOW + 86_400).unwrap().len(), 1);
    }

    #[test]
    fn rejects_bad_ids_events_and_non_private_directory() {
        let state = private_state();
        let log = EventLog::open_at(state.path(), NOW).unwrap();
        assert!(log.append_at("../alpha", "started", NOW).is_err());
        assert!(log.append_at("Alpha", "started", NOW).is_err());
        assert!(log.append_at("alpha", "two\nrecords", NOW).is_err());
        assert!(log.append_at("alpha", "terminal \x1b[31m", NOW).is_err());
        assert!(log.append_at("alpha", "/tmp/not-an-event", NOW).is_err());
        assert!(log.append_at("alpha", "", NOW).is_err());
        assert!(log.recent_at("alpha", NOW).unwrap().is_empty());
        let dir = state.path().join("events");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(EventLog::open_at(state.path(), NOW).is_err());
        assert!(log.recent_at("alpha", NOW).is_err());
    }

    #[test]
    fn rejects_malformed_reserved_file_without_exposing_content() {
        let state = private_state();
        let log = EventLog::open_at(state.path(), NOW).unwrap();
        log.append_at("alpha", "engine started", NOW).unwrap();
        let path = state.path().join("events").join(log_name(TODAY, "alpha"));
        let malformed = b"NOT_A_LOG_SENSITIVE_MARKER";
        fs::write(&path, malformed).unwrap();
        let error = log.recent_at("alpha", NOW).unwrap_err();
        assert!(!format!("{error:#}").contains("SENSITIVE_MARKER"));
        assert!(log.append_at("alpha", "engine started", NOW).is_err());
        assert_eq!(fs::read(&path).unwrap(), malformed);
    }

    #[test]
    fn refuses_log_symlinks_and_hardlinks_without_modifying_the_target() {
        let state = private_state();
        let log = EventLog::open_at(state.path(), NOW).unwrap();
        log.append_at("alpha", "engine started", NOW).unwrap();
        let dir = state.path().join("events");
        let alpha = dir.join(log_name(TODAY, "alpha"));
        let beta = dir.join(log_name(TODAY, "beta"));
        let original = fs::read(&alpha).unwrap();
        symlink(&alpha, &beta).unwrap();
        assert!(log.recent_at("beta", NOW).is_err());
        assert!(log.append_at("beta", "other event", NOW).is_err());
        assert_eq!(fs::read(&alpha).unwrap(), original);
        fs::remove_file(&beta).unwrap();
        fs::hard_link(&alpha, &beta).unwrap();
        assert!(log.recent_at("alpha", NOW).is_err());
        assert!(log.append_at("alpha", "engine exited", NOW).is_err());
        assert_eq!(fs::read(&alpha).unwrap(), original);
    }

    #[test]
    fn refuses_fifo_without_waiting_for_another_process() {
        let state = private_state();
        let log = EventLog::open_at(state.path(), NOW).unwrap();
        let path = state.path().join("events").join(log_name(TODAY, "alpha"));
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: path is a live NUL-terminated pathname in the test tempdir.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        assert!(log.recent_at("alpha", NOW).is_err());
        assert!(log.append_at("alpha", "engine stopped", NOW).is_err());
    }

    #[test]
    fn limits_daily_storage_and_recent_records() {
        let state = private_state();
        let log = EventLog::open_at(state.path(), NOW).unwrap();
        for n in 0..(MAX_RECENT as u64 + 5) {
            log.append_at("alpha", "started", NOW + n).unwrap();
        }
        let recent = log.recent_at("alpha", NOW + 200).unwrap();
        assert_eq!(recent.len(), MAX_RECENT);
        assert_eq!(recent.first().unwrap(), &format!("{} started", NOW + 5));
        let long = concat!(
            "This is a static redacted manager status used in one synthetic test. ",
            "The event log stores no engine output or provider details."
        );
        assert!(
            (0..=MAX_LOG_BYTES / long.len()).any(|_| log.append_at("beta", long, NOW).is_err())
        );
        let path = state.path().join("events").join(log_name(TODAY, "beta"));
        let before = fs::read(&path).unwrap();
        assert!(!before.is_empty());
        assert!(before.len() <= MAX_LOG_BYTES);
        assert!(log.append_at("beta", long, NOW).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn caps_new_files_even_when_profile_ids_keep_changing() {
        let state = private_state();
        let log = EventLog::open_at(state.path(), NOW).unwrap();
        let dir = state.path().join("events");
        for n in 0..MAX_LOG_FILES {
            fs::write(dir.join(log_name(TODAY, &format!("fixture-{n}"))), HEADER).unwrap();
        }
        let error = log
            .append_at("new-profile", "engine started", NOW)
            .unwrap_err();
        assert!(error.to_string().contains("file quota"));
        assert!(!dir.join(log_name(TODAY, "new-profile")).exists());
    }
}

/// A bounded, nonblocking event channel. Lifecycle operations never wait for
/// the disk; dropped/failed writes are reported instead of inventing history.
#[derive(Clone)]
pub struct EventSink {
    tx: tokio::sync::mpsc::Sender<LogCommand>,
    log: std::sync::Arc<EventLog>,
    failed: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
enum LogCommand {
    Record(String, &'static str),
    Flush(tokio::sync::oneshot::Sender<()>),
}
impl EventSink {
    pub fn start(log: EventLog, daemon_lock: std::sync::Arc<File>) -> Self {
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };
        let log = Arc::new(log);
        let failed = Arc::new(AtomicU64::new(0));
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let disk = Arc::clone(&log);
        let failures = Arc::clone(&failed);
        tokio::spawn(async move {
            let mut prune = tokio::time::interval(Duration::from_secs(86_400));
            prune.tick().await; // EventLog::open already pruned.
            loop {
                tokio::select! {
                    command=rx.recv()=>match command {
                        Some(LogCommand::Record(id,event))=>{
                            let disk=Arc::clone(&disk);
                            // A timed-out flush or runtime shutdown may leave
                            // blocking disk work in flight. Keep ownership
                            // until that work finishes, not only until Flush.
                            let lock=Arc::clone(&daemon_lock);
                            if !tokio::task::spawn_blocking(move||{
                                let _lock=lock;
                                disk.append(&id,event)
                            }).await.is_ok_and(|result|result.is_ok()){
                                failures.fetch_add(1,Ordering::Relaxed);
                            }
                        }
                        Some(LogCommand::Flush(done))=>{let _=done.send(());}
                        None=>break,
                    },
                    _=prune.tick()=>{
                        let disk=Arc::clone(&disk);
                        let lock=Arc::clone(&daemon_lock);
                        if !tokio::task::spawn_blocking(move||{
                            let _lock=lock;
                            disk.prune()
                        }).await.is_ok_and(|result|result.is_ok()){
                            failures.fetch_add(1,Ordering::Relaxed);
                        }
                    }
                }
            }
        });
        Self { tx, log, failed }
    }
    pub fn record(&self, id: &str, event: &'static str) {
        if self
            .tx
            .try_send(LogCommand::Record(id.to_owned(), event))
            .is_err()
        {
            self.failed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    pub fn failed_writes(&self) -> u64 {
        self.failed.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub async fn recent(&self, id: String) -> Result<Vec<String>> {
        let log = std::sync::Arc::clone(&self.log);
        tokio::task::spawn_blocking(move || log.recent(&id))
            .await
            .context("event read interrupted")?
    }
    pub async fn flush(&self) {
        let (done, wait) = tokio::sync::oneshot::channel();
        if !tokio::time::timeout(Duration::from_secs(5), async {
            self.tx.send(LogCommand::Flush(done)).await.ok()?;
            wait.await.ok()
        })
        .await
        .is_ok_and(|result| result.is_some())
        {
            self.failed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod sink_tests {
    use super::*;
    #[tokio::test]
    async fn writer_flushes_bounded_sanitized_history() {
        let tmp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let state = {
            fs::set_permissions(tmp.path(), Permissions::from_mode(0o700)).unwrap();
            tmp.path().to_owned()
        };
        #[cfg(windows)]
        let state = platform_fs::trusted_directory(&tmp.path().join("state"), true).unwrap();
        let lock = std::sync::Arc::new(tempfile::tempfile().unwrap());
        let writer_lease = std::sync::Arc::downgrade(&lock);
        let sink = EventSink::start(EventLog::open(&state).unwrap(), lock);
        sink.record("alpha", "engine ready");
        sink.flush().await;
        assert!(sink.recent("alpha".into()).await.unwrap()[0].ends_with("engine ready"));
        assert_eq!(sink.failed_writes(), 0);
        assert!(writer_lease.upgrade().is_some());
        drop(sink);
        tokio::time::timeout(Duration::from_secs(3), async {
            while writer_lease.upgrade().is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("closed writer still retains daemon ownership");
    }
}
