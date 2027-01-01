use crate::engine::{Engine, Health, TunnelStatus};
use crate::group_policy::GroupPolicy;
use crate::registry::providers::{ProviderLabel, ProviderStore};
#[path = "group_runtime.rs"]
mod group_runtime;
use crate::event_log::{EventLog, EventSink};
use crate::probe::{Probe, ProbeResult};
use crate::registry::{
    AutoRestart, EndpointPinError, EndpointPins, Instance, PreviewTicket, Registry,
};
#[cfg(windows)]
use crate::windows_runtime::{LocalListener, acquire_daemon_lock};
use anyhow::{Context, Result, anyhow, bail, ensure};
use group_runtime::{GROUP_SESSIONS, GroupHub, RelayGate, SharedGate};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::File,
    future::Future,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as ShortMutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[cfg(unix)]
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Child,
    sync::{Mutex, Semaphore, watch},
    task::JoinSet,
    time::timeout,
};

#[cfg(all(test, unix))]
static FIXTURE_PORTS: Mutex<()> = Mutex::const_new(());

const MAX_FRAME: u64 = 1024 * 1024;
const IPC_TIMEOUT: Duration = Duration::from_secs(180);
// Stop admitting new lifecycle work before the caller gives up. Already
// committed operations finish, rather than dropping children or disk writes.
const ADMISSION_WINDOW: Duration = Duration::from_secs(145);
const CHILD_STOP: Duration = Duration::from_secs(5);
const UNCONFIRMED_SHUTDOWN: &str = "shutdown-unconfirmed";
const MAX_LOGS: usize = 100;
const MAX_INSTANCES: usize = 128;
const IPC_CLIENTS: usize = 32;
const BULK_WORKERS: usize = 8;
const START_LIMIT: usize = 4;
const REAP_INTERVAL: Duration = Duration::from_millis(500);
const HEALTH_INTERVAL: Duration = Duration::from_secs(30);
const METRIC_INTERVAL: Duration = Duration::from_secs(3);
const HOST_LINK_INTERVAL: Duration = Duration::from_secs(5);
const MIN_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
const RECOVERY_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_RECOVERIES: usize = 5;
const STABLE_PROCESS: Duration = Duration::from_secs(5 * 60);

fn proxy_urls(socks_port: u16, http_port: u16) -> (String, String) {
    (
        format!("socks5h://127.0.0.1:{socks_port}"),
        format!("http://127.0.0.1:{http_port}"),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Selector {
    Id(String),
    Ids(Vec<String>),
    Group(String),
    All,
}
#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    Ping,
    Shutdown,
    List,
    SetupStatus,
    SetupDismiss,
    ProviderList,
    ProviderLabel {
        ids: Vec<String>,
        provider: ProviderLabel,
    },
    PreviewProviderImport {
        path: PathBuf,
        group: String,
        provider: ProviderLabel,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        endpoint_ips: Vec<String>,
    },
    ImportProviderConfirmed {
        path: PathBuf,
        group: String,
        provider: ProviderLabel,
        token: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        endpoint_ips: Vec<String>,
    },
    UpstreamImport {
        path: PathBuf,
    },
    UpstreamSetRunning {
        id: String,
        running: bool,
    },
    GroupList,
    GroupSet {
        policy: GroupPolicy,
        socks_port: u16,
        http_port: u16,
    },
    GroupRollback {
        group: String,
    },
    GroupRemove {
        group: String,
    },
    Import {
        path: PathBuf,
        group: String,
    },
    PreviewImport {
        path: PathBuf,
        group: String,
    },
    ImportConfirmed {
        path: PathBuf,
        group: String,
        token: u64,
    },
    Edit {
        id: String,
        name: Option<String>,
        group: Option<String>,
        country: Option<String>,
        tags: Option<Vec<String>>,
    },
    Delete {
        id: String,
    },
    Start(Selector),
    Stop(Selector),
    Restart(Selector),
    Test(Selector),
    Logs(Selector),
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    pub data: Value,
}
impl Reply {
    fn success(data: Value) -> Self {
        Self { ok: true, data }
    }
    fn error(message: &str) -> Self {
        Self {
            ok: false,
            data: json!({"error":message}),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Action {
    Start,
    Stop,
    Restart,
    Restore,
    Test,
    Logs,
}

/// Carrier/operstate is local host link evidence only; an Up link
/// does not establish a route, DNS reachability, or Internet access.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum HostLink {
    Up,
    Down,
    #[default]
    Unknown,
}
impl HostLink {
    fn label(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Unknown => "unknown",
        }
    }
}

#[cfg(target_os = "linux")]
fn classify_link(carrier: Option<&str>, operstate: Option<&str>) -> HostLink {
    match (carrier, operstate) {
        (Some("1"), Some("up")) => HostLink::Up,
        // sysfs files may change between reads. Contradictory values
        // warrant Unknown, not a confident host-offline classification.
        (Some("0"), Some("up")) | (Some("1"), Some("down" | "lowerlayerdown" | "notpresent")) => {
            HostLink::Unknown
        }
        (Some("0"), _) | (_, Some("down" | "lowerlayerdown" | "notpresent")) => HostLink::Down,
        _ => HostLink::Unknown,
    }
}

#[cfg(target_os = "linux")]
fn host_link() -> HostLink {
    fn sysfs_text(path: PathBuf) -> Option<String> {
        let mut text = String::new();
        File::open(path)
            .ok()?
            .take(32)
            .read_to_string(&mut text)
            .ok()?;
        Some(text)
    }
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return HostLink::Unknown;
    };
    let mut any_down = false;
    let mut uncertain = false;
    for (count, entry) in entries.enumerate() {
        if count >= 256 {
            return HostLink::Unknown;
        }
        let Ok(entry) = entry else {
            uncertain = true;
            continue;
        };
        if entry.file_name() == "lo" {
            continue;
        }
        let path = entry.path();
        let carrier = sysfs_text(path.join("carrier"));
        let state = sysfs_text(path.join("operstate"));
        match classify_link(
            carrier.as_deref().map(str::trim),
            state.as_deref().map(str::trim),
        ) {
            HostLink::Up => return HostLink::Up,
            HostLink::Down => any_down = true,
            HostLink::Unknown => uncertain = true,
        }
    }
    if any_down && !uncertain {
        HostLink::Down
    } else {
        HostLink::Unknown
    }
}

#[cfg(windows)]
fn host_link() -> HostLink {
    use windows_sys::Win32::NetworkManagement::{
        IpHelper::{
            FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2, MIB_IF_TABLE2,
        },
        Ndis::{
            IfOperStatusDown, IfOperStatusLowerLayerDown, IfOperStatusNotPresent, IfOperStatusUp,
            MediaConnectStateConnected, MediaConnectStateDisconnected,
        },
    };
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: documented system-allocated read-only interface snapshot.
    if unsafe { GetIfTable2(&mut table) } != 0 || table.is_null() {
        return HostLink::Unknown;
    }
    struct Table(*mut MIB_IF_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
    let owned = Table(table);
    let count = unsafe { (*owned.0).NumEntries } as usize;
    if count == 0 || count > 256 {
        return HostLink::Unknown;
    }
    // SAFETY: GetIfTable2 allocated the flexible row array for NumEntries.
    let rows: &[MIB_IF_ROW2] =
        unsafe { std::slice::from_raw_parts(std::ptr::addr_of!((*owned.0).Table).cast(), count) };
    let mut down = false;
    let mut uncertain = false;
    for row in rows {
        if row.Type == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let oper_up = row.OperStatus == IfOperStatusUp;
        let oper_down = [
            IfOperStatusDown,
            IfOperStatusLowerLayerDown,
            IfOperStatusNotPresent,
        ]
        .contains(&row.OperStatus);
        let connected = row.MediaConnectState == MediaConnectStateConnected;
        let disconnected = row.MediaConnectState == MediaConnectStateDisconnected;
        if oper_up && connected {
            return HostLink::Up;
        }
        if (oper_up && disconnected) || (oper_down && connected) {
            uncertain = true;
        } else if oper_down || disconnected {
            down = true;
        } else {
            uncertain = true;
        }
    }
    if down && !uncertain {
        HostLink::Down
    } else {
        HostLink::Unknown
    }
}
#[cfg(not(any(target_os = "linux", windows)))]
fn host_link() -> HostLink {
    HostLink::Unknown
}

#[derive(Default)]
struct Recovery {
    failures: u32,
    due: Option<Instant>,
    // Monotonic times only; wall-clock changes must not defeat the cap.
    attempts: VecDeque<Instant>,
    total: u64,
    limited: bool,
    tunnel_only: bool,
}
impl Recovery {
    fn failure(&mut self, now: Instant, jitter: u64) {
        if self.due.is_some() {
            return;
        }
        let base = 5u64.saturating_mul(1 << self.failures.min(6));
        // Add up to 20% stable per-profile jitter (no new dependency).
        let delay = Duration::from_secs(base) + Duration::from_millis(jitter % (base * 200 + 1));
        self.failures = self.failures.saturating_add(1);
        self.due = Some(now + delay.clamp(MIN_BACKOFF, MAX_BACKOFF));
    }
    fn ready(&mut self, now: Instant) -> bool {
        if !self.due.is_some_and(|deadline| now >= deadline) {
            return false;
        }
        while self
            .attempts
            .front()
            .is_some_and(|attempt| now.duration_since(*attempt) >= RECOVERY_WINDOW)
        {
            self.attempts.pop_front();
        }
        if self.attempts.len() >= MAX_RECOVERIES {
            self.due = self
                .attempts
                .front()
                .map(|attempt| *attempt + RECOVERY_WINDOW);
            self.limited = true;
            return false;
        }
        true
    }
    fn begin(&mut self, now: Instant) {
        self.attempts.push_back(now);
        self.total = self.total.saturating_add(1);
        self.due = None;
        self.limited = false;
    }
    fn cancel(&mut self) {
        self.due = None;
        self.limited = false;
        self.tunnel_only = false;
    }
    fn reset(&mut self) {
        self.cancel();
        self.failures = 0;
        // Do not reset the rolling attempt budget on a manual start or stop.
    }
}

#[derive(Clone, Default)]
struct View {
    process: Option<&'static str>,
    health: Option<Health>,
    last_health: Option<Instant>,
    rss_bytes: Option<u64>,
    cpu_percent: Option<f64>,
    restarts: u64,
    recovery: Option<&'static str>,
    egress: Option<ProbeResult>,
    egress_failed: bool,
    last_egress: Option<Instant>,
    host_link: HostLink,
    traffic_rate: Option<(u64, u64)>,
}

#[derive(Clone, Copy)]
struct ProcSample {
    at: Instant,
    start_ticks: u64,
    cpu_ticks: u64,
    rss_bytes: u64,
}

// Only call this on a handle whose child has not been reaped. Linux cannot
// reuse that PID while we own the unreaped child. No PID is stored on disk.
#[cfg(target_os = "linux")]
fn proc_sample(pid: u32, now: Instant) -> Option<ProcSample> {
    let mut stat = String::new();
    File::open(format!("/proc/{pid}/stat"))
        .ok()?
        .take(4096)
        .read_to_string(&mut stat)
        .ok()?;
    parse_proc_stat(&stat, now, sysconf(libc::_SC_PAGESIZE)?)
}

#[cfg(target_os = "linux")]
fn parse_proc_stat(stat: &str, now: Instant, page_size: u64) -> Option<ProcSample> {
    // The comm field can contain spaces or ')'. Field 3 starts after the
    // final ')' in this kernel record; indices below are relative to field 3.
    let (_, values) = stat.rsplit_once(") ")?;
    let mut fields = values.split_whitespace();
    let user: u64 = fields.nth(11)?.parse().ok()?;
    let system: u64 = fields.next()?.parse().ok()?;
    let start_ticks = fields.nth(6)?.parse().ok()?;
    let rss_pages: u64 = fields.nth(1)?.parse().ok()?;
    Some(ProcSample {
        at: now,
        start_ticks,
        cpu_ticks: user.checked_add(system)?,
        rss_bytes: rss_pages.checked_mul(page_size)?,
    })
}
#[cfg(windows)]
fn proc_sample(pid: u32, now: Instant) -> Option<ProcSample> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME},
        System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{
                GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
            },
        },
    };
    let handle =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut created: FILETIME = unsafe { std::mem::zeroed() };
    let mut exited = created;
    let mut kernel = created;
    let mut user = created;
    let mut memory: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    memory.cb = std::mem::size_of_val(&memory) as u32;
    let times =
        unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) };
    let cb = memory.cb;
    let mem = unsafe { K32GetProcessMemoryInfo(handle, &mut memory, cb) };
    unsafe { CloseHandle(handle) };
    if times == 0 || mem == 0 {
        return None;
    }
    let ticks = |t: FILETIME| u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime);
    Some(ProcSample {
        at: now,
        start_ticks: ticks(created),
        cpu_ticks: ticks(user).checked_add(ticks(kernel))?,
        rss_bytes: u64::try_from(memory.WorkingSetSize).ok()?,
    })
}
#[cfg(not(any(target_os = "linux", windows)))]
fn proc_sample(_pid: u32, _now: Instant) -> Option<ProcSample> {
    None
}

#[cfg(target_os = "linux")]
fn sysconf(name: libc::c_int) -> Option<u64> {
    // SAFETY: sysconf with a constant name has no pointers or side effects.
    u64::try_from(unsafe { libc::sysconf(name) })
        .ok()
        .filter(|&v| v > 0)
}

fn cpu_percent(previous: ProcSample, current: ProcSample) -> Option<f64> {
    if previous.start_ticks != current.start_ticks {
        return None;
    }
    let elapsed = current
        .at
        .checked_duration_since(previous.at)?
        .as_secs_f64();
    if elapsed == 0.0 {
        return None;
    }
    let ticks = current.cpu_ticks.checked_sub(previous.cpu_ticks)?;
    #[cfg(target_os = "linux")]
    let ticks_per_second = sysconf(libc::_SC_CLK_TCK)?;
    #[cfg(windows)]
    let ticks_per_second = 10_000_000u64;
    // Percentage of one logical core (a multithreaded process may exceed 100).
    Some(100.0 * ticks as f64 / ticks_per_second as f64 / elapsed)
}

#[derive(Default)]
struct Runtime {
    // Also holds a provisional child whose readiness or cleanup is unconfirmed.
    child: Option<Child>,
    observed_alive: bool,
    info_port: Option<u16>,
    socks_port: Option<u16>,
    egress: Option<ProbeResult>,
    egress_failed: bool,
    last_egress: Option<Instant>,
    // In-memory permission to attempt recovery. Before each launch we also
    // re-read the authoritative desired state from the registry.
    recover: bool,
    recovery: Recovery,
    healthy_since: Option<Instant>,
    local_failures: u32,
    tunnel_failures: u32,
    host_link: HostLink,
    health: Option<Health>,
    last_health: Option<Instant>,
    last_health_poll: Option<Instant>,
    traffic_rate: Option<(u64, u64)>,
    proc_sample: Option<ProcSample>,
    cpu_percent: Option<f64>,
    last_metrics: Option<Instant>,
}
impl Runtime {
    fn clear_observations(&mut self) {
        self.observed_alive = false;
        self.info_port = None;
        self.socks_port = None;
        self.egress = None;
        self.egress_failed = false;
        self.last_egress = None;
        self.healthy_since = None;
        self.health = None;
        self.local_failures = 0;
        self.tunnel_failures = 0;
        self.last_health = None;
        self.last_health_poll = None;
        self.traffic_rate = None;
        self.proc_sample = None;
        self.cpu_percent = None;
        self.last_metrics = None;
    }
    fn process(&self) -> &'static str {
        match (self.child.is_some(), self.observed_alive) {
            (false, _) => "stopped",
            (true, true) => "running",
            (true, false) => "unknown",
        }
    }
    fn refresh_metrics(&mut self, now: Instant) {
        self.last_metrics = Some(now);
        if !self.observed_alive {
            self.proc_sample = None;
            self.cpu_percent = None;
            return;
        }
        let sample = self
            .child
            .as_ref()
            .and_then(Child::id)
            .and_then(|pid| proc_sample(pid, now));
        self.cpu_percent = self
            .proc_sample
            .zip(sample)
            .and_then(|(prev, next)| cpu_percent(prev, next));
        self.proc_sample = sample;
    }
    fn launch_failed(&mut self, now: Instant, id: &str) {
        if self.recover {
            self.recovery
                .failure(now, jitter_seed(id, self.recovery.failures));
            // Process exit or a broken local listener remains actionable
            // even on hosts whose link state is not observable.
            self.recovery.tunnel_only = false;
        }
    }
    fn set_host_link(&mut self, state: HostLink) {
        if state != HostLink::Up {
            self.tunnel_failures = 0;
            if self.recovery.tunnel_only {
                // Require three fresh scheduled Down observations after
                // link loss; one stale result must not trigger a restart.
                self.recovery.cancel();
            }
        }
        self.host_link = state;
    }
    fn recovery_allowed(&self) -> bool {
        self.host_link != HostLink::Down
            && (!self.recovery.tunnel_only || self.host_link == HostLink::Up)
    }
    fn observe_health(
        &mut self,
        health: Option<Health>,
        scheduled: bool,
        now: Instant,
        id: &str,
    ) -> Option<&'static str> {
        self.traffic_rate = self
            .last_health
            .and_then(|at| now.checked_duration_since(at))
            .and_then(|elapsed| rate_between(self.health.as_ref(), health.as_ref(), elapsed));
        self.last_health = Some(now);
        self.health = health;
        match self.health.as_ref().map(|h| h.status) {
            Some(status) => {
                self.local_failures = 0;
                if status == TunnelStatus::Up {
                    self.tunnel_failures = 0;
                    self.recovery.cancel();
                    if self
                        .healthy_since
                        .is_some_and(|at| now.duration_since(at) >= STABLE_PROCESS)
                    {
                        self.recovery.reset();
                    }
                } else {
                    if !self.recovery.tunnel_only {
                        self.recovery.cancel();
                    }
                    // Interface carrier is a conservative prerequisite for
                    // recovering a down tunnel, never proof of Internet.
                    if scheduled && self.host_link == HostLink::Up {
                        self.tunnel_failures = self.tunnel_failures.saturating_add(1);
                        if self.tunnel_failures == 3 && self.recover {
                            self.recovery
                                .failure(now, jitter_seed(id, self.recovery.failures));
                            self.recovery.tunnel_only = true;
                            return Some(
                                "three tunnel-down polls with host link up; recovery scheduled",
                            );
                        }
                    }
                }
            }
            None if scheduled => {
                // Test clicks cannot accelerate automatic restart. Count
                // only scheduled local-listener failures, not unknown host.
                self.tunnel_failures = 0;
                self.local_failures = self.local_failures.saturating_add(1);
                self.healthy_since = Some(now);
                if self.local_failures == 3 && self.recover {
                    self.launch_failed(now, id);
                    return Some("three local health failures; recovery scheduled");
                }
            }
            None => {}
        }
        None
    }
}

fn rate_between(
    old: Option<&Health>,
    new: Option<&Health>,
    elapsed: Duration,
) -> Option<(u64, u64)> {
    if elapsed < Duration::from_secs(1) {
        return None;
    }
    let old = old?.traffic.as_ref()?;
    let new = new?.traffic.as_ref()?;
    let per_second = |a: u64, b: u64| {
        let delta = b.checked_sub(a)?;
        u64::try_from(u128::from(delta) * 1_000_000_000u128 / elapsed.as_nanos()).ok()
    };
    Some((
        per_second(old.rx_bytes, new.rx_bytes)?,
        per_second(old.tx_bytes, new.tx_bytes)?,
    ))
}
fn jitter_seed(id: &str, attempt: u32) -> u64 {
    id.bytes().fold(u64::from(attempt) + 1, |n, byte| {
        n.wrapping_mul(16_777_619).wrapping_add(u64::from(byte))
    })
}

struct Slot {
    // The lifecycle lock owns the Child handle. An independent intent lock
    // orders fsyncs with Stop; Start never waits for it without a stop token.
    intent: Mutex<()>,
    runtime: Arc<Mutex<Runtime>>,
    stop_fence: watch::Sender<u64>,
    relay_gate: ShortMutex<RelayGate>,
    retired: AtomicBool,
    // Small snapshots are copied without awaiting engine work.
    view: ShortMutex<View>,
    logs: ShortMutex<VecDeque<&'static str>>,
    id: String,
    event_sink: Option<EventSink>,
}
impl Slot {
    fn new(id: String, event_sink: Option<EventSink>) -> Self {
        Self {
            intent: Mutex::new(()),
            runtime: Arc::new(Mutex::new(Runtime::default())),
            stop_fence: watch::channel(0).0,
            relay_gate: ShortMutex::default(),
            retired: AtomicBool::new(false),
            view: ShortMutex::default(),
            logs: ShortMutex::default(),
            id,
            event_sink,
        }
    }
    fn publish(&self, runtime: &Runtime, phase: Option<&'static str>) {
        {
            let mut gate = short_lock(&self.relay_gate);
            let owned = gate.process_alive();
            gate.observe(
                runtime.last_egress,
                owned
                    && phase.is_none()
                    && runtime.observed_alive
                    && runtime.recover
                    && runtime
                        .health
                        .as_ref()
                        .is_some_and(|h| h.status == TunnelStatus::Up)
                    && runtime.egress.is_some()
                    && !runtime.egress_failed
                    && runtime.host_link != HostLink::Down,
            );
        }
        *short_lock(&self.view) = View {
            process: Some(phase.unwrap_or_else(|| runtime.process())),
            health: runtime.health.clone(),
            last_health: runtime.last_health,
            rss_bytes: runtime.proc_sample.map(|sample| sample.rss_bytes),
            cpu_percent: runtime.cpu_percent,
            restarts: runtime.recovery.total,
            egress: runtime.egress.clone(),
            egress_failed: runtime.egress_failed,
            last_egress: runtime.last_egress,
            recovery: if runtime.recover
                && runtime.host_link == HostLink::Down
                && (runtime.recovery.due.is_some()
                    || runtime
                        .health
                        .as_ref()
                        .is_some_and(|health| health.status == TunnelStatus::Down))
            {
                Some("waiting_host_link")
            } else {
                runtime.recovery.due.map(|_| {
                    if runtime.recovery.limited {
                        "rate_limited"
                    } else {
                        "scheduled"
                    }
                })
            },
            host_link: runtime.host_link,
            traffic_rate: runtime.traffic_rate,
        };
    }
    fn log(&self, msg: &'static str) {
        if let Some(sink) = &self.event_sink {
            sink.record(&self.id, msg);
        }
        let mut events = short_lock(&self.logs);
        if events.len() == MAX_LOGS {
            events.pop_front();
        }
        events.push_back(msg);
    }
    fn reap(&self, state: &mut Runtime, id: &str, now: Instant) {
        if let Some(child) = &mut state.child {
            match child.try_wait() {
                Ok(Some(_)) => {
                    state.child = None;
                    state.clear_observations();
                    state.launch_failed(now, id);
                    self.log("engine exited");
                    self.publish(state, None);
                }
                // A retained pre-readiness process is owned but cannot be
                // reported ready just because its process handle is alive.
                Ok(None) => state.observed_alive = state.info_port.is_some(),
                Err(_) => {
                    // Retain ownership on an ambiguous reap; never launch a
                    // duplicate just because the process check failed.
                    state.observed_alive = false;
                    state.health = None;
                    state.traffic_rate = None;
                    state.egress = None;
                    state.egress_failed = false;
                    state.proc_sample = None;
                    state.cpu_percent = None;
                    self.publish(state, None);
                }
            }
        }
    }
}

fn short_lock<T>(lock: &ShortMutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poison| poison.into_inner())
}

#[derive(Default)]
struct Admissions {
    last: u64,
    active: BTreeSet<u64>,
}

struct Ticket {
    sequence: u64,
    book: Arc<ShortMutex<Admissions>>,
}
impl Drop for Ticket {
    fn drop(&mut self) {
        short_lock(&self.book).active.remove(&self.sequence);
    }
}

struct Cancel {
    shutdown: watch::Receiver<bool>,
    stop_fence: watch::Receiver<u64>,
    admitted: u64,
    fired: bool,
}
impl Cancel {
    fn requested(&self) -> bool {
        self.fired || *self.shutdown.borrow() || *self.stop_fence.borrow() >= self.admitted
    }
    async fn wait<F: Future>(&mut self, work: F) -> Result<F::Output> {
        ensure!(!self.requested(), "operation cancelled");
        let crossed = async {
            while *self.stop_fence.borrow_and_update() < self.admitted {
                if self.stop_fence.changed().await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            biased;
            _ = self.shutdown.changed() => { self.fired = true; bail!("daemon shutting down"); }
            _ = crossed => { self.fired = true; bail!("stop superseded operation"); }
            result = work => Ok(result),
        }
    }
}

struct PendingPreview {
    token: u64,
    created: Instant,
    path: PathBuf,
    group: String,
    ticket: PreviewTicket,
    provider: Option<ProviderLabel>,
}
pub struct Manager {
    registry: Arc<Registry>,
    engine: Engine,
    slots: ShortMutex<BTreeMap<String, Arc<Slot>>>,
    starts: Arc<Semaphore>,
    shutdown_signal: watch::Sender<bool>,
    admissions: Arc<ShortMutex<Admissions>>,
    preview: Mutex<Option<PendingPreview>>,
    event_sink: Option<EventSink>,
    egress_probe: Option<Probe>,
    groups: Mutex<GroupHub>,
    group_enabled: AtomicBool,
    group_probe_ids: ShortMutex<BTreeSet<String>>,
    egress_slots: Semaphore,
    custom_enabled: AtomicBool,
    group_sessions: Arc<Semaphore>,
    custom_probes: Arc<Semaphore>,
    custom_gates: ShortMutex<BTreeMap<String, SharedGate>>,
}
impl Manager {
    pub fn new(registry: Registry, engine: Engine) -> Self {
        Self {
            registry: Arc::new(registry),
            engine,
            slots: ShortMutex::default(),
            starts: Arc::new(Semaphore::new(START_LIMIT)),
            shutdown_signal: watch::channel(false).0,
            admissions: Arc::default(),
            preview: Mutex::new(None),
            event_sink: None,
            egress_probe: None,
            groups: Mutex::default(),
            group_enabled: AtomicBool::new(false),
            group_probe_ids: ShortMutex::default(),
            egress_slots: Semaphore::new(8),
            custom_enabled: AtomicBool::new(false),
            group_sessions: Arc::new(Semaphore::new(GROUP_SESSIONS)),
            custom_probes: Arc::new(Semaphore::new(8)),
            custom_gates: ShortMutex::default(),
        }
    }
    async fn store<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Registry) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let registry = Arc::clone(&self.registry);
        tokio::task::spawn_blocking(move || f(&registry))
            .await
            .context("registry task did not complete")?
    }
    fn slot(&self, id: &str) -> Arc<Slot> {
        Arc::clone(
            short_lock(&self.slots)
                .entry(id.to_owned())
                .or_insert_with(|| Arc::new(Slot::new(id.to_owned(), self.event_sink.clone()))),
        )
    }
    fn tracked(&self, id: &str) -> Option<Arc<Slot>> {
        short_lock(&self.slots).get(id).cloned()
    }
    fn admit(&self) -> Result<Ticket> {
        let mut records = short_lock(&self.admissions);
        let sequence = records
            .last
            .checked_add(1)
            .context("request sequence exhausted")?;
        records.last = sequence;
        records.active.insert(sequence);
        Ok(Ticket {
            sequence,
            book: Arc::clone(&self.admissions),
        })
    }
    fn cancel(&self, slot: &Slot, admitted: u64) -> Cancel {
        Cancel {
            shutdown: self.shutdown_signal.subscribe(),
            stop_fence: slot.stop_fence.subscribe(),
            admitted,
            fired: false,
        }
    }
    fn fence_pending(&self, slot: &Slot) {
        // All requests already admitted must see this Stop/Delete, even if
        // they are still waiting for registry lookup and have no Slot yet.
        let records = short_lock(&self.admissions);
        slot.stop_fence.send_replace(records.last);
    }
    fn collect_retired_slots(&self) {
        // Keep the tombstone until no older request can resume against this
        // ID after a delete/reimport. Jobs holding Arc<Slot> also pin it.
        let records = short_lock(&self.admissions);
        short_lock(&self.slots).retain(|_, slot| {
            !slot.retired.load(Ordering::Relaxed)
                || Arc::strong_count(slot) != 1
                || records
                    .active
                    .first()
                    .is_some_and(|seq| *seq <= *slot.stop_fence.borrow())
        });
    }
    fn snapshot(&self, instance: &Instance) -> Value {
        let view = self
            .tracked(&instance.id)
            .map(|slot| short_lock(&slot.view).clone())
            .unwrap_or_default();
        let tunnel = tunnel_label(view.health.as_ref());
        let (socks_url, http_connect_url) = proxy_urls(instance.socks_port, instance.http_port);
        json!({
            "id":instance.id,"name":instance.name,"group":instance.group,
            "country":instance.country,"tags":instance.tags,
            "socks_port":instance.socks_port,"http_port":instance.http_port,"info_port":instance.info_port,
            "socks_url":socks_url,"http_connect_url":http_connect_url,
            "desired_running":instance.desired_running,
            "process":view.process.unwrap_or("stopped"),
            "tunnel":tunnel,"internet":internet_label(view.egress.as_ref(),view.egress_failed),"host_link":view.host_link.label(),
            "handshake_age_secs":view.health.as_ref().and_then(|health| health.handshake_age_secs),
            "last_health_secs":view.last_health.map(|at| at.elapsed().as_secs()),
            "rss_bytes":view.rss_bytes,"cpu_percent":view.cpu_percent,
            "tx_bytes":view.health.as_ref().and_then(|health|health.traffic.as_ref().map(|t|t.tx_bytes)),
            "rx_bytes":view.health.as_ref().and_then(|health|health.traffic.as_ref().map(|t|t.rx_bytes)),
            "traffic_kind":view.health.as_ref().and_then(|health|health.traffic.as_ref().map(|t|t.kind.as_str())),
            "rx_bytes_per_sec":view.traffic_rate.map(|(rx,_)|rx),
            "tx_bytes_per_sec":view.traffic_rate.map(|(_,tx)|tx),
            "latency_ms":view.egress.as_ref().map(|probe|probe.latency_ms),
            "exit_ip":view.egress.as_ref().map(|probe|probe.exit_ip),
            "last_probe_secs":view.last_egress.map(|at|at.elapsed().as_secs()),
            "restart_count":view.restarts,"recovery":view.recovery
        })
    }
    fn select(list: Vec<Instance>, selector: &Selector) -> Result<Vec<Instance>> {
        let ids = match selector {
            Selector::Ids(ids) => {
                ensure!(
                    !ids.is_empty() && ids.len() <= MAX_INSTANCES,
                    "invalid ID selection"
                );
                let unique: BTreeSet<_> = ids.iter().map(String::as_str).collect();
                ensure!(ids.len() == unique.len(), "duplicate selected ID");
                Some(unique)
            }
            _ => None,
        };
        let selected: Vec<_> = list
            .into_iter()
            .filter(|i| match selector {
                Selector::Id(id) => i.id == *id,
                Selector::Ids(_) => ids.as_ref().is_some_and(|ids| ids.contains(i.id.as_str())),
                Selector::Group(group) => i.group == *group,
                Selector::All => true,
            })
            .collect();
        ensure!(
            !selected.is_empty() || matches!(selector, Selector::All),
            "no matching instance"
        );
        ensure!(
            ids.is_none_or(|ids| ids.len() == selected.len()),
            "unknown selected ID"
        );
        Ok(selected)
    }

    async fn start(
        &self,
        slot: &Slot,
        id: &str,
        mut cancel: Cancel,
        restart: bool,
        restore: bool,
        deadline: tokio::time::Instant,
    ) -> Result<Value> {
        ensure!(
            tokio::time::Instant::now() < deadline,
            "start admission deadline elapsed"
        );
        // Ensure a Stop that has already advanced the epoch finishes killing
        // the previous child before a new operation acquires its ownership.
        drop(
            cancel
                .wait(tokio::time::timeout_at(deadline, slot.intent.lock()))
                .await??,
        );
        let mut state = cancel
            .wait(tokio::time::timeout_at(deadline, slot.runtime.lock()))
            .await??;
        ensure!(!cancel.requested(), "start superseded");
        slot.reap(&mut state, id, Instant::now());
        if !restart && state.child.is_some() {
            ensure!(state.observed_alive, "tracked process state unknown");
            return Ok(json!({"process":"running","changed":false}));
        }
        let _permit = cancel
            .wait(tokio::time::timeout_at(deadline, self.starts.acquire()))
            .await???;
        self.launch(slot, id, &mut state, &mut cancel, restart, restore)
            .await
    }

    async fn launch(
        &self,
        slot: &Slot,
        id: &str,
        state: &mut Runtime,
        cancel: &mut Cancel,
        restart: bool,
        persisted_only: bool,
    ) -> Result<Value> {
        short_lock(&slot.relay_gate).reset(true);
        slot.publish(state, Some("starting"));
        let result = async {
            let owned = id.to_owned();
            let i = cancel
                .wait(self.store(move |registry| registry.get(&owned)))
                .await??;
            if persisted_only {
                if !i.desired_running {
                    state.recover = false;
                    state.recovery.cancel();
                    bail!("start intent absent");
                }
                state.recover = true;
                let link = host_link();
                state.set_host_link(link);
                if link == HostLink::Down {
                    state.recovery.due = Some(Instant::now() + MIN_BACKOFF);
                    bail!("verified host links down; waiting");
                }
            } else {
                // A failed explicit retry after a previously recorded start
                // must not erase its earlier durable intent.
                state.recover = i.desired_running;
            }
            cancel
                .wait(self.engine.check_config(&i.config_path))
                .await??;
            if !restart {
                preflight_ports(&i)?;
            }
            {
                let _intent = cancel.wait(slot.intent.lock()).await?;
                ensure!(!cancel.requested(), "start superseded");
                // This write is deliberately not cancellable: Stop must
                // wait for its completion, then durably write the newer
                // stopped intent while it still owns the same lock.
                let id = id.to_owned();
                let allowed = self
                    .store(move |registry| {
                        if persisted_only && !registry.get(&id)?.desired_running {
                            return Ok(AutoRestart::Stopped);
                        }
                        // Reuse registry's duplicate-key / fixed UDP port
                        // validation for restore and automatic recovery too.
                        registry.set_desired(&id, true)?;
                        if persisted_only {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)?
                                .as_secs();
                            registry.reserve_auto_restart(&id, now)
                        } else {
                            Ok(AutoRestart::Allowed)
                        }
                    })
                    .await?;
                match allowed {
                    AutoRestart::Allowed => state.recover = true,
                    AutoRestart::Stopped => {
                        state.recover = false;
                        state.recovery.cancel();
                        bail!("start intent absent");
                    }
                    AutoRestart::Wait(delay) => {
                        state.recover = true;
                        state.recovery.due =
                            Some(Instant::now() + Duration::from_secs(delay.clamp(5, 300)));
                        state.recovery.limited = true;
                        bail!("automatic restart budget exhausted");
                    }
                }
            }
            if restart {
                kill_owned(state).await?;
                preflight_ports(&i)?;
            }
            ensure!(!cancel.requested(), "launch superseded");
            // Once launching, keep ownership until the bounded ready probe
            // returns. If Stop wins, reap this child before any later Start.
            // Dropping the ready future early could leave a reaping window.
            state.clear_observations();
            self.engine
                .spawn_ready(
                    &i.config_path,
                    i.socks_port,
                    i.http_port,
                    i.info_port,
                    &mut state.child,
                )
                .await?;
            slot.retired.store(false, Ordering::Relaxed);
            state.observed_alive = true;
            state.info_port = Some(i.info_port);
            state.socks_port = Some(i.socks_port);
            state.healthy_since = Some(Instant::now());
            if cancel.requested() {
                kill_owned(state).await?;
                bail!("launch superseded");
            }
            {
                let mut gate = short_lock(&slot.relay_gate);
                if let Some(child) = state.child.as_ref() {
                    gate.attach_pin(child);
                }
                gate.reset(false);
            }
            state.recovery.cancel();
            state.refresh_metrics(Instant::now());
            slot.log("engine ready (process only)");
            Ok(json!({"process":"running","changed":true}))
        }
        .await;
        if result.is_err() && !cancel.requested() {
            state.launch_failed(Instant::now(), id);
            slot.log("engine operation failed");
        }
        slot.publish(state, None);
        result
    }

    async fn stop(
        &self,
        slot: &Slot,
        id: &str,
        mut cancel: Cancel,
        deadline: tokio::time::Instant,
    ) -> Value {
        let Ok(Ok(_intent)) = cancel
            .wait(tokio::time::timeout_at(deadline, slot.intent.lock()))
            .await
        else {
            return json!({"id":id,"ok":false,"error":"stop superseded or not admitted before deadline"});
        };
        if cancel.requested() {
            return json!({"id":id,"ok":false,"error":"stop superseded"});
        }
        short_lock(&slot.relay_gate).reset(true);
        let owned = id.to_owned();
        let durable = self
            .store(move |registry| registry.set_desired(&owned, false))
            .await
            .is_ok();
        // Even with a broken catalog, stop the known child and suppress
        // local recovery. The reply distinguishes unsaved intent.
        self.fence_pending(slot);
        let mut state = slot.runtime.lock().await;
        state.recover = false;
        state.recovery.reset();
        let result = kill_owned(&mut state).await;
        slot.publish(&state, None);
        if durable {
            match result {
                Ok(changed) => {
                    if changed {
                        slot.log("engine stopped");
                    }
                    json!({"id":id,"ok":true,"data":{"process":"stopped","changed":changed}})
                }
                Err(_) => {
                    slot.log("stop saved; process not confirmed stopped");
                    json!({"id":id,"ok":false,"error":"stop saved; process not confirmed stopped"})
                }
            }
        } else {
            slot.log("stop intent not saved");
            json!({"id":id,"ok":false,"process_stopped":result.is_ok(),"error":"registry unavailable; stop intent not saved"})
        }
    }

    async fn probe(
        &self,
        slot: &Slot,
        id: &str,
        state: &mut Runtime,
        cancel: &mut Cancel,
        scheduled: bool,
    ) {
        slot.reap(state, id, Instant::now());
        if !state.observed_alive {
            return;
        }
        let Some(port) = state.info_port else { return };
        if scheduled {
            state.last_health_poll = Some(Instant::now());
        }
        let probe = cancel.wait(Engine::health(port)).await;
        if let Ok(probe) = probe {
            let now = Instant::now();
            slot.reap(state, id, now);
            if !state.observed_alive {
                return;
            }
            if let Some(event) = state.observe_health(probe.ok(), scheduled, now, id) {
                slot.log(event);
            }
            if state
                .health
                .as_ref()
                .is_some_and(|h| h.status == TunnelStatus::Up)
            {
                if let (Some(probe), Some(socks_port)) = (&self.egress_probe, state.socks_port)
                    && (!scheduled
                        || state.last_egress.is_none_or(|at| {
                            now.duration_since(at)
                                >= Duration::from_secs(
                                    if self.group_enabled.load(Ordering::Relaxed)
                                        && short_lock(&self.group_probe_ids).contains(id)
                                    {
                                        30
                                    } else {
                                        300
                                    },
                                )
                        }))
                {
                    // Fair bounded pool of curl processes; a large imported
                    // fleet cannot spawn a probe subprocess for every member
                    // at the same time. Stop cancels queued work.
                    if let Ok(Ok(Ok(_permit))) = cancel
                        .wait(timeout(
                            Duration::from_secs(40),
                            self.egress_slots.acquire(),
                        ))
                        .await
                    {
                        slot.reap(state, id, Instant::now());
                        if state.observed_alive && !cancel.requested() {
                            state.last_egress = Some(Instant::now());
                            // No direct probe, only the declared proxy. Failure is not
                            // evidence of host-network availability.
                            state.egress = None;
                            state.egress_failed = false;
                            if let Ok(result) = cancel.wait(probe.check(socks_port)).await {
                                state.egress_failed = result.is_err();
                                state.egress = result.ok();
                            }
                        }
                    } else if !scheduled {
                        // An explicit Test must not return old reachability as
                        // evidence for a probe that never started.
                        state.egress = None;
                        state.egress_failed = false;
                    }
                }
            } else {
                state.egress = None;
                state.egress_failed = false;
            }
            slot.publish(state, None);
        }
    }

    async fn operate(
        &self,
        action: Action,
        id: String,
        slot: Arc<Slot>,
        mut cancel: Cancel,
        deadline: tokio::time::Instant,
    ) -> Value {
        if matches!(action, Action::Stop) {
            return self.stop(&slot, &id, cancel, deadline).await;
        }
        if matches!(action, Action::Logs) {
            if let Some(sink) = &self.event_sink {
                sink.flush().await;
                if let Ok(events) = sink.recent(id.clone()).await {
                    return json!({"id":id,"ok":true,"data":{"events":events,"failed_writes":sink.failed_writes()}});
                }
            }
            return json!({"id":id,"ok":true,"data":{"events":*short_lock(&slot.logs),"persistent_history_unavailable":self.event_sink.is_some()}});
        }
        let result = async {
            match action {
                Action::Start | Action::Restart | Action::Restore => {
                    self.start(&slot, &id, cancel, matches!(action, Action::Restart), matches!(action, Action::Restore), deadline).await
                }
                Action::Test => {
                    drop(cancel.wait(tokio::time::timeout_at(deadline, slot.intent.lock())).await??);
                    let mut state = cancel.wait(tokio::time::timeout_at(deadline, slot.runtime.lock())).await??;
                    self.probe(&slot, &id, &mut state, &mut cancel, false).await;
                    ensure!(!cancel.requested(), "test superseded");
                    Ok(json!({
                        "process":state.process(),
                        "tunnel":tunnel_label(state.health.as_ref()),
                        "handshake_age_secs":state.health.as_ref().and_then(|h| h.handshake_age_secs),
                        "internet":internet_label(state.egress.as_ref(),state.egress_failed),
                        "exit_ip":state.egress.as_ref().map(|p|p.exit_ip),
                        "latency_ms":state.egress.as_ref().map(|p|p.latency_ms)
                    }))
                }
                Action::Stop | Action::Logs => unreachable!("handled above"),
            }
        }.await;
        match result {
            Ok(data) => json!({"id":id,"ok":true,"data":data}),
            Err(_) => json!({"id":id,"ok":false,"error":"operation failed; see local status"}),
        }
    }

    async fn run_batch(self: &Arc<Self>, action: Action, ids: Vec<String>, admitted: u64) -> Reply {
        let deadline = tokio::time::Instant::now() + ADMISSION_WINDOW;
        // The admission ticket preceded catalog lookup and any other await.
        // Its per-ID cutoff remains valid while these workers queue.
        let mut pending = ids
            .into_iter()
            .map(|id| {
                let slot = self.slot(&id);
                let cancel = self.cancel(&slot, admitted);
                (id, slot, cancel)
            })
            .collect::<Vec<_>>()
            .into_iter();
        let mut jobs = JoinSet::new();
        let mut rows = BTreeMap::new();
        let mut all_ok = true;
        loop {
            while jobs.len() < BULK_WORKERS {
                let Some((id, slot, cancel)) = pending.next() else {
                    break;
                };
                let manager = Arc::clone(self);
                jobs.spawn(async move {
                    let row = manager
                        .operate(action, id.clone(), slot, cancel, deadline)
                        .await;
                    (id, row)
                });
            }
            let Some(finished) = jobs.join_next().await else {
                break;
            };
            match finished {
                Ok((id, row)) => {
                    all_ok &= row["ok"] == true;
                    rows.insert(id, row);
                }
                Err(_) => all_ok = false,
            }
        }
        Reply {
            ok: all_ok,
            data: json!(rows.into_values().collect::<Vec<_>>()),
        }
    }
    async fn action(
        self: &Arc<Self>,
        selector: Selector,
        action: Action,
        admitted: u64,
    ) -> Result<Reply> {
        let ids = match self.store(Registry::list).await {
            Ok(items) => Self::select(items, &selector)?
                .into_iter()
                .map(|item| item.id)
                .collect(),
            Err(_) if matches!(action, Action::Stop) => {
                let slots = short_lock(&self.slots);
                match selector {
                    Selector::All if !slots.is_empty() => slots.keys().cloned().collect(),
                    Selector::Id(id) if slots.contains_key(&id) => vec![id],
                    Selector::Ids(ids)
                        if !ids.is_empty()
                            && ids.len() <= MAX_INSTANCES
                            && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
                            && ids.iter().all(|id| slots.contains_key(id)) =>
                    {
                        ids
                    }
                    _ => bail!("registry unavailable; stop by tracked ID or --all"),
                }
            }
            Err(error) => return Err(error),
        };
        Ok(self.run_batch(action, ids, admitted).await)
    }

    async fn existing_slot(&self, id: &str) -> Result<Arc<Slot>> {
        let items = self.store(Registry::list).await?;
        ensure!(items.iter().any(|item| item.id == id), "unknown instance");
        Ok(self.slot(id))
    }

    async fn remove(&self, id: String, admitted: u64) -> Result<Reply> {
        let slot = self.existing_slot(&id).await?;
        let _intent = slot
            .intent
            .try_lock()
            .context("instance operation in progress")?;
        let cancel = self.cancel(&slot, admitted);
        ensure!(!cancel.requested(), "delete superseded");
        let mut state = slot
            .runtime
            .try_lock()
            .context("instance operation in progress")?;
        slot.reap(&mut state, &id, Instant::now());
        ensure!(
            state.child.is_none(),
            "stop the instance before deleting it"
        );
        let owned = id.clone();
        short_lock(&slot.relay_gate).reset(true);
        let removed = self.store(move |registry| registry.remove(&owned)).await;
        // Cancel requests admitted before the durable deletion/restaging
        // boundary, including an old Start still looking up the catalog.
        // A failed filesystem sync can leave the catalog unpublished too.
        self.fence_pending(&slot);
        removed?;
        *state = Runtime::default();
        slot.publish(&state, None);
        short_lock(&slot.logs).clear();
        slot.retired.store(true, Ordering::Relaxed);
        Ok(Reply::success(json!({"id":id,"deleted":true})))
    }

    pub async fn dispatch(self: &Arc<Self>, request: Request) -> Reply {
        if *self.shutdown_signal.borrow() {
            return Reply::error("daemon shutting down");
        }
        let Ok(ticket) = self.admit() else {
            return Reply::error("request admission unavailable; restart daemon");
        };
        let admitted = ticket.sequence;
        let result = async {
            match request {
                Request::Ping => Ok(Reply::success(
                    json!({"pid":std::process::id(),"version":env!("CARGO_PKG_VERSION")}),
                )),
                Request::Shutdown => {
                    self.shutdown_signal.send_replace(true);
                    Ok(Reply::success(
                        json!({"shutdown":"requested","desired_state_preserved":true}),
                    ))
                }
                Request::List => self.store(Registry::list).await.map(|list| {
                    Reply::success(json!(
                        list.iter().map(|i| self.snapshot(i)).collect::<Vec<_>>()
                    ))
                }),
                Request::Import { path, group } => {
                    ensure!(path.is_absolute(), "import path must be absolute");
                    self.store(move |registry| registry.import_dir(&path, &group))
                        .await
                        .map(|items| {
                            Reply::success(json!(
                                items.iter().map(|i| self.snapshot(i)).collect::<Vec<_>>()
                            ))
                        })
                }
                Request::PreviewImport { path, group } => {
                    self.preview_import(path, group, None, &[]).await
                }
                Request::PreviewProviderImport {
                    path,
                    group,
                    provider,
                    endpoint_ips,
                } => {
                    self.preview_import(path, group, Some(provider), &endpoint_ips)
                        .await
                }
                Request::ImportConfirmed { path, group, token } => {
                    self.confirm_import(path, group, token, None, &[]).await
                }
                Request::ImportProviderConfirmed {
                    path,
                    group,
                    provider,
                    token,
                    endpoint_ips,
                } => {
                    self.confirm_import(path, group, token, Some(provider), &endpoint_ips)
                        .await
                }
                Request::SetupStatus => {
                    self.store(|r| Ok(Reply::success(json!({"dismissed":r.setup_dismissed()?}))))
                        .await
                }
                Request::SetupDismiss => {
                    self.store(|r| {
                        r.dismiss_setup()?;
                        Ok(Reply::success(json!({"dismissed":true})))
                    })
                    .await
                }
                Request::ProviderList => self.provider_list().await,
                Request::ProviderLabel { ids, provider } => {
                    self.store(move |r| {
                        ProviderStore::new(r).label_wireguard(&ids, provider)?;
                        Ok(Reply::success(json!({"labeled":ids.len()})))
                    })
                    .await
                }
                Request::UpstreamImport { path } => self.import_upstream(path).await,
                Request::UpstreamSetRunning { id, running } => {
                    self.upstream_running(id, running).await
                }
                Request::GroupList => self.group_list().await,
                Request::GroupSet {
                    policy,
                    socks_port,
                    http_port,
                } => self.group_set(policy, socks_port, http_port).await,
                Request::GroupRollback { group } => self.group_rollback(group).await,
                Request::GroupRemove { group } => self.group_remove(group).await,
                Request::Edit {
                    id,
                    name,
                    group,
                    country,
                    tags,
                } => {
                    let slot = self.existing_slot(&id).await?;
                    let mut cancel = self.cancel(&slot, admitted);
                    let _intent = cancel.wait(slot.intent.lock()).await?;
                    ensure!(!cancel.requested(), "edit superseded");
                    // Any group change revokes old leases and requires fresh health.
                    if group.is_some() {
                        short_lock(&slot.relay_gate).reset(false);
                    }
                    self.store(move |registry| {
                        registry.edit(
                            &id,
                            name.as_deref(),
                            group.as_deref(),
                            country.as_deref(),
                            tags,
                        )
                    })
                    .await
                    .map(|i| Reply::success(self.snapshot(&i)))
                }
                Request::Delete { id } => self.remove(id, admitted).await,
                Request::Start(s) => self.action(s, Action::Start, admitted).await,
                Request::Stop(s) => self.action(s, Action::Stop, admitted).await,
                Request::Restart(s) => self.action(s, Action::Restart, admitted).await,
                Request::Test(s) => self.action(s, Action::Test, admitted).await,
                Request::Logs(s) => self.action(s, Action::Logs, admitted).await,
            }
        }
        .await;
        // No parse errors, configuration paths, or raw engine output on IPC.
        result.unwrap_or_else(|_| {
            Reply::error("request failed; check selection, registry, or engine")
        })
    }

    async fn preview_import(
        &self,
        path: PathBuf,
        group: String,
        provider: Option<ProviderLabel>,
        endpoint_ips: &[String],
    ) -> Result<Reply> {
        ensure!(path.is_absolute(), "import path must be absolute");
        let pins = match EndpointPins::parse(endpoint_ips) {
            Ok(pins) => pins,
            Err(error) => return Ok(Reply::error(preview_error(&error))),
        };
        let mut pending = self.preview.lock().await;
        *pending = None;
        let path_for_store = path.clone();
        let group_for_store = group.clone();
        match self
            .store(move |r| r.preview_ticket_with_pins(&path_for_store, &group_for_store, pins))
            .await
        {
            Ok((rows, ticket)) => {
                let mut bytes = [0u8; 8];
                getrandom::fill(&mut bytes)
                    .map_err(|_| anyhow!("preview token RNG unavailable"))?;
                let token = u64::from_ne_bytes(bytes);
                *pending = Some(PendingPreview {
                    token,
                    created: Instant::now(),
                    path,
                    group,
                    ticket,
                    provider,
                });
                Ok(Reply::success(json!({"token":token,"rows":rows})))
            }
            Err(error) => Ok(Reply::error(preview_error(&error))),
        }
    }
    async fn confirm_import(
        &self,
        path: PathBuf,
        group: String,
        token: u64,
        provider: Option<ProviderLabel>,
        endpoint_ips: &[String],
    ) -> Result<Reply> {
        let pins = match EndpointPins::parse(endpoint_ips) {
            Ok(pins) => pins,
            Err(error) => return Ok(Reply::error(preview_error(&error))),
        };
        let mut pending = self.preview.lock().await;
        if !pending.as_ref().is_some_and(|p| {
            p.token == token
                && p.path == path
                && p.group == group
                && p.provider == provider
                && p.ticket.matches_pins(&pins)
                && p.created.elapsed() <= Duration::from_secs(300)
        }) {
            return Ok(Reply::error("preview expired or replaced; preview again"));
        }
        let ticket = pending.take().expect("matched preview").ticket;
        drop(pending);
        let rows = match self
            .store(move |r| r.import_confirmed(&path, &group, ticket))
            .await
        {
            Ok(items) => items,
            Err(_) => {
                return Ok(Reply::error(
                    "preview changed or import failed; preview again",
                ));
            }
        };
        if let Some(provider) = provider {
            let ids = rows.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
            if self
                .store(move |r| ProviderStore::new(r).label_wireguard(&ids, provider))
                .await
                .is_err()
            {
                // Imported profiles already exist; never falsely claim rollback
                // or invite the user to import the same IDs again.
                return Ok(Reply {
                    ok: false,
                    data: json!({"error":"profiles imported; provider label not saved","imported":rows.iter().map(|i|self.snapshot(i)).collect::<Vec<_>>()}),
                });
            }
        }
        Ok(Reply::success(json!(
            rows.iter().map(|i| self.snapshot(i)).collect::<Vec<_>>()
        )))
    }

    async fn restore(self: &Arc<Self>) -> Result<()> {
        let ticket = self.admit()?;
        let ids = self
            .store(Registry::list)
            .await?
            .into_iter()
            .filter(|instance| instance.desired_running)
            .map(|instance| instance.id)
            .collect();
        let _ = self.run_batch(Action::Restore, ids, ticket.sequence).await;
        Ok(())
    }

    fn schedule_maintenance(
        self: &Arc<Self>,
        jobs: &mut JoinSet<()>,
        now: Instant,
        link: HostLink,
    ) {
        if let Ok(mut pending) = self.preview.try_lock()
            && pending
                .as_ref()
                .is_some_and(|p| p.created.elapsed() > Duration::from_secs(300))
        {
            *pending = None;
        }
        self.collect_retired_slots();
        let slots = short_lock(&self.slots).clone();
        for (id, slot) in slots {
            // Capture the stop epoch only when no Stop owns the intent lock.
            // Use try_lock so another instance's slow operation cannot
            // delay reaping or status refresh here.
            let Ok(intent) = slot.intent.try_lock() else {
                continue;
            };
            let Ok(mut state) = Arc::clone(&slot.runtime).try_lock_owned() else {
                continue;
            };
            if *self.shutdown_signal.borrow() {
                continue;
            }
            state.set_host_link(link);
            slot.reap(&mut state, &id, now);
            if state.child.is_some()
                && state
                    .last_metrics
                    .is_none_or(|at| now.duration_since(at) >= METRIC_INTERVAL)
            {
                state.refresh_metrics(now);
            }
            if state.recover
                && state.recovery_allowed()
                && state.recovery.ready(now)
                && let Ok(permit) = Arc::clone(&self.starts).try_acquire_owned()
            {
                let manager = Arc::clone(self);
                let restart = state.child.is_some();
                let Ok(ticket) = self.admit() else { continue };
                let mut cancel = self.cancel(&slot, ticket.sequence);
                state.recovery.begin(now);
                drop(intent);
                jobs.spawn(async move {
                    let (_permit, _ticket) = (permit, ticket);
                    if !cancel.requested() {
                        let _ = manager
                            .launch(&slot, &id, &mut state, &mut cancel, restart, true)
                            .await;
                    }
                });
                continue;
            }
            slot.publish(&state, None);
            if state.observed_alive
                && state
                    .last_health_poll
                    .is_none_or(|at| now.duration_since(at) >= HEALTH_INTERVAL)
            {
                let manager = Arc::clone(self);
                let Ok(ticket) = self.admit() else { continue };
                let mut cancel = self.cancel(&slot, ticket.sequence);
                drop(intent);
                jobs.spawn(async move {
                    let _ticket = ticket;
                    manager
                        .probe(&slot, &id, &mut state, &mut cancel, true)
                        .await;
                });
            }
        }
    }

    async fn shutdown(&self) -> Result<()> {
        self.shutdown_signal.send_replace(true);
        self.shutdown_groups().await;
        let slots = short_lock(&self.slots)
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let mut jobs = JoinSet::new();
        // Drain tracked handles even if registry parsing or writes are broken.
        // Shutdown does not clear durable intent; manual Stop does.
        for slot in slots {
            jobs.spawn(async move {
                let mut state = slot.runtime.lock().await;
                let stopped = kill_owned(&mut state).await;
                slot.publish(&state, None);
                stopped
            });
        }
        let mut confirmed = true;
        while let Some(result) = jobs.join_next().await {
            confirmed &= result.is_ok_and(|stopped| stopped.is_ok());
        }
        ensure!(confirmed, "managed engine cleanup was not confirmed");
        Ok(())
    }
}

fn internet_label(result: Option<&ProbeResult>, failed: bool) -> &'static str {
    if result.is_some() {
        "reachable"
    } else if failed {
        "probe_failed"
    } else {
        "unknown"
    }
}
fn preview_error(error: &anyhow::Error) -> &'static str {
    if let Some(pin_error) = error.downcast_ref::<EndpointPinError>() {
        return match pin_error {
            EndpointPinError::Invalid => {
                "preview rejected: invalid endpoint pin; use --endpoint-ip HOST=IP"
            }
            EndpointPinError::Duplicate => "preview rejected: duplicate endpoint pin hostname",
            EndpointPinError::Missing => {
                "preview rejected: use provider preview/import with a verified --endpoint-ip HOST=IP"
            }
            EndpointPinError::Unused => {
                "preview rejected: endpoint pin does not match a hostname in the batch"
            }
        };
    }
    let message = error.to_string();
    if message.contains("retired") {
        "preview rejected: retired ID; rename source file"
    } else if message.contains("duplicate") || message.contains("identity") {
        "preview rejected: duplicate ID or peer identity"
    } else if message.contains("port") || message.contains("ListenPort") {
        "preview rejected: port conflict or limit"
    } else {
        "preview rejected: invalid configuration, unsafe path or registry unavailable"
    }
}

fn tunnel_label(health: Option<&Health>) -> &'static str {
    match health.map(|health| health.status) {
        Some(TunnelStatus::Up) => "up",
        Some(TunnelStatus::Down) => "down",
        None => "unknown",
    }
}

fn preflight_ports(instance: &Instance) -> Result<()> {
    // Hold all three listeners until the check ends. The separate engine
    // performs final atomic binds and emits its own readiness record.
    let _leases = [instance.socks_port, instance.http_port, instance.info_port]
        .into_iter()
        .map(|port| {
            let socket = tokio::net::TcpSocket::new_v4()?;
            #[cfg(not(windows))]
            socket.set_reuseaddr(true)?;
            socket.bind((std::net::Ipv4Addr::LOCALHOST, port).into())?;
            socket.listen(1)
        })
        .collect::<std::io::Result<Vec<_>>>()
        .context("assigned port unavailable")?;
    Ok(())
}

async fn kill_owned(state: &mut Runtime) -> Result<bool> {
    let Some(child) = &mut state.child else {
        state.clear_observations();
        return Ok(false);
    };
    if child.try_wait()?.is_none() {
        child.start_kill()?;
        state.observed_alive = false;
        timeout(CHILD_STOP, child.wait())
            .await
            .context("engine stop timed out")??;
    }
    state.child = None;
    state.clear_observations();
    Ok(true)
}

#[cfg(unix)]
fn acquire_daemon_lock(state: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(state.join("daemon.lock"))
        .context("cannot open daemon lock")?;
    let meta = lock.metadata()?;
    // SAFETY: geteuid is a read-only, no-argument POSIX call.
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        bail!("unsafe daemon lock");
    }
    // SAFETY: fd belongs to this File. flock persists until this File closes.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("another daemon owns state");
    }
    Ok(lock)
}

fn claim_daemon_state(state: &Path) -> Result<File> {
    let lock = acquire_daemon_lock(state)?;
    match std::fs::symlink_metadata(state.join(UNCONFIRMED_SHUTDOWN)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(lock),
        Ok(_) => bail!(
            "previous engine cleanup unconfirmed; verify prior processes are gone before clearing shutdown-unconfirmed"
        ),
        Err(error) => Err(error).context("cannot verify previous engine cleanup"),
    }
}

fn write_shutdown_fence(state: &Path) -> Result<()> {
    // Presence alone is the fence. Store no config, process IDs or secrets.
    let path = state.join(UNCONFIRMED_SHUTDOWN);
    #[cfg(unix)]
    let file = {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        // SAFETY: local read-only POSIX owner query.
        ensure!(
            meta.is_file()
                && meta.nlink() == 1
                && meta.mode() & 0o7777 == 0o600
                && meta.uid() == unsafe { libc::geteuid() },
            "unsafe shutdown fence file",
        );
        file
    };
    #[cfg(windows)]
    let file = crate::platform_fs::open_private_lock(&path, true)?;
    file.sync_all()?;
    #[cfg(unix)]
    File::open(state)?.sync_all()?;
    Ok(())
}

async fn fence_unconfirmed_shutdown(
    state: &Path,
    manager: &Manager,
    daemon_lock: &Arc<File>,
) -> Result<()> {
    let mut announced = false;
    loop {
        let state = state.to_owned();
        let lock = Arc::clone(daemon_lock);
        let saved = tokio::task::spawn_blocking(move || {
            let _ownership = lock;
            write_shutdown_fence(&state)
        })
        .await;
        if saved.is_ok_and(|result| result.is_ok()) {
            bail!("engine cleanup unconfirmed; startup fenced by shutdown-unconfirmed");
        }
        // Two failures at once: cannot confirm child cleanup, and cannot
        // durably fence a successor. Keep IPC closed and keep the state
        // exclusively owned while retrying, rather than allowing overlap.
        if !announced {
            eprintln!(
                "trendproxy: cannot persist shutdown-unconfirmed; retaining state ownership while retrying engine cleanup"
            );
            announced = true;
        }
        if manager.shutdown().await.is_ok() {
            bail!(
                "engine cleanup eventually confirmed after fence write failure; inspect shutdown-unconfirmed before restarting"
            );
        }
        tokio::time::sleep(CHILD_STOP).await;
    }
}

#[cfg(unix)]
fn socket_path(state: &Path) -> PathBuf {
    state.join("control.sock")
}
#[cfg(unix)]
struct SocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}
#[cfg(unix)]
impl SocketGuard {
    fn new(path: PathBuf) -> Result<Self> {
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_socket() {
            bail!("control socket replaced");
        }
        Ok(Self {
            path,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
}
#[cfg(unix)]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
struct LocalListener {
    listener: UnixListener,
    _guard: SocketGuard,
}
#[cfg(unix)]
impl LocalListener {
    fn bind(state: &Path) -> Result<Self> {
        let path = socket_path(state);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() || meta.uid() != unsafe { libc::geteuid() } {
                    bail!("unsafe control socket");
                }
                fs::remove_file(&path)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let listener =
            UnixListener::bind(&path).context("cannot bind private Unix control socket")?;
        let guard = SocketGuard::new(path.clone())?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            _guard: guard,
        })
    }
    async fn accept(&mut self) -> Result<Option<UnixStream>> {
        let (stream, _) = self.listener.accept().await?;
        // SAFETY: local read-only POSIX query.
        if stream
            .peer_cred()
            .is_ok_and(|cred| cred.uid() == unsafe { libc::geteuid() })
        {
            Ok(Some(stream))
        } else {
            Ok(None)
        }
    }
}
#[cfg(unix)]
async fn connect_local(state: &Path) -> Result<UnixStream> {
    UnixStream::connect(socket_path(state))
        .await
        .context("daemon unavailable; run trendproxy daemon")
}
#[cfg(windows)]
use crate::windows_runtime::connect as connect_local;

async fn read_frame<R: tokio::io::AsyncRead + Unpin>(reader: R) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let bytes = BufReader::new(reader)
        .take(MAX_FRAME + 1)
        .read_until(b'\n', &mut data)
        .await?;
    if bytes == 0 || bytes as u64 > MAX_FRAME || data.last() != Some(&b'\n') {
        bail!("invalid IPC frame");
    }
    Ok(data)
}

async fn handle(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    manager: Arc<Manager>,
) -> Result<()> {
    let data = timeout(Duration::from_secs(3), read_frame(&mut stream)).await??;
    let response = match serde_json::from_slice::<Request>(&data) {
        Ok(req) => manager.dispatch(req).await,
        Err(_) => Reply::error("invalid request"),
    };
    let mut reply = serde_json::to_vec(&response)?;
    if reply.len() as u64 >= MAX_FRAME {
        reply = serde_json::to_vec(&Reply::error("response exceeds bound"))?;
    }
    reply.push(b'\n');
    timeout(Duration::from_secs(3), stream.write_all(&reply)).await??;
    Ok(())
}

pub async fn serve(state: &Path, engine: Engine, egress_probe: Option<Probe>) -> Result<()> {
    let (registry, daemon_lock) = Registry::open_claimed(state, claim_daemon_state)?;
    let state = registry.root().to_owned();
    // IPC is only the admission endpoint. Keep state ownership independent
    // so closing IPC never allows a successor to restore during cleanup.
    let daemon_lock = Arc::new(daemon_lock);
    let mut listener = LocalListener::bind(&state)?;
    #[cfg(windows)]
    crate::windows_runtime::contain_daemon_process()?;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(windows)]
    let mut terminate = tokio::signal::windows::ctrl_break()?;
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);

    let mut manager = Manager::new(registry, engine);
    manager.event_sink = Some(EventSink::start(
        EventLog::open(&state)?,
        Arc::clone(&daemon_lock),
    ));
    manager.egress_probe = egress_probe;
    let manager = Arc::new(manager);
    manager.restore_groups().await;
    let mut requested_shutdown = manager.shutdown_signal.subscribe();
    let mut clients = JoinSet::new();
    let mut jobs = JoinSet::new();
    let owner = Arc::clone(&manager);
    jobs.spawn(async move {
        let _ = owner.restore().await;
    });
    let mut tick = tokio::time::interval(REAP_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let (mut last_link, mut link) = (Instant::now(), host_link());
    let outcome = loop {
        tokio::select! {
            result = &mut shutdown => break result.map_err(anyhow::Error::from),
            _ = terminate.recv() => break Ok(()),
            _ = requested_shutdown.changed() => break Ok(()),
            _ = tick.tick() => {
                let now = Instant::now();
                if now.duration_since(last_link) >= HOST_LINK_INTERVAL {
                    link = host_link();
                    last_link = now;
                }
                manager.schedule_maintenance(&mut jobs, now, link);
                manager.schedule_groups(&mut jobs, now);
            }
            _ = clients.join_next(), if !clients.is_empty() => {},
            _ = jobs.join_next(), if !jobs.is_empty() => {},
            accepted = listener.accept(), if clients.len() < IPC_CLIENTS => {
                match accepted {
                    Ok(Some(stream))=>{
                        let manager=Arc::clone(&manager);
                        clients.spawn(async move{let _=handle(stream,manager).await;});
                    }
                    Ok(None)=>{},
                    Err(error)=>break Err(error),
                }
            }
        }
    };
    #[cfg(unix)]
    drop(listener);
    #[cfg(windows)]
    let closing = listener.close();
    // On Windows, Rust drop can precede the final IOCP completion. Retain
    // ownership while all admitted streams drain and the pipe name vanishes.
    #[cfg(windows)]
    let pipe_lock = Arc::clone(&daemon_lock);
    let cleanup = drain_daemon(&state, daemon_lock, manager, jobs, clients).await;
    #[cfg(windows)]
    {
        let teardown = closing.wait().await;
        drop(pipe_lock);
        cleanup?;
        teardown?;
    }
    #[cfg(unix)]
    cleanup?;
    outcome
}

async fn drain_daemon(
    state: &Path,
    daemon_lock: Arc<File>,
    manager: Arc<Manager>,
    mut jobs: JoinSet<()>,
    mut clients: JoinSet<()>,
) -> Result<()> {
    // Eagerly stop engines, then confirm every owned slot after admitted
    // work has drained. The first report is provisional, not success.
    let _ = manager.shutdown().await;
    // Do not abort tasks in the middle of a durable intent update or a
    // child cleanup. New launches observe the shutdown token.
    while jobs.join_next().await.is_some() {}
    while clients.join_next().await.is_some() {}
    // A bounded second pass also covers a delayed reap or a slot installed
    // after the first snapshot; no admitted operation can acquire it again.
    let cleanup = manager.shutdown().await;
    if let Some(sink) = &manager.event_sink {
        sink.flush().await;
    }
    let result = if cleanup.is_err() {
        fence_unconfirmed_shutdown(state, &manager, &daemon_lock).await
    } else {
        cleanup
    };
    drop(manager);
    drop(daemon_lock);
    result
}

pub async fn request(state: &Path, req: Request) -> Result<Reply> {
    timeout(IPC_TIMEOUT, async {
        let mut stream = connect_local(state).await?;
        let mut data = serde_json::to_vec(&req)?;
        if data.len() as u64 >= MAX_FRAME {
            return Err(anyhow!("request exceeds bound"));
        }
        data.push(b'\n');
        stream.write_all(&data).await?;
        let r = read_frame(&mut stream).await?;
        serde_json::from_slice(&r).context("invalid daemon response")
    })
    .await
    .context("daemon request timed out")?
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[tokio::test]
    async fn frame_rejects_missing_newline_and_oversize() {
        assert!(read_frame(&b"x"[..]).await.is_err());
        let long = vec![b'x'; MAX_FRAME as usize + 1];
        assert!(read_frame(long.as_slice()).await.is_err());
        assert_eq!(read_frame(&b"{}\n"[..]).await.unwrap(), b"{}\n");
    }
    fn profiles(root: &Path, endpoint: u16) -> PathBuf {
        let dir = root.join("profiles");
        fs::create_dir(&dir).unwrap();
        for (id, key) in [("alpha", 'A'), ("beta", 'I'), ("gamma", 'M')] {
            let key = key.to_string().repeat(43);
            let peer = "E".repeat(43);
            // No external endpoint, credentials or Internet requests.
            let text = format!(
                "[Interface]\nPrivateKey = {key}=\nAddress = 192.0.2.5/32\nDNS = 192.0.2.53\n[Peer]\nPublicKey = {peer}=\nEndpoint = 127.0.0.1:{endpoint}\nAllowedIPs = 0.0.0.0/0\n"
            );
            fs::write(dir.join(format!("{id}.conf")), text).unwrap();
        }
        dir
    }
    #[tokio::test]
    #[ignore = "requires explicitly supplied pinned wgproxyrs executable; isolated loopback only"]
    async fn real_engine_three_processes_no_peer_fail_closed() {
        let binary = std::env::var_os("TRENDPROXY_TEST_ENGINE")
            .expect("set TRENDPROXY_TEST_ENGINE to pinned wgproxyrs");
        let temp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&temp.path().join("state")).unwrap();
        let sink = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint = sink.local_addr().unwrap().port();
        let engine = Engine::new(binary.into()).unwrap();
        let flavor = engine.verify_version().await.unwrap();
        let manager = Arc::new(Manager::new(registry, engine));
        assert!(
            manager
                .dispatch(Request::Import {
                    path: profiles(temp.path(), endpoint),
                    group: "lab".into()
                })
                .await
                .ok
        );
        assert!(manager.dispatch(Request::Start(Selector::All)).await.ok);
        assert_eq!(pids(&manager).await.len(), 3);
        let initial = pids(&manager).await;
        assert!(manager.dispatch(Request::Start(Selector::All)).await.ok);
        assert_eq!(pids(&manager).await, initial);
        let test = manager.dispatch(Request::Test(Selector::All)).await;
        assert!(test.ok);
        for row in test.data.as_array().unwrap() {
            assert_eq!(row["data"]["tunnel"], "down");
            assert_eq!(row["data"]["internet"], "unknown");
        }
        let snapshot = manager.dispatch(Request::List).await;
        assert!(snapshot.ok);
        for row in snapshot.data.as_array().unwrap() {
            if flavor == crate::engine::EngineFlavor::Metrics {
                assert_eq!(row["traffic_kind"], "inner_ip");
                assert!(row["tx_bytes"].is_u64() && row["rx_bytes"].is_u64());
            } else {
                assert!(row["tx_bytes"].is_null() && row["rx_bytes"].is_null());
            }
            assert!(row["rx_bytes_per_sec"].is_null()); // first actual sample
        }
        // If proxy fell back to the host, this deliberately local canary
        // listener could receive a connection. It must remain untouched.
        let canary = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target = canary.local_addr().unwrap().port();
        let alpha = manager.registry.get("alpha").unwrap();
        let mut conn =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, alpha.socks_port))
                .await
                .unwrap();
        conn.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        timeout(Duration::from_secs(3), conn.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(greeting, [5, 0]);
        let [hi, lo] = target.to_be_bytes();
        conn.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
            .await
            .unwrap();
        let mut reply = [0; 2];
        let refusal = timeout(Duration::from_secs(10), conn.read_exact(&mut reply))
            .await
            .unwrap();
        assert!(refusal.is_err() || reply[1] != 0);
        drop(conn);
        let mut http =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, alpha.http_port))
                .await
                .unwrap();
        http.write_all(
            format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut header = Vec::new();
        timeout(
            Duration::from_secs(10),
            BufReader::new(&mut http).read_until(b'\n', &mut header),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!String::from_utf8_lossy(&header).contains(" 200 "));
        assert!(
            timeout(Duration::from_millis(300), canary.accept())
                .await
                .is_err()
        );
        assert!(
            manager
                .dispatch(Request::Stop(Selector::Id("alpha".into())))
                .await
                .ok
        );
        assert_eq!(pids(&manager).await.len(), 2);
        assert!(!manager.registry.get("alpha").unwrap().desired_running);
        manager.shutdown().await.unwrap();
        let registry = Registry::open(&temp.path().join("state")).unwrap();
        let binary = std::env::var_os("TRENDPROXY_TEST_ENGINE").unwrap();
        let restored = Arc::new(Manager::new(registry, Engine::new(binary.into()).unwrap()));
        restored.restore().await.unwrap();
        assert_eq!(
            pids(&restored).await.into_keys().collect::<Vec<_>>(),
            ["beta", "gamma"]
        );
        restored.shutdown().await.unwrap();
    }

    async fn lab_socks_connect(
        port: u16,
        host: &str,
        peer_port: u16,
    ) -> Result<(tokio::net::TcpStream, u8)> {
        let mut stream =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await?;
        ensure!(greeting == [5, 0], "SOCKS greeting failed");
        let mut cmd = vec![5, 1, 0];
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            cmd.push(1);
            cmd.extend_from_slice(&ip.octets());
        } else {
            cmd.extend_from_slice(&[3, u8::try_from(host.len())?]);
            cmd.extend_from_slice(host.as_bytes());
        }
        cmd.extend_from_slice(&peer_port.to_be_bytes());
        stream.write_all(&cmd).await?;
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await?;
        ensure!(
            reply[0] == 5 && reply[1] <= 8 && reply[2] == 0,
            "invalid SOCKS connection reply"
        );
        let length = match reply[3] {
            1 => 4,
            4 => 16,
            3 => usize::from(stream.read_u8().await?),
            _ => bail!("invalid SOCKS reply"),
        };
        let mut addr = vec![0; length + 2];
        stream.read_exact(&mut addr).await?;
        Ok((stream, reply[1]))
    }
    async fn socks_echo(port: u16, host: &str, peer_port: u16, marker: &[u8]) -> Result<()> {
        let (mut stream, reply) = lab_socks_connect(port, host, peer_port).await?;
        ensure!(reply == 0, "SOCKS domain connection failed");
        stream.write_all(marker).await?;
        let mut echo = vec![0; marker.len()];
        stream.read_exact(&mut echo).await?;
        ensure!(echo == marker, "SOCKS echo mismatch");
        Ok(())
    }
    async fn lab_http_connect(
        port: u16,
        host: &str,
        peer_port: u16,
    ) -> Result<(tokio::net::TcpStream, u16)> {
        let mut stream =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        stream
            .write_all(
                format!("CONNECT {host}:{peer_port} HTTP/1.1\r\nHost: {host}:{peer_port}\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            ensure!(header.len() < 4096, "HTTP reply oversized");
            header.push(stream.read_u8().await?);
        }
        let header = std::str::from_utf8(&header)?;
        let mut status = header
            .lines()
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        ensure!(
            status.next() == Some("HTTP/1.1"),
            "invalid HTTP CONNECT reply"
        );
        let code = status
            .next()
            .context("missing HTTP CONNECT status")?
            .parse()?;
        Ok((stream, code))
    }
    async fn http_echo(port: u16, host: &str, peer_port: u16, marker: &[u8]) -> Result<()> {
        let (mut stream, code) = lab_http_connect(port, host, peer_port).await?;
        ensure!(code == 200, "HTTP CONNECT failed");
        stream.write_all(marker).await?;
        let mut echo = vec![0; marker.len()];
        stream.read_exact(&mut echo).await?;
        ensure!(echo == marker, "HTTP echo mismatch");
        Ok(())
    }
    async fn lab_udp_send(
        port: u16,
        peer_port: u16,
        payload: &[u8],
    ) -> Result<(tokio::net::TcpStream, tokio::net::UdpSocket, [u8; 10])> {
        let mut stream =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await?;
        ensure!(greeting == [5, 0], "UDP SOCKS greeting failed");
        let udp = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let [hi, lo] = udp.local_addr()?.port().to_be_bytes();
        stream
            .write_all(&[5, 3, 0, 1, 127, 0, 0, 1, hi, lo])
            .await?;
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await?;
        ensure!(
            reply[0] == 5 && reply[1] == 0 && reply[3] == 1,
            "UDP ASSOCIATE failed"
        );
        let relay = u16::from_be_bytes([reply[8], reply[9]]);
        ensure!(relay != 0, "invalid local UDP relay");
        udp.connect((std::net::Ipv4Addr::LOCALHOST, relay)).await?;
        let [hi, lo] = peer_port.to_be_bytes();
        let header = [0, 0, 0, 1, 10, 0, 0, 1, hi, lo];
        let mut packet = header.to_vec();
        packet.extend_from_slice(payload);
        udp.send(&packet).await?;
        Ok((stream, udp, header))
    }
    async fn lab_udp_reply(port: u16, peer_port: u16, payload: &[u8]) -> Result<Vec<u8>> {
        let (_stream, udp, header) = lab_udp_send(port, peer_port, payload).await?;
        let mut got = [0u8; 1024];
        let n = udp.recv(&mut got).await?;
        ensure!(
            n >= 10 && got[..10] == header,
            "UDP response source is not the lab peer"
        );
        Ok(got[10..n].to_vec())
    }
    async fn udp_echo(port: u16, marker: &[u8]) -> Result<()> {
        ensure!(
            lab_udp_reply(port, 7778, marker).await? == marker,
            "UDP echo mismatch"
        );
        Ok(())
    }
    fn lab_dns_query(txn: u16) -> Vec<u8> {
        let mut query = txn.to_be_bytes().to_vec();
        query.extend_from_slice(
            b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04echo\x04test\x00\x00\x01\x00\x01",
        );
        query
    }
    async fn lab_dns(port: u16, txn: u16) -> Result<()> {
        let query = lab_dns_query(txn);
        let reply = lab_udp_reply(port, 53, &query).await?;
        ensure!(
            reply.len() == query.len() + 16
                && reply[..2] == txn.to_be_bytes()
                && reply[2..8] == [0x81, 0x80, 0, 1, 0, 1]
                && reply[12..query.len()] == query[12..]
                && reply.ends_with(&[10, 0, 0, 1]),
            "DNS answer or transaction did not match the lab peer"
        );
        Ok(())
    }
    async fn lab_traffic(manager: &Manager, ids: &[&str], phase: &str, dns_id: u16) -> Result<()> {
        let mut jobs = JoinSet::new();
        for id in ids {
            let instance = manager.registry.get(id)?;
            let marker = format!("trendproxy-isolated-{id}-{phase}").into_bytes();
            let m = marker.clone();
            let p = instance.socks_port;
            jobs.spawn(async move {
                timeout(
                    Duration::from_secs(15),
                    socks_echo(p, "echo.test", 7777, &m),
                )
                .await?
            });
            let m = marker.clone();
            let p = instance.http_port;
            jobs.spawn(async move {
                timeout(Duration::from_secs(15), http_echo(p, "echo.test", 7779, &m)).await?
            });
            let m = marker;
            let p = instance.socks_port;
            jobs.spawn(async move { timeout(Duration::from_secs(15), udp_echo(p, &m)).await? });
            jobs.spawn(async move { timeout(Duration::from_secs(15), lab_dns(p, dns_id)).await? });
        }
        while let Some(result) = jobs.join_next().await {
            result.context("lab request task failed")??;
        }
        Ok(())
    }

    async fn wait_lab_link_marker(peer: &mut Child, marker: &Path, present: bool) {
        timeout(Duration::from_secs(3), async {
            loop {
                assert!(peer.try_wait().unwrap().is_none(), "lab peer helper exited");
                if marker.try_exists().unwrap() == present {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("lab link marker {:?} did not change", marker.file_name()));
    }

    async fn lab_socks_refused(port: u16, host: &str, peer_port: u16) -> Result<()> {
        let (_stream, verdict) = lab_socks_connect(port, host, peer_port).await?;
        ensure!(verdict != 0, "SOCKS CONNECT accepted while peer blackholed");
        Ok(())
    }
    async fn lab_http_refused(port: u16, host: &str, peer_port: u16) -> Result<()> {
        let (_stream, code) = lab_http_connect(port, host, peer_port).await?;
        ensure!(code == 502, "HTTP CONNECT did not report upstream failure");
        Ok(())
    }
    async fn lab_dns_blackholed(port: u16) -> Result<()> {
        // Start the observation only after UDP ASSOCIATE and the DNS query
        // send succeed. No reply from the blackholed peer is the expected UDP
        // behavior. A read error or unexpected datagram fails the check.
        let (_stream, udp, _) = lab_udp_send(port, 53, &lab_dns_query(0x5452)).await?;
        let mut scratch = [0u8; 1024];
        ensure!(
            timeout(Duration::from_secs(24), udp.recv(&mut scratch))
                .await
                .is_err(),
            "expected no DNS reply or local UDP read error during peer interruption"
        );
        Ok(())
    }

    async fn assert_lab_engines_alive(manager: &Manager, before: &BTreeMap<String, u32>) {
        assert_eq!(
            &pids(manager).await,
            before,
            "lab engine identities changed"
        );
        for id in before.keys() {
            let slot = manager.tracked(id).unwrap();
            let mut runtime = slot.runtime.lock().await;
            assert!(
                runtime
                    .child
                    .as_mut()
                    .unwrap()
                    .try_wait()
                    .unwrap()
                    .is_none(),
                "lab engine exited during peer-only interruption"
            );
        }
    }

    async fn lab_peer_outage(manager: &Manager, peer: &mut Child, lab_dir: &Path) {
        let before = pids(manager).await;
        let target = manager.registry.get("lab1").unwrap();
        let localhost = std::net::Ipv4Addr::LOCALHOST;
        let canary = tokio::net::TcpListener::bind((localhost, 0)).await.unwrap();
        let canary_port = canary.local_addr().unwrap().port();
        // Show that the literal target is reachable by direct host TCP. A
        // proxy fallback to that path must hit the same listener.
        let direct = tokio::net::TcpStream::connect(canary.local_addr().unwrap())
            .await
            .unwrap();
        drop(
            timeout(Duration::from_secs(1), canary.accept())
                .await
                .unwrap()
                .unwrap(),
        );
        drop(direct);

        let pause = lab_dir.join("pause-peer1");
        let paused = lab_dir.join("peer1-paused");
        fs::write(&pause, b"").unwrap();
        wait_lab_link_marker(peer, &paused, true).await;
        assert_lab_engines_alive(manager, &before).await;
        // The proxy listeners must remain open; this is not the no-listener
        // path after child process exit. Do not equate a cached handshake or a
        // timeout with engine/process death.
        for port in [target.socks_port, target.http_port, target.info_port] {
            assert!(
                tokio::net::TcpStream::connect((localhost, port))
                    .await
                    .is_ok()
            );
        }

        let probes = async {
            // Await explicit protocol rejection instead of cancelling clients
            // before the engine's possible DNS (15s) + TCP (20s) timeouts.
            timeout(Duration::from_secs(40), async {
                tokio::try_join!(
                    lab_traffic(manager, &["lab2", "lab3"], "during-peer-loss", 0x5451),
                    lab_socks_refused(target.socks_port, "echo.test", 7777),
                    lab_http_refused(target.http_port, "echo.test", 7779),
                    lab_dns_blackholed(target.socks_port),
                    lab_socks_refused(target.socks_port, "127.0.0.1", canary_port),
                    lab_http_refused(target.http_port, "127.0.0.1", canary_port),
                )
            })
            .await??;
            lab_traffic(manager, &["lab2", "lab3"], "before-peer-return", 0x5455).await
        };
        tokio::select! {
            biased;
            result = canary.accept() => panic!("host TCP canary got a connection or failed: {}", result.is_ok()),
            result = probes => result.expect("proxy refusals, DNS silence and survivor traffic"),
        }
        wait_lab_link_marker(peer, &lab_dir.join("peer1-drop-observed"), true).await;
        assert!(
            timeout(Duration::from_millis(250), canary.accept())
                .await
                .is_err(),
            "a proxy connected directly to the host TCP canary"
        );
        assert_lab_engines_alive(manager, &before).await;

        fs::remove_file(pause).unwrap();
        wait_lab_link_marker(peer, &paused, false).await;
        lab_traffic(manager, &["lab1", "lab2", "lab3"], "peer-restored", 0x5453)
            .await
            .unwrap();
        assert_lab_engines_alive(manager, &before).await;
    }
    #[tokio::test]
    #[ignore = "requires pinned actual metrics engine and verified isolated lab peer helper"]
    async fn real_three_connected_lab_engines_traffic_isolation() {
        use std::os::unix::fs::PermissionsExt;
        let binary =
            std::env::var_os("TRENDPROXY_TEST_ENGINE").expect("set verified metrics engine");
        let lab_binary = std::env::var_os("TRENDPROXY_TEST_LAB").expect("set verified lab helper");
        let temp = tempfile::tempdir().unwrap();
        let lab_dir = temp.path().join("lab");
        fs::create_dir(&lab_dir).unwrap();
        fs::set_permissions(&lab_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut peer = tokio::process::Command::new(lab_binary)
            .args([
                "--exact",
                "trendproxy_three_peer_lab",
                "--ignored",
                "--nocapture",
            ])
            .env_clear()
            .env("TRENDPROXY_LAB_DIR", &lab_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        timeout(Duration::from_secs(15), async {
            while !lab_dir.join("ready").exists() {
                assert!(
                    peer.try_wait().unwrap().is_none(),
                    "isolated peer exited before ready"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let state_path = temp.path().join("state");
        let registry = Registry::open(&state_path).unwrap();
        let engine = Engine::new(PathBuf::from(binary.clone())).unwrap();
        assert_eq!(
            engine.verify_version().await.unwrap(),
            crate::engine::EngineFlavor::Metrics
        );
        let manager = Arc::new(Manager::new(registry, engine));
        assert!(
            manager
                .dispatch(Request::Import {
                    path: lab_dir.join("profiles"),
                    group: "lab".into()
                })
                .await
                .ok
        );
        assert!(manager.dispatch(Request::Start(Selector::All)).await.ok);
        assert_eq!(pids(&manager).await.len(), 3);
        timeout(Duration::from_secs(15), async {
            loop {
                let observations = manager.dispatch(Request::Test(Selector::All)).await;
                if observations.ok
                    && observations
                        .data
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|r| r["data"]["tunnel"] == "up")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("three real loopback handshakes");
        lab_traffic(&manager, &["lab1", "lab2", "lab3"], "before", 0x5450)
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                manager.dispatch(Request::Test(Selector::All)).await;
                let list = manager.dispatch(Request::List).await;
                if list.data.as_array().unwrap().iter().all(|r| {
                    r["traffic_kind"] == "inner_ip"
                        && r["tx_bytes"].as_u64().is_some_and(|n| n > 0)
                        && r["rx_bytes"].as_u64().is_some_and(|n| n > 0)
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("real per-instance counters");
        lab_peer_outage(&manager, &mut peer, &lab_dir).await;
        // Kill only the exact owned engine child. Other two retain their PIDs.
        let before = pids(&manager).await;
        {
            let slot = manager.tracked("lab1").unwrap();
            let mut runtime = slot.runtime.lock().await;
            let child = runtime.child.as_mut().unwrap();
            child.start_kill().unwrap();
            child.wait().await.unwrap();
        }
        manager
            .dispatch(Request::Test(Selector::Id("lab1".into())))
            .await;
        let failed = manager.registry.get("lab1").unwrap();
        assert!(
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, failed.socks_port))
                .await
                .is_err()
        );
        lab_traffic(&manager, &["lab2", "lab3"], "after-child-exit", 0x5454)
            .await
            .unwrap();
        let after = pids(&manager).await;
        assert_eq!(after.get("lab2"), before.get("lab2"));
        assert_eq!(after.get("lab3"), before.get("lab3"));
        assert!(
            manager
                .dispatch(Request::Stop(Selector::Id("lab1".into())))
                .await
                .ok
        );
        manager.shutdown().await.unwrap();
        let restored = Arc::new(Manager::new(
            Registry::open(&state_path).unwrap(),
            Engine::new(binary.into()).unwrap(),
        ));
        restored.restore().await.unwrap();
        assert_eq!(
            pids(&restored).await.into_keys().collect::<Vec<_>>(),
            ["lab2", "lab3"]
        );
        restored.shutdown().await.unwrap();
        fs::write(lab_dir.join("stop"), b"stop").unwrap();
        let result = timeout(Duration::from_secs(10), peer.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(result.success());
    }

    async fn pids(manager: &Manager) -> BTreeMap<String, u32> {
        let slots = short_lock(&manager.slots).clone();
        let mut result = BTreeMap::new();
        for (id, slot) in slots {
            if let Some(pid) = slot.runtime.lock().await.child.as_ref().and_then(Child::id) {
                result.insert(id, pid);
            }
        }
        result
    }

    fn fixture(root: &Path, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = root.join("fixture-engine");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    async fn after_lock_release<T>(claim: impl Fn() -> Result<T>) -> Result<T> {
        // Another test may have forked while the lock fd was open. CLOEXEC
        // closes that copy at exec, not fork. Bound this test-only wait and
        // return every other error unchanged (including the recovery fence).
        timeout(Duration::from_secs(2), async {
            loop {
                match claim() {
                    Err(error) if error.to_string() == "another daemon owns state" => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    result => return result,
                }
            }
        })
        .await
        .expect("daemon lock did not become available after owner release")
    }

    #[tokio::test]
    async fn competing_daemon_cannot_initialize_registry_before_ownership() {
        use std::os::unix::fs::DirBuilderExt;
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let owner = claim_daemon_state(&state).unwrap();
        let refused = Registry::open_claimed(&state, claim_daemon_state);
        assert!(refused.is_err());
        let files: Vec<_> = fs::read_dir(&state)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(files, ["daemon.lock"]);
        drop(owner);
        assert!(
            after_lock_release(|| Registry::open_claimed(&state, claim_daemon_state))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn unconfirmed_cleanup_refuses_successor_before_registry_access() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let (registry, lock) = Registry::open_claimed(&state, claim_daemon_state).unwrap();
        let owner = Arc::new(lock);
        let manager = Manager::new(registry, Engine::new(fixture(temp.path(), MOCK)).unwrap());
        let error = fence_unconfirmed_shutdown(&state, &manager, &owner)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("startup fenced"));
        assert_eq!(
            fs::metadata(state.join(UNCONFIRMED_SHUTDOWN))
                .unwrap()
                .mode()
                & 0o7777,
            0o600
        );
        drop(manager);
        drop(owner);

        // Also verify startup cannot create a fresh catalog under this
        // fence. Alter only the isolated synthetic test state.
        fs::remove_file(state.join("registry.toml")).unwrap();
        fs::remove_dir(state.join("configs")).unwrap();
        let error = after_lock_release(|| Registry::open_claimed(&state, claim_daemon_state))
            .await
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("verify prior processes"),
            "{error:#}"
        );
        assert!(!state.join("registry.toml").exists());
        assert!(!state.join("configs").exists());
        // No real process was ever launched in this unit test.
        fs::remove_file(state.join(UNCONFIRMED_SHUTDOWN)).unwrap();
        assert!(
            after_lock_release(|| Registry::open_claimed(&state, claim_daemon_state))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn daemon_lock_outlives_maintenance_and_client_drain() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let registry = Registry::open(&state).unwrap();
        let lock = Arc::new(acquire_daemon_lock(&state).unwrap());
        let manager = Arc::new(Manager::new(
            registry,
            Engine::new(fixture(temp.path(), MOCK)).unwrap(),
        ));
        let mut shutdown = manager.shutdown_signal.subscribe();
        let (finish_job, wait_job) = tokio::sync::oneshot::channel();
        let (job_done, wait_done) = tokio::sync::oneshot::channel();
        let (finish_client, wait_client) = tokio::sync::oneshot::channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            wait_job.await.unwrap();
            job_done.send(()).unwrap();
        });
        let mut clients = JoinSet::new();
        clients.spawn(async move {
            wait_client.await.unwrap();
        });

        timeout(Duration::from_secs(3), async {
            let state_for_drain = state.clone();
            let draining = tokio::spawn(async move {
                drain_daemon(&state_for_drain, lock, manager, jobs, clients).await
            });
            shutdown.wait_for(|&closed| closed).await.unwrap();
            assert!(
                acquire_daemon_lock(&state).is_err(),
                "maintenance not drained"
            );
            finish_job.send(()).unwrap();
            wait_done.await.unwrap();
            assert!(acquire_daemon_lock(&state).is_err(), "client not drained");
            finish_client.send(()).unwrap();
            draining.await.unwrap().unwrap();
            assert!(
                after_lock_release(|| acquire_daemon_lock(&state))
                    .await
                    .is_ok(),
                "drain completed"
            );
        })
        .await
        .expect("owned shutdown did not finish");
    }

    #[tokio::test]
    async fn provisional_child_is_owned_but_not_reported_running() {
        let child = tokio::process::Command::new("/bin/sleep")
            .arg("60")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut state = Runtime {
            child: Some(child),
            ..Runtime::default()
        };
        let slot = Slot::new("provisional".into(), None);
        slot.reap(&mut state, "provisional", Instant::now());
        assert!(state.child.is_some());
        assert_eq!(state.process(), "unknown");
        assert!(kill_owned(&mut state).await.unwrap());
        assert_eq!(state.process(), "stopped");
    }

    const MOCK: &str = include_str!("../tests/fixtures/mock_engine.py");

    #[tokio::test]
    async fn provider_preview_token_binds_provider_and_preserves_legacy_catalog() {
        let _ports = FIXTURE_PORTS.lock().await;
        let temp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&temp.path().join("state")).unwrap();
        let manager = Arc::new(Manager::new(
            registry,
            Engine::new(PathBuf::from("/bin/false")).unwrap(),
        ));
        let path = profiles(temp.path(), 9);
        let preview = manager
            .dispatch(Request::PreviewProviderImport {
                path: path.clone(),
                group: "lab".into(),
                provider: ProviderLabel::Mullvad,
                endpoint_ips: Vec::new(),
            })
            .await;
        assert!(preview.ok);
        let token = preview.data["token"].as_u64().unwrap();
        assert!(
            !manager
                .dispatch(Request::ImportProviderConfirmed {
                    path: path.clone(),
                    group: "lab".into(),
                    provider: ProviderLabel::Proton,
                    token,
                    endpoint_ips: Vec::new(),
                })
                .await
                .ok
        );
        assert!(
            !manager
                .dispatch(Request::ImportConfirmed {
                    path: path.clone(),
                    group: "lab".into(),
                    token
                })
                .await
                .ok
        );
        assert_eq!(manager.dispatch(Request::List).await.data, json!([]));
        assert!(
            manager
                .dispatch(Request::ImportProviderConfirmed {
                    path,
                    group: "lab".into(),
                    provider: ProviderLabel::Mullvad,
                    token,
                    endpoint_ips: Vec::new(),
                })
                .await
                .ok
        );
        let labels = manager.dispatch(Request::ProviderList).await;
        assert!(labels.ok);
        assert_eq!(labels.data["wireguard_labels"]["alpha"], "mullvad");
        assert_eq!(labels.data["upstreams"], json!([]));
        assert!(!manager.registry.get("alpha").unwrap().desired_running);
    }

    #[tokio::test]
    async fn pinned_provider_preview_revalidates_exact_bytes_and_pins() {
        let temp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&temp.path().join("state")).unwrap();
        let manager = Arc::new(Manager::new(
            registry,
            Engine::new(PathBuf::from("/bin/false")).unwrap(),
        ));
        let path = profiles(temp.path(), 9);
        let source = path.join("alpha.conf");
        let original = fs::read_to_string(&source)
            .unwrap()
            .replace("127.0.0.1:9", "vpn.fixture.invalid:9");
        fs::write(&source, &original).unwrap();
        let preview = |ips: &[&str]| {
            manager.dispatch(Request::PreviewProviderImport {
                path: path.clone(),
                group: "lab".into(),
                provider: ProviderLabel::Surfshark,
                endpoint_ips: ips.iter().map(|s| s.to_string()).collect(),
            })
        };
        let confirm = |token, ip: &str| {
            manager.dispatch(Request::ImportProviderConfirmed {
                path: path.clone(),
                group: "lab".into(),
                provider: ProviderLabel::Surfshark,
                token,
                endpoint_ips: vec![ip.to_owned()],
            })
        };
        let pin = "VPN.FIXTURE.INVALID.=2001:db8::42";
        for bad_pins in [
            vec![],
            vec!["vpn.fixture.invalid=0.0.0.0"],
            vec!["vpn.fixture.invalid=2001:db8::42", pin],
            vec![pin, "unused.fixture.invalid=192.0.2.42"],
        ] {
            let rejection = preview(&bad_pins).await;
            assert!(!rejection.ok);
            assert!(!rejection.data.to_string().contains("fixture.invalid"));
        }
        // A valid pin does not permit wg-quick hooks or activate the tunnel.
        fs::write(&source, original.replace("[Peer]", "PostUp = true\n[Peer]")).unwrap();
        assert!(!preview(&[pin]).await.ok);
        fs::write(&source, &original).unwrap();
        let dry = preview(&[pin]).await;
        assert!(dry.ok, "pin preview failed: {:?}", dry.data);
        assert_eq!(dry.data["rows"].as_array().unwrap().len(), 3);
        let token = dry.data["token"].as_u64().unwrap();
        assert!(!confirm(token, "vpn.fixture.invalid=192.0.2.42").await.ok);
        // Preserve the exact-source guarantee even when replacement yields
        // the same managed bytes (hostnames compare case-insensitively).
        fs::write(&source, original.replace("vpn.fixture", "VPN.fixture")).unwrap();
        assert!(!confirm(token, pin).await.ok);
        assert!(manager.registry.list().unwrap().is_empty());

        fs::write(&source, &original).unwrap();
        let token = preview(&[pin]).await.data["token"].as_u64().unwrap();
        assert!(confirm(token, "vpn.fixture.invalid=2001:db8::42").await.ok);
        let alpha = manager.registry.get("alpha").unwrap();
        let copy = fs::read_to_string(&alpha.config_path).unwrap();
        assert_eq!(
            copy,
            original.replace("vpn.fixture.invalid:9", "[2001:db8::42]:9")
        );
        assert_eq!(fs::read_to_string(&source).unwrap(), original);
        assert!(!alpha.desired_running);
        let labels = manager.dispatch(Request::ProviderList).await;
        assert_eq!(labels.data["wireguard_labels"]["alpha"], "surfshark");
    }

    #[tokio::test]
    async fn fixture_three_independent_children_and_durable_stop() {
        let _ports = FIXTURE_PORTS.lock().await;
        let temp = tempfile::tempdir().unwrap();
        let fixture = fixture(temp.path(), MOCK);
        let registry = Registry::open(&temp.path().join("state")).unwrap();
        let manager = Arc::new(Manager::new(
            registry,
            Engine::new(fixture.clone()).unwrap(),
        ));
        let dir = profiles(temp.path(), 9);
        let preview = manager
            .dispatch(Request::PreviewImport {
                path: dir.clone(),
                group: "lab".into(),
            })
            .await;
        assert!(preview.ok);
        let token = preview.data["token"].as_u64().unwrap();
        assert_eq!(preview.data["rows"].as_array().unwrap().len(), 3);
        assert_eq!(manager.dispatch(Request::List).await.data, json!([]));
        assert!(
            !manager
                .dispatch(Request::ImportConfirmed {
                    path: dir.clone(),
                    group: "lab".into(),
                    token: token ^ 1
                })
                .await
                .ok
        );
        assert!(
            manager
                .dispatch(Request::ImportConfirmed {
                    path: dir,
                    group: "lab".into(),
                    token
                })
                .await
                .ok
        );
        // Deterministically pause a Start after catalog selection but
        // before it obtains a slot/fence receiver. A later durable Stop
        // must still supersede that old admission on first execution.
        let late_start = manager.admit().unwrap();
        let selected = Manager::select(
            manager.store(Registry::list).await.unwrap(),
            &Selector::Id("alpha".into()),
        )
        .unwrap()
        .into_iter()
        .map(|instance| instance.id)
        .collect();
        assert!(
            manager
                .dispatch(Request::Stop(Selector::Id("alpha".into())))
                .await
                .ok
        );
        let stale = manager
            .run_batch(Action::Start, selected, late_start.sequence)
            .await;
        assert!(!stale.ok);
        assert!(pids(&manager).await.is_empty());
        assert!(!manager.registry.get("alpha").unwrap().desired_running);
        assert!(!temp.path().join("launches").exists());
        drop(late_start);

        let (first, second) = tokio::join!(
            manager.dispatch(Request::Start(Selector::Group("lab".into()))),
            manager.dispatch(Request::Start(Selector::All)),
        );
        assert!(first.ok && second.ok, "{first:?}; {second:?}");
        for (a, b) in first
            .data
            .as_array()
            .unwrap()
            .iter()
            .zip(second.data.as_array().unwrap())
        {
            assert_ne!(a["data"]["changed"], b["data"]["changed"]);
        }
        let initial = pids(&manager).await;
        assert_eq!(initial.len(), 3);
        assert!(manager.dispatch(Request::Start(Selector::All)).await.ok);
        assert_eq!(pids(&manager).await, initial);
        assert!(
            !manager
                .dispatch(Request::Start(Selector::Ids(vec![
                    "alpha".into(),
                    "missing".into()
                ])))
                .await
                .ok
        );
        assert!(
            !manager
                .dispatch(Request::Stop(Selector::Ids(vec![
                    "beta".into(),
                    "beta".into()
                ])))
                .await
                .ok
        );

        let result = manager.dispatch(Request::Test(Selector::All)).await;
        assert!(result.ok);
        for row in result.data.as_array().unwrap() {
            assert_eq!(row["data"]["process"], "running");
            assert_eq!(row["data"]["tunnel"], "down");
            assert_eq!(row["data"]["internet"], "unknown");
        }
        let snapshot = manager.dispatch(Request::List).await;
        assert_eq!(snapshot.data[0]["tunnel"], "down");
        assert!(
            snapshot.data[0]["rss_bytes"]
                .as_u64()
                .is_some_and(|n| n > 0)
        );
        assert!(snapshot.data[0]["rx_bytes"].is_null());
        assert!(snapshot.data[0]["exit_ip"].is_null());
        assert_eq!(snapshot.data[0]["restart_count"], 0);
        assert!(
            !manager
                .dispatch(Request::Delete { id: "beta".into() })
                .await
                .ok
        );

        assert!(
            manager
                .dispatch(Request::Restart(Selector::Id("alpha".into())))
                .await
                .ok
        );
        let restarted = pids(&manager).await;
        assert_eq!(restarted.len(), 3);
        assert_ne!(restarted["alpha"], initial["alpha"]);
        assert_eq!(restarted["beta"], initial["beta"]);
        assert!(
            manager
                .dispatch(Request::Stop(Selector::Id("alpha".into())))
                .await
                .ok
        );
        assert!(!manager.registry.get("alpha").unwrap().desired_running);
        let edited = manager
            .dispatch(Request::Edit {
                id: "alpha".into(),
                name: Some("Renamed".into()),
                group: None,
                country: Some("JP".into()),
                tags: Some(vec!["example".into()]),
            })
            .await;
        assert!(edited.ok);
        assert_eq!(edited.data["country"], "JP");

        // Record a real child exit and verify the backoff uses the injected
        // clock without sleeping. Both other profiles retain their intent.
        let gamma = manager.tracked("gamma").unwrap();
        {
            let mut state = gamma.runtime.lock().await;
            let child = state.child.as_mut().unwrap();
            child.start_kill().unwrap();
            child.wait().await.unwrap();
        }
        let mut jobs = JoinSet::new();
        let crash = Instant::now();
        manager.schedule_maintenance(&mut jobs, crash, HostLink::Unknown);
        while jobs.join_next().await.is_some() {}
        let down = manager.dispatch(Request::List).await;
        assert_eq!(down.data[2]["process"], "stopped");
        assert_eq!(down.data[2]["recovery"], "scheduled");
        manager.schedule_maintenance(&mut jobs, crash + Duration::from_secs(4), HostLink::Unknown);
        while jobs.join_next().await.is_some() {}
        assert_eq!(pids(&manager).await.len(), 1);
        manager.schedule_maintenance(&mut jobs, crash + Duration::from_secs(7), HostLink::Down);
        while jobs.join_next().await.is_some() {}
        let waiting = manager.dispatch(Request::List).await;
        assert_eq!(waiting.data[2]["recovery"], "waiting_host_link");
        assert_eq!(waiting.data[2]["restart_count"], 0);
        assert!(!pids(&manager).await.contains_key("gamma"));
        manager.schedule_maintenance(&mut jobs, crash + Duration::from_secs(7), HostLink::Unknown);
        while jobs.join_next().await.is_some() {}
        let recovered = pids(&manager).await;
        assert_eq!(recovered["beta"], initial["beta"]);
        assert_ne!(recovered["gamma"], initial["gamma"]);
        assert_eq!(
            manager.dispatch(Request::List).await.data[2]["restart_count"],
            1
        );

        // An explicitly stopped profile cancels a scheduled recovery.
        {
            let mut state = gamma.runtime.lock().await;
            let child = state.child.as_mut().unwrap();
            child.start_kill().unwrap();
            child.wait().await.unwrap();
        }
        manager.schedule_maintenance(&mut jobs, Instant::now(), HostLink::Unknown);
        while jobs.join_next().await.is_some() {}
        assert!(
            manager
                .dispatch(Request::Stop(Selector::Id("gamma".into())))
                .await
                .ok
        );
        manager.schedule_maintenance(
            &mut jobs,
            Instant::now() + RECOVERY_WINDOW,
            HostLink::Unknown,
        );
        while jobs.join_next().await.is_some() {}
        assert!(!pids(&manager).await.contains_key("gamma"));

        manager.shutdown().await.unwrap();
        let registry = Registry::open(&temp.path().join("state")).unwrap();
        let restored = Arc::new(Manager::new(registry, Engine::new(fixture).unwrap()));
        restored.restore().await.unwrap();
        assert_eq!(
            pids(&restored).await.into_keys().collect::<Vec<_>>(),
            ["beta"]
        );
        let old = restored.admit().unwrap();
        assert!(
            restored
                .dispatch(Request::Delete { id: "alpha".into() })
                .await
                .ok
        );
        restored.collect_retired_slots();
        assert!(
            restored.tracked("alpha").is_some(),
            "stale admission still outstanding"
        );
        assert!(
            !restored
                .run_batch(Action::Start, vec!["alpha".into()], old.sequence)
                .await
                .ok
        );
        drop(old);
        restored.collect_retired_slots();
        assert!(restored.tracked("alpha").is_none());
        let catalog = temp.path().join("state/registry.toml");
        let backup = fs::read(&catalog).unwrap();
        fs::write(&catalog, b"invalid registry").unwrap();
        let result = restored
            .dispatch(Request::Stop(Selector::Id("beta".into())))
            .await;
        assert!(!result.ok);
        assert_eq!(result.data[0]["process_stopped"], true);
        assert!(pids(&restored).await.is_empty());
        fs::write(&catalog, &backup).unwrap();
        assert!(
            restored
                .dispatch(Request::Stop(Selector::Id("beta".into())))
                .await
                .ok
        );
        restored.shutdown().await.unwrap();
    }

    async fn through_handler(manager: &Arc<Manager>, req: Request) -> Reply {
        let (mut client, server) = tokio::io::duplex(8192);
        let manager = Arc::clone(manager);
        let task = tokio::spawn(handle(server, manager));
        let mut wire = serde_json::to_vec(&req).unwrap();
        wire.push(b'\n');
        client.write_all(&wire).await.unwrap();
        let reply: Reply = serde_json::from_slice(&read_frame(client).await.unwrap()).unwrap();
        task.await.unwrap().unwrap();
        reply
    }

    #[tokio::test]
    async fn unrelated_list_completes_while_an_engine_check_is_stalled() {
        let _ports = FIXTURE_PORTS.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        let script = MOCK.replace(
            "if args.check:",
            "if args.check:\n        if config.stem == 'alpha':\n            (BASE / 'checking-alpha').touch()\n            time.sleep(2)",
        );
        let engine = fixture(tmp.path(), &script);
        let registry = Registry::open(&tmp.path().join("state")).unwrap();
        registry
            .import_dir(&profiles(tmp.path(), 9), "lab")
            .unwrap();
        let manager = Arc::new(Manager::new(registry, Engine::new(engine).unwrap()));
        assert!(
            through_handler(&manager, Request::Start(Selector::Id("beta".into())))
                .await
                .ok
        );
        let owner = Arc::clone(&manager);
        let start = tokio::spawn(async move {
            through_handler(&owner, Request::Start(Selector::Id("alpha".into()))).await
        });
        timeout(Duration::from_secs(2), async {
            while !tmp.path().join("checking-alpha").exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let list = timeout(
            Duration::from_millis(300),
            through_handler(&manager, Request::List),
        )
        .await
        .expect("unrelated List was blocked by slow engine check");
        assert_eq!(list.data[0]["process"], "starting");
        assert_eq!(list.data[1]["process"], "running");
        let stopped = timeout(
            Duration::from_millis(500),
            through_handler(&manager, Request::Stop(Selector::Id("beta".into()))),
        )
        .await
        .expect("unrelated Stop was blocked by slow engine check");
        assert!(stopped.ok);
        assert!(!start.is_finished(), "fixture must still be stalled");
        let cancelled = timeout(
            Duration::from_millis(500),
            through_handler(&manager, Request::Stop(Selector::Id("alpha".into()))),
        )
        .await
        .expect("Stop did not cancel config-check stage");
        assert!(cancelled.ok);
        assert!(!start.await.unwrap().ok);
        assert!(pids(&manager).await.is_empty());
        assert!(!manager.registry.get("alpha").unwrap().desired_running);
        manager.shutdown().await.unwrap();
    }

    #[test]
    fn recovery_uses_bounded_backoff_and_rolling_budget() {
        let mut state = Recovery::default();
        let first = Instant::now();
        let mut now = first;
        for attempt in 0..5 {
            state.failure(now, 0);
            let due = state.due.unwrap();
            assert_eq!(due.duration_since(now), Duration::from_secs(5 << attempt));
            assert!(!state.ready(due - Duration::from_millis(1)));
            assert!(state.ready(due));
            state.begin(due);
            now = due;
        }
        state.failure(now, 0);
        assert!(!state.ready(state.due.unwrap()));
        assert!(state.limited);
        assert_eq!(state.due, Some(first + MIN_BACKOFF + RECOVERY_WINDOW));
        assert!(state.ready(state.due.unwrap()));
        state.begin(state.due.unwrap());
        assert_eq!(state.total, 6);
        state.failures = u32::MAX;
        state.failure(now, u64::MAX);
        assert_eq!(state.due.unwrap() - now, MAX_BACKOFF);
        state.reset();
        assert!(state.due.is_none());
        assert_eq!(state.attempts.len(), MAX_RECOVERIES);
    }

    #[test]
    fn scheduled_failures_require_three_polls_and_tunnel_needs_link() {
        let mut state = Runtime {
            recover: true,
            ..Runtime::default()
        };
        let now = Instant::now();
        for _ in 0..4 {
            assert!(state.observe_health(None, false, now, "alpha").is_none());
        }
        assert_eq!(state.local_failures, 0);
        for n in 1..=2 {
            assert!(
                state
                    .observe_health(None, true, now + HEALTH_INTERVAL * n, "alpha")
                    .is_none()
            );
        }
        assert!(state.recovery.due.is_none());
        assert!(
            state
                .observe_health(None, true, now + HEALTH_INTERVAL * 3, "alpha")
                .is_some()
        );
        assert!(state.recovery.due.is_some());
        assert!(
            state.recovery_allowed(),
            "unknown host does not hide local process failure"
        );

        let down = || {
            Some(Health {
                status: TunnelStatus::Down,
                handshake_age_secs: None,
                traffic: None,
            })
        };
        for n in 4..=9 {
            assert!(
                state
                    .observe_health(down(), true, now + HEALTH_INTERVAL * n, "alpha")
                    .is_none()
            );
        }
        assert!(
            state.recovery.due.is_none(),
            "unknown link never triggers a tunnel-only retry"
        );
        assert_eq!(state.local_failures, 0);
        state.set_host_link(HostLink::Up);
        for n in 10..=11 {
            assert!(
                state
                    .observe_health(down(), true, now + HEALTH_INTERVAL * n, "alpha")
                    .is_none()
            );
        }
        assert!(
            state
                .observe_health(down(), true, now + HEALTH_INTERVAL * 12, "alpha")
                .is_some()
        );
        assert!(state.recovery.tunnel_only);
        state.set_host_link(HostLink::Down);
        assert!(state.recovery.due.is_none());
        assert!(!state.recovery_allowed());
        assert_eq!(state.tunnel_failures, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_link_observation_is_not_internet_probe() {
        assert_eq!(classify_link(Some("1"), Some("up")), HostLink::Up);
        assert_eq!(classify_link(Some("0"), None), HostLink::Down);
        assert_eq!(classify_link(None, Some("lowerlayerdown")), HostLink::Down);
        assert_eq!(classify_link(Some("1"), Some("unknown")), HostLink::Unknown);
        assert_eq!(classify_link(None, None), HostLink::Unknown);
        assert_eq!(classify_link(Some("0"), Some("up")), HostLink::Unknown);
        assert_eq!(classify_link(Some("1"), Some("down")), HostLink::Unknown);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_metrics_parse_kernel_fields_and_reject_pid_reuse() {
        let now = Instant::now();
        let stat =
            "123 (contains ) spaces) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22";
        let sample = parse_proc_stat(stat, now, 4096).unwrap();
        assert_eq!(sample.cpu_ticks, 11 + 12);
        assert_eq!(sample.start_ticks, 19);
        assert_eq!(sample.rss_bytes, 21 * 4096);
        let after = ProcSample {
            at: now + Duration::from_secs(1),
            cpu_ticks: sample.cpu_ticks + sysconf(libc::_SC_CLK_TCK).unwrap(),
            ..sample
        };
        assert_eq!(cpu_percent(sample, after), Some(100.0));
        assert_eq!(
            cpu_percent(
                sample,
                ProcSample {
                    start_ticks: 20,
                    ..after
                }
            ),
            None
        );
        assert!(parse_proc_stat("broken", now, 4096).is_none());
    }
}

#[cfg(test)]
mod rate_tests {
    use super::*;
    #[test]
    fn rate_requires_two_monotonic_samples() {
        let health = |rx, tx| Health {
            status: TunnelStatus::Up,
            handshake_age_secs: Some(1),
            traffic: Some(crate::engine::Traffic {
                kind: "inner_ip".into(),
                rx_bytes: rx,
                tx_bytes: tx,
            }),
        };
        let a = health(100, 200);
        let b = health(300, 400);
        let reset = health(1, 2);
        assert_eq!(
            rate_between(Some(&a), Some(&b), Duration::from_secs(2)),
            Some((100, 100))
        );
        assert!(rate_between(None, Some(&a), Duration::from_secs(2)).is_none());
        assert!(rate_between(Some(&b), Some(&reset), Duration::from_secs(2)).is_none());
        assert!(rate_between(Some(&a), Some(&b), Duration::from_millis(200)).is_none());
    }
}
