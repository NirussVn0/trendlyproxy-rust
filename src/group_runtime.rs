//! Group listeners and runtime integration. Never resolve or dial a client
//! destination locally: the only connector is relay::serve_session.
use super::*;
use crate::group_policy::{
    Clock, GroupPolicy, HealthSample, LocalDay, MAX_HEALTH_AGE, Member, PolicyState,
};
use crate::registry::group_store::{GroupCatalog, StoredGroup};
use crate::registry::providers::{ProviderStore, UpstreamDraft, UpstreamProtocol};
use crate::relay::{self, Lease, Protocol, ProxyAuth, Upstream};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Weak;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

pub(super) const GROUP_SESSIONS: usize = 128;
const PROBE_INTERVAL: Duration = Duration::from_secs(30);
const FRESH: Duration = MAX_HEALTH_AGE;

#[derive(Default)]
pub(super) struct RelayGate {
    epoch: u64,
    blocked: bool,
    minimum: Option<Instant>,
    current: Option<(Instant, watch::Sender<bool>)>,
    pin: Option<Arc<crate::process_pin::ProcessPin>>,
}
impl RelayGate {
    pub(super) fn reset(&mut self, blocked: bool) {
        self.revoke();
        self.epoch = self.epoch.checked_add(1).unwrap_or(0);
        self.blocked = blocked || self.epoch == 0;
        if blocked {
            self.pin = None;
        }
        self.minimum = Some(Instant::now());
    }
    pub(super) fn attach_pin(&mut self, child: &Child) {
        self.pin = crate::process_pin::ProcessPin::capture(child)
            .ok()
            .map(Arc::new);
    }
    pub(super) fn process_alive(&self) -> bool {
        self.pin.as_ref().is_some_and(|pin| pin.alive())
    }
    fn live_guard(&self) -> Option<Arc<dyn Fn() -> bool + Send + Sync>> {
        let pin = Arc::clone(self.pin.as_ref()?);
        Some(Arc::new(move || pin.alive()))
    }
    pub(super) fn revoke(&mut self) {
        if let Some((_, tx)) = self.current.take() {
            tx.send_replace(true);
        }
    }
    pub(super) fn observe(&mut self, at: Option<Instant>, healthy: bool) {
        let at = at.filter(|at| {
            self.minimum.is_none_or(|minimum| *at >= minimum)
                && Instant::now()
                    .checked_duration_since(*at)
                    .is_some_and(|age| age <= FRESH)
        });
        if self.blocked || !healthy || at.is_none() || self.epoch == 0 {
            self.revoke();
        } else if let Some(at) = at {
            if let Some((last, _)) = &mut self.current {
                *last = at;
            } else {
                self.current = Some((at, watch::channel(false).0));
            }
        }
    }
    pub(super) fn expire(&mut self, now: Instant) {
        if self.pin.as_ref().is_some_and(|pin| !pin.alive()) {
            self.revoke();
        }
        if self.current.as_ref().is_some_and(|(at, _)| {
            now.checked_duration_since(*at)
                .is_none_or(|age| age > FRESH)
        }) {
            self.revoke();
        }
    }
    fn sample(&mut self) -> Option<(HealthSample, watch::Receiver<bool>)> {
        self.expire(Instant::now());
        self.current.as_ref().map(|(at, tx)| {
            (
                HealthSample {
                    generation: self.epoch,
                    checked_at: *at,
                    healthy: true,
                },
                tx.subscribe(),
            )
        })
    }
}

struct Candidate {
    id: String,
    group: String,
    desired: bool,
    generation: u64,
    health: Option<HealthSample>,
}
impl Candidate {
    fn view(&self) -> Member<'_> {
        Member {
            id: &self.id,
            group: &self.group,
            desired_running: self.desired,
            generation: self.generation,
            health: self.health,
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct SharedGate(Arc<ShortMutex<RelayGate>>);
impl SharedGate {
    fn reset(&self, blocked: bool) {
        short_lock(&self.0).reset(blocked)
    }
    fn revoke(&self) {
        short_lock(&self.0).revoke()
    }
    pub(super) fn expire(&self, now: Instant) {
        short_lock(&self.0).expire(now)
    }
    fn sample(&self) -> Option<(HealthSample, watch::Receiver<bool>)> {
        short_lock(&self.0).sample()
    }
    fn epoch(&self) -> u64 {
        short_lock(&self.0).epoch
    }
    fn blocked(&self) -> bool {
        short_lock(&self.0).blocked
    }
    fn observe(&self, at: Option<Instant>, healthy: bool) {
        short_lock(&self.0).observe(at, healthy)
    }
}
struct RunningCustom {
    gate: SharedGate,
    last_probe: Option<Instant>,
    probing: bool,
    probe_cancel: watch::Sender<bool>,
    result: Option<ProbeResult>,
    probe_failed: bool,
    failures: u32,
    retry_at: Option<Instant>,
}
impl RunningCustom {
    fn new(gate: SharedGate) -> Self {
        gate.reset(false);
        Self {
            gate,
            last_probe: None,
            probing: false,
            probe_cancel: watch::channel(false).0,
            result: None,
            probe_failed: false,
            failures: 0,
            retry_at: None,
        }
    }
    fn reset(&mut self, blocked: bool) {
        self.probe_cancel.send_replace(true);
        self.probe_cancel = watch::channel(blocked).0;
        self.gate.reset(blocked);
        self.probing = false;
        self.last_probe = None;
        self.result = None;
        self.probe_failed = false;
        self.failures = 0;
        self.retry_at = None;
    }
}

fn custom_retry(id: &str, failures: u32) -> Duration {
    let base = 5u64
        .saturating_mul(1u64 << failures.saturating_sub(1).min(6))
        .min(300);
    let jitter = jitter_seed(id, failures) % (base / 4 + 1);
    Duration::from_secs((base + jitter).min(300))
}
struct Listener {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
pub(super) struct GroupHub {
    catalog: GroupCatalog,
    listeners: BTreeMap<String, Listener>,
    views: BTreeMap<String, Value>,
    selected: BTreeMap<String, Option<(String, u64)>>,
    custom: BTreeMap<String, RunningCustom>,
    failed: bool,
    closing: bool,
    last_tick: Option<Instant>,
}

fn clock() -> Result<Clock> {
    let unix_seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    Ok(Clock {
        monotonic: Instant::now(),
        unix_seconds,
        local_day: local_clock(unix_seconds),
    })
}
fn civil_day(year: i32, month: u32, day: u32) -> Option<i32> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i32::try_from(era * 146097 + doe - 719468).ok()
}
#[cfg(unix)]
fn local_clock(secs: u64) -> Option<LocalDay> {
    let timestamp: libc::time_t = secs.try_into().ok()?;
    // SAFETY: localtime_r writes to provided initialized storage and is
    // reentrant; the returned pointer is only checked for null.
    let mut time: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&timestamp, &mut time) }.is_null() {
        return None;
    }
    Some(LocalDay {
        day: civil_day(
            time.tm_year.checked_add(1900)?,
            u32::try_from(time.tm_mon + 1).ok()?,
            u32::try_from(time.tm_mday).ok()?,
        )?,
        minute: u16::try_from(time.tm_hour.checked_mul(60)?.checked_add(time.tm_min)?).ok()?,
    })
}
#[cfg(windows)]
fn local_clock(_secs: u64) -> Option<LocalDay> {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut time: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: valid writable SYSTEMTIME pointer for GetLocalTime.
    unsafe {
        GetLocalTime(&mut time);
    }
    Some(LocalDay {
        day: civil_day(time.wYear.into(), time.wMonth.into(), time.wDay.into())?,
        minute: time.wHour.checked_mul(60)?.checked_add(time.wMinute)?,
    })
}

fn as_upstream(draft: &UpstreamDraft) -> Result<Upstream> {
    let protocol = match draft.protocol() {
        UpstreamProtocol::Socks5 => Protocol::Socks5,
        UpstreamProtocol::HttpConnect => Protocol::HttpConnect,
    };
    ensure!(
        !(draft.socket_addr().ip().to_canonical().is_loopback()
            && (22000..=22999).contains(&draft.socket_addr().port())),
        "upstream cannot target local group endpoint range"
    );
    let auth = draft
        .credentials()
        .map(|(u, p)| ProxyAuth::new(u.to_owned(), p.to_owned()))
        .transpose()?;
    Upstream::new(protocol, draft.socket_addr(), auth)
}

async fn probe_through(probe: &Probe, upstream: Upstream) -> Result<ProbeResult> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|_| anyhow!("probe token RNG unavailable"))?;
    use std::fmt::Write as _;
    let mut token = String::with_capacity(64);
    for b in random {
        write!(token, "{b:02x}").map_err(|_| anyhow!("encode probe token"))?;
    }
    let local_token = token.clone();
    let (cancel, rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        if let Ok((client, _)) = listener.accept().await {
            let _ = relay::serve_probe_session(client, "probe", &local_token, || async move {
                Some(Lease {
                    upstream,
                    revoked: rx,
                })
            })
            .await;
        }
    });
    let result = probe.check_authenticated(port, &token).await;
    cancel.send_replace(true);
    tasks.shutdown().await;
    result
}

impl Manager {
    fn new_custom_runtime(&self, id: &str) -> RunningCustom {
        let gate = short_lock(&self.custom_gates)
            .entry(id.to_owned())
            .or_default()
            .clone();
        RunningCustom::new(gate)
    }
    async fn candidates(&self, hub: &mut GroupHub) -> Result<Vec<Candidate>> {
        let instances = self.store(Registry::list).await?;
        let mut candidates = Vec::new();
        for instance in instances {
            let slot = self.tracked(&instance.id);
            let sample = slot.as_ref().and_then(|slot| {
                let mut gate = short_lock(&slot.relay_gate);
                if gate.process_alive() {
                    gate.sample()
                } else {
                    None
                }
            });
            let (health, generation) = sample.map_or((None, 0), |(h, _)| (Some(h), h.generation));
            candidates.push(Candidate {
                id: instance.id,
                group: instance.group,
                desired: instance.desired_running,
                generation,
                health,
            });
        }
        let custom = match self.store(|r| ProviderStore::new(r).list_upstreams()).await {
            Ok(rows) => rows,
            Err(_) => {
                for runtime in hub.custom.values_mut() {
                    runtime.gate.revoke();
                }
                Vec::new()
            }
        };
        for meta in custom {
            let id = format!("upstream:{}", meta.id);
            // Do not load credential bytes for stopped or stale upstreams.
            let sample = hub
                .custom
                .get_mut(&meta.id)
                .and_then(|runtime| runtime.gate.sample());
            let (health, generation) = sample
                .filter(|_| meta.desired_running)
                .map_or((None, 0), |(h, _)| (Some(h), h.generation));
            candidates.push(Candidate {
                id,
                group: meta.group,
                desired: meta.desired_running,
                generation,
                health,
            });
        }
        Ok(candidates)
    }

    fn update_group_probe_ids(&self, hub: &GroupHub, candidates: &[Candidate]) {
        let names: BTreeSet<&str> = hub
            .catalog
            .entries()
            .iter()
            .map(|r| r.policy.group.as_str())
            .collect();
        let ids = candidates
            .iter()
            .filter(|c| {
                c.desired && !c.id.starts_with("upstream:") && names.contains(c.group.as_str())
            })
            .map(|c| c.id.clone())
            .collect();
        *short_lock(&self.group_probe_ids) = ids;
    }

    async fn save_group_catalog(&self, hub: &mut GroupHub, proposed: GroupCatalog) -> Result<()> {
        let to_save = proposed.clone();
        if self.store(move |r| r.save_groups(&to_save)).await.is_err() {
            // Visibility is uncertain if rename succeeded but directory fsync
            // failed. Refuse every route until a clean restart rereads disk.
            hub.failed = true;
            for listener in hub.listeners.values() {
                listener.stop.send_replace(true);
            }
            bail!("group persistence failed; endpoints blocked until restart");
        }
        hub.catalog = proposed;
        if hub.catalog.entries().is_empty() {
            short_lock(&self.group_probe_ids).clear();
        }
        self.group_enabled
            .store(!hub.catalog.entries().is_empty(), Ordering::Relaxed);
        Ok(())
    }

    async fn decision(
        &self,
        hub: &mut GroupHub,
        name: &str,
        rollback: bool,
        candidates: &[Candidate],
    ) -> Result<Option<(String, u64)>> {
        ensure!(!hub.failed && !hub.closing, "groups unavailable");
        let mut group = hub
            .catalog
            .get(name)
            .cloned()
            .context("unknown group endpoint")?;
        let members = candidates.iter().map(Candidate::view).collect::<Vec<_>>();
        let clock = clock()?;
        let decision = if rollback {
            group.state.rollback(&group.policy, clock, &members)
        } else {
            group.state.evaluate(&group.policy, clock, &members)
        };
        let chosen = decision
            .selected
            .zip(decision.generation)
            .map(|(id, generation)| (id.to_owned(), generation));
        let audit_id = format!("group-{}", group.socks_port);
        let mut status = Self::group_listener_view(&hub.listeners, &group);
        status["audit_id"] = json!(audit_id);
        status["selected"] = json!(decision.selected);
        status["reason"] = json!(decision.reason);
        status["next_rotation"] = json!(decision.next);
        status["next_candidate"] = json!(decision.next_candidate);
        let mut proposed = hub.catalog.clone();
        proposed.put(group)?;
        if decision.state_changed {
            self.save_group_catalog(hub, proposed).await?;
        } else {
            // Retain ephemeral timer anchors and last route across evaluations
            // without rewriting disk just because freshness changed.
            hub.catalog = proposed;
        }
        if decision.switched
            && let Some(sink) = &self.event_sink
        {
            let event = match decision.reason {
                crate::group_policy::Reason::Failover => "group failover to verified proxy",
                crate::group_policy::Reason::Scheduled => "group scheduled rotation",
                crate::group_policy::Reason::Rollback => "group selection rolled back",
                _ if chosen.is_none() => "group route blocked; no admissible proxy",
                _ => "group route changed; verified proxy",
            };
            sink.record(&audit_id, event);
        }
        hub.views.insert(name.to_owned(), status);
        hub.selected.insert(name.to_owned(), chosen.clone());
        Ok(chosen)
    }

    async fn select_group(self: &Arc<Self>, group: &str) -> Option<Lease> {
        if *self.shutdown_signal.borrow() {
            return None;
        }
        let mut hub = self.groups.lock().await;
        if hub.closing || hub.failed {
            return None;
        }
        // Admission is read-only: a client handshake timeout must never
        // cancel a disk-writing policy update. Only daemon-owned maintenance
        // and control requests publish selection changes.
        let (id, generation) = hub.selected.get(group)?.clone()?;
        let lease = if let Some(raw_id) = id.strip_prefix("upstream:") {
            let owned = raw_id.to_owned();
            let draft = match self
                .store(move |r| ProviderStore::new(r).load_upstream(&owned))
                .await
            {
                Ok(draft) => draft,
                Err(_) => {
                    hub.custom.get_mut(raw_id)?.gate.revoke();
                    return None;
                }
            };
            if !draft.metadata().desired_running || draft.metadata().group != group {
                hub.custom.get_mut(raw_id)?.gate.revoke();
                return None;
            }
            let (sample, revoked) = hub.custom.get_mut(raw_id)?.gate.sample()?;
            if sample.generation != generation {
                return None;
            }
            Lease {
                upstream: as_upstream(&draft).ok()?,
                revoked,
            }
        } else {
            let slot = self.tracked(&id)?;
            // Block racing Stop, edit, launch. Verify exact durable selection.
            let _intent = slot.intent.try_lock().ok()?;
            let actual = self.store(move |r| r.get_metadata(&id)).await.ok()?;
            if actual.group != group || !actual.desired_running {
                return None;
            }
            let mut gate = short_lock(&slot.relay_gate);
            let (sample, revoked) = gate.sample()?;
            if sample.generation != generation || !gate.process_alive() {
                return None;
            }
            let guard = gate.live_guard()?;
            Lease {
                upstream: Upstream::new(
                    Protocol::Socks5,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, actual.socks_port)),
                    None,
                )
                .ok()?
                .with_live_guard(guard),
                revoked,
            }
        };
        if *lease.revoked.borrow() {
            return None;
        }
        Some(lease)
    }

    fn spawn_group_listener(
        self: &Arc<Self>,
        name: String,
        socks: TcpListener,
        http: TcpListener,
    ) -> Listener {
        let (stop, mut rx) = watch::channel(false);
        let manager = Arc::downgrade(self);
        let sessions = Arc::clone(&self.group_sessions);
        let name = Arc::new(name);
        let task = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                let (accepted, kind) = tokio::select! {
                    _ = rx.changed() => break,
                    _ = jobs.join_next(), if !jobs.is_empty() => continue,
                    accepted = socks.accept() => (accepted,Protocol::Socks5),
                    accepted = http.accept() => (accepted,Protocol::HttpConnect),
                };
                let Ok((stream, _)) = accepted else { break };
                let Ok(permit) = Arc::clone(&sessions).try_acquire_owned() else {
                    continue;
                };
                let owner: Weak<Manager> = manager.clone();
                let name = Arc::clone(&name);
                jobs.spawn(async move {
                    let _permit = permit;
                    let _ = relay::serve_session(stream, kind, || async move {
                        owner.upgrade()?.select_group(&name).await
                    })
                    .await;
                });
            }
            // Removal/shutdown closes every live group stream, not the
            // process behind it. Normal policy rotation never replays bytes.
            jobs.shutdown().await;
        });
        Listener { stop, task }
    }

    async fn bind_group(record: &StoredGroup) -> Result<(TcpListener, TcpListener)> {
        ensure!(
            (22000..=22999).contains(&record.socks_port)
                && (22000..=22999).contains(&record.http_port)
                && record.socks_port != record.http_port,
            "invalid group ports"
        );
        let socks = TcpListener::bind((Ipv4Addr::LOCALHOST, record.socks_port)).await?;
        let http = TcpListener::bind((Ipv4Addr::LOCALHOST, record.http_port)).await?;
        Ok((socks, http))
    }

    pub(super) async fn restore_groups(self: &Arc<Self>) {
        let mut hub = self.groups.lock().await;
        match self.store(Registry::load_groups).await {
            Ok(catalog) => {
                hub.catalog = catalog;
                self.group_enabled
                    .store(!hub.catalog.entries().is_empty(), Ordering::Relaxed);
            }
            Err(_) => {
                hub.failed = true;
                return;
            }
        }
        self.custom_enabled.store(
            self.store(|r| {
                Ok(ProviderStore::new(r)
                    .list_upstreams()?
                    .iter()
                    .any(|u| u.desired_running))
            })
            .await
            .unwrap_or(false),
            Ordering::Relaxed,
        );
        let records = hub.catalog.entries().to_vec();
        for record in records {
            if let Ok((socks, http)) = Self::bind_group(&record).await {
                let name = record.policy.group;
                let listener = self.spawn_group_listener(name.clone(), socks, http);
                hub.listeners.insert(name, listener);
            }
        }
    }

    pub(super) async fn group_set(
        self: &Arc<Self>,
        policy: GroupPolicy,
        socks_port: u16,
        http_port: u16,
    ) -> Result<Reply> {
        let mut hub = self.groups.lock().await;
        ensure!(
            !hub.failed && !hub.closing && !*self.shutdown_signal.borrow(),
            "groups unavailable"
        );
        policy.validate()?;
        let name = policy.group.clone();
        let mut record = hub.catalog.get(&name).cloned().unwrap_or(StoredGroup {
            policy: policy.clone(),
            socks_port,
            http_port,
            state: PolicyState::default(),
        });
        ensure!(
            record.socks_port == socks_port && record.http_port == http_port,
            "group ports cannot change in place"
        );
        record.policy = policy;
        let candidates = self.candidates(&mut hub).await?;
        if let Some(preferred) = &record.policy.preferred {
            ensure!(
                candidates
                    .iter()
                    .any(|c| &c.id == preferred && c.group == name),
                "preferred member must belong to group"
            );
        }
        let members = candidates.iter().map(Candidate::view).collect::<Vec<_>>();
        record.state.evaluate(&record.policy, clock()?, &members);
        let mut proposed = hub.catalog.clone();
        proposed.put(record.clone())?;
        let need_bind = hub
            .listeners
            .get(&name)
            .is_none_or(|l| l.task.is_finished());
        let bound = if need_bind {
            Some(Self::bind_group(&record).await?)
        } else {
            None
        };
        self.save_group_catalog(&mut hub, proposed).await?;
        self.update_group_probe_ids(&hub, &candidates);
        if let Some((socks, http)) = bound {
            hub.listeners.insert(
                name.clone(),
                self.spawn_group_listener(name.clone(), socks, http),
            );
        }
        let _ = self.decision(&mut hub, &name, false, &candidates).await?;
        Ok(Reply::success(
            hub.views.get(&name).cloned().unwrap_or_default(),
        ))
    }

    fn group_listener_view(listeners: &BTreeMap<String, Listener>, record: &StoredGroup) -> Value {
        let (socks_url, http_connect_url) = proxy_urls(record.socks_port, record.http_port);
        json!({
            "policy":record.policy,"socks_port":record.socks_port,"http_port":record.http_port,
            "socks_url":socks_url,"http_connect_url":http_connect_url,
            "listener_active":listeners.get(&record.policy.group).is_some_and(|l|!l.task.is_finished()),
        })
    }

    pub(super) async fn group_list(&self) -> Result<Reply> {
        let hub = self.groups.lock().await;
        ensure!(!hub.failed, "group sidecar unavailable");
        let rows = hub
            .catalog
            .entries()
            .iter()
            .map(|record| {
                let mut view = Self::group_listener_view(&hub.listeners, record);
                if let Some(cached) = hub
                    .views
                    .get(&record.policy.group)
                    .and_then(Value::as_object)
                {
                    // Copy only the last policy decision; listener liveness and
                    // endpoint addresses above are the current local view.
                    for key in [
                        "audit_id",
                        "selected",
                        "reason",
                        "next_rotation",
                        "next_candidate",
                    ] {
                        if let Some(value) = cached.get(key) {
                            view[key] = value.clone();
                        }
                    }
                } else {
                    view["selected"] = Value::Null;
                    view["reason"] = json!("not_checked");
                    view["next_rotation"] = Value::Null;
                }
                view
            })
            .collect::<Vec<_>>();
        Ok(Reply::success(json!(rows)))
    }

    pub(super) async fn group_rollback(&self, name: String) -> Result<Reply> {
        let mut hub = self.groups.lock().await;
        let candidates = self.candidates(&mut hub).await?;
        self.decision(&mut hub, &name, true, &candidates).await?;
        let mut data = hub.views.get(&name).cloned().unwrap_or_default();
        if data["reason"] != "rollback" {
            data["error"] = json!("previous member is not eligible for rollback");
            return Ok(Reply { ok: false, data });
        }
        Ok(Reply::success(data))
    }
    pub(super) async fn group_remove(&self, name: String) -> Result<Reply> {
        let mut hub = self.groups.lock().await;
        ensure!(!hub.failed && !hub.closing, "groups unavailable");
        let mut proposed = hub.catalog.clone();
        proposed.remove(&name)?;
        self.save_group_catalog(&mut hub, proposed).await?;
        let listener = hub.listeners.remove(&name);
        hub.views.remove(&name);
        hub.selected.remove(&name);
        drop(hub);
        if let Some(listener) = listener {
            listener.stop.send_replace(true);
            let _ = listener.task.await;
        }
        Ok(Reply::success(json!({"removed":true})))
    }

    pub(super) async fn provider_list(&self) -> Result<Reply> {
        let mut hub = self.groups.lock().await;
        let (labels, rows) = self
            .store(|r| {
                let providers = ProviderStore::new(r);
                Ok((providers.wireguard_labels()?, providers.list_upstreams()?))
            })
            .await?;
        let public = rows
            .into_iter()
            .map(|row| {
                let runtime = hub.custom.get_mut(&row.id);
                let mut data = serde_json::to_value(&row).expect("metadata is serializable");
                if let Some(runtime) = runtime {
                    let verified = row.desired_running && runtime.gate.sample().is_some();
                    data["internet"] = json!(if verified {
                        "reachable"
                    } else if runtime.probe_failed {
                        "probe_failed"
                    } else {
                        "unknown"
                    });
                    data["exit_ip"] = json!(
                        runtime
                            .result
                            .as_ref()
                            .filter(|_| verified)
                            .map(|r| r.exit_ip)
                    );
                    data["latency_ms"] = json!(
                        runtime
                            .result
                            .as_ref()
                            .filter(|_| verified)
                            .map(|r| r.latency_ms)
                    );
                } else {
                    data["internet"] = json!("unknown");
                }
                data
            })
            .collect::<Vec<_>>();
        Ok(Reply::success(
            json!({"wireguard_labels":labels,"upstreams":public}),
        ))
    }
    pub(super) async fn import_upstream(&self, path: PathBuf) -> Result<Reply> {
        let Some(probe) = self.egress_probe.as_ref().cloned() else {
            return Ok(Reply::error(
                "configure daemon HTTPS probe before saving upstream",
            ));
        };
        let draft = match self
            .store(move |r| UpstreamDraft::from_private_file(r, &path))
            .await
        {
            Ok(draft) => draft,
            Err(_) => {
                return Ok(Reply::error(
                    "invalid or unsafe owner-private upstream file; check file format and permissions",
                ));
            }
        };
        let _permit = self
            .custom_probes
            .try_acquire()
            .context("custom probe limit reached")?;
        let mut shutdown = self.shutdown_signal.subscribe();
        ensure!(!*shutdown.borrow(), "daemon shutting down");
        let verified = tokio::select! {
            biased;
            _=shutdown.changed()=>bail!("daemon shutting down"),
            result=draft.verify(async |draft|{
                let up=as_upstream(draft)?;
                probe_through(&probe,up).await.map(|_|())
            })=>match result {
                Ok(proof)=>proof,
                Err(_)=>return Ok(Reply::error("upstream HTTPS test failed; not saved"))
            },
        };
        match self
            .store(move |r| ProviderStore::new(r).save(verified))
            .await
        {
            Ok(row) => Ok(Reply::success(json!(row))),
            Err(_) => Ok(Reply::error(
                "upstream save not confirmed; list before retrying",
            )),
        }
    }
    pub(super) async fn upstream_running(&self, id: String, running: bool) -> Result<Reply> {
        let mut hub = self.groups.lock().await;
        ensure!(
            !hub.closing && (!hub.failed || !running),
            "groups unavailable"
        );
        if running && hub.custom.get(&id).is_some_and(|r| !r.gate.blocked()) {
            let owned = id.clone();
            match self
                .store(move |r| ProviderStore::new(r).load_upstream(&owned))
                .await
            {
                Ok(draft) if draft.metadata().desired_running => {
                    let mut data = serde_json::to_value(draft.metadata())?;
                    data["changed"] = json!(false);
                    return Ok(Reply::success(data));
                }
                Ok(_) => {}
                Err(err) => {
                    if let Some(runtime) = hub.custom.get_mut(&id) {
                        runtime.reset(true);
                    }
                    return Err(err);
                }
            }
        }
        // Fence current leases before changing durable intent (failed Stop
        // must also stop routing in this daemon even if unsaved).
        if !hub.custom.contains_key(&id) {
            let owned = id.clone();
            match self
                .store(move |r| ProviderStore::new(r).contains_upstream(&owned))
                .await
            {
                Ok(true) => {
                    hub.custom.insert(id.clone(), self.new_custom_runtime(&id));
                }
                Ok(false) => bail!("unknown upstream"),
                Err(_) => {
                    // If even the bounded inventory is unavailable, we
                    // cannot safely remember which previously running entry
                    // was stopped. Deny group routing until daemon restart.
                    hub.failed = true;
                    for runtime in hub.custom.values_mut() {
                        runtime.reset(true);
                    }
                    for listener in hub.listeners.values() {
                        listener.stop.send_replace(true);
                    }
                    bail!("upstream inventory unavailable; group endpoints blocked until restart");
                }
            }
        }
        hub.custom.get_mut(&id).expect("known runtime").reset(true);
        let owned = id.clone();
        let row = self
            .store(move |r| ProviderStore::new(r).set_running(&owned, running))
            .await?;
        hub.custom
            .get_mut(&id)
            .expect("known runtime")
            .reset(!running);
        self.custom_enabled.store(
            running
                || self
                    .store(|r| {
                        Ok(ProviderStore::new(r)
                            .list_upstreams()?
                            .iter()
                            .any(|u| u.desired_running))
                    })
                    .await
                    .unwrap_or(false),
            Ordering::Relaxed,
        );
        Ok(Reply::success(json!(row)))
    }

    pub(super) fn schedule_groups(self: &Arc<Self>, jobs: &mut JoinSet<()>, now: Instant) {
        // Expire WG leases independent of long held runtime locks.
        for slot in short_lock(&self.slots).values() {
            short_lock(&slot.relay_gate).expire(now);
        }
        for gate in short_lock(&self.custom_gates).values() {
            gate.expire(now);
        }
        if !self.group_enabled.load(Ordering::Relaxed)
            && !self.custom_enabled.load(Ordering::Relaxed)
        {
            return;
        }
        let Ok(mut hub) = self.groups.try_lock() else {
            return;
        };
        if hub.closing
            || hub.failed
            || *self.shutdown_signal.borrow()
            || hub
                .last_tick
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        hub.last_tick = Some(now);
        let manager = Arc::clone(self);
        jobs.spawn(async move {
            let _ = manager.group_tick().await;
        });
    }

    async fn group_tick(self: &Arc<Self>) -> Result<()> {
        let mut hub = self.groups.lock().await;
        if hub.failed || hub.closing {
            return Ok(());
        }
        let now = Instant::now();
        let custom = match self.store(|r| ProviderStore::new(r).list_upstreams()).await {
            Ok(rows) => rows,
            Err(_) => {
                for runtime in hub.custom.values_mut() {
                    runtime.gate.revoke();
                }
                Vec::new()
            }
        };
        let candidates = self.candidates(&mut hub).await?;
        self.update_group_probe_ids(&hub, &candidates);
        let groups = hub
            .catalog
            .entries()
            .iter()
            .map(|r| r.policy.group.clone())
            .collect::<Vec<_>>();
        for name in groups {
            let _ = self.decision(&mut hub, &name, false, &candidates).await;
        }
        if hub.failed {
            return Ok(());
        }
        // At most eight concurrent through-proxy health probes globally.
        let mut to_probe = Vec::new();
        for row in custom {
            let runtime = hub
                .custom
                .entry(row.id.clone())
                .or_insert_with(|| self.new_custom_runtime(&row.id));
            runtime.gate.expire(now);
            if !row.desired_running {
                if !runtime.gate.blocked() {
                    runtime.reset(true);
                }
                continue;
            }
            if runtime.gate.blocked()
                || runtime.probing
                || runtime.retry_at.map_or_else(
                    || {
                        runtime
                            .last_probe
                            .is_some_and(|t| now.duration_since(t) < PROBE_INTERVAL)
                    },
                    |due| now < due,
                )
            {
                continue;
            }
            if self.egress_probe.is_none() {
                continue;
            }
            let Ok(permit) = Arc::clone(&self.custom_probes).try_acquire_owned() else {
                break;
            };
            runtime.probing = true;
            runtime.last_probe = Some(now);
            to_probe.push((
                row.id,
                runtime.gate.epoch(),
                runtime.probe_cancel.subscribe(),
                permit,
            ));
        }
        drop(hub);
        // Run probes concurrently but *inside* the admitted maintenance job;
        // shutdown waits for it and no task escapes daemon lifetime.
        let mut checks = JoinSet::new();
        for (id, epoch, mut cancel, permit) in to_probe {
            let manager = Arc::clone(self);
            checks.spawn(async move {
                let _permit = permit;
                let work = async {
                    let probe = manager.egress_probe.as_ref().context("probe disabled")?;
                    let owned = id.clone();
                    let draft = manager
                        .store(move |r| ProviderStore::new(r).load_upstream(&owned))
                        .await?;
                    ensure!(draft.metadata().desired_running, "upstream stopped");
                    probe_through(probe, as_upstream(&draft)?).await
                };
                let result = tokio::select! {
                    biased;
                    _=cancel.changed()=>Err(anyhow!("probe revoked")),
                    result=work=>result
                };
                let mut hub = manager.groups.lock().await;
                if let Some(runtime) = hub.custom.get_mut(&id)
                    && runtime.gate.epoch() == epoch
                {
                    runtime.probing = false;
                    runtime.gate.observe(Some(Instant::now()), result.is_ok());
                    runtime.probe_failed = result.is_err();
                    if result.is_ok() {
                        runtime.failures = 0;
                        runtime.retry_at = None;
                    } else {
                        runtime.failures = runtime.failures.saturating_add(1);
                        runtime.retry_at =
                            Some(Instant::now() + custom_retry(&id, runtime.failures));
                    }
                    runtime.result = result.ok();
                }
            });
        }
        while checks.join_next().await.is_some() {}
        Ok(())
    }

    pub(super) async fn shutdown_groups(&self) {
        let mut hub = self.groups.lock().await;
        hub.closing = true;
        for runtime in hub.custom.values_mut() {
            runtime.reset(true);
        }
        let listeners = std::mem::take(&mut hub.listeners);
        drop(hub);
        for listener in listeners.into_values() {
            listener.stop.send_replace(true);
            let _ = listener.task.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lease_revocation_stale_samples_and_stop_fail_closed() {
        let mut gate = RelayGate::default();
        gate.reset(false);
        let checked = Instant::now();
        gate.observe(Some(checked), true);
        let (health, rx) = gate.sample().unwrap();
        assert!(!*rx.borrow());
        gate.reset(true);
        assert!(*rx.borrow());
        gate.observe(Some(Instant::now()), true);
        assert!(gate.sample().is_none());
        gate.reset(false);
        gate.observe(Some(checked), true);
        assert!(gate.sample().is_none());
        gate.observe(Some(Instant::now()), true);
        let (new, rx) = gate.sample().unwrap();
        assert_ne!(new.generation, health.generation);
        gate.expire(Instant::now() + FRESH + Duration::from_secs(1));
        assert!(*rx.borrow());
        assert!(gate.sample().is_none());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn failed_stop_before_first_tick_remains_fenced_after_storage_recovers() {
        let temp = tempfile::tempdir().unwrap();
        let registry = Registry::open(&temp.path().join("state")).unwrap();
        let store = ProviderStore::new(&registry);
        let verified = UpstreamDraft::new(
            "office".into(),
            "Office".into(),
            "work".into(),
            UpstreamProtocol::Socks5,
            "127.0.0.1".into(),
            1080,
            None,
            None,
        )
        .unwrap()
        .verify(async |_| Ok(()))
        .await
        .unwrap();
        store.save(verified).unwrap();
        store.set_running("office", true).unwrap();
        let metadata = registry
            .root()
            .join("upstreams-v2/proxy-office/metadata.toml");
        let original = std::fs::read(&metadata).unwrap();
        let manager = Arc::new(Manager::new(
            registry,
            Engine::new(PathBuf::from("/bin/false")).unwrap(),
        ));
        // No runtime yet; a corrupt metadata read makes the durable Stop fail.
        std::fs::write(&metadata, b"invalid metadata").unwrap();
        let stopped = manager
            .dispatch(Request::UpstreamSetRunning {
                id: "office".into(),
                running: false,
            })
            .await;
        std::fs::write(&metadata, original).unwrap();
        assert!(!stopped.ok);
        manager.group_tick().await.unwrap();
        let hub = manager.groups.lock().await;
        assert!(
            hub.custom["office"].gate.blocked(),
            "failed Stop must not resume a durable running upstream"
        );
        drop(hub);
        assert!(
            !manager
                .dispatch(Request::UpstreamSetRunning {
                    id: "unknown".into(),
                    running: false
                })
                .await
                .ok
        );
        assert!(!manager.groups.lock().await.custom.contains_key("unknown"));
        // Only an explicit successful Start can clear the in-memory fence.
        assert!(
            manager
                .dispatch(Request::UpstreamSetRunning {
                    id: "office".into(),
                    running: true
                })
                .await
                .ok
        );
        assert!(!manager.groups.lock().await.custom["office"].gate.blocked());
        // If the whole inventory is unsafe, the missing-runtime case
        // cannot prove a bounded ID, so deny the group endpoint instead.
        let root = temp.path().join("state/upstreams-v2");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let refused = manager
            .dispatch(Request::UpstreamSetRunning {
                id: "backup".into(),
                running: false,
            })
            .await;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!refused.ok);
        manager.group_tick().await.unwrap();
        let hub = manager.groups.lock().await;
        assert!(hub.failed && hub.custom["office"].gate.blocked());
        assert!(!hub.custom.contains_key("backup"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn custom_expiry_remains_independent_of_locked_hub() {
        let temp = tempfile::tempdir().unwrap();
        let manager = Arc::new(Manager::new(
            Registry::open(&temp.path().join("state")).unwrap(),
            Engine::new(PathBuf::from("/bin/false")).unwrap(),
        ));
        let mut hub = manager.groups.lock().await;
        let runtime = manager.new_custom_runtime("office");
        runtime.gate.observe(Some(Instant::now()), true);
        let (_, rx) = runtime.gate.sample().unwrap();
        hub.custom.insert("office".into(), runtime);
        let mut jobs = JoinSet::new();
        manager.schedule_groups(&mut jobs, Instant::now() + FRESH + Duration::from_secs(1));
        assert!(*rx.borrow(), "expiry must not await hub or disk");
        assert!(jobs.is_empty());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn only_desired_wireguard_group_members_get_faster_probe_schedule() {
        use crate::group_policy::Mode;
        let tmp = tempfile::tempdir().unwrap();
        let manager = Manager::new(
            Registry::open(&tmp.path().join("state")).unwrap(),
            Engine::new(PathBuf::from("/bin/false")).unwrap(),
        );
        let mut hub = GroupHub::default();
        hub.catalog
            .put(StoredGroup {
                policy: GroupPolicy {
                    group: "work".into(),
                    preferred: None,
                    mode: Mode::Manual,
                    allow_failover: false,
                    paused: false,
                },
                socks_port: 22000,
                http_port: 22001,
                state: PolicyState::default(),
            })
            .unwrap();
        let candidate = |id: &str, group: &str, desired: bool| Candidate {
            id: id.into(),
            group: group.into(),
            desired,
            generation: 0,
            health: None,
        };
        manager.update_group_probe_ids(
            &hub,
            &[
                candidate("a", "work", true),
                candidate("b", "work", false),
                candidate("c", "other", true),
                candidate("upstream:office", "work", true),
            ],
        );
        assert_eq!(
            *short_lock(&manager.group_probe_ids),
            BTreeSet::from(["a".into()])
        );
        assert_eq!(manager.egress_slots.available_permits(), 8);
    }
    #[test]
    fn explicit_start_cancels_old_probe_and_resets_custom_backoff() {
        let mut runtime = RunningCustom::new(SharedGate::default());
        let old = runtime.probe_cancel.subscribe();
        runtime.failures = 10;
        runtime.retry_at = Some(Instant::now() + Duration::from_secs(300));
        runtime.probing = true;
        let epoch = runtime.gate.epoch();
        runtime.reset(true);
        assert!(*old.borrow());
        runtime.reset(false);
        assert_ne!(runtime.gate.epoch(), epoch);
        assert!(runtime.retry_at.is_none() && runtime.failures == 0 && !runtime.probing);
    }
    #[test]
    fn custom_retry_is_bounded_and_backoff_capped() {
        assert!(
            (Duration::from_secs(5)..=Duration::from_secs(6)).contains(&custom_retry("one", 1))
        );
        assert!(custom_retry("one", 3) >= Duration::from_secs(20));
        assert_eq!(custom_retry("one", u32::MAX), Duration::from_secs(300));
    }
    // Fixture upstreams accept only the test hostname and exact credentials.
    // They dial the local TLS origin themselves, so an accidental client-side
    // resolution or direct fallback cannot produce the expected payload.
    #[cfg(unix)]
    async fn connect_fixture_origin(
        client: &mut tokio::net::TcpStream,
        protocol: Protocol,
        tls_port: u16,
    ) -> Result<()> {
        const HOST: &[u8] = b"fixture.invalid";
        match protocol {
            Protocol::HttpConnect => {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    ensure!(header.len() < 4096, "oversized fixture request");
                    header.push(client.read_u8().await?);
                }
                let header = std::str::from_utf8(&header)?;
                if !header.starts_with(&format!("CONNECT fixture.invalid:{tls_port} HTTP/1.1\r\n"))
                    || !header
                        .lines()
                        .any(|line| line == "Proxy-Authorization: Basic dGVzdHVzZXI6dGVzdHBhc3M=")
                {
                    client.write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"
                    ).await?;
                    bail!("fixture CONNECT authentication or destination rejected");
                }
            }
            Protocol::Socks5 => {
                ensure!(client.read_u8().await? == 5, "fixture SOCKS version");
                let methods_len = client.read_u8().await?;
                let mut methods = vec![0; methods_len.into()];
                client.read_exact(&mut methods).await?;
                ensure!(methods.contains(&2), "fixture SOCKS credentials required");
                client.write_all(&[5, 2]).await?;
                ensure!(client.read_u8().await? == 1, "fixture SOCKS auth version");
                let user_len = client.read_u8().await?;
                let mut user = vec![0; user_len.into()];
                client.read_exact(&mut user).await?;
                let pass_len = client.read_u8().await?;
                let mut pass = vec![0; pass_len.into()];
                client.read_exact(&mut pass).await?;
                if user != b"testuser" || pass != b"testpass" {
                    client.write_all(&[1, 1]).await?;
                    bail!("fixture SOCKS authentication rejected");
                }
                client.write_all(&[1, 0]).await?;
                let mut request = [0; 5];
                client.read_exact(&mut request).await?;
                ensure!(
                    request == [5, 1, 0, 3, HOST.len() as u8],
                    "expected delegated hostname"
                );
                let mut host = [0; HOST.len()];
                client.read_exact(&mut host).await?;
                ensure!(
                    host == HOST && client.read_u16().await? == tls_port,
                    "wrong fixture destination"
                );
            }
        }
        let mut target = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, tls_port)).await?;
        match protocol {
            Protocol::HttpConnect => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?
            }
            Protocol::Socks5 => client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?,
        }
        tokio::io::copy_bidirectional(client, &mut target).await?;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires system curl, openssl and python3; isolated local TLS only"]
    async fn custom_https_test_before_save_start_group_failover_stop() {
        use crate::group_policy::Mode;
        use std::os::unix::fs::OpenOptionsExt;
        let _ports = FIXTURE_PORTS.lock().await;
        let temp = tempfile::tempdir().unwrap();
        let cert = temp.path().join("fixture-cert.pem");
        let key = temp.path().join("fixture-key.pem");
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=fixture.invalid",
                "-addext",
                "subjectAltName=DNS:fixture.invalid",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .unwrap();
        assert!(output.status.success(), "create isolated TLS fixture");
        const SERVER: &str = r#"
import socket,ssl,sys
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1],sys.argv[2])
s=socket.socket()
s.bind(('127.0.0.1',0));s.listen(8)
print(s.getsockname()[1],flush=True)
while True:
    c,_=s.accept();c.settimeout(4)
    try:
        with ctx.wrap_socket(c,server_side=True) as t:
            data=b''
            while b'\r\n\r\n' not in data and len(data)<8192:
                part=t.recv(2048)
                if not part: break
                data+=part
            body=None
            if data.startswith(b'GET /ip '):
                body=b'192.0.2.45'
            if data.startswith(b'GET /payload '):
                body=b'TrendProxy TLS payload, not a health check'
            if body is not None:
                t.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
    except (OSError,ssl.SSLError): c.close()
"#;
        let mut child = tokio::process::Command::new("python3")
            .args(["-u", "-c", SERVER])
            .arg(&cert)
            .arg(&key)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut port_line = String::new();
        timeout(
            Duration::from_secs(5),
            BufReader::new(child.stdout.take().unwrap()).read_line(&mut port_line),
        )
        .await
        .unwrap()
        .unwrap();
        let tls_port: u16 = port_line.trim().parse().unwrap();
        let mut tasks = JoinSet::new();
        let mut proxy_ports = Vec::new();
        for protocol in [Protocol::Socks5, Protocol::HttpConnect] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            proxy_ports.push(listener.local_addr().unwrap().port());
            tasks.spawn(async move {
                let mut sessions = JoinSet::new();
                loop {
                    let (mut client, _) = listener.accept().await.unwrap();
                    sessions.spawn(async move {
                        let _ = timeout(
                            Duration::from_secs(10),
                            connect_fixture_origin(&mut client, protocol, tls_port),
                        )
                        .await;
                    });
                    while sessions.try_join_next().is_some() {}
                }
            });
        }
        let probe = Probe::with_test_ca(
            format!("https://fixture.invalid:{tls_port}/ip"),
            cert.clone(),
        )
        .unwrap();
        let mut manager = Manager::new(
            Registry::open(&temp.path().join("state")).unwrap(),
            Engine::new(PathBuf::from("/bin/false")).unwrap(),
        );
        manager.egress_probe = Some(probe.clone());
        let manager = Arc::new(manager);
        let write_profile = |id: &str, port: u16, protocol: &str, password: &str| {
            let path = temp.path().join(format!("upstream-{id}.toml"));
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            use std::io::Write;
            write!(file,"id = \"{id}\"\nname = \"{id}\"\ngroup = \"work\"\nprotocol = \"{protocol}\"\nhost = \"127.0.0.1\"\nport = {port}\nusername = \"testuser\"\npassword = \"{password}\"\n").unwrap();
            path
        };
        for (i, (id, protocol)) in [("primary", "socks5"), ("backup", "http_connect")]
            .into_iter()
            .enumerate()
        {
            let count_before = manager.dispatch(Request::ProviderList).await.data["upstreams"]
                .as_array()
                .unwrap()
                .len();
            let bad = manager
                .dispatch(Request::UpstreamImport {
                    path: write_profile(&format!("bad-{id}"), proxy_ports[i], protocol, "wrong"),
                })
                .await;
            assert!(!bad.ok);
            assert_eq!(
                manager.dispatch(Request::ProviderList).await.data["upstreams"]
                    .as_array()
                    .unwrap()
                    .len(),
                count_before,
            );
            let result = manager
                .dispatch(Request::UpstreamImport {
                    path: write_profile(id, proxy_ports[i], protocol, "testpass"),
                })
                .await;
            assert!(result.ok, "{result:?}");
            assert_eq!(result.data["desired_running"], false);
            assert!(!result.data.to_string().contains("testpass"));
        }
        // Only the verified backup is explicitly enabled. Primary remains
        // stopped; HealthyFailover must select a same-group running member.
        assert!(
            manager
                .dispatch(Request::UpstreamSetRunning {
                    id: "backup".into(),
                    running: true
                })
                .await
                .ok
        );
        manager.group_tick().await.unwrap();
        let rows = manager.dispatch(Request::ProviderList).await;
        assert!(rows.ok);
        let backup = rows.data["upstreams"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "backup")
            .unwrap();
        assert_eq!(backup["internet"], "reachable");
        assert_eq!(backup["exit_ip"], "192.0.2.45");
        let mut ports = vec![];
        for p in 22000..=22999 {
            if let Ok(l) = TcpListener::bind((Ipv4Addr::LOCALHOST, p)).await {
                ports.push((p, l));
                if ports.len() == 2 {
                    break;
                }
            }
        }
        let (socks_port, http_port) = (ports[0].0, ports[1].0);
        drop(ports);
        let result = manager
            .dispatch(Request::GroupSet {
                policy: GroupPolicy {
                    group: "work".into(),
                    preferred: Some("upstream:primary".into()),
                    mode: Mode::HealthyFailover,
                    allow_failover: false,
                    paused: false,
                },
                socks_port,
                http_port,
            })
            .await;
        assert!(result.ok, "{result:?}");
        assert_eq!(result.data["selected"], "upstream:backup");
        assert_eq!(
            probe.check(socks_port).await.unwrap().exit_ip.to_string(),
            "192.0.2.45"
        );
        let socks_url = format!("socks5h://127.0.0.1:{socks_port}");
        let http_url = format!("http://127.0.0.1:{http_port}");
        assert_eq!(result.data["socks_url"], socks_url);
        assert_eq!(result.data["http_connect_url"], http_url);
        let list = manager.dispatch(Request::GroupList).await;
        assert_eq!(list.data[0]["socks_url"], socks_url);
        assert_eq!(list.data[0]["http_connect_url"], http_url);
        let payload = |proxy: &str| {
            let mut client = std::process::Command::new("/usr/bin/curl");
            client
                .env_clear()
                .args([
                    "--disable",
                    "--silent",
                    "--fail",
                    "--noproxy",
                    "",
                    "--max-time",
                    "5",
                    "--proto",
                    "=https",
                    "--proxy",
                    proxy,
                    "--cacert",
                ])
                .arg(&cert)
                .arg(format!("https://fixture.invalid:{tls_port}/payload"));
            tokio::process::Command::from(client)
                .kill_on_drop(true)
                .output()
        };
        for proxy in [&socks_url, &http_url] {
            let response = payload(proxy).await.unwrap();
            assert!(
                response.status.success(),
                "custom HTTP upstream via {proxy}"
            );
            assert_eq!(
                response.stdout,
                b"TrendProxy TLS payload, not a health check"
            );
        }

        let repeated = manager
            .dispatch(Request::UpstreamSetRunning {
                id: "backup".into(),
                running: true,
            })
            .await;
        assert!(repeated.ok);
        assert_eq!(repeated.data["changed"], false);
        assert!(
            manager
                .dispatch(Request::UpstreamSetRunning {
                    id: "backup".into(),
                    running: false
                })
                .await
                .ok
        );
        manager.group_tick().await.unwrap();
        for proxy in [&socks_url, &http_url] {
            let response = payload(proxy).await.unwrap();
            assert!(
                !response.status.success(),
                "stopped group routed via {proxy}"
            );
            assert!(response.stdout.is_empty());
        }

        // Prove the same advertised ports actually restore. A previously
        // verified, but stopped upstream is not eligible after restart.
        manager.shutdown().await.unwrap();
        drop(manager);
        let mut restored = Manager::new(
            Registry::open(&temp.path().join("state")).unwrap(),
            Engine::new(PathBuf::from("/bin/false")).unwrap(),
        );
        restored.egress_probe = Some(probe);
        let restored = Arc::new(restored);
        restored.restore_groups().await;
        let group = restored.dispatch(Request::GroupList).await;
        assert_eq!(group.data[0]["listener_active"], true);
        assert_eq!(group.data[0]["selected"], Value::Null);
        assert_eq!(group.data[0]["socks_url"], socks_url);
        assert_eq!(group.data[0]["http_connect_url"], http_url);
        for proxy in [&socks_url, &http_url] {
            let response = payload(proxy).await.unwrap();
            assert!(
                !response.status.success(),
                "unverified restart routed via {proxy}"
            );
            assert!(response.stdout.is_empty());
        }
        assert!(
            restored
                .dispatch(Request::UpstreamSetRunning {
                    id: "primary".into(),
                    running: true,
                })
                .await
                .ok
        );
        restored.group_tick().await.unwrap();
        // Change the policy explicitly instead of bypassing the persisted
        // automatic rotation hold-down or waiting a real minute in a test.
        let configured = restored
            .dispatch(Request::GroupSet {
                policy: GroupPolicy {
                    group: "work".into(),
                    preferred: Some("upstream:primary".into()),
                    mode: Mode::Manual,
                    allow_failover: false,
                    paused: false,
                },
                socks_port,
                http_port,
            })
            .await;
        assert_eq!(configured.data["selected"], "upstream:primary");
        for proxy in [&socks_url, &http_url] {
            let response = payload(proxy).await.unwrap();
            assert!(
                response.status.success(),
                "custom SOCKS upstream via {proxy}"
            );
            assert_eq!(
                response.stdout,
                b"TrendProxy TLS payload, not a health check"
            );
        }
        restored.shutdown().await.unwrap();
        tasks.shutdown().await;
        child.kill().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn group_listener_live_tcp_route_stop_and_restart_fail_closed() {
        let _ports = FIXTURE_PORTS.lock().await;
        use crate::group_policy::Mode;
        use tokio::net::TcpStream;
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let registry = Registry::open(&state).unwrap();
        let dir = temp.path().join("profiles");
        fs::create_dir(&dir).unwrap();
        for (id, marker) in [("alpha", 'A'), ("beta", 'I')] {
            let config = format!(
                "[Interface]\nPrivateKey = {}=\nAddress = 192.0.2.5/32\nDNS = 192.0.2.53\n[Peer]\nPublicKey = {}=\nEndpoint = 127.0.0.1:9999\nAllowedIPs = 0.0.0.0/0\n",
                marker.to_string().repeat(43),
                "E".repeat(43)
            );
            fs::write(dir.join(format!("{id}.conf")), config).unwrap();
        }
        registry.import_dir(&dir, "lab").unwrap();
        registry.set_desired("alpha", true).unwrap();
        registry.set_desired("beta", true).unwrap();
        let alpha = registry.get("alpha").unwrap();
        let beta = registry.get("beta").unwrap();
        // Real TCP listeners; only health evidence is deliberately synthetic.
        async fn fake_socks(port: u16, marker: u8) -> tokio::task::JoinHandle<()> {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 10];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..4], &[5, 1, 0, 1]);
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                stream.write_all(&[marker]).await.unwrap();
                let mut tail = [0; 1];
                assert_eq!(stream.read(&mut tail).await.unwrap(), 0);
            })
        }
        let alpha_task = fake_socks(alpha.socks_port, b'A').await;
        let beta_task = fake_socks(beta.socks_port, b'B').await;
        let canary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = canary.local_addr().unwrap().port();
        let manager = Arc::new(Manager::new(
            registry,
            Engine::new(PathBuf::from("/bin/false")).unwrap(),
        ));
        let mut ports = vec![];
        for p in 22000..=22999 {
            if let Ok(l) = TcpListener::bind((Ipv4Addr::LOCALHOST, p)).await {
                ports.push((p, l));
                if ports.len() == 2 {
                    break;
                }
            }
        }
        assert_eq!(ports.len(), 2);
        let (socks, http) = (ports[0].0, ports[1].0);
        drop(ports);
        let policy = |preferred: &str| GroupPolicy {
            group: "lab".into(),
            preferred: Some(preferred.into()),
            mode: Mode::Manual,
            allow_failover: false,
            paused: false,
        };
        assert!(
            manager
                .dispatch(Request::GroupSet {
                    policy: policy("alpha"),
                    socks_port: socks,
                    http_port: http
                })
                .await
                .ok
        );
        async fn connect_http(port: u16, target: u16) -> (String, TcpStream) {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            stream
                .write_all(
                    format!(
                        "CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let bytes = timeout(Duration::from_secs(10), async {
                let mut header = Vec::new();
                while header.len() < 1024 && !header.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    if stream.read(&mut b).await.unwrap() == 0 {
                        break;
                    }
                    header.push(b[0]);
                }
                header
            })
            .await
            .unwrap();
            (String::from_utf8_lossy(&bytes).into_owned(), stream)
        }
        let (head, _) = connect_http(http, target).await;
        assert!(!head.contains(" 200 "));
        for id in ["alpha", "beta"] {
            let slot = manager.slot(id);
            let child = tokio::process::Command::new("/bin/sleep")
                .arg("60")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            {
                let mut gate = short_lock(&slot.relay_gate);
                gate.attach_pin(&child);
                gate.reset(false);
                assert!(gate.process_alive());
                gate.observe(Some(Instant::now()), true);
            }
            slot.runtime.lock().await.child = Some(child);
        }
        manager.group_tick().await.unwrap();
        let (head, mut active) = connect_http(http, target).await;
        assert!(head.contains(" 200 "), "{head}");
        let mut marker = [0];
        timeout(Duration::from_secs(2), active.read_exact(&mut marker))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(marker, [b'A']);
        // Stop must revoke an already-established stream, not reroute it.
        assert!(
            manager
                .dispatch(Request::Stop(Selector::Id("alpha".into())))
                .await
                .ok
        );
        assert_eq!(
            timeout(Duration::from_secs(3), active.read(&mut marker))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let (head, _) = connect_http(http, target).await;
        assert!(
            !head.contains(" 200 "),
            "manual policy must not silently switch"
        );
        assert!(
            manager
                .dispatch(Request::GroupSet {
                    policy: policy("beta"),
                    socks_port: socks,
                    http_port: http
                })
                .await
                .ok
        );
        let (head, mut other) = connect_http(http, target).await;
        assert!(head.contains(" 200 "));
        timeout(Duration::from_secs(2), other.read_exact(&mut marker))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(marker, [b'B']);
        assert!(
            manager
                .dispatch(Request::Stop(Selector::Id("beta".into())))
                .await
                .ok
        );
        assert_eq!(
            timeout(Duration::from_secs(3), other.read(&mut marker))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let (head, _) = connect_http(http, target).await;
        assert!(!head.contains(" 200 "));
        assert!(
            timeout(Duration::from_millis(250), canary.accept())
                .await
                .is_err()
        );
        manager.shutdown().await.unwrap();
        alpha_task.await.unwrap();
        beta_task.await.unwrap();
        let restored = Arc::new(Manager::new(
            Registry::open(&state).unwrap(),
            Engine::new(PathBuf::from("/bin/false")).unwrap(),
        ));
        restored.restore_groups().await;
        assert!(!restored.registry.get("alpha").unwrap().desired_running);
        assert!(!restored.registry.get("beta").unwrap().desired_running);
        let (head, _) = connect_http(http, target).await;
        assert!(
            !head.contains(" 200 "),
            "persisted selection does not authorize fresh traffic"
        );
        restored.shutdown().await.unwrap();
    }
    #[test]
    fn civil_days_are_consecutive_at_year_leap_boundaries() {
        assert_eq!(civil_day(1970, 1, 1), Some(0));
        assert_eq!(
            civil_day(2025, 1, 1).unwrap() - civil_day(2024, 12, 31).unwrap(),
            1
        );
        assert_eq!(
            civil_day(2024, 3, 1).unwrap() - civil_day(2024, 2, 28).unwrap(),
            2
        );
        assert_eq!(
            civil_day(2023, 3, 1).unwrap() - civil_day(2023, 2, 28).unwrap(),
            1
        );
    }
}
