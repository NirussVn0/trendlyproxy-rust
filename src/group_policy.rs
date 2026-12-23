//! Pure selection for local group endpoints. State persists preferences and clocks,
//! never a health proof. A returned route is a snapshot to revalidate at admission.
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub const MAX_HEALTH_AGE: Duration = Duration::from_secs(75);
pub const HOLD_DOWN: Duration = Duration::from_secs(60);
const MIN_INTERVAL: u64 = 60;
const MAX_INTERVAL: u64 = 30 * 24 * 60 * 60;
const MAX_MEMBER_SAMPLES: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupPolicy {
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred: Option<String>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub allow_failover: bool,
    #[serde(default)]
    pub paused: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Mode {
    #[default]
    Manual,
    Scheduled {
        schedule: Schedule,
    },
    HealthyFailover,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Schedule {
    Interval { seconds: u64 },
    Daily { minute: u16 },
}

#[derive(Clone, Copy, Debug)]
pub struct Clock {
    pub monotonic: Instant,
    pub unix_seconds: u64,
    pub local_day: Option<LocalDay>,
}

/// Caller-supplied local calendar day as days since 1970-01-01, and minute
/// since local midnight. Repeated minutes on the same date share the day ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalDay {
    pub day: i32,
    pub minute: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct Member<'a> {
    pub id: &'a str,
    pub group: &'a str,
    pub desired_running: bool,
    /// Zero denotes an unknown generation, which is never eligible.
    pub generation: u64,
    pub health: Option<HealthSample>,
}

#[derive(Clone, Copy, Debug)]
pub struct HealthSample {
    pub generation: u64,
    pub checked_at: Instant,
    pub healthy: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NextRotation {
    Interval { unix_seconds: u64 },
    Daily { day: i32, minute: u16 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    InvalidPolicy,
    InvalidState,
    InvalidClock,
    InvalidMembers,
    NoSelection,
    NoVerifiedMember,
    Kept,
    Preferred,
    Failover,
    Scheduled,
    ScheduleSkipped,
    Paused,
    HoldDown,
    Rollback,
    RollbackUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Decision<'a> {
    pub selected: Option<&'a str>,
    pub generation: Option<u64>,
    pub reason: Reason,
    /// Actual admissible route identity changed since the previous decision.
    pub switched: bool,
    /// Persisted fields changed (not ephemeral health/route observations).
    pub state_changed: bool,
    pub next: Option<NextRotation>,
    /// Preview, not a guarantee. Candidate must still pass health at rotation.
    pub next_candidate: Option<&'a str>,
}

const MINUTES_PER_DAY: u16 = 24 * 60;
// Leave room for interval arithmetic and TOML's signed integer representation.
const MAX_TIME: u64 = i64::MAX as u64 - MAX_INTERVAL;

impl GroupPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(valid_group(&self.group), "invalid policy group");
        anyhow::ensure!(
            self.preferred.as_deref().is_none_or(valid_member_id),
            "invalid preferred member ID"
        );
        if let Mode::Scheduled { schedule } = self.mode {
            anyhow::ensure!(
                match schedule {
                    Schedule::Interval { seconds } =>
                        (MIN_INTERVAL..=MAX_INTERVAL).contains(&seconds),
                    Schedule::Daily { minute } => minute < MINUTES_PER_DAY,
                },
                "invalid group schedule"
            );
        }
        Ok(())
    }

    fn can_fail_over(&self) -> bool {
        self.allow_failover || matches!(self.mode, Mode::HealthyFailover)
    }
}

fn valid_group(group: &str) -> bool {
    group.len() <= 64
        && group.trim() == group
        && group
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && group
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.'))
}

fn valid_member_id(id: &str) -> bool {
    let id = id.strip_prefix("upstream:").unwrap_or(id);
    let id_head = id.as_bytes().first();
    id.len() <= 64
        && id_head.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyState {
    #[serde(skip_serializing_if = "Option::is_none")]
    applied: Option<GroupPolicy>,
    // Assignment is not permission to forward. Restore always revalidates it.
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    // History only: do not replace the last working rollback with a target
    // that has never been selected with fresh health. Not a health proof.
    target_was_selected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deadline: Option<NextRotation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    switched_at: Option<u64>,
    #[serde(skip)]
    interval_due: Option<Instant>,
    #[serde(skip)]
    hold_until: Option<Instant>,
    #[serde(skip)]
    last_route: Option<(String, u64)>,
}

#[derive(Clone, Copy)]
struct Verified<'a> {
    id: &'a str,
    generation: u64,
}

fn verified<'a>(
    policy: &GroupPolicy,
    clock: Clock,
    members: &[Member<'a>],
) -> Option<Vec<Verified<'a>>> {
    if members.len() > MAX_MEMBER_SAMPLES {
        return None;
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut eligible = Vec::new();
    for m in members {
        if !valid_member_id(m.id) || !seen.insert(m.id) {
            // An ambiguous ID must never select a different transport than the proof.
            return None;
        }
        if m.group == policy.group
            && m.desired_running
            && m.generation != 0
            && m.health.is_some_and(|h| {
                h.healthy
                    && h.generation == m.generation
                    && clock
                        .monotonic
                        .checked_duration_since(h.checked_at)
                        .is_some_and(|d| d <= MAX_HEALTH_AGE)
            })
        {
            eligible.push(Verified {
                id: m.id,
                generation: m.generation,
            });
        }
    }
    eligible.sort_unstable_by_key(|v| v.id);
    Some(eligible)
}

fn find<'a>(eligible: &[Verified<'a>], id: Option<&str>) -> Option<Verified<'a>> {
    let id = id?;
    eligible.iter().copied().find(|v| v.id == id)
}

fn next_member<'a>(eligible: &[Verified<'a>], target: Option<&str>) -> Option<Verified<'a>> {
    eligible
        .iter()
        .copied()
        .find(|v| target.is_none_or(|id| v.id > id))
        .or_else(|| eligible.iter().copied().find(|v| Some(v.id) != target))
}

impl PolicyState {
    /// Validate the persisted pair before installing it. Validate a changed
    /// policy separately, apply with evaluate(), then persist both atomically.
    pub fn validate(&self, policy: &GroupPolicy) -> anyhow::Result<()> {
        policy.validate()?;
        self.validate_saved()?;
        anyhow::ensure!(
            self.applied.as_ref().is_none_or(|saved| saved == policy),
            "saved group policy and state differ"
        );
        Ok(())
    }

    fn validate_saved(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.target.as_deref().is_none_or(valid_member_id)
                && self.previous.as_deref().is_none_or(valid_member_id)
                && (self.previous.is_none() || self.previous != self.target)
                && (!self.target_was_selected
                    || (self.target.is_some() && self.switched_at.is_some()))
                && self.switched_at.is_none_or(|s| s <= MAX_TIME),
            "invalid saved group selection"
        );
        if let Some(saved) = self.applied.as_ref() {
            saved.validate()?;
            if let Some(deadline) = self.deadline {
                let valid = match (saved.mode, deadline) {
                    (
                        Mode::Scheduled {
                            schedule: Schedule::Interval { .. },
                        },
                        NextRotation::Interval { unix_seconds },
                    ) => (MIN_INTERVAL..=MAX_TIME + MAX_INTERVAL).contains(&unix_seconds),
                    (
                        Mode::Scheduled {
                            schedule: Schedule::Daily { minute },
                        },
                        NextRotation::Daily {
                            minute: saved_minute,
                            day,
                        },
                    ) => minute == saved_minute && day < i32::MAX,
                    _ => false,
                };
                anyhow::ensure!(
                    valid && !saved.paused,
                    "invalid saved group schedule cursor"
                );
            }
        } else {
            anyhow::ensure!(
                self.target.is_none()
                    && self.previous.is_none()
                    && self.deadline.is_none()
                    && self.switched_at.is_none(),
                "group selection state has no applied policy"
            );
        }
        Ok(())
    }

    fn prepare<'a>(
        &mut self,
        policy: &GroupPolicy,
        clock: Clock,
        members: &[Member<'a>],
    ) -> Result<(Vec<Verified<'a>>, bool), Reason> {
        if policy.validate().is_err() {
            return Err(Reason::InvalidPolicy);
        }
        if self.validate_saved().is_err() {
            return Err(Reason::InvalidState);
        }
        if clock.unix_seconds > MAX_TIME {
            return Err(Reason::InvalidClock);
        }
        let eligible = verified(policy, clock, members).ok_or(Reason::InvalidMembers)?;
        Ok((eligible, self.apply_policy(policy)))
    }

    fn apply_policy(&mut self, policy: &GroupPolicy) -> bool {
        let old = self.applied.as_ref();
        if old == Some(policy) {
            return false;
        }
        let group_changed = old.is_none_or(|saved| saved.group != policy.group);
        let set_preferred = group_changed
            || old.is_some_and(|saved| saved.preferred != policy.preferred)
            || old.is_some_and(|saved| saved.can_fail_over() && !policy.can_fail_over())
            || (matches!(policy.mode, Mode::Manual)
                && old.is_some_and(|saved| !matches!(saved.mode, Mode::Manual)));
        let reset_clock = set_preferred
            || old.is_some_and(|saved| saved.mode != policy.mode || saved.paused != policy.paused);
        if group_changed {
            self.previous = None;
            self.target.clone_from(&policy.preferred);
            self.target_was_selected = false;
            self.switched_at = None;
            self.hold_until = None;
        } else if set_preferred {
            self.change_assignment(policy.preferred.clone());
        }
        if reset_clock {
            self.deadline = None;
            self.interval_due = None;
        }
        self.applied = Some(policy.clone());
        true
    }

    fn change_assignment(&mut self, target: Option<String>) {
        if self.target == target {
            return;
        }
        let old = std::mem::replace(&mut self.target, target);
        if self.target_was_selected {
            self.previous = old;
        }
        if self.previous == self.target {
            self.previous = None;
        }
        self.target_was_selected = false;
    }

    fn mark_choice(&mut self, clock: Clock) {
        self.target_was_selected = true;
        self.switched_at = Some(clock.unix_seconds);
        self.hold_until = clock.monotonic.checked_add(HOLD_DOWN);
    }

    fn holding(&mut self, clock: Clock) -> bool {
        let Some(switched_at) = self.switched_at else {
            return false;
        };
        if self.hold_until.is_none() {
            // Reconstruct a bounded conservative hold after restart. A backwards
            // wall clock can delay at most one hold period, not block forever.
            let elapsed = clock.unix_seconds.saturating_sub(switched_at);
            let remaining = HOLD_DOWN.saturating_sub(Duration::from_secs(elapsed));
            self.hold_until = clock.monotonic.checked_add(remaining);
        }
        self.hold_until
            .is_none_or(|deadline| clock.monotonic < deadline)
    }

    fn assign(&mut self, choice: Verified<'_>, clock: Clock) {
        self.change_assignment(Some(choice.id.to_owned()));
        self.mark_choice(clock);
    }

    fn tick_schedule(&mut self, policy: &GroupPolicy, clock: Clock) -> (bool, bool) {
        let Mode::Scheduled { schedule } = policy.mode else {
            return (false, false);
        };
        if policy.paused {
            return (false, false);
        }

        let old = self.deadline;
        let due = match schedule {
            Schedule::Interval { seconds } => {
                let persisted = match self.deadline {
                    Some(NextRotation::Interval { unix_seconds }) => unix_seconds,
                    _ => clock.unix_seconds + seconds,
                };
                self.deadline = Some(NextRotation::Interval {
                    unix_seconds: persisted,
                });
                let deadline = self.interval_due.or_else(|| {
                    let delay = persisted.saturating_sub(clock.unix_seconds).min(seconds);
                    clock.monotonic.checked_add(Duration::from_secs(delay))
                });
                if deadline.is_some_and(|d| clock.monotonic >= d) {
                    // At most one attempt; never replay missed slots in a burst.
                    self.deadline = Some(NextRotation::Interval {
                        unix_seconds: clock.unix_seconds + seconds,
                    });
                    self.interval_due = clock.monotonic.checked_add(Duration::from_secs(seconds));
                    true
                } else {
                    self.interval_due = deadline;
                    false
                }
            }
            Schedule::Daily { minute } => {
                let Some(local) = local(clock) else {
                    return (false, false);
                };
                let Some(tomorrow) = local.day.checked_add(1) else {
                    return (false, false);
                };
                // Newly configured/unpaused schedules start from the next slot.
                // On restart, a remembered pending slot may fire once, never twice
                // on the same local date (including a repeated DST hour).
                let next = if let Some(NextRotation::Daily { day, .. }) = self.deadline {
                    day
                } else if local.minute < minute {
                    local.day
                } else {
                    tomorrow
                };
                if local.day >= next && local.minute >= minute {
                    self.deadline = Some(NextRotation::Daily {
                        day: tomorrow,
                        minute,
                    });
                    true
                } else {
                    self.deadline = Some(NextRotation::Daily {
                        day: next.max(local.day),
                        minute,
                    });
                    false
                }
            }
        };
        (due, old != self.deadline)
    }

    fn preview<'a>(
        &self,
        clock: Clock,
        eligible: &[Verified<'a>],
    ) -> (Option<NextRotation>, Option<&'a str>) {
        let next = match self.deadline {
            Some(NextRotation::Interval { .. }) => self.interval_due.map(|due| {
                // For a live interval, present the current wall-clock estimate of
                // the monotonic deadline, even after a system time adjustment.
                let delta = due.saturating_duration_since(clock.monotonic);
                let remaining = delta.as_secs() + u64::from(delta.subsec_nanos() != 0);
                NextRotation::Interval {
                    unix_seconds: clock.unix_seconds.saturating_add(remaining),
                }
            }),
            daily @ Some(NextRotation::Daily { .. }) if local(clock).is_some() => daily,
            _ => None,
        };
        let next_candidate = next
            .and_then(|_| next_member(eligible, self.target.as_deref()))
            .map(|c| c.id);
        (next, next_candidate)
    }

    fn decision<'a>(
        &mut self,
        choice: Option<Verified<'a>>,
        reason: Reason,
        state_changed: bool,
        (next, next_candidate): (Option<NextRotation>, Option<&'a str>),
    ) -> Decision<'a> {
        let route = choice.map(|c| (c.id, c.generation));
        let switched = self
            .last_route
            .as_ref()
            .map(|(id, generation)| (id.as_str(), *generation))
            != route;
        if switched {
            self.last_route = route.map(|(id, generation)| (id.to_owned(), generation));
        }
        Decision {
            selected: choice.map(|c| c.id),
            generation: choice.map(|c| c.generation),
            reason,
            switched,
            state_changed,
            next,
            next_candidate,
        }
    }

    pub fn evaluate<'a>(
        &mut self,
        policy: &GroupPolicy,
        clock: Clock,
        members: &[Member<'a>],
    ) -> Decision<'a> {
        let (eligible, mut dirty) = match self.prepare(policy, clock, members) {
            Ok(v) => v,
            Err(reason) => return self.decision(None, reason, false, (None, None)),
        };
        let current = find(&eligible, self.target.as_deref());
        let target_just_confirmed = current.is_some() && !self.target_was_selected;
        if target_just_confirmed {
            self.mark_choice(clock);
            dirty = true;
        }

        let (due, deadline_changed) = self.tick_schedule(policy, clock);
        dirty |= deadline_changed;
        let holding = self.holding(clock);
        let scheduled = if due && !holding {
            next_member(&eligible, self.target.as_deref())
        } else {
            None
        };
        // Sticky selection avoids flipping back as a preferred proxy recovers.
        let fallback = if current.is_none() && !policy.paused && policy.can_fail_over() && !holding
        {
            find(&eligible, policy.preferred.as_deref()).or_else(|| eligible.first().copied())
        } else {
            None
        };
        let (choice, reason) = if let Some(c) = scheduled {
            self.assign(c, clock);
            dirty = true;
            (Some(c), Reason::Scheduled)
        } else if let Some(c) = current {
            (
                Some(c),
                if target_just_confirmed {
                    Reason::Preferred
                } else if due {
                    Reason::ScheduleSkipped
                } else {
                    Reason::Kept
                },
            )
        } else if let Some(c) = fallback {
            self.assign(c, clock);
            dirty = true;
            (Some(c), Reason::Failover)
        } else {
            (
                None,
                if policy.paused {
                    Reason::Paused
                } else if holding && !eligible.is_empty() && (due || policy.can_fail_over()) {
                    Reason::HoldDown
                } else if self.target.is_none() && !policy.can_fail_over() {
                    Reason::NoSelection
                } else {
                    Reason::NoVerifiedMember
                },
            )
        };
        let preview = self.preview(clock, &eligible);
        self.decision(choice, reason, dirty, preview)
    }

    pub fn rollback<'a>(
        &mut self,
        policy: &GroupPolicy,
        clock: Clock,
        members: &[Member<'a>],
    ) -> Decision<'a> {
        let (eligible, mut dirty) = match self.prepare(policy, clock, members) {
            Ok(v) => v,
            Err(reason) => return self.decision(None, reason, false, (None, None)),
        };
        let (choice, reason) = if let Some(c) = find(&eligible, self.previous.as_deref()) {
            self.assign(c, clock);
            // Do not immediately undo a manual rollback by replaying a due slot.
            self.deadline = None;
            self.interval_due = None;
            self.tick_schedule(policy, clock);
            dirty = true;
            (Some(c), Reason::Rollback)
        } else {
            (
                find(&eligible, self.target.as_deref()),
                Reason::RollbackUnavailable,
            )
        };
        let preview = self.preview(clock, &eligible);
        self.decision(choice, reason, dirty, preview)
    }
}

fn local(clock: Clock) -> Option<LocalDay> {
    clock
        .local_day
        .filter(|day| day.minute < MINUTES_PER_DAY && day.day < i32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: &str = "Work proxy";
    fn policy(mode: Mode) -> GroupPolicy {
        GroupPolicy {
            group: GROUP.into(),
            preferred: Some("primary".into()),
            mode,
            allow_failover: false,
            paused: false,
        }
    }
    fn clock(start: Instant, seconds: u64) -> Clock {
        Clock {
            monotonic: start + Duration::from_secs(seconds),
            unix_seconds: 10_000 + seconds,
            local_day: None,
        }
    }
    fn daily(start: Instant, seconds: u64, day: i32, minute: u16) -> Clock {
        Clock {
            local_day: Some(LocalDay { day, minute }),
            ..clock(start, seconds)
        }
    }
    fn member<'a>(id: &'a str, checked_at: Instant) -> Member<'a> {
        Member {
            id,
            group: GROUP,
            desired_running: true,
            generation: 1,
            health: Some(HealthSample {
                generation: 1,
                checked_at,
                healthy: true,
            }),
        }
    }
    fn fleet(now: Instant) -> [Member<'static>; 2] {
        // Deliberately in the opposite order of the IDs.
        [member("primary", now), member("backup", now)]
    }

    #[test]
    fn manual_default_is_explicit_and_blocks_without_fallback() {
        let now = Instant::now();
        let c = clock(now, 0);
        let mut state = PolicyState::default();
        let mut config = policy(Mode::Manual);
        let mut items = fleet(now);
        let chosen = state.evaluate(&config, c, &items);
        assert_eq!(
            (chosen.selected, chosen.generation),
            (Some("primary"), Some(1))
        );
        assert!(chosen.switched && chosen.state_changed);
        assert!(!state.evaluate(&config, c, &items).switched);
        assert!(!state.evaluate(&config, c, &items).state_changed);

        items[0].health = None;
        let blocked = state.evaluate(&config, c, &items);
        assert_eq!((blocked.selected, blocked.generation), (None, None));
        assert_eq!(blocked.reason, Reason::NoVerifiedMember);
        assert!(blocked.switched);

        config.preferred = None;
        assert_eq!(
            state.evaluate(&config, c, &items).reason,
            Reason::NoSelection
        );
        assert_eq!(state.evaluate(&config, c, &items).selected, None);
    }

    #[test]
    fn no_health_or_stale_wrong_generation_stopped_other_group_or_future_is_never_eligible() {
        let now = Instant::now();
        let c = clock(now, MAX_HEALTH_AGE.as_secs() + 1);
        let healthy = member("primary", c.monotonic);
        let cases = [
            Member {
                health: None,
                ..healthy
            },
            Member {
                health: Some(HealthSample {
                    healthy: false,
                    ..healthy.health.unwrap()
                }),
                ..healthy
            },
            member("primary", now),
            Member {
                generation: 2,
                ..healthy
            },
            Member {
                generation: 0,
                health: Some(HealthSample {
                    generation: 0,
                    ..healthy.health.unwrap()
                }),
                ..healthy
            },
            Member {
                desired_running: false,
                ..healthy
            },
            Member {
                group: "other",
                ..healthy
            },
            member("primary", c.monotonic + Duration::from_secs(1)),
        ];
        for item in cases {
            let mut s = PolicyState::default();
            let x = s.evaluate(&policy(Mode::HealthyFailover), c, &[item]);
            assert_eq!(x.selected, None, "{item:?}: {x:?}");
            assert_eq!(x.generation, None);
        }
        let at_boundary = clock(now, MAX_HEALTH_AGE.as_secs());
        assert_eq!(
            PolicyState::default()
                .evaluate(
                    &policy(Mode::Manual),
                    at_boundary,
                    &[member("primary", now)]
                )
                .selected,
            Some("primary")
        );
    }

    #[test]
    fn failover_is_group_scoped_sticky_and_throttled_after_each_switch() {
        let now = Instant::now();
        let config = policy(Mode::HealthyFailover);
        let mut s = PolicyState::default();
        assert_eq!(
            s.evaluate(&config, clock(now, 0), &fleet(now)).selected,
            Some("primary")
        );
        let c = clock(now, HOLD_DOWN.as_secs() - 1);
        let backup = member("backup", c.monotonic);
        let x = s.evaluate(&config, c, &[backup]);
        assert_eq!((x.selected, x.reason), (None, Reason::HoldDown));

        let c = clock(now, HOLD_DOWN.as_secs());
        let backup = member("backup", c.monotonic);
        let evil = Member {
            group: "another",
            ..member("a-other", c.monotonic)
        };
        let x = s.evaluate(&config, c, &[evil, backup]);
        assert_eq!((x.selected, x.reason), (Some("backup"), Reason::Failover));
        assert!(x.state_changed);

        let c = clock(now, HOLD_DOWN.as_secs() + 5);
        assert_eq!(
            s.evaluate(&config, c, &fleet(c.monotonic)).selected,
            Some("backup")
        );
        assert_eq!(
            s.evaluate(&config, c, &[member("primary", c.monotonic)])
                .reason,
            Reason::HoldDown
        );
        let c = clock(now, HOLD_DOWN.as_secs() * 2);
        assert_eq!(
            s.evaluate(&config, c, &[member("primary", c.monotonic)])
                .selected,
            Some("primary")
        );
        assert_eq!(s.evaluate(&config, c, &[]).selected, None);
    }

    #[test]
    fn pause_suspends_failover_and_unavailable_rollback_never_uses_stopped_member() {
        let now = Instant::now();
        let mut config = policy(Mode::HealthyFailover);
        let mut s = PolicyState::default();
        s.evaluate(&config, clock(now, 0), &fleet(now));
        config.paused = true;
        let c = clock(now, HOLD_DOWN.as_secs() + 1);
        assert_eq!(
            s.evaluate(&config, c, &[member("backup", c.monotonic)])
                .reason,
            Reason::Paused
        );
        config.paused = false;
        assert_eq!(
            s.evaluate(&config, c, &[member("backup", c.monotonic)])
                .selected,
            Some("backup")
        );
        let mut items = fleet(c.monotonic);
        items[0].desired_running = false;
        let x = s.rollback(&config, c, &items);
        assert_eq!(
            (x.selected, x.reason),
            (Some("backup"), Reason::RollbackUnavailable)
        );

        items[0].desired_running = true;
        let x = s.rollback(&config, c, &items);
        assert_eq!((x.selected, x.reason), (Some("primary"), Reason::Rollback));
        assert!(x.state_changed);
        assert_eq!(s.evaluate(&config, c, &items).selected, Some("primary"));
    }

    #[test]
    fn explicit_manual_change_to_unhealthy_target_blocks_instead_of_retaining_old_route() {
        let now = Instant::now();
        let mut config = policy(Mode::Manual);
        let mut s = PolicyState::default();
        let c = clock(now, 0);
        let items = [member("primary", now)];
        assert_eq!(s.evaluate(&config, c, &items).selected, Some("primary"));
        config.preferred = Some("backup".into());
        assert_eq!(s.evaluate(&config, c, &items).selected, None);
        assert_eq!(s.evaluate(&config, c, &items).selected, None);
    }

    #[test]
    fn interval_preview_due_once_and_toml_restore_needs_fresh_health() {
        let now = Instant::now();
        let config = policy(Mode::Scheduled {
            schedule: Schedule::Interval { seconds: 120 },
        });
        let mut s = PolicyState::default();
        let c = clock(now, 0);
        let x = s.evaluate(&config, c, &fleet(now));
        assert_eq!(x.selected, Some("primary"));
        assert_eq!(
            x.next,
            Some(NextRotation::Interval {
                unix_seconds: 10_120
            })
        );
        assert_eq!(x.next_candidate, Some("backup"));
        let stored = toml::to_string(&s).unwrap();
        let mut restored: PolicyState = toml::from_str(&stored).unwrap();
        let c = clock(now, 119);
        assert_eq!(restored.evaluate(&config, c, &[]).selected, None);
        assert_eq!(
            restored.evaluate(&config, c, &fleet(c.monotonic)).selected,
            Some("primary")
        );
        let c = clock(now, 120);
        let x = restored.evaluate(&config, c, &fleet(c.monotonic));
        assert_eq!((x.selected, x.reason), (Some("backup"), Reason::Scheduled));
        assert_eq!(
            x.next,
            Some(NextRotation::Interval {
                unix_seconds: 10_240
            })
        );
        assert_eq!(
            restored.evaluate(&config, c, &fleet(c.monotonic)).selected,
            Some("backup")
        );
        let c = clock(now, 1000);
        assert_eq!(
            restored.evaluate(&config, c, &fleet(c.monotonic)).selected,
            Some("primary")
        );
        assert_eq!(
            restored.evaluate(&config, c, &fleet(c.monotonic)).selected,
            Some("primary")
        );
    }

    #[test]
    fn interval_uses_monotonic_time_in_process_and_pause_does_not_catch_up() {
        let now = Instant::now();
        let mut config = policy(Mode::Scheduled {
            schedule: Schedule::Interval { seconds: 120 },
        });
        let mut s = PolicyState::default();
        s.evaluate(&config, clock(now, 0), &fleet(now));
        let c = Clock {
            unix_seconds: 90_000,
            ..clock(now, 30)
        };
        assert_eq!(
            s.evaluate(&config, c, &fleet(c.monotonic)).selected,
            Some("primary")
        );
        let c = Clock {
            unix_seconds: 1_000,
            ..clock(now, 120)
        };
        assert_eq!(
            s.evaluate(&config, c, &fleet(c.monotonic)).selected,
            Some("backup")
        );

        config.paused = true;
        let c = clock(now, 900);
        assert_eq!(s.evaluate(&config, c, &fleet(c.monotonic)).next, None);
        config.paused = false;
        let x = s.evaluate(&config, c, &fleet(c.monotonic));
        assert_eq!(x.selected, Some("backup"));
        assert_eq!(
            x.next,
            Some(NextRotation::Interval {
                unix_seconds: 11_020
            })
        );
    }

    #[test]
    fn daily_schedule_repeated_or_skipped_minute_rotates_at_most_once_on_the_local_day() {
        let now = Instant::now();
        let config = policy(Mode::Scheduled {
            schedule: Schedule::Daily { minute: 120 },
        });
        let mut s = PolicyState::default();
        let x = s.evaluate(&config, daily(now, 0, 20_000, 119), &fleet(now));
        assert_eq!(
            x.next,
            Some(NextRotation::Daily {
                day: 20_000,
                minute: 120
            })
        );
        let c = daily(now, 61, 20_000, 180); // spring clock jump over 02:00
        let x = s.evaluate(&config, c, &fleet(c.monotonic));
        assert_eq!((x.selected, x.reason), (Some("backup"), Reason::Scheduled));
        assert_eq!(
            x.next,
            Some(NextRotation::Daily {
                day: 20_001,
                minute: 120
            })
        );

        let restored = toml::to_string(&s).unwrap();
        let mut s: PolicyState = toml::from_str(&restored).unwrap();
        let c = daily(now, 3601, 20_000, 120); // fall clock repeats 02:00
        assert_eq!(
            s.evaluate(&config, c, &fleet(c.monotonic)).selected,
            Some("backup")
        );

        let c = daily(now, 86400, 20_001, 120);
        assert_eq!(
            s.evaluate(&config, c, &fleet(c.monotonic)).selected,
            Some("primary")
        );
    }

    #[test]
    fn invalid_config_duplicate_snapshot_and_invalid_daily_clock_are_conservative() {
        let now = Instant::now();
        let mut s = PolicyState::default();
        let cfg = policy(Mode::Scheduled {
            schedule: Schedule::Interval {
                seconds: MIN_INTERVAL - 1,
            },
        });
        assert_eq!(
            s.evaluate(&cfg, clock(now, 0), &fleet(now)).reason,
            Reason::InvalidPolicy
        );
        let cfg = policy(Mode::Manual);
        assert_eq!(
            s.evaluate(
                &cfg,
                clock(now, 0),
                &[member("primary", now), member("primary", now)]
            )
            .reason,
            Reason::InvalidMembers
        );
        let cfg = policy(Mode::Scheduled {
            schedule: Schedule::Daily { minute: 50 },
        });
        let x = s.evaluate(&cfg, daily(now, 0, 3, 1440), &fleet(now));
        assert_eq!(x.selected, Some("primary"));
        assert_eq!(x.next, None);
    }
    #[test]
    fn revoking_fallback_does_not_continue_to_admit_the_auto_selected_backup() {
        let start = Instant::now();
        let mut cfg = policy(Mode::Manual);
        let mut s = PolicyState::default();
        let c = clock(start, 0);
        let backup = [member("backup", start)];
        cfg.allow_failover = true;
        assert_eq!(s.evaluate(&cfg, c, &backup).selected, Some("backup"));
        cfg.allow_failover = false;
        let blocked = s.evaluate(&cfg, c, &backup);
        assert_eq!(blocked.selected, None);
        assert!(blocked.state_changed && blocked.switched);
        assert_eq!(s.evaluate(&cfg, c, &backup).selected, None);
    }

    #[test]
    fn later_unverified_assignment_does_not_replace_last_working_rollback() {
        let start = Instant::now();
        let mut cfg = policy(Mode::Manual);
        let mut s = PolicyState::default();
        let c = clock(start, 0);
        let items = fleet(start);
        assert_eq!(s.evaluate(&cfg, c, &items).selected, Some("primary"));
        cfg.preferred = Some("unverified".into());
        assert_eq!(s.evaluate(&cfg, c, &items).selected, None);
        cfg.preferred = Some("backup".into());
        assert_eq!(s.evaluate(&cfg, c, &items).selected, Some("backup"));
        let rollback = s.rollback(&cfg, c, &items);
        assert_eq!(
            (rollback.selected, rollback.reason),
            (Some("primary"), Reason::Rollback)
        );
    }

    #[test]
    fn upstream_ids_are_namespaced_and_tampered_state_is_rejected() {
        let start = Instant::now();
        let c = clock(start, 0);
        let mut cfg = policy(Mode::Manual);
        cfg.preferred = Some("upstream:lab-01".into());
        let mut s = PolicyState::default();
        let items = [member("upstream:lab-01", start)];
        assert_eq!(
            s.evaluate(&cfg, c, &items).selected,
            Some("upstream:lab-01")
        );
        s.validate(&cfg).unwrap();
        let saved = toml::to_string(&s).unwrap();
        let mut restored: PolicyState = toml::from_str(&saved).unwrap();
        restored.validate(&cfg).unwrap();
        assert_eq!(restored.evaluate(&cfg, c, &[]).selected, None);

        let other = GroupPolicy {
            group: "Other".into(),
            ..cfg.clone()
        };
        assert!(restored.validate(&other).is_err());
        for id in ["upstream:", "upstream::lab-01", "lab:01", r"upstream:\bad"] {
            let bad = GroupPolicy {
                preferred: Some(id.into()),
                ..cfg.clone()
            };
            assert!(bad.validate().is_err());
        }

        restored.target = Some("upstream:wrong:scope".into());
        assert!(restored.validate(&cfg).is_err());
        assert_eq!(
            restored.evaluate(&cfg, c, &items).reason,
            Reason::InvalidState
        );
    }

    #[test]
    fn scheduled_switch_never_admits_backup_early_without_opt_in_and_has_no_direct_default() {
        let start = Instant::now();
        let mut s = PolicyState::default();
        let cfg = policy(Mode::Scheduled {
            schedule: Schedule::Interval { seconds: 120 },
        });
        let items = [member("backup", start)];
        let x = s.evaluate(&cfg, clock(start, 0), &items);
        assert_eq!(x.selected, None);
        assert_eq!(x.next_candidate, Some("backup"));
        let c = clock(start, 119);
        assert_eq!(
            s.evaluate(&cfg, c, &[member("backup", c.monotonic)])
                .selected,
            None
        );
        let c = clock(start, 120);
        assert_eq!(s.evaluate(&cfg, c, &[]).selected, None);
        let c = clock(start, 121);
        let x = s.evaluate(&cfg, c, &[member("backup", c.monotonic)]);
        assert_eq!(x.selected, None);
        assert_eq!(
            x.next,
            Some(NextRotation::Interval {
                unix_seconds: 10_240
            })
        );
    }
}
