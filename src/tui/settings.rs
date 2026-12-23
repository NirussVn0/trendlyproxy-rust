//! Owner-local provider and group settings. No secrets enter the dashboard model.
use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SettingsTab {
    General,
    Providers,
    Groups,
    Health,
    Advanced,
}
pub(super) const SETTINGS: [(SettingsTab, &str); 5] = [
    (SettingsTab::General, "General"),
    (SettingsTab::Providers, "Providers"),
    (SettingsTab::Groups, "Groups & Rotation"),
    (SettingsTab::Health, "Health & Safety"),
    (SettingsTab::Advanced, "Advanced"),
];

#[derive(Debug, Clone, Copy)]
pub(super) enum GroupCommand {
    New,
    Edit,
    Pause,
    Rollback,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct GroupConfig {
    pub(super) policy: GroupPolicy,
    pub(super) socks_port: u16,
    pub(super) http_port: u16,
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct GroupView {
    #[serde(flatten)]
    pub(super) config: GroupConfig,
    #[serde(default)]
    selected: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    pub(super) next_rotation: Option<NextRotation>,
    #[serde(default)]
    next_candidate: Option<String>,
    listener_active: bool,
}
fn valid_group_port(port: u16) -> bool {
    (22000..=22999).contains(&port)
}
pub(super) fn decode_groups(data: Value) -> Result<Vec<GroupView>> {
    let raw = data.as_array().context("invalid groups response")?;
    if raw.len() > MAX_ROWS {
        bail!("too many group routes");
    }
    let mut groups = Vec::with_capacity(raw.len());
    let mut names = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for entry in raw {
        let group: GroupView =
            serde_json::from_value(entry.clone()).map_err(|_| anyhow!("invalid group record"))?;
        let name = &group.config.policy.group;
        if name.is_empty()
            || name.len() > MAX_LABEL
            || clean(name, MAX_LABEL) != *name
            || !names.insert(name.clone())
            || ![group.config.socks_port, group.config.http_port]
                .into_iter()
                .all(|p| valid_group_port(p) && ports.insert(p))
        {
            bail!("invalid group identity or ports");
        }
        groups.push(group);
    }
    Ok(groups)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum UpstreamInternet {
    Reachable,
    ProbeFailed,
    #[default]
    #[serde(other)]
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct UpstreamSummary {
    pub(super) id: String,
    group: String,
    protocol: String,
    desired_running: bool,
    #[serde(default)]
    internet: UpstreamInternet,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProviderSummary {
    labeled: usize,
    pub(super) upstreams: Vec<UpstreamSummary>,
}
pub(super) fn decode_providers(data: &Value) -> Result<ProviderSummary> {
    let labeled = match data.get("wireguard_labels") {
        Some(Value::Object(map)) => map.len(),
        Some(Value::Array(rows)) => rows.len(),
        _ => bail!("invalid provider labels"),
    };
    let raw = data
        .get("upstreams")
        .and_then(Value::as_array)
        .context("invalid upstream list")?;
    if labeled > MAX_ROWS || raw.len() > MAX_ROWS {
        bail!("provider response exceeds limits");
    }
    let mut upstreams = Vec::with_capacity(raw.len());
    let mut ids = BTreeSet::new();
    for value in raw {
        let row: UpstreamSummary = serde_json::from_value(value.clone())
            .map_err(|_| anyhow!("invalid upstream metadata"))?;
        if row.id.len() > MAX_LABEL
            || row.id.is_empty()
            || !row
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || !matches!(row.protocol.as_str(), "socks5" | "http_connect")
            || !ids.insert(row.id.clone())
        {
            bail!("invalid upstream identity");
        }
        upstreams.push(row);
    }
    // Retain only ID/group/transport/intent and bounded enum health; never raw upstream details.
    Ok(ProviderSummary { labeled, upstreams })
}

impl App {
    pub(super) fn settings_work(&self) -> Option<Work> {
        if self.page != Page::Settings {
            return None;
        }
        match self.settings_tab {
            SettingsTab::Groups => Some(Work::Groups),
            SettingsTab::Providers => Some(Work::Providers),
            _ => None,
        }
    }

    pub(super) fn select_settings(&mut self, tab: SettingsTab) -> Intent {
        if self.page == Page::Setup {
            self.setup = None;
        }
        self.page = Page::Settings;
        self.settings_tab = tab;
        self.notice = None;
        self.settings_work().map_or(Intent::Draw, Intent::Work)
    }

    pub(super) fn step_settings(&mut self, step: isize) -> Intent {
        let current = SETTINGS
            .iter()
            .position(|(tab, _)| *tab == self.settings_tab)
            .unwrap_or_default();
        let next = (current as isize + step).rem_euclid(SETTINGS.len() as isize) as usize;
        self.select_settings(SETTINGS[next].0)
    }

    pub(super) fn upstream_form(&mut self) -> Intent {
        if self.demo {
            self.notice(
                Tone::Muted,
                "Upstream import needs a live daemon. Demo does not read files.",
            );
        } else if self.may_control() {
            self.dialog = Some(Dialog::Form(Form {
                kind: FormKind::Upstream,
                fields: vec![Field::new("Private draft file", "", 1024)],
                focus: 0,
            }));
        }
        Intent::Draw
    }

    fn active_upstream(&self) -> Option<&UpstreamSummary> {
        let id = self.upstream_focus.as_deref()?;
        self.providers
            .as_ref()?
            .upstreams
            .iter()
            .find(|row| row.id == id)
    }

    pub(super) fn move_upstream(&mut self, step: isize) {
        let Some(list) = self
            .providers
            .as_ref()
            .map(|p| &p.upstreams)
            .filter(|rows| !rows.is_empty())
        else {
            return;
        };
        let pos = list
            .iter()
            .position(|row| Some(&row.id) == self.upstream_focus.as_ref())
            .unwrap_or(0);
        self.upstream_focus = Some(
            list[pos.saturating_add_signed(step).min(list.len() - 1)]
                .id
                .clone(),
        );
    }

    pub(super) fn upstream_running(&mut self, running: bool) -> Intent {
        if self.demo || !self.may_control() {
            return Intent::Draw;
        }
        let Some(row) = self.active_upstream() else {
            self.notice(Tone::Warn, "Select an upstream first.");
            return Intent::Draw;
        };
        if row.desired_running == running {
            return Intent::Ignore;
        }
        Intent::Work(Work::Apply(Operation::UpstreamRunning {
            id: row.id.clone(),
            running,
        }))
    }

    fn active_group(&self) -> Option<&GroupView> {
        let name = self.group_focus.as_deref()?;
        self.groups
            .as_ref()?
            .iter()
            .find(|r| r.config.policy.group == name)
    }

    pub(super) fn move_group(&mut self, step: isize) {
        let Some(groups) = self.groups.as_ref().filter(|rows| !rows.is_empty()) else {
            return;
        };
        let pos = groups
            .iter()
            .position(|row| Some(&row.config.policy.group) == self.group_focus.as_ref())
            .unwrap_or(0);
        let next = pos.saturating_add_signed(step).min(groups.len() - 1);
        self.group_focus = Some(groups[next].config.policy.group.clone());
    }

    pub(super) fn group_command(&mut self, command: GroupCommand) -> Intent {
        if self.demo {
            self.notice(Tone::Muted, "Demo settings never change routes.");
            return Intent::Draw;
        }
        if !self.may_control() {
            return Intent::Draw;
        }
        let Some(groups) = &self.groups else {
            self.notice(
                Tone::Warn,
                "Group settings are unavailable or not loaded yet.",
            );
            return Intent::Draw;
        };
        let active = self.active_group().map(|view| view.config.clone());
        match command {
            GroupCommand::New => {
                let mut available = (22000..=22999).filter(|port| {
                    !groups
                        .iter()
                        .any(|g| g.config.socks_port == *port || g.config.http_port == *port)
                });
                let (Some(socks_port), Some(http_port)) = (available.next(), available.next())
                else {
                    self.notice(Tone::Warn, "No unreserved group ports.");
                    return Intent::Draw;
                };
                let (group, preferred) = self.active().map_or_else(
                    || (String::from("default"), None),
                    |r| (r.group.clone(), Some(r.id.clone())),
                );
                let config = GroupConfig {
                    policy: GroupPolicy {
                        group,
                        preferred,
                        mode: Mode::Manual,
                        allow_failover: false,
                        paused: false,
                    },
                    socks_port,
                    http_port,
                };
                self.dialog = Some(Dialog::Form(group_form(config, false)));
                Intent::Draw
            }
            GroupCommand::Edit => {
                if let Some(config) = active {
                    self.dialog = Some(Dialog::Form(group_form(config, true)));
                } else {
                    self.notice(Tone::Warn, "Select a group route first.");
                }
                Intent::Draw
            }
            GroupCommand::Pause => {
                if let Some(mut config) = active {
                    if !matches!(config.policy.mode, Mode::Scheduled { .. }) {
                        self.notice(Tone::Muted, "Pause affects scheduled rotation only.");
                        return Intent::Draw;
                    }
                    config.policy.paused = !config.policy.paused;
                    Intent::Work(Work::Apply(Operation::GroupSave(Box::new(config))))
                } else {
                    self.notice(Tone::Warn, "Select a group route first.");
                    Intent::Draw
                }
            }
            GroupCommand::Rollback | GroupCommand::Remove => {
                if let Some(config) = active {
                    let group = config.policy.group;
                    let (op, detail) = if matches!(command, GroupCommand::Remove) {
                        (
                            Operation::GroupRemove(group.clone()),
                            format!(
                                "Remove the local endpoints for {group}? Member profiles and their desired states are kept."
                            ),
                        )
                    } else {
                        (
                            Operation::GroupRollback(group.clone()),
                            format!(
                                "Restore the previous verified route for {group}? An unavailable member will not be started."
                            ),
                        )
                    };
                    self.dialog = Some(Dialog::Confirm { op, detail });
                } else {
                    self.notice(Tone::Warn, "Select a group route first.");
                }
                Intent::Draw
            }
        }
    }
}
fn group_form(config: GroupConfig, existing: bool) -> Form {
    let option = |value: bool| if value { "yes" } else { "no" };
    let mode = match config.policy.mode {
        Mode::Manual => "manual".to_owned(),
        Mode::HealthyFailover => "healthy".to_owned(),
        Mode::Scheduled {
            schedule: Schedule::Interval { seconds },
        } => format!("interval:{seconds}"),
        Mode::Scheduled {
            schedule: Schedule::Daily { minute },
        } => format!("daily:{:02}:{:02}", minute / 60, minute % 60),
    };
    Form {
        fields: vec![
            Field::new("Group name", &config.policy.group, 64),
            Field::new(
                "Preferred member ID (optional)",
                config.policy.preferred.clone().unwrap_or_default(),
                96,
            ),
            Field::new("SOCKS port (22000–22999)", config.socks_port.to_string(), 5),
            Field::new("HTTP port (22000–22999)", config.http_port.to_string(), 5),
            Field::new(
                "Mode: manual | healthy | interval:seconds | daily:HH:MM",
                mode,
                32,
            ),
            Field::new(
                "Allow healthy backup (yes/no)",
                option(config.policy.allow_failover),
                3,
            ),
            Field::new(
                "Pause scheduled rotation (yes/no)",
                option(config.policy.paused),
                3,
            ),
        ],
        kind: FormKind::Group(existing.then_some(Box::new(config))),
        focus: 0,
    }
}
pub(super) fn parse_group_form(form: &Form) -> std::result::Result<GroupConfig, &'static str> {
    let [group, preferred, socks, http, mode, backup, paused] = form.fields.as_slice() else {
        return Err("Unexpected group form.");
    };
    let group = group.text.trim();
    if group.is_empty() || group.len() > 64 {
        return Err("Group needs a name up to 64 bytes.");
    }
    let preferred = preferred.text.trim();
    if preferred.len() > MAX_LABEL {
        return Err("Preferred ID is too long.");
    }
    let port = |field: &Field| -> Option<u16> {
        field
            .text
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| valid_group_port(*p))
    };
    let socks_port = port(socks).ok_or("SOCKS port must be 22000–22999.")?;
    let http_port = port(http)
        .filter(|p| *p != socks_port)
        .ok_or("HTTP port must differ and be 22000–22999.")?;
    let choice = mode.text.trim().to_ascii_lowercase();
    let mode = match choice.as_str() {
        "manual" => Mode::Manual,
        "healthy" => Mode::HealthyFailover,
        other if let Some(seconds) = other.strip_prefix("interval:") => {
            let seconds = seconds
                .parse::<u64>()
                .ok()
                .filter(|s| (60..=2_592_000).contains(s))
                .ok_or("Interval must be 60–2592000 seconds.")?;
            Mode::Scheduled {
                schedule: Schedule::Interval { seconds },
            }
        }
        other if let Some(time) = other.strip_prefix("daily:") => {
            let (hour, minute) = time
                .split_once(':')
                .ok_or("Use daily:HH:MM (local time).")?;
            let part = |p: &str, bound| -> Option<u16> {
                (p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit())).then_some(())?;
                p.parse::<u16>().ok().filter(|n| *n < bound)
            };
            let hour = part(hour, 24).ok_or("Use daily:HH:MM (local time).")?;
            let minute = part(minute, 60).ok_or("Use daily:HH:MM (local time).")?;
            Mode::Scheduled {
                schedule: Schedule::Daily {
                    minute: hour * 60 + minute,
                },
            }
        }
        _ => return Err("Choose manual, healthy, interval:seconds or daily:HH:MM."),
    };
    let flag = |field: &Field| match field.text.trim().to_ascii_lowercase().as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    };
    let allow_failover = flag(backup).ok_or("Allow backup must be yes or no.")?;
    let paused = flag(paused).ok_or("Pause rotation must be yes or no.")?;
    if let FormKind::Group(Some(previous)) = &form.kind
        && (previous.policy.group != group
            || previous.socks_port != socks_port
            || previous.http_port != http_port)
    {
        return Err("Existing group name and ports are fixed.");
    }
    let policy = GroupPolicy {
        group: group.into(),
        preferred: (!preferred.is_empty()).then(|| preferred.to_owned()),
        mode,
        allow_failover,
        paused,
    };
    policy
        .validate()
        .map_err(|_| "Invalid group name, member ID or policy.")?;
    Ok(GroupConfig {
        policy,
        socks_port,
        http_port,
    })
}

fn next_rotation_text(next: Option<NextRotation>) -> String {
    match next {
        Some(NextRotation::Interval { unix_seconds }) => {
            match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(now) => format!(
                    "in {}",
                    elapsed(Some(unix_seconds.saturating_sub(now.as_secs())))
                ),
                Err(_) => "clock unavailable".into(),
            }
        }
        Some(NextRotation::Daily { minute, .. }) => format!(
            "{:02}:{:02} local, next eligible day",
            minute / 60,
            minute % 60
        ),
        None => "—".into(),
    }
}

fn group_reason(reason: Option<&str>) -> &'static str {
    match reason {
        Some("kept") => "verified selection unchanged",
        Some("preferred") => "verified preferred member",
        Some("failover") => "switched to healthy backup",
        Some("scheduled") => "scheduled rotation",
        Some("schedule_skipped") => "rotation skipped; no verified alternative",
        Some("paused") => "scheduled rotation paused",
        Some("hold_down") => "waiting to avoid rapid switching",
        Some("rollback") => "previous verified member restored",
        Some("rollback_unavailable") => "previous member not verified",
        Some("no_selection") => "no member selected",
        Some("no_verified_member") => "no verified member; traffic blocked",
        Some("invalid_policy" | "invalid_state" | "invalid_clock" | "invalid_members") => {
            "invalid route state; traffic blocked"
        }
        _ => "—",
    }
}

pub(super) fn settings_page(f: &mut Frame, area: Rect, app: &App, theme: Theme, hits: &mut Hits) {
    let block = Block::new()
        .borders(Borders::TOP)
        .style(theme.panel())
        .border_style(theme.tint(Tone::Accent))
        .title(Span::styled("  SETTINGS  ", theme.title()));
    let inside = pad(block.inner(area), 1, 0);
    f.render_widget(block, area);
    let full = inside.width >= 73;
    let compact = ["General", "Providers", "Groups", "Safety", "Advanced"];
    let tabs = SETTINGS
        .iter()
        .enumerate()
        .map(|(i, (tab, name))| {
            (
                if full { *name } else { compact[i] },
                Tap::SettingsTab(*tab),
                app.settings_tab == *tab,
            )
        })
        .collect::<Vec<_>>();
    bar(
        f,
        area_part(inside, 0, 0, inside.width, 1),
        &tabs,
        theme,
        hits,
    );
    let (_, title) = SETTINGS
        .iter()
        .find(|(tab, _)| *tab == app.settings_tab)
        .copied()
        .unwrap_or(SETTINGS[0]);
    let body = area_part(inside, 0, 2, inside.width, inside.height.saturating_sub(2));
    line(f, body, 0, Line::from(label(title, theme.title())));
    let render_text = |f: &mut Frame, y: u16, rows: &[&str]| {
        let lines = rows
            .iter()
            .map(|s| Line::from(label(*s, theme.tint(Tone::Normal))))
            .collect::<Vec<_>>();
        f.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: true }),
            area_part(body, 0, y, body.width, body.height),
        );
    };
    match app.settings_tab {
        SettingsTab::General => {
            render_text(
                f,
                2,
                &[
                    "Use the setup wizard to preview, import, start, and test one proxy.",
                    "Skip saves only a setup preference. Q detaches the TUI only.",
                    "All local proxy endpoints listen on loopback.",
                ],
            );
            bar(
                f,
                area_part(body, 0, 6, body.width, 1),
                &[("W Run setup", Tap::Action(Action::Setup), true)],
                theme,
                hits,
            );
        }
        SettingsTab::Providers => {
            render_text(
                f,
                2,
                &[
                    "WireGuard profiles: Surfshark, Mullvad, Proton VPN, or custom .conf.",
                    "Labels do not log in to providers or certify a live VPN connection.",
                    "Custom HTTP CONNECT / SOCKS5: import a private draft file.",
                    "The daemon tests through the upstream before saving. Auth is private;",
                    "plain HTTP/SOCKS auth is not encrypted to the upstream. Use trusted links.",
                ],
            );
            let status = if app.demo {
                "Demo: no configuration is saved.".into()
            } else if app.connection != Connection::Live {
                "Connect the daemon to view provider settings.".into()
            } else if let Some(summary) = &app.providers {
                format!(
                    "{} labeled WireGuard profiles · {} custom upstreams",
                    summary.labeled,
                    summary.upstreams.len()
                )
            } else if app.providers_unavailable {
                "Provider list unavailable.".into()
            } else {
                "Loading provider metadata…".into()
            };
            line(
                f,
                body,
                8,
                Line::from(label(status, theme.tint(Tone::Muted))),
            );
            let mut controls = vec![("N Import WireGuard", Tap::Action(Action::Setup), true)];
            if !app.demo && app.connection == Connection::Live {
                controls.push(("U Test + import upstream", Tap::ImportUpstream, false));
            }
            if app.connection == Connection::Live
                && let Some(upstream) = app.active_upstream()
                && let Some(summary) = &app.providers
            {
                let index = summary
                    .upstreams
                    .iter()
                    .position(|row| row.id == upstream.id)
                    .unwrap_or(0);
                let protocol = if upstream.protocol == "socks5" {
                    "SOCKS5"
                } else {
                    "HTTP CONNECT"
                };
                line(
                    f,
                    body,
                    9,
                    Line::from(label(
                        format!(
                            "{}/{} {} · {} · {} · {} (desired)",
                            index + 1,
                            summary.upstreams.len(),
                            clean(&upstream.id, 20),
                            clean(&upstream.group, 15),
                            protocol,
                            if upstream.desired_running {
                                "enabled"
                            } else {
                                "disabled"
                            }
                        ),
                        theme.tint(Tone::Normal),
                    )),
                );
                let (internet, tone) = match (upstream.desired_running, upstream.internet) {
                    (false, _) => ("Disabled · no new group leases", Tone::Muted),
                    (true, UpstreamInternet::Reachable) => {
                        ("Internet: verified through upstream", Tone::Good)
                    }
                    (true, UpstreamInternet::ProbeFailed) => {
                        ("Internet: probe failed · blocked", Tone::Warn)
                    }
                    (true, UpstreamInternet::Unknown) => {
                        ("Internet: awaiting fresh probe", Tone::Muted)
                    }
                };
                line(f, body, 10, Line::from(label(internet, theme.tint(tone))));
                let (button, enable) = if upstream.desired_running {
                    ("X Disable", false)
                } else {
                    ("S Enable", true)
                };
                controls.push((button, Tap::UpstreamRunning(enable), false));
            }
            bar(
                f,
                area_part(body, 0, 11, body.width, 1),
                &controls,
                theme,
                hits,
            );
            hits.scroll = body;
        }
        SettingsTab::Groups => {
            line(
                f,
                body,
                1,
                Line::from(label(
                    "Fail-closed: no verified member means block, never direct Internet.",
                    theme.tint(Tone::Muted),
                )),
            );
            if app.demo {
                line(
                    f,
                    body,
                    3,
                    Line::from(label(
                        "Demo: route settings require a live daemon.",
                        theme.tint(Tone::Warn),
                    )),
                );
                // This is an instructional example, not a synthetic running
                // group or an interactive control in demo mode.
                for (y, text) in [
                    (5, "Example layout (not configured)"),
                    (6, "Group: work  ·  Mode: Manual"),
                    (7, "SOCKS5: 127.0.0.1:22000  ·  HTTP: 127.0.0.1:22001"),
                    (
                        8,
                        "Route: blocked until a same-group member passes a real probe",
                    ),
                    (9, "Rotation: disabled  ·  Failover: off  ·  Next: —"),
                ] {
                    line(f, body, y, Line::from(label(text, theme.tint(Tone::Muted))));
                }
                return;
            }
            if app.connection != Connection::Live {
                line(
                    f,
                    body,
                    3,
                    Line::from(label(
                        "Daemon offline. No route settings can be changed.",
                        theme.tint(Tone::Warn),
                    )),
                );
                return;
            }
            let Some(groups) = &app.groups else {
                line(
                    f,
                    body,
                    3,
                    Line::from(label(
                        if app.groups_unavailable {
                            "Group settings unavailable."
                        } else {
                            "Loading group settings…"
                        },
                        theme.tint(Tone::Muted),
                    )),
                );
                return;
            };
            if let Some(group) = app.active_group() {
                let config = &group.config;
                let p = &config.policy;
                let pos = groups
                    .iter()
                    .position(|view| view.config.policy.group == p.group)
                    .unwrap_or(0);
                let start = pos.saturating_sub(1).min(groups.len().saturating_sub(3));
                let mut x = 0;
                for (n, view) in groups.iter().skip(start).take(3).enumerate() {
                    let name = &view.config.policy.group;
                    let shown = clean(name, 19);
                    let width = (shown.chars().count() as u16 * 2 + 3).min(24);
                    let row = area_part(body, x, 3, width, 1);
                    x += width + 1;
                    f.render_widget(
                        Paragraph::new(format!(
                            "{} {shown}",
                            if name == &p.group { ">" } else { " " }
                        ))
                        .style(theme.button(name == &p.group)),
                        row,
                    );
                    if !row.is_empty() {
                        hits.put(row, Tap::GroupSelect(name.clone()));
                    }
                    if n == 2 {
                        break;
                    }
                }
                let mode = match p.mode {
                    Mode::Manual => "Manual",
                    Mode::HealthyFailover => "Healthy failover",
                    Mode::Scheduled { .. } if p.paused => "Schedule paused",
                    Mode::Scheduled { .. } => "Schedule",
                };
                line(
                    f,
                    body,
                    4,
                    Line::from(label(
                        format!(
                            "{}/{} {} · {mode} · preferred {}",
                            pos + 1,
                            groups.len(),
                            clean(&p.group, 24),
                            clean(p.preferred.as_deref().unwrap_or("—"), 27)
                        ),
                        theme.title(),
                    )),
                );
                line(
                    f,
                    body,
                    5,
                    Line::from(label(
                        format!(
                            "socks5h://127.0.0.1:{}   http://127.0.0.1:{}{}",
                            config.socks_port,
                            config.http_port,
                            if group.listener_active {
                                ""
                            } else {
                                " · not listening"
                            }
                        ),
                        theme.tint(if group.listener_active {
                            Tone::Normal
                        } else {
                            Tone::Warn
                        }),
                    )),
                );
                line(
                    f,
                    body,
                    6,
                    Line::from(label(
                        format!(
                            "Route: {}  ·  {}",
                            clean(group.selected.as_deref().unwrap_or("blocked"), 24),
                            group_reason(group.reason.as_deref())
                        ),
                        theme.tint(if group.selected.is_some() {
                            Tone::Normal
                        } else {
                            Tone::Warn
                        }),
                    )),
                );
                line(
                    f,
                    body,
                    7,
                    Line::from(label(
                        format!(
                            "Next: {}  ·  preview {}",
                            next_rotation_text(group.next_rotation),
                            clean(group.next_candidate.as_deref().unwrap_or("—"), 24)
                        ),
                        theme.tint(Tone::Muted),
                    )),
                );
            } else {
                line(
                    f,
                    body,
                    3,
                    Line::from(label(
                        "No group endpoints. Create one from existing members.",
                        theme.tint(Tone::Muted),
                    )),
                );
            }
            let mut controls = vec![("N New", Tap::GroupCommand(GroupCommand::New), true)];
            if let Some(active) = app.active_group() {
                controls.push(("E Edit", Tap::GroupCommand(GroupCommand::Edit), false));
                if matches!(active.config.policy.mode, Mode::Scheduled { .. }) {
                    controls.push((
                        if active.config.policy.paused {
                            "P Resume"
                        } else {
                            "P Pause"
                        },
                        Tap::GroupCommand(GroupCommand::Pause),
                        false,
                    ));
                }
                controls.push((
                    "R Roll back",
                    Tap::GroupCommand(GroupCommand::Rollback),
                    false,
                ));
                controls.push(("D Remove", Tap::GroupCommand(GroupCommand::Remove), false));
            }
            bar(
                f,
                area_part(
                    body,
                    0,
                    if groups.is_empty() { 5 } else { 9 },
                    body.width,
                    1,
                ),
                &controls,
                theme,
                hits,
            );
            hits.scroll = body;
        }
        SettingsTab::Health => {
            render_text(
                f,
                2,
                &[
                    "Daemon HTTPS probe must use the selected proxy. No probe = unverified.",
                    "A running process or WireGuard handshake is not a reachability test.",
                    "Failover considers fresh, verified members in the same group only.",
                    "Manual Stop is durable. A policy never starts a stopped member.",
                ],
            );
            bar(
                f,
                area_part(body, 0, 7, body.width, 1),
                &[("4 Health details", Tap::Page(Page::Health), true)],
                theme,
                hits,
            );
        }
        SettingsTab::Advanced => {
            render_text(
                f,
                2,
                &[
                    "Diagnostics: trendproxy doctor, status and logs.",
                    "Daemon options: --state-dir, --engine, and daemon --probe-url.",
                    "Local IPC and private files should remain owner-only.",
                    "No host routing changes. No direct-target fallback.",
                ],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upstream_health_is_observed_or_unknown_without_retaining_raw_values() {
        let data = serde_json::json!({"wireguard_labels":{},"upstreams":[
            {"id":"a","group":"work","protocol":"http_connect","desired_running":true,"internet":"reachable"},
            {"id":"b","group":"work","protocol":"socks5","desired_running":true,"internet":"probe_failed"},
            {"id":"c","group":"work","protocol":"socks5","desired_running":true,"internet":"SYNTHETIC_SECRET_CANARY"},
            {"id":"d","group":"work","protocol":"socks5","desired_running":true}
        ]});
        let summary = decode_providers(&data).unwrap();
        assert_eq!(summary.upstreams[0].internet, UpstreamInternet::Reachable);
        assert_eq!(summary.upstreams[1].internet, UpstreamInternet::ProbeFailed);
        assert_eq!(summary.upstreams[2].internet, UpstreamInternet::Unknown);
        assert_eq!(summary.upstreams[3].internet, UpstreamInternet::Unknown);
        assert!(!format!("{summary:?}").contains("SYNTHETIC_SECRET_CANARY"));
    }
}
