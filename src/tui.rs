//! Terminal client of the local daemon. No engine or connection is started here.
mod settings;
mod setup;

use self::{
    settings::{
        GroupCommand, GroupConfig, GroupView, ProviderSummary, SettingsTab, decode_groups,
        decode_providers, parse_group_form, settings_page,
    },
    setup::{PROVIDER_OPTIONS, Setup, SetupImport, SetupStep, setup_page},
};
use crate::{
    daemon::{self, Reply, Request, Selector},
    group_policy::{GroupPolicy, Mode, NextRotation, Schedule},
    registry::providers::ProviderLabel,
};
use anyhow::{Context, Result, anyhow, bail};
use crossterm::{
    cursor::Show,
    event::{
        self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
        Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
        MouseEventKind,
    },
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    Frame, Terminal, TerminalOptions, Viewport,
    backend::CrosstermBackend,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Clear, Paragraph, Row as TableRow, Table, Wrap},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, IsTerminal as _},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::mpsc, task::JoinSet, time::MissedTickBehavior};

const REFRESH: Duration = Duration::from_secs(2);
const READ_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_ROWS: usize = 128;
const MIN_WIDTH: u16 = 48;
const MIN_HEIGHT: u16 = 14;
const MAX_LOG_LINES: usize = 100;
const MAX_LABEL: usize = 96;
const UNKNOWN: &str = "—";

#[derive(Debug, Clone, Deserialize, PartialEq)]
struct Instance {
    id: String,
    name: String,
    group: String,
    socks_port: u16,
    http_port: u16,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    desired_running: bool,
    #[serde(default)]
    process: String,
    #[serde(default)]
    tunnel: String,
    #[serde(default)]
    internet: String,
    #[serde(default)]
    host_link: String,
    #[serde(default)]
    rss_bytes: Option<u64>,
    #[serde(default)]
    cpu_percent: Option<f64>,
    #[serde(default)]
    rx_bytes: Option<u64>,
    #[serde(default)]
    tx_bytes: Option<u64>,
    #[serde(default)]
    rx_bytes_per_sec: Option<u64>,
    #[serde(default)]
    tx_bytes_per_sec: Option<u64>,
    #[serde(default)]
    latency_ms: Option<f64>,
    #[serde(default)]
    exit_ip: Option<IpAddr>,
    #[serde(default)]
    handshake_age_secs: Option<u64>,
    #[serde(default)]
    restart_count: Option<u64>,
    #[serde(default)]
    last_health_secs: Option<u64>,
    #[serde(default)]
    recovery: Option<String>,
}
impl Instance {
    fn status(&self) -> (&'static str, Tone) {
        match (
            self.process.as_str(),
            self.tunnel.as_str(),
            self.internet.as_str(),
        ) {
            ("running", "up", "reachable") => ("PROBE OK", Tone::Good),
            ("running", "up", "probe_failed") => ("PROBE FAIL", Tone::Bad),
            ("running", "up", "up") => ("ONLINE", Tone::Good),
            ("running", "up", "down") => ("NO NET", Tone::Bad),
            ("running", "up", _) => ("TUNNEL UP", Tone::Good),
            ("running", "down", _) => ("DEGRADED", Tone::Bad),
            ("running", _, _) => ("CHECKING", Tone::Warn),
            ("starting", _, _) => ("STARTING", Tone::Warn),
            ("stopping", _, _) => ("STOPPING", Tone::Warn),
            ("backoff" | "recovering", _, _) => ("RECOVERY", Tone::Warn),
            ("stopped", _, _) if self.desired_running => ("DEGRADED", Tone::Bad),
            ("stopped", _, _) => ("STOPPED", Tone::Muted),
            _ => ("UNKNOWN", Tone::Muted),
        }
    }
    fn traffic(&self) -> Option<u64> {
        self.rx_bytes?.checked_add(self.tx_bytes?)
    }
    fn socks(&self) -> String {
        format!("socks5h://127.0.0.1:{}", self.socks_port)
    }
    fn http(&self) -> String {
        format!("http://127.0.0.1:{}", self.http_port)
    }
    fn region(&self) -> &str {
        self.country
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(UNKNOWN)
    }
}
fn clean(s: &str, max: usize) -> String {
    // Drop control and bidi-override characters before passing to terminal widgets.
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(max)
        .collect()
}
fn decode_rows(value: Value) -> Result<Vec<Instance>> {
    let raw = value.as_array().context("invalid catalog response")?;
    if raw.len() > MAX_ROWS {
        bail!("catalog exceeds supported size");
    }
    let mut ids = BTreeSet::new();
    let mut rows = Vec::with_capacity(raw.len());
    for entry in raw {
        let mut row: Instance = serde_json::from_value(entry.clone())
            .map_err(|_| anyhow!("invalid instance record"))?;
        if row.id.is_empty()
            || row.id.len() > MAX_LABEL
            || !row
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || !ids.insert(row.id.clone())
            || row.socks_port == 0
            || row.http_port == 0
        {
            bail!("invalid instance identity or endpoint");
        }
        row.name = clean(&row.name, MAX_LABEL);
        row.group = clean(&row.group, MAX_LABEL);
        row.country = row.country.map(|s| clean(&s, 16));
        row.tags = row
            .tags
            .into_iter()
            .take(16)
            .map(|s| clean(&s, 24))
            .collect();
        row.recovery = row.recovery.map(|s| clean(&s, MAX_LABEL));
        rows.push(row);
    }
    Ok(rows)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Fleet,
    Detail,
    Logs,
    Health,
    Help,
    Settings,
    Setup,
}
const PAGES: [(Page, &str); 6] = [
    (Page::Fleet, "1 Fleet"),
    (Page::Detail, "2 Detail"),
    (Page::Logs, "3 Logs"),
    (Page::Health, "4 Health"),
    (Page::Help, "5 Help"),
    (Page::Settings, "6 Settings"),
];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sort {
    Name,
    Group,
    Status,
}
impl Sort {
    fn next(self) -> Self {
        match self {
            Self::Name => Self::Group,
            Self::Group => Self::Status,
            Self::Status => Self::Name,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Group => "group",
            Self::Status => "status",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Connection {
    Connecting,
    Live,
    Offline,
    Slow,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tone {
    Normal,
    Muted,
    Accent,
    Good,
    Warn,
    Bad,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    Start,
    Stop,
    Restart,
    Test,
}
impl Lifecycle {
    fn name(self) -> &'static str {
        match self {
            Self::Start => "Start",
            Self::Stop => "Stop",
            Self::Restart => "Restart",
            Self::Test => "Test",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Import {
    path: PathBuf,
    group: String,
    setup: Option<SetupImport>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Edit {
    id: String,
    name: Option<String>,
    group: Option<String>,
    country: Option<String>,
    tags: Option<Vec<String>>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum Operation {
    Lifecycle(Lifecycle, Vec<String>),
    SetupLifecycle {
        verb: Lifecycle,
        session: u64,
        id: String,
    },
    Preview(Import),
    Import(Import, u64),
    Edit(Edit),
    Delete(String),
    UpstreamImport(PathBuf),
    UpstreamRunning {
        id: String,
        running: bool,
    },
    GroupSave(Box<GroupConfig>),
    GroupRollback(String),
    GroupRemove(String),
}
impl Operation {
    fn name(&self) -> &'static str {
        match self {
            Self::Lifecycle(action, _) | Self::SetupLifecycle { verb: action, .. } => action.name(),
            Self::Preview(_) => "Preview import",
            Self::Import(..) => "Import",
            Self::Edit(_) => "Save details",
            Self::Delete(_) => "Delete",
            Self::UpstreamImport(_) => "Test and import upstream",
            Self::UpstreamRunning { running: true, .. } => "Enable upstream",
            Self::UpstreamRunning { running: false, .. } => "Disable upstream",
            Self::GroupSave(_) => "Save group",
            Self::GroupRollback(_) => "Roll back group",
            Self::GroupRemove(_) => "Remove group endpoint",
        }
    }
    fn request(&self) -> Request {
        match self {
            Self::Lifecycle(action, ids) => lifecycle_request(*action, ids),
            Self::SetupLifecycle { verb, id, .. } => {
                lifecycle_request(*verb, std::slice::from_ref(id))
            }
            Self::Preview(i) => match &i.setup {
                Some(setup) => Request::PreviewProviderImport {
                    path: i.path.clone(),
                    group: i.group.clone(),
                    provider: setup.provider,
                    endpoint_ips: Vec::new(),
                },
                None => Request::PreviewImport {
                    path: i.path.clone(),
                    group: i.group.clone(),
                },
            },
            Self::Import(i, token) => match &i.setup {
                Some(setup) => Request::ImportProviderConfirmed {
                    path: i.path.clone(),
                    group: i.group.clone(),
                    provider: setup.provider,
                    token: *token,
                    endpoint_ips: Vec::new(),
                },
                None => Request::ImportConfirmed {
                    path: i.path.clone(),
                    group: i.group.clone(),
                    token: *token,
                },
            },
            Self::Edit(e) => Request::Edit {
                id: e.id.clone(),
                name: e.name.clone(),
                group: e.group.clone(),
                country: e.country.clone(),
                tags: e.tags.clone(),
            },
            Self::Delete(id) => Request::Delete { id: id.clone() },
            Self::UpstreamImport(path) => Request::UpstreamImport { path: path.clone() },
            Self::UpstreamRunning { id, running } => Request::UpstreamSetRunning {
                id: id.clone(),
                running: *running,
            },
            Self::GroupSave(config) => Request::GroupSet {
                policy: config.policy.clone(),
                socks_port: config.socks_port,
                http_port: config.http_port,
            },
            Self::GroupRollback(group) => Request::GroupRollback {
                group: group.clone(),
            },
            Self::GroupRemove(group) => Request::GroupRemove {
                group: group.clone(),
            },
        }
    }
    fn setup_session(&self) -> Option<u64> {
        match self {
            Self::SetupLifecycle { session, .. } => Some(*session),
            Self::Preview(import) | Self::Import(import, _) => {
                import.setup.as_ref().map(|s| s.session)
            }
            _ => None,
        }
    }
    fn lifecycle(&self) -> Option<(Lifecycle, &[String])> {
        match self {
            Self::Lifecycle(verb, ids) => Some((*verb, ids)),
            Self::SetupLifecycle { verb, id, .. } => Some((*verb, std::slice::from_ref(id))),
            _ => None,
        }
    }
    fn touches(&self, id: &str) -> bool {
        match self {
            Self::Lifecycle(_, ids) => ids.iter().any(|i| i == id),
            Self::SetupLifecycle { id: target, .. } => target == id,
            Self::Edit(e) => e.id == id,
            Self::Delete(target) => target == id,
            _ => false,
        }
    }
}
fn lifecycle_request(verb: Lifecycle, ids: &[String]) -> Request {
    let selector = if let [id] = ids {
        Selector::Id(id.clone())
    } else {
        Selector::Ids(ids.to_vec())
    };
    match verb {
        Lifecycle::Start => Request::Start(selector),
        Lifecycle::Stop => Request::Stop(selector),
        Lifecycle::Restart => Request::Restart(selector),
        Lifecycle::Test => Request::Test(selector),
    }
}
#[derive(Debug, Clone)]
enum Work {
    Refresh,
    Logs(String),
    Groups,
    Providers,
    SetupStatus,
    SetupDismiss,
    Apply(Operation),
}
impl Work {
    fn request(&self) -> Request {
        match self {
            Self::Refresh => Request::List,
            Self::Logs(id) => Request::Logs(Selector::Id(id.clone())),
            Self::Groups => Request::GroupList,
            Self::Providers => Request::ProviderList,
            Self::SetupStatus => Request::SetupStatus,
            Self::SetupDismiss => Request::SetupDismiss,
            Self::Apply(op) => op.request(),
        }
    }
    fn read_only(&self) -> bool {
        matches!(
            self,
            Self::Refresh
                | Self::Logs(_)
                | Self::Groups
                | Self::Providers
                | Self::SetupStatus
                | Self::Apply(Operation::Preview(_))
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Start,
    Stop,
    Restart,
    Test,
    Import,
    Edit,
    Delete,
    Endpoint,
    Logs,
    Filter,
    Sort,
    Select,
    Help,
    Setup,
    Settings,
}
const COMMANDS: [(Action, &str, &str); 15] = [
    (Action::Start, "S", "Start selected"),
    (Action::Stop, "X", "Stop selected"),
    (Action::Restart, "R", "Restart selected"),
    (Action::Test, "T", "Check health"),
    (Action::Import, "N", "Import directory"),
    (Action::Edit, "E", "Edit instance"),
    (Action::Delete, "D", "Delete instance"),
    (Action::Endpoint, "C", "Show endpoints"),
    (Action::Logs, "L", "Open event logs"),
    (Action::Filter, "/", "Filter instances"),
    (Action::Sort, "G", "Change sort"),
    (Action::Select, "A", "Select all visible"),
    (Action::Help, "?", "Keyboard help"),
    (Action::Setup, "W", "Run setup wizard"),
    (Action::Settings, "6", "Open settings"),
];
#[derive(Debug, Clone)]
enum FormKind {
    Filter,
    Import(Option<SetupImport>),
    Edit(Box<Instance>),
    Upstream,
    Group(Option<Box<GroupConfig>>),
}
#[derive(Debug, Clone)]
struct Field {
    label: &'static str,
    text: String,
    cursor: usize,
    limit: usize,
}
impl Field {
    fn new(label: &'static str, text: impl Into<String>, limit: usize) -> Self {
        let text = text.into();
        let cursor = text.len();
        Self {
            label,
            text,
            cursor,
            limit,
        }
    }
    fn before(&self) -> usize {
        self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i)
    }
    fn after(&self) -> usize {
        self.cursor
            + self.text[self.cursor..]
                .chars()
                .next()
                .map_or(0, char::len_utf8)
    }
    fn insert(&mut self, s: &str) {
        let s = clean(s, self.limit.saturating_sub(self.text.chars().count()));
        self.text.insert_str(self.cursor, &s);
        self.cursor += s.len();
    }
    fn show(&self, width: usize) -> String {
        let left = &self.text[..self.cursor];
        let left = left
            .chars()
            .rev()
            .take(width.saturating_sub(2))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<String>();
        let right = &self.text[self.cursor..];
        format!(
            "{}{}▏{right}",
            if left.len() < self.cursor { "…" } else { "" },
            left
        )
    }
    fn key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Left => self.cursor = self.before(),
            KeyCode::Right => self.cursor = self.after(),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            KeyCode::Backspace => {
                let prev = self.before();
                self.text.drain(prev..self.cursor);
                self.cursor = prev;
            }
            KeyCode::Delete => {
                self.text.drain(self.cursor..self.after());
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.text.clear();
                self.cursor = 0;
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let mut buf = [0; 4];
                self.insert(c.encode_utf8(&mut buf));
            }
            _ => return false,
        }
        true
    }
}
#[derive(Debug, Clone)]
struct Form {
    kind: FormKind,
    fields: Vec<Field>,
    focus: usize,
}
#[derive(Debug)]
enum Dialog {
    Form(Form),
    Confirm {
        op: Operation,
        detail: String,
    },
    Preview {
        import: Import,
        token: u64,
        rows: Vec<Instance>,
        scroll: usize,
    },
    Endpoint(Box<Instance>),
    Palette {
        query: Field,
        selected: usize,
    },
}
#[derive(Debug, Clone)]
enum Tap {
    Page(Page),
    Focus(String),
    Check(String),
    Action(Action),
    Submit,
    Cancel,
    Field(usize),
    SetupProvider(usize),
    SetupProfile(usize),
    SetupNext,
    SetupSkip,
    SettingsTab(SettingsTab),
    GroupSelect(String),
    GroupCommand(GroupCommand),
    ImportUpstream,
    UpstreamRunning(bool),
}
#[derive(Default)]
struct Hits {
    items: Vec<(Rect, Tap)>,
    scroll: Rect,
    interactive: bool,
}
impl Hits {
    fn put(&mut self, area: Rect, tap: Tap) {
        if !area.is_empty() {
            self.items.push((area, tap));
        }
    }
    fn at(&self, x: u16, y: u16) -> Option<Tap> {
        self.items
            .iter()
            .rev()
            .find(|(r, _)| contains(*r, x, y))
            .map(|(_, tap)| tap.clone())
    }
}
fn contains(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.right() && y >= r.y && y < r.bottom()
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Notice {
    text: String,
    tone: Tone,
}
enum Intent {
    Ignore,
    Draw,
    Quit,
    Work(Work),
}

struct App {
    demo: bool,
    colors: bool,
    connection: Connection,
    rows: Vec<Instance>,
    focus: Option<String>,
    checked: BTreeSet<String>,
    page: Page,
    filter: String,
    sort: Sort,
    first: usize,
    page_size: usize,
    log_scroll: usize,
    logs: BTreeMap<String, Vec<String>>,
    last_control: BTreeMap<String, Notice>,
    dialog: Option<Dialog>,
    notice: Option<Notice>,
    pending: Option<Operation>,
    refresh_running: bool,
    logs_running: bool,
    refresh_after_job: bool,
    uptime_secs: Option<u64>,
    initial_catalog_seen: bool,
    check_setup_status: bool,
    setup_dismiss_running: bool,
    setup_counter: u64,
    setup: Option<Setup>,
    settings_tab: SettingsTab,
    groups: Option<Vec<GroupView>>,
    group_focus: Option<String>,
    groups_running: bool,
    groups_unavailable: bool,
    providers: Option<ProviderSummary>,
    upstream_focus: Option<String>,
    providers_running: bool,
    providers_unavailable: bool,
    refresh_settings: bool,
}
impl App {
    fn new(demo: bool, colors: bool) -> Self {
        let rows = if demo { demo_rows() } else { vec![] };
        Self {
            demo,
            colors,
            connection: Connection::Connecting,
            focus: rows.first().map(|r| r.id.clone()),
            rows,
            checked: BTreeSet::new(),
            page: Page::Fleet,
            filter: String::new(),
            sort: Sort::Name,
            first: 0,
            page_size: 1,
            log_scroll: 0,
            logs: BTreeMap::new(),
            last_control: BTreeMap::new(),
            dialog: None,
            notice: None,
            pending: None,
            refresh_running: false,
            logs_running: false,
            refresh_after_job: false,
            uptime_secs: None,
            initial_catalog_seen: false,
            check_setup_status: false,
            setup_dismiss_running: false,
            setup_counter: 0,
            setup: None,
            settings_tab: SettingsTab::General,
            groups: None,
            group_focus: None,
            groups_running: false,
            groups_unavailable: false,
            providers: None,
            upstream_focus: None,
            providers_running: false,
            providers_unavailable: false,
            refresh_settings: false,
        }
    }
    fn notice(&mut self, tone: Tone, text: impl Into<String>) {
        self.notice = Some(Notice {
            text: text.into(),
            tone,
        });
    }
    fn visible(&self) -> Vec<&Instance> {
        let needle = self.filter.to_lowercase();
        let mut list: Vec<_> = self
            .rows
            .iter()
            .filter(|r| {
                needle.is_empty()
                    || [&*r.id, &*r.name, &*r.group, r.region(), r.status().0]
                        .iter()
                        .any(|s| s.to_lowercase().contains(&needle))
                    || r.tags.iter().any(|s| s.to_lowercase().contains(&needle))
            })
            .collect();
        list.sort_by(|a, b| {
            let order = match self.sort {
                Sort::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                Sort::Group => a.group.to_lowercase().cmp(&b.group.to_lowercase()),
                Sort::Status => a.status().0.cmp(b.status().0),
            };
            order.then_with(|| a.id.cmp(&b.id))
        });
        list
    }
    fn active(&self) -> Option<&Instance> {
        let list = self.visible();
        if let Some(id) = &self.focus
            && let Some(row) = list.iter().find(|r| &r.id == id)
        {
            return Some(*row);
        }
        list.into_iter().next()
    }
    fn move_focus(&mut self, step: isize) {
        let list = self.visible();
        if list.is_empty() {
            return;
        }
        let pos = list
            .iter()
            .position(|i| Some(&i.id) == self.focus.as_ref())
            .unwrap_or(0);
        let new = pos.saturating_add_signed(step).min(list.len() - 1);
        self.focus = Some(list[new].id.clone());
        self.log_scroll = 0;
    }
    fn move_ends(&mut self, end: bool) {
        let list = self.visible();
        let row = if end { list.last() } else { list.first() };
        if let Some(r) = row {
            self.focus = Some(r.id.clone());
            self.log_scroll = 0;
        }
    }
    fn select_page(&mut self, page: Page) -> Intent {
        if page == Page::Setup {
            return self.open_setup();
        }
        if page == Page::Settings {
            return self.select_settings(self.settings_tab);
        }
        if self.page == Page::Setup {
            self.setup = None;
        }
        self.page = page;
        self.log_scroll = 0;
        if page == Page::Logs
            && let Some(row) = self.active()
        {
            return Intent::Work(Work::Logs(row.id.clone()));
        }
        Intent::Draw
    }
    fn targets(&self) -> Vec<String> {
        if self.checked.is_empty() {
            self.active()
                .map(|r| vec![r.id.clone()])
                .unwrap_or_default()
        } else {
            self.checked.iter().cloned().collect()
        }
    }
    fn may_control(&mut self) -> bool {
        if self.pending.is_some() {
            self.notice(
                Tone::Warn,
                "An action is still pending. Navigation stays available.",
            );
            return false;
        }
        if !self.demo && self.connection != Connection::Live {
            self.notice(Tone::Warn, "Daemon not connected. No change was sent.");
            return false;
        }
        true
    }
    fn action(&mut self, action: Action) -> Intent {
        match action {
            Action::Start | Action::Stop | Action::Restart | Action::Test => {
                if !self.may_control() {
                    return Intent::Draw;
                }
                let ids = self.targets();
                if ids.is_empty() {
                    self.notice(Tone::Warn, "No instance selected.");
                    return Intent::Draw;
                }
                let verb = match action {
                    Action::Start => Lifecycle::Start,
                    Action::Stop => Lifecycle::Stop,
                    Action::Restart => Lifecycle::Restart,
                    _ => Lifecycle::Test,
                };
                let visible = self.visible();
                let hidden = ids.iter().any(|id| !visible.iter().any(|r| &r.id == id));
                let detail = if ids.len() == 1 {
                    format!("{} instance {}?", verb.name(), ids[0])
                } else {
                    format!(
                        "{} {} checked instances{}?",
                        verb.name(),
                        ids.len(),
                        if hidden {
                            " (includes hidden rows)"
                        } else {
                            ""
                        }
                    )
                };
                let op = Operation::Lifecycle(verb, ids);
                if matches!(verb, Lifecycle::Stop | Lifecycle::Restart) || hidden {
                    self.dialog = Some(Dialog::Confirm { op, detail });
                    Intent::Draw
                } else {
                    Intent::Work(Work::Apply(op))
                }
            }
            Action::Import => self.import_form(None),
            Action::Edit => {
                if self.may_control()
                    && let Some(row) = self.active().cloned()
                {
                    self.dialog = Some(Dialog::Form(Form {
                        fields: vec![
                            Field::new("Name", &row.name, 64),
                            Field::new("Group", &row.group, 64),
                            Field::new("Country", row.country.clone().unwrap_or_default(), 8),
                            Field::new("Tags", row.tags.join(", "), 256),
                        ],
                        kind: FormKind::Edit(Box::new(row)),
                        focus: 0,
                    }));
                }
                Intent::Draw
            }
            Action::Delete => {
                if self.may_control()
                    && let Some(row) = self.active()
                {
                    let id = row.id.clone();
                    let stopped = row.process == "stopped" && !row.desired_running;
                    if stopped {
                        self.dialog = Some(Dialog::Confirm {
                            op: Operation::Delete(id.clone()),
                            detail: format!(
                                "Remove {id} and its managed profile? The original import file is not changed."
                            ),
                        });
                    } else {
                        self.notice(Tone::Warn, "Stop the instance before deleting its profile.");
                    }
                }
                Intent::Draw
            }
            Action::Endpoint => {
                if let Some(row) = self.active().cloned() {
                    self.dialog = Some(Dialog::Endpoint(Box::new(row)));
                }
                Intent::Draw
            }
            Action::Logs => self.select_page(Page::Logs),
            Action::Filter => {
                self.dialog = Some(Dialog::Form(Form {
                    kind: FormKind::Filter,
                    fields: vec![Field::new("Search", &self.filter, 96)],
                    focus: 0,
                }));
                Intent::Draw
            }
            Action::Sort => {
                self.sort = self.sort.next();
                self.first = 0;
                Intent::Draw
            }
            Action::Select => {
                let ids: Vec<_> = self.visible().iter().map(|r| r.id.clone()).collect();
                let clear = ids.iter().all(|id| self.checked.contains(id));
                for id in ids {
                    if clear {
                        self.checked.remove(&id);
                    } else {
                        self.checked.insert(id);
                    }
                }
                Intent::Draw
            }
            Action::Help => self.select_page(Page::Help),
            Action::Setup => self.open_setup(),
            Action::Settings => self.select_page(Page::Settings),
        }
    }
    fn toggle(&mut self, id: String) {
        if !self.checked.remove(&id) {
            self.checked.insert(id);
        }
    }
    fn submit_form(&mut self, form: Form) -> Intent {
        match &form.kind {
            FormKind::Filter => {
                self.filter = form.fields[0].text.trim().into();
                self.first = 0;
                Intent::Draw
            }
            FormKind::Import(setup) => {
                let path = form.fields[0].text.trim();
                let group = form.fields[1].text.trim();
                if path.is_empty() || group.is_empty() {
                    self.dialog = Some(Dialog::Form(form));
                    self.notice(Tone::Warn, "Directory and group are required.");
                    return Intent::Draw;
                }
                match absolute_import_path(path) {
                    Ok(path) => Intent::Work(Work::Apply(Operation::Preview(Import {
                        path,
                        group: group.into(),
                        setup: setup.clone(),
                    }))),
                    Err(_) => {
                        self.dialog = Some(Dialog::Form(form));
                        self.notice(Tone::Bad, "Cannot resolve this directory.");
                        Intent::Draw
                    }
                }
            }
            FormKind::Upstream => {
                let Some(path) = form
                    .fields
                    .first()
                    .map(|f| f.text.trim())
                    .filter(|p| !p.is_empty())
                else {
                    self.dialog = Some(Dialog::Form(form));
                    self.notice(Tone::Warn, "A private draft file is required.");
                    return Intent::Draw;
                };
                match absolute_import_path(path) {
                    Ok(path) => Intent::Work(Work::Apply(Operation::UpstreamImport(path))),
                    Err(_) => {
                        self.dialog = Some(Dialog::Form(form));
                        self.notice(Tone::Bad, "Cannot resolve this file path.");
                        Intent::Draw
                    }
                }
            }
            FormKind::Group(existing) => {
                match parse_group_form(&form) {
                    Ok(config) => {
                        let latest = self
                            .groups
                            .as_ref()
                            .and_then(|list| {
                                list.iter()
                                    .find(|view| view.config.policy.group == config.policy.group)
                            })
                            .map(|view| &view.config);
                        if self.groups.is_none() || latest != existing.as_deref() {
                            self.notice(Tone::Warn, "Group settings changed or already exist. Refresh and reopen the form.");
                            Intent::Draw
                        } else {
                            Intent::Work(Work::Apply(Operation::GroupSave(Box::new(config))))
                        }
                    }
                    Err(error) => {
                        self.dialog = Some(Dialog::Form(form));
                        self.notice(Tone::Warn, error);
                        Intent::Draw
                    }
                }
            }
            FormKind::Edit(row) => {
                let changed = |idx: usize, previous: &str| {
                    let next = form.fields[idx].text.trim();
                    (next != previous).then(|| next.to_owned())
                };
                let tags: Vec<_> = form.fields[3]
                    .text
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(String::from)
                    .collect();
                let edit = Edit {
                    id: row.id.clone(),
                    name: changed(0, &row.name),
                    group: changed(1, &row.group),
                    country: changed(2, row.country.as_deref().unwrap_or("")),
                    tags: (tags != row.tags).then_some(tags),
                };
                if form.fields[0].text.trim().is_empty() || form.fields[1].text.trim().is_empty() {
                    self.dialog = Some(Dialog::Form(form));
                    self.notice(Tone::Warn, "Name and group are required.");
                    return Intent::Draw;
                }
                if edit.name.is_none()
                    && edit.group.is_none()
                    && edit.country.is_none()
                    && edit.tags.is_none()
                {
                    self.notice(Tone::Muted, "No metadata changes.");
                    Intent::Draw
                } else {
                    Intent::Work(Work::Apply(Operation::Edit(edit)))
                }
            }
        }
    }
    fn submit(&mut self) -> Intent {
        match self.dialog.take() {
            Some(Dialog::Form(form)) => self.submit_form(form),
            Some(Dialog::Confirm { op, .. }) => Intent::Work(Work::Apply(op)),
            Some(Dialog::Preview { import, token, .. }) => {
                Intent::Work(Work::Apply(Operation::Import(import, token)))
            }
            Some(Dialog::Palette { query, selected }) => palette(&query.text)
                .get(selected)
                .map_or(Intent::Draw, |(action, _, _)| self.action(*action)),
            _ => Intent::Draw,
        }
    }
    fn fill(&mut self, s: &str) -> Intent {
        if let Some(Dialog::Form(f)) = &mut self.dialog {
            f.fields[f.focus].insert(s);
            return Intent::Draw;
        }
        if let Some(Dialog::Palette { query, selected }) = &mut self.dialog {
            query.insert(s);
            *selected = 0;
            return Intent::Draw;
        }
        Intent::Ignore
    }
    fn key(&mut self, key: KeyEvent) -> Intent {
        if key.kind == KeyEventKind::Release {
            return Intent::Ignore;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Intent::Quit;
        }
        if self.dialog.is_some() {
            if key.code == KeyCode::Esc {
                self.dialog = None;
                return Intent::Draw;
            }
            if key.code == KeyCode::Enter && key.kind == KeyEventKind::Press {
                return self.submit();
            }
            match self.dialog.as_mut() {
                Some(Dialog::Form(f)) => {
                    match key.code {
                        KeyCode::Tab | KeyCode::Down => f.focus = (f.focus + 1) % f.fields.len(),
                        KeyCode::BackTab | KeyCode::Up => {
                            f.focus = (f.focus + f.fields.len() - 1) % f.fields.len()
                        }
                        _ => {
                            if !f.fields[f.focus].key(key) {
                                return Intent::Ignore;
                            }
                        }
                    }
                    return Intent::Draw;
                }
                Some(Dialog::Palette { query, selected }) => {
                    match key.code {
                        KeyCode::Down => {
                            *selected =
                                (*selected + 1).min(palette(&query.text).len().saturating_sub(1))
                        }
                        KeyCode::Up => *selected = selected.saturating_sub(1),
                        _ => {
                            if query.key(key) {
                                *selected = 0;
                            } else {
                                return Intent::Ignore;
                            }
                        }
                    }
                    return Intent::Draw;
                }
                Some(Dialog::Endpoint(_) | Dialog::Preview { .. } | Dialog::Confirm { .. })
                    if matches!(key.code, KeyCode::Char('q' | 'Q')) =>
                {
                    return Intent::Quit;
                }
                Some(Dialog::Preview { rows, scroll, .. })
                    if matches!(
                        key.code,
                        KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown
                    ) =>
                {
                    *scroll = match key.code {
                        KeyCode::Up => scroll.saturating_sub(1),
                        KeyCode::Down => *scroll + 1,
                        KeyCode::PageUp => scroll.saturating_sub(5),
                        _ => *scroll + 5,
                    }
                    .min(rows.len().saturating_sub(1));
                    return Intent::Draw;
                }
                _ => return Intent::Ignore,
            }
        }
        if self.page == Page::Setup {
            match key.code {
                KeyCode::Esc => return self.skip_setup(),
                KeyCode::Up | KeyCode::Left => {
                    self.setup_move(-1);
                    return Intent::Draw;
                }
                KeyCode::Down | KeyCode::Right => {
                    self.setup_move(1);
                    return Intent::Draw;
                }
                KeyCode::Enter if key.kind == KeyEventKind::Press => return self.setup_next(),
                KeyCode::Char('1'..='6' | 'q' | 'Q') | KeyCode::Tab | KeyCode::BackTab => {}
                _ => return Intent::Ignore,
            }
        }
        if self.page == Page::Settings {
            match key.code {
                KeyCode::Left | KeyCode::BackTab => return self.step_settings(-1),
                KeyCode::Right | KeyCode::Tab => return self.step_settings(1),
                KeyCode::Up if self.settings_tab == SettingsTab::Providers => {
                    self.move_upstream(-1);
                    return Intent::Draw;
                }
                KeyCode::Down if self.settings_tab == SettingsTab::Providers => {
                    self.move_upstream(1);
                    return Intent::Draw;
                }
                KeyCode::Up if self.settings_tab == SettingsTab::Groups => {
                    self.move_group(-1);
                    return Intent::Draw;
                }
                KeyCode::Down if self.settings_tab == SettingsTab::Groups => {
                    self.move_group(1);
                    return Intent::Draw;
                }
                KeyCode::Char(c)
                    if key.kind == KeyEventKind::Press
                        && !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    let c = c.to_ascii_lowercase();
                    match (self.settings_tab, c) {
                        (_, 'w') | (SettingsTab::Providers, 'n') => return self.open_setup(),
                        (SettingsTab::Providers, 'u') => return self.upstream_form(),
                        (SettingsTab::Providers, 's') => return self.upstream_running(true),
                        (SettingsTab::Providers, 'x') => return self.upstream_running(false),
                        (SettingsTab::Groups, 'n') => return self.group_command(GroupCommand::New),
                        (SettingsTab::Groups, 'e') => {
                            return self.group_command(GroupCommand::Edit);
                        }
                        (SettingsTab::Groups, 'p') => {
                            return self.group_command(GroupCommand::Pause);
                        }
                        (SettingsTab::Groups, 'r') => {
                            return self.group_command(GroupCommand::Rollback);
                        }
                        (SettingsTab::Groups, 'd') => {
                            return self.group_command(GroupCommand::Remove);
                        }
                        (_, '1'..='6' | 'q' | '?') => {}
                        _ => return Intent::Ignore,
                    }
                }
                KeyCode::Enter
                | KeyCode::Char(' ')
                | KeyCode::Home
                | KeyCode::End
                | KeyCode::PageUp
                | KeyCode::PageDown => return Intent::Ignore,
                _ => {}
            }
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p') {
            self.dialog = Some(Dialog::Palette {
                query: Field::new("Command", "", 64),
                selected: 0,
            });
            return Intent::Draw;
        }
        match key.code {
            KeyCode::Char('q' | 'Q') => return Intent::Quit,
            KeyCode::Char('1'..='6') => {
                if let KeyCode::Char(c) = key.code {
                    return self.select_page(PAGES[(c as u8 - b'1') as usize].0);
                }
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let pos = PAGES.iter().position(|(p, _)| *p == self.page).unwrap_or(0);
                let inc = if key.code == KeyCode::BackTab {
                    PAGES.len() - 1
                } else {
                    1
                };
                return self.select_page(PAGES[(pos + inc) % PAGES.len()].0);
            }
            KeyCode::Enter if key.kind == KeyEventKind::Press => {
                return self.select_page(Page::Detail);
            }
            KeyCode::Esc => {
                if self.page != Page::Fleet {
                    return self.select_page(Page::Fleet);
                }
                self.checked.clear();
                return Intent::Draw;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.scroll(-1);
                return Intent::Draw;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.scroll(1);
                return Intent::Draw;
            }
            KeyCode::PageUp => {
                self.scroll(-(self.page_size as isize));
                return Intent::Draw;
            }
            KeyCode::PageDown => {
                self.scroll(self.page_size as isize);
                return Intent::Draw;
            }
            KeyCode::Home => {
                if self.page == Page::Logs {
                    self.log_scroll = usize::MAX;
                } else {
                    self.move_ends(false);
                }
                return Intent::Draw;
            }
            KeyCode::End => {
                if self.page == Page::Logs {
                    self.log_scroll = 0;
                } else {
                    self.move_ends(true);
                }
                return Intent::Draw;
            }
            KeyCode::Char(' ') if key.kind == KeyEventKind::Press => {
                if let Some(id) = self.active().map(|r| r.id.clone()) {
                    self.toggle(id);
                }
                return Intent::Draw;
            }
            KeyCode::Char(c)
                if key.kind == KeyEventKind::Press
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let c = c.to_ascii_uppercase().to_string();
                if let Some((a, _, _)) = COMMANDS.iter().find(|(_, key, _)| *key == c) {
                    return self.action(*a);
                }
            }
            _ => {}
        }
        Intent::Ignore
    }
    fn scroll(&mut self, step: isize) {
        if self.page == Page::Setup {
            self.setup_move(step);
        } else if self.page == Page::Settings {
            match self.settings_tab {
                SettingsTab::Groups => self.move_group(step),
                SettingsTab::Providers => self.move_upstream(step),
                _ => {}
            }
        } else if self.page == Page::Logs {
            self.log_scroll = self
                .log_scroll
                .saturating_add_signed(-step)
                .min(MAX_LOG_LINES);
        } else {
            self.move_focus(step);
        }
    }
    fn mouse(&mut self, event: MouseEvent, hits: &Hits) -> Intent {
        match event.kind {
            MouseEventKind::Down(MouseButton::Left) => match hits.at(event.column, event.row) {
                Some(Tap::Page(p)) => self.select_page(p),
                Some(Tap::Focus(id)) => {
                    if event
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::SHIFT)
                    {
                        self.toggle(id.clone());
                    }
                    self.focus = Some(id);
                    Intent::Draw
                }
                Some(Tap::Check(id)) => {
                    self.focus = Some(id.clone());
                    self.toggle(id);
                    Intent::Draw
                }
                Some(Tap::Action(a)) => {
                    if matches!(self.dialog, Some(Dialog::Palette { .. })) {
                        self.dialog = None;
                    }
                    self.action(a)
                }
                Some(Tap::Submit) => self.submit(),
                Some(Tap::Cancel) => {
                    self.dialog = None;
                    Intent::Draw
                }
                Some(Tap::Field(i)) => {
                    if let Some(Dialog::Form(f)) = &mut self.dialog {
                        f.focus = i;
                    }
                    Intent::Draw
                }
                Some(Tap::SetupProvider(index)) => {
                    if let Some(setup) = &mut self.setup
                        && matches!(setup.step, SetupStep::Provider)
                        && index < PROVIDER_OPTIONS.len()
                    {
                        setup.provider = index;
                    }
                    Intent::Draw
                }
                Some(Tap::SetupProfile(index)) => {
                    if let Some(Setup {
                        step: SetupStep::Start { rows, selected },
                        ..
                    }) = &mut self.setup
                        && index < rows.len()
                    {
                        *selected = index;
                    }
                    Intent::Draw
                }
                Some(Tap::SetupNext) => self.setup_next(),
                Some(Tap::SetupSkip) => self.skip_setup(),
                Some(Tap::SettingsTab(tab)) => self.select_settings(tab),
                Some(Tap::GroupSelect(name)) => {
                    self.group_focus = Some(name);
                    Intent::Draw
                }
                Some(Tap::GroupCommand(command)) => self.group_command(command),
                Some(Tap::ImportUpstream) => self.upstream_form(),
                Some(Tap::UpstreamRunning(running)) => self.upstream_running(running),
                None => Intent::Ignore,
            },
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown
                if contains(hits.scroll, event.column, event.row) =>
            {
                let step = if event.kind == MouseEventKind::ScrollUp {
                    -3
                } else {
                    3
                };
                if let Some(Dialog::Preview { rows, scroll, .. }) = &mut self.dialog {
                    *scroll = scroll
                        .saturating_add_signed(step)
                        .min(rows.len().saturating_sub(1));
                } else if self.dialog.is_none() {
                    self.scroll(step);
                }
                Intent::Draw
            }
            _ => Intent::Ignore,
        }
    }
    fn set_rows(&mut self, rows: Vec<Instance>) {
        let ids: BTreeSet<_> = rows.iter().map(|r| r.id.clone()).collect();
        self.checked.retain(|id| ids.contains(id));
        self.logs.retain(|id, _| ids.contains(id));
        self.last_control.retain(|id, _| ids.contains(id));
        if self.focus.as_ref().is_none_or(|id| !ids.contains(id)) {
            self.focus = rows.first().map(|r| r.id.clone());
        }
        self.rows = rows;
    }
}
fn absolute_import_path(text: &str) -> Result<PathBuf> {
    let path = if text == "~" || text.starts_with("~/") {
        let home = std::env::var_os("HOME").context("HOME unavailable")?;
        PathBuf::from(home).join(text.trim_start_matches('~').trim_start_matches('/'))
    } else {
        PathBuf::from(text)
    };
    Ok(std::path::absolute(path)?)
}
fn palette(query: &str) -> Vec<(Action, &'static str, &'static str)> {
    let q = query.to_lowercase();
    COMMANDS
        .iter()
        .copied()
        .filter(|(_, key, title)| {
            q.is_empty() || title.to_lowercase().contains(&q) || key.to_lowercase() == q
        })
        .collect()
}

impl App {
    fn accept(
        &mut self,
        jobs: &mut JoinSet<(Work, Result<Reply>)>,
        state: &Path,
        work: Work,
    ) -> bool {
        match &work {
            Work::Refresh if self.demo || self.refresh_running => return false,
            Work::Logs(_)
                if self.logs_running || (!self.demo && self.connection != Connection::Live) =>
            {
                return false;
            }
            Work::Groups
                if self.demo || self.groups_running || self.connection != Connection::Live =>
            {
                return false;
            }
            Work::Providers
                if self.demo || self.providers_running || self.connection != Connection::Live =>
            {
                return false;
            }
            Work::Groups => self.groups_running = true,
            Work::Providers => self.providers_running = true,
            Work::SetupStatus | Work::SetupDismiss
                if self.demo || self.connection != Connection::Live =>
            {
                return false;
            }
            Work::SetupDismiss if self.setup_dismiss_running => return false,
            Work::SetupStatus => {}
            Work::SetupDismiss => self.setup_dismiss_running = true,
            Work::Refresh => self.refresh_running = true,
            Work::Logs(_) => self.logs_running = true,
            Work::Apply(op) => {
                if op
                    .setup_session()
                    .is_some_and(|session| !self.setup_current(session))
                {
                    self.notice(Tone::Warn, "Setup selection closed. No change was sent.");
                    return true;
                }
                if !self.may_control() {
                    return true;
                }
                self.pending = Some(op.clone());
                self.notice(Tone::Accent, format!("{} pending…", op.name()));
            }
        }
        if self.demo {
            let reply = self.demo_reply(&work);
            return self.completed(work, Ok(reply));
        }
        let state = state.to_owned();
        jobs.spawn(async move {
            let result = if work.read_only() {
                let deadline = if matches!(work, Work::Apply(Operation::Preview(_))) {
                    Duration::from_secs(10)
                } else {
                    READ_TIMEOUT
                };
                match tokio::time::timeout(deadline, daemon::request(&state, work.request())).await
                {
                    Ok(result) => result,
                    Err(_) => Err(anyhow!("daemon did not reply in time")),
                }
            } else {
                daemon::request(&state, work.request()).await
            };
            (work, result)
        });
        self.pending.is_some()
    }
    fn completed(&mut self, work: Work, result: Result<Reply>) -> bool {
        match work {
            Work::Refresh => {
                self.refresh_running = false;
                let before = self.connection;
                let reply = result.and_then(|r| {
                    if r.ok {
                        Ok(r.data)
                    } else {
                        Err(anyhow!("catalog unavailable"))
                    }
                });
                let next = reply.and_then(|mut data| {
                    let mut uptime = None;
                    if let Some(object) = data.as_object_mut() {
                        uptime = object.get("uptime_secs").and_then(Value::as_u64);
                        data = object.remove("instances").context("catalog absent")?;
                    }
                    Ok((decode_rows(data)?, uptime))
                });
                match next {
                    Ok((rows, uptime)) => {
                        self.connection = Connection::Live;
                        let first_run = !self.initial_catalog_seen
                            && rows.is_empty()
                            && self.page == Page::Fleet
                            && self.dialog.is_none()
                            && self.setup_counter == 0;
                        self.initial_catalog_seen = true;
                        let changed = before != self.connection
                            || self.rows != rows
                            || uptime.map(|s| s / 60) != self.uptime_secs.map(|s| s / 60);
                        let invalidate_probe = self.setup.as_ref().is_some_and(|setup| {
                            if let SetupStep::Ready { row, checked_at } = &setup.step {
                                checked_at.elapsed() > crate::group_policy::MAX_HEALTH_AGE
                                    || !rows.iter().any(|instance| {
                                        instance.id == row.id
                                            && instance.desired_running
                                            && instance.process == "running"
                                            && instance.tunnel == "up"
                                            && instance.internet == "reachable"
                                    })
                            } else {
                                false
                            }
                        });
                        if invalidate_probe
                            && let Some(setup) = &mut self.setup
                            && let SetupStep::Ready { row, .. } = &setup.step
                        {
                            setup.step = SetupStep::Probe(row.clone());
                            if matches!(self.dialog, Some(Dialog::Endpoint(_))) {
                                self.dialog = None;
                            }
                            self.notice(
                                Tone::Warn,
                                "Current proxy health is no longer verified. Test again.",
                            );
                        }
                        self.set_rows(rows);
                        self.uptime_secs = uptime;
                        self.check_setup_status |= first_run;
                        if before != self.connection && self.page == Page::Settings {
                            self.refresh_settings = true;
                        }
                        changed || first_run || invalidate_probe
                    }
                    Err(_) => {
                        self.connection = if self.pending.is_some() {
                            Connection::Slow
                        } else {
                            Connection::Offline
                        };
                        before != self.connection
                    }
                }
            }
            Work::Logs(id) => {
                self.logs_running = false;
                let Some(value) = result.ok().filter(|r| r.ok).and_then(|r| {
                    r.data
                        .as_array()?
                        .first()?
                        .get("data")?
                        .get("events")
                        .cloned()
                }) else {
                    return false;
                };
                let list = match value {
                    Value::Null => vec![],
                    Value::Array(items) => items
                        .iter()
                        .filter_map(Value::as_str)
                        .rev()
                        .take(MAX_LOG_LINES)
                        .map(|s| clean(s, 200))
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect(),
                    _ => return false,
                };
                if self.logs.get(&id) == Some(&list) {
                    return false;
                }
                self.logs.insert(id, list);
                true
            }
            Work::SetupStatus => {
                let show_setup = result
                    .ok()
                    .filter(|reply| reply.ok)
                    .and_then(|reply| reply.data["dismissed"].as_bool())
                    == Some(false);
                if show_setup
                    && self.connection == Connection::Live
                    && self.rows.is_empty()
                    && self.page == Page::Fleet
                    && self.dialog.is_none()
                    && self.setup_counter == 0
                {
                    self.open_setup();
                    true
                } else {
                    false
                }
            }
            Work::SetupDismiss => {
                self.setup_dismiss_running = false;
                if self.page != Page::Fleet || self.setup.is_some() || self.pending.is_some() {
                    return false;
                }
                let saved = result
                    .ok()
                    .filter(|reply| reply.ok)
                    .and_then(|reply| reply.data["dismissed"].as_bool())
                    == Some(true);
                self.notice(
                    if saved { Tone::Muted } else { Tone::Warn },
                    if saved {
                        "Setup preference saved. W reopens the wizard."
                    } else {
                        "Setup closed for this session; preference was not saved."
                    },
                );
                true
            }
            Work::Groups => {
                self.groups_running = false;
                let next = result
                    .ok()
                    .filter(|reply| reply.ok)
                    .and_then(|reply| decode_groups(reply.data).ok());
                let unavailable = next.is_none();
                let changed = self.groups != next || self.groups_unavailable != unavailable;
                self.groups_unavailable = unavailable;
                if let Some(list) = &next
                    && !list
                        .iter()
                        .any(|row| Some(&row.config.policy.group) == self.group_focus.as_ref())
                {
                    self.group_focus = list.first().map(|row| row.config.policy.group.clone());
                }
                self.groups = next;
                changed
                    || (self.page == Page::Settings
                        && self.settings_tab == SettingsTab::Groups
                        && self.groups.as_ref().is_some_and(|groups| {
                            groups.iter().any(|row| {
                                matches!(row.next_rotation, Some(NextRotation::Interval { .. }))
                            })
                        }))
            }
            Work::Providers => {
                self.providers_running = false;
                let next = result
                    .ok()
                    .filter(|reply| reply.ok)
                    .and_then(|reply| decode_providers(&reply.data).ok());
                let unavailable = next.is_none();
                let changed = self.providers != next || self.providers_unavailable != unavailable;
                self.providers_unavailable = unavailable;
                if let Some(summary) = &next
                    && !summary
                        .upstreams
                        .iter()
                        .any(|r| Some(&r.id) == self.upstream_focus.as_ref())
                {
                    self.upstream_focus = summary.upstreams.first().map(|row| row.id.clone());
                }
                self.providers = next;
                changed
            }
            Work::Apply(op) => {
                self.pending = None;
                self.refresh_after_job = !matches!(op, Operation::Preview(_));
                self.refresh_settings |= matches!(
                    op,
                    Operation::GroupSave(_)
                        | Operation::GroupRollback(_)
                        | Operation::GroupRemove(_)
                        | Operation::UpstreamImport(_)
                        | Operation::UpstreamRunning { .. }
                );
                if let Some((verb, ids)) = op.lifecycle() {
                    for id in ids {
                        self.last_control.insert(
                            id.clone(),
                            Notice {
                                text: format!("{}: result not confirmed", verb.name()),
                                tone: Tone::Warn,
                            },
                        );
                    }
                }
                let reply = match result {
                    Ok(reply) => reply,
                    Err(_) => {
                        self.notice(
                            Tone::Warn,
                            if matches!(op, Operation::Preview(_)) {
                                "Preview did not complete. No import was requested."
                            } else {
                                "Result not confirmed. Refreshing daemon state; not retrying."
                            },
                        );
                        return true;
                    }
                };
                if let Operation::Preview(import) = &op {
                    if import
                        .setup
                        .as_ref()
                        .is_some_and(|setup| !self.setup_current(setup.session))
                    {
                        // Discard departed wizard replies, not the completed user actions.
                        return true;
                    }
                    if reply.ok {
                        let preview = (|| {
                            let mut data = reply.data;
                            let token = data
                                .get("token")
                                .and_then(Value::as_u64)
                                .context("preview token missing")?;
                            let rows = decode_rows(
                                data.as_object_mut()
                                    .and_then(|o| o.remove("rows"))
                                    .context("preview rows missing")?,
                            )?;
                            Ok::<_, anyhow::Error>((token, rows))
                        })();
                        match preview {
                            Ok((token, rows)) if !rows.is_empty() => {
                                if self.dialog.is_none() {
                                    self.dialog = Some(Dialog::Preview {
                                        import: import.clone(),
                                        token,
                                        rows,
                                        scroll: 0,
                                    });
                                    self.notice(
                                        Tone::Accent,
                                        "Preview only. No profile has been imported.",
                                    );
                                } else {
                                    self.notice(Tone::Warn,"Preview ready but another dialog is open. Reopen Import to review.");
                                }
                            }
                            _ => self.notice(Tone::Bad, "No valid preview rows were returned."),
                        }
                    } else {
                        self.notice(
                            Tone::Bad,
                            response_error(&reply.data, "Import preview rejected."),
                        );
                    }
                    return true;
                }
                if let Operation::Import(import, _) = &op
                    && let Some(entered) = &import.setup
                    && self.setup_current(entered.session)
                {
                    let rows = reply.ok.then(|| decode_rows(reply.data).ok()).flatten();
                    if let Some(rows) = rows.filter(|rows| {
                        !rows.is_empty()
                            && rows.iter().all(|r| {
                                r.group == import.group
                                    && !r.desired_running
                                    && r.process == "stopped"
                            })
                    }) && let Some(setup) = &mut self.setup
                    {
                        setup.step = SetupStep::Start { rows, selected: 0 };
                        self.notice(
                            Tone::Accent,
                            "Imported and stopped. Choose one instance for an explicit start.",
                        );
                    } else {
                        self.notice(
                            Tone::Warn,
                            "Import result not confirmed. Check Fleet before importing again.",
                        );
                    }
                    return true;
                }
                if let Some((verb, ids)) = op.lifecycle() {
                    let mut ok = 0;
                    let mut bad: Vec<String> = vec![];
                    let mut seen = BTreeSet::new();
                    if let Some(rows) = reply.data.as_array() {
                        for row in rows.iter().take(MAX_ROWS) {
                            let Some(id) = row
                                .get("id")
                                .and_then(Value::as_str)
                                .filter(|id| ids.iter().any(|want| want == id))
                            else {
                                continue;
                            };
                            if !seen.insert(id) {
                                continue;
                            }
                            if row.get("ok").and_then(Value::as_bool) == Some(true) {
                                ok += 1;
                                self.last_control.insert(
                                    id.into(),
                                    Notice {
                                        text: format!("{}: acknowledged", verb.name()),
                                        tone: Tone::Good,
                                    },
                                );
                                if verb == Lifecycle::Test
                                    && let Some(current) = self.rows.iter_mut().find(|r| r.id == id)
                                    && let Some(data) = row.get("data")
                                {
                                    if let Some(value) = data.get("process").and_then(Value::as_str)
                                    {
                                        current.process = clean(value, 24);
                                    }
                                    if let Some(value) = data.get("tunnel").and_then(Value::as_str)
                                    {
                                        current.tunnel = clean(value, 24);
                                    }
                                    if let Some(value) =
                                        data.get("internet").and_then(Value::as_str)
                                    {
                                        current.internet = clean(value, 24);
                                    }
                                    current.handshake_age_secs =
                                        data.get("handshake_age_secs").and_then(Value::as_u64);
                                    current.exit_ip = data
                                        .get("exit_ip")
                                        .and_then(Value::as_str)
                                        .and_then(|s| s.parse().ok());
                                    current.latency_ms = data
                                        .get("latency_ms")
                                        .and_then(Value::as_f64)
                                        .filter(|n| n.is_finite() && *n >= 0.0);
                                }
                            } else {
                                bad.push(clean(id, MAX_LABEL));
                                self.last_control.insert(
                                    id.into(),
                                    Notice {
                                        text: format!(
                                            "{}: {}",
                                            verb.name(),
                                            response_error(row, "rejected")
                                        ),
                                        tone: Tone::Bad,
                                    },
                                );
                            }
                        }
                    }
                    if reply.ok && ok == ids.len() {
                        self.notice(
                            Tone::Good,
                            if verb == Lifecycle::Test {
                                format!("Health checked for {ok}; tunnel is not proof of Internet.")
                            } else {
                                format!("{} acknowledged for {ok}/{}.", verb.name(), ids.len())
                            },
                        );
                    } else if reply.data.is_array() {
                        let failed = if bad.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " Failed: {}.",
                                bad.into_iter().take(3).collect::<Vec<_>>().join(", ")
                            )
                        };
                        self.notice(
                            Tone::Warn,
                            format!("{}: {ok}/{} acknowledged.{failed}", verb.name(), ids.len()),
                        );
                    } else {
                        self.notice(
                            Tone::Bad,
                            response_error(&reply.data, "Daemon rejected the action."),
                        );
                    }
                    if let Operation::SetupLifecycle { verb, session, id } = &op {
                        self.setup_finished(*verb, id, *session, &reply);
                    }
                } else if reply.ok {
                    match op {
                        Operation::GroupRollback(_) => {
                            if reply.data.get("reason").and_then(Value::as_str) == Some("rollback")
                                && reply
                                    .data
                                    .get("selected")
                                    .and_then(Value::as_str)
                                    .is_some_and(|id| !id.is_empty())
                            {
                                self.notice(Tone::Good, "Previous verified member restored.");
                            } else {
                                self.notice(
                                    Tone::Warn,
                                    "Rollback did not select a verified previous member.",
                                );
                            }
                        }
                        Operation::UpstreamImport(_) => self.notice(
                            Tone::Good,
                            "Upstream tested and saved. Enable it explicitly in Providers.",
                        ),
                        Operation::UpstreamRunning { running, .. } => {
                            if reply.data.get("desired_running").and_then(Value::as_bool)
                                == Some(running)
                            {
                                self.notice(Tone::Good, if running {
                                    "Upstream enabled in desired state; eligibility requires a fresh probe."
                                } else {
                                    "Upstream disabled in desired state."
                                });
                            } else {
                                self.notice(
                                    Tone::Warn,
                                    "Upstream desired state not confirmed; refreshing.",
                                );
                            }
                        }
                        _ => self.notice(Tone::Good, format!("{} acknowledged.", op.name())),
                    }
                } else if matches!(op, Operation::Import(..)) {
                    self.notice(
                        Tone::Bad,
                        "Import not applied. Press N for a fresh preview.",
                    );
                } else {
                    self.notice(
                        Tone::Bad,
                        if matches!(op, Operation::UpstreamImport(_)) {
                            "Upstream was not saved. Check the private draft and configured probe."
                                .into()
                        } else {
                            response_error(&reply.data, "Daemon rejected the action.")
                        },
                    );
                }
                true
            }
        }
    }
    fn demo_reply(&mut self, work: &Work) -> Reply {
        let reply = |data| Reply { ok: true, data };
        match work {
            Work::Refresh => reply(json!([])),
            Work::Logs(id) => reply(json!([{"id":id,"ok":true,"data":{"events":[
                "DEMO · synthetic instance, no engine or network",
                "Sample catalog loaded in memory",
                "Health and metrics have not been measured"
            ]}}])),
            Work::Groups
            | Work::Providers
            | Work::SetupStatus
            | Work::SetupDismiss
            | Work::Apply(
                Operation::UpstreamImport(_)
                | Operation::UpstreamRunning { .. }
                | Operation::GroupSave(_)
                | Operation::GroupRollback(_)
                | Operation::GroupRemove(_),
            ) => Reply {
                ok: false,
                data: json!({"error":"No live settings in demo"}),
            },
            Work::Apply(op @ (Operation::Lifecycle(..) | Operation::SetupLifecycle { .. })) => {
                let (action, ids) = op.lifecycle().expect("matched lifecycle");
                let mut data = vec![];
                for id in ids {
                    if let Some(r) = self.rows.iter_mut().find(|r| &r.id == id) {
                        match action {
                            Lifecycle::Start | Lifecycle::Restart => {
                                r.process = "running".into();
                                r.desired_running = true;
                                r.tunnel = "unknown".into();
                            }
                            Lifecycle::Stop => {
                                r.process = "stopped".into();
                                r.desired_running = false;
                                r.tunnel = "unknown".into();
                            }
                            Lifecycle::Test => {}
                        }
                        r.internet = "unknown".into();
                        data.push(json!({"id":id,"ok":true,"data":{"process":r.process,"tunnel":r.tunnel,"internet":r.internet}}));
                    }
                }
                reply(json!(data))
            }
            Work::Apply(Operation::Preview(import)) | Work::Apply(Operation::Import(import, _)) => {
                let sequence = (1..=MAX_ROWS).find(|n| {
                    !self
                        .rows
                        .iter()
                        .any(|r| r.id == format!("demo-import-{n:02}"))
                });
                let Some(n) = sequence.filter(|_| self.rows.len() < MAX_ROWS) else {
                    return Reply {
                        ok: false,
                        data: json!({"error":"Demo catalog is full"}),
                    };
                };
                let mut row = demo_instance(
                    &format!("demo-import-{n:02}"),
                    &import.group,
                    "",
                    20060 + 3 * n as u16,
                    "stopped",
                    "unknown",
                    false,
                );
                row.name = format!("demo-import-{n:02}");
                let data = json!([{"id":row.id,"name":row.name,"group":row.group,"socks_port":row.socks_port,"http_port":row.http_port,"process":row.process,"desired_running":row.desired_running}]);
                if matches!(work, Work::Apply(Operation::Import(..))) {
                    self.focus = Some(row.id.clone());
                    self.rows.push(row);
                    reply(data)
                } else {
                    reply(json!({"token":1,"rows":data}))
                }
            }
            Work::Apply(Operation::Edit(edit)) => {
                if let Some(row) = self.rows.iter_mut().find(|r| r.id == edit.id) {
                    if let Some(name) = &edit.name {
                        row.name = name.clone();
                    }
                    if let Some(group) = &edit.group {
                        row.group = group.clone();
                    }
                    if let Some(country) = &edit.country {
                        row.country = (!country.is_empty()).then(|| country.clone());
                    }
                    if let Some(tags) = &edit.tags {
                        row.tags = tags.clone();
                    }
                }
                reply(Value::Null)
            }
            Work::Apply(Operation::Delete(id)) => {
                let rows = self.rows.iter().filter(|r| &r.id != id).cloned().collect();
                self.set_rows(rows);
                reply(Value::Null)
            }
        }
    }
}
fn response_error(value: &Value, fallback: &str) -> String {
    value
        .get("error")
        .and_then(Value::as_str)
        .map(|s| clean(s, 160))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.into())
}
fn demo_instance(
    id: &str,
    group: &str,
    country: &str,
    port: u16,
    process: &str,
    tunnel: &str,
    desired_running: bool,
) -> Instance {
    Instance {
        id: id.into(),
        name: id.into(),
        group: group.into(),
        socks_port: port,
        http_port: port + 1,
        country: (!country.is_empty()).then(|| country.into()),
        tags: vec![],
        desired_running,
        process: process.into(),
        tunnel: tunnel.into(),
        internet: "unknown".into(),
        host_link: "unknown".into(),
        rss_bytes: None,
        cpu_percent: None,
        rx_bytes: None,
        tx_bytes: None,
        rx_bytes_per_sec: None,
        tx_bytes_per_sec: None,
        latency_ms: None,
        exit_ip: None,
        handshake_age_secs: None,
        restart_count: None,
        last_health_secs: None,
        recovery: None,
    }
}
fn demo_rows() -> Vec<Instance> {
    [
        ("sg-orchid", "apac", "SG", "running", "up", true),
        ("jp-lantern", "apac", "JP", "running", "up", true),
        ("us-harbor", "americas", "US", "running", "down", true),
        ("de-night", "europe", "DE", "running", "unknown", true),
        ("nl-canal", "europe", "NL", "stopped", "unknown", false),
        ("fr-alpine", "europe", "FR", "starting", "unknown", true),
        ("au-coral", "apac", "AU", "stopped", "unknown", false),
        ("ca-boreal", "americas", "CA", "running", "up", true),
        ("uk-archive", "europe", "GB", "stopped", "unknown", false),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (id, group, region, process, tunnel, desired))| {
        demo_instance(
            id,
            group,
            region,
            20000 + i as u16 * 3,
            process,
            tunnel,
            desired,
        )
    })
    .collect()
}

/// RAII restore also runs on setup error, SIGINT/TERM and terminal write error.
struct TerminalGuard;
impl TerminalGuard {
    fn enter() -> Result<Self> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            bail!("dashboard needs an interactive terminal; use `trendproxy list` for JSON");
        }
        terminal::enable_raw_mode().context("enable terminal raw mode")?;
        let guard = Self;
        execute!(
            io::stdout(),
            EnterAlternateScreen,
            EnableMouseCapture,
            EnableBracketedPaste
        )
        .context("enter dashboard terminal")?;
        Ok(guard)
    }
}
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            DisableBracketedPaste,
            DisableMouseCapture,
            LeaveAlternateScreen,
            Show
        );
        let _ = terminal::disable_raw_mode();
    }
}
struct Input {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Input {
    fn start() -> Result<(Self, mpsc::Receiver<io::Result<Event>>)> {
        let (sender, receiver) = mpsc::channel(48);
        let stop = Arc::new(AtomicBool::new(false));
        let is_stopped = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("trendproxy-tty".into())
            .spawn(move || {
                // Crossterm requires poll + read to be on this same thread.
                while !is_stopped.load(Ordering::Relaxed) {
                    let mut input = match event::poll(Duration::from_millis(50)) {
                        Ok(false) => continue,
                        Ok(true) => event::read(),
                        Err(e) => Err(e),
                    };
                    if matches!(
                        input,
                        Ok(Event::Mouse(MouseEvent {
                            kind: MouseEventKind::Moved
                                | MouseEventKind::Drag(_)
                                | MouseEventKind::Up(_),
                            ..
                        }))
                    ) {
                        continue;
                    }
                    let failed = input.is_err();
                    loop {
                        match sender.try_send(input) {
                            Ok(()) => break,
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                            Err(mpsc::error::TrySendError::Full(value)) => {
                                if is_stopped.load(Ordering::Relaxed) {
                                    return;
                                }
                                input = value;
                                thread::sleep(Duration::from_millis(2));
                            }
                        }
                    }
                    if failed {
                        return;
                    }
                }
            })
            .context("start terminal input")?;
        Ok((
            Self {
                stop,
                thread: Some(thread),
            },
            receiver,
        ))
    }
}
impl Drop for Input {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Run the native TUI. Demo mode uses only synthetic in-memory rows.
pub async fn run(state_dir: PathBuf, demo: bool) -> Result<()> {
    #[cfg(unix)]
    let (mut interrupt, mut terminate) = (
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?,
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
    );
    #[cfg(windows)]
    let (mut interrupt, mut terminate) = (
        tokio::signal::windows::ctrl_c()?,
        tokio::signal::windows::ctrl_break()?,
    );
    let _guard = TerminalGuard::enter()?;
    let (width, height) = terminal::size()?;
    let mut viewport = bounded_viewport(width, height);
    let mut terminal = Terminal::with_options(
        CrosstermBackend::new(io::stdout()),
        TerminalOptions {
            viewport: Viewport::Fixed(viewport),
        },
    )
    .context("prepare dashboard terminal")?;
    // Avoid a cursor-position round trip (DSR) on SSH and basic PTYs.
    execute!(io::stdout(), terminal::Clear(terminal::ClearType::All))?;
    let (_input, mut input) = Input::start()?;
    let mut jobs = JoinSet::new();
    let mut tick = tokio::time::interval(REFRESH);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let colors = std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("TERM").as_deref() != Some(std::ffi::OsStr::new("dumb"));
    let mut app = App::new(demo, colors);
    let mut hits = Hits::default();
    let mut dirty = true;
    loop {
        if dirty {
            terminal.draw(|frame| {
                hits = draw(frame, &mut app);
            })?;
            dirty = false;
        }
        tokio::select! {
            _=interrupt.recv()=>break,
            _=terminate.recv()=>break,
            input=input.recv()=>{
                let Some(input)=input else{bail!("terminal input closed");};
                let event=input?;
                let intent=match event {
                    Event::Resize(width,height)=>{
                        let resized=bounded_viewport(width,height);
                        if resized!=viewport {terminal.resize(resized)?;viewport=resized;Intent::Draw}
                        else{Intent::Ignore}
                    }
                    event=>{
                        // If a confirmation was drawn at an old size, an Enter/click
                        // received before SIGWINCH is handled must not apply it.
                        if (app.dialog.is_some() || matches!(app.page, Page::Settings | Page::Setup))
                            && matches!(event,Event::Key(KeyEvent{code:KeyCode::Enter,..})
                            |Event::Mouse(MouseEvent{kind:MouseEventKind::Down(MouseButton::Left),..})){
                            let (width,height)=terminal::size()?;
                            let resized=bounded_viewport(width,height);
                            if resized!=viewport {
                                terminal.resize(resized)?;viewport=resized;
                                app.dialog=None;dirty=true;continue;
                            }
                        }
                        route_input(&mut app,&hits,event)
                    }
                };
                match intent{
                    Intent::Quit=>break,
                    Intent::Ignore=>{},
                    Intent::Draw=>dirty=true,
                    Intent::Work(work)=>{app.accept(&mut jobs,&state_dir,work);dirty=true;}
                }
            }
            Some(result)=jobs.join_next(),if !jobs.is_empty()=>{
                let (work,result)=result.context("dashboard request task stopped")?;
                dirty|=app.completed(work,result);
            }
            _=tick.tick(),if !demo=>{
                dirty|=app.accept(&mut jobs,&state_dir,Work::Refresh);
                if app.page==Page::Settings && app.settings_tab==SettingsTab::Groups {
                    dirty|=app.accept(&mut jobs,&state_dir,Work::Groups);
                }
                if matches!(app.page,Page::Logs|Page::Fleet|Page::Detail) && let Some(row)=app.active(){
                    let id=row.id.clone();dirty|=app.accept(&mut jobs,&state_dir,Work::Logs(id));
                }
            }
        }
        if std::mem::take(&mut app.check_setup_status) {
            dirty |= app.accept(&mut jobs, &state_dir, Work::SetupStatus);
        }
        if app.refresh_settings {
            app.refresh_settings = false;
            if let Some(work) = app.settings_work() {
                dirty |= app.accept(&mut jobs, &state_dir, work);
            }
        }
        if app.refresh_after_job {
            app.refresh_after_job = false;
            if !demo {
                dirty |= app.accept(&mut jobs, &state_dir, Work::Refresh);
            }
        }
    }
    // Dropping UI requests must never stop the daemon or kill its engines.
    jobs.abort_all();
    Ok(())
}

fn route_input(app: &mut App, hits: &Hits, event: Event) -> Intent {
    if !hits.interactive {
        return match event {
            Event::Key(KeyEvent {
                code: KeyCode::Char('q' | 'Q'),
                kind,
                ..
            }) if kind != KeyEventKind::Release => Intent::Quit,
            Event::Key(KeyEvent {
                code: KeyCode::Char('c'),
                modifiers,
                kind,
                ..
            }) if modifiers.contains(KeyModifiers::CONTROL) && kind != KeyEventKind::Release => {
                Intent::Quit
            }
            Event::Key(KeyEvent {
                code: KeyCode::Esc, ..
            }) => {
                if app.dialog.is_none() && app.page == Page::Setup {
                    app.skip_setup()
                } else {
                    app.dialog = None;
                    Intent::Draw
                }
            }
            _ => Intent::Ignore,
        };
    }
    match event {
        Event::Key(key)
            if app.dialog.is_some()
                && key.code == KeyCode::Enter
                && !hits.items.iter().any(|(_, tap)| matches!(tap, Tap::Submit)) =>
        {
            Intent::Ignore
        }
        Event::Key(key)
            if app.dialog.is_none()
                && app.page == Page::Setup
                && key.code == KeyCode::Enter
                && !hits
                    .items
                    .iter()
                    .any(|(_, tap)| matches!(tap, Tap::SetupNext)) =>
        {
            Intent::Ignore
        }
        Event::Key(key) => app.key(key),
        Event::Mouse(mouse) => app.mouse(mouse, hits),
        Event::Paste(text) => app.fill(&text),
        _ => Intent::Ignore,
    }
}

fn bounded_viewport(width: u16, height: u16) -> Rect {
    // Bound Ratatui's two cell buffers even if a PTY reports absurd dimensions.
    Rect::new(0, 0, width.clamp(1, 240), height.clamp(1, 80))
}

// The render path consumes only memory. The returned hit map is rebuilt from the
// exact rectangles just painted (including scroll offset and compact layouts).
#[derive(Clone, Copy)]
struct Theme {
    color: bool,
}
impl Theme {
    fn tint(self, tone: Tone) -> Style {
        if !self.color {
            return Style::default();
        }
        Style::default().fg(match tone {
            Tone::Normal => Color::Rgb(225, 232, 247),
            Tone::Muted => Color::Rgb(145, 161, 185),
            Tone::Accent => Color::Rgb(86, 224, 231),
            Tone::Good => Color::Rgb(125, 230, 175),
            Tone::Warn => Color::Rgb(252, 199, 111),
            Tone::Bad => Color::Rgb(255, 143, 154),
        })
    }
    fn canvas(self) -> Style {
        self.back(Tone::Normal, Color::Rgb(12, 16, 26))
    }
    fn panel(self) -> Style {
        self.back(Tone::Normal, Color::Rgb(20, 26, 41))
    }
    fn button(self, active: bool) -> Style {
        if active {
            if self.color {
                self.back(Tone::Normal, Color::Rgb(88, 64, 145))
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
            }
        } else {
            self.back(Tone::Accent, Color::Rgb(26, 33, 52))
        }
    }
    fn focus(self) -> Style {
        self.button(true)
    }
    fn back(self, tone: Tone, bg: Color) -> Style {
        if self.color {
            self.tint(tone).bg(bg)
        } else {
            self.tint(tone)
        }
    }
    fn title(self) -> Style {
        self.tint(Tone::Accent).add_modifier(Modifier::BOLD)
    }
}
fn area_part(area: Rect, x: u16, y: u16, w: u16, h: u16) -> Rect {
    let x = x.min(area.width);
    let y = y.min(area.height);
    Rect::new(
        area.x + x,
        area.y + y,
        w.min(area.width - x),
        h.min(area.height - y),
    )
}
fn line(f: &mut Frame, area: Rect, y: u16, text: Line<'_>) {
    let r = area_part(area, 0, y, area.width, 1);
    if !r.is_empty() {
        f.render_widget(Paragraph::new(text), r);
    }
}
fn pad(area: Rect, h: u16, v: u16) -> Rect {
    area_part(
        area,
        h,
        v,
        area.width.saturating_sub(h * 2),
        area.height.saturating_sub(v * 2),
    )
}
fn label(s: impl Into<String>, style: Style) -> Span<'static> {
    Span::styled(s.into(), style)
}
fn format_bytes(n: Option<u64>) -> String {
    let Some(n) = n else {
        return UNKNOWN.into();
    };
    for (threshold, suffix) in [
        (1u64 << 40, "TiB"),
        (1 << 30, "GiB"),
        (1 << 20, "MiB"),
        (1 << 10, "KiB"),
    ] {
        if n >= threshold {
            return format!("{:.1}{}", n as f64 / threshold as f64, suffix);
        }
    }
    format!("{n}B")
}
fn format_number(n: Option<f64>, suffix: &str) -> String {
    n.filter(|n| n.is_finite() && *n >= 0.0)
        .map(|n| format!("{n:.1}{suffix}"))
        .unwrap_or_else(|| UNKNOWN.into())
}
fn elapsed(secs: Option<u64>) -> String {
    match secs {
        Some(n) if n >= 3600 => format!("{}h {:02}m", n / 3600, n / 60 % 60),
        Some(n) if n >= 60 => format!("{}m", n / 60),
        Some(n) => format!("{n}s"),
        None => UNKNOWN.into(),
    }
}
fn aggregate_bytes<'a>(
    rows: impl Iterator<Item = &'a Instance>,
    metric: impl Fn(&Instance) -> Option<u64>,
) -> Option<u64> {
    let mut rows = rows.peekable();
    rows.peek()?;
    rows.try_fold(0u64, |acc, r| acc.checked_add(metric(r)?))
}
fn card_values(app: &App) -> [(&'static str, String, Tone); 5] {
    let current = app.demo || app.connection == Connection::Live;
    let running = || app.rows.iter().filter(|r| r.process == "running");
    let up = running().filter(|r| r.tunnel == "up").count();
    let unknown = running().any(|r| !matches!(r.tunnel.as_str(), "up" | "down"));
    let degraded = app
        .rows
        .iter()
        .filter(|r| r.status().1 == Tone::Bad)
        .count();
    let count = if !current {
        UNKNOWN.into()
    } else if unknown {
        format!("{up}+ / {}", app.rows.len())
    } else {
        format!("{up} / {}", app.rows.len())
    };
    let count_bad = if current {
        degraded.to_string()
    } else {
        UNKNOWN.into()
    };
    let traffic = if current {
        aggregate_bytes(app.rows.iter(), Instance::traffic)
    } else {
        None
    };
    let rss = if current {
        aggregate_bytes(running(), |r| r.rss_bytes)
    } else {
        None
    };
    let cpu = if current && running().next().is_some() {
        running().try_fold(0.0, |acc, r| {
            r.cpu_percent
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|p| acc + p)
        })
    } else {
        None
    };
    [
        ("TUNNEL UP", count, Tone::Good),
        ("DEGRADED", count_bad, Tone::Warn),
        ("INNER-IP", format_bytes(traffic), Tone::Accent),
        ("ENGINE RAM", format_bytes(rss), Tone::Normal),
        ("CPU %/core", format_number(cpu, "%"), Tone::Normal),
    ]
}
fn header(f: &mut Frame, area: Rect, app: &App, theme: Theme) {
    f.render_widget(Block::new().style(theme.panel()), area);
    let text = pad(area, 1, 0);
    if text.width < 56 {
        line(
            f,
            text,
            0,
            Line::from(vec![
                label("TRENDPROXY ", theme.title()),
                label(
                    concat!("v", env!("CARGO_PKG_VERSION")),
                    theme.tint(Tone::Muted),
                ),
            ]),
        );
        line(
            f,
            text,
            1,
            Line::from(label(
                connection_label(app),
                theme.tint(if app.demo { Tone::Warn } else { Tone::Accent }),
            )),
        );
    } else {
        let caption = if app.demo {
            "   DEMO / SYNTHETIC  •  NO DAEMON".into()
        } else {
            format!(
                "   {}  ·  uptime {}",
                connection_label(app),
                elapsed(app.uptime_secs)
            )
        };
        line(
            f,
            text,
            0,
            Line::from(vec![
                label("◈  TRENDPROXY  ", theme.title()),
                label(
                    concat!("v", env!("CARGO_PKG_VERSION")),
                    theme.tint(Tone::Muted),
                ),
                label(
                    caption,
                    theme.tint(if app.demo { Tone::Warn } else { Tone::Accent }),
                ),
            ]),
        );
        line(
            f,
            text,
            1,
            Line::from(label(
                "Loopback proxy management   ·   Tunnels, lifecycle, and health",
                theme.tint(Tone::Muted),
            )),
        );
    }
}
fn connection_label(app: &App) -> &'static str {
    if app.demo {
        "DEMO / SYNTHETIC"
    } else {
        match app.connection {
            Connection::Live => "DAEMON CONNECTED",
            Connection::Connecting => "CONNECTING",
            Connection::Offline => "OFFLINE / CACHED",
            Connection::Slow => "DAEMON BUSY / CACHED",
        }
    }
}
fn cards(f: &mut Frame, area: Rect, app: &App, theme: Theme) {
    if area.height < 2 {
        return;
    }
    let cards = card_values(app);
    if area.width < 62 {
        let (t, v, _) = &cards[0];
        let (d, c, _) = &cards[1];
        line(
            f,
            area,
            0,
            Line::from(vec![label(format!("{t} {v}   {d} {c}"), theme.title())]),
        );
        line(
            f,
            area,
            1,
            Line::from(label(
                format!(
                    "Inner-IP {} · RAM {} · CPU %/core {}",
                    cards[2].1, cards[3].1, cards[4].1
                ),
                theme.tint(Tone::Muted),
            )),
        );
        return;
    }
    let widths = Layout::horizontal([Constraint::Ratio(1, 5); 5])
        .spacing(1)
        .split(area);
    for ((title, value, tone), rect) in cards.into_iter().zip(widths.iter().copied()) {
        f.render_widget(Block::new().style(theme.panel()), rect);
        let inner = pad(rect, 1, 0);
        line(
            f,
            inner,
            0,
            Line::from(label(title, theme.tint(Tone::Muted))),
        );
        line(
            f,
            inner,
            1,
            Line::from(label(value, theme.tint(tone).add_modifier(Modifier::BOLD))),
        );
    }
}
fn bar(f: &mut Frame, area: Rect, items: &[(&str, Tap, bool)], theme: Theme, hits: &mut Hits) {
    let mut x = 0;
    for (text, tap, active) in items {
        let width = text.chars().count() as u16 + 2;
        if x + width > area.width {
            break;
        }
        let rect = area_part(area, x, 0, width, 1);
        f.render_widget(
            Paragraph::new(format!(" {text} ")).style(theme.button(*active)),
            rect,
        );
        hits.put(rect, tap.clone());
        x += width + 1;
    }
}
fn fleet(f: &mut Frame, area: Rect, app: &mut App, theme: Theme, hits: &mut Hits) {
    let block = Block::new()
        .borders(Borders::TOP)
        .border_style(theme.tint(Tone::Muted))
        .style(theme.panel())
        .title(Span::styled("  INSTANCES  ", theme.title()));
    let inside = block.inner(area);
    f.render_widget(block, area);
    if inside.height <= 2 || inside.width < 12 {
        return;
    }
    let list = app.visible();
    let hidden = app
        .checked
        .iter()
        .filter(|id| !list.iter().any(|r| &r.id == *id))
        .count();
    if list.is_empty() {
        line(
            f,
            pad(inside, 1, 0),
            2,
            Line::from(label(
                if app.filter.is_empty() {
                    if app.connection == Connection::Offline && !app.demo {
                        "Daemon unavailable. Start it separately, then reconnect."
                    } else {
                        "No profiles. N opens import."
                    }
                } else {
                    "No matches. / changes the filter."
                },
                theme.tint(Tone::Muted),
            )),
        );
        return;
    }
    let focused = list
        .iter()
        .position(|r| Some(&r.id) == app.focus.as_ref())
        .unwrap_or(0);
    let table_area = area_part(
        inside,
        1,
        1,
        inside.width.saturating_sub(2),
        inside.height - 1,
    );
    let w = table_area.width;
    let rich = w >= 68;
    let port_cols = w >= 49;
    let large = w >= 88;
    let row_height = if w >= 49 { 2 } else { 1 };
    let page_size = usize::from((table_area.height - 1) / row_height).max(1);
    let max_first = list.len().saturating_sub(page_size);
    let mut first = app.first.min(max_first);
    if focused < first {
        first = focused;
    }
    if focused >= first + page_size {
        first = (focused + 1).saturating_sub(page_size).min(max_first);
    }
    line(
        f,
        pad(inside, 1, 0),
        0,
        Line::from(label(
            format!(
                "{}–{}/{} · {} checked{} · sort: {}{}",
                first + 1,
                (first + page_size).min(list.len()),
                list.len(),
                app.checked.len(),
                if hidden > 0 {
                    format!(" ({hidden} hidden)")
                } else {
                    String::new()
                },
                app.sort.label(),
                if app.filter.is_empty() {
                    String::new()
                } else {
                    format!(" · /{}", app.filter)
                }
            ),
            theme.tint(Tone::Muted),
        )),
    );
    let mut widths = vec![
        Constraint::Length(3),
        Constraint::Min(if rich { 10 } else { 7 }),
    ];
    let mut headers = vec!["✓", if w >= 72 { "NAME / GROUP" } else { "NAME" }];
    if port_cols {
        widths.push(Constraint::Length(11));
        headers.push("SOCKS/HTTP");
    }
    if rich {
        widths.extend([
            Constraint::Length(if large { 19 } else { 14 }),
            Constraint::Length(6),
            Constraint::Length(8),
        ]);
        headers.extend(["EXIT IP", "TTFB", "INNER-IP"]);
    }
    widths.push(Constraint::Length(if w >= 37 { 10 } else { 8 }));
    headers.push("STATUS");
    let header = TableRow::new(headers).style(theme.title());
    let displayed: Vec<_> = list
        .iter()
        .skip(first)
        .take(page_size)
        .enumerate()
        .map(|(index, r)| {
            let selected = index + first == focused;
            let checked = app.checked.contains(&r.id);
            let pending = app.pending.as_ref().is_some_and(|op| op.touches(&r.id));
            let (status, tone) = if pending {
                ("PENDING", Tone::Warn)
            } else {
                r.status()
            };
            let id = if row_height == 2 {
                Cell::from(vec![
                    Line::from(r.name.clone()),
                    Line::from(label(
                        format!("{} · {}", r.region(), r.group),
                        theme.tint(Tone::Muted),
                    )),
                ])
            } else {
                Cell::from(r.name.clone())
            };
            let mut cells = vec![
                Cell::from(format!(
                    "{}{}",
                    if selected { "›" } else { " " },
                    if checked { "✓" } else { "·" }
                )),
                id,
            ];
            if port_cols {
                cells.push(Cell::from(format!("{}/{}", r.socks_port, r.http_port)));
            }
            if rich {
                cells.extend([
                    Cell::from(
                        r.exit_ip
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|| UNKNOWN.into()),
                    ),
                    Cell::from(format_number(r.latency_ms, "ms")),
                    Cell::from(format_bytes(r.traffic())),
                ]);
            }
            cells.push(Cell::from(status).style(theme.tint(tone).add_modifier(Modifier::BOLD)));
            let bg = if selected {
                theme.focus()
            } else if index % 2 == 0 {
                theme.panel()
            } else {
                theme.canvas()
            };
            let rect = area_part(table_area, 0, 1 + index as u16 * row_height, w, row_height);
            hits.put(rect, Tap::Focus(r.id.clone()));
            hits.put(
                area_part(rect, 0, 0, 3, row_height),
                Tap::Check(r.id.clone()),
            );
            TableRow::new(cells).height(row_height).style(bg)
        })
        .collect();
    let table = Table::new(displayed, widths)
        .header(header)
        .column_spacing(1);
    f.render_widget(table, table_area);
    hits.scroll = inside;
    app.first = first;
    app.page_size = page_size;
}
fn kv(key: &str, value: impl Into<String>, theme: Theme, tone: Tone) -> Line<'static> {
    Line::from(vec![
        label(format!("{key:<13}"), theme.tint(Tone::Muted)),
        label(value, theme.tint(tone)),
    ])
}
fn display_state(s: &str) -> &str {
    match s {
        "running" | "starting" | "stopping" | "stopped" | "recovering" | "backoff" | "up"
        | "down" => s,
        "reachable" => "endpoint reachable",
        "probe_failed" => "probe failed",
        _ => "unknown",
    }
}
fn details(f: &mut Frame, area: Rect, app: &App, theme: Theme, health_only: bool) {
    let block = Block::new()
        .borders(Borders::TOP)
        .border_style(theme.tint(Tone::Muted))
        .style(theme.panel())
        .title(Span::styled(
            if health_only {
                "  HEALTH / METRICS  "
            } else {
                "  INSTANCE DETAIL  "
            },
            theme.title(),
        ));
    let inside = pad(block.inner(area), 1, 0);
    f.render_widget(block, area);
    let Some(row) = app.active() else {
        line(
            f,
            inside,
            1,
            Line::from(label(
                "No instance in the current view.",
                theme.tint(Tone::Muted),
            )),
        );
        return;
    };
    let (status, tone) = row.status();
    let mut lines = vec![
        Line::from(vec![
            label(row.name.clone(), theme.title()),
            label(format!("  {status}"), theme.tint(tone)),
        ]),
        Line::from(label(
            format!("{} · {}", row.region(), row.group),
            theme.tint(Tone::Muted),
        )),
        Line::default(),
    ];
    if !health_only {
        lines.extend([
            kv("SOCKS5", row.socks(), theme, Tone::Normal),
            kv("HTTP CONNECT", row.http(), theme, Tone::Normal),
            kv(
                "Auto-start",
                if row.desired_running {
                    "requested"
                } else {
                    "off"
                },
                theme,
                Tone::Normal,
            ),
            Line::default(),
        ]);
    }
    lines.extend([
        kv("Process", display_state(&row.process), theme, Tone::Normal),
        kv("Tunnel", display_state(&row.tunnel), theme, tone),
        kv(
            "Internet",
            display_state(&row.internet),
            theme,
            Tone::Normal,
        ),
        kv(
            "Handshake",
            elapsed(row.handshake_age_secs),
            theme,
            Tone::Normal,
        ),
        kv(
            "Host link",
            display_state(&row.host_link),
            theme,
            Tone::Normal,
        ),
        kv(
            "Exit IP",
            row.exit_ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| UNKNOWN.into()),
            theme,
            Tone::Normal,
        ),
        kv(
            "Probe TTFB",
            format_number(row.latency_ms, " ms"),
            theme,
            Tone::Normal,
        ),
        kv(
            "Recovery",
            row.recovery.as_deref().unwrap_or(UNKNOWN),
            theme,
            Tone::Normal,
        ),
    ]);
    if health_only || inside.height >= 22 {
        lines.extend([
            kv(
                "Last check",
                elapsed(row.last_health_secs),
                theme,
                Tone::Normal,
            ),
            kv(
                "Restarts",
                row.restart_count
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| UNKNOWN.into()),
                theme,
                Tone::Normal,
            ),
            kv(
                "RAM/CPU %/core ",
                format!(
                    "{} / {}",
                    format_bytes(row.rss_bytes),
                    format_number(row.cpu_percent, "%")
                ),
                theme,
                Tone::Normal,
            ),
            kv(
                "Inner-IP RX/TX ",
                format!(
                    "{} / {}",
                    format_bytes(row.rx_bytes),
                    format_bytes(row.tx_bytes)
                ),
                theme,
                Tone::Normal,
            ),
            kv(
                "Inner-IP /s",
                format!(
                    "{} / {}",
                    format_bytes(row.rx_bytes_per_sec),
                    format_bytes(row.tx_bytes_per_sec)
                ),
                theme,
                Tone::Normal,
            ),
        ]);
    }
    if !health_only && !row.tags.is_empty() {
        lines.push(kv("Tags", row.tags.join(", "), theme, Tone::Normal));
    }
    if let Some(note) = app.last_control.get(&row.id) {
        lines.push(kv("Last action", &note.text, theme, note.tone));
    }
    let room = inside.height.saturating_sub(lines.len() as u16);
    if !health_only && room >= 3 {
        lines.push(Line::default());
        lines.push(Line::from(label("RECENT EVENTS", theme.title())));
        if let Some(logs) = app.logs.get(&row.id) {
            for log in logs
                .iter()
                .rev()
                .take(room.saturating_sub(2) as usize)
                .rev()
            {
                lines.push(Line::from(label(log.clone(), theme.tint(Tone::Muted))));
            }
        } else {
            lines.push(Line::from(label(
                "L  Load event log",
                theme.tint(Tone::Muted),
            )));
        }
    }
    f.render_widget(Paragraph::new(lines).style(theme.panel()), inside);
}
fn logs(f: &mut Frame, area: Rect, app: &App, theme: Theme, hits: &mut Hits) {
    let block = Block::new()
        .borders(Borders::TOP)
        .border_style(theme.tint(Tone::Muted))
        .style(theme.panel())
        .title(Span::styled("  EVENT LOG  ", theme.title()));
    let inside = pad(block.inner(area), 1, 0);
    f.render_widget(block, area);
    hits.scroll = inside;
    let Some(row) = app.active() else {
        line(
            f,
            inside,
            1,
            Line::from(label("No instance selected.", theme.tint(Tone::Muted))),
        );
        return;
    };
    line(
        f,
        inside,
        0,
        Line::from(vec![
            label(&row.name, theme.title()),
            label("  ·  recent daemon events", theme.tint(Tone::Muted)),
        ]),
    );
    let Some(logs) = app.logs.get(&row.id).filter(|values| !values.is_empty()) else {
        line(
            f,
            inside,
            2,
            Line::from(label(
                if app.logs_running {
                    "Waiting for the daemon…"
                } else {
                    "No events available."
                },
                theme.tint(Tone::Muted),
            )),
        );
        return;
    };
    let count = inside.height.saturating_sub(2) as usize;
    let end = logs.len() - app.log_scroll.min(logs.len().saturating_sub(count.max(1)));
    let start = end.saturating_sub(count);
    let lines = logs[start..end]
        .iter()
        .enumerate()
        .map(|(i, s)| {
            Line::from(vec![
                label(format!("{:>3}  ", i + start + 1), theme.tint(Tone::Muted)),
                label(s, theme.tint(Tone::Normal)),
            ])
        })
        .collect::<Vec<_>>();
    f.render_widget(
        Paragraph::new(lines),
        area_part(inside, 0, 2, inside.width, inside.height),
    );
}
fn help(f: &mut Frame, area: Rect, theme: Theme) {
    let block = Block::new()
        .borders(Borders::TOP)
        .border_style(theme.tint(Tone::Muted))
        .style(theme.panel())
        .title(Span::styled("  KEYBOARD & MOUSE  ", theme.title()));
    let inside = pad(block.inner(area), 1, 0);
    f.render_widget(block, area);
    f.render_widget(Paragraph::new(vec![
        kv("1–6 / Tab","Fleet, detail, logs, health, help, settings",theme,Tone::Normal),
        kv("W","First-run setup (skip and reopen anytime)",theme,Tone::Normal),
        kv("↑ ↓ / j k","Move focus; wheel scrolls visible list",theme,Tone::Normal),
        kv("Enter","Open detail / confirm dialog",theme,Tone::Normal),
        kv("Space / A","Check one / toggle all visible. Esc clears checks.",theme,Tone::Normal),
        kv("Click","Focus row; click check mark or Ctrl-click to check",theme,Tone::Normal),
        kv("S X R T","Start, stop, restart or test exact checked IDs",theme,Tone::Normal),
        kv("N E D","Preview import, edit, delete stopped instance",theme,Tone::Normal),
        kv("L C","Recent events, show proxy endpoints to copy",theme,Tone::Normal),
        kv("/ G Ctrl+P","Filter, change sort, command palette",theme,Tone::Normal),
        kv("Q / Ctrl+C","Detach UI; daemon continues",theme,Tone::Normal),
        Line::default(),
        Line::from(label("Tunnel up proves a handshake, not Internet reachability. Unmeasured metrics show —.",theme.tint(Tone::Muted))),
    ]).wrap(Wrap{trim:true}),inside);
}
fn popup(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width.saturating_sub(2));
    let h = h.min(area.height.saturating_sub(2));
    area_part(area, (area.width - w) / 2, (area.height - h) / 2, w, h)
}
fn modal(f: &mut Frame, area: Rect, app: &App, theme: Theme, hits: &mut Hits) {
    let Some(dialog) = &app.dialog else {
        return;
    };
    hits.items.clear();
    hits.scroll = Rect::default();
    let (title, w, h) = match dialog {
        Dialog::Form(Form {
            kind: FormKind::Import(_),
            ..
        }) => ("IMPORT DIRECTORY", 68, 12),
        Dialog::Form(Form {
            kind: FormKind::Group(_),
            ..
        }) => ("GROUP ROUTE SETTINGS", 78, 22),
        Dialog::Form(Form {
            kind: FormKind::Upstream,
            ..
        }) => ("IMPORT PRIVATE UPSTREAM DRAFT", 72, 9),
        Dialog::Form(Form {
            kind: FormKind::Filter,
            ..
        }) => ("FILTER INSTANCES", 60, 8),
        Dialog::Form(_) => ("EDIT INSTANCE", 70, 15),
        Dialog::Confirm { op, .. } => (op.name(), 64, 9),
        Dialog::Preview { .. } => ("IMPORT PREVIEW · NO WRITE YET", 78, 17),
        Dialog::Endpoint(_) => ("PROXY ENDPOINTS", 68, 10),
        Dialog::Palette { .. } => ("COMMAND PALETTE", 64, 19),
    };
    let rect = popup(area, w, h);
    f.render_widget(Clear, rect);
    let block = Block::bordered()
        .style(theme.panel())
        .border_style(theme.tint(Tone::Accent))
        .title(Span::styled(format!("  {title}  "), theme.title()));
    let inside = pad(block.inner(rect), 1, 0);
    f.render_widget(block, rect);
    if inside.height == 0 {
        return;
    }
    let body = area_part(inside, 0, 0, inside.width, inside.height.saturating_sub(2));
    let buttons = area_part(inside, 0, inside.height.saturating_sub(1), inside.width, 1);
    if let Dialog::Form(form) = dialog
        && body.height < 1 + 2 * form.fields.len() as u16
    {
        line(
            f,
            body,
            0,
            Line::from(label(
                "Resize to edit all form fields.",
                theme.tint(Tone::Warn),
            )),
        );
        bar(
            f,
            buttons,
            &[("Esc Cancel", Tap::Cancel, false)],
            theme,
            hits,
        );
        return;
    }
    let (submit, cancel) = match dialog {
        Dialog::Form(form) => {
            let preview = matches!(form.kind, FormKind::Import(_));
            let input_valid = match &form.kind {
                FormKind::Group(_) => parse_group_form(form),
                _ => Err(""),
            };
            let intro = match &form.kind {
                FormKind::Import(_) if app.demo => {
                    "Demo uses synthetic rows; no local files are read."
                }
                FormKind::Import(_) => {
                    "Preview validates .conf profiles and port assignments first."
                }
                FormKind::Upstream => "Enter a private draft file path, not credentials.",
                FormKind::Group(_) => input_valid
                    .as_ref()
                    .err()
                    .copied()
                    .unwrap_or("Valid form. The daemon still checks ports and eligibility."),
                FormKind::Filter => "Search name, group, country, status, or tags.",
                FormKind::Edit(_) => {
                    "Update metadata only. Keys and engine settings stay unchanged."
                }
            };
            line(
                f,
                body,
                0,
                Line::from(label(intro, theme.tint(Tone::Muted))),
            );
            for (i, field) in form.fields.iter().enumerate() {
                let y = 1 + 2 * i as u16;
                let active = i == form.focus;
                line(
                    f,
                    body,
                    y,
                    Line::from(label(
                        field.label,
                        if active {
                            theme.title()
                        } else {
                            theme.tint(Tone::Muted)
                        },
                    )),
                );
                let input = area_part(body, 0, y + 1, body.width, 1);
                f.render_widget(
                    Paragraph::new(if active {
                        field.show(input.width as usize)
                    } else {
                        field.text.clone()
                    })
                    .style(theme.button(active)),
                    input,
                );
                hits.put(area_part(body, 0, y, body.width, 2), Tap::Field(i));
            }
            (
                if matches!(form.kind, FormKind::Group(_)) && input_valid.is_err() {
                    None
                } else {
                    Some(if preview {
                        "Enter Preview"
                    } else if matches!(form.kind, FormKind::Upstream) {
                        "Enter Test + import"
                    } else {
                        "Enter Apply"
                    })
                },
                "Esc Cancel",
            )
        }
        Dialog::Confirm { op, detail } => {
            f.render_widget(
                Paragraph::new(detail.as_str())
                    .wrap(Wrap { trim: true })
                    .style(theme.tint(Tone::Warn)),
                body,
            );
            (
                Some(match op {
                    Operation::Delete(_) => "Enter Delete",
                    _ => "Enter Confirm",
                }),
                "Esc Cancel",
            )
        }
        Dialog::Preview { rows, scroll, .. } => {
            line(
                f,
                body,
                0,
                Line::from(label(
                    format!("{} valid profile(s) · ports are provisional", rows.len()),
                    theme.title(),
                )),
            );
            if app.demo {
                line(
                    f,
                    body,
                    1,
                    Line::from(label(
                        "DEMO · no source directory read",
                        theme.tint(Tone::Warn),
                    )),
                );
            } else {
                line(
                    f,
                    body,
                    1,
                    Line::from(label(
                        "Validation is repeated before import. No engine starts.",
                        theme.tint(Tone::Muted),
                    )),
                );
            }
            let table = area_part(body, 0, 3, body.width, body.height);
            let max = table.height.saturating_sub(1) as usize;
            let start = (*scroll).min(rows.len().saturating_sub(max.max(1)));
            let rows = rows
                .iter()
                .skip(start)
                .take(max)
                .map(|r| {
                    TableRow::new([
                        r.name.clone(),
                        r.group.clone(),
                        format!("{}/{}", r.socks_port, r.http_port),
                    ])
                })
                .collect::<Vec<_>>();
            f.render_widget(
                Table::new(
                    rows,
                    [
                        Constraint::Min(12),
                        Constraint::Length(14),
                        Constraint::Length(11),
                    ],
                )
                .header(TableRow::new(["NAME", "GROUP", "SOCKS/HTTP"]).style(theme.title())),
                table,
            );
            hits.scroll = table;
            (Some("Enter Import"), "Esc Cancel")
        }
        Dialog::Endpoint(row) => {
            line(f, body, 0, Line::from(label(&row.name, theme.title())));
            line(f, body, 1, kv("SOCKS5", row.socks(), theme, Tone::Normal));
            line(
                f,
                body,
                2,
                kv("HTTP CONNECT", row.http(), theme, Tone::Normal),
            );
            line(
                f,
                body,
                4,
                Line::from(label(
                    if app.demo {
                        "Demo only: these are not real listeners."
                    } else {
                        "Use terminal selection (often Shift-drag), then copy."
                    },
                    theme.tint(Tone::Muted),
                )),
            );
            line(
                f,
                body,
                5,
                Line::from(label(
                    "No clipboard escape sequence is sent.",
                    theme.tint(Tone::Muted),
                )),
            );
            (None, "Esc Close")
        }
        Dialog::Palette { query, selected } => {
            line(
                f,
                body,
                0,
                Line::from(label(
                    format!("› {}", query.show(body.width.saturating_sub(2) as usize)),
                    theme.focus(),
                )),
            );
            let list = palette(&query.text);
            let pagesize = body.height.saturating_sub(2) as usize;
            let skip = selected.saturating_add(1).saturating_sub(pagesize);
            for (i, (action, key, title)) in list.iter().enumerate().skip(skip).take(pagesize) {
                let row = area_part(body, 0, 2 + (i - skip) as u16, body.width, 1);
                let highlight = i == *selected;
                f.render_widget(
                    Paragraph::new(format!(
                        "{} {key:>2}  {title}",
                        if highlight { "›" } else { " " }
                    ))
                    .style(if highlight {
                        theme.focus()
                    } else {
                        theme.panel()
                    }),
                    row,
                );
                hits.put(row, Tap::Action(*action));
            }
            (Some("Enter Select"), "Esc Close")
        }
    };
    let mut controls = vec![];
    if let Some(s) = submit {
        controls.push((s, Tap::Submit, true));
    }
    controls.push((cancel, Tap::Cancel, false));
    bar(f, buttons, &controls, theme, hits);
}
fn draw(f: &mut Frame, app: &mut App) -> Hits {
    let theme = Theme { color: app.colors };
    let area = f.area();
    let mut hits = Hits::default();
    f.render_widget(Block::new().style(theme.canvas()), area);
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        app.dialog = None;
        line(
            f,
            area,
            0,
            Line::from(label(
                if app.demo {
                    "TRENDPROXY · DEMO"
                } else {
                    "TRENDPROXY"
                },
                theme.title(),
            )),
        );
        line(
            f,
            area,
            1,
            Line::from(label("Q detach · Resize", theme.tint(Tone::Muted))),
        );
        return hits;
    }
    hits.interactive = true;
    let area = pad(area, 1, 0);
    let compact = area.height < 19;
    let dashboard_chrome = !compact && !matches!(app.page, Page::Settings | Page::Setup);
    let rows = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(if dashboard_chrome { 3 } else { 0 }),
        Constraint::Length(2),
        Constraint::Length(if dashboard_chrome { 2 } else { 0 }),
        Constraint::Min(2),
        Constraint::Length(2),
    ])
    .split(area);
    header(f, rows[0], app, theme);
    if dashboard_chrome {
        cards(f, rows[1], app, theme);
    }
    let tabs = PAGES
        .iter()
        .map(|(p, name)| (*name, Tap::Page(*p), app.page == *p))
        .collect::<Vec<_>>();
    bar(f, rows[2], &tabs, theme, &mut hits);
    if dashboard_chrome {
        bar(
            f,
            rows[3],
            &[
                ("N Import", Tap::Action(Action::Import), false),
                ("S Start", Tap::Action(Action::Start), false),
                ("X Stop", Tap::Action(Action::Stop), false),
                ("T Test", Tap::Action(Action::Test), false),
                ("C Endpoint", Tap::Action(Action::Endpoint), false),
                ("/ Filter", Tap::Action(Action::Filter), false),
            ],
            theme,
            &mut hits,
        );
    }
    match app.page {
        Page::Fleet if area.width >= 108 => {
            let panes =
                Layout::horizontal([Constraint::Percentage(65), Constraint::Percentage(35)])
                    .spacing(1)
                    .split(rows[4]);
            fleet(f, panes[0], app, theme, &mut hits);
            details(f, panes[1], app, theme, false);
        }
        Page::Fleet => fleet(f, rows[4], app, theme, &mut hits),
        Page::Detail => details(f, rows[4], app, theme, false),
        Page::Health => details(f, rows[4], app, theme, true),
        Page::Logs => logs(f, rows[4], app, theme, &mut hits),
        Page::Help => help(f, rows[4], theme),
        Page::Settings => settings_page(f, rows[4], app, theme, &mut hits),
        Page::Setup => setup_page(f, rows[4], app, theme, &mut hits),
    }
    let footer = rows[5];
    line(
        f,
        footer,
        0,
        Line::from(label(
            match app.page {
                Page::Settings => "←→ / Tab Settings  W Setup  Esc Fleet  Q Detach",
                Page::Setup => "↑↓ Select  Enter Next  Esc Skip  Q Detach",
                _ if area.width >= 76 => {
                    "↑↓ Move  Space Check  W Setup  L Logs  Ctrl+P Commands  Q Detach"
                }
                _ => "↑↓ Move  Space Check  Ctrl+P Actions  Q Detach",
            },
            theme.tint(Tone::Muted),
        )),
    );
    let hint = if let Some(op) = &app.pending {
        Notice {
            text: format!("{} pending…  ·  navigation available", op.name()),
            tone: Tone::Accent,
        }
    } else if let Some(notice) = &app.notice {
        notice.clone()
    } else {
        Notice {
            text: if app.demo {
                "Synthetic fixture · no daemon or network".into()
            } else if app.connection == Connection::Live {
                "Private daemon IPC · — means not measured".into()
            } else {
                "Daemon runs separately. Cached rows, if any, are read-only.".into()
            },
            tone: Tone::Muted,
        }
    };
    line(
        f,
        footer,
        1,
        Line::from(label(hint.text, theme.tint(hint.tone))),
    );
    modal(f, area, app, theme, &mut hits);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn paint(app: &mut App, width: u16, height: u16) -> (String, Hits) {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        let mut hits = Hits::default();
        terminal.draw(|frame| hits = draw(frame, app)).unwrap();
        let buf = terminal.backend().buffer();
        let text = (0..height)
            .map(|y| (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        (text, hits)
    }
    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    #[test]
    fn dashboard_layouts_have_real_controls_and_mark_demo() {
        for (w, h) in [(80, 24), (120, 32), (160, 45)] {
            let mut app = App::new(true, true);
            let (text, hits) = paint(&mut app, w, h);
            assert!(
                text.contains("TRENDPROXY") && text.contains("DEMO / SYNTHETIC"),
                "{text}"
            );
            assert!(
                text.contains("TUNNEL UP")
                    && text.contains("DEGRADED")
                    && text.contains("ENGINE RAM"),
                "{text}"
            );
            assert!(
                text.contains("SOCKS/HTTP")
                    && text.contains("EXIT IP")
                    && text.contains("INNER-IP")
                    && text.contains("CPU %/core"),
                "{text}"
            );
            assert!(
                text.contains("Q Detach")
                    && hits.items.iter().any(|(_, t)| matches!(t, Tap::Check(_))),
                "{text}"
            );
            assert_eq!(text.contains("INSTANCE DETAIL"), w >= 108, "{text}");
            assert!(
                !text.contains("0.0%") && !text.contains("0B") && !text.contains("ONLINE"),
                "{text}"
            );
            assert!(matches!(app.key(key(KeyCode::Char('2'))), Intent::Draw));
            let (detail, _) = paint(&mut app, w, h);
            assert!(
                detail.contains("socks5h://127.0.0.1:")
                    && detail.contains("Auto-start")
                    && detail.contains("Handshake"),
                "{detail}"
            );
            if h >= 45 {
                assert!(
                    detail.contains("Inner-IP RX") && detail.contains("CPU %/core"),
                    "{detail}"
                );
            }
            assert!(matches!(app.key(key(KeyCode::Char('4'))), Intent::Draw));
            let (health, _) = paint(&mut app, w, h);
            if h >= 32 {
                assert!(
                    health.contains("Inner-IP RX") && health.contains("CPU %/core"),
                    "{health}"
                );
            }
        }
    }
    #[test]
    fn check_and_focus_follow_stable_id_through_sort_filter_and_resize() {
        let mut app = App::new(true, true);
        let (_, hits) = paint(&mut app, 120, 32);
        let (rect, id) = hits
            .items
            .iter()
            .find_map(|(r, t)| {
                if let Tap::Check(id) = t {
                    Some((*r, id.clone()))
                } else {
                    None
                }
            })
            .unwrap();
        let click = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: rect.x,
            row: rect.y,
            modifiers: KeyModifiers::NONE,
        };
        assert!(matches!(app.mouse(click, &hits), Intent::Draw));
        assert!(app.checked.contains(&id));
        assert_eq!(app.focus.as_deref(), Some(id.as_str()));
        let before = app.checked.clone();
        let _ = app.action(Action::Sort);
        let _ = paint(&mut app, 80, 24);
        app.filter = "no row can match this".into();
        let (text, _) = paint(&mut app, 80, 24);
        assert!(text.contains("No matches"));
        assert_eq!(app.checked, before);
        app.filter.clear();
        let _ = paint(&mut app, 160, 45);
        assert_eq!(app.active().unwrap().id, id);
        assert_eq!(app.checked, before);
        let _ = app.mouse(
            MouseEvent {
                kind: MouseEventKind::Up(MouseButton::Left),
                ..click
            },
            &hits,
        );
        assert_eq!(app.checked, before);
    }
    #[test]
    fn bulk_exact_selection_and_offline_does_not_mutate() {
        let mut app = App::new(false, true);
        app.set_rows(demo_rows());
        app.connection = Connection::Live;
        app.checked
            .extend(["sg-orchid".into(), "jp-lantern".into()]);
        let Intent::Work(Work::Apply(op)) = app.action(Action::Start) else {
            panic!("no start effect");
        };
        let Request::Start(Selector::Ids(ids)) = op.request() else {
            panic!("broadened selection");
        };
        assert_eq!(ids, ["jp-lantern", "sg-orchid"]);
        app.refresh_running = true;
        assert!(app.completed(Work::Refresh, Err(anyhow!("disconnected"))));
        assert_eq!(app.connection, Connection::Offline);
        assert_eq!(app.checked.len(), 2);
        assert!(matches!(app.action(Action::Start), Intent::Draw));
        assert!(app.notice.unwrap().text.contains("No change"));
    }
    #[tokio::test]
    async fn demo_import_preview_is_in_memory_and_requires_confirmation() {
        let mut app = App::new(true, true);
        let mut jobs = JoinSet::new();
        let before = app.rows.len();
        let state = Path::new("/does-not-exist-trendproxy-demo-state");
        assert!(matches!(app.key(key(KeyCode::Char('n'))), Intent::Draw));
        app.fill("/does-not-exist-imp-dir");
        let Intent::Work(work) = app.key(key(KeyCode::Enter)) else {
            panic!("preview required");
        };
        assert!(app.accept(&mut jobs, state, work));
        assert!(jobs.is_empty());
        assert!(matches!(app.dialog, Some(Dialog::Preview { .. })));
        assert_eq!(app.rows.len(), before);
        let (text, _) = paint(&mut app, 80, 24);
        assert!(
            text.contains("NO WRITE YET")
                && text.contains("ports are provisional")
                && text.contains("no source directory read"),
            "{text}"
        );
        let Intent::Work(work) = app.key(key(KeyCode::Enter)) else {
            panic!("confirmation did not dispatch");
        };
        assert!(app.accept(&mut jobs, state, work));
        assert_eq!(app.rows.len(), before + 1);
        assert!(jobs.is_empty());
        let id = app.focus.clone().unwrap();
        let _ = app.action(Action::Delete);
        assert!(matches!(app.dialog, Some(Dialog::Confirm { .. })));
        let _ = app.key(key(KeyCode::Esc));
        assert!(app.rows.iter().any(|r| r.id == id));
    }
    #[test]
    fn terminal_model_sanitizes_labels_and_rejects_duplicate_ids() {
        let entry = json!({"id":"unique","name":"X\u{1b}[31m\u{202e}Y","group":"lab","socks_port":20000,"http_port":20001});
        let rows = decode_rows(json!([entry.clone()])).unwrap();
        assert_eq!(rows[0].name, "X[31mY");
        assert!(decode_rows(json!([entry.clone(), entry])).is_err());
    }
    #[test]
    fn tiny_terminal_still_shows_quit_hint() {
        let mut app = App::new(true, false);
        let (text, hits) = paint(&mut app, 30, 8);
        assert!(text.contains("DEMO") && text.contains("Q detach"));
        assert!(hits.items.is_empty());
        assert!(matches!(app.key(key(KeyCode::Char('q'))), Intent::Quit));
    }
    #[test]
    fn confirm_is_disarmed_on_small_terminal_and_enter_cannot_delete() {
        let mut app = App::new(true, true);
        app.focus = Some("au-coral".into());
        let before = app.rows.len();
        let _ = app.action(Action::Delete);
        assert!(matches!(app.dialog, Some(Dialog::Confirm { .. })));
        let (text, large) = paint(&mut app, 120, 32);
        assert!(text.contains("Enter Delete"));
        assert!(large.interactive);
        let (text, small) = paint(&mut app, 24, 8);
        assert!(text.contains("Q detach"));
        assert!(app.dialog.is_none());
        assert!(matches!(
            route_input(&mut app, &small, Event::Key(key(KeyCode::Enter))),
            Intent::Ignore
        ));
        assert_eq!(app.rows.len(), before);
        assert!(matches!(
            route_input(&mut app, &small, Event::Key(key(KeyCode::Char('q')))),
            Intent::Quit
        ));
    }

    #[test]
    fn only_a_tokened_preview_can_submit_import_confirmed() {
        let mut app = App::new(false, true);
        let import = Import {
            path: "/synthetic-only".into(),
            group: "lab".into(),
            setup: None,
        };
        let rows = json!([{"id":"demo-fresh","name":"Demo","group":"lab","socks_port":20000,"http_port":20001}]);
        assert!(app.completed(
            Work::Apply(Operation::Preview(import.clone())),
            Ok(Reply {
                ok: true,
                data: json!({"rows":rows.clone()})
            })
        ));
        assert!(app.dialog.is_none());
        assert!(app.completed(
            Work::Apply(Operation::Preview(import.clone())),
            Ok(Reply {
                ok: true,
                data: json!({"rows":rows,"token":89})
            })
        ));
        let Intent::Work(work) = app.submit() else {
            panic!("valid preview did not yield work")
        };
        let Request::ImportConfirmed { path, group, token } = work.request() else {
            panic!("preview bypass")
        };
        assert_eq!((path, group, token), (import.path, import.group, 89));
    }
    #[test]
    fn bulk_receipts_remain_distinct_per_instance_in_detail() {
        let mut app = App::new(true, true);
        let work = Work::Apply(Operation::Lifecycle(
            Lifecycle::Start,
            vec!["sg-orchid".into(), "jp-lantern".into(), "de-night".into()],
        ));
        let reply = Reply {
            ok: false,
            data: json!([
                {"id":"sg-orchid","ok":true,"data":{"process":"running"}},
                {"id":"jp-lantern","ok":false,"error":"port unavailable"},
                {"id":"jp-lantern","ok":false,"error":"duplicate reply"}
            ]),
        };
        assert!(app.completed(work, Ok(reply)));
        assert_eq!(app.last_control["sg-orchid"].text, "Start: acknowledged");
        assert_eq!(
            app.last_control["jp-lantern"].text,
            "Start: port unavailable"
        );
        assert_eq!(
            app.last_control["de-night"].text,
            "Start: result not confirmed"
        );
        app.focus = Some("jp-lantern".into());
        app.page = Page::Detail;
        let (screen, _) = paint(&mut app, 120, 32);
        assert!(
            screen.contains("Last action") && screen.contains("Start: port unavailable"),
            "{screen}"
        );
    }
    #[test]
    fn daemon_probe_results_are_distinct_from_unknown() {
        let mut rows=decode_rows(serde_json::json!([{"id":"alpha","name":"alpha","group":"lab","socks_port":20000,"http_port":20001,"process":"running","tunnel":"up","internet":"reachable","host_link":"up","exit_ip":"192.0.2.1","latency_ms":12.0},
        {"id":"beta","name":"beta","group":"lab","socks_port":20003,"http_port":20004,"process":"running","tunnel":"up","internet":"probe_failed"},
        {"id":"gamma","name":"gamma","group":"lab","socks_port":20006,"http_port":20007,"process":"running","tunnel":"up","internet":"unknown"}])).unwrap();
        assert_eq!(rows[0].status().0, "PROBE OK");
        assert_eq!(display_state(&rows[0].internet), "endpoint reachable");
        assert_eq!(rows[1].status().0, "PROBE FAIL");
        assert_eq!(display_state(&rows[1].internet), "probe failed");
        assert_eq!(rows[2].status().0, "TUNNEL UP");
        assert_eq!(display_state(&rows.pop().unwrap().internet), "unknown");
    }
    fn reply(data: Value) -> Result<Reply> {
        Ok(Reply { ok: true, data })
    }

    #[test]
    fn first_live_empty_catalog_opens_setup_once_and_skip_does_not_mutate() {
        let mut app = App::new(false, false);
        assert!(app.completed(Work::Refresh, Err(anyhow!("offline"))));
        assert_eq!(app.page, Page::Fleet);
        assert!(app.completed(Work::Refresh, reply(json!([]))));
        assert!(std::mem::take(&mut app.check_setup_status));
        assert_eq!(app.page, Page::Fleet);
        assert!(app.completed(Work::SetupStatus, reply(json!({"dismissed": false}))));
        assert_eq!(app.page, Page::Setup);
        let dismiss = intent_work(app.key(key(KeyCode::Esc)));
        assert!(matches!(dismiss.request(), Request::SetupDismiss));
        assert_eq!(app.page, Page::Fleet);
        assert!(app.rows.is_empty() && app.pending.is_none());
        app.completed(dismiss, reply(json!({"dismissed": true})));
        assert!(
            app.notice
                .as_ref()
                .unwrap()
                .text
                .contains("preference saved")
        );
        let _ = app.completed(Work::Refresh, reply(json!([])));
        assert_eq!(app.page, Page::Fleet);
        assert!(matches!(app.key(key(KeyCode::Char('w'))), Intent::Draw));
        assert_eq!(app.page, Page::Setup);

        let mut reopened = App::new(false, false);
        reopened.completed(Work::Refresh, reply(json!([])));
        reopened.completed(Work::SetupStatus, reply(json!({"dismissed": true})));
        assert_eq!(reopened.page, Page::Fleet);
        reopened.key(key(KeyCode::Char('w')));
        assert_eq!(reopened.page, Page::Setup);
    }

    fn intent_work(intent: Intent) -> Work {
        let Intent::Work(work) = intent else {
            panic!("expected a scoped daemon request");
        };
        work
    }

    #[test]
    fn wizard_binds_provider_and_token_then_starts_and_probes_one_exact_id() {
        let mut app = App::new(false, true);
        app.connection = Connection::Live;
        app.checked.insert("previously-checked".into());
        app.open_setup();
        app.key(key(KeyCode::Down)); // Mullvad
        assert!(matches!(app.key(key(KeyCode::Enter)), Intent::Draw));
        assert!(matches!(app.key(key(KeyCode::Enter)), Intent::Draw));
        app.fill("synthetic-only");
        let preview = intent_work(app.key(key(KeyCode::Enter)));
        assert!(matches!(
            preview.request(),
            Request::PreviewProviderImport {
                provider: ProviderLabel::Mullvad,
                ..
            }
        ));
        let rows = json!([
            {"id":"fresh-a","name":"A","group":"default","socks_port":20000,"http_port":20001,"process":"stopped","desired_running":false},
            {"id":"fresh-b","name":"B","group":"default","socks_port":20003,"http_port":20004,"process":"stopped","desired_running":false}
        ]);
        app.completed(preview, reply(json!({"token":123,"rows":rows.clone()})));
        assert!(app.rows.is_empty()); // preview hasn't imported or started a row
        let import = intent_work(app.key(key(KeyCode::Enter)));
        assert!(matches!(
            import.request(),
            Request::ImportProviderConfirmed {
                provider: ProviderLabel::Mullvad,
                token: 123,
                ..
            }
        ));
        app.completed(import, reply(rows));
        assert!(matches!(
            app.setup.as_ref().unwrap().step,
            SetupStep::Start { .. }
        ));
        app.key(key(KeyCode::Down));
        let start = intent_work(app.key(key(KeyCode::Enter)));
        assert!(matches!(start.request(), Request::Start(Selector::Id(id)) if id == "fresh-b"));
        let running = json!([{"id":"fresh-b","ok":true,"data":{"process":"running"}}]);
        app.completed(start, reply(running));
        let test = intent_work(app.key(key(KeyCode::Enter)));
        assert!(matches!(test.request(), Request::Test(Selector::Id(id)) if id == "fresh-b"));
        let reachable = json!({"process":"running","tunnel":"up","internet":"reachable","exit_ip":"192.0.2.12","latency_ms":10.0});
        for failure in [
            json!([{"id":"fresh-a","ok":true,"data":reachable.clone()}]),
            json!([{"id":"fresh-b","ok":true,"data":{"process":"running","tunnel":"up","internet":"unknown"}}]),
            json!([{"id":"fresh-b","ok":true,"data":{"process":"running","tunnel":"up","internet":"reachable","exit_ip":"garbage","latency_ms":10.0}}]),
            json!([{"id":"fresh-b","ok":true,"data":reachable.clone()}, {"id":"fresh-b","ok":true,"data":reachable.clone()}]),
        ] {
            app.completed(test.clone(), reply(failure));
            assert!(matches!(
                app.setup.as_ref().unwrap().step,
                SetupStep::Probe(_)
            ));
            assert!(app.dialog.is_none());
        }
        app.completed(
            test,
            reply(json!([{"id":"fresh-b","ok":true,"data":reachable}])),
        );
        assert!(matches!(
            app.setup.as_ref().unwrap().step,
            SetupStep::Ready { .. }
        ));
        app.key(key(KeyCode::Enter));
        assert!(matches!(&app.dialog, Some(Dialog::Endpoint(row)) if row.id == "fresh-b"));
        assert!(app.checked.contains("previously-checked"));
        // External Stop/removal invalidates the wizard's cached reachability.
        app.completed(Work::Refresh, reply(json!([])));
        assert!(matches!(
            app.setup.as_ref().unwrap().step,
            SetupStep::Probe(_)
        ));
        assert!(app.dialog.is_none());
    }

    #[test]
    fn skipped_wizard_drops_its_delayed_preview_without_opening_over_another_screen() {
        let mut app = App::new(false, true);
        app.connection = Connection::Live;
        app.open_setup();
        app.key(key(KeyCode::Enter));
        app.key(key(KeyCode::Enter));
        app.fill("synthetic-only");
        let preview = intent_work(app.key(key(KeyCode::Enter)));
        app.skip_setup();
        app.open_setup();
        let rows = json!([{"id":"fresh","name":"Fresh","group":"default","socks_port":20000,"http_port":20001}]);
        app.completed(preview, reply(json!({"token":55,"rows":rows})));
        assert!(app.dialog.is_none());
        assert!(matches!(
            app.setup.as_ref().unwrap().step,
            SetupStep::Provider
        ));
    }

    #[test]
    fn settings_switch_with_keyboard_and_mouse_without_exposing_upstream_data() {
        let mut app = App::new(false, false);
        app.connection = Connection::Live;
        app.key(key(KeyCode::Char('6')));
        app.key(key(KeyCode::Tab));
        app.completed(
            Work::Providers,
            reply(json!({
                "wireguard_labels":{"test":"mullvad"},
                "upstreams":[
                    {"id":"proxy-test", "group":"lab", "protocol":"socks5", "desired_running":false,
                     "host":"DO-NOT-SHOW-HOST", "credentialed":true, "password":"SECRET-CANARY"}
                ]
            })),
        );
        let (screen, hits) = paint(&mut app, 80, 24);
        assert!(screen.contains("SETTINGS") && screen.contains("WireGuard profiles"));
        assert!(screen.contains("proxy-test") && screen.contains("disabled (desired)"));
        assert!(!screen.contains("SECRET-CANARY") && !screen.contains("DO-NOT-SHOW-HOST"));
        let action = hits
            .items
            .iter()
            .find(|(_, tap)| matches!(tap, Tap::UpstreamRunning(true)))
            .unwrap()
            .0;
        let work = intent_work(app.mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: action.x,
                row: action.y,
                modifiers: KeyModifiers::NONE,
            },
            &hits,
        ));
        assert!(
            matches!(work.request(), Request::UpstreamSetRunning {id, running:true} if id=="proxy-test")
        );
        app.connection = Connection::Offline;
        assert!(matches!(app.key(key(KeyCode::Char('s'))), Intent::Draw));
        assert!(app.notice.as_ref().unwrap().text.contains("No change"));
        for (w, h) in [(80, 24), (120, 32), (160, 45)] {
            app.select_settings(SettingsTab::Health);
            let (screen, hits) = paint(&mut app, w, h);
            assert!(
                screen.contains("Health & Safety") && screen.contains("Manual Stop is durable")
            );
            assert!(
                hits.items
                    .iter()
                    .any(|(_, tap)| matches!(tap, Tap::SettingsTab(SettingsTab::Advanced)))
            );
        }
    }

    #[test]
    fn group_editor_defaults_block_and_rejects_invalid_schedule_or_changing_existing_ports() {
        let mut app = App::new(false, true);
        app.connection = Connection::Live;
        app.select_settings(SettingsTab::Groups);
        app.completed(Work::Groups, reply(json!([])));
        assert!(matches!(app.key(key(KeyCode::Char('n'))), Intent::Draw));
        let Some(Dialog::Form(form)) = app.dialog.as_mut() else {
            panic!("group form missing");
        };
        let defaults = parse_group_form(form).unwrap();
        assert_eq!(defaults.policy.mode, Mode::Manual);
        assert!(!defaults.policy.allow_failover);
        form.fields[4] = Field::new("Mode", "daily:25:00", 32);
        let (screen, hits) = paint(&mut app, 80, 24);
        assert!(screen.contains("Use daily:HH:MM"));
        assert!(!hits.items.iter().any(|(_, tap)| matches!(tap, Tap::Submit)));
        assert!(matches!(
            route_input(&mut app, &hits, Event::Key(key(KeyCode::Enter))),
            Intent::Ignore
        ));
        let Some(Dialog::Form(form)) = app.dialog.as_mut() else {
            panic!("form dismissed");
        };
        form.fields[4] = Field::new("Mode", "daily:08:15", 32);
        let work = intent_work(app.key(key(KeyCode::Enter)));
        assert!(
            matches!(work.request(), Request::GroupSet {policy,socks_port:22000,http_port:22001}
            if policy.mode==Mode::Scheduled {schedule:Schedule::Daily {minute:495}})
        );
        app.completed(
            Work::Groups,
            reply(json!([{
                "policy":defaults.policy, "socks_port":22000,"http_port":22001,
                "listener_active":true,"reason":"no_selection","next_rotation":null,"selected":null
            }])),
        );
        app.key(key(KeyCode::Char('e')));
        let Some(Dialog::Form(form)) = app.dialog.as_mut() else {
            panic!("edit form missing");
        };
        form.fields[2] = Field::new("SOCKS port", "22012", 5);
        assert!(parse_group_form(form).unwrap_err().contains("fixed"));
    }
}
