//! Explicit first-run steps; receipts are scoped to one wizard session and instance.
use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SetupImport {
    pub(super) session: u64,
    pub(super) provider: ProviderLabel,
}
pub(super) const PROVIDER_OPTIONS: [(ProviderLabel, &str); 4] = [
    (ProviderLabel::Surfshark, "Surfshark"),
    (ProviderLabel::Mullvad, "Mullvad"),
    (ProviderLabel::Proton, "Proton VPN"),
    (ProviderLabel::Custom, "Custom WireGuard"),
];

pub(super) struct Setup {
    pub(super) session: u64,
    pub(super) provider: usize,
    pub(super) step: SetupStep,
}
pub(super) enum SetupStep {
    Provider,
    Import,
    Start {
        rows: Vec<Instance>,
        selected: usize,
    },
    Probe(Box<Instance>),
    Ready {
        row: Box<Instance>,
        checked_at: Instant,
    },
}
impl Setup {
    fn import(&self) -> SetupImport {
        SetupImport {
            session: self.session,
            provider: PROVIDER_OPTIONS[self.provider].0,
        }
    }
}

fn setup_receipt<'a>(reply: &'a Reply, id: &str) -> Option<&'a Value> {
    if !reply.ok {
        return None;
    }
    let [entry] = reply.data.as_array()?.as_slice() else {
        return None;
    };
    if entry.get("id")?.as_str() == Some(id) && entry.get("ok")?.as_bool() == Some(true) {
        entry.get("data")
    } else {
        None
    }
}
fn setup_probe_verified(data: &Value) -> bool {
    data.get("process").and_then(Value::as_str) == Some("running")
        && data.get("tunnel").and_then(Value::as_str) == Some("up")
        && data.get("internet").and_then(Value::as_str) == Some("reachable")
        && data
            .get("exit_ip")
            .and_then(Value::as_str)
            .is_some_and(|ip| ip.parse::<IpAddr>().is_ok())
        && data
            .get("latency_ms")
            .and_then(Value::as_f64)
            .is_some_and(|ms| ms.is_finite() && ms >= 0.0)
}

impl App {
    pub(super) fn open_setup(&mut self) -> Intent {
        self.setup_counter = self.setup_counter.wrapping_add(1);
        self.setup = Some(Setup {
            session: self.setup_counter,
            provider: 0,
            step: SetupStep::Provider,
        });
        self.page = Page::Setup;
        self.dialog = None;
        self.notice = None;
        Intent::Draw
    }

    pub(super) fn setup_current(&self, session: u64) -> bool {
        self.page == Page::Setup && self.setup.as_ref().is_some_and(|s| s.session == session)
    }

    pub(super) fn skip_setup(&mut self) -> Intent {
        self.setup = None;
        self.dialog = None;
        self.page = Page::Fleet;
        if self.demo {
            self.notice(
                Tone::Muted,
                "Setup closed. W reopens it; no completed action is undone.",
            );
            Intent::Draw
        } else if self.connection == Connection::Live && !self.setup_dismiss_running {
            self.notice(Tone::Accent, "Setup closed. Saving your setup preference…");
            Intent::Work(Work::SetupDismiss)
        } else {
            self.notice(Tone::Muted, "Setup closed for this session. W reopens it.");
            Intent::Draw
        }
    }

    pub(super) fn import_form(&mut self, setup: Option<SetupImport>) -> Intent {
        if self.may_control() {
            self.dialog = Some(Dialog::Form(Form {
                kind: FormKind::Import(setup),
                fields: vec![
                    Field::new("Directory", "", 1024),
                    Field::new("Group", "default", 64),
                ],
                focus: 0,
            }));
        }
        Intent::Draw
    }

    pub(super) fn setup_move(&mut self, step: isize) {
        if let Some(setup) = &mut self.setup {
            match &mut setup.step {
                SetupStep::Provider => {
                    setup.provider = setup
                        .provider
                        .saturating_add_signed(step)
                        .min(PROVIDER_OPTIONS.len() - 1);
                }
                SetupStep::Start { rows, selected } => {
                    *selected = selected
                        .saturating_add_signed(step)
                        .min(rows.len().saturating_sub(1));
                }
                _ => {}
            }
        }
    }

    pub(super) fn setup_next(&mut self) -> Intent {
        let Some(setup) = self.setup.as_mut() else {
            return Intent::Ignore;
        };
        let session = setup.session;
        let work = match &mut setup.step {
            SetupStep::Provider => {
                setup.step = SetupStep::Import;
                self.notice = None;
                return Intent::Draw;
            }
            SetupStep::Import => {
                let import = setup.import();
                return self.import_form(Some(import));
            }
            SetupStep::Start { rows, selected } => {
                let Some(row) = rows.get(*selected) else {
                    return Intent::Ignore;
                };
                Operation::SetupLifecycle {
                    verb: Lifecycle::Start,
                    session,
                    id: row.id.clone(),
                }
            }
            SetupStep::Probe(row) => Operation::SetupLifecycle {
                verb: Lifecycle::Test,
                session,
                id: row.id.clone(),
            },
            SetupStep::Ready { row, checked_at } => {
                if !self.demo && self.connection != Connection::Live {
                    self.notice(
                        Tone::Warn,
                        "Daemon offline. Reconnect and test before using an endpoint.",
                    );
                    return Intent::Draw;
                }
                if checked_at.elapsed() > crate::group_policy::MAX_HEALTH_AGE {
                    setup.step = SetupStep::Probe(row.clone());
                    self.notice(
                        Tone::Warn,
                        "Probe evidence expired. Test again before using this endpoint.",
                    );
                    return Intent::Draw;
                }
                self.dialog = Some(Dialog::Endpoint(row.clone()));
                return Intent::Draw;
            }
        };
        if self.may_control() {
            Intent::Work(Work::Apply(work))
        } else {
            Intent::Draw
        }
    }

    pub(super) fn setup_finished(
        &mut self,
        verb: Lifecycle,
        id: &str,
        session: u64,
        reply: &Reply,
    ) {
        if !self.setup_current(session) {
            return;
        }
        let Some(setup) = &mut self.setup else {
            return;
        };
        let proof = setup_receipt(reply, id);
        match (&setup.step, verb) {
            (SetupStep::Start { rows, selected }, Lifecycle::Start) => {
                let Some(row) = rows.get(*selected).filter(|r| r.id == id) else {
                    return;
                };
                if proof.and_then(|p| p.get("process")).and_then(Value::as_str) == Some("running") {
                    setup.step = SetupStep::Probe(Box::new(row.clone()));
                    self.notice(
                        Tone::Accent,
                        "Process running. Test the configured HTTPS probe through this proxy.",
                    );
                } else {
                    self.notice(
                        Tone::Warn,
                        "Start was not confirmed. Review status before retrying.",
                    );
                }
            }
            (SetupStep::Probe(row), Lifecycle::Test) if row.id == id => {
                if self.demo {
                    self.notice(
                        Tone::Muted,
                        "Demo only: no actual probe. No endpoint was verified.",
                    );
                } else if proof.is_some_and(setup_probe_verified) {
                    setup.step = SetupStep::Ready {
                        row: row.clone(),
                        checked_at: Instant::now(),
                    };
                    self.notice(Tone::Good, "Configured HTTPS probe reached through this proxy. Not a general Internet guarantee.");
                } else {
                    self.notice(Tone::Warn, "Proxy reachability not verified. Check daemon probe settings and try again.");
                }
            }
            _ => {}
        }
    }
}
pub(super) fn setup_page(f: &mut Frame, area: Rect, app: &App, theme: Theme, hits: &mut Hits) {
    let Some(setup) = &app.setup else {
        return;
    };
    let block = Block::new()
        .borders(Borders::TOP)
        .style(theme.panel())
        .border_style(theme.tint(Tone::Accent))
        .title(Span::styled("  FIRST-RUN SETUP  ", theme.title()));
    let inside = pad(block.inner(area), 1, 0);
    f.render_widget(block, area);
    let body = area_part(inside, 0, 0, inside.width, inside.height.saturating_sub(1));
    let buttons = area_part(inside, 0, inside.height.saturating_sub(1), inside.width, 1);
    let provider = PROVIDER_OPTIONS[setup.provider].1;
    let (heading, subtitle, next) = match &setup.step {
        SetupStep::Provider => (
            "1 / 5  Choose a provider".to_owned(),
            "Export a standard WireGuard .conf; no provider login needed.",
            "Enter Next",
        ),
        SetupStep::Import => (
            format!("2 / 5  Preview profiles · {provider}"),
            "Validate a .conf directory. Nothing is saved until confirmed.",
            "Enter Preview",
        ),
        SetupStep::Start { .. } => (
            "3 / 5  Start one instance".to_owned(),
            "Import was saved. Only the selected instance will start.",
            "Enter Start",
        ),
        SetupStep::Probe(_) => (
            "4 / 5  Test proxy".to_owned(),
            "Test the daemon's HTTPS probe through the selected proxy.",
            "Enter Test",
        ),
        SetupStep::Ready { .. } => (
            "5 / 5  Copy local endpoint".to_owned(),
            "Last HTTPS probe succeeded. This is not a general reachability guarantee.",
            "Enter Show",
        ),
    };
    line(f, body, 0, Line::from(label(heading, theme.title())));
    line(
        f,
        body,
        1,
        Line::from(label(subtitle, theme.tint(Tone::Muted))),
    );
    let after = 3;
    match &setup.step {
        SetupStep::Provider => {
            let slots = body.height.saturating_sub(after).max(1) as usize;
            let start = setup.provider.saturating_add(1).saturating_sub(slots);
            for (i, (_, name)) in PROVIDER_OPTIONS.iter().enumerate().skip(start).take(slots) {
                let active = i == setup.provider;
                let rect = area_part(body, 0, after + (i - start) as u16, body.width, 1);
                f.render_widget(
                    Paragraph::new(format!("{} {name}", if active { ">" } else { " " }))
                        .style(if active { theme.focus() } else { theme.panel() }),
                    rect,
                );
                hits.put(rect, Tap::SetupProvider(i));
            }
            hits.scroll = body;
        }
        SetupStep::Import => {
            line(
                f,
                body,
                3,
                Line::from(label(
                    "Put only profiles you want to import in the directory.",
                    theme.tint(Tone::Normal),
                )),
            );
            line(
                f,
                body,
                4,
                Line::from(label(
                    "Keys are copied into daemon-private state, never shown here.",
                    theme.tint(Tone::Muted),
                )),
            );
        }
        SetupStep::Start { rows, selected } => {
            let slots = body.height.saturating_sub(after).max(1) as usize;
            let start = selected.saturating_add(1).saturating_sub(slots);
            for (i, row) in rows.iter().enumerate().skip(start).take(slots) {
                let active = i == *selected;
                let rect = area_part(body, 0, after + (i - start) as u16, body.width, 1);
                f.render_widget(
                    Paragraph::new(format!(
                        "{} {} [{}]",
                        if active { ">" } else { " " },
                        row.name,
                        row.id
                    ))
                    .style(if active { theme.focus() } else { theme.panel() }),
                    rect,
                );
                hits.put(rect, Tap::SetupProfile(i));
            }
            hits.scroll = body;
        }
        SetupStep::Probe(row) => {
            line(
                f,
                body,
                3,
                kv("Instance", row.name.clone(), theme, Tone::Normal),
            );
            line(
                f,
                body,
                4,
                Line::from(label(
                    "A running process or handshake alone does not pass this step.",
                    theme.tint(Tone::Muted),
                )),
            );
            if app.demo {
                line(
                    f,
                    body,
                    5,
                    Line::from(label(
                        "Demo never sends a probe or verifies an endpoint.",
                        theme.tint(Tone::Warn),
                    )),
                );
            }
        }
        SetupStep::Ready { row, .. } => {
            line(f, body, 3, kv("SOCKS5", row.socks(), theme, Tone::Normal));
            line(
                f,
                body,
                4,
                kv("HTTP CONNECT", row.http(), theme, Tone::Normal),
            );
            line(
                f,
                body,
                5,
                Line::from(label(
                    "Use terminal selection to copy. No clipboard escape is sent.",
                    theme.tint(Tone::Muted),
                )),
            );
        }
    }
    let mut actions = Vec::with_capacity(2);
    if matches!(setup.step, SetupStep::Provider)
        || app.pending.is_none() && (app.demo || app.connection == Connection::Live)
    {
        actions.push((next, Tap::SetupNext, true));
    }
    actions.push((
        if matches!(setup.step, SetupStep::Ready { .. }) {
            "Esc Finish"
        } else {
            "Esc Skip"
        },
        Tap::SetupSkip,
        false,
    ));
    bar(f, buttons, &actions, theme, hits);
}
