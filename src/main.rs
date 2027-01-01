mod daemon;
mod engine;
mod event_log;
mod group_policy;
#[cfg(windows)]
mod platform_fs;
mod probe;
mod process_pin;
mod registry;
mod relay;
mod tui;
#[cfg(windows)]
mod windows_runtime;

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand};
use daemon::{Request, Selector};
use engine::Engine;
use std::{path::PathBuf, process::ExitCode};

// Doctor is safe to share: emit only fixed diagnostic categories, never the
// configured path, SID, child output, or arbitrary anyhow error text.
fn engine_diagnostic(stage: &str, error: &anyhow::Error) -> serde_json::Value {
    let categories: Vec<&str> = error.chain().filter_map(|cause| {
        let message = cause.to_string();
        Some(match message.as_str() {
            "engine path is not trusted" => "ancestor_trust",
            "engine executable is mutable or unsafe" => "source_trust",
            "Windows path ancestor is not owned by a trusted principal" => "ancestor_owner",
            "Windows source file is not owned by a trusted principal" => "source_owner",
            "Windows path is mutable by an untrusted principal" => "untrusted_write_acl",
            "Windows object has no verifiable owner or DACL" => "missing_owner_or_acl",
            "Windows private state requires a fixed local NTFS volume" | "Windows private state requires NTFS with persistent ACLs" => "volume_not_supported",
            "Windows reparse paths are not supported" | "wgproxyrs must be regular non-reparse executable" => "reparse_or_type",
            "expected a regular singly-linked file or directory" => "link_or_type",
            "Windows path is not a safe local disk path" | "unsafe Windows path component" | "UNC and device paths are not supported" => "unsafe_path",
            "cannot inspect engine leaf" | "cannot inspect the configured wgproxyrs executable" => "inspect_executable",
            "cannot resolve the configured wgproxyrs executable" | "wgproxyrs not found on PATH; specify an absolute executable path" | "PATH is unavailable; specify an absolute wgproxyrs path" => "resolve_executable",
            "wgproxyrs must be executable, non-setid and not writable by group or others" => "unsafe_permissions",
            "could not run wgproxyrs --version" => "version_spawn",
            "could not read wgproxyrs version" | "missing version pipe" => "version_read",
            "could not wait for wgproxyrs version" => "version_wait",
            "engine version response exceeds bound" => "version_oversize",
            "incompatible engine; expected wgproxyrs 0.3.0 or wgproxyrs 0.3.0+trendproxy.metrics.1" => "version_mismatch",
            "wgproxyrs --version failed" => "version_nonzero",
            "wgproxyrs --version timed out" => "version_timeout",
            _ => return None,
        })
    }).collect();
    let os_error = error.chain().find_map(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
    });
    serde_json::json!({"stage":stage,"reason":categories.last().copied().unwrap_or("unclassified"),"categories":categories,"os_error":os_error})
}

#[derive(Parser)]
#[command(version, about = "Manage local WireGuard-backed proxy instances")]
struct Cli {
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    engine: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}
#[derive(Subcommand)]
enum Command {
    /// Foreground daemon, intended for a user service.
    Daemon {
        /// Optional HTTPS URL returning a plain IP, checked only through a live proxy.
        #[arg(long)]
        probe_url: Option<String>,
        /// Windows: launch in an independent console and verify local IPC.
        #[arg(long)]
        detach: bool,
    },
    /// Validate/import profiles into the private registry.
    Import {
        dir: PathBuf,
        #[arg(long, default_value = "default")]
        group: String,
        /// Require the exact previously previewed batch.
        #[arg(long)]
        token: Option<u64>,
    },
    /// Preview an import without copying or reserving profiles.
    PreviewImport {
        dir: PathBuf,
        #[arg(long, default_value = "default")]
        group: String,
    },
    /// Edit display metadata while preserving ID, ports and configuration.
    Edit {
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        country: Option<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Option<Vec<String>>,
    },
    /// Delete a stopped instance. Requires explicit confirmation.
    Delete {
        id: String,
        #[arg(long, required = true)]
        yes: bool,
    },
    /// Open the terminal dashboard; --demo is labeled synthetic and makes no requests.
    Tui {
        #[arg(long)]
        demo: bool,
    },
    List,
    /// Manage explicit provider labels and custom verified upstreams.
    Provider {
        #[command(subcommand)]
        command: ProviderCommand,
    },
    /// Manage stable group proxy endpoints and rotation.
    Group {
        #[command(subcommand)]
        command: GroupCommand,
    },
    Start(Target),
    Stop(Target),
    Restart(Target),
    Test(Target),
    Logs(Target),
    /// Inspect private daemon ownership/state without changing it.
    Status,
    /// Shut down the private daemon gracefully (preserves desired state).
    Shutdown,
    /// Report build/engine contract without starting a tunnel.
    Doctor,
}
#[derive(Clone, Copy, clap::ValueEnum)]
enum ProviderArg {
    Surfshark,
    Mullvad,
    Proton,
    Custom,
}
impl From<ProviderArg> for registry::providers::ProviderLabel {
    fn from(p: ProviderArg) -> Self {
        match p {
            ProviderArg::Surfshark => Self::Surfshark,
            ProviderArg::Mullvad => Self::Mullvad,
            ProviderArg::Proton => Self::Proton,
            ProviderArg::Custom => Self::Custom,
        }
    }
}
#[derive(Subcommand)]
enum ProviderCommand {
    List,
    /// Set or repair the display label on existing WireGuard IDs.
    Label {
        provider: ProviderArg,
        #[arg(required = true)]
        ids: Vec<String>,
    },
    Preview {
        provider: ProviderArg,
        dir: PathBuf,
        #[arg(long, default_value = "default")]
        group: String,
        /// Pin a WireGuard hostname endpoint to a verified IP; repeat for distinct hosts.
        #[arg(long, value_name = "HOST=IP")]
        endpoint_ip: Vec<String>,
    },
    Import {
        provider: ProviderArg,
        dir: PathBuf,
        #[arg(long, default_value = "default")]
        group: String,
        #[arg(long)]
        token: u64,
        /// Repeat the endpoint pins used in the preview; TrendProxy performs no DNS.
        #[arg(long, value_name = "HOST=IP")]
        endpoint_ip: Vec<String>,
    },
    /// Test through the configured HTTPS probe; only then save the private file.
    UpstreamImport {
        path: PathBuf,
    },
    UpstreamStart {
        id: String,
    },
    UpstreamStop {
        id: String,
    },
}
#[derive(Clone, Copy, clap::ValueEnum)]
enum GroupMode {
    Manual,
    Schedule,
    HealthyFailover,
}
#[derive(Subcommand)]
enum GroupCommand {
    List,
    /// Create/update stable localhost endpoints. Ports cannot change in place.
    Set {
        group: String,
        #[arg(long)]
        socks_port: u16,
        #[arg(long)]
        http_port: u16,
        #[arg(long)]
        preferred: Option<String>,
        #[arg(long, value_enum, default_value = "manual")]
        mode: GroupMode,
        #[arg(long, conflicts_with = "daily")]
        interval_secs: Option<u64>,
        #[arg(long, conflicts_with = "interval_secs")]
        daily: Option<String>,
        #[arg(long)]
        allow_failover: bool,
        #[arg(long)]
        paused: bool,
    },
    Rollback {
        group: String,
    },
    Remove {
        group: String,
        #[arg(long, required = true)]
        yes: bool,
    },
}
fn daily_minute(text: &str) -> Result<u16> {
    let (hour, minute) = text
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("daily time must be HH:MM"))?;
    if hour.len() != 2
        || minute.len() != 2
        || !hour
            .bytes()
            .chain(minute.bytes())
            .all(|b| b.is_ascii_digit())
    {
        bail!("daily time must be HH:MM")
    }
    let (hour, minute): (u16, u16) = (hour.parse()?, minute.parse()?);
    if hour >= 24 || minute >= 60 {
        bail!("invalid daily time")
    }
    Ok(hour * 60 + minute)
}
impl GroupCommand {
    fn request(self) -> Result<Request> {
        use crate::group_policy::{GroupPolicy, Mode, Schedule};
        Ok(match self {
            Self::List => Request::GroupList,
            Self::Rollback { group } => Request::GroupRollback { group },
            Self::Remove { group, yes } => {
                if !yes {
                    bail!("remove requires --yes")
                }
                Request::GroupRemove { group }
            }
            Self::Set {
                group,
                socks_port,
                http_port,
                preferred,
                mode,
                interval_secs,
                daily,
                allow_failover,
                paused,
            } => {
                let mode = match (mode, interval_secs, daily) {
                    (GroupMode::Manual, None, None) => Mode::Manual,
                    (GroupMode::HealthyFailover, None, None) => Mode::HealthyFailover,
                    (GroupMode::Schedule, Some(seconds), None) => Mode::Scheduled {
                        schedule: Schedule::Interval { seconds },
                    },
                    (GroupMode::Schedule, None, Some(time)) => Mode::Scheduled {
                        schedule: Schedule::Daily {
                            minute: daily_minute(&time)?,
                        },
                    },
                    _ => bail!(
                        "schedule requires exactly one interval or daily time; other modes do not accept a schedule"
                    ),
                };
                let policy = GroupPolicy {
                    group,
                    preferred,
                    mode,
                    allow_failover,
                    paused,
                };
                policy.validate()?;
                Request::GroupSet {
                    policy,
                    socks_port,
                    http_port,
                }
            }
        })
    }
}
#[derive(Args)]
#[group(required = true, multiple = false)]
struct Target {
    id: Option<String>,
    #[arg(long)]
    all: bool,
    #[arg(long)]
    group: Option<String>,
}
impl Target {
    fn selector(self) -> Result<Selector> {
        match (self.id, self.all, self.group) {
            (Some(id), false, None) => Ok(Selector::Id(id)),
            (None, true, None) => Ok(Selector::All),
            (None, false, Some(group)) => Ok(Selector::Group(group)),
            _ => bail!("select an instance ID, --all, or --group"),
        }
    }
}
fn default_engine() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join(if cfg!(windows) {
            "wgproxyrs.exe"
        } else {
            "wgproxyrs"
        });
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from(if cfg!(windows) {
        "wgproxyrs.exe"
    } else {
        "wgproxyrs"
    })
}
fn state_dir(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    #[cfg(windows)]
    if let Some(p) = std::env::var_os("LOCALAPPDATA") {
        return Ok(PathBuf::from(p).join("TrendProxy").join("state"));
    }
    #[cfg(unix)]
    {
        if let Some(p) = std::env::var_os("XDG_STATE_HOME") {
            return Ok(PathBuf::from(p).join("trendproxy"));
        }
        if let Some(p) = std::env::var_os("HOME") {
            return Ok(PathBuf::from(p).join(".local/state/trendproxy"));
        }
    }
    bail!("state directory unavailable; use --state-dir")
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("trendproxy: {e}");
            ExitCode::FAILURE
        }
    }
}
async fn run(cli: Cli) -> Result<bool> {
    let state = state_dir(cli.state_dir)?;
    let engine = cli.engine.unwrap_or_else(default_engine);
    let cmd = cli.command.unwrap_or(Command::Tui { demo: false });
    let req = match cmd {
        Command::Daemon { probe_url, detach } => {
            if detach {
                #[cfg(windows)]
                {
                    windows_runtime::detach_daemon(&state, &engine, probe_url.as_deref()).await?;
                    return Ok(true);
                }
                #[cfg(not(windows))]
                bail!("use a user systemd service for detached Linux daemon");
            }
            let probe = probe_url.map(probe::Probe::new).transpose()?;
            daemon::serve(&state, Engine::new(engine)?, probe).await?;
            return Ok(true);
        }
        Command::Doctor => {
            let engine_path_category = if engine.is_absolute() {
                "absolute"
            } else if engine.file_name() == Some(engine.as_os_str()) {
                "path_search"
            } else {
                "relative"
            };
            let (flavor, engine_error) = match Engine::new(engine) {
                Ok(engine) => match engine.verify_version().await {
                    Ok(flavor) => (Some(flavor), None),
                    Err(error) => (None, Some(engine_diagnostic("version_probe", &error))),
                },
                Err(error) => (None, Some(engine_diagnostic("path_validation", &error))),
            };
            let engine_compatible = flavor.is_some();
            println!(
                "{}",
                serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"os":std::env::consts::OS,"arch":std::env::consts::ARCH,"ipc_backend":if cfg!(windows){"owner_named_pipe"}else{"private_unix_socket"},"engine_required":"wgproxyrs 0.3.0","engine_compatible":engine_compatible,"engine_version":flavor.map(|f|f.version()),"engine_path_category":engine_path_category,"engine_error":engine_error,"localhost_tcp_bind":std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).is_ok(),"native_tunnel_verified":false})
            );
            return Ok(true);
        }
        Command::Import { dir, group, token } => {
            let path = std::path::absolute(dir)?;
            match token {
                Some(token) => Request::ImportConfirmed { path, group, token },
                None => Request::Import { path, group },
            }
        }
        Command::PreviewImport { dir, group } => Request::PreviewImport {
            path: std::path::absolute(dir)?,
            group,
        },
        Command::Edit {
            id,
            name,
            group,
            country,
            tags,
        } => Request::Edit {
            id,
            name,
            group,
            country,
            tags,
        },
        Command::Delete { id, yes } => {
            if !yes {
                bail!("delete requires --yes");
            }
            Request::Delete { id }
        }
        Command::Tui { demo } => {
            tui::run(state, demo).await?;
            return Ok(true);
        }
        Command::Status => Request::Ping,
        Command::Shutdown => Request::Shutdown,
        Command::List => Request::List,
        Command::Group { command } => command.request()?,
        Command::Provider { command } => match command {
            ProviderCommand::List => Request::ProviderList,
            ProviderCommand::Label { provider, ids } => Request::ProviderLabel {
                provider: provider.into(),
                ids,
            },
            ProviderCommand::Preview {
                provider,
                dir,
                group,
                endpoint_ip,
            } => Request::PreviewProviderImport {
                provider: provider.into(),
                path: std::path::absolute(dir)?,
                group,
                endpoint_ips: endpoint_ip,
            },
            ProviderCommand::Import {
                provider,
                dir,
                group,
                token,
                endpoint_ip,
            } => Request::ImportProviderConfirmed {
                provider: provider.into(),
                path: std::path::absolute(dir)?,
                group,
                token,
                endpoint_ips: endpoint_ip,
            },
            ProviderCommand::UpstreamImport { path } => Request::UpstreamImport {
                path: std::path::absolute(path)?,
            },
            ProviderCommand::UpstreamStart { id } => {
                Request::UpstreamSetRunning { id, running: true }
            }
            ProviderCommand::UpstreamStop { id } => {
                Request::UpstreamSetRunning { id, running: false }
            }
        },
        Command::Start(t) => Request::Start(t.selector()?),
        Command::Stop(t) => Request::Stop(t.selector()?),
        Command::Restart(t) => Request::Restart(t.selector()?),
        Command::Test(t) => Request::Test(t.selector()?),
        Command::Logs(t) => Request::Logs(t.selector()?),
    };
    let response = daemon::request(&state, req).await?;
    println!("{}", serde_json::to_string(&response)?);
    Ok(response.ok)
}
