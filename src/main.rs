mod daemon;
mod engine;
mod event_log;
#[cfg(windows)]
mod platform_fs;
mod probe;
mod registry;
mod tui;
#[cfg(windows)]
mod windows_runtime;

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand};
use daemon::{Request, Selector};
use engine::Engine;
use std::{path::PathBuf, process::ExitCode};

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
            let flavor = match Engine::new(engine) {
                Ok(engine) => engine.verify_version().await.ok(),
                Err(_) => None,
            };
            let engine_compatible = flavor.is_some();
            println!(
                "{}",
                serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"os":std::env::consts::OS,"arch":std::env::consts::ARCH,"ipc_backend":if cfg!(windows){"owner_named_pipe"}else{"private_unix_socket"},"engine_required":"wgproxyrs 0.3.0","engine_compatible":engine_compatible,"engine_version":flavor.map(|f|f.version()),"localhost_tcp_bind":std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).is_ok(),"native_tunnel_verified":false})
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
