//! Foreground wgproxyrs 0.3.0 process and loopback-only health adapter.
//!
//! The operator supplies a trusted installed executable. Its version string
//! establishes CLI compatibility, not provenance. The child is never detached.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::timeout;

const PINNED_VERSION: &str = "wgproxyrs 0.3.0";
const METRICS_VERSION: &str = "wgproxyrs 0.3.0+trendproxy.metrics.1";
const VERSION_LIMIT: usize = 128;
const VERSION_TIMEOUT: Duration = Duration::from_secs(2);
const CONFIG_TIMEOUT: Duration = Duration::from_secs(5);
const READY_TIMEOUT: Duration = Duration::from_secs(5);
const READY_LIMIT: usize = 4 * 1024;
const HEALTH_TIMEOUT: Duration = Duration::from_secs(2);
const HEALTH_LIMIT: usize = 64 * 1024;
const HEADER_LIMIT: usize = 4 * 1024;

#[derive(Debug, Clone)]
pub struct Engine {
    executable: PathBuf,
    #[cfg(windows)]
    _executable_pin: std::sync::Arc<std::fs::File>,
}

/// Upstream's aggregate WireGuard handshake state, not Internet connectivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelStatus {
    Up,
    Down,
}

/// A successful HTTP response means the health listener answered. The body
/// provides handshake state only. Do not expose raw peer/endpoint strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traffic {
    pub kind: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub status: TunnelStatus,
    pub handshake_age_secs: Option<u64>,
    #[serde(default)]
    pub traffic: Option<Traffic>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineFlavor {
    Stock,
    Metrics,
}
impl EngineFlavor {
    pub fn version(self) -> &'static str {
        match self {
            Self::Stock => PINNED_VERSION,
            Self::Metrics => METRICS_VERSION,
        }
    }
}

impl Engine {
    pub fn new(executable: PathBuf) -> Result<Self> {
        let resolved = resolve_executable(executable)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let metadata = resolved
                .symlink_metadata()
                .context("cannot inspect engine leaf")?;
            ensure!(
                metadata.is_file()
                    && metadata.file_attributes()
                        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                        == 0,
                "wgproxyrs must be regular non-reparse executable"
            );
        }
        #[cfg(windows)]
        let executable_pin = {
            let absolute = std::path::absolute(&resolved)?;
            let parent = absolute.parent().context("engine parent unavailable")?;
            crate::platform_fs::trusted_directory(parent, false)
                .context("engine path is not trusted")?;
            // No write/delete sharing on this checked source handle. Keep it
            // pinned for all version/config/spawn calls, not only the first.
            std::sync::Arc::new(
                crate::platform_fs::open_source_file(&absolute)
                    .context("engine executable is mutable or unsafe")?,
            )
        };
        let executable = resolved
            .canonicalize()
            .context("cannot resolve the configured wgproxyrs executable")?;
        let metadata = executable
            .metadata()
            .context("cannot inspect the configured wgproxyrs executable")?;
        ensure!(metadata.is_file(), "wgproxyrs must be a regular file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode();
            ensure!(
                mode & 0o111 != 0 && mode & 0o6022 == 0,
                "wgproxyrs must be executable, non-setid and not writable by group or others"
            );
        }
        Ok(Self {
            executable,
            #[cfg(windows)]
            _executable_pin: executable_pin,
        })
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.executable);
        // The child needs argv, not application secrets or proxy environment
        // variables. Upstream can echo malformed config lines on stderr.
        command
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(target_os = "linux")]
        arm_parent_death(&mut command);
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            // Windows system libraries may require this OS path. No proxy env or secrets.
            command.env("SystemRoot", root);
        }
        command
    }

    pub async fn verify_version(&self) -> Result<EngineFlavor> {
        let mut child = self
            .command()
            .arg("--version")
            .stdout(Stdio::piped())
            .spawn()
            .context("could not run wgproxyrs --version")?;
        timeout(VERSION_TIMEOUT, async {
            let stdout = child.stdout.take().context("missing version pipe")?;
            let mut bytes = Vec::with_capacity(VERSION_LIMIT);
            stdout
                .take((VERSION_LIMIT + 1) as u64)
                .read_to_end(&mut bytes)
                .await
                .context("could not read wgproxyrs version")?;
            ensure!(
                bytes.len() <= VERSION_LIMIT,
                "engine version response exceeds bound"
            );
            let flavor = if bytes.trim_ascii() == PINNED_VERSION.as_bytes() {
                EngineFlavor::Stock
            } else if bytes.trim_ascii() == METRICS_VERSION.as_bytes() {
                EngineFlavor::Metrics
            } else {
                anyhow::bail!("incompatible engine; expected {PINNED_VERSION} or {METRICS_VERSION}")
            };
            let status = child
                .wait()
                .await
                .context("could not wait for wgproxyrs version")?;
            ensure!(status.success(), "wgproxyrs --version failed");
            Ok(flavor)
        })
        .await
        .context("wgproxyrs --version timed out")?
    }

    pub async fn check_config(&self, config: &Path) -> Result<()> {
        require_config_file(config).await?;
        self.verify_version().await?;
        let mut child = self
            .command()
            .arg("--config")
            .arg(config)
            .arg("--check")
            .spawn()
            .context("could not run wgproxyrs --check")?;
        let status = timeout(CONFIG_TIMEOUT, child.wait())
            .await
            .context("wgproxyrs --check timed out")?
            .context("could not wait for wgproxyrs --check")?;
        ensure!(
            status.success(),
            "wgproxyrs --check rejected the configuration ({status})"
        );
        Ok(())
    }

    async fn spawn_child(
        &self,
        config: &Path,
        socks: u16,
        http: u16,
        info: u16,
        stdout: Stdio,
    ) -> Result<(Child, EngineFlavor)> {
        ensure!(
            ![socks, http, info].contains(&0) && socks != http && socks != info && http != info,
            "SOCKS, HTTP and health ports must be distinct and nonzero"
        );
        require_config_file(config).await?;
        let flavor = self.verify_version().await?;
        let child = self
            .command()
            .arg("--config")
            .arg(config)
            .arg("--bind")
            .arg(loopback(socks).to_string())
            .arg("--http-bind")
            .arg(loopback(http).to_string())
            .arg("--info-bind")
            .arg(loopback(info).to_string())
            .stdout(stdout)
            .spawn()
            .context("could not start the foreground wgproxyrs engine")?;
        Ok((child, flavor))
    }

    #[cfg(all(test, unix))]
    async fn spawn(&self, config: &Path, socks: u16, http: u16, info: u16) -> Result<Child> {
        self.spawn_child(config, socks, http, info, Stdio::null())
            .await
            .map(|(child, _)| child)
    }

    /// Wait for the pinned child to confirm all three listeners are bound.
    /// A reply on the health port alone might be from a different process.
    /// Readiness is not evidence of a handshake or Internet connectivity.
    /// Transfer the exact handle before awaiting readiness. On cancellation
    /// or unconfirmed cleanup, the caller still owns that provisional child.
    pub async fn spawn_ready(
        &self,
        config: &Path,
        socks: u16,
        http: u16,
        info: u16,
        owned: &mut Option<Child>,
    ) -> Result<()> {
        ensure!(owned.is_none(), "engine ownership slot is occupied");
        let (child, flavor) = self
            .spawn_child(config, socks, http, info, Stdio::piped())
            .await?;
        let child = owned.insert(child);
        let ready = async {
            let pipe = child
                .stdout
                .take()
                .context("missing wgproxyrs readiness pipe")?;
            let mut stdout = BufReader::with_capacity(READY_LIMIT, pipe);
            let prefix = format!(
                "{} ready: socks5://{} http://{} info://{} ",
                flavor.version(),
                loopback(socks),
                loopback(http),
                loopback(info)
            );
            // The pinned engine emits the first stdout line only after these
            // binds. Discard the opaque suffix, which can contain peer IPs.
            timeout(READY_TIMEOUT, async {
                let mut line = Vec::with_capacity(READY_LIMIT + 1);
                (&mut stdout)
                    .take((READY_LIMIT + 1) as u64)
                    .read_until(b'\n', &mut line)
                    .await
                    .context("cannot read wgproxyrs readiness")?;
                ensure!(
                    line.len() <= READY_LIMIT
                        && line.ends_with(b"\n")
                        && line.starts_with(prefix.as_bytes()),
                    "wgproxyrs readiness line missing, invalid or too large"
                );
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("wgproxyrs readiness timed out")??;
            ensure!(
                child
                    .try_wait()
                    .context("cannot check wgproxyrs readiness")?
                    .is_none(),
                "wgproxyrs exited during readiness"
            );
            // Later status lines must not fill the pipe or fail with SIGPIPE.
            // The bounded copy ends at EOF and never persists engine output.
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await;
            });
            Ok(())
        }
        .await;
        if ready.is_err()
            && timeout(Duration::from_secs(1), child.kill())
                .await
                .is_ok_and(|reaped| reaped.is_ok())
        {
            *owned = None;
        }
        ready
    }

    pub async fn health(info: u16) -> Result<Health> {
        ensure!(info != 0, "health port must be nonzero");
        timeout(HEALTH_TIMEOUT, async {
            let mut stream = TcpStream::connect(loopback(info))
                .await
                .context("wgproxyrs health listener unavailable")?;
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .context("cannot request wgproxyrs health")?;
            let mut raw = Vec::with_capacity(1024);
            stream
                .take((HEALTH_LIMIT + 1) as u64)
                .read_to_end(&mut raw)
                .await
                .context("cannot read wgproxyrs health")?;
            parse_health_response(&raw)
        })
        .await
        .context("wgproxyrs health timed out")?
    }
}

fn resolve_executable(path: PathBuf) -> Result<PathBuf> {
    if path.file_name() != Some(path.as_os_str()) {
        return Ok(path);
    }
    let search = std::env::var_os("PATH")
        .context("PATH is unavailable; specify an absolute wgproxyrs path")?;
    // Treat empty and relative PATH entries as untrusted: never fall through
    // to executing a same-named file in an arbitrary working directory.
    std::env::split_paths(&search)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&path))
        .find(|candidate| candidate.is_file())
        .context("wgproxyrs not found on PATH; specify an absolute executable path")
}

fn loopback(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}

async fn require_config_file(path: &Path) -> Result<()> {
    // The registry owns the private directory and its permissions. Reject
    // special files and symlink leaves here as a second, independent check.
    ensure!(
        path.to_str().is_some(),
        "wgproxyrs needs a UTF-8 configuration path"
    );
    let metadata = timeout(CONFIG_TIMEOUT, tokio::fs::symlink_metadata(path))
        .await
        .context("configuration file inspection timed out")?
        .context("cannot inspect the configuration file")?;
    ensure!(
        metadata.is_file(),
        "wgproxyrs needs a regular configuration file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                == 0,
            "unsafe engine config reparse point"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn arm_parent_death(command: &mut Command) {
    // SAFETY: getpid has no preconditions. In the pre-exec callback use only
    // Linux syscalls/glibc wrappers without allocation or locks. Error stores
    // the raw OS error. Parent PID recheck closes the fork/prctl race.
    let expected = unsafe { libc::getpid() };
    let zero: libc::c_ulong = 0;
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                zero,
                zero,
                zero,
            ) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != expected {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
}

fn parse_health_response(raw: &[u8]) -> Result<Health> {
    ensure!(
        raw.len() <= HEALTH_LIMIT,
        "wgproxyrs health response too large"
    );
    let separator = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .filter(|&pos| pos <= HEADER_LIMIT)
        .context("invalid wgproxyrs health headers")?;
    let headers = std::str::from_utf8(&raw[..separator])
        .map_err(|_| anyhow::anyhow!("invalid wgproxyrs health headers"))?;
    let mut lines = headers.split("\r\n");
    ensure!(
        lines
            .next()
            .and_then(|line| line.strip_prefix("HTTP/1.1 "))
            .and_then(|line| line.split(' ').next())
            == Some("200"),
        "wgproxyrs health returned non-200 or invalid HTTP"
    );
    let mut length = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .context("invalid wgproxyrs health header")?;
        ensure!(
            !name.trim().eq_ignore_ascii_case("transfer-encoding"),
            "unexpected wgproxyrs health transfer encoding"
        );
        if name.trim().eq_ignore_ascii_case("content-length") {
            ensure!(
                length.is_none(),
                "duplicate wgproxyrs health content length"
            );
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| anyhow::anyhow!("invalid wgproxyrs health content length"))?,
            );
        }
    }
    let body = &raw[separator + 4..];
    ensure!(
        length == Some(body.len()),
        "wrong wgproxyrs health body length"
    );
    // Optional metrics never make otherwise valid handshake observations fail.
    // Parse health fields strictly and project only known opaque counter schema.
    #[derive(Deserialize)]
    struct WireHealth {
        status: TunnelStatus,
        handshake_age_secs: Option<u64>,
        traffic: Option<serde_json::Value>,
    }
    let wire: WireHealth = serde_json::from_slice(body)
        .map_err(|_| anyhow::anyhow!("invalid wgproxyrs health JSON"))?;
    let traffic = wire
        .traffic
        .and_then(|value| serde_json::from_value::<Traffic>(value).ok())
        .filter(|t| t.kind == "inner_ip");
    let health = Health {
        status: wire.status,
        handshake_age_secs: wire.handshake_age_secs,
        traffic,
    };
    ensure!(
        (health.status == TunnelStatus::Up) == health.handshake_age_secs.is_some(),
        "inconsistent wgproxyrs handshake state"
    );
    Ok(health)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    #[cfg(target_os = "linux")]
    use tokio::time::sleep;
    use tokio::time::timeout;

    fn fixture(script: &str) -> (TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let executable = temp.path().join("fake engine");
        let config = temp.path().join("profile with spaces '$literal'.conf");
        fs::write(&executable, script).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&config, "THIS_IS_A_SYNTHETIC_FIXTURE_NOT_A_KEY").unwrap();
        (temp, executable, config)
    }

    #[tokio::test]
    async fn version_gate_refuses_unknown_version_before_loading_config() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.1\\n'; exit; fi\n: > \"$0.called\"\n",
        );
        let engine = Engine::new(executable.clone()).unwrap();
        let error = engine.check_config(&config).await.unwrap_err();
        assert!(error.to_string().contains("0.3.0"));
        assert!(!executable.with_file_name("fake engine.called").exists());
    }

    #[tokio::test]
    async fn stalled_version_probe_times_out_without_starting_engine() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then exec /bin/sleep 60; fi\n: > \"$0.called\"\n",
        );
        let engine = Engine::new(executable.clone()).unwrap();
        let error = timeout(Duration::from_secs(4), engine.check_config(&config))
            .await
            .expect("outer timeout fired")
            .unwrap_err();
        assert!(error.to_string().contains("--version timed out"));
        assert!(!executable.with_file_name("fake engine.called").exists());
    }

    #[tokio::test]
    async fn config_check_preserves_arg_boundaries_and_suppresses_raw_errors() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\n[ \"$#\" = 3 ] && [ \"$1\" = --config ] && [ \"$3\" = --check ] && [ -f \"$2\" ] || exit 99\nprintf '%s' \"$2\" > \"$0.checked\"\nif [ -f \"$0.fail\" ]; then printf 'SYNTHETIC_CANARY\\n'; printf 'SYNTHETIC_CANARY\\n' >&2; exit 1; fi\n",
        );
        let engine = Engine::new(executable.clone()).unwrap();
        engine.check_config(&config).await.unwrap();
        assert_eq!(
            fs::read_to_string(executable.with_file_name("fake engine.checked")).unwrap(),
            config.to_str().unwrap()
        );
        fs::write(executable.with_file_name("fake engine.fail"), "").unwrap();
        let error = engine.check_config(&config).await.unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("--check"));
        assert!(!error.contains("SYNTHETIC_CANARY"));
        assert!(!error.contains(config.to_str().unwrap()));
    }

    #[tokio::test]
    async fn process_launch_uses_exact_loopback_argv() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\nprintf '%s\\n' \"$@\" > \"$0.argv\"\n",
        );
        let engine = Engine::new(executable.clone()).unwrap();
        let mut child = engine.spawn(&config, 31080, 31081, 31082).await.unwrap();
        assert!(
            timeout(Duration::from_secs(2), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        let argv = fs::read_to_string(executable.with_file_name("fake engine.argv")).unwrap();
        assert_eq!(
            argv.lines().collect::<Vec<_>>(),
            [
                "--config",
                config.to_str().unwrap(),
                "--bind",
                "127.0.0.1:31080",
                "--http-bind",
                "127.0.0.1:31081",
                "--info-bind",
                "127.0.0.1:31082",
            ]
        );
    }

    #[tokio::test]
    async fn readiness_rejects_wrong_listener_and_never_exposes_stdout() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\nprintf 'wgproxyrs 0.3.0 ready: socks5://%s http://%s info://127.0.0.1:9 SYNTHETIC_CANARY\\n' \"$4\" \"$6\"\nexec /bin/sleep 60\n",
        );
        let engine = Engine::new(executable).unwrap();
        let mut owned = None;
        let error = engine
            .spawn_ready(&config, 31080, 31081, 31082, &mut owned)
            .await
            .unwrap_err();
        assert!(owned.is_none(), "invalid-readiness child was not reaped");
        let message = format!("{error:#}");
        assert!(message.contains("readiness"));
        assert!(!message.contains("SYNTHETIC_CANARY"));
    }

    #[tokio::test]
    async fn readiness_rejects_exit_without_a_ready_line() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\nexit 0\n",
        );
        let engine = Engine::new(executable).unwrap();
        let mut owned = None;
        let error = engine
            .spawn_ready(&config, 31080, 31081, 31082, &mut owned)
            .await
            .unwrap_err();
        assert!(owned.is_none());
        assert!(error.to_string().contains("readiness"));
    }

    #[tokio::test]
    async fn readiness_rejects_oversized_line_even_when_prefix_matches() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\nprintf 'wgproxyrs 0.3.0 ready: socks5://%s http://%s info://%s %8192s' \"$4\" \"$6\" \"$8\" tail\nexec /bin/sleep 60\n",
        );
        let engine = Engine::new(executable).unwrap();
        let mut owned = None;
        let error = timeout(
            Duration::from_secs(3),
            engine.spawn_ready(&config, 31080, 31081, 31082, &mut owned),
        )
        .await
        .expect("oversized readiness read did not stop at the cap")
        .unwrap_err();
        assert!(error.to_string().contains("too large"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn stalled_readiness_times_out_and_reaps_child() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\nprintf '%s' \"$$\" > \"$0.pid\"\nexec /bin/sleep 60\n",
        );
        let pid_file = executable.with_file_name("fake engine.pid");
        let engine = Engine::new(executable).unwrap();
        let mut owned = None;
        let error = timeout(
            Duration::from_secs(8),
            engine.spawn_ready(&config, 31080, 31081, 31082, &mut owned),
        )
        .await
        .expect("outer timeout fired")
        .unwrap_err();
        assert!(error.to_string().contains("readiness timed out"));
        assert!(owned.is_none(), "timed-out child was not reaped");
        let pid = fs::read_to_string(pid_file)
            .unwrap()
            .parse::<u32>()
            .unwrap();
        assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
    }

    #[tokio::test]
    async fn cancelled_readiness_retains_the_exact_owned_child() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\nprintf '%s' \"$$\" > \"$0.pid\"\nexec /bin/sleep 60\n",
        );
        let pid_file = executable.with_file_name("fake engine.pid");
        let engine = Engine::new(executable).unwrap();
        let mut owned = None;
        {
            let ready = engine.spawn_ready(&config, 31080, 31081, 31082, &mut owned);
            tokio::pin!(ready);
            tokio::select! {
                result = &mut ready => panic!("fixture unexpectedly finished readiness: {result:?}"),
                launched = timeout(Duration::from_secs(3), async {
                    loop {
                        if fs::read_to_string(&pid_file).is_ok_and(|pid| !pid.is_empty()) {
                            break;
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                }) => launched.expect("fixture never started"),
            }
        } // cancel readiness while the synthetic engine is alive
        let pid = fs::read_to_string(pid_file)
            .unwrap()
            .parse::<u32>()
            .unwrap();
        assert_eq!(owned.as_ref().and_then(Child::id), Some(pid));
        let error = engine
            .spawn_ready(&config, 31080, 31081, 31082, &mut owned)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("ownership slot is occupied"));
        let mut child = owned.expect("the original child must remain owned");
        assert_eq!(child.id(), Some(pid));
        timeout(Duration::from_secs(3), child.kill())
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn readiness_accepts_matching_prefix_and_drains_stdout() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\nprintf 'wgproxyrs 0.3.0 ready: socks5://%s http://%s info://%s mtu=1280 peers=127.0.0.1:9 tunnel=down\\n' \"$4\" \"$6\" \"$8\"\ni=0\nwhile [ \"$i\" -lt 4096 ]; do printf '%512s\\n' event || exit 1; i=$((i+1)); done\n: > \"$0.drained\"\nexec /bin/sleep 60\n",
        );
        let marker = executable.with_file_name("fake engine.drained");
        let engine = Engine::new(executable).unwrap();
        let mut owned = None;
        engine
            .spawn_ready(&config, 31080, 31081, 31082, &mut owned)
            .await
            .unwrap();
        let mut child = owned.unwrap();
        timeout(Duration::from_secs(3), async {
            while !marker.exists() {
                assert!(child.try_wait().unwrap().is_none(), "pipe was closed");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("child stdout blocked after readiness");
        child.kill().await.unwrap();
    }

    #[tokio::test]
    async fn launch_refuses_zero_or_overlapping_ports() {
        let (_temp, executable, config) = fixture("#!/bin/sh\nprintf 'wgproxyrs 0.3.0\\n'\n");
        let engine = Engine::new(executable).unwrap();
        for (socks, http, info) in [
            (0, 2, 3),
            (1, 0, 3),
            (1, 2, 0),
            (1, 1, 3),
            (1, 2, 2),
            (1, 2, 1),
        ] {
            let error = engine.spawn(&config, socks, http, info).await.unwrap_err();
            assert!(error.to_string().contains("ports"));
        }
    }

    #[tokio::test]
    async fn engine_never_gets_a_symlink_or_non_file_config() {
        let (temp, executable, config) = fixture("#!/bin/sh\n: > \"$0.called\"\n");
        let symlink = temp.path().join("symlink.conf");
        std::os::unix::fs::symlink(&config, &symlink).unwrap();
        let engine = Engine::new(executable.clone()).unwrap();
        for path in [&symlink, temp.path()] {
            let error = engine.check_config(path).await.unwrap_err();
            assert!(error.to_string().contains("regular configuration file"));
        }
        assert!(!executable.with_file_name("fake engine.called").exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn drop_stops_foreground_child_when_runtime_is_alive() {
        let (_temp, executable, config) = fixture(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\nexec /bin/sleep 60\n",
        );
        let engine = Engine::new(executable).unwrap();
        let child = engine.spawn(&config, 31080, 31081, 31082).await.unwrap();
        let proc_dir = PathBuf::from(format!("/proc/{}", child.id().unwrap()));
        assert!(proc_dir.exists());
        drop(child);
        timeout(Duration::from_secs(2), async {
            while proc_dir.exists() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("child not cleaned up while Tokio runtime remained alive");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn engine_dies_if_supervisor_is_killed() {
        use std::os::unix::process::ExitStatusExt;

        const ROLE: &str = "TRENDPROXY_TEST_PDEATH_ROLE";
        const EXEC: &str = "TRENDPROXY_TEST_PDEATH_EXEC";
        const CONFIG: &str = "TRENDPROXY_TEST_PDEATH_CONFIG";
        const READY: &str = "TRENDPROXY_TEST_PDEATH_READY";
        let reexec = |role: &str, executable: &Path, config: &Path, ready: &Path| {
            let test_name = format!(
                "{}::engine_dies_if_supervisor_is_killed",
                module_path!().split_once("::").unwrap().1
            );
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .env_clear()
                .env(ROLE, role)
                .env(EXEC, executable)
                .env(CONFIG, config)
                .env(READY, ready)
                .args(["--exact", &test_name, "--nocapture"])
                .kill_on_drop(true);
            command.spawn().unwrap()
        };
        let env_path = |key| PathBuf::from(std::env::var_os(key).unwrap());
        match std::env::var(ROLE).as_deref() {
            Ok("manager") => {
                let engine = Engine::new(env_path(EXEC)).unwrap();
                let child = engine
                    .spawn(&env_path(CONFIG), 31080, 31081, 31082)
                    .await
                    .unwrap();
                fs::write(env_path(READY), format!("{}\n", child.id().unwrap())).unwrap();
                // The outer fixture sends SIGKILL, bypassing all destructors.
                std::future::pending::<()>().await;
            }
            Ok("subreaper") => {
                // SAFETY: alters reparenting only for this isolated test
                // subprocess, so it can reap the synthetic orphan below.
                let zero: libc::c_ulong = 0;
                let one: libc::c_ulong = 1;
                assert_eq!(
                    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, one, zero, zero, zero) },
                    0
                );
                let ready = env_path(READY);
                let mut manager = reexec("manager", &env_path(EXEC), &env_path(CONFIG), &ready);
                let pid: libc::pid_t = timeout(Duration::from_secs(3), async {
                    loop {
                        if let Some(pid) = fs::read_to_string(&ready)
                            .ok()
                            .and_then(|text| text.strip_suffix('\n')?.parse().ok())
                        {
                            break pid;
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("fixture manager did not start its engine");
                assert!(pid > 1);
                manager.kill().await.unwrap();
                assert_eq!(manager.wait().await.unwrap().signal(), Some(libc::SIGKILL));

                let stop = timeout(Duration::from_secs(1), async {
                    loop {
                        let mut status = 0;
                        // SAFETY: wait only for our adopted synthetic child.
                        match unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } {
                            0 => sleep(Duration::from_millis(10)).await,
                            done if done == pid => break status,
                            _ => panic!("failed to reap fixture engine"),
                        }
                    }
                })
                .await;
                if stop.is_err() {
                    // SAFETY: this PID is still our unreaped child. Clean up
                    // the failing fixture rather than leave it listening.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
                }
                let status = stop.expect("fixture engine survived manager SIGKILL");
                assert!(libc::WIFSIGNALED(status));
                assert_eq!(libc::WTERMSIG(status), libc::SIGKILL);
            }
            _ => {
                let (temp, executable, config) = fixture(
                    "#!/bin/sh\nif [ \"$1\" = --version ]; then printf 'wgproxyrs 0.3.0\\n'; exit; fi\nexec /bin/sleep 5\n",
                );
                let ready = temp.path().join("engine.pid");
                let mut child = reexec("subreaper", &executable, &config, &ready);
                assert!(
                    timeout(Duration::from_secs(6), child.wait())
                        .await
                        .unwrap()
                        .unwrap()
                        .success()
                );
            }
        }
    }

    fn response(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    async fn fetch_fixture(raw: Vec<u8>) -> Result<Health> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 1024 {
                request.push(socket.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
            for bytes in raw.chunks(47) {
                if socket.write_all(bytes).await.is_err() {
                    break;
                }
            }
        });
        let result = Engine::health(port).await;
        // Await the fixture so assertion failures in the task cannot pass the test.
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        result
    }

    #[tokio::test]
    async fn health_distinguishes_process_response_from_tunnel_handshake() {
        let down = fetch_fixture(response(
            r#"{"status":"down","handshake_age_secs":null,"endpoint":"redacted.test:1","per_peer":[]}"#,
        ))
        .await
        .unwrap();
        assert_eq!(down.status, TunnelStatus::Down);
        assert_eq!(down.handshake_age_secs, None);
        let up = fetch_fixture(response(
            r#"{"status":"up","handshake_age_secs":7,"endpoint":"redacted.test:1","per_peer":[{"endpoint":"redacted.test:1","status":"up","handshake_age_secs":7}]}"#,
        ))
        .await
        .unwrap();
        assert_eq!(up.status, TunnelStatus::Up);
        assert_eq!(up.handshake_age_secs, Some(7));
    }

    #[tokio::test]
    async fn health_fails_closed_on_non_success_malformed_ambiguous_or_oversized_reply() {
        let mut truncated = response(r#"{"status":"up","handshake_age_secs":4}"#);
        truncated.pop();
        for invalid in [
            b"HTTP/1.1 500 Error\r\nContent-Length: 33\r\n\r\n{\"status\":\"up\",\"handshake_age_secs\":4}".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nContent-Length: 8\r\n\r\n{\"a\": 1}".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 8\r\n\r\n{\"a\": 1}".to_vec(),
            response(r#"{"status":"up","handshake_age_secs":null}"#),
            response(r#"{"status":"up","status":"down","handshake_age_secs":4}"#),
            response(r#"{"status":"maybe","handshake_age_secs":4}"#),
            response("SYNTHETIC_CANARY"),
            response(&"X".repeat(100_000)),
            truncated,
        ] {
            let error = fetch_fixture(invalid).await.unwrap_err();
            assert!(!format!("{error:#}").contains("SYNTHETIC_CANARY"));
        }
    }
    #[test]
    fn optional_inner_ip_counters_preserve_stock_health() {
        let test = |body: &str| {
            let raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            parse_health_response(raw.as_bytes()).unwrap()
        };
        assert!(
            test(r#"{"status":"up","handshake_age_secs":2}"#)
                .traffic
                .is_none()
        );
        let measured = test(
            r#"{"status":"up","handshake_age_secs":2,"traffic":{"kind":"inner_ip","tx_bytes":123,"rx_bytes":456}}"#,
        );
        assert_eq!(measured.traffic.unwrap().rx_bytes, 456);
        assert!(test(r#"{"status":"up","handshake_age_secs":2,"traffic":{"kind":"wire","tx_bytes":1,"rx_bytes":2}}"#).traffic.is_none());
        assert!(test(r#"{"status":"down","handshake_age_secs":null,"traffic":{"kind":"inner_ip","tx_bytes":-1,"rx_bytes":2}}"#).traffic.is_none());
    }
}
