//! Explicit, tunnel-only HTTPS probe. Disabled unless the daemon operator
//! supplies a trusted endpoint returning a plain IP address. Never uses direct
//! Internet or host DNS fallback; curl is an optional Linux dependency.
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::timeout,
};

#[derive(Clone)]
pub struct Probe {
    executable: PathBuf,
    url: String,
    #[cfg(test)]
    test_ca: Option<PathBuf>,
}
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ProbeResult {
    pub exit_ip: IpAddr,
    // Time to first response byte through proxy; not WireGuard RTT.
    pub latency_ms: f64,
}
impl Probe {
    pub fn new(url: String) -> Result<Self> {
        // Explicitly choose a system curl rather than a PATH-shadowed executable.
        #[cfg(unix)]
        let executable = PathBuf::from("/usr/bin/curl");
        #[cfg(windows)]
        let executable = PathBuf::from(
            std::env::var_os("SystemRoot").context("Windows system path unavailable")?,
        )
        .join("System32")
        .join("curl.exe");
        Self::with_binary(&executable, url)
    }
    fn with_binary(executable: &Path, url: String) -> Result<Self> {
        let target = url
            .strip_prefix("https://")
            .context("probe endpoint requires HTTPS")?;
        let authority = target.split(['/', '?']).next().unwrap_or_default();
        ensure!(
            !authority.is_empty()
                && !authority.contains('@')
                && !url.contains('#')
                && url.len() <= 2048
                && !url.chars().any(char::is_control),
            "invalid probe endpoint"
        );
        let executable = executable
            .canonicalize()
            .context("system curl unavailable")?;
        ensure!(executable.is_file(), "system curl unavailable");
        Ok(Self {
            executable,
            url,
            #[cfg(test)]
            test_ca: None,
        })
    }
    #[cfg(all(test, unix))]
    pub(crate) fn with_test_ca(url: String, ca: PathBuf) -> Result<Self> {
        let mut probe = Self::new(url)?;
        probe.test_ca = Some(ca);
        Ok(probe)
    }
    fn args(&self, socks_port: u16) -> Result<Vec<String>> {
        if socks_port == 0 {
            bail!("invalid local proxy port");
        }
        #[allow(unused_mut)]
        let mut args = vec![
            // --disable must be the first option to ignore user curlrc.
            "--disable".into(),
            "--silent".into(),
            "--fail".into(),
            "--proxy".into(),
            format!("socks5h://127.0.0.1:{socks_port}"),
            "--noproxy".into(),
            "".into(),
            "--proto".into(),
            "=https".into(),
            "--connect-timeout".into(),
            "3".into(),
            "--max-time".into(),
            "8".into(),
            "--max-filesize".into(),
            "128".into(),
            "--write-out".into(),
            "\n%{http_code} %{time_starttransfer}\n".into(),
            "--url".into(),
            self.url.clone(),
        ];
        #[cfg(test)]
        if let Some(ca) = &self.test_ca {
            args.extend([
                "--cacert".into(),
                ca.to_str().context("test CA path UTF-8")?.into(),
            ]);
        }
        Ok(args)
    }
    pub async fn check(&self, socks_port: u16) -> Result<ProbeResult> {
        self.check_command(Command::new(&self.executable), socks_port)
            .await
    }
    // Authentication for the one-shot local test listener only. The token is
    // a random hex value, never the caller's upstream credential. Use stdin
    // to curl, not argv, environment, log output or a temporary file.
    pub(crate) async fn check_authenticated(
        &self,
        socks_port: u16,
        token: &str,
    ) -> Result<ProbeResult> {
        ensure!(
            token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid probe token"
        );
        let input = format!("proxy-user = \"probe:{token}\"\n");
        self.check_with_input(Command::new(&self.executable), socks_port, Some(input))
            .await
    }
    async fn check_command(&self, command: Command, socks_port: u16) -> Result<ProbeResult> {
        self.check_with_input(command, socks_port, None).await
    }
    async fn check_with_input(
        &self,
        mut command: Command,
        socks_port: u16,
        input: Option<String>,
    ) -> Result<ProbeResult> {
        command.args(self.args(socks_port)?);
        if input.is_some() {
            command.args(["--config", "-", "--socks5-basic"]);
        }
        command
            .env_clear()
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        let mut child = command.spawn().context("cannot start tunnel probe")?;
        timeout(Duration::from_secs(10), async {
            if let Some(input) = input {
                let mut stdin = child.stdin.take().context("missing probe stdin")?;
                stdin
                    .write_all(input.as_bytes())
                    .await
                    .context("probe authentication input failed")?;
                drop(stdin);
            }
            let mut bytes = Vec::new();
            child
                .stdout
                .take()
                .context("missing probe output")?
                .take(257)
                .read_to_end(&mut bytes)
                .await?;
            ensure!(bytes.len() <= 256, "probe response exceeds limit");
            ensure!(child.wait().await?.success(), "probe failed through proxy");
            parse(&bytes)
        })
        .await
        .context("probe timeout")?
    }
}
fn parse(data: &[u8]) -> Result<ProbeResult> {
    let text = std::str::from_utf8(data)
        .context("invalid probe response")?
        .trim();
    let (body, stats) = text.rsplit_once('\n').context("missing probe statistics")?;
    let mut parts = stats.split_ascii_whitespace();
    ensure!(parts.next() == Some("200"), "probe response not HTTP 200");
    let seconds: f64 = parts
        .next()
        .context("missing probe timing")?
        .parse()
        .context("invalid probe timing")?;
    ensure!(
        parts.next().is_none() && seconds.is_finite() && (0.0..=10.0).contains(&seconds),
        "invalid probe timing"
    );
    let exit_ip: IpAddr = body
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("probe response did not contain a single IP"))?;
    Ok(ProbeResult {
        exit_ip,
        latency_ms: seconds * 1000.0,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn parse_only_a_bounded_successful_ip() {
        assert_eq!(parse(b"192.0.2.1\n200 0.012\n").unwrap().latency_ms, 12.0);
        assert!(parse(b"2001:db8::1\n200 0.005\n").is_ok());
        for bad in [
            &b"192.0.2.1\n302 0.1"[..],
            b"body\n200 0.1",
            b"192.0.2.1\n200 NaN",
            b"192.0.2.1\n200 0.1 extra",
            b"192.0.2.1\n200 -1",
        ] {
            assert!(parse(bad).is_err());
        }
    }
    #[tokio::test]
    async fn uses_only_socks_hostname_resolution_and_suppresses_errors() {
        let shell = Path::new("/bin/sh");
        // A concurrent fork can inherit a freshly written fixture's writable
        // FD until exec, causing ETXTBSY. Run the same checks as inline shell
        // input instead of executing a newly created file. No network access.
        const SCRIPT: &str = r#"
[ "$1" = "--disable" ] || exit 41
found=no
no_proxy=no
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--proxy" ]; then shift; [ "$1" = "socks5h://127.0.0.1:20123" ] || exit 42; found=yes; fi
  if [ "$1" = "--noproxy" ]; then shift; [ -z "$1" ] || exit 43; no_proxy=yes; fi
  shift
done
[ "$found" = yes ] && [ "$no_proxy" = yes ] || exit 44
printf '192.0.2.7\n200 0.021\n'
printf 'SYNTHETIC STDERR CANARY\n' >&2
"#;
        assert!(Probe::with_binary(shell, "http://example.invalid".into()).is_err());
        assert!(Probe::with_binary(shell, "https://user@host.invalid".into()).is_err());
        let probe = Probe::with_binary(shell, "https://example.invalid/ip".into()).unwrap();
        let mut fixture = Command::new(&probe.executable);
        fixture.args(["-c", SCRIPT, "curl-fixture"]);
        assert_eq!(
            probe.check_command(fixture, 20123).await.unwrap().exit_ip,
            "192.0.2.7".parse::<IpAddr>().unwrap()
        );
    }
    #[tokio::test]
    async fn authenticated_probe_uses_stdin_token_and_never_falls_back() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let canary = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target = canary.local_addr().unwrap().port();
        let port = server.local_addr().unwrap().port();
        let token = "a".repeat(64);
        let expected = token.clone();
        let fixture = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut header = [0; 2];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 5);
            let mut methods = vec![0; header[1] as usize];
            stream.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&2));
            stream.write_all(&[5, 2]).await.unwrap();
            let mut head = [0; 2];
            stream.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 1);
            let mut username = vec![0; head[1] as usize];
            stream.read_exact(&mut username).await.unwrap();
            let len = stream.read_u8().await.unwrap();
            let mut password = vec![0; len as usize];
            stream.read_exact(&mut password).await.unwrap();
            assert_eq!(username, b"probe");
            assert_eq!(password, expected.as_bytes());
            stream.write_all(&[1, 1]).await.unwrap(); // refuse authentication
        });
        let probe = Probe::new(format!("https://127.0.0.1:{target}/ip")).unwrap();
        assert!(probe.check_authenticated(port, &token).await.is_err());
        timeout(Duration::from_secs(2), fixture)
            .await
            .unwrap()
            .unwrap();
        assert!(
            timeout(Duration::from_millis(200), canary.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn actual_curl_never_falls_back_after_loopback_proxy_refusal() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let proxy = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let canary = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let target = canary.local_addr().unwrap().port();
        let fixture = tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut greeting = [0u8; 2];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting[0], 5);
            let mut methods = vec![0; greeting[1] as usize];
            stream.read_exact(&mut methods).await.unwrap();
            stream.write_all(&[5, 255]).await.unwrap();
        });
        let probe = Probe::new(format!("https://127.0.0.1:{target}/ip")).unwrap();
        assert!(probe.check(proxy_port).await.is_err());
        timeout(Duration::from_secs(2), fixture)
            .await
            .unwrap()
            .unwrap();
        assert!(
            timeout(Duration::from_millis(300), canary.accept())
                .await
                .is_err()
        );
    }
}
