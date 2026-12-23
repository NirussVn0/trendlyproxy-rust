//! Fixed-upstream TCP proxy sessions for loopback listeners.
//!
//! Only the supplied upstream socket address is ever dialed. A CONNECT
//! destination is serialized into the upstream handshake, including names
//! that must be resolved by the proxy. No direct or retry path exists.
use anyhow::{Context, Result, bail, ensure};
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{self, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::watch,
    time::{Instant, timeout, timeout_at},
};

const MAX_HEADER_BYTES: usize = 8192;
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const REPLY_TIMEOUT: Duration = Duration::from_secs(1);
const PROXY_BUFFER_BYTES: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Socks5,
    HttpConnect,
}

/// In-memory credentials only. Intentionally not Debug or serializable.
/// RFC 1929 and HTTP Basic provide no transport encryption for credentials.
#[derive(Clone)]
pub struct ProxyAuth {
    username: Arc<str>,
    password: Arc<str>,
}

impl ProxyAuth {
    pub fn new(username: String, password: String) -> Result<Self> {
        let valid = |s: &str| (1..=255).contains(&s.len()) && !s.chars().any(char::is_control);
        ensure!(
            valid(&username) && valid(&password) && !username.contains(':'),
            "invalid upstream proxy credentials"
        );
        Ok(Self {
            username: username.into(),
            password: password.into(),
        })
    }
}

#[derive(Clone)]
pub struct Upstream {
    protocol: Protocol,
    addr: SocketAddr,
    auth: Option<ProxyAuth>,
    live_guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl Upstream {
    /// The caller may pin a managed engine's process identity. The guard
    /// must be a fast, nonblocking check; never use an unpinned PID alone.
    /// A failed check blocks this route, it does not try another upstream.
    pub fn with_live_guard(mut self, guard: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        self.live_guard = Some(guard);
        self
    }

    fn ensure_live(&self) -> Result<()> {
        ensure!(
            self.live_guard.as_ref().is_none_or(|alive| alive()),
            "upstream proxy process unavailable"
        );
        Ok(())
    }

    /// The operator/config layer supplies a numeric endpoint. This layer
    /// never resolves either the upstream endpoint or client destination.
    pub fn new(protocol: Protocol, addr: SocketAddr, auth: Option<ProxyAuth>) -> Result<Self> {
        let ip = addr.ip().to_canonical();
        ensure!(
            addr.port() != 0
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast()),
            "invalid upstream proxy address"
        );
        Ok(Self {
            protocol,
            addr,
            auth,
            live_guard: None,
        })
    }
}

pub struct Lease {
    pub upstream: Upstream,
    /// Set to true permanently or drop the last sender to invalidate this
    /// generation, e.g. on Stop. Keep valid leases on ordinary rotation to
    /// let established sessions drain without switching their upstream.
    pub revoked: watch::Receiver<bool>,
}

enum Host {
    Ip(IpAddr),
    Name(String),
}

impl Host {
    fn name(raw: &[u8]) -> Result<Self> {
        let name = std::str::from_utf8(raw).map_err(|_| anyhow::anyhow!("invalid hostname"))?;
        let labels = name.strip_suffix('.').unwrap_or(name);
        ensure!(
            labels.len() <= 253
                && labels.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                }),
            "invalid hostname"
        );
        Ok(Self::Name(name.to_owned()))
    }

    fn authority(&self, port: u16) -> String {
        match self {
            Self::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
            Self::Ip(IpAddr::V4(ip)) => format!("{ip}:{port}"),
            Self::Name(name) => format!("{name}:{port}"),
        }
    }
}

struct Target {
    host: Host,
    port: u16,
}

impl Target {
    fn from_authority(authority: &str) -> Result<Self> {
        let (host, port) = authority.rsplit_once(':').context("missing CONNECT port")?;
        ensure!(
            !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()),
            "invalid CONNECT port"
        );
        let port: u16 = port.parse().context("invalid CONNECT port")?;
        ensure!(port != 0, "invalid CONNECT port");
        let host = if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            Host::Ip(IpAddr::V6(v6.parse().context("invalid CONNECT IPv6")?))
        } else if let Ok(v4) = host.parse::<Ipv4Addr>() {
            Host::Ip(IpAddr::V4(v4))
        } else {
            Host::name(host.as_bytes())?
        };
        Ok(Self { host, port })
    }

    fn socks_request(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(262);
        bytes.extend_from_slice(&[5, 1, 0]);
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => {
                bytes.push(1);
                bytes.extend_from_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                bytes.push(4);
                bytes.extend_from_slice(&ip.octets());
            }
            Host::Name(host) => {
                bytes.extend_from_slice(&[3, host.len() as u8]);
                bytes.extend_from_slice(host.as_bytes());
            }
        }
        bytes.extend_from_slice(&self.port.to_be_bytes());
        bytes
    }
}

async fn revoked(watch: &mut watch::Receiver<bool>) {
    loop {
        if *watch.borrow_and_update() {
            return;
        }
        if watch.changed().await.is_err() {
            return;
        }
    }
}

type Buffered = BufReader<TcpStream>;

/// Relay a single admitted loopback stream, with one immutable proxy lease.
/// The owning listener must bound concurrently admitted sessions. Dropping
/// this future closes both sockets. CONNECT only: no BIND, UDP or HTTP forward.
/// Established streams are never migrated/replayed and are not timed out for
/// being idle; EOF half-closes the peer, and lease revocation closes both.
pub async fn serve_session<F, Fut>(client: TcpStream, ingress: Protocol, select: F) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Option<Lease>>,
{
    serve(client, ingress, None, select).await
}

type LocalCredentials<'a> = (&'a [u8], &'a [u8]);

/// Ephemeral SOCKS5 listener for an operator-controlled probe. Authorization
/// is required before selection or dialing the unsaved upstream. The caller
/// generates a fresh unpredictable credential for each one-shot probe and
/// passes it only to the local probe process, not its argv/env/logs. Like
/// RFC 1929 generally, this is not encrypted; privileged or same-account
/// observers are outside the local credential boundary.
pub async fn serve_probe_session<F, Fut>(
    client: TcpStream,
    expected_username: &str,
    expected_password: &str,
    select: F,
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Option<Lease>>,
{
    let valid = |s: &str| (1..=255).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
    ensure!(
        valid(expected_username) && !expected_username.contains(':') && valid(expected_password),
        "invalid local probe credential"
    );
    serve(
        client,
        Protocol::Socks5,
        Some((expected_username.as_bytes(), expected_password.as_bytes())),
        select,
    )
    .await
}

async fn serve<F, Fut>(
    client: TcpStream,
    ingress: Protocol,
    probe_auth: Option<LocalCredentials<'_>>,
    select: F,
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Option<Lease>>,
{
    let local = client
        .local_addr()
        .context("could not inspect relay socket")?;
    let peer = client.peer_addr().context("could not inspect relay peer")?;
    ensure!(
        local.ip().to_canonical().is_loopback() && peer.ip().to_canonical().is_loopback(),
        "relay ingress is loopback-only"
    );
    let mut client = BufReader::with_capacity(PROXY_BUFFER_BYTES, client);
    let target = timeout(CLIENT_HANDSHAKE_TIMEOUT, async {
        match ingress {
            Protocol::Socks5 => socks_client(&mut client, probe_auth).await,
            Protocol::HttpConnect => http_client(&mut client).await,
        }
    })
    .await
    .context("local proxy handshake timed out")??;

    // Selection and all upstream handshake I/O share one deadline.
    let deadline = Instant::now() + UPSTREAM_HANDSHAKE_TIMEOUT;
    let Lease {
        upstream,
        revoked: mut watch,
    } = match timeout_at(deadline, select()).await {
        Ok(Some(lease)) => lease,
        Ok(None) => {
            reject(&mut client, ingress, Status::Unavailable).await;
            bail!("no eligible upstream proxy");
        }
        Err(_) => {
            reject(&mut client, ingress, Status::TimedOut).await;
            bail!("upstream proxy selection timed out");
        }
    };

    if upstream.addr.port() == local.port()
        && upstream.addr.ip().to_canonical() == local.ip().to_canonical()
    {
        reject(&mut client, ingress, Status::Unavailable).await;
        bail!("upstream equals relay ingress");
    }

    let mut remote = tokio::select! {
        biased;
        () = revoked(&mut watch) => {
            reject(&mut client, ingress, Status::Unavailable).await;
            bail!("upstream lease revoked");
        }
        result = timeout_at(deadline, dial_upstream(&upstream, &target)) => {
            match result {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) => {
                    reject(&mut client, ingress, Status::BadGateway).await;
                    bail!("upstream proxy connection failed");
                }
                Err(_) => {
                    reject(&mut client, ingress, Status::TimedOut).await;
                    bail!("upstream proxy handshake timed out");
                }
            }
        }
    };

    // Confirm again after the upstream handshake, before telling the
    // client that CONNECT succeeded or forwarding buffered client bytes.
    if upstream.ensure_live().is_err() {
        reject(&mut client, ingress, Status::BadGateway).await;
        bail!("upstream proxy connection failed");
    }

    tokio::select! {
        biased;
        () = revoked(&mut watch) => bail!("upstream lease revoked"),
        sent = timeout(REPLY_TIMEOUT, reply(&mut client, ingress, Status::Connected)) => {
            sent.context("local proxy reply timed out")?
                .context("local proxy reply failed")?;
        }
    }

    tokio::select! {
        biased;
        () = revoked(&mut watch) => Ok(()),
        relayed = io::copy_bidirectional(&mut client, &mut remote) => {
            relayed.map(|_| ()).context("proxy stream I/O failed")
        }
    }
}

#[derive(Clone, Copy)]
enum Status {
    Connected,
    Unavailable,
    BadGateway,
    TimedOut,
}

async fn reply(stream: &mut Buffered, proto: Protocol, status: Status) -> io::Result<()> {
    match proto {
        Protocol::Socks5 => {
            let status = if matches!(status, Status::Connected) {
                0
            } else {
                1
            };
            socks_reply(stream, status).await
        }
        Protocol::HttpConnect => {
            let reply = match status {
                Status::Connected => &b"HTTP/1.1 200 Connection Established\r\n\r\n"[..],
                Status::Unavailable => b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                Status::BadGateway => b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                Status::TimedOut => b"HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            };
            stream.write_all(reply).await
        }
    }
}

async fn reject(client: &mut Buffered, ingress: Protocol, status: Status) {
    let _ = timeout(REPLY_TIMEOUT, reply(client, ingress, status)).await;
}

async fn socks_reply(stream: &mut Buffered, code: u8) -> io::Result<()> {
    // BND.ADDR and BND.PORT aren't exposed from the upstream proxy.
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

async fn socks_client(
    stream: &mut Buffered,
    probe_auth: Option<LocalCredentials<'_>>,
) -> Result<Target> {
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    ensure!(greeting[0] == 5, "unsupported SOCKS version");
    let mut methods = [0; 255];
    let methods = &mut methods[..greeting[1] as usize];
    stream.read_exact(methods).await?;
    let method = if probe_auth.is_some() { 2 } else { 0 };
    if !methods.contains(&method) {
        stream.write_all(&[5, 255]).await?;
        bail!("unsupported local SOCKS authentication method");
    }
    stream.write_all(&[5, method]).await?;
    if let Some(expected) = probe_auth {
        authenticate_probe(stream, expected).await?;
    }
    let mut request = [0; 4];
    stream.read_exact(&mut request).await?;
    let code = match request {
        [5, 1, 0, 1 | 3 | 4] => 0,
        [5, 1, 0, _] => 8, // Unsupported address type.
        [5, _, 0, _] => 7, // CONNECT is the only supported command.
        _ => 1,
    };
    if code != 0 {
        socks_reply(stream, code).await?;
        bail!("invalid or unsupported SOCKS request");
    }
    let result = async {
        let host = match request[3] {
            1 => {
                let mut ip = [0; 4];
                stream.read_exact(&mut ip).await?;
                Host::Ip(IpAddr::V4(ip.into()))
            }
            4 => {
                let mut ip = [0; 16];
                stream.read_exact(&mut ip).await?;
                Host::Ip(IpAddr::V6(ip.into()))
            }
            3 => {
                let len = stream.read_u8().await? as usize;
                let mut name = [0; 255];
                stream.read_exact(&mut name[..len]).await?;
                Host::name(&name[..len])?
            }
            _ => bail!("unsupported SOCKS address type"),
        };
        let port = stream.read_u16().await?;
        ensure!(port != 0, "invalid SOCKS destination port");
        Ok(Target { host, port })
    }
    .await;
    if result.is_err() {
        let _ = socks_reply(stream, 1).await;
    }
    result
}

// Fixed-size RFC 1929 fields, checked before the request can reach select.
async fn authenticate_probe(stream: &mut Buffered, expected: LocalCredentials<'_>) -> Result<()> {
    let version = stream.read_u8().await?;
    let username_len = stream.read_u8().await?;
    let mut username = [0u8; 255];
    stream
        .read_exact(&mut username[..usize::from(username_len)])
        .await?;
    let password_len = stream.read_u8().await?;
    let mut password = [0u8; 255];
    stream
        .read_exact(&mut password[..usize::from(password_len)])
        .await?;
    // Accumulate both comparisons without short-circuiting. This avoids the
    // byte-by-byte early mismatch behavior of an ordinary string comparison.
    let mismatch = credential_difference(expected.0, &username, username_len)
        | credential_difference(expected.1, &password, password_len)
        | usize::from(version ^ 1);
    let accepted = mismatch == 0;
    stream.write_all(&[1, u8::from(!accepted)]).await?;
    ensure!(accepted, "local probe authentication rejected");
    Ok(())
}

fn credential_difference(expected: &[u8], actual: &[u8; 255], actual_len: u8) -> usize {
    // The expected token was already length-checked. Evaluate every padded
    // byte and length; no early equality exits. This is best-effort timing
    // hardening, not a compiler-level cryptographic timing guarantee.
    let mut padded = [0u8; 255];
    padded[..expected.len()].copy_from_slice(expected);
    let mut difference = expected.len() ^ usize::from(actual_len);
    for (&wanted, &got) in padded.iter().zip(actual) {
        difference |= usize::from(wanted ^ got);
    }
    std::hint::black_box(difference)
}

async fn http_client(stream: &mut Buffered) -> Result<Target> {
    const BAD_REQUEST: &[u8] =
        b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    const CONNECT_ONLY: &[u8] =
        b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

    fn parse_http_request(head: &[u8]) -> std::result::Result<Target, &'static [u8]> {
        let mut lines = http_lines(head);
        let request =
            std::str::from_utf8(lines.next().ok_or(BAD_REQUEST)?).map_err(|_| BAD_REQUEST)?;
        let mut fields = request.split(' ');
        let method = fields.next().ok_or(BAD_REQUEST)?;
        let authority = fields.next().ok_or(BAD_REQUEST)?;
        let version = fields.next().ok_or(BAD_REQUEST)?;
        if !matches!(version, "HTTP/1.1" | "HTTP/1.0") || fields.next().is_some() {
            return Err(BAD_REQUEST);
        }
        if method != "CONNECT" {
            return Err(CONNECT_ONLY);
        }
        // Do not forward any client headers. The request-line authority is
        // the only destination. Refuse CONNECT requests with body framing.
        for line in lines {
            let (name, value) = split_header(line).ok_or(BAD_REQUEST)?;
            if name.eq_ignore_ascii_case(b"transfer-encoding")
                || (name.eq_ignore_ascii_case(b"content-length") && value.trim_ascii() != b"0")
            {
                return Err(BAD_REQUEST);
            }
        }
        Target::from_authority(authority).map_err(|_| BAD_REQUEST)
    }

    let parsed = match read_http_head(stream).await {
        Ok(head) => parse_http_request(&head),
        Err(_) => Err(BAD_REQUEST),
    };
    match parsed {
        Ok(target) => Ok(target),
        Err(response) => {
            stream.write_all(response).await?;
            if response == CONNECT_ONLY {
                bail!("local HTTP endpoint accepts only CONNECT");
            }
            bail!("invalid HTTP CONNECT request");
        }
    }
}

/// BufReader retains bytes already received after CRLFCRLF, so neither
/// early client payload nor a server greeting is lost when switching to relay.
async fn read_http_head(stream: &mut Buffered) -> Result<Vec<u8>> {
    let mut bounded = stream.take(MAX_HEADER_BYTES as u64);
    let mut bytes = Vec::with_capacity(512);
    loop {
        let start = bytes.len();
        let read = bounded.read_until(b'\n', &mut bytes).await?;
        ensure!(
            read >= 2 && bytes[start..].ends_with(b"\r\n"),
            "invalid or oversized HTTP headers"
        );
        if read == 2 {
            ensure!(start != 0, "empty HTTP headers");
            return Ok(bytes);
        }
    }
}

fn http_lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.strip_suffix(b"\r\n\r\n")
        .unwrap_or_default()
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

fn header_octet(byte: u8) -> bool {
    byte == b'\t' || (byte >= b' ' && byte != 127)
}

fn split_header(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let separator = line.iter().position(|x| *x == b':')?;
    let name = &line[..separator];
    let value = &line[separator + 1..];
    (!name.is_empty()
        && name
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&c))
        && value.iter().copied().all(header_octet))
    .then_some((name, value))
}

async fn dial_upstream(upstream: &Upstream, target: &Target) -> Result<Buffered> {
    // The sole dial in this module. In particular, Target is not ToSocketAddrs.
    // A managed engine might die during connect and an unrelated listener
    // take its port; recheck the pinned identity before sending any bytes.
    upstream.ensure_live()?;
    let stream = TcpStream::connect(upstream.addr).await?;
    upstream.ensure_live()?;
    let mut stream = BufReader::with_capacity(PROXY_BUFFER_BYTES, stream);
    match upstream.protocol {
        Protocol::Socks5 => socks_upstream(&mut stream, target, upstream.auth.as_ref()).await?,
        Protocol::HttpConnect => http_upstream(&mut stream, target, upstream.auth.as_ref()).await?,
    }
    Ok(stream)
}

async fn socks_upstream(
    stream: &mut Buffered,
    target: &Target,
    auth: Option<&ProxyAuth>,
) -> Result<()> {
    // Never offer no-auth when credentials were configured. A server must
    // not silently downgrade before a successful test can be recorded.
    let method = if auth.is_some() { 2 } else { 0 };
    stream.write_all(&[5, 1, method]).await?;
    let mut selected = [0; 2];
    stream.read_exact(&mut selected).await?;
    ensure!(
        selected == [5, method],
        "upstream SOCKS authentication unavailable"
    );
    if let Some(auth) = auth {
        let mut credentials = Vec::with_capacity(3 + auth.username.len() + auth.password.len());
        credentials.extend_from_slice(&[1, auth.username.len() as u8]);
        credentials.extend_from_slice(auth.username.as_bytes());
        credentials.push(auth.password.len() as u8);
        credentials.extend_from_slice(auth.password.as_bytes());
        stream.write_all(&credentials).await?;
        stream.read_exact(&mut selected).await?;
        ensure!(selected == [1, 0], "upstream SOCKS authentication rejected");
    }
    stream.write_all(&target.socks_request()).await?;
    let mut response = [0; 4];
    stream.read_exact(&mut response).await?;
    ensure!(
        response[..3] == [5, 0, 0],
        "upstream SOCKS CONNECT rejected"
    );
    // Check the entire bind address response before exposing success. It is
    // neither resolved nor forwarded to the client.
    let len = match response[3] {
        1 => 4,
        4 => 16,
        3 => {
            let n = stream.read_u8().await? as usize;
            ensure!(n != 0, "invalid upstream SOCKS address");
            n
        }
        _ => bail!("invalid upstream SOCKS address type"),
    };
    let mut ignored = [0; 257];
    stream.read_exact(&mut ignored[..len + 2]).await?;
    Ok(())
}

async fn http_upstream(
    stream: &mut Buffered,
    target: &Target,
    auth: Option<&ProxyAuth>,
) -> Result<()> {
    let authority = target.host.authority(target.port);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = auth {
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&basic(auth));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;

    let head = read_http_head(stream).await?;
    let mut lines = http_lines(&head);
    let status = lines.next().context("missing upstream HTTP status")?;
    let mut parts = status.splitn(3, |&b| b == b' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    ensure!(
        matches!(version, b"HTTP/1.1" | b"HTTP/1.0")
            && matches!(code, [b'2', b'0'..=b'9', b'0'..=b'9'])
            && parts
                .next()
                .is_none_or(|reason| reason.iter().copied().all(header_octet))
            && lines.all(|line| split_header(line).is_some()),
        "upstream HTTP CONNECT rejected"
    );
    // A successful CONNECT starts the tunnel immediately after the header,
    // independent of any upstream Content-Length or Transfer-Encoding.
    Ok(())
}

fn basic(auth: &ProxyAuth) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::with_capacity(auth.username.len() + auth.password.len() + 1);
    bytes.extend_from_slice(auth.username.as_bytes());
    bytes.push(b':');
    bytes.extend_from_slice(auth.password.as_bytes());
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        encoded.push(ALPHABET[(a >> 2) as usize] as char);
        encoded.push(ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        encoded.push(if chunk.len() > 1 {
            ALPHABET[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            ALPHABET[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::ready, net::Ipv4Addr, time::Duration};
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        task::JoinHandle,
        time::timeout,
    };

    async fn listener() -> TcpListener {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
    }

    async fn session<F>(ingress: Protocol, select: F) -> (TcpStream, JoinHandle<Result<()>>)
    where
        F: FnOnce() -> Option<Lease> + Send + 'static,
    {
        let front = listener().await;
        let client = TcpStream::connect(front.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = front.accept().await.unwrap();
        let worker = tokio::spawn(serve_session(server, ingress, || ready(select())));
        (client, worker)
    }

    fn lease(
        proxy: &TcpListener,
        protocol: Protocol,
        auth: Option<ProxyAuth>,
    ) -> (watch::Sender<bool>, Lease) {
        let (tx, revoked) = watch::channel(false);
        let upstream = Upstream::new(protocol, proxy.local_addr().unwrap(), auth).unwrap();
        (tx, Lease { upstream, revoked })
    }

    async fn bytes<const N: usize>(reader: &mut (impl AsyncReadExt + Unpin)) -> [u8; N] {
        let mut data = [0; N];
        timeout(Duration::from_secs(2), reader.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        data
    }

    async fn header(reader: &mut (impl AsyncBufReadExt + Unpin)) -> String {
        let mut data = String::new();
        timeout(Duration::from_secs(2), async {
            loop {
                assert_ne!(reader.read_line(&mut data).await.unwrap(), 0);
                if data.ends_with("\r\n\r\n") {
                    return data;
                }
                assert!(data.len() < 4096);
            }
        })
        .await
        .unwrap()
    }

    // Only oversized ingress has this transport-level exception. Closing
    // without consuming pending receive bytes can reset TCP (RFC 9293
    // section 3.6.1), losing some or all of the attempted 400. Require any
    // received bytes to match the exact refusal, and termination within the
    // deadline. The real relay fixture separately proves pre-selection
    // rejection and no destination connection.
    async fn oversized_refusal(reader: &mut (impl AsyncReadExt + Unpin)) -> io::Result<()> {
        const REFUSAL: &[u8] =
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        timeout(Duration::from_secs(2), async {
            let mut offset = 0;
            let mut chunk = [0; 64];
            loop {
                match reader.read(&mut chunk).await {
                    Ok(0) => return Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset => return Ok(()),
                    Err(err) => return Err(err),
                    Ok(n) => {
                        if !REFUSAL[offset..].starts_with(&chunk[..n]) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected bytes in oversized rejection",
                            ));
                        }
                        offset += n;
                    }
                }
            }
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    struct ReadError(io::ErrorKind);
    impl tokio::io::AsyncRead for ReadError {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(self.0.into()))
        }
    }

    #[tokio::test]
    async fn oversized_refusal_accepts_transport_reset_or_eof() {
        // Deterministically simulate the CI symptom and verify the narrow
        // exception does not accept successful or conflicting responses.
        let response =
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        for prefix in [&response[..0], &response[..12], &response[..]] {
            oversized_refusal(&mut prefix.chain(ReadError(io::ErrorKind::ConnectionReset)))
                .await
                .unwrap();
            let mut reader = prefix;
            oversized_refusal(&mut reader).await.unwrap();
        }
        for wrong in [
            b"HTTP/1.1 200 OK\r\n\r\n".as_slice(),
            b"HTTP/1.1 405",
            b"HTTP/1.1 400 Other",
        ] {
            assert_eq!(
                oversized_refusal(&mut wrong.chain(ReadError(io::ErrorKind::ConnectionReset)))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        let extra = [response.as_slice(), b"X"].concat();
        assert_eq!(
            oversized_refusal(&mut extra.as_slice())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            oversized_refusal(&mut ReadError(io::ErrorKind::BrokenPipe))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    async fn socks_greet(stream: &mut TcpStream) {
        stream.write_all(&[5, 1, 0]).await.unwrap();
        assert_eq!(bytes::<2>(stream).await, [5, 0]);
    }

    async fn finished(task: JoinHandle<Result<()>>) -> Result<()> {
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
    }

    #[test]
    fn rejects_malformed_upstream_and_auth_without_leaking_bytes() {
        for addr in ["0.0.0.0:7", "[::]:5", "224.0.0.1:9", "127.0.0.1:0"] {
            assert!(Upstream::new(Protocol::HttpConnect, addr.parse().unwrap(), None).is_err());
        }
        for (user, password) in [("bad:user", "secret"), ("test", ""), ("test", "secret\r\n")] {
            let err = ProxyAuth::new(user.into(), password.into()).err().unwrap();
            assert!(!err.to_string().contains("secret"));
        }
        assert!(ProxyAuth::new("x".repeat(256), "p".into()).is_err());
    }

    #[tokio::test]
    async fn socks_to_http_preserves_domain_early_bytes_and_half_close() {
        let proxy = listener().await;
        let creds = ProxyAuth::new("u".into(), "p".into()).unwrap();
        let (_lifetime, leased) = lease(&proxy, Protocol::HttpConnect, Some(creds));
        let mock = tokio::spawn(async move {
            let (up, _) = proxy.accept().await.unwrap();
            let mut up = BufReader::new(up);
            let h = header(&mut up).await;
            assert_eq!(
                h,
                concat!(
                    "CONNECT Test.Name.invalid.:443 HTTP/1.1\r\n",
                    "Host: Test.Name.invalid.:443\r\n",
                    "Proxy-Authorization: Basic dTpw\r\n\r\n"
                )
            );
            up.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nearly")
                .await
                .unwrap();
            assert_eq!(&bytes::<4>(&mut up).await, b"ping");
            // Client EOF must half-close the proxy-facing write direction,
            // without swallowing the reply issued after that EOF.
            assert_eq!(up.read(&mut [0]).await.unwrap(), 0);
            up.write_all(b"pong").await.unwrap();
            up.shutdown().await.unwrap();
        });
        let (mut client, worker) = session(Protocol::Socks5, || Some(leased)).await;
        socks_greet(&mut client).await;
        let host = b"Test.Name.invalid.";
        let request = [
            &[5, 1, 0, 3, host.len() as u8][..],
            host,
            &443u16.to_be_bytes(),
            b"ping",
        ]
        .concat();
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(
            bytes::<10>(&mut client).await,
            [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&bytes::<9>(&mut client).await, b"earlypong");
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        timeout(Duration::from_secs(2), mock)
            .await
            .unwrap()
            .unwrap();
        finished(worker).await.unwrap();
    }

    #[tokio::test]
    async fn http_to_authenticated_socks_preserves_ipv6_and_no_client_headers() {
        let proxy = listener().await;
        let creds = ProxyAuth::new("user".into(), "pass".into()).unwrap();
        let (_lifetime, leased) = lease(&proxy, Protocol::Socks5, Some(creds));
        let mock = tokio::spawn(async move {
            let (mut up, _) = proxy.accept().await.unwrap();
            assert_eq!(bytes::<3>(&mut up).await, [5, 1, 2]);
            up.write_all(&[5, 2]).await.unwrap();
            assert_eq!(&bytes::<11>(&mut up).await, b"\x01\x04user\x04pass");
            up.write_all(&[1, 0]).await.unwrap();
            let request = bytes::<22>(&mut up).await;
            assert_eq!(&request[..4], &[5, 1, 0, 4]);
            assert_eq!(
                &request[4..20],
                &"2001:db8::42"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
            );
            assert_eq!(&request[20..], &443u16.to_be_bytes());
            up.write_all(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00marker")
                .await
                .unwrap();
            assert_eq!(&bytes::<6>(&mut up).await, b"opaque");
        });
        let (client, worker) = session(Protocol::HttpConnect, || Some(leased)).await;
        let mut client = BufReader::new(client);
        client
            .write_all(
                concat!(
                    "CONNECT [2001:db8::42]:443 HTTP/1.1\r\n",
                    "Host: [2001:db8::42]:443\r\n",
                    "Proxy-Authorization: Basic not-for-upstream\r\n\r\nopaque"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        assert_eq!(
            header(&mut client).await,
            "HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        assert_eq!(&bytes::<6>(&mut client).await, b"marker");
        client.shutdown().await.unwrap();
        timeout(Duration::from_secs(2), mock)
            .await
            .unwrap()
            .unwrap();
        finished(worker).await.unwrap();
    }

    #[tokio::test]
    async fn no_member_or_upstream_rejection_never_dials_target_canary() {
        let canary = listener().await;
        let dest = canary.local_addr().unwrap();
        let request = format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n");
        let (client, worker) = session(Protocol::HttpConnect, || None).await;
        let mut client = BufReader::new(client);
        client.write_all(request.as_bytes()).await.unwrap();
        assert!(header(&mut client).await.starts_with("HTTP/1.1 503 "));
        assert!(finished(worker).await.is_err());

        let proxy = listener().await;
        let (_lifetime, leased) = lease(&proxy, Protocol::HttpConnect, None);
        let mock = tokio::spawn(async move {
            let (up, _) = proxy.accept().await.unwrap();
            let mut up = BufReader::new(up);
            assert!(header(&mut up).await.contains(&format!("CONNECT {dest} ")));
            up.write_all(
                b"HTTP/1.1 407 SECRET_CANARY\r\nProxy-Authenticate: Basic SECRET_CANARY\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let (client, worker) = session(Protocol::HttpConnect, || Some(leased)).await;
        let mut client = BufReader::new(client);
        client.write_all(request.as_bytes()).await.unwrap();
        let reply = header(&mut client).await;
        assert!(reply.starts_with("HTTP/1.1 502 "));
        assert!(!reply.contains("SECRET_CANARY"));
        assert!(
            !finished(worker)
                .await
                .unwrap_err()
                .to_string()
                .contains("SECRET_CANARY")
        );
        timeout(Duration::from_secs(2), mock)
            .await
            .unwrap()
            .unwrap();
        assert!(
            timeout(Duration::from_millis(100), canary.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn socks4_and_udp_are_not_accepted_or_selected() {
        let (mut client, worker) = session(Protocol::Socks5, || panic!("must not select")).await;
        socks_greet(&mut client).await;
        client
            .write_all(&[5, 3, 0, 1, 127, 0, 0, 1, 0, 53])
            .await
            .unwrap();
        let data = bytes::<10>(&mut client).await;
        assert_eq!(data[..2], [5, 7]);
        assert!(finished(worker).await.is_err());

        let (mut client, worker) = session(Protocol::Socks5, || panic!("must not select")).await;
        client.write_all(&[4, 1]).await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(finished(worker).await.is_err());
    }

    #[tokio::test]
    async fn malformed_http_never_selects_target_or_leaks_input() {
        for req in [
            "CONNECT bad@name:443 HTTP/1.1\r\n\r\n",
            "CONNECT example.invalid:0 HTTP/1.1\r\n\r\n",
            "CONNECT example.invalid:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "CONNECT example.invalid:443 HTTP/1.1\r\nContent-Length: 1\r\n\r\n",
            "CONNECT example.invalid:443 HTTP/1.1\n\n",
        ] {
            let (client, worker) = session(Protocol::HttpConnect, || panic!("malformed")).await;
            let mut client = BufReader::new(client);
            client.write_all(req.as_bytes()).await.unwrap();
            assert!(header(&mut client).await.starts_with("HTTP/1.1 400 "));
            assert!(finished(worker).await.is_err());
        }
    }

    #[tokio::test]
    async fn lease_revocation_closes_established_stream() {
        let proxy = listener().await;
        let (revoke, leased) = lease(&proxy, Protocol::HttpConnect, None);
        let mock = tokio::spawn(async move {
            let (up, _) = proxy.accept().await.unwrap();
            let mut up = BufReader::new(up);
            header(&mut up).await;
            up.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            assert_eq!(up.read(&mut [0]).await.unwrap(), 0);
        });
        let (client, worker) = session(Protocol::HttpConnect, || Some(leased)).await;
        let mut client = BufReader::new(client);
        client
            .write_all(b"CONNECT test.invalid:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert!(header(&mut client).await.starts_with("HTTP/1.1 200 "));
        revoke.send_replace(true);
        finished(worker).await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        timeout(Duration::from_secs(2), mock)
            .await
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn oversized_headers_and_forward_http_are_rejected_before_selection() {
        let canary = listener().await;
        let dest = canary.local_addr().unwrap();
        for total in [
            MAX_HEADER_BYTES + 1,
            MAX_HEADER_BYTES + PROXY_BUFFER_BYTES + 1,
        ] {
            // Queue the complete oversized input before starting the parser,
            // so rejection cannot race the fixture's own write_all.
            let front = listener().await;
            let mut client = TcpStream::connect(front.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = front.accept().await.unwrap();
            let mut request = format!("CONNECT {dest} HTTP/1.1\r\nX-Big: ").into_bytes();
            request.resize(total - 4, b'z');
            request.extend_from_slice(b"\r\n\r\n");
            assert_eq!(request.len(), total);
            timeout(Duration::from_secs(2), client.write_all(&request))
                .await
                .unwrap()
                .unwrap();
            let worker = tokio::spawn(serve_session(server, Protocol::HttpConnect, || async {
                panic!("oversize must not reach selection")
            }));
            oversized_refusal(&mut client).await.unwrap();
            assert_eq!(
                finished(worker).await.unwrap_err().to_string(),
                "invalid HTTP CONNECT request"
            );
        }
        assert!(
            timeout(Duration::from_millis(50), canary.accept())
                .await
                .is_err()
        );

        let (client, worker) = session(Protocol::HttpConnect, || panic!("forward")).await;
        let mut client = BufReader::new(client);
        client
            .write_all(b"GET http://test.invalid/path HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert!(header(&mut client).await.starts_with("HTTP/1.1 405 "));
        assert!(finished(worker).await.is_err());
    }

    #[tokio::test]
    async fn exactly_maximum_http_header_is_not_rejected_as_oversized() {
        let (client, worker) = session(Protocol::HttpConnect, || None).await;
        let mut client = BufReader::new(client);
        let mut request = b"CONNECT test.invalid:443 HTTP/1.1\r\nX-Big: ".to_vec();
        request.resize(MAX_HEADER_BYTES - 4, b'z');
        request.extend_from_slice(b"\r\n\r\n");
        assert_eq!(request.len(), MAX_HEADER_BYTES);
        timeout(Duration::from_secs(2), client.write_all(&request))
            .await
            .unwrap()
            .unwrap();
        // A syntactically valid exact-limit request reaches selection; None
        // must return a full 503, not be treated as an oversized header.
        assert!(header(&mut client).await.starts_with("HTTP/1.1 503 "));
        assert_eq!(
            finished(worker).await.unwrap_err().to_string(),
            "no eligible upstream proxy"
        );
    }

    #[tokio::test]
    async fn socks_rejects_auth_downgrade_and_truncated_connect_success() {
        for has_auth in [true, false] {
            let proxy = listener().await;
            let auth = has_auth.then(|| ProxyAuth::new("u".into(), "p".into()).unwrap());
            let (_lifetime, leased) = lease(&proxy, Protocol::Socks5, auth);
            let mock = tokio::spawn(async move {
                let (mut up, _) = proxy.accept().await.unwrap();
                assert_eq!(
                    bytes::<3>(&mut up).await,
                    [5, 1, if has_auth { 2 } else { 0 }]
                );
                up.write_all(&[5, 0]).await.unwrap();
                if has_auth {
                    assert_eq!(up.read(&mut [0]).await.unwrap(), 0);
                } else {
                    let request = bytes::<10>(&mut up).await;
                    assert_eq!(request, [5, 1, 0, 1, 127, 0, 0, 1, 1, 187]);
                    up.write_all(&[5, 0, 0, 1, 127, 0]).await.unwrap();
                }
            });
            let (client, worker) = session(Protocol::HttpConnect, || Some(leased)).await;
            let mut client = BufReader::new(client);
            client
                .write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            assert!(header(&mut client).await.starts_with("HTTP/1.1 502 "));
            assert!(finished(worker).await.is_err());
            timeout(Duration::from_secs(2), mock)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn revoked_or_closed_lease_never_dials_upstream() {
        for closed in [false, true] {
            let proxy = listener().await;
            let (tx, leased) = lease(&proxy, Protocol::HttpConnect, None);
            let _lifetime = if closed {
                drop(tx);
                None
            } else {
                tx.send_replace(true);
                Some(tx)
            };
            let (client, worker) = session(Protocol::HttpConnect, || Some(leased)).await;
            let mut client = BufReader::new(client);
            client
                .write_all(b"CONNECT test.invalid:443 HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            assert!(header(&mut client).await.starts_with("HTTP/1.1 503 "));
            assert!(finished(worker).await.is_err());
            assert!(
                timeout(Duration::from_millis(50), proxy.accept())
                    .await
                    .is_err()
            );
        }
    }
    const PROBE_USER: &str = "probe";
    const PROBE_PASSWORD: &str = "local-test-token-123456789abcdef";

    async fn probe_session<F>(select: F) -> (TcpStream, JoinHandle<Result<()>>)
    where
        F: FnOnce() -> Option<Lease> + Send + 'static,
    {
        let front = listener().await;
        let client = TcpStream::connect(front.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = front.accept().await.unwrap();
        let worker = tokio::spawn(serve_probe_session(
            server,
            PROBE_USER,
            PROBE_PASSWORD,
            || ready(select()),
        ));
        (client, worker)
    }

    fn auth_frame(username: &[u8], password: &[u8]) -> Vec<u8> {
        [
            &[1, username.len() as u8][..],
            username,
            &[password.len() as u8],
            password,
        ]
        .concat()
    }

    #[tokio::test]
    async fn probe_ingress_refuses_noauth_even_if_connect_already_pipelined() {
        let (mut client, worker) = probe_session(|| panic!("must not select")).await;
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 1, 187])
            .await
            .unwrap();
        assert_eq!(bytes::<2>(&mut client).await, [5, 255]);
        assert!(finished(worker).await.is_err());
    }

    #[tokio::test]
    async fn probe_ingress_never_dials_for_wrong_username_password_or_extra_octets() {
        const BAD_USER: &[u8] = b"wrong-user-CANARY";
        const BAD_PASSWORD: &[u8] = b"wrong-password-CANARY";
        let mut long_pass = PROBE_PASSWORD.as_bytes().to_vec();
        long_pass.push(0);
        for (username, password) in [
            (BAD_USER, PROBE_PASSWORD.as_bytes()),
            (PROBE_USER.as_bytes(), BAD_PASSWORD),
            (PROBE_USER.as_bytes(), &long_pass),
            (b"", PROBE_PASSWORD.as_bytes()),
        ] {
            let proxy = listener().await;
            let (_lifetime, leased) = lease(&proxy, Protocol::Socks5, None);
            let (mut client, worker) = probe_session(|| Some(leased)).await;
            client.write_all(&[5, 2, 0, 2]).await.unwrap();
            assert_eq!(bytes::<2>(&mut client).await, [5, 2]);
            let mut frame = auth_frame(username, password);
            frame.extend_from_slice(&[5, 1, 0, 1, 127, 0, 0, 1, 1, 187]);
            client.write_all(&frame).await.unwrap();
            assert_eq!(bytes::<2>(&mut client).await, [1, 1]);
            let err = finished(worker).await.unwrap_err().to_string();
            assert!(!err.contains("CANARY") && !err.contains(PROBE_PASSWORD));
            assert!(
                timeout(Duration::from_millis(30), proxy.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn authenticated_probe_uses_fixed_upstream_without_forwarding_local_credentials() {
        let proxy = listener().await;
        let (_lifetime, leased) = lease(&proxy, Protocol::Socks5, None);
        let mock = tokio::spawn(async move {
            let (mut upstream, _) = proxy.accept().await.unwrap();
            assert_eq!(bytes::<3>(&mut upstream).await, [5, 1, 0]);
            upstream.write_all(&[5, 0]).await.unwrap();
            assert_eq!(
                bytes::<10>(&mut upstream).await,
                [5, 1, 0, 1, 127, 0, 0, 1, 1, 187]
            );
            upstream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            assert_eq!(&bytes::<4>(&mut upstream).await, b"ping");
            upstream.write_all(b"pong").await.unwrap();
        });
        let (mut client, worker) = probe_session(|| Some(leased)).await;
        client.write_all(&[5, 2, 0, 2]).await.unwrap();
        assert_eq!(bytes::<2>(&mut client).await, [5, 2]);
        client
            .write_all(&auth_frame(
                PROBE_USER.as_bytes(),
                PROBE_PASSWORD.as_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(bytes::<2>(&mut client).await, [1, 0]);
        client
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 1, 187])
            .await
            .unwrap();
        assert_eq!(
            bytes::<10>(&mut client).await,
            [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        client.write_all(b"ping").await.unwrap();
        assert_eq!(&bytes::<4>(&mut client).await, b"pong");
        client.shutdown().await.unwrap();
        finished(worker).await.unwrap();
        timeout(Duration::from_secs(2), mock)
            .await
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn live_guard_false_before_dial_prevents_any_proxy_connection() {
        let proxy = listener().await;
        let target = listener().await;
        let (_lifetime, mut leased) = lease(&proxy, Protocol::HttpConnect, None);
        leased.upstream = leased.upstream.with_live_guard(Arc::new(|| false));
        let (client, worker) = session(Protocol::HttpConnect, || Some(leased)).await;
        let mut client = BufReader::new(client);
        let request = format!("CONNECT {} HTTP/1.1\r\n\r\n", target.local_addr().unwrap());
        client.write_all(request.as_bytes()).await.unwrap();
        assert!(
            timeout(Duration::from_millis(50), proxy.accept())
                .await
                .is_err()
        );
        assert!(header(&mut client).await.starts_with("HTTP/1.1 502 "));
        assert!(finished(worker).await.is_err());
        assert!(
            timeout(Duration::from_millis(50), proxy.accept())
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn live_guard_revoked_during_connect_sends_zero_upstream_handshake_bytes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for protocol in [Protocol::Socks5, Protocol::HttpConnect] {
            let proxy = listener().await;
            let target = listener().await;
            let creds = ProxyAuth::new("user-canary".into(), "pass-canary".into()).unwrap();
            let (_lifetime, mut leased) = lease(&proxy, protocol, Some(creds));
            let calls = AtomicUsize::new(0);
            leased.upstream = leased
                .upstream
                .with_live_guard(Arc::new(move || calls.fetch_add(1, Ordering::Relaxed) == 0));
            let (client, worker) = session(Protocol::HttpConnect, || Some(leased)).await;
            let mut client = BufReader::new(client);
            let request = format!("CONNECT {} HTTP/1.1\r\n\r\n", target.local_addr().unwrap());
            client.write_all(request.as_bytes()).await.unwrap();
            let (mut upstream, _) = timeout(Duration::from_secs(2), proxy.accept())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                timeout(Duration::from_secs(2), upstream.read(&mut [0]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            assert!(header(&mut client).await.starts_with("HTTP/1.1 502 "));
            let err = finished(worker).await.unwrap_err().to_string();
            assert!(
                !err.contains("canary") && !err.contains(&target.local_addr().unwrap().to_string())
            );
            assert!(
                timeout(Duration::from_millis(50), target.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn live_guard_after_upstream_success_prevents_client_success_and_early_payload() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let proxy = listener().await;
        let (_lifetime, mut leased) = lease(&proxy, Protocol::HttpConnect, None);
        let calls = AtomicUsize::new(0);
        leased.upstream = leased
            .upstream
            .with_live_guard(Arc::new(move || calls.fetch_add(1, Ordering::Relaxed) < 2));
        let (client, worker) = session(Protocol::HttpConnect, || Some(leased)).await;
        let mut client = BufReader::new(client);
        client
            .write_all(b"CONNECT test.invalid:443 HTTP/1.1\r\n\r\nNO_PAYLOAD")
            .await
            .unwrap();
        let (upstream, _) = timeout(Duration::from_secs(2), proxy.accept())
            .await
            .unwrap()
            .unwrap();
        let mut upstream = BufReader::new(upstream);
        assert_eq!(
            header(&mut upstream).await,
            "CONNECT test.invalid:443 HTTP/1.1\r\nHost: test.invalid:443\r\n\r\n"
        );
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();
        assert!(header(&mut client).await.starts_with("HTTP/1.1 502 "));
        assert_eq!(
            timeout(Duration::from_secs(2), upstream.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(finished(worker).await.is_err());
    }
}
