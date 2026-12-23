// Append to the verified unmodified upstream 0.3.0 tests/e2e.rs *only*.
// Test fixture, not part of the shipping engine. Linux x64; no provider or root.
// Upstream's test peer has one single-use TCP echo listener. The lab exercises
// repeated and concurrent proxy connections; use a bounded reusable pool per
// port. The test-only peer1 transport can blackhole real loopback UDP
// datagrams without stopping the engine or changing any host network state.
struct LabEcho {
    slots: Vec<(smoltcp::iface::SocketHandle, u16, VecDeque<u8>)>,
}
impl LabEcho {
    fn new(sockets: &mut SocketSet<'_>, original: smoltcp::iface::SocketHandle) -> Self {
        let mut slots = vec![(original, ECHO_PORT, VecDeque::new())];
        for port in [ECHO_PORT, 7779] {
            let n = if port == ECHO_PORT { 3 } else { 4 };
            for _ in 0..n {
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 16384]),
                    tcp::SocketBuffer::new(vec![0u8; 16384]),
                );
                socket.listen(port).unwrap();
                slots.push((sockets.add(socket), port, VecDeque::new()));
            }
        }
        Self { slots }
    }

    fn poll(&mut self, sockets: &mut SocketSet<'_>) {
        for (handle, port, pending) in &mut self.slots {
            let s = sockets.get_mut::<tcp::Socket>(*handle);
            if s.state() == tcp::State::Closed || s.state() == tcp::State::TimeWait {
                s.abort();
                pending.clear();
                s.listen(*port).expect("relisten on lab echo port");
            }
            while s.can_recv() && pending.len() < 16_384 {
                let mut buf = [0u8; 2048];
                let n = (16_384 - pending.len()).min(buf.len());
                match s.recv_slice(&mut buf[..n]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => pending.extend(&buf[..n]),
                }
            }
            while s.can_send() && !pending.is_empty() {
                match s.send_slice(pending.as_slices().0) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        pending.drain(..n);
                    }
                }
            }
            if s.state() == tcp::State::CloseWait && !s.can_recv() && pending.is_empty() {
                s.close();
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct LabLinkState {
    pause_requested: AtomicBool,
    paused: AtomicBool,
    dropped: AtomicBool,
}

#[cfg(target_os = "linux")]
struct LabLink {
    udp: UdpTransport,
    state: Arc<LabLinkState>,
}

#[cfg(target_os = "linux")]
impl Transport for LabLink {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        if self.state.paused.load(Ordering::Acquire) {
            return Ok(());
        }
        self.udp.send(packet)
    }

    fn recv(&mut self, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
        let paused = self.state.pause_requested.load(Ordering::Acquire);
        self.state.paused.store(paused, Ordering::Release);
        let datagram = self.udp.recv(buf)?;
        if !paused {
            return Ok(datagram);
        }
        if datagram.is_some() {
            self.state.dropped.store(true, Ordering::Release);
        }
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "bounded local UDP peers for TrendProxy integration; no provider credentials"]
fn trendproxy_three_peer_lab() {
    use std::fs::{self, DirBuilder, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::PathBuf;

    let root = PathBuf::from(std::env::var_os("TRENDPROXY_LAB_DIR").expect("private lab dir"));
    assert!(root.is_absolute(), "lab directory must be absolute");
    let meta = fs::symlink_metadata(&root).expect("directory metadata");
    assert!(
        meta.is_dir() && (meta.mode() & 0o777) == 0o700,
        "need private 0700 lab directory"
    );
    assert_eq!(
        fs::canonicalize(&root).unwrap(),
        root,
        "no symlink ancestors"
    );
    assert_eq!(
        meta.uid(),
        unsafe { libc::geteuid() },
        "lab directory owner"
    );
    assert!(
        fs::read_dir(&root).unwrap().next().is_none(),
        "need empty lab directory"
    );
    let profiles = root.join("profiles");
    DirBuilder::new().mode(0o700).create(&profiles).unwrap();

    let mut reservations = Vec::new();
    let stop = Arc::new(AtomicBool::new(false));
    let first_link = Arc::new(LabLinkState::default());
    let mut peers = Vec::new();
    for n in 1..=3 {
        // Hold engine-side ports until all peer sockets have bound. As in the
        // upstream loopback fixture, a later bind conflict must fail, not reroute.
        let lease = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = lease.local_addr().unwrap();
        let transport = UdpTransport::new("127.0.0.1:0".parse().unwrap(), client).unwrap();
        let peer = transport.local_addr().unwrap();
        let (client_sk, client_pk) = keypair();
        let (peer_sk, peer_pk) = keypair();
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut cfg = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(profiles.join(format!("lab{n}.conf")))
            .unwrap();
        writeln!(cfg, "[Interface]\nPrivateKey = {}\nAddress = {CLIENT_IP}/32\nDNS = {PEER_IP}\nListenPort = {}\n\n[Peer]\nPublicKey = {}\nEndpoint = {peer}\nAllowedIPs = 0.0.0.0/0", b64.encode(client_sk), client.port(), b64.encode(peer_pk)).unwrap();
        cfg.sync_all().unwrap();
        let transport: Box<dyn Transport> = if n == 1 {
            Box::new(LabLink {
                udp: transport,
                state: first_link.clone(),
            })
        } else {
            Box::new(transport)
        };
        peers.push(spawn_peer(
            peer_sk,
            client_pk,
            None,
            transport,
            stop.clone(),
            PEER_IP,
            TUNNEL_MTU,
        ));
        reservations.push(lease);
    }
    drop(reservations);
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join("ready"))
        .unwrap();
    let pause = root.join("pause-peer1");
    let paused = root.join("peer1-paused");
    let dropped = root.join("peer1-drop-observed");
    let mut reported_paused = false;
    let mut reported_drop = false;
    let deadline = StdInstant::now() + Duration::from_secs(180);
    while StdInstant::now() < deadline && !root.join("stop").try_exists().unwrap() {
        first_link
            .pause_requested
            .store(pause.try_exists().unwrap(), Ordering::Release);
        let actual_paused = first_link.paused.load(Ordering::Acquire);
        if actual_paused != reported_paused {
            if actual_paused {
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&paused)
                    .unwrap();
            } else {
                fs::remove_file(&paused).unwrap();
            }
            reported_paused = actual_paused;
        }
        if !reported_drop && first_link.dropped.load(Ordering::Acquire) {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&dropped)
                .unwrap();
            reported_drop = true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::Relaxed);
    for p in peers {
        p.join().expect("isolated peer failed");
    }
    // Caller owns this private scratch directory, including fixture profiles;
    // remove it after reaping the fixture AND all engine processes.
}
