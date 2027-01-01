//! Explicit Windows-native CLI fixture. No real credentials, Internet requests,
//! host changes or service/task creation. Requires the pinned native engine.
#![cfg(windows)]
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0},
    System::Threading::{
        CREATE_NEW_CONSOLE, GetProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
    },
};

struct Owned(Child, File, File);
impl Owned {
    fn spawn(command: &mut Command) -> Self {
        let out = tempfile::tempfile().unwrap();
        let err = tempfile::tempfile().unwrap();
        let child = command
            .stdin(Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(err.try_clone().unwrap())
            .spawn()
            .unwrap();
        Self(child, out, err)
    }
    fn wait(&mut self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status.success();
            }
            assert!(Instant::now() < deadline, "native test process timed out");
            thread::sleep(Duration::from_millis(25));
        }
    }
    fn reply(&mut self) -> Value {
        let mut output = String::new();
        self.1.seek(SeekFrom::Start(0)).unwrap();
        (&self.1)
            .take(1_048_577)
            .read_to_string(&mut output)
            .unwrap();
        assert!(output.len() <= 1_048_576);
        let mut error = String::new();
        self.2.seek(SeekFrom::Start(0)).unwrap();
        (&self.2)
            .take(1_048_577)
            .read_to_string(&mut error)
            .unwrap();
        for marker in ['A', 'I', 'M', 'E'].map(|c| c.to_string().repeat(43)) {
            assert!(
                !output.contains(&marker) && !error.contains(&marker),
                "synthetic secret leaked"
            );
        }
        serde_json::from_str(&output).expect("valid CLI JSON")
    }
    fn kill(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            self.0.kill().unwrap();
            self.0.wait().unwrap();
        }
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct Fixture {
    _temp: tempfile::TempDir,
    state: PathBuf,
    inputs: PathBuf,
    engine: PathBuf,
    _sink: UdpSocket,
}
impl Fixture {
    fn new() -> Self {
        let engine = PathBuf::from(
            std::env::var_os("TRENDPROXY_TEST_ENGINE")
                .expect("provide verified native wgproxyrs 0.3.0 executable"),
        );
        let temp = tempfile::tempdir().unwrap();
        let inputs = temp.path().join("inputs");
        fs::create_dir(&inputs).unwrap();
        let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint = sink.local_addr().unwrap().port();
        for (name, key) in [("alpha", "A"), ("beta", "I"), ("gamma", "M")] {
            let secret = key.repeat(43);
            let peer = "E".repeat(43);
            fs::write(inputs.join(format!("{name}.conf")),format!("[Interface]\nPrivateKey = {secret}=\nAddress = 192.0.2.5/32\nDNS = 192.0.2.53\n[Peer]\nPublicKey = {peer}=\nEndpoint = 127.0.0.1:{endpoint}\nAllowedIPs = 0.0.0.0/0\n")).unwrap();
        }
        Self {
            state: temp.path().join("state"),
            _temp: temp,
            inputs,
            engine,
            _sink: sink,
        }
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_trendproxy"));
        command
            .arg("--state-dir")
            .arg(&self.state)
            .arg("--engine")
            .arg(&self.engine)
            .args(args);
        command
    }
    fn run(&self, args: &[&str]) -> Value {
        let mut command = self.command(args);
        let mut owned = Owned::spawn(&mut command);
        assert!(
            owned.wait(Duration::from_secs(30)),
            "native CLI failed: {args:?}"
        );
        owned.reply()
    }
    fn daemon(&self) -> Owned {
        let mut command = self.command(&["daemon"]);
        command.creation_flags(CREATE_NEW_CONSOLE);
        let mut owned = Owned::spawn(&mut command);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(
                owned.0.try_wait().unwrap().is_none(),
                "daemon exited before IPC"
            );
            let mut cmd = self.command(&["list"]);
            let mut attempt = Owned::spawn(&mut cmd);
            if attempt.wait(Duration::from_secs(5)) {
                break;
            }
            assert!(Instant::now() < deadline, "native named pipe unavailable");
            thread::sleep(Duration::from_millis(100));
        }
        owned
    }
    fn list(&self) -> Vec<Value> {
        self.run(&["list"])["data"].as_array().unwrap().clone()
    }
}
fn field(row: &Value, name: &str) -> u16 {
    row[name].as_u64().unwrap().try_into().unwrap()
}
fn row<'a>(list: &'a [Value], id: &str) -> &'a Value {
    list.iter().find(|r| r["id"] == id).unwrap()
}
fn open(port: u16) -> bool {
    TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, port).into(),
        Duration::from_millis(200),
    )
    .is_ok()
}

// A handle for the exact daemon PID reported by our own launcher and
// reverified via private state IPC. No guessed PID is ever signaled.
struct DaemonHandle(HANDLE);
impl Drop for DaemonHandle {
    fn drop(&mut self) {
        unsafe {
            if WaitForSingleObject(self.0, 0) != WAIT_OBJECT_0 {
                let _ = TerminateProcess(self.0, 1);
                let _ = WaitForSingleObject(self.0, 5000);
            }
            CloseHandle(self.0);
        }
    }
}
fn detached_roundtrip(f: &Fixture) {
    let reply = f.run(&["daemon", "--detach"]);
    assert_eq!(reply["status"], "running");
    let pid = u32::try_from(reply["pid"].as_u64().unwrap()).unwrap();
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    assert!(!handle.is_null());
    let reported = f.run(&["status"]);
    if reported["data"]["pid"] != u64::from(pid) || unsafe { GetProcessId(handle) } != pid {
        unsafe { CloseHandle(handle) };
        panic!("detached daemon identity did not match private IPC");
    }
    let owned = DaemonHandle(handle);
    let rows = f.list();
    assert_eq!(rows.len(), 3);
    assert_eq!(row(&rows, "alpha")["desired_running"], false);
    assert_eq!(row(&rows, "alpha")["process"], "stopped");
    f.run(&["shutdown"]);
    assert_eq!(
        unsafe { WaitForSingleObject(owned.0, 20000) },
        WAIT_OBJECT_0
    );
}

#[test]
#[ignore = "requires native Windows x64 and verified pinned engine executable"]
fn native_windows_three_engine_ipc_and_job_cleanup() {
    let f = Fixture::new();
    let doctor = f.run(&["doctor"]);
    assert_eq!(
        doctor["engine_compatible"], true,
        "engine doctor: version={}, path_category={}, error={}",
        doctor["engine_version"], doctor["engine_path_category"], doctor["engine_error"]
    );
    let metrics = doctor["engine_version"] == "wgproxyrs 0.3.0+trendproxy.metrics.1";
    let mut daemon = f.daemon();
    // A real competing daemon process must not acquire the private owner lock
    // or replace the existing IPC endpoint, including on Windows.
    let original_pid = f.run(&["status"])["data"]["pid"].clone();
    let mut competitor = Owned::spawn(&mut f.command(&["daemon"]));
    assert!(
        !competitor.wait(Duration::from_secs(5)),
        "concurrent daemon was admitted"
    );
    assert_eq!(f.run(&["status"])["data"]["pid"], original_pid);
    assert!(
        f.run(&["import", f.inputs.to_str().unwrap(), "--group", "lab"])["ok"]
            .as_bool()
            .unwrap()
    );
    let waiting = f.list();
    let occupied = TcpListener::bind((
        Ipv4Addr::LOCALHOST,
        field(row(&waiting, "alpha"), "socks_port"),
    ))
    .unwrap();
    let mut rejected = Owned::spawn(&mut f.command(&["start", "alpha"]));
    assert!(
        !rejected.wait(Duration::from_secs(15)),
        "Windows active port was not refused"
    );
    assert_eq!(row(&f.list(), "alpha")["process"], "stopped");
    drop(occupied);
    assert!(f.run(&["start", "--group", "lab"])["ok"].as_bool().unwrap());
    f.run(&["test", "--all"]);
    let rows = f.list();
    assert_eq!(rows.len(), 3);
    for r in &rows {
        if metrics {
            assert_eq!(r["traffic_kind"], "inner_ip");
            assert!(r["tx_bytes"].is_u64() && r["rx_bytes"].is_u64());
        } else {
            assert!(r["tx_bytes"].is_null() && r["rx_bytes"].is_null());
        }
    }
    let ports = rows
        .iter()
        .flat_map(|r| ["socks_port", "http_port", "info_port"].map(|k| field(r, k)))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ports.len(), 9);
    for r in &rows {
        assert_eq!(r["process"], "running");
    }
    let canary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    canary.set_nonblocking(true).unwrap();
    let [hi, lo] = canary.local_addr().unwrap().port().to_be_bytes();
    let alpha = row(&rows, "alpha");
    let mut socks = TcpStream::connect((Ipv4Addr::LOCALHOST, field(alpha, "socks_port"))).unwrap();
    socks
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    socks.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    socks.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    socks
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
        .unwrap();
    let mut reply = [0; 2];
    assert!(socks.read_exact(&mut reply).is_err() || reply[1] != 0);
    let mut http = TcpStream::connect((Ipv4Addr::LOCALHOST, field(alpha, "http_port"))).unwrap();
    http.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let port = canary.local_addr().unwrap().port();
    write!(
        http,
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    )
    .unwrap();
    let mut response = [0; 256];
    let count = http.read(&mut response).unwrap_or(0);
    assert!(!String::from_utf8_lossy(&response[..count]).contains(" 200 "));
    assert!(canary.accept().is_err(), "host canary received fallback");
    drop(http);
    drop(socks);
    f.run(&["stop", "alpha"]);
    assert_eq!(row(&f.list(), "alpha")["desired_running"], false);
    assert!(open(field(row(&rows, "beta"), "socks_port")));
    assert!(open(field(row(&rows, "gamma"), "socks_port")));
    // Kill only our exact owned daemon Child; Job Object must reap engine children.
    daemon.kill();
    let deadline = Instant::now() + Duration::from_secs(10);
    while ports.iter().any(|p| open(*p)) {
        assert!(
            Instant::now() < deadline,
            "engine port survived daemon shutdown"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let mut restored = f.daemon();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let list = f.list();
        assert_eq!(row(&list, "alpha")["process"], "stopped");
        assert_eq!(row(&list, "alpha")["desired_running"], false);
        if ["beta", "gamma"]
            .iter()
            .all(|id| row(&list, id)["process"] == "running")
        {
            break;
        }
        assert!(Instant::now() < deadline, "desired engines did not restore");
        thread::sleep(Duration::from_millis(50));
    }
    f.run(&["shutdown"]);
    assert!(restored.wait(Duration::from_secs(20)));
    detached_roundtrip(&f);
}

// Exercises new v0.2 sidecars through the real owner-only IPC, with a
// verified native engine and no WireGuard peer or public network. In this
// case no group member can acquire a fresh egress lease, so even an explicit
// failover policy must never connect to the host canary.
#[test]
#[ignore = "requires native Windows x64 and verified pinned engine executable"]
fn native_windows_provider_group_fail_closed_and_restore() {
    let f = Fixture::new();
    let mut daemon = f.daemon();
    assert!(f.run(&["import", f.inputs.to_str().unwrap(), "--group", "lab"])["ok"] == true);
    f.run(&["provider", "label", "mullvad", "alpha"]);
    f.run(&["provider", "label", "proton", "beta"]);
    let providers = f.run(&["provider", "list"]);
    assert_eq!(providers["data"]["wireguard_labels"]["alpha"], "mullvad");
    assert_eq!(providers["data"]["wireguard_labels"]["beta"], "proton");
    let mut held = Vec::new();
    for port in 22000..=22999 {
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            held.push((port, listener));
            if held.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(held.len(), 2);
    let (socks, http) = (held[0].0, held[1].0);
    let (socks_text, http_text) = (socks.to_string(), http.to_string());
    drop(held);
    let config = [
        "group",
        "set",
        "lab",
        "--socks-port",
        &socks_text,
        "--http-port",
        &http_text,
        "--preferred",
        "alpha",
        "--mode",
        "schedule",
        "--interval-secs",
        "60",
        "--allow-failover",
    ];
    let group = f.run(&config);
    assert!(group["ok"] == true);
    f.run(&["start", "alpha"]);
    f.run(&["start", "beta"]);
    let rows = f.list();
    for id in ["alpha", "beta"] {
        assert_eq!(row(&rows, id)["process"], "running");
        assert_eq!(row(&rows, id)["desired_running"], true);
    }
    // A missing HTTPS probe must refuse import before saving anything.
    let mut refused = Owned::spawn(&mut f.command(&[
        "provider",
        "upstream-import",
        f.inputs.join("not-saved.toml").to_str().unwrap(),
    ]));
    assert!(!refused.wait(Duration::from_secs(5)));
    assert_eq!(
        f.run(&["provider", "list"])["data"]["upstreams"],
        serde_json::json!([])
    );
    let canary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    canary.set_nonblocking(true).unwrap();
    let target = canary.local_addr().unwrap().port();
    let blocked = || {
        let mut h = TcpStream::connect((Ipv4Addr::LOCALHOST, http)).unwrap();
        h.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(
            h,
            "CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n"
        )
        .unwrap();
        let mut prefix = [0; 12];
        h.read_exact(&mut prefix).unwrap();
        assert_eq!(
            &prefix, b"HTTP/1.1 503",
            "expected explicit no-eligible-member refusal"
        );
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut reply = [0; 2];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [5, 0]);
        let [hi, lo] = target.to_be_bytes();
        s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo]).unwrap();
        s.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], 5);
        assert_ne!(reply[1], 0);
        assert!(canary.accept().is_err(), "group leaked onto host");
    };
    blocked();
    f.run(&["stop", "--all"]);
    f.run(&["shutdown"]);
    assert!(daemon.wait(Duration::from_secs(20)));
    let mut restored = f.daemon();
    let groups = f.run(&["group", "list"]);
    let saved = &groups["data"][0];
    assert_eq!(saved["policy"]["group"], "lab");
    assert_eq!(saved["policy"]["preferred"], "alpha");
    assert_eq!(saved["policy"]["allow_failover"], true);
    assert_eq!(
        saved["policy"]["mode"],
        serde_json::json!({"kind":"scheduled","schedule":{"kind":"interval","seconds":60}})
    );
    assert_eq!(saved["socks_port"], socks);
    assert_eq!(saved["http_port"], http);
    for data in [&group["data"], saved] {
        assert_eq!(data["socks_url"], format!("socks5h://127.0.0.1:{socks}"));
        assert_eq!(data["http_connect_url"], format!("http://127.0.0.1:{http}"));
        assert_eq!(data["listener_active"], true);
    }
    assert!(saved["selected"].is_null());
    assert_eq!(
        f.run(&["provider", "list"])["data"]["wireguard_labels"],
        providers["data"]["wireguard_labels"]
    );
    assert!(
        f.list()
            .iter()
            .all(|r| r["desired_running"] == false && r["process"] == "stopped")
    );
    blocked();
    f.run(&["group", "remove", "lab", "--yes"]);
    assert_eq!(f.run(&["group", "list"])["data"], serde_json::json!([]));
    assert!(!open(socks) && !open(http));
    f.run(&["shutdown"]);
    assert!(restored.wait(Duration::from_secs(20)));
}
