//! G1 CLI and native fixture tests. The mock does not implement WireGuard or
//! forward traffic; it exercises launch, ownership, readiness, and persistence.

#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const READY_TIMEOUT: Duration = Duration::from_secs(15);
const SHORT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CAPTURE: u64 = 1024 * 1024;
const CANARY: &str = "TRENDPROXY_FIXTURE_ONLY_SECRET_CANARY";

struct Captured {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl Captured {
    fn assert_redacted(&self) {
        for output in [&self.stdout, &self.stderr] {
            let text = String::from_utf8_lossy(output);
            assert!(!text.contains(CANARY), "fixture engine diagnostic leaked");
            assert!(!text.contains("PrivateKey"), "configuration leaked");
        }
    }

    fn json(&self) -> Value {
        self.assert_redacted();
        serde_json::from_slice(&self.stdout).expect("CLI stdout must be a JSON value")
    }

    fn reply(&self, ok: bool) -> Value {
        assert_eq!(self.status.success(), ok, "unexpected CLI exit status");
        let json = self.json();
        assert_eq!(json["ok"].as_bool(), Some(ok), "unexpected reply status");
        json["data"].clone()
    }
}

// Anonymous files avoid pipe backpressure and keep failure diagnostics local.
// Every subprocess is timed and reaped, including on test assertion failure.
struct Process {
    child: Child,
    stdout: File,
    stderr: File,
    daemon: bool,
}

impl Process {
    fn spawn(command: &mut Command, daemon: bool) -> Self {
        let stdout = tempfile::tempfile().unwrap();
        let stderr = tempfile::tempfile().unwrap();
        let child = command
            .stdin(Stdio::null())
            .stdout(stdout.try_clone().unwrap())
            .stderr(stderr.try_clone().unwrap())
            .spawn()
            .expect("start the TrendProxy binary");
        Self {
            child,
            stdout,
            stderr,
            daemon,
        }
    }

    fn wait_for_exit(&mut self, limit: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait().expect("poll test child") {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn collect(mut self) -> Captured {
        let status = self
            .wait_for_exit(COMMAND_TIMEOUT)
            .expect("TrendProxy command timed out");
        let output = Captured {
            status,
            stdout: read_capture(&mut self.stdout),
            stderr: read_capture(&mut self.stderr),
        };
        output.assert_redacted();
        output
    }

    fn signal_daemon(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            // SAFETY: the PID belongs to the unreaped daemon Child we spawned.
            let _ = unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGINT) };
        }
    }

    fn shutdown(mut self) -> Captured {
        assert!(self.daemon);
        self.signal_daemon();
        self.collect()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            if self.daemon {
                self.signal_daemon();
                if self.wait_for_exit(SHORT_TIMEOUT).is_some() {
                    return;
                }
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn read_capture(file: &mut File) -> Vec<u8> {
    file.seek(SeekFrom::Start(0)).unwrap();
    let mut result = Vec::new();
    file.take(MAX_CAPTURE + 1).read_to_end(&mut result).unwrap();
    assert!(
        result.len() as u64 <= MAX_CAPTURE,
        "CLI output exceeded limit"
    );
    result
}

struct Fixture {
    root: TempDir,
    state: PathBuf,
    engine: PathBuf,
    client_cwd: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        // Keep Linux sockaddr_un paths short and private, independent of TMPDIR.
        let root = tempfile::Builder::new()
            .prefix("trendproxy-cli-")
            .tempdir_in("/tmp")
            .unwrap();
        let state = root.path().join("state");
        let engine = root.path().join("fixture-engine");
        let client_cwd = root.path().join("client");
        fs::create_dir(&client_cwd).unwrap();
        fs::write(&engine, include_str!("fixtures/mock_engine.py")).unwrap();
        fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            root,
            state,
            engine,
            client_cwd,
        }
    }

    fn command(&self, args: &[&str], daemon: bool) -> Process {
        Process::spawn(
            Command::new(env!("CARGO_BIN_EXE_trendproxy"))
                .current_dir(if daemon {
                    self.root.path()
                } else {
                    &self.client_cwd
                })
                .arg("--state-dir")
                .arg(&self.state)
                .arg("--engine")
                .arg(&self.engine)
                .args(args),
            daemon,
        )
    }

    fn run(&self, args: &[&str]) -> Captured {
        self.command(args, false).collect()
    }

    fn rows(&self, args: &[&str]) -> Vec<Value> {
        self.run(args).reply(true).as_array().unwrap().clone()
    }

    fn daemon(&self) -> Process {
        let mut proc = self.command(&["daemon"], true);
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            assert!(
                proc.child.try_wait().unwrap().is_none(),
                "fixture daemon exited before becoming ready"
            );
            if self.state.join("control.sock").exists() && self.run(&["list"]).status.success() {
                return proc;
            }
            assert!(
                Instant::now() < deadline,
                "fixture daemon readiness timeout"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn configs(&self, dir: &str, profiles: &[(&str, u8)]) -> PathBuf {
        let path = self.client_cwd.join(dir);
        fs::create_dir(&path).unwrap();
        for (name, seed) in profiles {
            let file = path.join(format!("{name}.conf"));
            fs::write(
                &file,
                format!(
                    "[Interface]\nPrivateKey = {}\nAddress = 10.108.0.{seed}/32\n\n\
                     [Peer]\nPublicKey = {}\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n",
                    synthetic_key(*seed),
                    synthetic_key(200),
                ),
            )
            .unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    fn launches(&self) -> BTreeSet<(u32, u16)> {
        let rows = fs::read_to_string(self.root.path().join("launches")).unwrap();
        let launches: BTreeSet<_> = rows
            .lines()
            .map(|line| {
                let (pid, info_port) = line.split_once(' ').unwrap();
                (pid.parse().unwrap(), info_port.parse().unwrap())
            })
            .collect();
        assert_eq!(
            launches.len(),
            rows.lines().count(),
            "duplicate launch identity"
        );
        launches
    }
}

// Make padded 32-byte key-shaped placeholders solely for parsing. These are
// never used in a real engine or to authenticate anything.
fn synthetic_key(seed: u8) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut key = String::with_capacity(44);
    for chunk in [seed; 32].chunks(3) {
        let a = chunk[0];
        let b = chunk[1];
        key.push(ALPHABET[(a >> 2) as usize] as char);
        key.push(ALPHABET[((a & 3) << 4 | b >> 4) as usize] as char);
        if let Some(&c) = chunk.get(2) {
            key.push(ALPHABET[((b & 15) << 2 | c >> 6) as usize] as char);
            key.push(ALPHABET[(c & 63) as usize] as char);
        } else {
            key.push(ALPHABET[((b & 15) << 2) as usize] as char);
            key.push('=');
        }
    }
    key
}

#[test]
fn help_and_version_describe_the_actual_binary() {
    let fixture = Fixture::new();
    let help = fixture.run(&["--help"]);
    assert!(help.status.success(), "--help must work without a daemon");
    let text = String::from_utf8(help.stdout).unwrap();
    for word in [
        "daemon", "import", "list", "start", "stop", "restart", "test", "logs", "doctor",
    ] {
        assert!(
            text.lines()
                .any(|line| line.split_whitespace().next() == Some(word)),
            "missing CLI command {word}"
        );
    }
    let version = fixture.run(&["--version"]);
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        concat!("trendproxy ", env!("CARGO_PKG_VERSION"))
    );
    assert!(!fixture.state.exists(), "help/version changed state");
}

#[test]
fn provider_commands_advertise_explicit_endpoint_pins() {
    let fixture = Fixture::new();
    for command in ["preview", "import"] {
        let help = fixture.run(&["provider", command, "--help"]);
        assert!(help.status.success());
        assert!(
            String::from_utf8(help.stdout)
                .unwrap()
                .contains("--endpoint-ip")
        );
    }
    assert!(!fixture.state.exists());
}

#[test]
fn provider_pins_normalize_only_managed_copy_and_confirmation_binds_source() {
    const HOST: &str = "endpoint.example.invalid";
    const PIN: &str = "endpoint.example.invalid=2001:db8::42";
    let fixture = Fixture::new();
    let profiles = fixture.configs("surfshark", &[("alpha", 101)]);
    let source = profiles.join("alpha.conf");
    let original = fs::read_to_string(&source)
        .unwrap()
        .replace("192.0.2.1:51820", &format!("{HOST}:51820"));
    fs::write(&source, &original).unwrap();
    let daemon = fixture.daemon();

    let preview = |pins: &[&str]| {
        fixture.run(&[&["provider", "preview", "surfshark", "surfshark"][..], pins].concat())
    };
    let without_pin = preview(&[]).reply(false);
    assert!(
        without_pin["error"]
            .as_str()
            .unwrap()
            .contains("--endpoint-ip")
    );
    let reply = preview(&["--endpoint-ip", PIN]).reply(true);
    assert_eq!(reply["rows"][0]["id"], "alpha");
    assert_eq!(reply["rows"][0]["socks_port"], 20000);
    assert!(!reply.to_string().contains(HOST));
    assert!(!reply.to_string().contains(&synthetic_key(101)));
    let token = reply["token"].as_u64().unwrap().to_string();
    let confirm = |token: &str, pin: &str| {
        fixture.run(&[
            "provider",
            "import",
            "surfshark",
            "surfshark",
            "--token",
            token,
            "--endpoint-ip",
            pin,
        ])
    };
    confirm(&token, "endpoint.example.invalid=192.0.2.42").reply(false);
    // Same effective endpoint, different original bytes: must re-preview.
    fs::write(&source, original.replace(HOST, &HOST.to_ascii_uppercase())).unwrap();
    confirm(&token, PIN).reply(false);
    assert!(fixture.rows(&["list"]).is_empty());
    fs::write(&source, &original).unwrap();
    let token = preview(&["--endpoint-ip", PIN]).reply(true)["token"]
        .as_u64()
        .unwrap()
        .to_string();
    let imported = confirm(&token, PIN).reply(true);
    assert_eq!(imported[0]["id"], "alpha");
    assert_eq!(imported[0]["socks_port"], 20000);
    assert_eq!(imported[0]["desired_running"], false);
    assert_eq!(
        fixture.run(&["provider", "list"]).reply(true)["wireguard_labels"]["alpha"],
        "surfshark"
    );
    let managed = fixture.state.join("configs/alpha.conf");
    assert_eq!(
        fs::metadata(&managed).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let copy = fs::read_to_string(managed).unwrap();
    assert_eq!(
        copy,
        original.replace(
            "Endpoint = endpoint.example.invalid:51820",
            "Endpoint = [2001:db8::42]:51820"
        )
    );
    assert_eq!(fs::read_to_string(&source).unwrap(), original);
    assert!(daemon.shutdown().status.success());
}

#[test]
fn doctor_is_offline_and_does_not_claim_a_native_tunnel() {
    let fixture = Fixture::new();
    let output = fixture.run(&["doctor"]);
    assert!(output.status.success(), "doctor needs no live daemon");
    let json = output.json();
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["os"], std::env::consts::OS);
    assert_eq!(json["engine_required"], "wgproxyrs 0.3.0");
    assert_eq!(json["engine_compatible"], true);
    assert!(json["engine_error"].is_null());
    assert_eq!(json["engine_path_category"], "absolute");
    assert_eq!(json["native_tunnel_verified"], false);

    fs::write(
        &fixture.engine,
        b"#!/bin/sh\nprintf '%s\\n' 'TRENDPROXY_FIXTURE_ONLY_SECRET_CANARY'\n",
    )
    .unwrap();
    let wrong_engine = fixture.run(&["doctor"]);
    assert!(wrong_engine.status.success());
    let wrong = wrong_engine.json();
    assert_eq!(wrong["engine_compatible"], false);
    assert_eq!(wrong["engine_error"]["stage"], "version_probe");
    assert_eq!(wrong["engine_error"]["reason"], "version_mismatch");
    fs::write(
        &fixture.engine,
        b"#!/bin/sh\nprintf '%s\\n' 'wgproxyrs 0.3.0'\nexit 23\n",
    )
    .unwrap();
    let failed = fixture.run(&["doctor"]).json();
    assert_eq!(failed["engine_compatible"], false);
    assert_eq!(failed["engine_error"]["reason"], "version_nonzero");

    fs::remove_file(&fixture.engine).unwrap();
    let missing_engine = fixture.run(&["doctor"]);
    assert!(missing_engine.status.success());
    let missing = missing_engine.json();
    assert_eq!(missing["engine_compatible"], false);
    assert_eq!(missing["engine_error"]["stage"], "path_validation");
    assert_eq!(missing["engine_error"]["reason"], "resolve_executable");
    assert!(!fixture.state.exists(), "doctor changed state");
}

#[test]
fn conflicting_or_missing_selectors_fail_before_state_changes() {
    let fixture = Fixture::new();
    for args in [&["start"][..], &["start", "lab-a", "--all"][..]] {
        let output = fixture.run(args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "Clap must reject invalid selectors"
        );
        assert!(output.stdout.is_empty());
    }
    assert!(!fixture.state.exists(), "invalid selector changed state");
}

#[test]
fn daemon_refuses_unconfirmed_shutdown_before_catalog_or_ipc() {
    let fixture = Fixture::new();
    fs::create_dir(&fixture.state).unwrap();
    fs::set_permissions(&fixture.state, fs::Permissions::from_mode(0o700)).unwrap();
    let fence = fixture.state.join("shutdown-unconfirmed");
    fs::write(&fence, b"").unwrap();
    fs::set_permissions(&fence, fs::Permissions::from_mode(0o600)).unwrap();
    let result = fixture.run(&["daemon"]);
    assert_eq!(result.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("previous engine cleanup unconfirmed")
    );
    assert!(fence.is_file(), "startup must not auto-clear the fence");
    for path in ["registry.toml", "registry.lock", "configs", "control.sock"] {
        assert!(
            !fixture.state.join(path).exists(),
            "startup touched {path} before validating the shutdown fence"
        );
    }
}

#[test]
#[ignore = "requires Unix sockets"]
fn native_cli_lifecycle_with_three_loopback_fixture_instances() {
    let fixture = Fixture::new();
    let probe = fixture.root.path().join("probe.sock");
    drop(UnixListener::bind(&probe).expect("native fixture requires private Unix sockets"));
    fs::remove_file(&probe).unwrap();

    fixture.configs("lab-sources", &[("alpha", 11), ("beta", 12), ("gamma", 13)]);
    let mut daemon = fixture.daemon();
    let socket_mode = fs::symlink_metadata(fixture.state.join("control.sock"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(socket_mode & 0o777, 0o600, "control socket permissions");
    // The daemon's cwd intentionally has no lab-sources; the client must
    // resolve the relative path against its own cwd before submitting it.
    let preview = fixture
        .run(&["preview-import", "lab-sources", "--group", "lab"])
        .reply(true);
    assert_eq!(preview["rows"].as_array().unwrap().len(), 3);
    let token = preview["token"].as_u64().unwrap().to_string();
    assert!(
        fixture.rows(&["list"]).is_empty(),
        "preview changed registry"
    );
    let imported = fixture.rows(&["import", "lab-sources", "--group", "lab", "--token", &token]);
    assert_eq!(imported.len(), 3);
    let ids: BTreeSet<_> = imported.iter().map(id).collect();
    let mut ports = BTreeSet::new();
    assert_eq!(ids.len(), 3);
    for row in &imported {
        assert_eq!(row["group"], "lab");
        assert_eq!(row["desired_running"], false);
        assert_eq!(row["process"], "stopped");
        for name in ["socks_port", "http_port", "info_port"] {
            assert!(ports.insert(port(row, name)), "duplicate assigned port");
        }
        assert_eq!(
            row["socks_url"],
            format!("socks5h://127.0.0.1:{}", port(row, "socks_port"))
        );
        assert_eq!(
            row["http_connect_url"],
            format!("http://127.0.0.1:{}", port(row, "http_port"))
        );
    }
    fixture
        .run(&["import", "lab-sources", "--group", "lab"])
        .reply(false);
    assert_eq!(
        fixture.rows(&["list"]).len(),
        3,
        "duplicate import changed registry"
    );

    // Overlapping requests must never spawn duplicate engines for any ID.
    let one = fixture.command(&["start", "--group", "lab"], false);
    let two = fixture.command(&["start", "--group", "lab"], false);
    let first = one.collect().reply(true);
    let second = two.collect().reply(true);
    for name in &ids {
        let a = row(&first, name);
        let b = row(&second, name);
        assert_eq!(a["ok"], true);
        assert_eq!(b["ok"], true);
        assert_ne!(
            a["data"]["changed"].as_bool(),
            b["data"]["changed"].as_bool()
        );
        assert!(a["data"]["changed"].is_boolean() && b["data"]["changed"].is_boolean());
    }
    assert_eq!(fixture.launches().len(), 3);
    let status = fixture.rows(&["list"]);
    for item in &status {
        assert_eq!(item["desired_running"], true);
        assert_eq!(item["process"], "running");
        assert_open(item);
    }
    for health in fixture.rows(&["test", "--all"]) {
        assert_eq!(health["ok"], true);
        assert_eq!(health["data"]["process"], "running");
        assert_eq!(health["data"]["tunnel"], "down");
        assert_eq!(health["data"]["internet"], "unknown");
    }

    // One failed child must not disrupt the other two loopback listeners.
    let [manual, failed, other] = ids.iter().copied().collect::<Vec<_>>()[..] else {
        unreachable!("imported three unique IDs")
    };
    let crashed = row(&Value::Array(status.clone()), failed).clone();
    let stop = fixture
        .root
        .path()
        .join(format!("exit-{}", port(&crashed, "info_port")));
    fs::write(&stop, b"fixture exit").unwrap();
    let deadline = Instant::now() + SHORT_TIMEOUT;
    loop {
        let rows = Value::Array(fixture.rows(&["list"]));
        let crashed = row(&rows, failed);
        if crashed["process"] == "stopped" {
            assert_eq!(crashed["desired_running"], true);
            assert_open(row(&rows, manual));
            assert_open(row(&rows, other));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not reap failed engine"
        );
        thread::sleep(Duration::from_millis(25));
    }
    fs::remove_file(&stop).unwrap();
    fixture.run(&["restart", failed]).reply(true);
    assert_eq!(fixture.launches().len(), 4);

    let stopped = fixture.run(&["stop", manual]).reply(true);
    assert_eq!(row(&stopped, manual)["data"]["process"], "stopped");
    let logs = fixture.run(&["logs", "--all"]).reply(true);
    assert!(row(&logs, manual)["data"]["events"].is_array());

    // A stable group publishes both usable-format URLs through the real CLI,
    // but a stopped member never gives a client an egress path.
    let (socks, http) = group_fixture_ports();
    let group = fixture
        .run(&[
            "group",
            "set",
            "lab",
            "--socks-port",
            &socks.to_string(),
            "--http-port",
            &http.to_string(),
            "--preferred",
            manual,
        ])
        .reply(true);
    assert_blocked_group(&group, socks, http);

    // Hold a foreground engine after it binds all its ports, but before
    // it emits ready. The old daemon must reap this owned child before a
    // successor may acquire the state lock and restore desired instances.
    let held = fixture
        .root
        .path()
        .join(format!("hold-ready-{}", port(&crashed, "info_port")));
    fs::write(&held, b"hold fixture readiness").unwrap();
    let pending = fixture.command(&["restart", failed], false);
    let deadline = Instant::now() + SHORT_TIMEOUT;
    while fixture.launches().len() != 5 {
        assert!(Instant::now() < deadline, "gated engine did not bind");
        thread::sleep(Duration::from_millis(10));
    }
    assert_open(&crashed);
    assert_eq!(
        fixture.run(&["shutdown"]).reply(true)["desired_state_preserved"],
        true
    );
    let socket = fixture.state.join("control.sock");
    let deadline = Instant::now() + SHORT_TIMEOUT;
    while socket.exists() {
        assert!(Instant::now() < deadline, "listener did not close");
        thread::sleep(Duration::from_millis(10));
    }
    let mut contender = fixture.command(&["daemon"], true);
    assert!(
        contender.wait_for_exit(SHORT_TIMEOUT).is_some(),
        "successor entered while the old daemon was draining"
    );
    let refused = contender.collect();
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("another daemon owns state"),
        "successor must be refused by ownership"
    );
    assert!(
        daemon.child.try_wait().unwrap().is_none(),
        "did not overlap shutdown"
    );
    assert_open(&crashed);
    assert_eq!(
        fixture.launches().len(),
        5,
        "duplicate child during shutdown"
    );
    fs::remove_file(held).unwrap();
    pending.collect().reply(false);
    assert!(daemon.collect().status.success());
    assert!(!socket.exists());
    assert!(!fixture.state.join("shutdown-unconfirmed").exists());
    for item in &status {
        for name in ["socks_port", "http_port", "info_port"] {
            assert!(
                TcpStream::connect_timeout(
                    &(Ipv4Addr::LOCALHOST, port(item, name)).into(),
                    SHORT_TIMEOUT,
                )
                .is_err(),
                "engine listener survived daemon shutdown"
            );
        }
    }

    // The same private registry survives a daemon restart. Manual stop wins.
    let daemon = fixture.daemon();
    let deadline = Instant::now() + READY_TIMEOUT;
    let restored = loop {
        let rows = Value::Array(fixture.rows(&["list"]));
        let parked = row(&rows, manual);
        assert_eq!(parked["desired_running"], false);
        assert_eq!(parked["process"], "stopped");
        if [failed, other]
            .iter()
            .all(|name| row(&rows, name)["process"] == "running")
        {
            break rows;
        }
        assert!(
            Instant::now() < deadline,
            "desired instances were not restored"
        );
        thread::sleep(Duration::from_millis(25));
    };
    let parked = row(&restored, manual);
    assert_eq!(parked["desired_running"], false);
    assert_eq!(parked["process"], "stopped");
    for name in [failed, other] {
        let active = row(&restored, name);
        assert_eq!(active["desired_running"], true);
        assert_eq!(active["process"], "running");
        assert_open(active);
    }
    assert_eq!(fixture.launches().len(), 7);
    let saved_groups = fixture.rows(&["group", "list"]);
    assert_eq!(saved_groups.len(), 1);
    assert_eq!(saved_groups[0]["policy"]["preferred"], manual);
    assert_blocked_group(&saved_groups[0], socks, http);

    // A busy port must fail that operation; untouched instances stay owned.
    let busy_dir = fixture.configs("busy-source", &[("busy", 14)]);
    let busy = fixture.rows(&["import", busy_dir.to_str().unwrap(), "--group", "busy"]);
    let busy = &busy[0];
    let collision = TcpListener::bind((Ipv4Addr::LOCALHOST, port(busy, "socks_port"))).unwrap();
    let refused = fixture.run(&["start", id(busy)]).reply(false);
    assert_eq!(row(&refused, id(busy))["ok"], false);
    assert_eq!(fixture.launches().len(), 7);
    drop(collision);
    fixture.run(&["stop", id(busy)]).reply(true);
    fixture
        .run(&[
            "edit",
            id(busy),
            "--name",
            "Busy profile",
            "--country",
            "Lab",
            "--tags",
            "test,fixture",
        ])
        .reply(true);
    let edited_rows = Value::Array(fixture.rows(&["list"]));
    let edited = row(&edited_rows, id(busy));
    assert_eq!(edited["name"], "Busy profile");
    assert_eq!(edited["country"], "Lab");
    assert_eq!(edited["socks_port"], busy["socks_port"]);
    fixture.run(&["delete", id(busy), "--yes"]).reply(true);
    assert!(!fixture.rows(&["list"]).iter().any(|i| id(i) == id(busy)));

    // An upstream check failure must never emit raw engine diagnostics.
    let bad_dir = fixture.configs("bad-source", &[("reject", 99)]);
    let import = fixture.run(&["import", bad_dir.to_str().unwrap(), "--group", "reject"]);
    if import.status.success() {
        let profiles = import.reply(true);
        let bad = id(&profiles[0]);
        let refused = fixture.run(&["start", bad]).reply(false);
        assert_eq!(row(&refused, bad)["ok"], false);
    } else {
        import.reply(false);
    }
    assert!(
        fixture.root.path().join("rejections").exists(),
        "engine rejection was not exercised"
    );
    fixture.run(&["logs", "--all"]).reply(true);
    fixture.run(&["stop", "--all"]).reply(true);
    assert!(daemon.shutdown().status.success());
}

fn group_fixture_ports() -> (u16, u16) {
    let mut held = Vec::new();
    for port in (22000..=22999).rev() {
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            held.push((port, listener));
            if held.len() == 2 {
                return (held[0].0, held[1].0);
            }
        }
    }
    panic!("no free localhost group ports");
}

fn assert_blocked_group(group: &Value, socks: u16, http: u16) {
    assert_eq!(group["socks_url"], format!("socks5h://127.0.0.1:{socks}"));
    assert_eq!(
        group["http_connect_url"],
        format!("http://127.0.0.1:{http}")
    );
    assert_eq!(group["listener_active"], true);
    assert!(group["selected"].is_null());

    let canary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    canary.set_nonblocking(true).unwrap();
    let target = canary.local_addr().unwrap().port();
    let connect = |port| {
        let socket =
            TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), SHORT_TIMEOUT).unwrap();
        socket.set_read_timeout(Some(SHORT_TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(SHORT_TIMEOUT)).unwrap();
        socket
    };
    let mut client = connect(http);
    write!(
        client,
        "CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n"
    )
    .unwrap();
    let mut prefix = [0; 12];
    client.read_exact(&mut prefix).unwrap();
    assert_eq!(&prefix, b"HTTP/1.1 503");

    let mut client = connect(socks);
    client.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0]);
    let [hi, lo] = target.to_be_bytes();
    client
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
        .unwrap();
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 5);
    assert_ne!(reply[1], 0);
    assert_eq!(
        canary.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "blocked group must not dial the client destination on the host"
    );
}

fn id(row: &Value) -> &str {
    row["id"].as_str().expect("instance has a stable ID")
}

fn row<'a>(array: &'a Value, instance_id: &str) -> &'a Value {
    array
        .as_array()
        .expect("reply is an array")
        .iter()
        .find(|item| id(item) == instance_id)
        .expect("instance ID present in reply")
}

fn port(row: &Value, name: &str) -> u16 {
    row[name]
        .as_u64()
        .and_then(|number| u16::try_from(number).ok())
        .filter(|port| *port != 0)
        .expect("expected an assigned nonzero TCP port")
}

fn assert_open(row: &Value) {
    let addr = (Ipv4Addr::LOCALHOST, port(row, "socks_port")).into();
    TcpStream::connect_timeout(&addr, SHORT_TIMEOUT).expect("fixture SOCKS port is listening");
}
