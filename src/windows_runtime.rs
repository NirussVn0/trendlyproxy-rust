//! Windows-native owner-only local IPC and process containment.
//! Native acceptance is required; no TCP management fallback is provided.
use crate::platform_fs::{
    current_user_sid_string, open_private_lock, private_dir, private_security_attributes,
    trusted_directory, verify_private_pipe,
};
use anyhow::{Context, Result, bail, ensure};
use std::{fs::File, os::windows::io::AsRawHandle, path::Path, time::Duration};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle, SECURITY_IDENTIFICATION,
    },
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        Pipes::WaitNamedPipeW,
        Threading::GetCurrentProcess,
    },
};

fn pipe_name(state: &Path) -> Result<String> {
    // Validate the entire path and owner-private directory before use. A
    // physical NTFS directory identity prevents case/8.3 alias mismatch.
    let checked = trusted_directory(state, false)?;
    let dir = private_dir(&checked)?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(dir.as_raw_handle(), &mut info) } == 0 {
        bail!("cannot identify private state directory");
    }
    let mut hash = 0xcbf29ce484222325u64;
    let identity = [
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ];
    for byte in identity
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .chain(current_user_sid_string()?.bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Ok(format!(r"\\.\pipe\TrendProxy-{hash:016x}"))
}
// main prints the outer error only. Keep stage and code in that message,
// without printing the pipe name, state path, SID, or arbitrary error chain.
fn pipe_error(stage: &str, error: std::io::Error) -> anyhow::Error {
    let detail = match error.raw_os_error() {
        Some(code) => format!("Win32 {code}"),
        None => format!("{:?}", error.kind()),
    };
    anyhow::Error::new(error).context(format!("{stage} ({detail})"))
}

fn new_pipe(name: &str, first: bool) -> Result<NamedPipeServer> {
    let mut attributes = private_security_attributes(false)?;
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: SECURITY_ATTRIBUTES and its owned DACL remain alive during creation.
    // The server uses the protected current-user ACL; default Windows pipe ACL
    // is deliberately not used.
    let server = unsafe {
        options.create_with_security_attributes_raw(name, attributes.as_mut_ptr().cast())
    }
    .map_err(|error| {
        pipe_error(
            if first {
                "cannot bind first owner-only control pipe (occupied name or OS refusal)"
            } else {
                "cannot create next owner-only control pipe instance"
            },
            error,
        )
    })?;
    verify_private_pipe(server.as_raw_handle())
        .map_err(|error| pipe_error("control pipe owner/DACL validation failed", error))?;
    Ok(server)
}
pub type Stream = NamedPipeServer;
pub struct LocalListener {
    name: String,
    next: NamedPipeServer,
}
/// A listener that has been closed by its owner, but whose underlying OS
/// name may still exist while Tokio/Mio finishes overlapped I/O.
pub struct PipeTeardown {
    name: String,
}

impl PipeTeardown {
    pub async fn wait(self) -> Result<()> {
        self.wait_for(Duration::from_secs(3)).await
    }

    async fn wait_for(self, limit: Duration) -> Result<()> {
        let name: Vec<u16> = self.name.encode_utf16().chain(Some(0)).collect();
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            // SAFETY: NUL-terminated immutable UTF-16 name, no handle opened.
            // An explicit 1ms timeout avoids the server's default wait time.
            let available = unsafe { WaitNamedPipeW(name.as_ptr(), 1) } != 0;
            let observed = if available {
                "available"
            } else {
                let error = std::io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(code) if code == ERROR_FILE_NOT_FOUND as i32 => return Ok(()),
                    Some(code) if code == ERROR_SEM_TIMEOUT as i32 => "timeout (Win32 121)",
                    Some(code) if code == ERROR_PIPE_BUSY as i32 => "busy (Win32 231)",
                    _ => {
                        return Err(pipe_error(
                            "cannot confirm owner control pipe teardown",
                            error,
                        ));
                    }
                }
            };
            // A successful wait or busy/timeout means the previously owned
            // name still exists, not that creation is safe. Never open it or
            // retry CreateNamedPipe with ambiguous ACCESS_DENIED.
            ensure!(
                tokio::time::Instant::now() < deadline,
                "owner control pipe still exists after bounded teardown: {observed}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

pub fn acquire_daemon_lock(state: &Path) -> Result<File> {
    let lock = open_private_lock(&state.join("daemon.lock"), true)?;
    lock.try_lock().context("another daemon owns state")?;
    Ok(lock)
}
impl LocalListener {
    pub fn bind(state: &Path) -> Result<Self> {
        let name = pipe_name(state)?;
        let next = new_pipe(&name, true)?;
        Ok(Self { name, next })
    }
    /// Stop admitting clients immediately. The returned barrier must be
    /// awaited after admitted streams drain, before the owner lock is released.
    pub fn close(self) -> PipeTeardown {
        let Self { name, next } = self;
        drop(next);
        PipeTeardown { name }
    }
    pub async fn accept(&mut self) -> Result<Option<Stream>> {
        self.next
            .connect()
            .await
            .context("control pipe connect failed")?;
        // Create the next listener before handing off this connected handle.
        // Never create an unsecured fallback instance when the ACL fails.
        let next = new_pipe(&self.name, false)?;
        Ok(Some(std::mem::replace(&mut self.next, next)))
    }
}
pub async fn connect(state: &Path) -> Result<NamedPipeClient> {
    let name = pipe_name(state)?;
    let start = tokio::time::Instant::now();
    loop {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&name)
        {
            Ok(client) => {
                // A hostile local process could precreate a guessed pipe.
                // Verify the owner and protected DACL before transmitting even
                // a single request byte.
                verify_private_pipe(client.as_raw_handle())?;
                return Ok(client);
            }
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && start.elapsed() < Duration::from_secs(3) =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e).context("daemon unavailable; run trendproxy daemon"),
        }
    }
}

/// Enroll the daemon itself before any engine can launch; children inherit the
/// same job. The non-inheritable job handle is intentionally kept until process
/// exit, at which point Windows terminates remaining job members. Assignment
/// can be denied by a containing job; fail closed before any child is launched.
pub fn contain_daemon_process() -> Result<()> {
    // SAFETY: Win32 handle creation with null security attrs is non-inheritable;
    // no user-controlled name, and all subsequent structs are initialized POD.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        bail!("cannot create Windows child job");
    }
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let configured = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&limits) as u32,
        )
    };
    if configured == 0 {
        unsafe { CloseHandle(job) };
        bail!("cannot configure Windows child job");
    }
    let assigned = unsafe { AssignProcessToJobObject(job, GetCurrentProcess()) };
    if assigned == 0 {
        unsafe { CloseHandle(job) };
        bail!("cannot contain daemon in Windows job; refusing engine launch");
    }
    // Do not close this handle while the daemon is alive: that would kill the
    // daemon/job members. Windows closes process handles at normal or abrupt
    // exit; the handle is never inherited or exposed to another process.
    ensure!(!job.is_null(), "Windows child job unavailable");
    Ok(())
}

/// Explicit per-user background invocation, not a service or startup task.
/// A fresh console lets upstream wgproxyrs install the Windows CTRL-C handler;
/// closing the caller's terminal does not close this separate console.
pub async fn detach_daemon(state: &Path, engine: &Path, probe_url: Option<&str>) -> Result<()> {
    use crate::daemon::{self, Request};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::System::Threading::CREATE_NEW_CONSOLE;
    // Resolve even relative explicit paths on the invoking side.
    let state = std::path::absolute(state)?;
    if let Ok(reply) = tokio::time::timeout(
        Duration::from_secs(2),
        daemon::request(&state, Request::Ping),
    )
    .await
        && let Ok(reply) = reply
        && reply.ok
    {
        println!(
            "{}",
            serde_json::json!({"status":"already_running","pid":reply.data["pid"]})
        );
        return Ok(());
    }
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("--state-dir")
        .arg(&state)
        .arg("--engine")
        .arg(engine)
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NEW_CONSOLE);
    if let Some(url) = probe_url {
        command.arg("--probe-url").arg(url);
    }
    let mut child = command.spawn().context("cannot launch detached daemon")?;
    let pid = child.id();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if child.try_wait()?.is_some() {
            bail!("daemon exited before private IPC became ready");
        }
        if let Ok(Ok(reply)) = tokio::time::timeout(
            Duration::from_secs(1),
            daemon::request(&state, Request::Ping),
        )
        .await
            && reply.ok
            && reply.data["pid"].as_u64() == Some(u64::from(pid))
        {
            // The new console/Job Object and verified owner-only IPC now belong
            // to the daemon, so ownership transfers without a forced kill.
            println!("{}", serde_json::json!({"status":"running","pid":pid}));
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("detached daemon did not confirm private IPC; child reaped");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn owner_only_named_pipe_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let _registry = crate::registry::Registry::open(&state).unwrap();
        let owner = acquire_daemon_lock(&state).unwrap();
        assert!(acquire_daemon_lock(&state).is_err());
        let mut listener = LocalListener::bind(&state).unwrap();
        let duplicate = LocalListener::bind(&state)
            .err()
            .expect("duplicate first bind must fail");
        assert_eq!(
            duplicate
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32),
            "{duplicate:#}"
        );
        let client_state = state.clone();
        let client = tokio::spawn(async move {
            let mut stream = connect(&client_state).await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            let mut got = [0; 5];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"world");
        });
        let mut stream = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // Stop accepting while the admitted stream drains. The Windows
        // ownership file still fences a successor, independently of IPC.
        let closing = listener.close();
        assert!(acquire_daemon_lock(&state).is_err());
        let mut got = [0; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        stream.write_all(b"world").await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), client)
            .await
            .unwrap()
            .unwrap();
        drop(stream);
        closing
            .wait()
            .await
            .unwrap_or_else(|error| panic!("owned pipe teardown: {error:#}"));
        assert!(acquire_daemon_lock(&state).is_err());
        drop(owner);
        let _successor = acquire_daemon_lock(&state).unwrap();
        LocalListener::bind(&state).unwrap_or_else(|error| panic!("successor bind: {error:#}"));
    }
}

#[cfg(test)]
mod teardown_tests {
    use super::*;

    #[tokio::test]
    async fn pending_accept_restarts_under_owner_fence() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let _registry = crate::registry::Registry::open(&state).unwrap();
        for _ in 0..20 {
            let owner = acquire_daemon_lock(&state).unwrap();
            let mut listener = LocalListener::bind(&state)
                .unwrap_or_else(|error| panic!("restart bind: {error:#}"));
            // Poll connect to leave a real overlapped accept pending, then cancel it.
            assert!(
                tokio::time::timeout(Duration::from_millis(10), listener.accept())
                    .await
                    .is_err()
            );
            listener.close().wait().await.unwrap();
            assert!(acquire_daemon_lock(&state).is_err());
            drop(owner);
        }
    }

    #[tokio::test]
    async fn existing_name_is_not_reclaimed_or_admitted_as_successor() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let _registry = crate::registry::Registry::open(&state).unwrap();
        let _owner = acquire_daemon_lock(&state).unwrap();
        let listener = LocalListener::bind(&state).unwrap();
        let name = listener.name.clone();
        // Negative control: simulate a surviving handle or squatter with the
        // exact name. Even a correct owner ACL cannot grant first-instance status.
        let retained = new_pipe(&name, false).unwrap();
        let start = tokio::time::Instant::now();
        let error = listener
            .close()
            .wait_for(Duration::from_millis(70))
            .await
            .expect_err("held instance must block teardown");
        assert!(
            error
                .to_string()
                .starts_with("owner control pipe still exists after bounded teardown:"),
            "{error:#}"
        );
        assert!(start.elapsed() >= Duration::from_millis(70));
        let err = LocalListener::bind(&state)
            .err()
            .expect("stale pipe must not be reclaimed");
        assert_eq!(
            err.downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32),
            "{err:#}"
        );
        assert!(acquire_daemon_lock(&state).is_err());
        drop(retained);
        PipeTeardown { name }.wait().await.unwrap();
        LocalListener::bind(&state)
            .unwrap_or_else(|error| panic!("bind after genuine close: {error:#}"));
    }
}
