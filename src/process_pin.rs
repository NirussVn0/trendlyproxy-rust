//! Pin the exact owned engine process independently of the runtime mutex.
//! A PID alone is not identity: keep a pidfd/duplicated child process handle
//! and check both before and immediately after connecting to its local port.
use anyhow::{Context, Result, ensure};
use tokio::process::Child;

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle};

pub(crate) struct ProcessPin {
    #[cfg(target_os = "linux")]
    handle: OwnedFd,
    #[cfg(windows)]
    handle: OwnedHandle,
}
impl ProcessPin {
    pub(crate) fn capture(child: &Child) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            // Caller exclusively owns the Child; its unreaped PID cannot be
            // reused while acquiring this pidfd. No host-wide PID scan.
            let pid = child.id().context("engine process unavailable")?;
            // SAFETY: pidfd_open has two integer arguments and returns an
            // owned fd if nonnegative. Convert only the successful result.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
            ensure!(fd >= 0, "engine process pin unavailable");
            let fd = i32::try_from(fd).context("invalid engine process pin")?;
            let handle = unsafe { OwnedFd::from_raw_fd(fd) };
            let pin = Self { handle };
            ensure!(pin.alive(), "engine process exited before pin");
            Ok(pin)
        }
        #[cfg(windows)]
        {
            let raw = child.raw_handle().context("engine process unavailable")?;
            // SAFETY: Child still owns this handle for the duration of the
            // borrow; cloning duplicates it into independent OwnedHandle.
            let handle = unsafe { BorrowedHandle::borrow_raw(raw) }
                .try_clone_to_owned()
                .context("duplicate engine process pin")?;
            let pin = Self { handle };
            ensure!(pin.alive(), "engine process exited before pin");
            Ok(pin)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = child;
            anyhow::bail!("engine process pin unsupported on this platform")
        }
    }
    pub(crate) fn alive(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            let mut poll = libc::pollfd {
                fd: self.handle.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid pointer to one pollfd; zero timeout never blocks.
            (unsafe { libc::poll(&mut poll, 1, 0) }) == 0
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
            use windows_sys::Win32::System::Threading::WaitForSingleObject;
            // SAFETY: cloned process handle is owned during the call.
            (unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) }) == WAIT_TIMEOUT
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            false
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[tokio::test]
    async fn pin_tracks_exact_owned_child_and_exit() {
        let mut child = tokio::process::Command::new("/bin/sleep")
            .arg("60")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pin = ProcessPin::capture(&child).unwrap();
        assert!(pin.alive());
        child.kill().await.unwrap();
        assert!(!pin.alive());
    }
}
