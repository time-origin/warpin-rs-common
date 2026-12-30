use std::ffi::OsString;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::SelfUpdateError;
use crate::fs_utils::open_log_file_0600;

/// Immutable OS process identity captured before signaling so PID recycling can never hit an unrelated process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    #[cfg(target_os = "macos")]
    pub start_tvsec: u64,
    #[cfg(target_os = "macos")]
    pub start_tvusec: u64,
    #[cfg(target_os = "macos")]
    pub uid: u32,
}

/// Check whether `pid` is currently alive (returns `false` for `pid <= 1` and macOS zombie processes).
pub fn is_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(info) = query_macos_bsdinfo(pid) {
            return info.pbi_status != libc::SZOMB;
        }
        // Fallback: if `proc_pidinfo` failed with EPERM (another user's process), `kill(pid, 0)` distinguishes EPERM vs ESRCH.
        // SAFETY: `kill(pid, 0)` performs existence check only without sending any signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // SAFETY: `kill(pid, 0)` performs existence check only without sending any signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Query the process group ID (`pgid`) of `pid`, if accessible.
pub fn process_pgid(pid: u32) -> Option<u32> {
    if pid <= 1 {
        return None;
    }
    #[cfg(unix)]
    {
        // SAFETY: `getpgid` is a read-only syscall.
        let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
        if pgid > 0 {
            Some(pgid as u32)
        } else {
            None
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        None
    }
}

/// Capture the current process identity for `pid` if it is alive.
pub fn capture_process_identity(pid: u32) -> Option<ProcessIdentity> {
    if !is_pid_alive(pid) {
        return None;
    }

    #[cfg(target_os = "macos")]
    {
        let info = query_macos_bsdinfo(pid)?;
        if info.pbi_status == libc::SZOMB {
            return None;
        }
        Some(ProcessIdentity {
            pid,
            start_tvsec: info.pbi_start_tvsec,
            start_tvusec: info.pbi_start_tvusec,
            uid: info.pbi_uid,
        })
    }

    #[cfg(not(target_os = "macos"))]
    {
        Some(ProcessIdentity { pid })
    }
}

fn is_same_process_alive(expected: ProcessIdentity) -> bool {
    match capture_process_identity(expected.pid) {
        Some(current) => current == expected,
        None => false,
    }
}

#[cfg(target_os = "macos")]
fn query_macos_bsdinfo(pid: u32) -> Option<libc::proc_bsdinfo> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` points to properly sized zeroed storage for `PROC_PIDTBSDINFO`.
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast::<libc::c_void>(),
            size,
        )
    };
    if rc == size {
        // SAFETY: `proc_pidinfo` initialized the entire `proc_bsdinfo` struct.
        Some(unsafe { info.assume_init() })
    } else {
        None
    }
}

/// Wait up to `total_timeout` for `host_pid` to exit cleanly, sending one gentle `SIGTERM`
/// after `sigterm_after` if the exact same host process is still running.
pub fn wait_for_host_exit(
    host_pid: u32,
    total_timeout: Duration,
    sigterm_after: Duration,
) -> Result<(), SelfUpdateError> {
    if host_pid <= 1 {
        return Err(SelfUpdateError::InvalidArgument(format!(
            "refusing to target host_pid {host_pid} (must be > 1)"
        )));
    }
    if host_pid == std::process::id() {
        return Err(SelfUpdateError::InvalidArgument(
            "refusing to wait on or signal current updater PID".to_string(),
        ));
    }

    let initial_identity = capture_process_identity(host_pid);
    if initial_identity.is_none() && !is_pid_alive(host_pid) {
        // Process truly does not exist / already exited.
        return Ok(());
    }

    let started = Instant::now();
    let deadline = started + total_timeout;
    let mut sigterm_sent = false;

    loop {
        let still_alive = match initial_identity {
            Some(identity) => is_same_process_alive(identity),
            None => is_pid_alive(host_pid),
        };
        if !still_alive {
            return Ok(());
        }

        if !sigterm_sent
            && started.elapsed() >= sigterm_after
            && let Some(identity) = initial_identity
        {
            send_gentle_sigterm_if_owned(identity);
            sigterm_sent = true;
        }

        if Instant::now() >= deadline {
            return Err(SelfUpdateError::HostStillRunning {
                pid: host_pid,
                timeout_secs: total_timeout.as_secs().max(1),
            });
        }

        std::thread::sleep(Duration::from_millis(50));
    }
}

fn send_gentle_sigterm_if_owned(identity: ProcessIdentity) {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `geteuid` is always safe.
        let my_uid = unsafe { libc::geteuid() };
        if identity.uid != my_uid {
            tracing::warn!(
                pid = identity.pid,
                target_uid = identity.uid,
                my_uid,
                "refusing to signal host_pid owned by a different UID"
            );
            return;
        }
    }

    #[cfg(unix)]
    {
        if !is_same_process_alive(identity) {
            return;
        }
        // SAFETY: `identity.pid > 1` and verified non-self & matching start-time identity.
        let rc = unsafe { libc::kill(identity.pid as libc::pid_t, libc::SIGTERM) };
        if rc == 0 {
            tracing::info!(pid = identity.pid, "sent SIGTERM to running host process");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = identity;
    }
}

/// Spawn a completely detached command in a new OS session (`setsid()`) with stdin=/dev/null
/// and stdout/stderr redirected to `log_path` (`0600`).
/// Spawns a tiny background reaper thread so long-lived callers do not accumulate zombies.
pub fn spawn_detached_with_log(
    program: &Path,
    args: &[OsString],
    log_path: &Path,
    truncate_log: bool,
) -> Result<u32, SelfUpdateError> {
    let stdout_file = open_log_file_0600(log_path, truncate_log)?;
    let stderr_file = stdout_file
        .try_clone()
        .map_err(|e| SelfUpdateError::io("clone log file descriptor", e))?;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid()` is async-signal-safe per POSIX.1-2008.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| SelfUpdateError::io(format!("spawn detached '{}'", program.display()), e))?;
    let pid = child.id();

    let _ = std::thread::Builder::new()
        .name(format!("warpin-reaper-{pid}"))
        .spawn(move || {
            let _ = child.wait();
        });

    Ok(pid)
}

/// Spawn the candidate executable directly in its own detached session/process-group (`setsid()`),
/// keeping the [`Child`] handle so the watchdog can detect early exit via `try_wait()` and
/// cleanly terminate the entire candidate process group on timeout.
pub fn spawn_candidate_monitored(
    executable: &Path,
    args: &[OsString],
    boot_log_path: &Path,
) -> Result<Child, SelfUpdateError> {
    let stdout_file = open_log_file_0600(boot_log_path, true)?;
    let stderr_file = stdout_file
        .try_clone()
        .map_err(|e| SelfUpdateError::io("clone boot log descriptor", e))?;

    let mut cmd = Command::new(executable);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid()` is async-signal-safe per POSIX.1-2008 and creates a new
        // process group `pgid == child_pid` while keeping the caller as direct parent.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    cmd.spawn()
        .map_err(|e| SelfUpdateError::io(format!("spawn candidate '{}'", executable.display()), e))
}

/// Hand an already-verified running `Child` to a tiny background reaper thread so in-process
/// callers do not leave zombies when the child later exits.
pub fn detach_and_reap_in_background(mut child: Child) {
    let pid = child.id();
    let _ = std::thread::Builder::new()
        .name(format!("warpin-cand-reaper-{pid}"))
        .spawn(move || {
            let _ = child.wait();
        });
}

/// Terminate the candidate's entire process group (`SIGTERM` -> `SIGKILL` within `max_wait`, <= 2s)
/// and reap the direct child process.
pub fn terminate_process_group_and_reap(child: &mut Child, max_wait: Duration) {
    let pid = child.id();
    let capped = max_wait.min(Duration::from_secs(2));
    let sigterm_budget = capped.mul_f32(0.75);

    #[cfg(unix)]
    if pid > 1 && pid != std::process::id() {
        // SAFETY: `pid > 1` is the candidate's session/pgid leader created via `setsid()`.
        let _ = unsafe { libc::killpg(pid as libc::pid_t, libc::SIGTERM) };
    }

    let term_deadline = Instant::now() + sigterm_budget;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                // Also ensure any lingering background members in the pgid are cleaned up.
                killpg_sigkill(pid);
                return;
            }
            Ok(None) => {
                if Instant::now() >= term_deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break,
        }
    }

    killpg_sigkill(pid);
    let _ = child.kill();

    let reap_deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                if Instant::now() >= reap_deadline {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Clean up any lingering helper subprocesses in `pgid` after the leader has already exited.
pub fn cleanup_stray_process_group(pgid: u32) {
    #[cfg(unix)]
    if pgid > 1 && pgid != std::process::id() {
        // SAFETY: `pgid > 1` is the candidate's isolated process group.
        let rc = unsafe { libc::killpg(pgid as libc::pid_t, libc::SIGTERM) };
        if rc == 0 {
            std::thread::sleep(Duration::from_millis(100));
            killpg_sigkill(pgid);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}

fn killpg_sigkill(pgid: u32) {
    #[cfg(unix)]
    if pgid > 1 && pgid != std::process::id() {
        // SAFETY: `pgid > 1` and distinct from current updater PID.
        let _ = unsafe { libc::killpg(pgid as libc::pid_t, libc::SIGKILL) };
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}
