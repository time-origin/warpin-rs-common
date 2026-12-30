use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::SelfUpdateError;
use crate::fs_utils::{open_log_file_0600, path_is_strictly_within};

/// Maximum valid POSIX PID (`i32::MAX` as `u32`), preventing signed `pid_t` wraparound (`u32::MAX -> -1`).
pub const MAX_VALID_PID: u32 = i32::MAX as u32;

/// Validate that a PID is strictly in `2..=MAX_VALID_PID`.
pub fn validate_pid(pid: u32, label: &str) -> Result<(), SelfUpdateError> {
    if pid <= 1 || pid > MAX_VALID_PID {
        return Err(SelfUpdateError::InvalidArgument(format!(
            "{label} {pid} is invalid (must be in 2..={MAX_VALID_PID})"
        )));
    }
    Ok(())
}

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

impl ProcessIdentity {
    /// Return process creation time in microseconds since Unix epoch when available (macOS).
    pub fn started_at_us(&self) -> Option<u64> {
        #[cfg(target_os = "macos")]
        {
            Some(
                self.start_tvsec
                    .saturating_mul(1_000_000)
                    .saturating_add(self.start_tvusec),
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }
}

/// Check whether `pid` is currently alive (returns `false` for `pid <= 1`, `pid > MAX_VALID_PID`,
/// and macOS zombie processes).
pub fn is_pid_alive(pid: u32) -> bool {
    if pid <= 1 || pid > MAX_VALID_PID {
        return false;
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(info) = query_macos_bsdinfo(pid) {
            return info.pbi_status != libc::SZOMB;
        }
        // Fallback: if `proc_pidinfo` failed with EPERM (another user's process), `kill(pid, 0)` distinguishes EPERM vs ESRCH.
        // SAFETY: `pid` is validated in `2..=i32::MAX`; `kill(pid, 0)` performs existence check only.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // SAFETY: `pid` is validated in `2..=i32::MAX`; `kill(pid, 0)` performs existence check only.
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

/// Query the process group ID (`pgid`) of `pid`, if accessible and valid.
pub fn process_pgid(pid: u32) -> Option<u32> {
    if pid <= 1 || pid > MAX_VALID_PID {
        return None;
    }
    #[cfg(unix)]
    {
        // SAFETY: `pid` is validated in `2..=i32::MAX`; `getpgid` is read-only.
        let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
        if pgid > 1 {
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

/// Query the current process's own PGID.
#[cfg(unix)]
fn current_pgid() -> u32 {
    // SAFETY: `getpgrp` is always safe.
    let pgid = unsafe { libc::getpgrp() };
    if pgid > 0 { pgid as u32 } else { 0 }
}

/// Query the executable path of `pid` on macOS via `libc::proc_pidpath`.
pub fn query_process_executable_path(pid: u32) -> Option<PathBuf> {
    if pid <= 1 || pid > MAX_VALID_PID {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `buf` has size `PROC_PIDPATHINFO_MAXSIZE` (4096 bytes) as required by `proc_pidpath`.
        let rc = unsafe {
            libc::proc_pidpath(
                pid as libc::c_int,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len() as u32,
            )
        };
        if rc <= 0 {
            return None;
        }
        let len = (rc as usize).min(buf.len());
        let nul_pos = buf[..len].iter().position(|b| *b == 0).unwrap_or(len);
        if nul_pos == 0 {
            return None;
        }
        Some(PathBuf::from(OsString::from_vec(buf[..nul_pos].to_vec())))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

/// Capture the current process identity for `pid` if it is alive and inspectable.
pub fn capture_process_identity(pid: u32) -> Option<ProcessIdentity> {
    if pid <= 1 || pid > MAX_VALID_PID {
        return None;
    }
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

/// Capture `host_started_at_us` for `host_pid` if it is alive and (on macOS) its executable
/// actually resides inside `expected_bundle_path`.
pub fn capture_matching_host_started_at_us(
    host_pid: u32,
    expected_bundle_path: &Path,
) -> Option<u64> {
    let identity = capture_process_identity(host_pid)?;
    if !process_matches_bundle(host_pid, expected_bundle_path) {
        return None;
    }
    identity.started_at_us()
}

fn process_matches_bundle(pid: u32, expected_bundle_path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let Some(exe_path) = query_process_executable_path(pid) else {
            return false;
        };
        path_is_strictly_within(&exe_path, expected_bundle_path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pid, expected_bundle_path);
        true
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
    if pid <= 1 || pid > MAX_VALID_PID {
        return None;
    }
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
/// after `sigterm_after` ONLY if the live process still matches:
/// - the same UID,
/// - `expected_started_at_us` (when captured), and
/// - on macOS, an executable path (`proc_pidpath`) residing strictly inside `expected_bundle_path`.
///
/// If the PID has already exited or been recycled by an unrelated process, returns `Ok(())`
/// without ever signaling the unrelated process.
pub fn wait_for_host_exit(
    host_pid: u32,
    expected_bundle_path: &Path,
    expected_started_at_us: Option<u64>,
    total_timeout: Duration,
    sigterm_after: Duration,
) -> Result<(), SelfUpdateError> {
    validate_pid(host_pid, "host_pid")?;
    if host_pid == std::process::id() {
        return Err(SelfUpdateError::InvalidArgument(
            "refusing to wait on or signal current updater PID".to_string(),
        ));
    }

    let initial_identity = capture_process_identity(host_pid);
    match initial_identity {
        None => {
            if !is_pid_alive(host_pid) {
                return Ok(());
            }
            // Process exists but `proc_pidinfo` returned EPERM (different UID).
            if expected_started_at_us.is_some() {
                // Previously owned by our UID, now owned by another UID -> recycled PID.
                tracing::warn!(
                    pid = host_pid,
                    "host_pid is now owned by another UID (PID recycled); not signaling"
                );
                return Ok(());
            }
            // Unknown prior ownership: fail closed without ever signaling.
            Err(SelfUpdateError::HostStillRunning {
                pid: host_pid,
                timeout_secs: total_timeout.as_secs().max(1),
            })
        }
        Some(identity) => {
            if let (Some(expected_us), Some(actual_us)) =
                (expected_started_at_us, identity.started_at_us())
                && actual_us != expected_us
            {
                tracing::warn!(
                    pid = host_pid,
                    expected_us,
                    actual_us,
                    "host_pid start timestamp changed (PID recycled); treating host as exited"
                );
                return Ok(());
            }

            if !process_matches_bundle(host_pid, expected_bundle_path) {
                tracing::warn!(
                    pid = host_pid,
                    bundle = %expected_bundle_path.display(),
                    "host_pid executable does not reside inside target bundle; refusing to signal unrelated process"
                );
                return Ok(());
            }

            let started = Instant::now();
            let deadline = started + total_timeout;
            let mut sigterm_sent = false;

            loop {
                if !is_same_process_alive(identity) {
                    return Ok(());
                }

                if !sigterm_sent && started.elapsed() >= sigterm_after {
                    send_gentle_sigterm_if_verified(identity, expected_bundle_path);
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
    }
}

fn send_gentle_sigterm_if_verified(identity: ProcessIdentity, expected_bundle_path: &Path) {
    if identity.pid <= 1 || identity.pid > MAX_VALID_PID || identity.pid == std::process::id() {
        return;
    }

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
        if !is_same_process_alive(identity) || !process_matches_bundle(identity.pid, expected_bundle_path) {
            return;
        }
        // SAFETY: `identity.pid` is in `2..=i32::MAX`, verified non-self, same UID, same start-time,
        // and executable path resides inside `expected_bundle_path`.
        let rc = unsafe { libc::kill(identity.pid as libc::pid_t, libc::SIGTERM) };
        if rc == 0 {
            tracing::info!(pid = identity.pid, "sent SIGTERM to verified host process");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (identity, expected_bundle_path);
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

/// Safe check verifying `pgid` is strictly in `2..=MAX_VALID_PID`, not our own PID, and not our own PGID.
#[cfg(unix)]
fn is_safe_target_pgid(pgid: u32) -> bool {
    pgid > 1 && pgid <= MAX_VALID_PID && pgid != std::process::id() && pgid != current_pgid()
}

/// Terminate the candidate's entire process group (`SIGTERM` -> `SIGKILL` within `max_wait`, <= 2s)
/// and reap the direct child process.
pub fn terminate_process_group_and_reap(child: &mut Child, max_wait: Duration) {
    let pid = child.id();
    let capped = max_wait.min(Duration::from_secs(2));
    let sigterm_budget = capped.mul_f32(0.75);

    #[cfg(unix)]
    if is_safe_target_pgid(pid) {
        // SAFETY: `pid` is validated in `2..=i32::MAX`, distinct from our PID and PGID,
        // and is the candidate's isolated session/pgid leader created via `setsid()`.
        let _ = unsafe { libc::killpg(pid as libc::pid_t, libc::SIGTERM) };
    }

    let term_deadline = Instant::now() + sigterm_budget;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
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
    if is_safe_target_pgid(pgid) {
        // SAFETY: `pgid` is validated in `2..=i32::MAX`, distinct from our PID and PGID.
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
    if is_safe_target_pgid(pgid) {
        // SAFETY: `pgid` is validated in `2..=i32::MAX`, distinct from our PID and PGID.
        let _ = unsafe { libc::killpg(pgid as libc::pid_t, libc::SIGKILL) };
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_and_overflow_pids() {
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(1));
        assert!(!is_pid_alive(u32::MAX));
        assert!(!is_pid_alive((i32::MAX as u32) + 1));

        assert!(process_pgid(0).is_none());
        assert!(process_pgid(1).is_none());
        assert!(process_pgid(u32::MAX).is_none());

        assert!(validate_pid(0, "pid").is_err());
        assert!(validate_pid(1, "pid").is_err());
        assert!(validate_pid(u32::MAX, "pid").is_err());
        assert!(validate_pid((i32::MAX as u32) + 1, "pid").is_err());
        assert!(validate_pid(std::process::id(), "pid").is_ok());
    }
}
