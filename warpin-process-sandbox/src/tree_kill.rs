//! Process-group isolation, descendant PID enumeration, and bounded sub-2s process-tree cleanup.

/// Outcome of terminating a process tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeKillResult {
    pub killed_pids_count: usize,
    pub forced_sigkill: bool,
    pub duration_ms: u64,
    pub remaining_pids: Vec<u32>,
}

#[cfg(unix)]
mod unix_impl {
    #[cfg(not(target_os = "macos"))]
    use std::collections::HashMap;
    use std::collections::{BTreeSet, VecDeque};
    #[cfg(not(target_os = "macos"))]
    use std::process::Command as StdCommand;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::sync::Notify;

    use super::TreeKillResult;

    /// Converts a positive `u32` PID into a safe `libc::pid_t` (`> 0`, no `i32` wrap to `-1`).
    pub(crate) fn to_positive_pid_t(pid: u32) -> Option<libc::pid_t> {
        if pid == 0 {
            return None;
        }
        let converted = libc::pid_t::try_from(pid).ok()?;
        (converted > 0).then_some(converted)
    }

    /// Converts a safe process-group/kill target (`> 1`, preventing `kill(0)` or `kill(-1)`).
    pub(crate) fn to_killable_pid_t(pid: u32) -> Option<libc::pid_t> {
        let converted = to_positive_pid_t(pid)?;
        (converted > 1).then_some(converted)
    }

    /// Configures a `tokio::process::Command` to start in its own Unix process group (`pgid == pid`).
    pub fn configure_isolated_process_group(cmd: &mut tokio::process::Command) {
        cmd.process_group(0);
    }

    /// Returns `true` if `pid` is a valid positive PID currently in the OS process table (`kill(pid, 0)`).
    pub fn is_pid_alive(pid: u32) -> bool {
        let Some(pid_t) = to_positive_pid_t(pid) else {
            return false;
        };
        // SAFETY: `pid_t > 0` and signal 0 only checks process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid_t, 0) };
        if rc == 0 {
            return true;
        }
        matches!(std::io::Error::last_os_error().raw_os_error(), Some(code) if code == libc::EPERM)
    }

    /// Enumerates live (non-zombie) descendants and process-group members.
    ///
    /// When `root_reaped` is `true`, `root_pid` itself is NOT queried (avoiding any match against
    /// an unrelated process that recycled `root_pid`); only live members still belonging to `pgid`
    /// and their descendants are returned.
    #[cfg(target_os = "macos")]
    pub fn enumerate_descendant_pids(root_pid: u32, pgid: u32, root_reaped: bool) -> Vec<u32> {
        use std::mem::size_of;

        fn is_non_zombie_macos(pid: u32) -> bool {
            let Some(pid_t) = to_positive_pid_t(pid) else {
                return false;
            };
            let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
            let expected = size_of::<libc::proc_bsdshortinfo>() as libc::c_int;
            // SAFETY: `info` is validly sized for `PROC_PIDT_SHORTBSDINFO`.
            let rc = unsafe {
                libc::proc_pidinfo(
                    pid_t,
                    libc::PROC_PIDT_SHORTBSDINFO,
                    0,
                    (&mut info as *mut libc::proc_bsdshortinfo).cast(),
                    expected,
                )
            };
            rc >= expected && info.pbsi_status != libc::SZOMB
        }

        fn list_pgrp_pids_macos(pgid_t: libc::pid_t) -> Vec<u32> {
            let mut cap: usize = 256;
            loop {
                let mut buf = vec![0 as libc::pid_t; cap];
                let bytes = (buf.len() * size_of::<libc::pid_t>()) as libc::c_int;
                // SAFETY: `buf` is a writable `pid_t` buffer of `bytes` bytes.
                let count =
                    unsafe { libc::proc_listpgrppids(pgid_t, buf.as_mut_ptr().cast(), bytes) };
                if count <= 0 {
                    return Vec::new();
                }
                let n = count as usize;
                if n >= buf.len() && cap < 16_384 {
                    cap *= 2;
                    continue;
                }
                return buf
                    .into_iter()
                    .take(n.min(cap))
                    .filter_map(|p| (p > 0).then_some(p as u32))
                    .collect();
            }
        }

        fn list_child_pids_macos(ppid_t: libc::pid_t) -> Vec<u32> {
            let mut cap: usize = 256;
            loop {
                let mut buf = vec![0 as libc::pid_t; cap];
                let bytes = (buf.len() * size_of::<libc::pid_t>()) as libc::c_int;
                // SAFETY: `buf` is a writable `pid_t` buffer of `bytes` bytes.
                let count =
                    unsafe { libc::proc_listchildpids(ppid_t, buf.as_mut_ptr().cast(), bytes) };
                if count <= 0 {
                    return Vec::new();
                }
                let n = count as usize;
                if n >= buf.len() && cap < 16_384 {
                    cap *= 2;
                    continue;
                }
                return buf
                    .into_iter()
                    .take(n.min(cap))
                    .filter_map(|p| (p > 0).then_some(p as u32))
                    .collect();
            }
        }

        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();

        if !root_reaped && is_non_zombie_macos(root_pid) {
            visited.insert(root_pid);
            queue.push_back(root_pid);
        }

        if let Some(pgid_t) = to_killable_pid_t(pgid) {
            for member in list_pgrp_pids_macos(pgid_t) {
                if is_non_zombie_macos(member) && visited.insert(member) {
                    queue.push_back(member);
                }
            }
        }

        while let Some(current) = queue.pop_front() {
            if let Some(cur_t) = to_positive_pid_t(current) {
                for child in list_child_pids_macos(cur_t) {
                    if is_non_zombie_macos(child) && visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }

        visited.into_iter().collect()
    }

    #[cfg(target_os = "linux")]
    pub fn enumerate_descendant_pids(root_pid: u32, pgid: u32, root_reaped: bool) -> Vec<u32> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return enumerate_descendant_pids_via_ps(root_pid, pgid, root_reaped);
        };

        let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut alive_non_zombie: BTreeSet<u32> = BTreeSet::new();
        let mut pgid_members: Vec<u32> = Vec::new();

        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            if to_positive_pid_t(pid).is_none() {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let Some(rparen) = stat.rfind(')') else {
                continue;
            };
            let rest = stat.get(rparen + 1..).unwrap_or("");
            let mut fields = rest.split_whitespace();
            let state = fields.next().unwrap_or("");
            if state == "Z" || state == "X" {
                continue;
            }
            let (Some(ppid_s), Some(pgid_s)) = (fields.next(), fields.next()) else {
                continue;
            };
            let (Ok(ppid), Ok(proc_pgid)) = (ppid_s.parse::<u32>(), pgid_s.parse::<u32>()) else {
                continue;
            };

            alive_non_zombie.insert(pid);
            children_by_ppid.entry(ppid).or_default().push(pid);
            if to_killable_pid_t(pgid).is_some() && proc_pgid == pgid {
                pgid_members.push(pid);
            }
        }

        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();

        if !root_reaped && alive_non_zombie.contains(&root_pid) {
            visited.insert(root_pid);
            queue.push_back(root_pid);
        }
        for member in pgid_members {
            if visited.insert(member) {
                queue.push_back(member);
            }
        }

        while let Some(current) = queue.pop_front() {
            if let Some(children) = children_by_ppid.get(&current) {
                for &child in children {
                    if visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }

        visited.into_iter().collect()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    pub fn enumerate_descendant_pids(root_pid: u32, pgid: u32, root_reaped: bool) -> Vec<u32> {
        enumerate_descendant_pids_via_ps(root_pid, pgid, root_reaped)
    }

    #[cfg(not(target_os = "macos"))]
    fn enumerate_descendant_pids_via_ps(root_pid: u32, pgid: u32, root_reaped: bool) -> Vec<u32> {
        let output = match StdCommand::new("ps")
            .args(["-axo", "pid=,ppid=,pgid=,stat="])
            .output()
        {
            Ok(out) if out.status.success() => out,
            _ => {
                return if !root_reaped && is_pid_alive(root_pid) {
                    vec![root_pid]
                } else {
                    Vec::new()
                };
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut alive_non_zombie: BTreeSet<u32> = BTreeSet::new();
        let mut pgid_members: Vec<u32> = Vec::new();

        for line in stdout.lines() {
            let mut parts = line.split_whitespace();
            let Some(pid_s) = parts.next() else {
                continue;
            };
            let Some(ppid_s) = parts.next() else {
                continue;
            };
            let Some(pgid_s) = parts.next() else {
                continue;
            };
            let stat = parts.next().unwrap_or("");

            let (Ok(pid), Ok(ppid), Ok(proc_pgid)) = (
                pid_s.parse::<u32>(),
                ppid_s.parse::<u32>(),
                pgid_s.parse::<u32>(),
            ) else {
                continue;
            };

            if to_positive_pid_t(pid).is_none() || stat.starts_with('Z') {
                continue;
            }

            alive_non_zombie.insert(pid);
            children_by_ppid.entry(ppid).or_default().push(pid);
            if to_killable_pid_t(pgid).is_some() && proc_pgid == pgid {
                pgid_members.push(pid);
            }
        }

        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();

        if !root_reaped && alive_non_zombie.contains(&root_pid) {
            visited.insert(root_pid);
            queue.push_back(root_pid);
        }
        for member in pgid_members {
            if visited.insert(member) {
                queue.push_back(member);
            }
        }

        while let Some(current) = queue.pop_front() {
            if let Some(children) = children_by_ppid.get(&current) {
                for &child in children {
                    if visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }

        visited.into_iter().collect()
    }

    fn send_signal_to_tree(pgid: u32, pids: &[u32], sig: libc::c_int, signal_pgid: bool) {
        if signal_pgid && let Some(pgid_t) = to_killable_pid_t(pgid) {
            // SAFETY: `pgid_t > 1`, so `-pgid_t < -1` targets only this isolated process group.
            unsafe {
                let _ = libc::kill(-pgid_t, sig);
            }
        }
        for &pid in pids {
            if let Some(pid_t) = to_killable_pid_t(pid) {
                // SAFETY: `pid_t > 1` is a validated live PID discovered in our sandbox tree.
                unsafe {
                    let _ = libc::kill(pid_t, sig);
                }
            }
        }
    }

    /// Stops the process group and all discovered descendants, re-reading `root_reaped` on every
    /// polling iteration so a root child reaped mid-grace is never queried or signalled again
    /// (preventing recycled-PID hazards).
    pub(crate) async fn stop_process_tree_live_async(
        root_pid: u32,
        pgid: u32,
        grace_ms: u64,
        force: bool,
        root_reaped: Arc<std::sync::atomic::AtomicBool>,
        exit_notify: Arc<Notify>,
    ) -> TreeKillResult {
        use std::sync::atomic::Ordering;

        let started = Instant::now();
        let is_reaped = || root_reaped.load(Ordering::Acquire);
        let mut seen_pids: BTreeSet<u32> = enumerate_descendant_pids(root_pid, pgid, is_reaped())
            .into_iter()
            .collect();

        if seen_pids.is_empty() {
            return TreeKillResult {
                killed_pids_count: 0,
                forced_sigkill: false,
                duration_ms: started.elapsed().as_millis() as u64,
                remaining_pids: Vec::new(),
            };
        }

        let mut forced_sigkill = force;

        if !force {
            let snapshot: Vec<u32> = seen_pids.iter().copied().collect();
            send_signal_to_tree(pgid, &snapshot, libc::SIGTERM, true);

            let deadline = Instant::now() + Duration::from_millis(grace_ms.clamp(50, 1600));
            loop {
                let remaining = enumerate_descendant_pids(root_pid, pgid, is_reaped());
                for &pid in &remaining {
                    seen_pids.insert(pid);
                }
                if remaining.is_empty() {
                    return TreeKillResult {
                        killed_pids_count: seen_pids.len(),
                        forced_sigkill: false,
                        duration_ms: started.elapsed().as_millis() as u64,
                        remaining_pids: Vec::new(),
                    };
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let step = (deadline - now).min(Duration::from_millis(25));
                tokio::select! {
                    _ = exit_notify.notified() => {}
                    _ = tokio::time::sleep(step) => {}
                }
            }
        }

        // Escalate (or immediate force) to SIGKILL across remaining live targets.
        let mut remaining = enumerate_descendant_pids(root_pid, pgid, is_reaped());
        for &pid in &remaining {
            seen_pids.insert(pid);
        }
        if !remaining.is_empty() {
            forced_sigkill = true;
            send_signal_to_tree(pgid, &remaining, libc::SIGKILL, true);

            let kill_deadline = Instant::now() + Duration::from_millis(350);
            loop {
                remaining = enumerate_descendant_pids(root_pid, pgid, is_reaped());
                for &pid in &remaining {
                    seen_pids.insert(pid);
                }
                if remaining.is_empty() {
                    break;
                }
                let now = Instant::now();
                if now >= kill_deadline {
                    send_signal_to_tree(pgid, &remaining, libc::SIGKILL, true);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    remaining = enumerate_descendant_pids(root_pid, pgid, is_reaped());
                    break;
                }
                let step = (kill_deadline - now).min(Duration::from_millis(20));
                tokio::select! {
                    _ = exit_notify.notified() => {}
                    _ = tokio::time::sleep(step) => {}
                }
            }
        }

        TreeKillResult {
            killed_pids_count: seen_pids.len(),
            forced_sigkill,
            duration_ms: started.elapsed().as_millis() as u64,
            remaining_pids: remaining,
        }
    }

    /// Stops the process group and all discovered descendants: `SIGTERM -pgid` -> grace -> `SIGKILL -pgid`.
    ///
    /// When `root_reaped` is `true` and no live members exist in `pgid`, returns immediately
    /// without sending any signals (preventing hazards against recycled PIDs).
    pub async fn stop_process_tree_async(
        root_pid: u32,
        pgid: u32,
        grace_ms: u64,
        force: bool,
        root_reaped: bool,
        exit_notify: Arc<Notify>,
    ) -> TreeKillResult {
        stop_process_tree_live_async(
            root_pid,
            pgid,
            grace_ms,
            force,
            Arc::new(std::sync::atomic::AtomicBool::new(root_reaped)),
            exit_notify,
        )
        .await
    }

    /// Synchronous best-effort `SIGKILL` sweep used inside `Drop` when no async context exists.
    pub fn kill_process_tree_sync(root_pid: u32, pgid: u32, root_reaped: bool) {
        let pids = enumerate_descendant_pids(root_pid, pgid, root_reaped);
        if !pids.is_empty() {
            send_signal_to_tree(pgid, &pids, libc::SIGKILL, true);
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::mem::size_of;
    use std::ptr::null;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::sync::Notify;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE, TerminateProcess,
    };

    use super::TreeKillResult;

    /// Owned Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub struct WindowsJobHandle {
        handle: HANDLE,
    }

    // SAFETY: Windows kernel `HANDLE`s can be safely transferred and synchronized across threads.
    unsafe impl Send for WindowsJobHandle {}
    unsafe impl Sync for WindowsJobHandle {}

    impl WindowsJobHandle {
        pub fn create_and_assign(pid: u32) -> Result<Self, String> {
            // SAFETY: Standard Win32 Job Object creation with null security attributes & anonymous name.
            let job = unsafe { CreateJobObjectW(null(), null()) };
            if job == 0 {
                return Err(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let ok = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    CloseHandle(job);
                }
                return Err(format!("SetInformationJobObject failed: {err}"));
            }

            let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if proc_handle == 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    CloseHandle(job);
                }
                return Err(format!("OpenProcess({pid}) failed: {err}"));
            }

            let assigned = unsafe { AssignProcessToJobObject(job, proc_handle) };
            unsafe {
                CloseHandle(proc_handle);
            }
            if assigned == 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    CloseHandle(job);
                }
                return Err(format!("AssignProcessToJobObject failed: {err}"));
            }

            Ok(Self { handle: job })
        }

        pub fn terminate(&self) {
            if self.handle != 0 {
                // SAFETY: Terminates all processes attached to this job object.
                unsafe {
                    let _ = TerminateJobObject(self.handle, 1);
                }
            }
        }
    }

    impl Drop for WindowsJobHandle {
        fn drop(&mut self) {
            if self.handle != 0 {
                // SAFETY: Job has JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE; terminate and close handle.
                unsafe {
                    let _ = TerminateJobObject(self.handle, 1);
                    let _ = CloseHandle(self.handle);
                }
                self.handle = 0;
            }
        }
    }

    pub fn configure_isolated_process_group(_cmd: &mut tokio::process::Command) {}

    pub fn is_pid_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        enumerate_descendant_pids(pid, pid, false).contains(&pid)
    }

    pub fn enumerate_descendant_pids(root_pid: u32, _pgid: u32, root_reaped: bool) -> Vec<u32> {
        if root_pid == 0 || root_reaped {
            return Vec::new();
        }
        // SAFETY: Standard Win32 ToolHelp process snapshot.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE || snapshot == 0 {
            return Vec::new();
        }

        let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut alive: BTreeSet<u32> = BTreeSet::new();

        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                if pid > 0 {
                    alive.insert(pid);
                    children_by_ppid.entry(ppid).or_default().push(pid);
                }
                if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                    break;
                }
            }
        }
        unsafe {
            CloseHandle(snapshot);
        }

        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if alive.contains(&root_pid) {
            visited.insert(root_pid);
            queue.push_back(root_pid);
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(children) = children_by_ppid.get(&cur) {
                for &child in children {
                    if visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }
        visited.into_iter().collect()
    }

    fn terminate_pids(pids: &[u32]) {
        for &pid in pids {
            if pid == 0 {
                continue;
            }
            unsafe {
                let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if h != 0 {
                    let _ = TerminateProcess(h, 1);
                    let _ = CloseHandle(h);
                }
            }
        }
    }

    pub(crate) async fn stop_process_tree_live_async(
        root_pid: u32,
        pgid: u32,
        grace_ms: u64,
        force: bool,
        root_reaped: Arc<std::sync::atomic::AtomicBool>,
        exit_notify: Arc<Notify>,
    ) -> TreeKillResult {
        use std::sync::atomic::Ordering;
        let started = Instant::now();
        let is_reaped = || root_reaped.load(Ordering::Acquire);
        let pids = enumerate_descendant_pids(root_pid, pgid, is_reaped());
        if pids.is_empty() {
            return TreeKillResult {
                killed_pids_count: 0,
                forced_sigkill: false,
                duration_ms: started.elapsed().as_millis() as u64,
                remaining_pids: Vec::new(),
            };
        }
        let _ = (grace_ms, force);
        terminate_pids(&pids);
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut remaining = enumerate_descendant_pids(root_pid, pgid, is_reaped());
        while !remaining.is_empty() && Instant::now() < deadline {
            terminate_pids(&remaining);
            tokio::select! {
                _ = exit_notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
            remaining = enumerate_descendant_pids(root_pid, pgid, is_reaped());
        }
        TreeKillResult {
            killed_pids_count: pids.len(),
            forced_sigkill: true,
            duration_ms: started.elapsed().as_millis() as u64,
            remaining_pids: remaining,
        }
    }

    pub async fn stop_process_tree_async(
        root_pid: u32,
        pgid: u32,
        grace_ms: u64,
        force: bool,
        root_reaped: bool,
        exit_notify: Arc<Notify>,
    ) -> TreeKillResult {
        stop_process_tree_live_async(
            root_pid,
            pgid,
            grace_ms,
            force,
            Arc::new(std::sync::atomic::AtomicBool::new(root_reaped)),
            exit_notify,
        )
        .await
    }

    pub fn kill_process_tree_sync(root_pid: u32, pgid: u32, root_reaped: bool) {
        let pids = enumerate_descendant_pids(root_pid, pgid, root_reaped);
        terminate_pids(&pids);
    }
}

#[cfg(unix)]
pub use unix_impl::{
    configure_isolated_process_group, enumerate_descendant_pids, is_pid_alive,
    kill_process_tree_sync, stop_process_tree_async,
};
#[cfg(unix)]
pub(crate) use unix_impl::{stop_process_tree_live_async, to_killable_pid_t, to_positive_pid_t};

#[cfg(windows)]
pub(crate) use windows_impl::stop_process_tree_live_async;
#[cfg(windows)]
pub use windows_impl::{
    WindowsJobHandle, configure_isolated_process_group, enumerate_descendant_pids, is_pid_alive,
    kill_process_tree_sync, stop_process_tree_async,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_overflow_and_zero_are_never_treated_as_alive() {
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(u32::MAX));
        assert!(!is_pid_alive(i32::MAX as u32 + 1));
    }
}
