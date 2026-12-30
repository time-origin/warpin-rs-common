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
    use std::mem::{offset_of, size_of};
    use std::ptr::null;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::sync::Notify;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_MORE_DATA, HANDLE, INVALID_HANDLE_VALUE,
        STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
        JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, GetExitCodeProcess, OpenProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_TERMINATE, TerminateProcess,
    };

    use super::TreeKillResult;
    use crate::metrics::hundred_ns_to_ns;

    const MAX_JOB_PROCESS_IDS: usize = 16_384;

    /// Point-in-time accounting data queried from a Windows Job Object.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct WindowsJobAccounting {
        /// Cumulative user + kernel CPU time (nanoseconds) across all processes ever in the job.
        pub total_cpu_ns: u64,
        /// Number of currently active processes assigned to the job.
        pub active_processes: usize,
    }

    struct ScopedWinHandle(HANDLE);

    impl ScopedWinHandle {
        fn new(handle: HANDLE) -> Option<Self> {
            if handle == 0 || handle == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(handle))
            }
        }

        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for ScopedWinHandle {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an exclusively owned valid Win32 handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = 0;
            }
        }
    }

    /// Owned Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub struct WindowsJobHandle {
        handle: HANDLE,
    }

    // SAFETY: Windows kernel `HANDLE`s can be safely transferred and synchronized across threads.
    unsafe impl Send for WindowsJobHandle {}
    unsafe impl Sync for WindowsJobHandle {}

    impl WindowsJobHandle {
        /// Creates a new anonymous Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
        pub fn create() -> Result<Self, String> {
            // SAFETY: Standard Win32 Job Object creation with null security attributes & anonymous name.
            let job = unsafe { CreateJobObjectW(null(), null()) };
            if job == 0 {
                return Err(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let guard = Self { handle: job };

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let ok = unsafe {
                SetInformationJobObject(
                    guard.handle,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "SetInformationJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            Ok(guard)
        }

        /// Assigns an existing process `HANDLE` (with `PROCESS_SET_QUOTA | PROCESS_TERMINATE`)
        /// to this Job Object.
        pub fn assign_process_handle(&self, process_handle: HANDLE) -> Result<(), String> {
            if self.handle == 0 || process_handle == 0 || process_handle == INVALID_HANDLE_VALUE {
                return Err("invalid job or process handle".to_string());
            }
            // SAFETY: Both `self.handle` and `process_handle` are valid kernel handles.
            let assigned = unsafe { AssignProcessToJobObject(self.handle, process_handle) };
            if assigned == 0 {
                return Err(format!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }

        pub fn create_and_assign(pid: u32) -> Result<Self, String> {
            if pid == 0 || i32::try_from(pid).is_err() {
                return Err(format!("invalid PID {pid}"));
            }
            let job = Self::create()?;
            // SAFETY: Opening target child PID with minimum rights required for job assignment.
            let proc_handle = ScopedWinHandle::new(unsafe {
                OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid)
            })
            .ok_or_else(|| {
                format!(
                    "OpenProcess({pid}) failed: {}",
                    std::io::Error::last_os_error()
                )
            })?;
            job.assign_process_handle(proc_handle.raw())?;
            Ok(job)
        }

        /// Queries cumulative CPU time and active process count from `JobObjectBasicAccountingInformation`.
        pub fn query_basic_accounting(&self) -> Option<WindowsJobAccounting> {
            if self.handle == 0 {
                return None;
            }
            let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
            let mut ret_len: u32 = 0;
            // SAFETY: `info` is validly sized for `JobObjectBasicAccountingInformation`.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle,
                    JobObjectBasicAccountingInformation,
                    (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                    size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    &mut ret_len,
                )
            };
            if ok == 0 {
                return None;
            }
            let user_100ns = info.TotalUserTime.max(0) as u64;
            let kernel_100ns = info.TotalKernelTime.max(0) as u64;
            Some(WindowsJobAccounting {
                total_cpu_ns: hundred_ns_to_ns(user_100ns.saturating_add(kernel_100ns)),
                active_processes: info.ActiveProcesses as usize,
            })
        }

        /// Enumerates all active PIDs currently assigned to this Job Object via
        /// `JobObjectBasicProcessIdList` (captures orphaned grandchildren whose intermediate
        /// parent exited).
        pub fn process_ids(&self) -> Vec<u32> {
            if self.handle == 0 {
                return Vec::new();
            }
            let header_offset = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
            let mut cap_pids: usize = 64;

            loop {
                let total_bytes = header_offset.saturating_add(cap_pids.saturating_mul(size_of::<usize>()));
                let words = total_bytes.div_ceil(size_of::<usize>());
                let mut buf = vec![0usize; words];
                let byte_len = (buf.len() * size_of::<usize>())
                    .min(u32::MAX as usize) as u32;
                let mut ret_len: u32 = 0;

                // SAFETY: `buf` is pointer-aligned (`usize`) and holds `byte_len` writable bytes
                // matching `JOBOBJECT_BASIC_PROCESS_ID_LIST` with trailing `ProcessIdList`.
                let ok = unsafe {
                    QueryInformationJobObject(
                        self.handle,
                        JobObjectBasicProcessIdList,
                        buf.as_mut_ptr().cast(),
                        byte_len,
                        &mut ret_len,
                    )
                };
                if ok == 0 {
                    let err = std::io::Error::last_os_error().raw_os_error();
                    if err == Some(ERROR_MORE_DATA as i32) && cap_pids < MAX_JOB_PROCESS_IDS {
                        cap_pids = (cap_pids * 2).min(MAX_JOB_PROCESS_IDS);
                        continue;
                    }
                    return Vec::new();
                }

                // SAFETY: `buf` is aligned for `JOBOBJECT_BASIC_PROCESS_ID_LIST` and `ok != 0`.
                let header = unsafe { &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
                let assigned = header.NumberOfAssignedProcesses as usize;
                let listed = header.NumberOfProcessIdsInList as usize;
                if let Some(next_cap) =
                    super::next_job_pid_list_capacity(assigned, listed, cap_pids, MAX_JOB_PROCESS_IDS)
                {
                    cap_pids = next_cap;
                    continue;
                }

                let max_slots = (buf.len() * size_of::<usize>())
                    .saturating_sub(header_offset)
                    / size_of::<usize>();
                let count = listed.min(max_slots);
                let list_ptr =
                    // SAFETY: `header_offset` is within `buf` and aligned to `usize`.
                    unsafe { (buf.as_ptr().cast::<u8>()).add(header_offset).cast::<usize>() };

                let mut out = Vec::with_capacity(count);
                for idx in 0..count {
                    // SAFETY: `idx < count <= max_slots`, strictly within `buf`.
                    let raw_pid = unsafe { *list_ptr.add(idx) };
                    if let Ok(pid) = u32::try_from(raw_pid)
                        && pid > 0
                        && i32::try_from(pid).is_ok()
                    {
                        out.push(pid);
                    }
                }
                return out;
            }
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

    /// Configures a `tokio::process::Command` to spawn in its own Windows process group.
    pub fn configure_isolated_process_group(cmd: &mut tokio::process::Command) {
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }

    pub fn is_pid_alive(pid: u32) -> bool {
        if pid == 0 || i32::try_from(pid).is_err() {
            return false;
        }
        // SAFETY: Read-only existence query with minimum rights (`PROCESS_QUERY_LIMITED_INFORMATION`).
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if let Some(guard) = ScopedWinHandle::new(handle) {
            let mut exit_code: u32 = 0;
            // SAFETY: `guard.raw()` is a valid open process handle.
            let ok = unsafe { GetExitCodeProcess(guard.raw(), &mut exit_code) };
            return ok != 0 && exit_code == STILL_ACTIVE as u32;
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            return enumerate_descendant_pids(pid, pid, false).contains(&pid);
        }
        false
    }

    pub fn enumerate_descendant_pids(root_pid: u32, _pgid: u32, root_reaped: bool) -> Vec<u32> {
        if root_pid == 0 || root_reaped || i32::try_from(root_pid).is_err() {
            return Vec::new();
        }
        // SAFETY: Standard Win32 ToolHelp process snapshot.
        let Some(snapshot) =
            ScopedWinHandle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })
        else {
            return Vec::new();
        };

        let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut alive: BTreeSet<u32> = BTreeSet::new();

        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        if unsafe { Process32FirstW(snapshot.raw(), &mut entry) } != 0 {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                if pid > 0 && i32::try_from(pid).is_ok() {
                    alive.insert(pid);
                    children_by_ppid.entry(ppid).or_default().push(pid);
                }
                if unsafe { Process32NextW(snapshot.raw(), &mut entry) } == 0 {
                    break;
                }
            }
        }
        drop(snapshot);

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

    /// Merges live PIDs from a Windows Job Object (when present) and ToolHelp32 descendant traversal.
    pub(crate) fn enumerate_tree_pids_with_job(
        root_pid: u32,
        pgid: u32,
        root_reaped: bool,
        job: Option<&WindowsJobHandle>,
    ) -> Vec<u32> {
        let mut merged: BTreeSet<u32> = BTreeSet::new();
        if let Some(job_handle) = job {
            for pid in job_handle.process_ids() {
                if (!root_reaped || pid != root_pid) && is_pid_alive(pid) {
                    merged.insert(pid);
                }
            }
        }
        for pid in enumerate_descendant_pids(root_pid, pgid, root_reaped) {
            merged.insert(pid);
        }
        merged.into_iter().collect()
    }

    fn terminate_pids(pids: &[u32]) {
        for &pid in pids {
            if pid == 0 || i32::try_from(pid).is_err() {
                continue;
            }
            // SAFETY: Validated positive PID discovered inside our sandbox tree.
            if let Some(h) = ScopedWinHandle::new(unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) })
            {
                unsafe {
                    let _ = TerminateProcess(h.raw(), 1);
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
        let _ = (grace_ms, force);
        let snapshot: Vec<u32> = seen_pids.iter().copied().collect();
        terminate_pids(&snapshot);
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut remaining = enumerate_descendant_pids(root_pid, pgid, is_reaped());
        for &pid in &remaining {
            seen_pids.insert(pid);
        }
        while !remaining.is_empty() && Instant::now() < deadline {
            terminate_pids(&remaining);
            tokio::select! {
                _ = exit_notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
            remaining = enumerate_descendant_pids(root_pid, pgid, is_reaped());
            for &pid in &remaining {
                seen_pids.insert(pid);
            }
        }
        TreeKillResult {
            killed_pids_count: seen_pids.len(),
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
pub(crate) use windows_impl::{enumerate_tree_pids_with_job, stop_process_tree_live_async};
#[cfg(windows)]
pub use windows_impl::{
    WindowsJobAccounting, WindowsJobHandle, configure_isolated_process_group,
    enumerate_descendant_pids, is_pid_alive, kill_process_tree_sync, stop_process_tree_async,
};

/// Computes the next strictly larger PID-list capacity ONLY when `JobObjectBasicProcessIdList`
/// actually truncated (`assigned > listed && listed >= cap_pids`). Returns `None` during normal
/// teardown when `assigned > listed` while `listed < cap_pids`, preventing shrink/busy loops.
#[cfg(any(windows, test))]
pub(crate) fn next_job_pid_list_capacity(
    assigned: usize,
    listed: usize,
    cap_pids: usize,
    max_cap: usize,
) -> Option<usize> {
    if assigned > listed && listed >= cap_pids && cap_pids < max_cap {
        let grown = assigned
            .max(cap_pids.saturating_mul(2))
            .min(max_cap);
        (grown > cap_pids).then_some(grown)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_overflow_and_zero_are_never_treated_as_alive() {
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(u32::MAX));
        assert!(!is_pid_alive(i32::MAX as u32 + 1));
    }

    #[test]
    fn job_pid_list_capacity_never_shrinks_or_loops_during_teardown() {
        // Teardown case: assigned=1, listed=0, cap=64 -> buffer was NOT truncated, must stop immediately.
        assert_eq!(next_job_pid_list_capacity(1, 0, 64, 16_384), None);
        // Normal full read: assigned=5, listed=5, cap=64 -> done.
        assert_eq!(next_job_pid_list_capacity(5, 5, 64, 16_384), None);
        // Actual truncation: assigned=100, listed=64, cap=64 -> grows monotonically to 128.
        assert_eq!(next_job_pid_list_capacity(100, 64, 64, 16_384), Some(128));
        // Large burst: assigned=500, listed=64, cap=64 -> grows directly to 500.
        assert_eq!(next_job_pid_list_capacity(500, 64, 64, 16_384), Some(500));
        // At hard cap -> never loops.
        assert_eq!(
            next_job_pid_list_capacity(20_000, 16_384, 16_384, 16_384),
            None
        );
    }
}
