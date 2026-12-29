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
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::process::Command as StdCommand;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::sync::Notify;

    use super::TreeKillResult;

    /// Configures a `tokio::process::Command` to start in its own Unix process group (`pgid == pid`).
    pub fn configure_isolated_process_group(cmd: &mut tokio::process::Command) {
        cmd.process_group(0);
    }

    /// Returns `true` if `pid` currently exists in the OS process table (`kill(pid, 0)`).
    pub fn is_pid_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: `kill(pid, 0)` sends no signal and only checks process existence.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        matches!(std::io::Error::last_os_error().raw_os_error(), Some(code) if code == libc::EPERM)
    }

    /// Enumerates `root_pid` plus all live (non-zombie) descendants and members of `pgid`.
    pub fn enumerate_descendant_pids(root_pid: u32, pgid: u32) -> Vec<u32> {
        let output = match StdCommand::new("ps")
            .args(["-axo", "pid=,ppid=,pgid=,stat="])
            .output()
        {
            Ok(out) if out.status.success() => out,
            _ => {
                return if is_pid_alive(root_pid) {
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

            // Ignore zombie entries; zombies are already exited and awaiting reap.
            if stat.starts_with('Z') {
                continue;
            }

            alive_non_zombie.insert(pid);
            children_by_ppid.entry(ppid).or_default().push(pid);
            if pgid > 0 && proc_pgid == pgid {
                pgid_members.push(pid);
            }
        }

        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();

        if alive_non_zombie.contains(&root_pid) {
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

    fn send_signal_to_tree(pgid: u32, pids: &[u32], sig: libc::c_int) {
        if pgid > 1 {
            // SAFETY: Negative pid signals the entire isolated process group created via `process_group(0)`.
            unsafe {
                let _ = libc::kill(-(pgid as libc::pid_t), sig);
            }
        }
        for &pid in pids {
            if pid > 1 {
                // SAFETY: `pid` is a validated positive process ID from our sandbox tree.
                unsafe {
                    let _ = libc::kill(pid as libc::pid_t, sig);
                }
            }
        }
    }

    /// Stops the process group and all discovered descendants: `SIGTERM -pgid` -> grace -> `SIGKILL -pgid`.
    pub async fn stop_process_tree_async(
        root_pid: u32,
        pgid: u32,
        grace_ms: u64,
        force: bool,
        exit_notify: Arc<Notify>,
    ) -> TreeKillResult {
        let started = Instant::now();
        let mut seen_pids: BTreeSet<u32> = enumerate_descendant_pids(root_pid, pgid)
            .into_iter()
            .collect();
        let mut forced_sigkill = force;

        if !force && !seen_pids.is_empty() {
            let snapshot: Vec<u32> = seen_pids.iter().copied().collect();
            send_signal_to_tree(pgid, &snapshot, libc::SIGTERM);

            let deadline = Instant::now() + Duration::from_millis(grace_ms.clamp(50, 1600));
            loop {
                let remaining = enumerate_descendant_pids(root_pid, pgid);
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

        // Escalate (or immediate force) to SIGKILL across both process group and every descendant PID.
        let mut remaining = enumerate_descendant_pids(root_pid, pgid);
        for &pid in &remaining {
            seen_pids.insert(pid);
        }
        if !remaining.is_empty() || force {
            forced_sigkill = true;
            let targets: Vec<u32> = seen_pids.iter().copied().collect();
            send_signal_to_tree(pgid, &targets, libc::SIGKILL);

            let kill_deadline = Instant::now() + Duration::from_millis(350);
            loop {
                remaining = enumerate_descendant_pids(root_pid, pgid);
                for &pid in &remaining {
                    seen_pids.insert(pid);
                }
                if remaining.is_empty() {
                    break;
                }
                let now = Instant::now();
                if now >= kill_deadline {
                    // One final SIGKILL sweep for any late-spawning grandchild.
                    send_signal_to_tree(pgid, &remaining, libc::SIGKILL);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    remaining = enumerate_descendant_pids(root_pid, pgid);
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

    /// Synchronous best-effort `SIGKILL` sweep used inside `Drop` when no async context exists.
    pub fn kill_process_tree_sync(root_pid: u32, pgid: u32) {
        let pids = enumerate_descendant_pids(root_pid, pgid);
        send_signal_to_tree(pgid, &pids, libc::SIGKILL);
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

            let proc_handle =
                unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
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
        enumerate_descendant_pids(pid, pid).contains(&pid)
    }

    pub fn enumerate_descendant_pids(root_pid: u32, _pgid: u32) -> Vec<u32> {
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
                alive.insert(pid);
                children_by_ppid.entry(ppid).or_default().push(pid);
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

    pub async fn stop_process_tree_async(
        root_pid: u32,
        pgid: u32,
        _grace_ms: u64,
        _force: bool,
        exit_notify: Arc<Notify>,
    ) -> TreeKillResult {
        let started = Instant::now();
        let pids = enumerate_descendant_pids(root_pid, pgid);
        terminate_pids(&pids);
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut remaining = enumerate_descendant_pids(root_pid, pgid);
        while !remaining.is_empty() && Instant::now() < deadline {
            terminate_pids(&remaining);
            tokio::select! {
                _ = exit_notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
            remaining = enumerate_descendant_pids(root_pid, pgid);
        }
        TreeKillResult {
            killed_pids_count: pids.len(),
            forced_sigkill: true,
            duration_ms: started.elapsed().as_millis() as u64,
            remaining_pids: remaining,
        }
    }

    pub fn kill_process_tree_sync(root_pid: u32, pgid: u32) {
        let pids = enumerate_descendant_pids(root_pid, pgid);
        terminate_pids(&pids);
    }
}

#[cfg(unix)]
pub use unix_impl::{
    configure_isolated_process_group, enumerate_descendant_pids, is_pid_alive,
    kill_process_tree_sync, stop_process_tree_async,
};

#[cfg(windows)]
pub use windows_impl::{
    WindowsJobHandle, configure_isolated_process_group, enumerate_descendant_pids, is_pid_alive,
    kill_process_tree_sync, stop_process_tree_async,
};
