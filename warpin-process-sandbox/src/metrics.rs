//! Low-overhead process-tree resource sampling (`proc_pidinfo` on macOS, `/proc` on Linux,
//! Win32 `K32GetProcessMemoryInfo` + `GetProcessTimes` + Job Object accounting on Windows)
//! and hard resource circuit-breaker evaluation.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::manager::ProcessState;

/// Sampling interval for the background resource monitor & circuit breaker (250 ms).
pub const RESOURCE_SAMPLE_INTERVAL_MS: u64 = 250;

/// Aggregated resource usage snapshot across an entire managed process tree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProcessResourceUsage {
    /// Current total resident memory (bytes) summed across all live processes in the tree.
    pub rss_bytes: u64,
    /// Peak observed total resident memory (bytes) over the process lifetime.
    pub peak_rss_bytes: u64,
    /// Instantaneous CPU utilization percentage across the process tree (can exceed 100% on multi-core).
    pub cpu_percent: f64,
    /// Monotonically accumulated CPU time (user + system, milliseconds) across the process tree.
    pub cpu_time_ms: u64,
    /// Current number of live non-zombie processes in the process tree.
    pub process_count: usize,
    /// Unix timestamp in milliseconds when this sample was captured.
    pub sampled_at_ms: i64,
}

impl ProcessResourceUsage {
    pub const fn empty(sampled_at_ms: i64) -> Self {
        Self {
            rss_bytes: 0,
            peak_rss_bytes: 0,
            cpu_percent: 0.0,
            cpu_time_ms: 0,
            process_count: 0,
            sampled_at_ms,
        }
    }
}

/// Machine-readable reason category describing why a managed process terminated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationKind {
    NormalExit,
    UserStopped,
    LifetimeTimeout,
    MemoryLimitExceeded,
    CpuTimeLimitExceeded,
    TreeProcessLimitExceeded,
}

/// Structured termination metadata recorded when a process exits, is stopped, times out,
/// or trips a hard resource circuit breaker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminationReason {
    pub kind: TerminationKind,
    pub limit_value: u64,
    pub observed_value: u64,
    pub message: String,
}

/// Effective per-process resource caps after clamping caller overrides against manager hard caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveResourceLimits {
    pub max_memory_mb: u64,
    pub max_cpu_time_secs: u64,
    pub max_tree_processes: usize,
    pub max_lifetime_secs: u64,
}

/// Full metrics snapshot returned by [`crate::SandboxProcessManager::read_metrics`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProcessMetricsSnapshot {
    pub process_id: String,
    pub session_key: String,
    pub pid: u32,
    pub pgid: u32,
    pub state: ProcessState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub uptime_ms: u64,
    pub limits: EffectiveResourceLimits,
    pub usage: ProcessResourceUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<TerminationReason>,
}

/// Raw per-PID kernel sample.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PidRawStats {
    pub rss_bytes: u64,
    pub cpu_ns: u64,
}

/// Stateful per-process tree metrics accumulator that preserves monotonic CPU time
/// even as short-lived child processes spawn and exit.
#[derive(Debug, Default)]
pub(crate) struct ProcessMetricsTracker {
    last_cpu_ns_by_pid: HashMap<u32, u64>,
    accumulated_cpu_ns: u64,
    peak_rss_bytes: u64,
    last_sample_instant: Option<Instant>,
    latest_usage: Option<ProcessResourceUsage>,
}

impl ProcessMetricsTracker {
    pub fn latest_usage(&self) -> Option<ProcessResourceUsage> {
        self.latest_usage.clone()
    }

    /// Samples all live `pids` using OS-native APIs and updates running totals & peak RSS.
    #[cfg(not(windows))]
    pub fn sample_pids(&mut self, pids: &[u32], sampled_at_ms: i64) -> ProcessResourceUsage {
        self.sample_pids_with_job_floor(pids, None, None, sampled_at_ms)
    }

    /// Samples all live `pids` using OS-native APIs, optionally folding in a monotonic cumulative
    /// CPU nanosecond floor and active process count reported by an OS job/cgroup controller
    /// (such as Windows `JobObjectBasicAccountingInformation`).
    pub fn sample_pids_with_job_floor(
        &mut self,
        pids: &[u32],
        job_cpu_floor_ns: Option<u64>,
        job_active_processes: Option<usize>,
        sampled_at_ms: i64,
    ) -> ProcessResourceUsage {
        let now = Instant::now();
        let mut live_stats = Vec::with_capacity(pids.len());
        for &pid in pids {
            if let Some(st) = sample_pid_stats(pid) {
                live_stats.push((pid, st));
            }
        }
        let effective_count = job_active_processes.map_or(pids.len(), |n| pids.len().max(n));
        self.record_sample_with_floor(effective_count, &live_stats, job_cpu_floor_ns, now, sampled_at_ms)
    }

    /// Internal deterministic update helper (separated for unit testing).
    #[cfg(test)]
    pub(crate) fn record_sample(
        &mut self,
        process_count: usize,
        live_stats: &[(u32, PidRawStats)],
        now: Instant,
        sampled_at_ms: i64,
    ) -> ProcessResourceUsage {
        self.record_sample_with_floor(process_count, live_stats, None, now, sampled_at_ms)
    }

    /// Internal deterministic update helper supporting an optional OS job accounting CPU floor.
    pub(crate) fn record_sample_with_floor(
        &mut self,
        process_count: usize,
        live_stats: &[(u32, PidRawStats)],
        job_cpu_floor_ns: Option<u64>,
        now: Instant,
        sampled_at_ms: i64,
    ) -> ProcessResourceUsage {
        let mut rss_bytes: u64 = 0;
        let mut delta_cpu_ns: u64 = 0;
        let mut live_set: HashSet<u32> = HashSet::with_capacity(live_stats.len());

        for &(pid, st) in live_stats {
            live_set.insert(pid);
            rss_bytes = rss_bytes.saturating_add(st.rss_bytes);

            let prev = self.last_cpu_ns_by_pid.get(&pid).copied().unwrap_or(0);
            let delta = st.cpu_ns.saturating_sub(prev);
            delta_cpu_ns = delta_cpu_ns.saturating_add(delta);
            self.last_cpu_ns_by_pid.insert(pid, st.cpu_ns);
        }

        // Remove exited PIDs so future OS PID reuse starts from zero.
        self.last_cpu_ns_by_pid
            .retain(|pid, _| live_set.contains(pid));
        let prev_accumulated = self.accumulated_cpu_ns;
        let mut next_accumulated = prev_accumulated.saturating_add(delta_cpu_ns);
        if let Some(floor_ns) = job_cpu_floor_ns
            && floor_ns > next_accumulated
        {
            next_accumulated = floor_ns;
            delta_cpu_ns = next_accumulated.saturating_sub(prev_accumulated);
        }
        self.accumulated_cpu_ns = next_accumulated;
        self.peak_rss_bytes = self.peak_rss_bytes.max(rss_bytes);

        let cpu_percent = if let Some(prev_instant) = self.last_sample_instant {
            let wall_ns = now.saturating_duration_since(prev_instant).as_nanos();
            if wall_ns > 0 && delta_cpu_ns > 0 {
                let raw = (delta_cpu_ns as f64 / wall_ns as f64) * 100.0;
                if raw.is_finite() && raw >= 0.0 {
                    (raw * 100.0).round() / 100.0
                } else {
                    0.0
                }
            } else {
                0.0
            }
        } else {
            0.0
        };

        self.last_sample_instant = Some(now);

        let usage = ProcessResourceUsage {
            rss_bytes,
            peak_rss_bytes: self.peak_rss_bytes,
            cpu_percent,
            cpu_time_ms: self.accumulated_cpu_ns / 1_000_000,
            process_count,
            sampled_at_ms,
        };
        self.latest_usage = Some(usage.clone());
        usage
    }
}

/// Evaluates `usage` against `limits` and returns the first breached circuit-breaker reason.
///
/// Order: process-tree count (fork bombs) -> memory RSS -> cumulative CPU time.
pub fn evaluate_resource_limits(
    usage: &ProcessResourceUsage,
    limits: EffectiveResourceLimits,
) -> Option<TerminationReason> {
    if usage.process_count > limits.max_tree_processes {
        return Some(TerminationReason {
            kind: TerminationKind::TreeProcessLimitExceeded,
            limit_value: limits.max_tree_processes as u64,
            observed_value: usage.process_count as u64,
            message: format!(
                "process tree count {} exceeded hard limit of {} processes",
                usage.process_count, limits.max_tree_processes
            ),
        });
    }

    let max_rss_bytes = limits.max_memory_mb.saturating_mul(1024 * 1024);
    if usage.rss_bytes > max_rss_bytes {
        let observed_mib = usage.rss_bytes as f64 / (1024.0 * 1024.0);
        return Some(TerminationReason {
            kind: TerminationKind::MemoryLimitExceeded,
            limit_value: max_rss_bytes,
            observed_value: usage.rss_bytes,
            message: format!(
                "process tree RSS {:.1} MiB ({} bytes) exceeded limit {} MiB ({} bytes)",
                observed_mib, usage.rss_bytes, limits.max_memory_mb, max_rss_bytes
            ),
        });
    }

    let max_cpu_ms = limits.max_cpu_time_secs.saturating_mul(1000);
    if usage.cpu_time_ms > max_cpu_ms {
        return Some(TerminationReason {
            kind: TerminationKind::CpuTimeLimitExceeded,
            limit_value: max_cpu_ms,
            observed_value: usage.cpu_time_ms,
            message: format!(
                "process tree CPU time {} ms exceeded limit {} ms ({} s)",
                usage.cpu_time_ms, max_cpu_ms, limits.max_cpu_time_secs
            ),
        });
    }

    None
}

/// Samples resident memory and cumulative CPU nanoseconds for a single PID.
#[cfg(target_os = "macos")]
pub(crate) fn sample_pid_stats(pid: u32) -> Option<PidRawStats> {
    use std::mem::size_of;
    use std::sync::OnceLock;

    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }

    unsafe extern "C" {
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    }

    static MACH_TIMEBASE: OnceLock<(u64, u64)> = OnceLock::new();
    let &(numer, denom) = MACH_TIMEBASE.get_or_init(|| {
        let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
        // SAFETY: `tb` is a valid mutable `MachTimebaseInfo` struct matching Darwin's `mach_timebase_info_data_t`.
        let rc = unsafe { mach_timebase_info(&mut tb) };
        if rc == 0 && tb.denom > 0 && tb.numer > 0 {
            (u64::from(tb.numer), u64::from(tb.denom))
        } else {
            (1, 1)
        }
    });

    let pid_t = crate::tree_kill::to_positive_pid_t(pid)?;
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let expected = size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: `info` is validly sized for `PROC_PIDTASKINFO`.
    let rc = unsafe {
        libc::proc_pidinfo(
            pid_t,
            libc::PROC_PIDTASKINFO,
            0,
            (&mut info as *mut libc::proc_taskinfo).cast(),
            expected,
        )
    };
    if rc < expected {
        return None;
    }

    let raw_ticks = info.pti_total_user.saturating_add(info.pti_total_system);
    let cpu_ns = ((u128::from(raw_ticks) * u128::from(numer)) / u128::from(denom))
        .min(u128::from(u64::MAX)) as u64;

    Some(PidRawStats {
        rss_bytes: info.pti_resident_size,
        cpu_ns,
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn sample_pid_stats(pid: u32) -> Option<PidRawStats> {
    use std::sync::OnceLock;

    static PAGE_SIZE: OnceLock<u64> = OnceLock::new();
    static CLK_TCK: OnceLock<u64> = OnceLock::new();

    let page_size = *PAGE_SIZE.get_or_init(|| {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is a standard read-only POSIX query.
        let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if v > 0 { v as u64 } else { 4096 }
    });
    let clk_tck = *CLK_TCK.get_or_init(|| {
        // SAFETY: `sysconf(_SC_CLK_TCK)` is a standard read-only POSIX query.
        let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if v > 0 { v as u64 } else { 100 }
    });

    if pid == 0 {
        return None;
    }

    let statm = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    let rss_bytes = rss_pages.saturating_mul(page_size);

    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let fields: Vec<&str> = stat.get(rparen + 1..)?.split_whitespace().collect();
    // After ')': index 0 is state (field 3), index 11 is utime (field 14), index 12 is stime (field 15).
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let total_ticks = utime.saturating_add(stime);
    let cpu_ns = ((u128::from(total_ticks) * 1_000_000_000u128) / u128::from(clk_tck))
        .min(u128::from(u64::MAX)) as u64;

    Some(PidRawStats { rss_bytes, cpu_ns })
}

/// Combines Win32 `FILETIME` `(dwLowDateTime, dwHighDateTime)` into 100-nanosecond ticks.
#[cfg(any(windows, test))]
pub(crate) const fn filetime_to_100ns(low: u32, high: u32) -> u64 {
    ((high as u64) << 32) | (low as u64)
}

/// Converts 100-nanosecond ticks into nanoseconds using overflow-safe `u128` clamping.
#[cfg(any(windows, test))]
pub(crate) const fn hundred_ns_to_ns(ticks_100ns: u64) -> u64 {
    let ns = (ticks_100ns as u128) * 100u128;
    if ns > u64::MAX as u128 {
        u64::MAX
    } else {
        ns as u64
    }
}

#[cfg(windows)]
pub(crate) fn sample_pid_stats(pid: u32) -> Option<PidRawStats> {
    use std::mem::size_of;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    struct OwnedProcessHandle(HANDLE);

    impl Drop for OwnedProcessHandle {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an exclusively owned valid handle opened by `OpenProcess`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = 0;
            }
        }
    }

    if pid == 0 || i32::try_from(pid).is_err() {
        return None;
    }

    // SAFETY: Read-only process query with minimum privilege (`PROCESS_QUERY_LIMITED_INFORMATION`).
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw == 0 || raw == INVALID_HANDLE_VALUE {
        let code = std::io::Error::last_os_error().raw_os_error();
        if matches!(
            code,
            Some(c) if c == ERROR_ACCESS_DENIED as i32 || c == ERROR_INVALID_PARAMETER as i32
        ) {
            return None;
        }
        return None;
    }
    let handle = OwnedProcessHandle(raw);

    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    counters.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: `handle.0` is valid and `counters` is sized with `cb == size_of::<PROCESS_MEMORY_COUNTERS>()`.
    let mem_ok = unsafe { K32GetProcessMemoryInfo(handle.0, &mut counters, counters.cb) };
    if mem_ok == 0 {
        return None;
    }

    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut kernel = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut user = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: `handle.0` is valid and all four `FILETIME` outputs are valid stack locals.
    let times_ok = unsafe {
        GetProcessTimes(
            handle.0,
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if times_ok == 0 {
        return None;
    }

    let kernel_100ns = filetime_to_100ns(kernel.dwLowDateTime, kernel.dwHighDateTime);
    let user_100ns = filetime_to_100ns(user.dwLowDateTime, user.dwHighDateTime);
    let cpu_ns = hundred_ns_to_ns(kernel_100ns.saturating_add(user_100ns));

    Some(PidRawStats {
        rss_bytes: counters.WorkingSetSize as u64,
        cpu_ns,
    })
}

/// Samples aggregated working-set memory and cumulative CPU time across a Windows process tree
/// (merging Job Object process list + ToolHelp32 descendants + `JobObjectBasicAccountingInformation`).
#[cfg(windows)]
pub(crate) fn sample_process_tree_metrics(
    tracker: &mut ProcessMetricsTracker,
    root_pid: u32,
    pgid: u32,
    root_reaped: bool,
    job: Option<&crate::tree_kill::WindowsJobHandle>,
    sampled_at_ms: i64,
) -> Option<ProcessResourceUsage> {
    let pids = crate::tree_kill::enumerate_tree_pids_with_job(root_pid, pgid, root_reaped, job);
    let accounting = job.and_then(|j| j.query_basic_accounting());
    let active_in_job = accounting.map_or(0, |a| a.active_processes);
    if pids.is_empty() && active_in_job == 0 && root_reaped {
        return None;
    }
    let usage = tracker.sample_pids_with_job_floor(
        &pids,
        accounting.map(|a| a.total_cpu_ns),
        accounting.map(|a| a.active_processes),
        sampled_at_ms,
    );
    Some(usage)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(crate) fn sample_pid_stats(_pid: u32) -> Option<PidRawStats> {
    None
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn tracker_preserves_monotonic_cpu_and_peak_rss_across_child_exits() {
        let mut tracker = ProcessMetricsTracker::default();
        let t0 = Instant::now();
        let u1 = tracker.record_sample(
            2,
            &[
                (
                    100,
                    PidRawStats {
                        rss_bytes: 10 * 1024 * 1024,
                        cpu_ns: 100_000_000,
                    },
                ),
                (
                    101,
                    PidRawStats {
                        rss_bytes: 20 * 1024 * 1024,
                        cpu_ns: 200_000_000,
                    },
                ),
            ],
            t0,
            1_000,
        );
        assert_eq!(u1.rss_bytes, 30 * 1024 * 1024);
        assert_eq!(u1.peak_rss_bytes, 30 * 1024 * 1024);
        assert_eq!(u1.cpu_time_ms, 300);
        assert_eq!(u1.process_count, 2);

        // Child 101 exits; parent 100 uses 125ms more CPU over 250ms wall clock (50% CPU).
        let u2 = tracker.record_sample(
            1,
            &[(
                100,
                PidRawStats {
                    rss_bytes: 12 * 1024 * 1024,
                    cpu_ns: 225_000_000,
                },
            )],
            t0 + Duration::from_millis(250),
            1_250,
        );
        assert_eq!(u2.rss_bytes, 12 * 1024 * 1024);
        assert_eq!(u2.peak_rss_bytes, 30 * 1024 * 1024);
        assert_eq!(u2.cpu_time_ms, 425);
        assert!((u2.cpu_percent - 50.0).abs() < 0.01);
        assert_eq!(u2.process_count, 1);
    }

    #[test]
    fn evaluate_resource_limits_triggers_in_deterministic_priority_order() {
        let limits = EffectiveResourceLimits {
            max_memory_mb: 32,
            max_cpu_time_secs: 2,
            max_tree_processes: 4,
            max_lifetime_secs: 60,
        };

        let ok = ProcessResourceUsage {
            rss_bytes: 32 * 1024 * 1024,
            peak_rss_bytes: 32 * 1024 * 1024,
            cpu_percent: 50.0,
            cpu_time_ms: 2_000,
            process_count: 4,
            sampled_at_ms: 100,
        };
        assert!(evaluate_resource_limits(&ok, limits).is_none());

        let mut mem_breach = ok.clone();
        mem_breach.rss_bytes = 32 * 1024 * 1024 + 1;
        let reason = evaluate_resource_limits(&mem_breach, limits).unwrap();
        assert_eq!(reason.kind, TerminationKind::MemoryLimitExceeded);
        assert_eq!(reason.limit_value, 32 * 1024 * 1024);
        assert_eq!(reason.observed_value, 32 * 1024 * 1024 + 1);

        let mut cpu_breach = ok.clone();
        cpu_breach.cpu_time_ms = 2_001;
        let reason = evaluate_resource_limits(&cpu_breach, limits).unwrap();
        assert_eq!(reason.kind, TerminationKind::CpuTimeLimitExceeded);

        let mut proc_breach = mem_breach;
        proc_breach.process_count = 5;
        let reason = evaluate_resource_limits(&proc_breach, limits).unwrap();
        assert_eq!(reason.kind, TerminationKind::TreeProcessLimitExceeded);
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[test]
    fn os_native_sampler_reads_current_process_fast() {
        let started = Instant::now();
        let stats = sample_pid_stats(std::process::id()).expect("self PID should be readable");
        let elapsed = started.elapsed();
        assert!(
            stats.rss_bytes > 0,
            "expected non-zero RSS for current process"
        );
        assert!(
            elapsed < Duration::from_millis(20),
            "native single-PID sample took unexpectedly long: {elapsed:?}"
        );
    }

    #[test]
    fn windows_filetime_and_job_floor_accounting_are_overflow_safe_and_trip_breakers() {
        assert_eq!(filetime_to_100ns(0x0000_000A, 0), 10);
        assert_eq!(filetime_to_100ns(0x0000_0001, 0x0000_0002), (2u64 << 32) | 1);
        assert_eq!(hundred_ns_to_ns(10_000_000), 1_000_000_000);
        assert_eq!(hundred_ns_to_ns(u64::MAX), u64::MAX);

        let mut tracker = ProcessMetricsTracker::default();
        let t0 = Instant::now();
        let u1 = tracker.record_sample_with_floor(
            2,
            &[(
                500,
                PidRawStats {
                    rss_bytes: 16 * 1024 * 1024,
                    cpu_ns: 200_000_000,
                },
            )],
            Some(1_500_000_000), // Job Object reports 1.5s including exited short-lived children
            t0,
            1_000,
        );
        assert_eq!(u1.cpu_time_ms, 1_500);
        assert_eq!(u1.process_count, 2);

        let u2 = tracker.record_sample_with_floor(
            5,
            &[(
                500,
                PidRawStats {
                    rss_bytes: 64 * 1024 * 1024,
                    cpu_ns: 300_000_000,
                },
            )],
            Some(2_500_000_000),
            t0 + Duration::from_millis(250),
            1_250,
        );
        assert_eq!(u2.cpu_time_ms, 2_500);
        assert!(u2.cpu_percent > 350.0);

        let limits = EffectiveResourceLimits {
            max_memory_mb: 128,
            max_cpu_time_secs: 2,
            max_tree_processes: 10,
            max_lifetime_secs: 60,
        };
        let reason = evaluate_resource_limits(&u2, limits).expect("CPU breaker must trip");
        assert_eq!(reason.kind, TerminationKind::CpuTimeLimitExceeded);
    }
}
