//! Low-overhead process-tree resource sampling (`proc_pidinfo` on macOS, `/proc` on Linux)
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
    pub fn sample_pids(&mut self, pids: &[u32], sampled_at_ms: i64) -> ProcessResourceUsage {
        let now = Instant::now();
        let mut live_stats = Vec::with_capacity(pids.len());
        for &pid in pids {
            if let Some(st) = sample_pid_stats(pid) {
                live_stats.push((pid, st));
            }
        }
        self.record_sample(pids.len(), &live_stats, now, sampled_at_ms)
    }

    /// Internal deterministic update helper (separated for unit testing).
    pub(crate) fn record_sample(
        &mut self,
        process_count: usize,
        live_stats: &[(u32, PidRawStats)],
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
        self.accumulated_cpu_ns = self.accumulated_cpu_ns.saturating_add(delta_cpu_ns);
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

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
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

    #[cfg(any(target_os = "macos", target_os = "linux"))]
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
}
