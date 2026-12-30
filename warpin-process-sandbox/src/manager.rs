//! Thread-safe [`SandboxProcessManager`] with atomic concurrency-slot reservation,
//! process-group, POSIX PTY & Windows ConPTY lifecycle, `vt100` virtual terminal frame rendering,
//! cross-platform process-tree resource sampling & hard circuit breakers, orphan-tree tracking,
//! isolated environments, ephemeral port allocation, ring logs, readiness probes,
//! and safe `Drop` cleanup.

use std::collections::{BTreeMap, HashMap};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::SandboxError;
use crate::metrics::{
    EffectiveResourceLimits, ProcessMetricsSnapshot, ProcessMetricsTracker, ProcessResourceUsage,
    RESOURCE_SAMPLE_INTERVAL_MS, TerminationKind, TerminationReason, evaluate_resource_limits,
};
use crate::probe::{ProcessExitSnapshot, ReadyProbeOutcome, ReadyProbeSpec, run_ready_probe};
use crate::pty::{
    MAX_STDIN_WRITE_BYTES, PIPE_SCREEN_TAIL_BYTES, PIPE_SCREEN_TAIL_LINES, PtySize, TerminalMode,
    TerminalScreenSnapshot, VirtualTerminalScreen, WriteStdinOutcome, build_pipe_screen_snapshot,
};
use crate::ring_log::{LogEntry, LogStream, LogStreamFilter, RingLogBuffer, Utf8LineDecoder};
use crate::seatbelt::{IsolationMode, SeatbeltProfileSpec, materialize_seatbelt_profile};
use crate::tree_kill::{
    configure_isolated_process_group, kill_process_tree_sync, stop_process_tree_live_async,
};
#[cfg(not(windows))]
use crate::tree_kill::enumerate_descendant_pids;

#[cfg(unix)]
use crate::pty::unix_pty::{
    UnixPtyMaster as PlatformPtyMaster, configure_command_for_pty, create_wakeup_pipe,
    open_pty_pair,
};
#[cfg(windows)]
use crate::metrics::sample_process_tree_metrics;
#[cfg(windows)]
use crate::pty::windows_pty::{
    OwnedWinHandle, WindowsPtyMaster as PlatformPtyMaster, spawn_conpty_process,
    terminate_win_process_handle, wait_win_process_exit,
};
#[cfg(windows)]
use crate::tree_kill::{WindowsJobHandle, enumerate_tree_pids_with_job};

pub const DEFAULT_MAX_CONCURRENT_PROCESSES: usize = 4;
pub const HARD_CAP_MAX_CONCURRENT_PROCESSES: usize = 8;
pub const DEFAULT_RING_BUFFER_BYTES: usize = 2 * 1024 * 1024;
pub const HARD_CAP_RING_BUFFER_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 1800;
pub const HARD_CAP_MAX_LIFETIME_SECS: u64 = 7200;
pub const DEFAULT_STOP_GRACE_MS: u64 = 1200;
pub const HARD_CAP_STOP_GRACE_MS: u64 = 1600;
pub const DEFAULT_MAX_LOG_READ_BYTES: usize = 32 * 1024;
pub const HARD_CAP_MAX_LOG_READ_BYTES: usize = 128 * 1024;
pub const DEFAULT_MAX_MEMORY_MB: u64 = 2048;
pub const HARD_CAP_MAX_MEMORY_MB: u64 = 8192;
pub const DEFAULT_MAX_CPU_TIME_SECS: u64 = 900;
pub const HARD_CAP_MAX_CPU_TIME_SECS: u64 = 3600;
pub const DEFAULT_MAX_TREE_PROCESSES: usize = 32;
pub const HARD_CAP_MAX_TREE_PROCESSES: usize = 128;

const MAX_RETAINED_FINISHED_RECORDS: usize = 64;
const READER_CHUNK_BYTES: usize = 8 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;
const PIPE_STDIN_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

const fn default_max_memory_mb() -> u64 {
    DEFAULT_MAX_MEMORY_MB
}

const fn default_max_cpu_time_secs() -> u64 {
    DEFAULT_MAX_CPU_TIME_SECS
}

const fn default_max_tree_processes() -> usize {
    DEFAULT_MAX_TREE_PROCESSES
}

/// Configurable resource limits enforced by [`SandboxProcessManager`] (always clamped to hard caps).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLimits {
    /// Maximum concurrent running processes per `session_key` (default 4, hard cap 8).
    pub max_concurrent_processes: usize,
    /// Optional global concurrent process cap across all sessions (defaults to
    /// `max_concurrent_processes`, hard cap 8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_global_concurrent_processes: Option<usize>,
    /// Per-process stdout+stderr/PTY ring buffer byte capacity (default 2 MiB).
    pub ring_buffer_bytes: usize,
    /// Maximum process lifetime before automatic termination (default 1800s, hard cap 7200s).
    pub max_lifetime_secs: u64,
    /// Graceful `SIGTERM` wait window before `SIGKILL` escalation (default 1200ms).
    pub stop_grace_ms: u64,
    /// Default byte budget for `read_logs` (default 32 KiB, hard cap 128 KiB).
    pub max_log_read_bytes: usize,
    /// Maximum process-tree resident memory in MiB before circuit breaker trips (default 2048, hard cap 8192).
    #[serde(default = "default_max_memory_mb")]
    pub max_memory_mb: u64,
    /// Maximum cumulative process-tree CPU time in seconds before circuit breaker trips (default 900, hard cap 3600).
    #[serde(default = "default_max_cpu_time_secs")]
    pub max_cpu_time_secs: u64,
    /// Maximum live processes in a single process tree before circuit breaker trips (default 32, hard cap 128).
    #[serde(default = "default_max_tree_processes")]
    pub max_tree_processes: usize,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            max_concurrent_processes: DEFAULT_MAX_CONCURRENT_PROCESSES,
            max_global_concurrent_processes: None,
            ring_buffer_bytes: DEFAULT_RING_BUFFER_BYTES,
            max_lifetime_secs: DEFAULT_MAX_LIFETIME_SECS,
            stop_grace_ms: DEFAULT_STOP_GRACE_MS,
            max_log_read_bytes: DEFAULT_MAX_LOG_READ_BYTES,
            max_memory_mb: DEFAULT_MAX_MEMORY_MB,
            max_cpu_time_secs: DEFAULT_MAX_CPU_TIME_SECS,
            max_tree_processes: DEFAULT_MAX_TREE_PROCESSES,
        }
    }
}

impl SandboxLimits {
    /// Clamps all configurable fields within non-bypassable hard caps.
    pub fn normalized(&self) -> Self {
        let per_session = self
            .max_concurrent_processes
            .clamp(1, HARD_CAP_MAX_CONCURRENT_PROCESSES);
        let global = self
            .max_global_concurrent_processes
            .unwrap_or(per_session)
            .clamp(per_session, HARD_CAP_MAX_CONCURRENT_PROCESSES);
        Self {
            max_concurrent_processes: per_session,
            max_global_concurrent_processes: Some(global),
            ring_buffer_bytes: self
                .ring_buffer_bytes
                .clamp(1024, HARD_CAP_RING_BUFFER_BYTES),
            max_lifetime_secs: self.max_lifetime_secs.clamp(1, HARD_CAP_MAX_LIFETIME_SECS),
            stop_grace_ms: self.stop_grace_ms.clamp(50, HARD_CAP_STOP_GRACE_MS),
            max_log_read_bytes: self
                .max_log_read_bytes
                .clamp(256, HARD_CAP_MAX_LOG_READ_BYTES),
            max_memory_mb: self.max_memory_mb.clamp(1, HARD_CAP_MAX_MEMORY_MB),
            max_cpu_time_secs: self.max_cpu_time_secs.clamp(1, HARD_CAP_MAX_CPU_TIME_SECS),
            max_tree_processes: self
                .max_tree_processes
                .clamp(1, HARD_CAP_MAX_TREE_PROCESSES),
        }
    }

    pub fn effective_global_limit(&self) -> usize {
        self.max_global_concurrent_processes
            .unwrap_or(self.max_concurrent_processes)
            .clamp(1, HARD_CAP_MAX_CONCURRENT_PROCESSES)
    }
}

/// Spawn specification for launching an isolated process.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SandboxSpawnSpec {
    pub session_key: String,
    pub workdir: PathBuf,
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// When `true`, binds `127.0.0.1:0` to allocate a free port and exports `PORT` and `WARPIN_SANDBOX_PORT`.
    #[serde(default)]
    pub allocate_port: bool,
    #[serde(default)]
    pub isolation_mode: IsolationMode,
    /// When `true`, overrides `HOME` to an isolated directory inside the sandbox temp directory
    /// while preserving toolchain paths (`CARGO_HOME`, `RUSTUP_HOME`, `PNPM_HOME`, `PATH`).
    #[serde(default)]
    pub isolated_home: bool,
    /// Additional write-denied directories for [`IsolationMode::StrictSeatbeltMacOs`].
    #[serde(default)]
    pub extra_deny_write_paths: Vec<PathBuf>,
    /// Optional per-process lifetime override (clamped to manager `max_lifetime_secs`).
    #[serde(default)]
    pub max_lifetime_secs: Option<u64>,
    /// Terminal mode: `Pipe` (default) or interactive `Pty { cols, rows }`.
    #[serde(default)]
    pub terminal_mode: TerminalMode,
    /// When `true` in `Pipe` mode, keeps stdin pipe open for [`SandboxProcessManager::write_stdin`].
    /// In `Pty` mode, stdin is always attached to the PTY regardless of this flag.
    #[serde(default)]
    pub enable_stdin: bool,
    /// Optional per-process memory cap in MiB (clamped to manager `max_memory_mb` and hard cap 8192).
    #[serde(default)]
    pub max_memory_mb: Option<u64>,
    /// Optional per-process cumulative CPU time cap in seconds (clamped to manager `max_cpu_time_secs` and hard cap 3600).
    #[serde(default)]
    pub max_cpu_time_secs: Option<u64>,
    /// Optional per-process descendant tree process count cap (clamped to manager `max_tree_processes` and hard cap 128).
    #[serde(default)]
    pub max_tree_processes: Option<usize>,
}

/// Lifecycle state of a managed sandbox process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Running,
    Exited,
    Stopped,
    TimedOut,
    ResourceLimitExceeded,
}

impl ProcessState {
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Running)
    }
}

/// Handle information returned immediately by [`SandboxProcessManager::start`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessHandleInfo {
    pub process_id: String,
    pub session_key: String,
    pub pid: u32,
    pub pgid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocated_port: Option<u16>,
    pub started_at_ms: i64,
    pub state: ProcessState,
    pub isolation_mode: IsolationMode,
    #[serde(default)]
    pub terminal_mode: TerminalMode,
    #[serde(default)]
    pub stdin_open: bool,
}

/// Summary record returned by [`SandboxProcessManager::list`] and [`SandboxProcessManager::get`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub process_id: String,
    pub session_key: String,
    pub program: String,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub pid: u32,
    pub pgid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocated_port: Option<u16>,
    pub started_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<i64>,
    pub uptime_ms: u64,
    pub state: ProcessState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub isolation_mode: IsolationMode,
    #[serde(default)]
    pub terminal_mode: TerminalMode,
    #[serde(default)]
    pub stdin_open: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<TerminationReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_usage: Option<ProcessResourceUsage>,
}

/// Incremental log read payload returned by [`SandboxProcessManager::read_logs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLogSlice {
    pub process_id: String,
    pub entries: Vec<LogEntry>,
    pub next_cursor: u64,
    pub earliest_cursor: u64,
    pub dropped_bytes: u64,
    pub truncated: bool,
    pub state: ProcessState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub uptime_ms: u64,
}

/// Outcome returned by [`SandboxProcessManager::stop`] and [`SandboxProcessManager::stop_session`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessStopOutcome {
    pub process_id: String,
    pub stopped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub killed_pids_count: usize,
    pub forced_sigkill: bool,
    pub duration_ms: u64,
}

#[derive(Clone, Debug)]
struct ProcessRuntimeStatus {
    state: ProcessState,
    exit_code: Option<i32>,
    ended_at_ms: Option<i64>,
    termination_reason: Option<TerminationReason>,
    /// Set by `stop_internal` before sending signals so the reaper never races and overwrites
    /// `ResourceLimitExceeded` / `TimedOut` / `Stopped` with `Exited`, while keeping `state`
    /// as `Running` until the entire process tree is actually terminated.
    pending_termination: Option<(ProcessState, Option<TerminationReason>)>,
    /// `true` once both the root child and all process-group descendants are confirmed dead.
    /// Prevents double-signalling recycled PIDs while ensuring orphaned grandchildren are cleaned.
    tree_cleaned: bool,
}

enum StdinTransport {
    Disabled,
    Pipe(Option<ChildStdin>),
    #[cfg(any(unix, windows))]
    Pty {
        master: Arc<PlatformPtyMaster>,
        closed: bool,
    },
}

enum SpawnedChild {
    Tokio(Box<tokio::process::Child>),
    #[cfg(windows)]
    WinHandle(Arc<OwnedWinHandle>),
}

impl SpawnedChild {
    async fn wait_exit_code(self) -> Option<i32> {
        match self {
            Self::Tokio(mut child) => child.wait().await.ok().and_then(|st| st.code()),
            #[cfg(windows)]
            Self::WinHandle(handle) => {
                tokio::task::spawn_blocking(move || wait_win_process_exit(&handle))
                    .await
                    .ok()
                    .flatten()
            }
        }
    }

    fn start_kill_best_effort(&mut self) {
        match self {
            Self::Tokio(child) => {
                let _ = child.start_kill();
            }
            #[cfg(windows)]
            Self::WinHandle(handle) => {
                terminate_win_process_handle(handle);
            }
        }
    }
}

struct ManagedProcess {
    process_id: String,
    session_key: String,
    program: String,
    args: Vec<String>,
    workdir: PathBuf,
    pid: u32,
    pgid: u32,
    allocated_port: Option<u16>,
    isolation_mode: IsolationMode,
    terminal_mode: Mutex<TerminalMode>,
    stdin_open: Arc<AtomicBool>,
    stdin_transport: Arc<AsyncMutex<StdinTransport>>,
    terminal_screen: Option<Arc<Mutex<VirtualTerminalScreen>>>,
    #[cfg(any(unix, windows))]
    pty_master: Arc<Mutex<Option<Arc<PlatformPtyMaster>>>>,
    /// Set to `true` immediately after `child.wait().await` reaps the root child PID so no
    /// concurrent stop/monitor/Drop loop ever queries or signals a recycled root PID.
    root_reaped: Arc<AtomicBool>,
    effective_limits: EffectiveResourceLimits,
    metrics: Arc<Mutex<ProcessMetricsTracker>>,
    started_at_ms: i64,
    logs: Arc<Mutex<RingLogBuffer>>,
    status: Arc<Mutex<ProcessRuntimeStatus>>,
    exit_notify: Arc<Notify>,
    io_done_notify: Arc<Notify>,
    lifecycle_cancel: CancellationToken,
    stop_lock: AsyncMutex<()>,
    _sandbox_dir: Mutex<Option<TempDir>>,
    #[cfg(windows)]
    windows_job: Arc<Mutex<Option<Arc<WindowsJobHandle>>>>,
}

impl ManagedProcess {
    fn snapshot_status(&self) -> ProcessRuntimeStatus {
        self.status
            .lock()
            .map(|g| g.clone())
            .unwrap_or(ProcessRuntimeStatus {
                state: ProcessState::Stopped,
                exit_code: None,
                ended_at_ms: Some(now_ms()),
                termination_reason: None,
                pending_termination: None,
                tree_cleaned: true,
            })
    }

    fn current_terminal_mode(&self) -> TerminalMode {
        self.terminal_mode
            .lock()
            .map(|g| *g)
            .unwrap_or(TerminalMode::Pipe)
    }

    fn uptime_ms(&self, status: &ProcessRuntimeStatus) -> u64 {
        let end = status.ended_at_ms.unwrap_or_else(now_ms);
        end.saturating_sub(self.started_at_ms).max(0) as u64
    }

    fn summary(&self) -> ProcessSummary {
        let status = self.snapshot_status();
        let resource_usage = self.metrics.lock().ok().and_then(|m| {
            m.latest_usage().map(|mut u| {
                if status.tree_cleaned {
                    u.rss_bytes = 0;
                    u.cpu_percent = 0.0;
                    u.process_count = 0;
                }
                u
            })
        });
        ProcessSummary {
            process_id: self.process_id.clone(),
            session_key: self.session_key.clone(),
            program: self.program.clone(),
            args: self.args.clone(),
            workdir: self.workdir.clone(),
            pid: self.pid,
            pgid: self.pgid,
            allocated_port: self.allocated_port,
            started_at_ms: self.started_at_ms,
            ended_at_ms: status.ended_at_ms,
            uptime_ms: self.uptime_ms(&status),
            state: status.state,
            exit_code: status.exit_code,
            isolation_mode: self.isolation_mode,
            terminal_mode: self.current_terminal_mode(),
            stdin_open: status.state.is_active() && self.stdin_open.load(Ordering::Acquire),
            termination_reason: status.termination_reason,
            resource_usage,
        }
    }
}

#[derive(Default)]
struct ProcessTable {
    processes: HashMap<String, Arc<ManagedProcess>>,
    in_flight_global: usize,
    in_flight_by_session: HashMap<String, usize>,
}

struct SandboxProcessManagerInner {
    limits: SandboxLimits,
    table: Mutex<ProcessTable>,
}

/// RAII reservation guard eliminating TOCTOU concurrency races before spawning an OS process.
struct ConcurrencySlotGuard {
    inner: Arc<SandboxProcessManagerInner>,
    session_key: String,
    active: bool,
}

impl ConcurrencySlotGuard {
    fn acquire(
        inner: Arc<SandboxProcessManagerInner>,
        session_key: &str,
    ) -> Result<Self, SandboxError> {
        let mut table = inner
            .table
            .lock()
            .map_err(|_| SandboxError::Internal("process table mutex poisoned".to_string()))?;

        let mut global_active = table.in_flight_global;
        let mut session_active = table
            .in_flight_by_session
            .get(session_key)
            .copied()
            .unwrap_or(0);

        for proc_rec in table.processes.values() {
            if !proc_rec.snapshot_status().tree_cleaned {
                global_active += 1;
                if proc_rec.session_key == session_key {
                    session_active += 1;
                }
            }
        }

        if session_active >= inner.limits.max_concurrent_processes {
            return Err(SandboxError::ConcurrencyLimitExceeded(format!(
                "session '{session_key}' reached max concurrent processes ({})",
                inner.limits.max_concurrent_processes
            )));
        }
        let global_cap = inner.limits.effective_global_limit();
        if global_active >= global_cap {
            return Err(SandboxError::ConcurrencyLimitExceeded(format!(
                "global max concurrent processes ({global_cap}) reached"
            )));
        }

        table.in_flight_global += 1;
        *table
            .in_flight_by_session
            .entry(session_key.to_string())
            .or_insert(0) += 1;
        drop(table);

        Ok(Self {
            inner,
            session_key: session_key.to_string(),
            active: true,
        })
    }

    fn commit(
        mut self,
        process_id: String,
        managed: Arc<ManagedProcess>,
    ) -> Result<(), SandboxError> {
        let mut table = self
            .inner
            .table
            .lock()
            .map_err(|_| SandboxError::Internal("process table mutex poisoned".to_string()))?;
        release_in_flight_locked(&mut table, &self.session_key);
        self.active = false;
        evict_oldest_finished_locked(&mut table.processes);
        table.processes.insert(process_id, managed);
        Ok(())
    }
}

impl Drop for ConcurrencySlotGuard {
    fn drop(&mut self) {
        if self.active
            && let Ok(mut table) = self.inner.table.lock()
        {
            release_in_flight_locked(&mut table, &self.session_key);
            self.active = false;
        }
    }
}

fn release_in_flight_locked(table: &mut ProcessTable, session_key: &str) {
    table.in_flight_global = table.in_flight_global.saturating_sub(1);
    if let Some(count) = table.in_flight_by_session.get_mut(session_key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            table.in_flight_by_session.remove(session_key);
        }
    }
}

impl Drop for SandboxProcessManagerInner {
    fn drop(&mut self) {
        if let Ok(table) = self.table.lock() {
            for proc_rec in table.processes.values() {
                proc_rec.lifecycle_cancel.cancel();
                proc_rec.stdin_open.store(false, Ordering::Release);
                #[cfg(any(unix, windows))]
                if let Ok(mut guard) = proc_rec.pty_master.lock()
                    && let Some(pty) = guard.take()
                {
                    pty.signal_reader_shutdown();
                }
                if let Ok(mut sink) = proc_rec.stdin_transport.try_lock() {
                    *sink = StdinTransport::Disabled;
                }
                let root_reaped = proc_rec.root_reaped.load(Ordering::Acquire);
                let needs_cleanup = match proc_rec.status.lock() {
                    Ok(st) => !st.tree_cleaned,
                    Err(_) => false,
                };
                if needs_cleanup {
                    #[cfg(windows)]
                    if let Ok(mut job_guard) = proc_rec.windows_job.lock()
                        && let Some(job) = job_guard.take()
                    {
                        job.terminate();
                    }
                    kill_process_tree_sync(proc_rec.pid, proc_rec.pgid, root_reaped);
                    if let Ok(mut st) = proc_rec.status.lock() {
                        st.tree_cleaned = true;
                        if st.state.is_active() {
                            st.state = ProcessState::Stopped;
                            if st.termination_reason.is_none() {
                                st.termination_reason = Some(TerminationReason {
                                    kind: TerminationKind::UserStopped,
                                    limit_value: 0,
                                    observed_value: 0,
                                    message: "process manager dropped".to_string(),
                                });
                            }
                        }
                        if st.ended_at_ms.is_none() {
                            st.ended_at_ms = Some(now_ms());
                        }
                    }
                }
            }
        }
    }
}

/// Thread-safe, `Clone`able sandbox process-group and POSIX PTY manager.
///
/// Dropping the last handle synchronously terminates all still-uncleaned managed process trees.
#[derive(Clone)]
pub struct SandboxProcessManager {
    inner: Arc<SandboxProcessManagerInner>,
}

impl Default for SandboxProcessManager {
    fn default() -> Self {
        Self::new(SandboxLimits::default())
    }
}

impl SandboxProcessManager {
    /// Creates a new manager with limits clamped to non-bypassable hard caps.
    pub fn new(limits: SandboxLimits) -> Self {
        Self {
            inner: Arc::new(SandboxProcessManagerInner {
                limits: limits.normalized(),
                table: Mutex::new(ProcessTable::default()),
            }),
        }
    }

    pub fn limits(&self) -> SandboxLimits {
        self.inner.limits.clone()
    }

    /// Spawns a managed process in an isolated process group (or POSIX PTY session) with bounded
    /// ring logging, optional `vt100` terminal screen rendering, and active resource circuit breakers.
    pub async fn start(&self, spec: SandboxSpawnSpec) -> Result<ProcessHandleInfo, SandboxError> {
        validate_spawn_spec(&spec)?;

        let terminal_mode = spec.terminal_mode.normalized();
        let effective_limits = EffectiveResourceLimits {
            max_memory_mb: spec
                .max_memory_mb
                .unwrap_or(self.inner.limits.max_memory_mb)
                .clamp(1, self.inner.limits.max_memory_mb),
            max_cpu_time_secs: spec
                .max_cpu_time_secs
                .unwrap_or(self.inner.limits.max_cpu_time_secs)
                .clamp(1, self.inner.limits.max_cpu_time_secs),
            max_tree_processes: spec
                .max_tree_processes
                .unwrap_or(self.inner.limits.max_tree_processes)
                .clamp(1, self.inner.limits.max_tree_processes),
            max_lifetime_secs: spec
                .max_lifetime_secs
                .unwrap_or(self.inner.limits.max_lifetime_secs)
                .clamp(1, self.inner.limits.max_lifetime_secs),
        };

        #[cfg(not(any(unix, windows)))]
        if terminal_mode.is_pty() {
            return Err(SandboxError::PtyOperationFailed(
                "TerminalMode::Pty is only supported on Unix/macOS and Windows hosts".to_string(),
            ));
        }

        // Atomically reserve a concurrency slot BEFORE allocating ports, PTYs, tempdirs, or spawning.
        let slot_guard = ConcurrencySlotGuard::acquire(Arc::clone(&self.inner), &spec.session_key)?;

        let allocated_port = if spec.allocate_port {
            Some(allocate_ephemeral_loopback_port()?)
        } else {
            None
        };

        let sandbox_dir = tempfile::Builder::new()
            .prefix("warpin-sbx-")
            .tempdir()
            .map_err(|err| {
                SandboxError::SpawnFailed(format!("failed to create sandbox temp dir: {err}"))
            })?;
        let sandbox_tmp = sandbox_dir.path().join("tmp");
        std::fs::create_dir_all(&sandbox_tmp).map_err(|err| {
            SandboxError::SpawnFailed(format!("failed to create sandbox TMPDIR: {err}"))
        })?;

        let real_home = std::env::var_os("HOME").map(PathBuf::from);
        let iso_home = if spec.isolated_home {
            let dir = sandbox_dir.path().join("home");
            std::fs::create_dir_all(&dir).map_err(|err| {
                SandboxError::SpawnFailed(format!("failed to create isolated HOME: {err}"))
            })?;
            Some(dir)
        } else {
            None
        };

        let process_id = format!("sbx_{}", Uuid::new_v4().simple());
        let started_at_ms = now_ms();
        let logs = Arc::new(Mutex::new(RingLogBuffer::new(
            self.inner.limits.ring_buffer_bytes,
        )));

        let mut reader_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let mut terminal_screen: Option<Arc<Mutex<VirtualTerminalScreen>>> = None;
        #[cfg(any(unix, windows))]
        let mut pty_master_opt: Option<Arc<PlatformPtyMaster>> = None;

        #[cfg(windows)]
        let (mut spawned_child, pid, pgid, windows_job_opt, stdin_transport_val, initial_stdin_open) =
            if let Some(pty_size) = terminal_mode.pty_size() {
                if spec.isolation_mode == IsolationMode::StrictSeatbeltMacOs {
                    let profile_spec = SeatbeltProfileSpec {
                        workdir: spec.workdir.clone(),
                        sandbox_temp_dir: sandbox_dir.path().to_path_buf(),
                        extra_deny_write_paths: spec.extra_deny_write_paths.clone(),
                    };
                    let _ = materialize_seatbelt_profile(&profile_spec, real_home.as_deref())?;
                }

                let mut env_overrides: Vec<(String, String)> = Vec::new();
                let tmp_str = sandbox_tmp.to_string_lossy().into_owned();
                env_overrides.push(("TMPDIR".to_string(), tmp_str.clone()));
                env_overrides.push(("TEMP".to_string(), tmp_str.clone()));
                env_overrides.push(("TMP".to_string(), tmp_str));
                env_overrides.push((
                    "WARPIN_SANDBOX_DIR".to_string(),
                    sandbox_dir.path().to_string_lossy().into_owned(),
                ));
                if !spec.env.contains_key("TERM") {
                    env_overrides.push(("TERM".to_string(), "xterm-256color".to_string()));
                }
                if let Some(ref iso_home_dir) = iso_home {
                    if let Some(ref host_home) = real_home {
                        if std::env::var_os("CARGO_HOME").is_none() {
                            let default_cargo = host_home.join(".cargo");
                            if default_cargo.exists() {
                                env_overrides.push((
                                    "CARGO_HOME".to_string(),
                                    default_cargo.to_string_lossy().into_owned(),
                                ));
                            }
                        }
                        if std::env::var_os("RUSTUP_HOME").is_none() {
                            let default_rustup = host_home.join(".rustup");
                            if default_rustup.exists() {
                                env_overrides.push((
                                    "RUSTUP_HOME".to_string(),
                                    default_rustup.to_string_lossy().into_owned(),
                                ));
                            }
                        }
                    }
                    env_overrides.push((
                        "HOME".to_string(),
                        iso_home_dir.to_string_lossy().into_owned(),
                    ));
                }
                if let Some(port) = allocated_port {
                    let port_str = port.to_string();
                    env_overrides.push(("PORT".to_string(), port_str.clone()));
                    env_overrides.push(("WARPIN_SANDBOX_PORT".to_string(), port_str));
                }
                for (k, v) in &spec.env {
                    env_overrides.push((k.clone(), v.clone()));
                }

                let screen = Arc::new(Mutex::new(VirtualTerminalScreen::new(
                    pty_size,
                    started_at_ms,
                )));
                let conpty = spawn_conpty_process(
                    &spec.program,
                    &spec.args,
                    &spec.workdir,
                    &env_overrides,
                    pty_size,
                    Arc::clone(&logs),
                    Arc::clone(&screen),
                )?;
                reader_handles.push(conpty.reader_handle);
                terminal_screen = Some(screen);
                pty_master_opt = Some(Arc::clone(&conpty.master));
                let pid = conpty.pid;
                (
                    SpawnedChild::WinHandle(conpty.process_handle),
                    pid,
                    pid,
                    conpty.windows_job.map(Arc::new),
                    StdinTransport::Pty {
                        master: conpty.master,
                        closed: false,
                    },
                    true,
                )
            } else {
                let mut cmd = match spec.isolation_mode {
                    IsolationMode::StandardProcessGroup => {
                        let mut c = Command::new(&spec.program);
                        c.args(&spec.args);
                        c
                    }
                    IsolationMode::StrictSeatbeltMacOs => {
                        let profile_spec = SeatbeltProfileSpec {
                            workdir: spec.workdir.clone(),
                            sandbox_temp_dir: sandbox_dir.path().to_path_buf(),
                            extra_deny_write_paths: spec.extra_deny_write_paths.clone(),
                        };
                        let profile_path =
                            materialize_seatbelt_profile(&profile_spec, real_home.as_deref())?;
                        let mut c = Command::new(crate::seatbelt::MACOS_SANDBOX_EXEC_BIN);
                        c.arg("-f")
                            .arg(profile_path)
                            .arg(&spec.program)
                            .args(&spec.args);
                        c
                    }
                };

                cmd.current_dir(&spec.workdir).kill_on_drop(false);
                let stdin_stdio = if spec.enable_stdin {
                    Stdio::piped()
                } else {
                    Stdio::null()
                };
                cmd.stdin(stdin_stdio)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                configure_isolated_process_group(&mut cmd);

                cmd.env("TMPDIR", &sandbox_tmp);
                cmd.env("TEMP", &sandbox_tmp);
                cmd.env("TMP", &sandbox_tmp);
                cmd.env("WARPIN_SANDBOX_DIR", sandbox_dir.path());
                if let Some(ref iso_home_dir) = iso_home {
                    if let Some(ref host_home) = real_home {
                        if std::env::var_os("CARGO_HOME").is_none() {
                            let default_cargo = host_home.join(".cargo");
                            if default_cargo.exists() {
                                cmd.env("CARGO_HOME", default_cargo);
                            }
                        }
                        if std::env::var_os("RUSTUP_HOME").is_none() {
                            let default_rustup = host_home.join(".rustup");
                            if default_rustup.exists() {
                                cmd.env("RUSTUP_HOME", default_rustup);
                            }
                        }
                    }
                    cmd.env("HOME", iso_home_dir);
                }
                if let Some(port) = allocated_port {
                    let port_str = port.to_string();
                    cmd.env("PORT", &port_str);
                    cmd.env("WARPIN_SANDBOX_PORT", &port_str);
                }
                for (k, v) in &spec.env {
                    cmd.env(k, v);
                }

                let mut child = cmd.spawn().map_err(|err| {
                    SandboxError::SpawnFailed(format!("failed to spawn '{}': {err}", spec.program))
                })?;
                drop(cmd);

                let pid = match child.id() {
                    Some(pid) => pid,
                    None => {
                        let _ = child.start_kill();
                        let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                        return Err(SandboxError::SpawnFailed(
                            "spawned child exited before PID could be read".to_string(),
                        ));
                    }
                };
                let windows_job = match WindowsJobHandle::create_and_assign(pid) {
                    Ok(job) => Some(Arc::new(job)),
                    Err(err) => {
                        tracing::warn!(pid, error = %err, "failed to attach process to Windows Job Object");
                        None
                    }
                };

                let stdin = child.stdin.take();
                let stdout = child.stdout.take();
                let stderr = child.stderr.take();
                if let Some(pipe) = stdout {
                    let logs_clone = Arc::clone(&logs);
                    reader_handles.push(tokio::spawn(async move {
                        pump_stream_to_ring(pipe, LogStream::Stdout, logs_clone).await;
                    }));
                }
                if let Some(pipe) = stderr {
                    let logs_clone = Arc::clone(&logs);
                    reader_handles.push(tokio::spawn(async move {
                        pump_stream_to_ring(pipe, LogStream::Stderr, logs_clone).await;
                    }));
                }
                let (transport, open) = if spec.enable_stdin {
                    let is_open = stdin.is_some();
                    (StdinTransport::Pipe(stdin), is_open)
                } else {
                    (StdinTransport::Disabled, false)
                };
                (
                    SpawnedChild::Tokio(Box::new(child)),
                    pid,
                    pid,
                    windows_job,
                    transport,
                    open,
                )
            };

        #[cfg(not(windows))]
        let (mut spawned_child, pid, pgid, stdin_transport_val, initial_stdin_open) = {
            let mut cmd = match spec.isolation_mode {
                IsolationMode::StandardProcessGroup => {
                    let mut c = Command::new(&spec.program);
                    c.args(&spec.args);
                    c
                }
                IsolationMode::StrictSeatbeltMacOs => {
                    let profile_spec = SeatbeltProfileSpec {
                        workdir: spec.workdir.clone(),
                        sandbox_temp_dir: sandbox_dir.path().to_path_buf(),
                        extra_deny_write_paths: spec.extra_deny_write_paths.clone(),
                    };
                    let profile_path =
                        materialize_seatbelt_profile(&profile_spec, real_home.as_deref())?;
                    let mut c = Command::new(crate::seatbelt::MACOS_SANDBOX_EXEC_BIN);
                    c.arg("-f")
                        .arg(profile_path)
                        .arg(&spec.program)
                        .args(&spec.args);
                    c
                }
            };

            cmd.current_dir(&spec.workdir).kill_on_drop(false);

            #[cfg(unix)]
            let mut pty_prealloc = if let Some(pty_size) = terminal_mode.pty_size() {
                let pair = open_pty_pair(pty_size)?;
                // Allocate the reader wakeup pipe BEFORE spawning so post-spawn PTY setup is infallible.
                let wakeup = create_wakeup_pipe()?;
                configure_command_for_pty(&mut cmd, &pair.slave_fd)?;
                Some((pair, wakeup))
            } else {
                None
            };

            if !terminal_mode.is_pty() {
                let stdin_stdio = if spec.enable_stdin {
                    Stdio::piped()
                } else {
                    Stdio::null()
                };
                cmd.stdin(stdin_stdio)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                configure_isolated_process_group(&mut cmd);
            }

            // Inject isolated sandbox temporary directories while preserving toolchain env vars.
            cmd.env("TMPDIR", &sandbox_tmp);
            cmd.env("TEMP", &sandbox_tmp);
            cmd.env("TMP", &sandbox_tmp);
            cmd.env("WARPIN_SANDBOX_DIR", sandbox_dir.path());

            if terminal_mode.is_pty() && !spec.env.contains_key("TERM") {
                cmd.env("TERM", "xterm-256color");
            }

            if let Some(ref iso_home_dir) = iso_home {
                if let Some(ref host_home) = real_home {
                    if std::env::var_os("CARGO_HOME").is_none() {
                        let default_cargo = host_home.join(".cargo");
                        if default_cargo.exists() {
                            cmd.env("CARGO_HOME", default_cargo);
                        }
                    }
                    if std::env::var_os("RUSTUP_HOME").is_none() {
                        let default_rustup = host_home.join(".rustup");
                        if default_rustup.exists() {
                            cmd.env("RUSTUP_HOME", default_rustup);
                        }
                    }
                }
                cmd.env("HOME", iso_home_dir);
            }

            if let Some(port) = allocated_port {
                let port_str = port.to_string();
                cmd.env("PORT", &port_str);
                cmd.env("WARPIN_SANDBOX_PORT", &port_str);
            }

            for (k, v) in &spec.env {
                cmd.env(k, v);
            }

            let mut child = cmd.spawn().map_err(|err| {
                SandboxError::SpawnFailed(format!("failed to spawn '{}': {err}", spec.program))
            })?;
            // Drop `cmd` immediately so cloned PTY slave Stdio handles are closed in the parent.
            drop(cmd);

            let pid = match child.id() {
                Some(pid) => pid,
                None => {
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
                    return Err(SandboxError::SpawnFailed(
                        "spawned child exited before PID could be read".to_string(),
                    ));
                }
            };
            let pgid = pid;

            let (transport, open) = if let Some(pty_size) = terminal_mode.pty_size() {
                #[cfg(unix)]
                {
                    let (pair, wakeup) = pty_prealloc
                        .take()
                        .expect("pty_prealloc must be allocated in Pty mode");
                    // Close parent's reference to slave_fd immediately so child exit delivers EOF/HUP.
                    drop(pair.slave_fd);

                    let screen = Arc::new(Mutex::new(VirtualTerminalScreen::new(
                        pty_size,
                        started_at_ms,
                    )));
                    let (master, reader_handle) = PlatformPtyMaster::start(
                        pair.master_fd,
                        wakeup,
                        Arc::clone(&logs),
                        Arc::clone(&screen),
                    );
                    reader_handles.push(reader_handle);
                    terminal_screen = Some(screen);
                    pty_master_opt = Some(Arc::clone(&master));
                    (
                        StdinTransport::Pty {
                            master,
                            closed: false,
                        },
                        true,
                    )
                }
                #[cfg(not(unix))]
                {
                    let _ = pty_size;
                    unreachable!("non-unix/non-windows Pty rejected before spawn")
                }
            } else {
                let stdin = child.stdin.take();
                let stdout = child.stdout.take();
                let stderr = child.stderr.take();

                if let Some(pipe) = stdout {
                    let logs_clone = Arc::clone(&logs);
                    reader_handles.push(tokio::spawn(async move {
                        pump_stream_to_ring(pipe, LogStream::Stdout, logs_clone).await;
                    }));
                }
                if let Some(pipe) = stderr {
                    let logs_clone = Arc::clone(&logs);
                    reader_handles.push(tokio::spawn(async move {
                        pump_stream_to_ring(pipe, LogStream::Stderr, logs_clone).await;
                    }));
                }

                if spec.enable_stdin {
                    let open = stdin.is_some();
                    (StdinTransport::Pipe(stdin), open)
                } else {
                    (StdinTransport::Disabled, false)
                }
            };

            (SpawnedChild::Tokio(Box::new(child)), pid, pgid, transport, open)
        };

        let status = Arc::new(Mutex::new(ProcessRuntimeStatus {
            state: ProcessState::Running,
            exit_code: None,
            ended_at_ms: None,
            termination_reason: None,
            pending_termination: None,
            tree_cleaned: false,
        }));
        let root_reaped = Arc::new(AtomicBool::new(false));
        let exit_notify = Arc::new(Notify::new());
        let io_done_notify = Arc::new(Notify::new());
        let lifecycle_cancel = CancellationToken::new();
        let metrics = Arc::new(Mutex::new(ProcessMetricsTracker::default()));

        let stdin_open = Arc::new(AtomicBool::new(initial_stdin_open));
        let stdin_transport = Arc::new(AsyncMutex::new(stdin_transport_val));
        #[cfg(any(unix, windows))]
        let pty_master = Arc::new(Mutex::new(pty_master_opt));
        #[cfg(windows)]
        let windows_job = Arc::new(Mutex::new(windows_job_opt));

        let managed = Arc::new(ManagedProcess {
            process_id: process_id.clone(),
            session_key: spec.session_key.clone(),
            program: spec.program.clone(),
            args: spec.args.clone(),
            workdir: spec.workdir.clone(),
            pid,
            pgid,
            allocated_port,
            isolation_mode: spec.isolation_mode,
            terminal_mode: Mutex::new(terminal_mode),
            stdin_open: Arc::clone(&stdin_open),
            stdin_transport: Arc::clone(&stdin_transport),
            terminal_screen,
            #[cfg(any(unix, windows))]
            pty_master: Arc::clone(&pty_master),
            root_reaped: Arc::clone(&root_reaped),
            effective_limits,
            metrics,
            started_at_ms,
            logs: Arc::clone(&logs),
            status: Arc::clone(&status),
            exit_notify: Arc::clone(&exit_notify),
            io_done_notify: Arc::clone(&io_done_notify),
            lifecycle_cancel: lifecycle_cancel.clone(),
            stop_lock: AsyncMutex::new(()),
            _sandbox_dir: Mutex::new(Some(sandbox_dir)),
            #[cfg(windows)]
            windows_job: Arc::clone(&windows_job),
        });

        if let Err(err) = slot_guard.commit(process_id.clone(), Arc::clone(&managed)) {
            #[cfg(any(unix, windows))]
            release_io_resources(&stdin_transport, &pty_master).await;
            #[cfg(not(any(unix, windows)))]
            release_io_resources(&stdin_transport).await;
            #[cfg(windows)]
            if let Ok(mut job_guard) = windows_job.lock()
                && let Some(job) = job_guard.take()
            {
                job.terminate();
            }
            kill_process_tree_sync(pid, pgid, false);
            spawned_child.start_kill_best_effort();
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                spawned_child.wait_exit_code(),
            )
            .await;
            return Err(err);
        }

        // Spawn reaper task so exited children never become zombies; keep `tree_cleaned = false`
        // if background grandchildren survive parent exit so stop/stop_session/Drop/watchdog reap them.
        {
            let status_reap = Arc::clone(&status);
            let root_reaped_reap = Arc::clone(&root_reaped);
            let exit_notify_reap = Arc::clone(&exit_notify);
            let io_done_reap = Arc::clone(&io_done_notify);
            let cancel_reap = lifecycle_cancel.clone();
            let stdin_open_reap = Arc::clone(&stdin_open);
            let stdin_transport_reap = Arc::clone(&stdin_transport);
            #[cfg(any(unix, windows))]
            let pty_master_reap = Arc::clone(&pty_master);
            #[cfg(windows)]
            let windows_job_reap = Arc::clone(&windows_job);
            tokio::spawn(async move {
                let code = spawned_child.wait_exit_code().await;
                // Flip `root_reaped` IMMEDIATELY after wait returns so no concurrent
                // stop/monitor/Drop sweep ever queries or signals a recycled root PID.
                root_reaped_reap.store(true, Ordering::Release);
                stdin_open_reap.store(false, Ordering::Release);

                let still_has_pgid_descendants = tokio::task::spawn_blocking(move || {
                    #[cfg(windows)]
                    {
                        let job_opt = windows_job_reap.lock().ok().and_then(|g| g.clone());
                        !enumerate_tree_pids_with_job(pid, pgid, true, job_opt.as_deref())
                            .is_empty()
                    }
                    #[cfg(not(windows))]
                    {
                        !enumerate_descendant_pids(pid, pgid, true).is_empty()
                    }
                })
                .await
                .unwrap_or(false);

                let mut became_tree_cleaned = false;
                if let Ok(mut guard) = status_reap.lock() {
                    if guard.exit_code.is_none() {
                        guard.exit_code = code;
                    }
                    let has_pending_stop = guard.pending_termination.is_some();
                    // If `stop_internal` is actively terminating this tree, let `stop_internal`
                    // atomically commit the final state, reason, and `tree_cleaned` after full cleanup.
                    if !has_pending_stop {
                        if guard.state.is_active() {
                            guard.state = ProcessState::Exited;
                            if guard.termination_reason.is_none() {
                                guard.termination_reason = Some(TerminationReason {
                                    kind: TerminationKind::NormalExit,
                                    limit_value: 0,
                                    observed_value: code.map_or(0, |c| c.max(0) as u64),
                                    message: match code {
                                        Some(c) => format!("process exited with status code {c}"),
                                        None => "process exited via signal".to_string(),
                                    },
                                });
                            }
                        }
                        if guard.ended_at_ms.is_none() {
                            guard.ended_at_ms = Some(now_ms());
                        }
                        if !still_has_pgid_descendants {
                            guard.tree_cleaned = true;
                            became_tree_cleaned = true;
                        }
                    }
                }
                if became_tree_cleaned {
                    cancel_reap.cancel();
                    // On Windows ConPTY, close the pseudoconsole handle first while the reader
                    // thread is still draining so conhost flushes final output and delivers EOF.
                    #[cfg(windows)]
                    if let Some(pty) = pty_master_reap.lock().ok().and_then(|g| g.clone()) {
                        let _ = tokio::task::spawn_blocking(move || {
                            pty.close_pseudo_console();
                        })
                        .await;
                    }
                }
                exit_notify_reap.notify_waiters();

                // Wait for stdout/stderr/PTY reader tasks to finish draining final output.
                let mut remaining_readers = Vec::new();
                let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(300);
                for mut h in reader_handles {
                    let rem = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() || tokio::time::timeout(rem, &mut h).await.is_err() {
                        remaining_readers.push(h);
                    }
                }

                // Release PTY master (`/dev/ptmx` or ConPTY) and Pipe stdin handles immediately
                // once the tree is fully cleaned so finished records do not pin OS descriptors.
                if became_tree_cleaned {
                    #[cfg(any(unix, windows))]
                    release_io_resources(&stdin_transport_reap, &pty_master_reap).await;
                    #[cfg(not(any(unix, windows)))]
                    release_io_resources(&stdin_transport_reap).await;

                    for h in remaining_readers {
                        let _ = tokio::time::timeout(Duration::from_millis(100), h).await;
                    }
                }
                io_done_reap.notify_waiters();
            });
        }

        // Spawn 250ms background resource monitor & hard circuit breaker using a Weak manager reference.
        {
            let weak_inner: Weak<SandboxProcessManagerInner> = Arc::downgrade(&self.inner);
            let pid_for_monitor = process_id.clone();
            let cancel_monitor = lifecycle_cancel.clone();
            tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(Duration::from_millis(RESOURCE_SAMPLE_INTERVAL_MS));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = cancel_monitor.cancelled() => break,
                        _ = ticker.tick() => {}
                    }
                    let Some(inner) = weak_inner.upgrade() else {
                        break;
                    };
                    let mgr = SandboxProcessManager { inner };
                    let Ok(proc_rec) = mgr.lookup(&pid_for_monitor) else {
                        break;
                    };
                    let st = proc_rec.snapshot_status();
                    if st.tree_cleaned {
                        break;
                    }

                    let pid = proc_rec.pid;
                    let pgid = proc_rec.pgid;
                    let root_reaped_flag = Arc::clone(&proc_rec.root_reaped);
                    let metrics_arc = Arc::clone(&proc_rec.metrics);
                    #[cfg(windows)]
                    let job_opt = proc_rec.windows_job.lock().ok().and_then(|g| g.clone());
                    let sample_res = tokio::task::spawn_blocking(
                        move || -> Result<Option<ProcessResourceUsage>, ()> {
                            let is_reaped = root_reaped_flag.load(Ordering::Acquire);
                            #[cfg(windows)]
                            {
                                let mut tracker = metrics_arc.lock().map_err(|_| ())?;
                                Ok(sample_process_tree_metrics(
                                    &mut tracker,
                                    pid,
                                    pgid,
                                    is_reaped,
                                    job_opt.as_deref(),
                                    now_ms(),
                                ))
                            }
                            #[cfg(not(windows))]
                            {
                                let pids = enumerate_descendant_pids(pid, pgid, is_reaped);
                                if pids.is_empty() && is_reaped {
                                    return Ok(None);
                                }
                                let usage = metrics_arc
                                    .lock()
                                    .map(|mut tracker| tracker.sample_pids(&pids, now_ms()))
                                    .map_err(|_| ())?;
                                Ok(Some(usage))
                            }
                        },
                    )
                    .await;

                    let usage = match sample_res {
                        Ok(Ok(Some(u))) => u,
                        Ok(Ok(None)) => {
                            if let Ok(mut guard) = proc_rec.status.lock() {
                                guard.tree_cleaned = true;
                            }
                            proc_rec.lifecycle_cancel.cancel();
                            #[cfg(any(unix, windows))]
                            release_io_resources(&proc_rec.stdin_transport, &proc_rec.pty_master)
                                .await;
                            #[cfg(not(any(unix, windows)))]
                            release_io_resources(&proc_rec.stdin_transport).await;
                            break;
                        }
                        _ => break,
                    };

                    if let Some(reason) =
                        evaluate_resource_limits(&usage, proc_rec.effective_limits)
                    {
                        tracing::warn!(
                            process_id = %proc_rec.process_id,
                            kind = ?reason.kind,
                            limit = reason.limit_value,
                            observed = reason.observed_value,
                            "sandbox resource circuit breaker tripped; terminating process tree"
                        );
                        let _ = mgr
                            .stop_internal(
                                &proc_rec,
                                true,
                                ProcessState::ResourceLimitExceeded,
                                Some(reason),
                            )
                            .await;
                        break;
                    }
                }
            });
        }

        // Spawn max-lifetime watchdog using a Weak reference so dropping the last caller handle
        // immediately runs `Drop` on `SandboxProcessManagerInner`.
        {
            let weak_inner: Weak<SandboxProcessManagerInner> = Arc::downgrade(&self.inner);
            let pid_for_watchdog = process_id.clone();
            let cancel_watchdog = lifecycle_cancel;
            let lifetime_secs = effective_limits.max_lifetime_secs;
            tokio::spawn(async move {
                tokio::select! {
                    _ = cancel_watchdog.cancelled() => {}
                    _ = tokio::time::sleep(Duration::from_secs(lifetime_secs)) => {
                        if let Some(inner) = weak_inner.upgrade() {
                            let mgr = SandboxProcessManager { inner };
                            if let Ok(proc_rec) = mgr.lookup(&pid_for_watchdog) {
                                let st = proc_rec.snapshot_status();
                                if !st.tree_cleaned {
                                    let observed_ms = proc_rec.uptime_ms(&st);
                                    let reason = TerminationReason {
                                        kind: TerminationKind::LifetimeTimeout,
                                        limit_value: lifetime_secs.saturating_mul(1000),
                                        observed_value: observed_ms,
                                        message: format!(
                                            "process exceeded maximum lifetime of {lifetime_secs}s"
                                        ),
                                    };
                                    let _ = mgr
                                        .stop_internal(
                                            &proc_rec,
                                            false,
                                            ProcessState::TimedOut,
                                            Some(reason),
                                        )
                                        .await;
                                }
                            }
                        }
                    }
                }
            });
        }

        Ok(ProcessHandleInfo {
            process_id,
            session_key: spec.session_key,
            pid,
            pgid,
            allocated_port,
            started_at_ms,
            state: ProcessState::Running,
            isolation_mode: spec.isolation_mode,
            terminal_mode,
            stdin_open: initial_stdin_open,
        })
    }

    /// Writes up to 64 KiB to a managed process's stdin pipe or PTY master and optionally closes
    /// stdin (drops Pipe writer for EOF, or sends `\x04` EOT on PTY).
    pub async fn write_stdin(
        &self,
        session_key: &str,
        process_id: &str,
        bytes: &[u8],
        close_stdin: bool,
    ) -> Result<WriteStdinOutcome, SandboxError> {
        if bytes.len() > MAX_STDIN_WRITE_BYTES {
            return Err(SandboxError::StdinPayloadTooLarge(format!(
                "write_stdin payload of {} bytes exceeds hard cap of {MAX_STDIN_WRITE_BYTES} bytes",
                bytes.len()
            )));
        }

        let proc_rec = self.lookup_for_session(session_key, process_id)?;
        let status = proc_rec.snapshot_status();
        if !status.state.is_active() {
            return Err(SandboxError::StdinClosed(format!(
                "process '{process_id}' is not running (state: {:?})",
                status.state
            )));
        }

        let mut transport = proc_rec.stdin_transport.lock().await;
        match &mut *transport {
            StdinTransport::Disabled => Err(SandboxError::StdinDisabled(format!(
                "stdin is disabled for pipe process '{process_id}'; spawn with enable_stdin = true"
            ))),
            StdinTransport::Pipe(opt_stdin) => {
                if opt_stdin.is_none() {
                    return Err(SandboxError::StdinClosed(format!(
                        "stdin pipe for process '{process_id}' is already closed"
                    )));
                }

                if !bytes.is_empty() {
                    let stdin = opt_stdin.as_mut().expect("checked is_some above");
                    let write_res = tokio::time::timeout(PIPE_STDIN_WRITE_TIMEOUT, async {
                        stdin.write_all(bytes).await?;
                        stdin.flush().await
                    })
                    .await;

                    match write_res {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            *opt_stdin = None;
                            proc_rec.stdin_open.store(false, Ordering::Release);
                            return Err(SandboxError::StdinClosed(format!(
                                "failed to write to stdin pipe: {err}"
                            )));
                        }
                        Err(_) => {
                            return Err(SandboxError::StdinClosed(
                                "timed out writing to stdin pipe".to_string(),
                            ));
                        }
                    }
                }

                if close_stdin {
                    *opt_stdin = None;
                    proc_rec.stdin_open.store(false, Ordering::Release);
                }

                Ok(WriteStdinOutcome {
                    process_id: proc_rec.process_id.clone(),
                    bytes_written: bytes.len(),
                    stdin_open: opt_stdin.is_some(),
                    closed_stdin: close_stdin,
                })
            }
            #[cfg(any(unix, windows))]
            StdinTransport::Pty { master, closed } => {
                if *closed {
                    return Err(SandboxError::StdinClosed(format!(
                        "PTY stdin for process '{process_id}' was already closed"
                    )));
                }

                if !bytes.is_empty()
                    && let Err(err) = master.write_all(bytes.to_vec()).await
                {
                    if matches!(err, SandboxError::StdinClosed(_)) {
                        *closed = true;
                        proc_rec.stdin_open.store(false, Ordering::Release);
                    }
                    return Err(err);
                }

                if close_stdin {
                    if let Err(err) = master.write_all(vec![0x04u8]).await {
                        *closed = true;
                        proc_rec.stdin_open.store(false, Ordering::Release);
                        return Err(err);
                    }
                    *closed = true;
                    proc_rec.stdin_open.store(false, Ordering::Release);
                }

                Ok(WriteStdinOutcome {
                    process_id: proc_rec.process_id.clone(),
                    bytes_written: bytes.len(),
                    stdin_open: !*closed,
                    closed_stdin: close_stdin,
                })
            }
        }
    }

    /// Resizes a PTY process (`TIOCSWINSZ` + `SIGWINCH` to `-pgid` + `vt100::Parser::set_size`),
    /// clamping `cols: 20..=300` and `rows: 5..=120`. Returns [`SandboxError::UnsupportedForPipe`]
    /// for `TerminalMode::Pipe` processes.
    pub async fn resize_pty(
        &self,
        session_key: &str,
        process_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<PtySize, SandboxError> {
        let proc_rec = self.lookup_for_session(session_key, process_id)?;
        if !proc_rec.current_terminal_mode().is_pty() {
            return Err(SandboxError::UnsupportedForPipe(format!(
                "process '{process_id}' is running in Pipe mode; resize_pty requires TerminalMode::Pty"
            )));
        }

        let status = proc_rec.snapshot_status();
        if !status.state.is_active() {
            return Err(SandboxError::PtyOperationFailed(format!(
                "cannot resize PTY for non-running process '{process_id}' (state: {:?})",
                status.state
            )));
        }

        let clamped = PtySize::new(cols, rows);

        #[cfg(any(unix, windows))]
        {
            let pty = proc_rec
                .pty_master
                .lock()
                .map_err(|_| SandboxError::Internal("PTY master mutex poisoned".to_string()))?
                .clone()
                .ok_or_else(|| {
                    SandboxError::PtyOperationFailed("PTY master handle already closed".to_string())
                })?;
            let pgid = proc_rec.pgid;
            tokio::task::spawn_blocking(move || pty.resize(pgid, clamped))
                .await
                .map_err(|err| {
                    SandboxError::PtyOperationFailed(format!("PTY resize task failed: {err}"))
                })??;
        }

        if let Some(ref screen_arc) = proc_rec.terminal_screen {
            let screen_arc = Arc::clone(screen_arc);
            tokio::task::spawn_blocking(move || {
                let mut screen = screen_arc.lock().map_err(|_| {
                    SandboxError::Internal("virtual terminal screen mutex poisoned".to_string())
                })?;
                screen.resize(clamped, now_ms());
                Ok::<(), SandboxError>(())
            })
            .await
            .map_err(|err| SandboxError::Internal(format!("screen resize task failed: {err}")))??;
        }

        if let Ok(mut mode_guard) = proc_rec.terminal_mode.lock() {
            *mode_guard = TerminalMode::Pty {
                cols: clamped.cols,
                rows: clamped.rows,
            };
        }

        Ok(clamped)
    }

    /// Reads the rendered `vt100` virtual terminal screen for a PTY process, or an ANSI-stripped
    /// read-only tail log screen summary for a Pipe process.
    pub async fn read_terminal_screen(
        &self,
        session_key: &str,
        process_id: &str,
    ) -> Result<TerminalScreenSnapshot, SandboxError> {
        let proc_rec = self.lookup_for_session(session_key, process_id)?;
        let status = proc_rec.snapshot_status();

        if let Some(ref screen_arc) = proc_rec.terminal_screen {
            let screen_arc = Arc::clone(screen_arc);
            let pid_str = proc_rec.process_id.clone();
            let state = status.state;
            let exit_code = status.exit_code;
            return tokio::task::spawn_blocking(move || {
                let screen = screen_arc.lock().map_err(|_| {
                    SandboxError::Internal("virtual terminal screen mutex poisoned".to_string())
                })?;
                Ok::<TerminalScreenSnapshot, SandboxError>(
                    screen.snapshot(pid_str, state, exit_code),
                )
            })
            .await
            .map_err(|err| {
                SandboxError::Internal(format!("terminal screen snapshot task failed: {err}"))
            })?;
        }

        let tail_entries = proc_rec
            .logs
            .lock()
            .map_err(|_| SandboxError::Internal("ring log mutex poisoned".to_string()))?
            .tail_entries(PIPE_SCREEN_TAIL_LINES, PIPE_SCREEN_TAIL_BYTES);
        let fallback_ts = status.ended_at_ms.unwrap_or(proc_rec.started_at_ms);

        Ok(build_pipe_screen_snapshot(
            proc_rec.process_id.clone(),
            &tail_entries,
            fallback_ts,
            status.state,
            status.exit_code,
        ))
    }

    /// Reads process-tree resource metrics and effective circuit-breaker limits for `process_id`.
    /// Performs a fresh OS-native sample while the process tree is still alive.
    pub async fn read_metrics(
        &self,
        session_key: &str,
        process_id: &str,
    ) -> Result<ProcessMetricsSnapshot, SandboxError> {
        let proc_rec = self.lookup_for_session(session_key, process_id)?;
        let status = proc_rec.snapshot_status();

        let usage = if !status.tree_cleaned {
            let pid = proc_rec.pid;
            let pgid = proc_rec.pgid;
            let root_reaped_flag = Arc::clone(&proc_rec.root_reaped);
            let metrics_arc = Arc::clone(&proc_rec.metrics);
            #[cfg(windows)]
            let job_opt = proc_rec.windows_job.lock().ok().and_then(|g| g.clone());
            tokio::task::spawn_blocking(move || {
                let is_reaped = root_reaped_flag.load(Ordering::Acquire);
                #[cfg(windows)]
                {
                    metrics_arc
                        .lock()
                        .ok()
                        .and_then(|mut tracker| {
                            sample_process_tree_metrics(
                                &mut tracker,
                                pid,
                                pgid,
                                is_reaped,
                                job_opt.as_deref(),
                                now_ms(),
                            )
                        })
                        .unwrap_or_else(|| ProcessResourceUsage::empty(now_ms()))
                }
                #[cfg(not(windows))]
                {
                    let pids = enumerate_descendant_pids(pid, pgid, is_reaped);
                    metrics_arc
                        .lock()
                        .map(|mut tracker| tracker.sample_pids(&pids, now_ms()))
                        .unwrap_or_else(|_| ProcessResourceUsage::empty(now_ms()))
                }
            })
            .await
            .map_err(|err| SandboxError::Internal(format!("metrics sampling task failed: {err}")))?
        } else {
            let prev = proc_rec.metrics.lock().ok().and_then(|m| m.latest_usage());
            match prev {
                Some(mut u) => {
                    u.rss_bytes = 0;
                    u.cpu_percent = 0.0;
                    u.process_count = 0;
                    u
                }
                None => ProcessResourceUsage::empty(
                    status.ended_at_ms.unwrap_or(proc_rec.started_at_ms),
                ),
            }
        };

        let fresh_status = proc_rec.snapshot_status();
        Ok(ProcessMetricsSnapshot {
            process_id: proc_rec.process_id.clone(),
            session_key: proc_rec.session_key.clone(),
            pid: proc_rec.pid,
            pgid: proc_rec.pgid,
            state: fresh_status.state,
            exit_code: fresh_status.exit_code,
            uptime_ms: proc_rec.uptime_ms(&fresh_status),
            limits: proc_rec.effective_limits,
            usage,
            termination_reason: fresh_status.termination_reason,
        })
    }

    /// Reads incremental log entries from `process_id` starting at `cursor`.
    pub fn read_logs(
        &self,
        process_id: &str,
        cursor: Option<u64>,
        max_bytes: Option<usize>,
        stream_filter: LogStreamFilter,
    ) -> Result<ProcessLogSlice, SandboxError> {
        let proc_rec = self.lookup(process_id)?;
        let budget = max_bytes
            .unwrap_or(self.inner.limits.max_log_read_bytes)
            .clamp(1, HARD_CAP_MAX_LOG_READ_BYTES);
        let slice = proc_rec
            .logs
            .lock()
            .map_err(|_| SandboxError::Internal("ring log mutex poisoned".to_string()))?
            .read(cursor, budget, stream_filter);
        let status = proc_rec.snapshot_status();

        Ok(ProcessLogSlice {
            process_id: proc_rec.process_id.clone(),
            entries: slice.entries,
            next_cursor: slice.next_cursor,
            earliest_cursor: slice.earliest_cursor,
            dropped_bytes: slice.dropped_bytes,
            truncated: slice.truncated,
            state: status.state,
            exit_code: status.exit_code,
            uptime_ms: proc_rec.uptime_ms(&status),
        })
    }

    /// Waits for `probe` to succeed on `process_id`, failing early if the process exits first.
    pub async fn wait_ready(
        &self,
        process_id: &str,
        probe: ReadyProbeSpec,
        timeout_ms: u64,
        cancel: CancellationToken,
    ) -> Result<ReadyProbeOutcome, SandboxError> {
        let proc_rec = self.lookup(process_id)?;
        let status_arc = Arc::clone(&proc_rec.status);
        run_ready_probe(
            probe,
            timeout_ms,
            cancel,
            Arc::clone(&proc_rec.logs),
            Arc::clone(&proc_rec.exit_notify),
            Arc::clone(&proc_rec.io_done_notify),
            move || {
                let st = status_arc
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or(ProcessRuntimeStatus {
                        state: ProcessState::Exited,
                        exit_code: None,
                        ended_at_ms: None,
                        termination_reason: None,
                        pending_termination: None,
                        tree_cleaned: true,
                    });
                ProcessExitSnapshot {
                    exited: !st.state.is_active(),
                    exit_code: st.exit_code,
                }
            },
        )
        .await
    }

    /// Stops `process_id` and its entire descendant process tree within <= 2s.
    ///
    /// Idempotent: short-circuits with zero OS signals once the process tree is already cleaned.
    pub async fn stop(
        &self,
        process_id: &str,
        force: bool,
    ) -> Result<ProcessStopOutcome, SandboxError> {
        let proc_rec = self.lookup(process_id)?;
        let reason = TerminationReason {
            kind: TerminationKind::UserStopped,
            limit_value: 0,
            observed_value: 0,
            message: if force {
                "process force-stopped by caller".to_string()
            } else {
                "process stopped by caller".to_string()
            },
        };
        self.stop_internal(&proc_rec, force, ProcessState::Stopped, Some(reason))
            .await
    }

    async fn stop_internal(
        &self,
        proc_rec: &Arc<ManagedProcess>,
        force: bool,
        terminal_state: ProcessState,
        reason: Option<TerminationReason>,
    ) -> Result<ProcessStopOutcome, SandboxError> {
        let _guard = proc_rec.stop_lock.lock().await;

        // Atomically check `tree_cleaned` and register `pending_termination` in ONE lock so a
        // concurrent clean exit cannot be mis-signalled or overwritten from `Exited`.
        {
            let mut st = proc_rec
                .status
                .lock()
                .map_err(|_| SandboxError::Internal("status mutex poisoned".to_string()))?;
            if st.tree_cleaned {
                return Ok(ProcessStopOutcome {
                    process_id: proc_rec.process_id.clone(),
                    stopped: true,
                    exit_code: st.exit_code,
                    killed_pids_count: 0,
                    forced_sigkill: false,
                    duration_ms: 0,
                });
            }
            if st.state.is_active() {
                st.pending_termination = Some((terminal_state, reason.clone()));
            }
        }

        proc_rec.lifecycle_cancel.cancel();
        proc_rec.stdin_open.store(false, Ordering::Release);

        #[cfg(windows)]
        if let Ok(mut job_guard) = proc_rec.windows_job.lock()
            && let Some(job) = job_guard.take()
        {
            job.terminate();
        }

        let kill_res = stop_process_tree_live_async(
            proc_rec.pid,
            proc_rec.pgid,
            self.inner.limits.stop_grace_ms,
            force,
            Arc::clone(&proc_rec.root_reaped),
            Arc::clone(&proc_rec.exit_notify),
        )
        .await;

        if !proc_rec.root_reaped.load(Ordering::Acquire) {
            let _ =
                tokio::time::timeout(Duration::from_millis(80), proc_rec.exit_notify.notified())
                    .await;
        }

        let exit_code = {
            let mut st = proc_rec
                .status
                .lock()
                .map_err(|_| SandboxError::Internal("status mutex poisoned".to_string()))?;
            let pending = st.pending_termination.take();
            if kill_res.remaining_pids.is_empty() {
                st.tree_cleaned = true;
            }
            if let Some((pending_state, pending_reason)) = pending {
                st.state = pending_state;
                if let Some(r) = pending_reason {
                    st.termination_reason = Some(r);
                }
            } else if (st.state.is_active() || st.state == ProcessState::Exited)
                && (kill_res.killed_pids_count > 0 || st.state.is_active())
            {
                st.state = terminal_state;
                if let Some(ref r) = reason {
                    st.termination_reason = Some(r.clone());
                }
            }
            if st.ended_at_ms.is_none() {
                st.ended_at_ms = Some(now_ms());
            }
            st.exit_code
        };
        proc_rec.exit_notify.notify_waiters();

        if kill_res.remaining_pids.is_empty() {
            #[cfg(any(unix, windows))]
            release_io_resources(&proc_rec.stdin_transport, &proc_rec.pty_master).await;
            #[cfg(not(any(unix, windows)))]
            release_io_resources(&proc_rec.stdin_transport).await;
            if let Ok(mut dir_guard) = proc_rec._sandbox_dir.lock() {
                dir_guard.take();
            }
        }

        Ok(ProcessStopOutcome {
            process_id: proc_rec.process_id.clone(),
            stopped: kill_res.remaining_pids.is_empty(),
            exit_code,
            killed_pids_count: kill_res.killed_pids_count,
            forced_sigkill: kill_res.forced_sigkill,
            duration_ms: kill_res.duration_ms,
        })
    }

    /// Stops all active or uncleaned process trees belonging to `session_key` concurrently.
    pub async fn stop_session(&self, session_key: &str) -> Vec<ProcessStopOutcome> {
        let targets: Vec<Arc<ManagedProcess>> = match self.inner.table.lock() {
            Ok(table) => table
                .processes
                .values()
                .filter(|p| p.session_key == session_key && !p.snapshot_status().tree_cleaned)
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        };

        let mut handles = Vec::with_capacity(targets.len());
        for proc_rec in targets {
            let mgr = self.clone();
            handles.push(tokio::spawn(async move {
                let reason = TerminationReason {
                    kind: TerminationKind::UserStopped,
                    limit_value: 0,
                    observed_value: 0,
                    message: "session stopped by caller".to_string(),
                };
                mgr.stop_internal(&proc_rec, false, ProcessState::Stopped, Some(reason))
                    .await
            }));
        }

        let mut outcomes = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Ok(Ok(outcome)) = handle.await {
                outcomes.push(outcome);
            }
        }
        outcomes
    }

    /// Stops every active or uncleaned managed process tree across all sessions.
    pub async fn stop_all(&self) -> Vec<ProcessStopOutcome> {
        let targets: Vec<Arc<ManagedProcess>> = match self.inner.table.lock() {
            Ok(table) => table
                .processes
                .values()
                .filter(|p| !p.snapshot_status().tree_cleaned)
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        };

        let mut handles = Vec::with_capacity(targets.len());
        for proc_rec in targets {
            let mgr = self.clone();
            handles.push(tokio::spawn(async move {
                let reason = TerminationReason {
                    kind: TerminationKind::UserStopped,
                    limit_value: 0,
                    observed_value: 0,
                    message: "all sandbox processes stopped by caller".to_string(),
                };
                mgr.stop_internal(&proc_rec, false, ProcessState::Stopped, Some(reason))
                    .await
            }));
        }

        let mut outcomes = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Ok(Ok(outcome)) = handle.await {
                outcomes.push(outcome);
            }
        }
        outcomes
    }

    /// Lists managed processes, optionally filtered by `session_key`, sorted newest first.
    pub fn list(&self, session_key: Option<&str>) -> Vec<ProcessSummary> {
        let mut rows: Vec<ProcessSummary> = match self.inner.table.lock() {
            Ok(table) => table
                .processes
                .values()
                .filter(|p| session_key.is_none_or(|sk| p.session_key == sk))
                .map(|p| p.summary())
                .collect(),
            Err(_) => Vec::new(),
        };
        rows.sort_by_key(|a| std::cmp::Reverse(a.started_at_ms));
        rows
    }

    /// Returns a summary for a single `process_id` if present.
    pub fn get(&self, process_id: &str) -> Option<ProcessSummary> {
        self.lookup(process_id).ok().map(|p| p.summary())
    }

    /// Returns all currently live PIDs belonging to `process_id`'s root PID, descendants, and PGID.
    ///
    /// Returns an empty list once the process tree has been fully cleaned (preventing recycled-PID matches).
    pub fn descendant_pids(&self, process_id: &str) -> Result<Vec<u32>, SandboxError> {
        let proc_rec = self.lookup(process_id)?;
        let st = proc_rec.snapshot_status();
        if st.tree_cleaned {
            return Ok(Vec::new());
        }
        let root_reaped = proc_rec.root_reaped.load(Ordering::Acquire);
        #[cfg(windows)]
        {
            let job_opt = proc_rec.windows_job.lock().ok().and_then(|g| g.clone());
            Ok(enumerate_tree_pids_with_job(
                proc_rec.pid,
                proc_rec.pgid,
                root_reaped,
                job_opt.as_deref(),
            ))
        }
        #[cfg(not(windows))]
        {
            Ok(enumerate_descendant_pids(
                proc_rec.pid,
                proc_rec.pgid,
                root_reaped,
            ))
        }
    }

    fn lookup(&self, process_id: &str) -> Result<Arc<ManagedProcess>, SandboxError> {
        let table = self
            .inner
            .table
            .lock()
            .map_err(|_| SandboxError::Internal("process table mutex poisoned".to_string()))?;
        table.processes.get(process_id).cloned().ok_or_else(|| {
            SandboxError::ProcessNotFound(format!("unknown process_id '{process_id}'"))
        })
    }

    fn lookup_for_session(
        &self,
        session_key: &str,
        process_id: &str,
    ) -> Result<Arc<ManagedProcess>, SandboxError> {
        let proc_rec = self.lookup(process_id)?;
        if proc_rec.session_key != session_key {
            return Err(SandboxError::ProcessNotFound(format!(
                "process_id '{process_id}' not found in session '{session_key}'"
            )));
        }
        Ok(proc_rec)
    }
}

fn validate_spawn_spec(spec: &SandboxSpawnSpec) -> Result<(), SandboxError> {
    if spec.session_key.trim().is_empty() {
        return Err(SandboxError::InvalidSpec(
            "session_key must not be empty".to_string(),
        ));
    }
    if spec.program.trim().is_empty() {
        return Err(SandboxError::InvalidSpec(
            "program must not be empty".to_string(),
        ));
    }
    if !spec.workdir.exists() || !spec.workdir.is_dir() {
        return Err(SandboxError::InvalidSpec(format!(
            "workdir '{}' does not exist or is not a directory",
            spec.workdir.display()
        )));
    }
    for k in spec.env.keys() {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(SandboxError::InvalidSpec(format!(
                "invalid environment variable name '{k}'"
            )));
        }
    }
    Ok(())
}

fn allocate_ephemeral_loopback_port() -> Result<u16, SandboxError> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|err| {
        SandboxError::PortAllocationFailed(format!("failed to bind 127.0.0.1:0: {err}"))
    })?;
    let port = listener
        .local_addr()
        .map_err(|err| {
            SandboxError::PortAllocationFailed(format!("failed to read local_addr: {err}"))
        })?
        .port();
    drop(listener);
    Ok(port)
}

async fn pump_stream_to_ring<R>(mut reader: R, stream: LogStream, logs: Arc<Mutex<RingLogBuffer>>)
where
    R: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; READER_CHUNK_BYTES];
    let mut decoder = Utf8LineDecoder::new(MAX_LINE_BYTES);

    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let ts = now_ms();
                decoder.push_bytes(&buf[..n], |line| {
                    if let Ok(mut guard) = logs.lock() {
                        guard.push(stream, line, ts);
                    }
                });
            }
            Err(_) => break,
        }
    }

    let ts = now_ms();
    decoder.finish(|line| {
        if let Ok(mut guard) = logs.lock() {
            guard.push(stream, line, ts);
        }
    });
}

fn evict_oldest_finished_locked(map: &mut HashMap<String, Arc<ManagedProcess>>) {
    let mut finished: Vec<(String, i64)> = map
        .iter()
        .filter_map(|(id, p)| {
            let st = p.snapshot_status();
            if st.tree_cleaned && !st.state.is_active() {
                Some((id.clone(), st.ended_at_ms.unwrap_or(p.started_at_ms)))
            } else {
                None
            }
        })
        .collect();
    if finished.len() <= MAX_RETAINED_FINISHED_RECORDS {
        return;
    }
    finished.sort_by_key(|&(_, ended)| ended);
    let to_remove = finished.len() - MAX_RETAINED_FINISHED_RECORDS;
    for (id, _) in finished.into_iter().take(to_remove) {
        map.remove(&id);
    }
}

#[cfg(any(unix, windows))]
async fn release_io_resources(
    stdin_transport: &Arc<AsyncMutex<StdinTransport>>,
    pty_master: &Arc<Mutex<Option<Arc<PlatformPtyMaster>>>>,
) {
    let pty_opt = pty_master.lock().ok().and_then(|mut g| g.take());
    if let Some(pty) = pty_opt {
        #[cfg(windows)]
        {
            // `ClosePseudoConsole` can briefly block waiting for conhost flush; never block Tokio workers.
            let _ = tokio::task::spawn_blocking(move || pty.signal_reader_shutdown()).await;
        }
        #[cfg(unix)]
        {
            pty.signal_reader_shutdown();
        }
    }
    let mut sink = stdin_transport.lock().await;
    *sink = StdinTransport::Disabled;
}

#[cfg(not(any(unix, windows)))]
async fn release_io_resources(stdin_transport: &Arc<AsyncMutex<StdinTransport>>) {
    let mut sink = stdin_transport.lock().await;
    *sink = StdinTransport::Disabled;
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}
