//! Thread-safe [`SandboxProcessManager`] with atomic concurrency-slot reservation,
//! process-group lifecycle, orphan-tree tracking, isolated environments, ephemeral port
//! allocation, ring logs, readiness probes, and safe `Drop` cleanup.

use std::collections::{BTreeMap, HashMap};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::SandboxError;
use crate::probe::{ProcessExitSnapshot, ReadyProbeOutcome, ReadyProbeSpec, run_ready_probe};
use crate::ring_log::{LogEntry, LogStream, LogStreamFilter, RingLogBuffer, Utf8LineDecoder};
use crate::seatbelt::{IsolationMode, SeatbeltProfileSpec, materialize_seatbelt_profile};
use crate::tree_kill::{
    configure_isolated_process_group, enumerate_descendant_pids, kill_process_tree_sync,
    stop_process_tree_async,
};

#[cfg(windows)]
use crate::tree_kill::WindowsJobHandle;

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

const MAX_RETAINED_FINISHED_RECORDS: usize = 64;
const READER_CHUNK_BYTES: usize = 8 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;

/// Configurable resource limits enforced by [`SandboxProcessManager`] (always clamped to hard caps).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLimits {
    /// Maximum concurrent running processes per `session_key` (default 4, hard cap 8).
    pub max_concurrent_processes: usize,
    /// Optional global concurrent process cap across all sessions (defaults to
    /// `max_concurrent_processes`, hard cap 8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_global_concurrent_processes: Option<usize>,
    /// Per-process stdout+stderr ring buffer byte capacity (default 2 MiB).
    pub ring_buffer_bytes: usize,
    /// Maximum process lifetime before automatic termination (default 1800s).
    pub max_lifetime_secs: u64,
    /// Graceful `SIGTERM` wait window before `SIGKILL` escalation (default 1200ms).
    pub stop_grace_ms: u64,
    /// Default byte budget for `read_logs` (default 32 KiB, hard cap 128 KiB).
    pub max_log_read_bytes: usize,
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
        }
    }

    pub fn effective_global_limit(&self) -> usize {
        self.max_global_concurrent_processes
            .unwrap_or(self.max_concurrent_processes)
            .clamp(1, HARD_CAP_MAX_CONCURRENT_PROCESSES)
    }
}

/// Spawn specification for launching an isolated process.
#[derive(Clone, Debug, Serialize, Deserialize)]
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
    /// Optional per-process lifetime override (still clamped to [`SandboxLimits::max_lifetime_secs`]).
    #[serde(default)]
    pub max_lifetime_secs: Option<u64>,
}

/// Lifecycle state of a managed sandbox process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Running,
    Exited,
    Stopped,
    TimedOut,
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
}

/// Summary record returned by [`SandboxProcessManager::list`] and [`SandboxProcessManager::get`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Clone, Copy, Debug)]
struct ProcessRuntimeStatus {
    state: ProcessState,
    exit_code: Option<i32>,
    ended_at_ms: Option<i64>,
    /// `true` once the direct child process has been waited/reaped via `child.wait()`.
    root_reaped: bool,
    /// `true` once both the root child and all process-group descendants are confirmed dead.
    /// Prevents double-signalling recycled PIDs while ensuring orphaned grandchildren are cleaned.
    tree_cleaned: bool,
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
    started_at_ms: i64,
    logs: Arc<Mutex<RingLogBuffer>>,
    status: Arc<Mutex<ProcessRuntimeStatus>>,
    exit_notify: Arc<Notify>,
    io_done_notify: Arc<Notify>,
    lifecycle_cancel: CancellationToken,
    stop_lock: AsyncMutex<()>,
    _sandbox_dir: Mutex<Option<TempDir>>,
    #[cfg(windows)]
    windows_job: Mutex<Option<WindowsJobHandle>>,
}

impl ManagedProcess {
    fn snapshot_status(&self) -> ProcessRuntimeStatus {
        self.status
            .lock()
            .map(|g| *g)
            .unwrap_or(ProcessRuntimeStatus {
                state: ProcessState::Stopped,
                exit_code: None,
                ended_at_ms: Some(now_ms()),
                root_reaped: true,
                tree_cleaned: true,
            })
    }

    fn uptime_ms(&self, status: ProcessRuntimeStatus) -> u64 {
        let end = status.ended_at_ms.unwrap_or_else(now_ms);
        end.saturating_sub(self.started_at_ms).max(0) as u64
    }

    fn summary(&self) -> ProcessSummary {
        let status = self.snapshot_status();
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
            uptime_ms: self.uptime_ms(status),
            state: status.state,
            exit_code: status.exit_code,
            isolation_mode: self.isolation_mode,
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

    fn commit(mut self, process_id: String, managed: Arc<ManagedProcess>) -> Result<(), SandboxError> {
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
                let (needs_cleanup, root_reaped) = match proc_rec.status.lock() {
                    Ok(st) => (!st.tree_cleaned, st.root_reaped),
                    Err(_) => (false, true),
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

/// Thread-safe, `Clone`able sandbox process-group manager.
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

    /// Spawns a managed process in an isolated process group with bounded ring logging.
    pub async fn start(&self, spec: SandboxSpawnSpec) -> Result<ProcessHandleInfo, SandboxError> {
        validate_spawn_spec(&spec)?;

        // Atomically reserve a concurrency slot BEFORE allocating ports, tempdirs, or spawning.
        let slot_guard =
            ConcurrencySlotGuard::acquire(Arc::clone(&self.inner), &spec.session_key)?;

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

        cmd.current_dir(&spec.workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false);

        configure_isolated_process_group(&mut cmd);

        // Inject isolated sandbox temporary directories while preserving toolchain env vars.
        cmd.env("TMPDIR", &sandbox_tmp);
        cmd.env("TEMP", &sandbox_tmp);
        cmd.env("TMP", &sandbox_tmp);
        cmd.env("WARPIN_SANDBOX_DIR", sandbox_dir.path());

        if spec.isolated_home {
            let iso_home = sandbox_dir.path().join("home");
            std::fs::create_dir_all(&iso_home).map_err(|err| {
                SandboxError::SpawnFailed(format!("failed to create isolated HOME: {err}"))
            })?;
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
            cmd.env("HOME", &iso_home);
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

        let pid = child.id().ok_or_else(|| {
            SandboxError::SpawnFailed("spawned child exited before PID could be read".to_string())
        })?;
        let pgid = pid;

        #[cfg(windows)]
        let windows_job = match WindowsJobHandle::create_and_assign(pid) {
            Ok(job) => Some(job),
            Err(err) => {
                tracing::warn!(pid, error = %err, "failed to attach process to Windows Job Object");
                None
            }
        };

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let process_id = format!("sbx_{}", Uuid::new_v4().simple());
        let started_at_ms = now_ms();
        let logs = Arc::new(Mutex::new(RingLogBuffer::new(
            self.inner.limits.ring_buffer_bytes,
        )));
        let status = Arc::new(Mutex::new(ProcessRuntimeStatus {
            state: ProcessState::Running,
            exit_code: None,
            ended_at_ms: None,
            root_reaped: false,
            tree_cleaned: false,
        }));
        let exit_notify = Arc::new(Notify::new());
        let io_done_notify = Arc::new(Notify::new());
        let lifecycle_cancel = CancellationToken::new();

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
            started_at_ms,
            logs: Arc::clone(&logs),
            status: Arc::clone(&status),
            exit_notify: Arc::clone(&exit_notify),
            io_done_notify: Arc::clone(&io_done_notify),
            lifecycle_cancel: lifecycle_cancel.clone(),
            stop_lock: AsyncMutex::new(()),
            _sandbox_dir: Mutex::new(Some(sandbox_dir)),
            #[cfg(windows)]
            windows_job: Mutex::new(windows_job),
        });

        slot_guard.commit(process_id.clone(), Arc::clone(&managed))?;

        // Spawn async stdout & stderr readers feeding the bounded ring buffer.
        let stdout_handle = stdout.map(|pipe| {
            let logs_clone = Arc::clone(&logs);
            tokio::spawn(async move {
                pump_stream_to_ring(pipe, LogStream::Stdout, logs_clone).await;
            })
        });
        let stderr_handle = stderr.map(|pipe| {
            let logs_clone = Arc::clone(&logs);
            tokio::spawn(async move {
                pump_stream_to_ring(pipe, LogStream::Stderr, logs_clone).await;
            })
        });

        // Spawn reaper task so exited children never become zombies; keep `tree_cleaned = false`
        // if background grandchildren survive parent exit so stop/stop_session/Drop/watchdog reap them.
        {
            let status_reap = Arc::clone(&status);
            let exit_notify_reap = Arc::clone(&exit_notify);
            let io_done_reap = Arc::clone(&io_done_notify);
            let cancel_reap = lifecycle_cancel.clone();
            tokio::spawn(async move {
                let wait_res = child.wait().await;
                let code = wait_res.ok().and_then(|st| st.code());

                let still_has_pgid_descendants =
                    !enumerate_descendant_pids(pid, pgid, true).is_empty();

                if let Ok(mut guard) = status_reap.lock() {
                    guard.root_reaped = true;
                    if guard.state.is_active() {
                        guard.state = ProcessState::Exited;
                    }
                    if guard.exit_code.is_none() {
                        guard.exit_code = code;
                    }
                    if guard.ended_at_ms.is_none() {
                        guard.ended_at_ms = Some(now_ms());
                    }
                    if !still_has_pgid_descendants {
                        guard.tree_cleaned = true;
                    }
                }
                if !still_has_pgid_descendants {
                    cancel_reap.cancel();
                }
                exit_notify_reap.notify_waiters();

                let drain = async {
                    if let Some(h) = stdout_handle {
                        let _ = h.await;
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.await;
                    }
                };
                let _ = tokio::time::timeout(Duration::from_millis(250), drain).await;
                io_done_reap.notify_waiters();
            });
        }

        // Spawn max-lifetime watchdog using a Weak reference so dropping the last caller handle
        // immediately runs `Drop` on `SandboxProcessManagerInner`.
        let effective_lifetime = spec
            .max_lifetime_secs
            .unwrap_or(self.inner.limits.max_lifetime_secs)
            .clamp(1, self.inner.limits.max_lifetime_secs);
        {
            let weak_inner: Weak<SandboxProcessManagerInner> = Arc::downgrade(&self.inner);
            let pid_for_watchdog = process_id.clone();
            let cancel_watchdog = lifecycle_cancel;
            tokio::spawn(async move {
                tokio::select! {
                    _ = cancel_watchdog.cancelled() => {}
                    _ = tokio::time::sleep(Duration::from_secs(effective_lifetime)) => {
                        if let Some(inner) = weak_inner.upgrade() {
                            let mgr = SandboxProcessManager { inner };
                            if let Ok(proc_rec) = mgr.lookup(&pid_for_watchdog)
                                && !proc_rec.snapshot_status().tree_cleaned
                            {
                                let _ = mgr.stop_internal(&proc_rec, false, ProcessState::TimedOut).await;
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
            uptime_ms: proc_rec.uptime_ms(status),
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
                    .map(|g| *g)
                    .unwrap_or(ProcessRuntimeStatus {
                        state: ProcessState::Exited,
                        exit_code: None,
                        ended_at_ms: None,
                        root_reaped: true,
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
        self.stop_internal(&proc_rec, force, ProcessState::Stopped)
            .await
    }

    async fn stop_internal(
        &self,
        proc_rec: &Arc<ManagedProcess>,
        force: bool,
        terminal_state: ProcessState,
    ) -> Result<ProcessStopOutcome, SandboxError> {
        let _guard = proc_rec.stop_lock.lock().await;
        let initial = proc_rec.snapshot_status();
        if initial.tree_cleaned {
            return Ok(ProcessStopOutcome {
                process_id: proc_rec.process_id.clone(),
                stopped: true,
                exit_code: initial.exit_code,
                killed_pids_count: 0,
                forced_sigkill: false,
                duration_ms: 0,
            });
        }

        proc_rec.lifecycle_cancel.cancel();

        #[cfg(windows)]
        if let Ok(mut job_guard) = proc_rec.windows_job.lock()
            && let Some(job) = job_guard.take()
        {
            job.terminate();
        }

        let kill_res = stop_process_tree_async(
            proc_rec.pid,
            proc_rec.pgid,
            self.inner.limits.stop_grace_ms,
            force,
            initial.root_reaped,
            Arc::clone(&proc_rec.exit_notify),
        )
        .await;

        if !proc_rec.snapshot_status().root_reaped {
            let _ =
                tokio::time::timeout(Duration::from_millis(80), proc_rec.exit_notify.notified())
                    .await;
        }

        let exit_code = {
            let mut st = proc_rec
                .status
                .lock()
                .map_err(|_| SandboxError::Internal("status mutex poisoned".to_string()))?;
            if kill_res.remaining_pids.is_empty() {
                st.tree_cleaned = true;
            }
            if (st.state.is_active() || st.state == ProcessState::Exited)
                && (kill_res.killed_pids_count > 0 || st.state.is_active())
            {
                st.state = terminal_state;
            }
            if st.ended_at_ms.is_none() {
                st.ended_at_ms = Some(now_ms());
            }
            st.exit_code
        };
        proc_rec.exit_notify.notify_waiters();

        if kill_res.remaining_pids.is_empty()
            && let Ok(mut dir_guard) = proc_rec._sandbox_dir.lock()
        {
            dir_guard.take();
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
                mgr.stop_internal(&proc_rec, false, ProcessState::Stopped)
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
                mgr.stop_internal(&proc_rec, false, ProcessState::Stopped)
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
        Ok(enumerate_descendant_pids(
            proc_rec.pid,
            proc_rec.pgid,
            st.root_reaped,
        ))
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

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}
