//! Isolated process-group, POSIX PTY & Windows ConPTY sandbox runner with `vt100` virtual
//! terminal frames, 2 MiB UTF-8-safe ring logs, loopback-guarded readiness probes, optional
//! macOS Seatbelt write guardrails, cross-platform process-tree resource monitoring & hard
//! circuit breakers, descendant PID enumeration, and sub-2s process-tree cleanup.

pub mod error;
pub mod manager;
pub mod metrics;
pub mod probe;
pub mod pty;
pub mod ring_log;
pub mod seatbelt;
pub mod tree_kill;

pub use error::{
    ERR_CONCURRENCY_LIMIT_EXCEEDED, ERR_INTERNAL, ERR_INVALID_REGEX, ERR_INVALID_SPEC,
    ERR_NON_LOOPBACK_PROBE_FORBIDDEN, ERR_PORT_ALLOCATION_FAILED, ERR_PROBE_CANCELLED,
    ERR_PROBE_PROCESS_EXITED, ERR_PROBE_TIMEOUT, ERR_PROCESS_NOT_FOUND, ERR_PTY_OPERATION_FAILED,
    ERR_SEATBELT_FAILED, ERR_SPAWN_FAILED, ERR_STDIN_CLOSED, ERR_STDIN_DISABLED,
    ERR_STDIN_PAYLOAD_TOO_LARGE, ERR_STOP_FAILED, ERR_UNSUPPORTED_FOR_PIPE, SandboxError,
};
pub use manager::{
    DEFAULT_MAX_CONCURRENT_PROCESSES, DEFAULT_MAX_CPU_TIME_SECS, DEFAULT_MAX_LIFETIME_SECS,
    DEFAULT_MAX_LOG_READ_BYTES, DEFAULT_MAX_MEMORY_MB, DEFAULT_MAX_TREE_PROCESSES,
    DEFAULT_RING_BUFFER_BYTES, DEFAULT_STOP_GRACE_MS, HARD_CAP_MAX_CONCURRENT_PROCESSES,
    HARD_CAP_MAX_CPU_TIME_SECS, HARD_CAP_MAX_LIFETIME_SECS, HARD_CAP_MAX_LOG_READ_BYTES,
    HARD_CAP_MAX_MEMORY_MB, HARD_CAP_MAX_TREE_PROCESSES, HARD_CAP_RING_BUFFER_BYTES,
    HARD_CAP_STOP_GRACE_MS, ProcessHandleInfo, ProcessLogSlice, ProcessState, ProcessStopOutcome,
    ProcessSummary, SandboxLimits, SandboxProcessManager, SandboxSpawnSpec,
};
pub use metrics::{
    EffectiveResourceLimits, ProcessMetricsSnapshot, ProcessResourceUsage,
    RESOURCE_SAMPLE_INTERVAL_MS, TerminationKind, TerminationReason, evaluate_resource_limits,
};
pub use probe::{
    PROBE_TAIL_LOG_BYTES, ReadyProbeOutcome, ReadyProbeSpec, validate_loopback_host,
    validate_loopback_http_url,
};
pub use pty::{
    DEFAULT_PTY_COLS, DEFAULT_PTY_ROWS, MAX_PTY_COLS, MAX_PTY_ROWS, MAX_STDIN_WRITE_BYTES,
    MIN_PTY_COLS, MIN_PTY_ROWS, PtySize, TerminalMode, TerminalScreenSnapshot, WriteStdinOutcome,
    strip_ansi_escapes,
};
pub use ring_log::{
    ENTRY_OVERHEAD_BYTES, LogEntry, LogStream, LogStreamFilter, MAX_ENTRIES_PER_READ,
    RingLogBuffer, RingLogSlice, truncate_utf8_prefix, truncate_utf8_suffix,
};
pub use seatbelt::{
    IsolationMode, MACOS_SANDBOX_EXEC_BIN, SeatbeltProfileSpec, build_seatbelt_profile,
    default_sensitive_deny_write_paths,
};
pub use tree_kill::{TreeKillResult, is_pid_alive};
