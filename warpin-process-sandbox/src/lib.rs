//! Isolated process-group sandbox runner with 2 MiB UTF-8-safe ring logs,
//! loopback-guarded readiness probes, optional macOS Seatbelt write guardrails,
//! descendant PID enumeration, and sub-2s process-tree cleanup.

pub mod error;
pub mod manager;
pub mod probe;
pub mod ring_log;
pub mod seatbelt;
pub mod tree_kill;

pub use error::{
    ERR_CONCURRENCY_LIMIT_EXCEEDED, ERR_INTERNAL, ERR_INVALID_REGEX, ERR_INVALID_SPEC,
    ERR_NON_LOOPBACK_PROBE_FORBIDDEN, ERR_PORT_ALLOCATION_FAILED, ERR_PROBE_CANCELLED,
    ERR_PROBE_PROCESS_EXITED, ERR_PROBE_TIMEOUT, ERR_PROCESS_NOT_FOUND, ERR_SEATBELT_FAILED,
    ERR_SPAWN_FAILED, ERR_STOP_FAILED, SandboxError,
};
pub use manager::{
    DEFAULT_MAX_CONCURRENT_PROCESSES, DEFAULT_MAX_LIFETIME_SECS, DEFAULT_MAX_LOG_READ_BYTES,
    DEFAULT_RING_BUFFER_BYTES, DEFAULT_STOP_GRACE_MS, HARD_CAP_MAX_CONCURRENT_PROCESSES,
    HARD_CAP_MAX_LIFETIME_SECS, HARD_CAP_MAX_LOG_READ_BYTES, HARD_CAP_RING_BUFFER_BYTES,
    HARD_CAP_STOP_GRACE_MS, ProcessHandleInfo, ProcessLogSlice, ProcessState, ProcessStopOutcome,
    ProcessSummary, SandboxLimits, SandboxProcessManager, SandboxSpawnSpec,
};
pub use probe::{
    PROBE_TAIL_LOG_BYTES, ReadyProbeOutcome, ReadyProbeSpec, validate_loopback_host,
    validate_loopback_http_url,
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
