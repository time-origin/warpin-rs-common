//! Structured error codes and error types for `warpin-process-sandbox`.

use thiserror::Error;

pub const ERR_INVALID_SPEC: &str = "ERR_INVALID_SPEC";
pub const ERR_CONCURRENCY_LIMIT_EXCEEDED: &str = "ERR_CONCURRENCY_LIMIT_EXCEEDED";
pub const ERR_PROCESS_NOT_FOUND: &str = "ERR_PROCESS_NOT_FOUND";
pub const ERR_SPAWN_FAILED: &str = "ERR_SPAWN_FAILED";
pub const ERR_PORT_ALLOCATION_FAILED: &str = "ERR_PORT_ALLOCATION_FAILED";
pub const ERR_PROBE_TIMEOUT: &str = "ERR_PROBE_TIMEOUT";
pub const ERR_PROBE_PROCESS_EXITED: &str = "ERR_PROBE_PROCESS_EXITED";
pub const ERR_PROBE_CANCELLED: &str = "ERR_PROBE_CANCELLED";
pub const ERR_NON_LOOPBACK_PROBE_FORBIDDEN: &str = "ERR_NON_LOOPBACK_PROBE_FORBIDDEN";
pub const ERR_INVALID_REGEX: &str = "ERR_INVALID_REGEX";
pub const ERR_SEATBELT_FAILED: &str = "ERR_SEATBELT_FAILED";
pub const ERR_STOP_FAILED: &str = "ERR_STOP_FAILED";
pub const ERR_STDIN_DISABLED: &str = "ERR_STDIN_DISABLED";
pub const ERR_STDIN_CLOSED: &str = "ERR_STDIN_CLOSED";
pub const ERR_STDIN_PAYLOAD_TOO_LARGE: &str = "ERR_STDIN_PAYLOAD_TOO_LARGE";
pub const ERR_UNSUPPORTED_FOR_PIPE: &str = "ERR_UNSUPPORTED_FOR_PIPE";
pub const ERR_PTY_OPERATION_FAILED: &str = "ERR_PTY_OPERATION_FAILED";
pub const ERR_INTERNAL: &str = "ERR_INTERNAL";

/// Structured error returned by [`crate::SandboxProcessManager`] and probe helpers.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SandboxError {
    #[error("{ERR_INVALID_SPEC}: {0}")]
    InvalidSpec(String),

    #[error("{ERR_CONCURRENCY_LIMIT_EXCEEDED}: {0}")]
    ConcurrencyLimitExceeded(String),

    #[error("{ERR_PROCESS_NOT_FOUND}: {0}")]
    ProcessNotFound(String),

    #[error("{ERR_SPAWN_FAILED}: {0}")]
    SpawnFailed(String),

    #[error("{ERR_PORT_ALLOCATION_FAILED}: {0}")]
    PortAllocationFailed(String),

    #[error("{ERR_PROBE_TIMEOUT}: {message}")]
    ProbeTimeout { message: String, tail_logs: String },

    #[error("{ERR_PROBE_PROCESS_EXITED}: process exited early with code {exit_code:?}")]
    ProbeProcessExited {
        exit_code: Option<i32>,
        tail_logs: String,
    },

    #[error("{ERR_PROBE_CANCELLED}: {0}")]
    ProbeCancelled(String),

    #[error("{ERR_NON_LOOPBACK_PROBE_FORBIDDEN}: {0}")]
    NonLoopbackProbeForbidden(String),

    #[error("{ERR_INVALID_REGEX}: {0}")]
    InvalidRegex(String),

    #[error("{ERR_SEATBELT_FAILED}: {0}")]
    SeatbeltFailed(String),

    #[error("{ERR_STOP_FAILED}: {0}")]
    StopFailed(String),

    #[error("{ERR_STDIN_DISABLED}: {0}")]
    StdinDisabled(String),

    #[error("{ERR_STDIN_CLOSED}: {0}")]
    StdinClosed(String),

    #[error("{ERR_STDIN_PAYLOAD_TOO_LARGE}: {0}")]
    StdinPayloadTooLarge(String),

    #[error("{ERR_UNSUPPORTED_FOR_PIPE}: {0}")]
    UnsupportedForPipe(String),

    #[error("{ERR_PTY_OPERATION_FAILED}: {0}")]
    PtyOperationFailed(String),

    #[error("{ERR_INTERNAL}: {0}")]
    Internal(String),
}

impl SandboxError {
    /// Returns the stable machine-readable error code for this error.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidSpec(_) => ERR_INVALID_SPEC,
            Self::ConcurrencyLimitExceeded(_) => ERR_CONCURRENCY_LIMIT_EXCEEDED,
            Self::ProcessNotFound(_) => ERR_PROCESS_NOT_FOUND,
            Self::SpawnFailed(_) => ERR_SPAWN_FAILED,
            Self::PortAllocationFailed(_) => ERR_PORT_ALLOCATION_FAILED,
            Self::ProbeTimeout { .. } => ERR_PROBE_TIMEOUT,
            Self::ProbeProcessExited { .. } => ERR_PROBE_PROCESS_EXITED,
            Self::ProbeCancelled(_) => ERR_PROBE_CANCELLED,
            Self::NonLoopbackProbeForbidden(_) => ERR_NON_LOOPBACK_PROBE_FORBIDDEN,
            Self::InvalidRegex(_) => ERR_INVALID_REGEX,
            Self::SeatbeltFailed(_) => ERR_SEATBELT_FAILED,
            Self::StopFailed(_) => ERR_STOP_FAILED,
            Self::StdinDisabled(_) => ERR_STDIN_DISABLED,
            Self::StdinClosed(_) => ERR_STDIN_CLOSED,
            Self::StdinPayloadTooLarge(_) => ERR_STDIN_PAYLOAD_TOO_LARGE,
            Self::UnsupportedForPipe(_) => ERR_UNSUPPORTED_FOR_PIPE,
            Self::PtyOperationFailed(_) => ERR_PTY_OPERATION_FAILED,
            Self::Internal(_) => ERR_INTERNAL,
        }
    }

    /// Returns captured tail logs if this error originated from a readiness probe failure.
    pub fn tail_logs(&self) -> Option<&str> {
        match self {
            Self::ProbeTimeout { tail_logs, .. } | Self::ProbeProcessExited { tail_logs, .. } => {
                Some(tail_logs.as_str())
            }
            _ => None,
        }
    }
}
