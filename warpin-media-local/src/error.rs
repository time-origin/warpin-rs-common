//! Structured errors for `warpin-media-local`.

use std::path::PathBuf;
use thiserror::Error;
use warpin_content_extract::ExtractError;
use warpin_harness_core::HarnessError;

use crate::types::MediaBackendKind;

#[derive(Debug, Error)]
pub enum MediaLocalError {
    #[error("file not found: {0}")]
    FileNotFound(PathBuf),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unsupported media format: {detail}")]
    UnsupportedFormat { detail: String },

    #[error("media backend unavailable: {detail}")]
    BackendUnavailable { detail: String },

    #[error("invalid media read window: {0}")]
    InvalidWindow(String),

    #[error("media processing failed ({backend:?}): {detail}")]
    MediaProcessingFailed {
        backend: MediaBackendKind,
        detail: String,
    },

    #[error("remote media URL rejected: {reason}")]
    RemoteFetchRejected { reason: String },

    #[error("remote media fetch failed: {detail}")]
    RemoteFetchFailed { detail: String },

    #[error("DRM-protected / encrypted media rejected (fail-closed): {detail}")]
    DrmProtected { detail: String },

    #[error("remote video access blocked ({reason:?}): {detail}")]
    AccessBlocked {
        reason: warpin_web_fetch::VideoBlockedReason,
        detail: String,
    },

    #[error("media fetch budget exceeded: {detail}")]
    BudgetExceeded { detail: String },

    #[error("remote media SHA-256 mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },

    #[error("file size ({size_bytes} bytes) exceeds allowed limit ({max_bytes} bytes)")]
    FileTooLarge { size_bytes: u64, max_bytes: u64 },

    #[error("operation cancelled")]
    Cancelled,

    #[error("media operation '{operation}' timed out after {timeout_secs}s")]
    Timeout {
        operation: &'static str,
        timeout_secs: u64,
    },

    #[error(transparent)]
    Extract(#[from] ExtractError),

    #[error(transparent)]
    Harness(#[from] HarnessError),
}
