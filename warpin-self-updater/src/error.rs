use std::path::PathBuf;
use thiserror::Error;

/// Structured errors returned by [`crate`] self-update operations.
#[derive(Debug, Error)]
pub enum SelfUpdateError {
    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: PathBuf, reason: String },

    #[error("protected OS path is forbidden: '{0}'")]
    ProtectedPath(PathBuf),

    #[error("symlink or reparse point is not allowed at '{0}'")]
    SymlinkNotAllowed(PathBuf),

    #[error("path does not exist: '{0}'")]
    PathNotFound(PathBuf),

    #[error("invalid transaction id '{0}': must match ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$")]
    InvalidTransactionId(String),

    #[error("invalid app name '{0}': {1}")]
    InvalidAppName(String, String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("invalid schema: expected '{expected}', found '{actual}'")]
    InvalidSchema { expected: String, actual: String },

    #[error("invalid app bundle '{path}': {reason}")]
    InvalidBundle { path: PathBuf, reason: String },

    #[error("unsupported or mismatched binary architecture at '{path}': expected {expected}, found {found}")]
    ArchitectureMismatch {
        path: PathBuf,
        expected: String,
        found: String,
    },

    #[error("executable SHA-256 mismatch for '{path}': expected {expected}, actual {actual}")]
    Sha256Mismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },

    #[error("codesign verification failed for '{path}': {detail}")]
    CodesignFailed { path: PathBuf, detail: String },

    #[error("external command '{command}' failed: {detail}")]
    CommandFailed { command: String, detail: String },

    #[error("updater state lock is already held by another process: '{0}'")]
    LockContended(PathBuf),

    #[error("transaction '{0}' already exists in staging or backups")]
    TransactionAlreadyExists(String),

    #[error("host process (pid {pid}) did not exit within {timeout_secs}s; refusing to mutate running bundle")]
    HostStillRunning { pid: u32, timeout_secs: u64 },

    #[error("last-known-good backup not found or unavailable under '{0}'")]
    LastKnownGoodNotFound(PathBuf),

    #[error("automatic rollback failed after candidate failure ({trigger}): {rollback_error}")]
    RollbackFailed {
        trigger: String,
        rollback_error: String,
    },

    #[error("unsupported platform operation: {0}")]
    UnsupportedPlatform(String),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

impl SelfUpdateError {
    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
