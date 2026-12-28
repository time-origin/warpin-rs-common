//! Structured IPC error codes and IO error classification for `warpin-tauri-harness`.

use std::fmt;
use std::io::ErrorKind;
use std::path::Path;

pub const ERR_FILE_CONTAINER_PERMISSION_DENIED: &str = "FILE_CONTAINER_PERMISSION_DENIED";
pub const ERR_FILE_PERMISSION_DENIED: &str = "FILE_PERMISSION_DENIED";
pub const ERR_FILE_NOT_FOUND: &str = "FILE_NOT_FOUND";
pub const ERR_FILE_TOO_LARGE: &str = "FILE_TOO_LARGE";
pub const ERR_UPLOAD_PATH_NOT_AUTHORIZED: &str = "UPLOAD_PATH_NOT_AUTHORIZED";
pub const ERR_PATH_TRAVERSAL_REJECTED: &str = "PATH_TRAVERSAL_REJECTED";
pub const ERR_PRESIGNED_UPLOAD_URL_REJECTED: &str = "PRESIGNED_UPLOAD_URL_REJECTED";
pub const ERR_PRESIGNED_UPLOAD_FAILED: &str = "PRESIGNED_UPLOAD_FAILED";
pub const ERR_UPLOAD_CANCELLED: &str = "UPLOAD_CANCELLED";
pub const ERR_INVALID_PATH: &str = "INVALID_PATH";
pub const ERR_NOT_A_REGULAR_FILE: &str = "NOT_A_REGULAR_FILE";
pub const ERR_FILE_UNREADABLE: &str = "FILE_UNREADABLE";
pub const ERR_FILE_OPEN_FAILED: &str = "FILE_OPEN_FAILED";
pub const ERR_FILE_READ_FAILED: &str = "FILE_READ_FAILED";
pub const ERR_CALLER_UNAUTHORIZED: &str = "CALLER_UNAUTHORIZED";
pub const ERR_NATIVE_PICKER_UNAVAILABLE: &str = "NATIVE_PICKER_UNAVAILABLE";
pub const ERR_NATIVE_PICKER_FAILED: &str = "NATIVE_PICKER_FAILED";

/// Structured error formatted as `<ERROR_CODE>: <message>` for Tauri v2 IPC rejections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessIpcError {
    pub code: &'static str,
    pub message: String,
}

impl HarnessIpcError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for HarnessIpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for HarnessIpcError {}

impl From<HarnessIpcError> for String {
    fn from(err: HarnessIpcError) -> Self {
        err.to_string()
    }
}

/// Returns `true` when an IO error represents permission denial (`PermissionDenied` or Unix `EPERM`/`EACCES`).
pub fn is_permission_denied_io_error(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(1) | Some(13)) {
        return true;
    }
    false
}

/// Returns `true` when a path resides inside a macOS sandboxed app container or group container.
pub fn is_macos_app_container_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    text.contains("/Library/Containers/") || text.contains("/Library/Group Containers/")
}

/// Maps an IO error on `canonical` into a structured `HarnessIpcError`.
pub fn classify_file_io_error(
    default_code: &'static str,
    canonical: &Path,
    err: &std::io::Error,
) -> HarnessIpcError {
    if is_permission_denied_io_error(err) {
        if is_macos_app_container_path(canonical) {
            HarnessIpcError::new(ERR_FILE_CONTAINER_PERMISSION_DENIED, err.to_string())
        } else {
            HarnessIpcError::new(ERR_FILE_PERMISSION_DENIED, err.to_string())
        }
    } else if err.kind() == ErrorKind::NotFound {
        HarnessIpcError::new(ERR_FILE_NOT_FOUND, err.to_string())
    } else {
        HarnessIpcError::new(default_code, err.to_string())
    }
}
