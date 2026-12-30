//! Structured error types and machine-readable error codes for `warpin-sandbox-sdk`.

use serde_json::Value;
use thiserror::Error;

use crate::protocol::OsPermissionGuide;

pub const ERR_MANIFEST_INVALID: &str = "MANIFEST_INVALID";
pub const ERR_SIZE_MISMATCH: &str = "SIZE_MISMATCH";
pub const ERR_SHA256_MISMATCH: &str = "SHA256_MISMATCH";
pub const ERR_SIGNATURE_INVALID: &str = "SIGNATURE_INVALID";
pub const ERR_UNSAFE_ARCHIVE: &str = "UNSAFE_ARCHIVE";
pub const ERR_INSECURE_URL: &str = "INSECURE_URL";
pub const ERR_REDIRECT_DOWNGRADE_FORBIDDEN: &str = "REDIRECT_DOWNGRADE_FORBIDDEN";
pub const ERR_DOWNLOAD_LIMIT_EXCEEDED: &str = "DOWNLOAD_LIMIT_EXCEEDED";
pub const ERR_LOCK_TIMEOUT: &str = "LOCK_TIMEOUT";
pub const ERR_INVALID_ARGUMENT: &str = "INVALID_ARGUMENT";
pub const ERR_SPAWN_FAILED: &str = "SPAWN_FAILED";
pub const ERR_HANDSHAKE_TIMEOUT: &str = "HANDSHAKE_TIMEOUT";
pub const ERR_HANDSHAKE_INVALID: &str = "HANDSHAKE_INVALID";
pub const ERR_SSE_PROTOCOL: &str = "SSE_PROTOCOL";
pub const ERR_HTTP_TRANSPORT: &str = "HTTP_TRANSPORT";
pub const ERR_IO: &str = "IO_ERROR";
pub const ERR_JSON: &str = "JSON_ERROR";

pub const ERR_NON_LOOPBACK_URL_FORBIDDEN: &str = "ERR_NON_LOOPBACK_URL_FORBIDDEN";
pub const ERR_OS_PERMISSION_REQUIRED: &str = "ERR_OS_PERMISSION_REQUIRED";
pub const ERR_PATH_OUTSIDE_PROJECT: &str = "ERR_PATH_OUTSIDE_PROJECT";
pub const ERR_UNAUTHORIZED: &str = "UNAUTHORIZED";
pub const ERR_FORBIDDEN: &str = "FORBIDDEN";
pub const ERR_NOT_FOUND: &str = "NOT_FOUND";

/// Structured error returned by installer, archive verifier, and HTTP/SSE client operations.
#[derive(Debug, Error)]
pub enum SandboxSdkError {
    #[error("{ERR_MANIFEST_INVALID}: {0}")]
    ManifestInvalid(String),

    #[error("{ERR_SIZE_MISMATCH}: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch { expected: u64, actual: u64 },

    #[error("{ERR_SHA256_MISMATCH}: expected {expected}, got {actual}")]
    Sha256Mismatch { expected: String, actual: String },

    #[error("{ERR_SIGNATURE_INVALID}: {0}")]
    SignatureInvalid(String),

    #[error("{ERR_UNSAFE_ARCHIVE}: {0}")]
    UnsafeArchive(String),

    #[error("{ERR_INSECURE_URL}: {0}")]
    InsecureUrl(String),

    #[error("{ERR_REDIRECT_DOWNGRADE_FORBIDDEN}: refused downgrade from {from} to {to}")]
    RedirectDowngradeForbidden { from: String, to: String },

    #[error("{ERR_DOWNLOAD_LIMIT_EXCEEDED}: download exceeded limit of {limit} bytes (received >= {actual} bytes)")]
    DownloadLimitExceeded { limit: u64, actual: u64 },

    #[error("{ERR_NON_LOOPBACK_URL_FORBIDDEN}: {0}")]
    NonLoopbackUrlForbidden(String),

    #[error("{ERR_LOCK_TIMEOUT}: {0}")]
    LockTimeout(String),

    #[error("{ERR_INVALID_ARGUMENT}: {0}")]
    InvalidArgument(String),

    #[error("{ERR_SPAWN_FAILED}: {0}")]
    SpawnFailed(String),

    #[error("{ERR_HANDSHAKE_TIMEOUT}: {0}")]
    HandshakeTimeout(String),

    #[error("{ERR_HANDSHAKE_INVALID}: {0}")]
    HandshakeInvalid(String),

    /// Structured HTTP error returned by `warpin-sandbox serve`, preserving HTTP status
    /// (`401` / `403` / `404` / etc.), daemon error code (e.g. `ERR_OS_PERMISSION_REQUIRED`,
    /// `ERR_NON_LOOPBACK_URL_FORBIDDEN`, `ERR_PATH_OUTSIDE_PROJECT`), and optional
    /// [`OsPermissionGuide`].
    #[error("HTTP {status} {code}: {message}")]
    DaemonApi {
        status: u16,
        code: String,
        message: String,
        os_permission_guide: Option<Box<OsPermissionGuide>>,
        details: Option<Value>,
    },

    #[error("{ERR_SSE_PROTOCOL}: {0}")]
    SseProtocol(String),

    #[error("{ERR_HTTP_TRANSPORT}: {0}")]
    HttpTransport(String),

    #[error("{ERR_IO}: {0}")]
    Io(#[from] std::io::Error),

    #[error("{ERR_JSON}: {0}")]
    Json(#[from] serde_json::Error),
}

impl SandboxSdkError {
    /// Returns the stable machine-readable error code for this error.
    pub fn code(&self) -> &str {
        match self {
            Self::ManifestInvalid(_) => ERR_MANIFEST_INVALID,
            Self::SizeMismatch { .. } => ERR_SIZE_MISMATCH,
            Self::Sha256Mismatch { .. } => ERR_SHA256_MISMATCH,
            Self::SignatureInvalid(_) => ERR_SIGNATURE_INVALID,
            Self::UnsafeArchive(_) => ERR_UNSAFE_ARCHIVE,
            Self::InsecureUrl(_) => ERR_INSECURE_URL,
            Self::RedirectDowngradeForbidden { .. } => ERR_REDIRECT_DOWNGRADE_FORBIDDEN,
            Self::DownloadLimitExceeded { .. } => ERR_DOWNLOAD_LIMIT_EXCEEDED,
            Self::NonLoopbackUrlForbidden(_) => ERR_NON_LOOPBACK_URL_FORBIDDEN,
            Self::LockTimeout(_) => ERR_LOCK_TIMEOUT,
            Self::InvalidArgument(_) => ERR_INVALID_ARGUMENT,
            Self::SpawnFailed(_) => ERR_SPAWN_FAILED,
            Self::HandshakeTimeout(_) => ERR_HANDSHAKE_TIMEOUT,
            Self::HandshakeInvalid(_) => ERR_HANDSHAKE_INVALID,
            Self::DaemonApi { code, .. } => code.as_str(),
            Self::SseProtocol(_) => ERR_SSE_PROTOCOL,
            Self::HttpTransport(_) => ERR_HTTP_TRANSPORT,
            Self::Io(_) => ERR_IO,
            Self::Json(_) => ERR_JSON,
        }
    }

    /// Returns the HTTP status code when this error originated from a daemon HTTP response.
    pub fn http_status(&self) -> Option<u16> {
        match self {
            Self::DaemonApi { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Returns `true` when the daemon rejected authentication (`HTTP 401`).
    pub fn is_unauthorized(&self) -> bool {
        self.http_status() == Some(401)
    }

    /// Returns `true` when the daemon rejected authorization or policy (`HTTP 403`).
    pub fn is_forbidden(&self) -> bool {
        self.http_status() == Some(403)
    }

    /// Returns `true` when the daemon reported a missing or cross-session resource (`HTTP 404`).
    pub fn is_not_found(&self) -> bool {
        self.http_status() == Some(404)
    }

    /// Returns `true` when the daemon failed because an OS privacy permission is required.
    pub fn is_os_permission_required(&self) -> bool {
        matches!(
            self.code(),
            ERR_OS_PERMISSION_REQUIRED | "OS_PERMISSION_REQUIRED"
        )
    }

    /// Returns localized OS permission remediation guidance if supplied by the daemon.
    pub fn os_permission_guide(&self) -> Option<&OsPermissionGuide> {
        match self {
            Self::DaemonApi {
                os_permission_guide,
                ..
            } => os_permission_guide.as_deref(),
            _ => None,
        }
    }

    /// Parses an error response from `warpin-sandbox serve` into [`SandboxSdkError::DaemonApi`],
    /// tolerating both `{ "error": { ... } }` envelopes and flat `{ "code", "message", ... }` payloads.
    pub fn from_daemon_response(status: u16, body_text: &str) -> Self {
        let default_code = match status {
            401 => ERR_UNAUTHORIZED.to_string(),
            403 => ERR_FORBIDDEN.to_string(),
            404 => ERR_NOT_FOUND.to_string(),
            _ => format!("HTTP_{status}"),
        };

        let trimmed = body_text.trim();
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            let root = parsed
                .get("error")
                .filter(|v| v.is_object())
                .unwrap_or(&parsed);

            let code = root
                .get("code")
                .and_then(Value::as_str)
                .or_else(|| root.get("errorCode").and_then(Value::as_str))
                .or_else(|| parsed.get("code").and_then(Value::as_str))
                .or_else(|| parsed.get("errorCode").and_then(Value::as_str))
                .filter(|s| !s.trim().is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or(default_code);

            let message = root
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| parsed.get("message").and_then(Value::as_str))
                .or_else(|| {
                    parsed
                        .get("error")
                        .and_then(Value::as_str)
                })
                .filter(|s| !s.trim().is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    if trimmed.is_empty() {
                        format!("daemon returned HTTP {status}")
                    } else {
                        trimmed.to_string()
                    }
                });

            let guide_value = root
                .get("osPermissionGuide")
                .or_else(|| root.get("os_permission_guide"))
                .or_else(|| root.get("guide"))
                .or_else(|| parsed.get("osPermissionGuide"))
                .or_else(|| parsed.get("os_permission_guide"));

            let os_permission_guide = guide_value
                .and_then(|v| serde_json::from_value::<OsPermissionGuide>(v.clone()).ok())
                .map(Box::new);

            let details = root
                .get("details")
                .or_else(|| parsed.get("details"))
                .cloned();

            return Self::DaemonApi {
                status,
                code,
                message,
                os_permission_guide,
                details,
            };
        }

        let message = if trimmed.is_empty() {
            format!("daemon returned HTTP {status}")
        } else {
            trimmed.to_string()
        };

        Self::DaemonApi {
            status,
            code: default_code,
            message,
            os_permission_guide: None,
            details: None,
        }
    }
}
