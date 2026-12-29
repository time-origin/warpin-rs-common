//! Structured errors and stable machine-readable error codes for `warpin-ui-observer`.

use thiserror::Error;
use warpin_os_permissions::{OsPermissionKind, PermissionGuide};

pub const ERR_BROWSER_NOT_FOUND: &str = "ERR_BROWSER_NOT_FOUND";
pub const ERR_NON_LOOPBACK_URL_FORBIDDEN: &str = "ERR_NON_LOOPBACK_URL_FORBIDDEN";
pub const ERR_SANDBOX_WINDOW_NOT_FOUND: &str = "ERR_SANDBOX_WINDOW_NOT_FOUND";
pub const ERR_OS_PERMISSION_REQUIRED: &str = "ERR_OS_PERMISSION_REQUIRED";
pub const ERR_PLATFORM_NOT_SUPPORTED: &str = "ERR_PLATFORM_NOT_SUPPORTED";
pub const ERR_CDP_PROTOCOL: &str = "ERR_CDP_PROTOCOL";
pub const ERR_UI_ACTION_FAILED: &str = "ERR_UI_ACTION_FAILED";

/// Structured error returned by web CDP and native OS observers.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum UiObserverError {
    #[error("{ERR_BROWSER_NOT_FOUND}: {0}")]
    BrowserNotFound(String),

    #[error("{ERR_NON_LOOPBACK_URL_FORBIDDEN}: {0}")]
    NonLoopbackUrlForbidden(String),

    #[error("{ERR_SANDBOX_WINDOW_NOT_FOUND}: {0}")]
    SandboxWindowNotFound(String),

    #[error("{ERR_OS_PERMISSION_REQUIRED} ({permission}): {message}")]
    OsPermissionRequired {
        permission: OsPermissionKind,
        guide: Box<PermissionGuide>,
        message: String,
    },

    #[error("{ERR_PLATFORM_NOT_SUPPORTED}: {0}")]
    PlatformNotSupported(String),

    #[error("{ERR_CDP_PROTOCOL}: {0}")]
    CdpProtocol(String),

    #[error("{ERR_UI_ACTION_FAILED}: {0}")]
    UiActionFailed(String),
}

impl UiObserverError {
    /// Returns the stable machine-readable error code for this error.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::BrowserNotFound(_) => ERR_BROWSER_NOT_FOUND,
            Self::NonLoopbackUrlForbidden(_) => ERR_NON_LOOPBACK_URL_FORBIDDEN,
            Self::SandboxWindowNotFound(_) => ERR_SANDBOX_WINDOW_NOT_FOUND,
            Self::OsPermissionRequired { .. } => ERR_OS_PERMISSION_REQUIRED,
            Self::PlatformNotSupported(_) => ERR_PLATFORM_NOT_SUPPORTED,
            Self::CdpProtocol(_) => ERR_CDP_PROTOCOL,
            Self::UiActionFailed(_) => ERR_UI_ACTION_FAILED,
        }
    }

    /// Returns the associated permission kind and localized guidance if this error is
    /// [`UiObserverError::OsPermissionRequired`].
    pub fn permission_guide(&self) -> Option<(OsPermissionKind, &PermissionGuide)> {
        match self {
            Self::OsPermissionRequired {
                permission, guide, ..
            } => Some((*permission, guide.as_ref())),
            _ => None,
        }
    }
}
