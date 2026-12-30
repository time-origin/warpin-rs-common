//! Cross-platform stub for OS targets other than macOS and Windows exposing the identical
//! native observer API surface and returning [`crate::error::ERR_PLATFORM_NOT_SUPPORTED`].

use warpin_os_permissions::{OsPermissionManager, PermissionContext};

use crate::error::UiObserverError;
pub use crate::native::{
    AxNode, AxTreeResult, AxTreeSpec, DEFAULT_AX_MAX_DEPTH, DEFAULT_AX_MAX_NODES,
    HARD_CAP_AX_MAX_DEPTH, HARD_CAP_AX_MAX_NODES, MAX_AX_STRING_CHARS, MAX_CAPTURE_DIMENSION,
    MAX_CAPTURE_PIXELS, MAX_NATIVE_TEXT_BYTES, NativeActionResult, NativeActionSpec,
    NativeUiAction, NativeWindowInfo, REDACTED_VALUE, WindowCaptureResult, WindowCaptureSpec,
    compute_sha256_hex, filter_allowed_windows, is_valid_pid, parse_ax_path_indices,
    redact_sensitive_ax_node, validate_ax_path,
};

#[derive(Clone, Debug, Default)]
pub struct NativeUiObserver;

impl NativeUiObserver {
    pub fn new() -> Self {
        Self
    }

    pub fn with_permission_manager(
        _permissions: OsPermissionManager,
        _permission_context: PermissionContext,
    ) -> Self {
        Self
    }

    pub fn list_allowed_windows(
        &self,
        _allowed_pids: &[u32],
        _title_contains: Option<&str>,
    ) -> Result<Vec<NativeWindowInfo>, UiObserverError> {
        Err(UiObserverError::PlatformNotSupported(
            "native window listing is currently supported on macOS and Windows".to_string(),
        ))
    }

    pub fn capture_window(
        &self,
        _spec: &WindowCaptureSpec,
    ) -> Result<WindowCaptureResult, UiObserverError> {
        Err(UiObserverError::PlatformNotSupported(
            "native window capture is currently supported on macOS and Windows".to_string(),
        ))
    }

    pub fn read_ax_tree(&self, _spec: &AxTreeSpec) -> Result<AxTreeResult, UiObserverError> {
        Err(UiObserverError::PlatformNotSupported(
            "native Accessibility tree inspection is currently supported on macOS and Windows"
                .to_string(),
        ))
    }

    pub fn perform_native_action(
        &self,
        _spec: &NativeActionSpec,
    ) -> Result<NativeActionResult, UiObserverError> {
        Err(UiObserverError::PlatformNotSupported(
            "native Accessibility UI actions are currently supported on macOS and Windows"
                .to_string(),
        ))
    }
}
