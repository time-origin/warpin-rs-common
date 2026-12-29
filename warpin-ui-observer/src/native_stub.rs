//! Cross-platform non-macOS stub exposing the identical native observer API surface
//! and returning [`crate::error::ERR_PLATFORM_NOT_SUPPORTED`].

use serde::{Deserialize, Serialize};
use warpin_os_permissions::{OsPermissionManager, PermissionContext};

use crate::error::UiObserverError;
use crate::web_cdp::{Rect, ResolutionTier};

pub const DEFAULT_AX_MAX_DEPTH: u32 = 6;
pub const HARD_CAP_AX_MAX_DEPTH: u32 = 12;
pub const DEFAULT_AX_MAX_NODES: u32 = 150;
pub const HARD_CAP_AX_MAX_NODES: u32 = 500;
pub const REDACTED_VALUE: &str = "[REDACTED]";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeWindowInfo {
    pub window_id: u32,
    pub owner_pid: u32,
    pub owner_name: String,
    pub title: String,
    pub layer: i32,
    pub bounds: Rect,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WindowCaptureSpec {
    pub allowed_pids: Vec<u32>,
    #[serde(default)]
    pub window_title_contains: Option<String>,
    #[serde(default)]
    pub resolution: ResolutionTier,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowCaptureResult {
    pub window_id: u32,
    pub owner_pid: u32,
    pub title: String,
    pub bounds: Rect,
    pub image_width: u32,
    pub image_height: u32,
    pub png_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxNode {
    pub ax_path: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subrole: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focused: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<Rect>,
    #[serde(default)]
    pub actions: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AxTreeSpec {
    pub allowed_pids: Vec<u32>,
    #[serde(default)]
    pub target_pid: Option<u32>,
    #[serde(default = "default_ax_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_ax_max_nodes")]
    pub max_nodes: u32,
}

fn default_ax_max_depth() -> u32 {
    DEFAULT_AX_MAX_DEPTH
}

fn default_ax_max_nodes() -> u32 {
    DEFAULT_AX_MAX_NODES
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxTreeResult {
    pub target_pid: u32,
    pub window_title: String,
    pub nodes: Vec<AxNode>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeUiAction {
    Press { ax_path: String },
    SetValue { ax_path: String, value: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeActionSpec {
    pub allowed_pids: Vec<u32>,
    pub target_pid: u32,
    pub action: NativeUiAction,
    #[serde(default)]
    pub capture_after: bool,
    #[serde(default)]
    pub resolution: ResolutionTier,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeActionResult {
    pub ok: bool,
    pub target_pid: u32,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<WindowCaptureResult>,
}

pub fn redact_sensitive_ax_node(mut node: AxNode) -> AxNode {
    if node.role == "AXSecureTextField"
        || node.subrole.as_deref() == Some("AXSecureTextField")
    {
        node.value = Some(REDACTED_VALUE.to_string());
    }
    node
}

pub fn validate_ax_path(ax_path: &str) -> Result<(), UiObserverError> {
    if ax_path.is_empty()
        || !ax_path
            .split('/')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(UiObserverError::UiActionFailed(format!(
            "invalid ax_path '{ax_path}'; expected slash-separated non-negative indices"
        )));
    }
    Ok(())
}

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
            "native window listing is currently supported on macOS only".to_string(),
        ))
    }

    pub fn capture_window(
        &self,
        _spec: &WindowCaptureSpec,
    ) -> Result<WindowCaptureResult, UiObserverError> {
        Err(UiObserverError::PlatformNotSupported(
            "native window capture is currently supported on macOS only".to_string(),
        ))
    }

    pub fn read_ax_tree(&self, _spec: &AxTreeSpec) -> Result<AxTreeResult, UiObserverError> {
        Err(UiObserverError::PlatformNotSupported(
            "native Accessibility tree inspection is currently supported on macOS only".to_string(),
        ))
    }

    pub fn perform_native_action(
        &self,
        _spec: &NativeActionSpec,
    ) -> Result<NativeActionResult, UiObserverError> {
        Err(UiObserverError::PlatformNotSupported(
            "native Accessibility UI actions are currently supported on macOS only".to_string(),
        ))
    }
}
