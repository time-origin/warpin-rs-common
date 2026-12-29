//! PID-bound macOS native window capture (`CGWindowListCopyWindowInfo` + `ScreenCaptureKit`)
//! and Accessibility (`AXUIElement`) observation with strict `warpin-os-permissions` gating.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use serde::{Deserialize, Serialize};
use warpin_os_permissions::{
    OsPermissionKind, OsPermissionManager, PermissionContext, PermissionStatus,
};

use crate::error::UiObserverError;
use crate::web_cdp::{Rect, ResolutionTier, compress_and_bound_png};

pub const DEFAULT_AX_MAX_DEPTH: u32 = 6;
pub const HARD_CAP_AX_MAX_DEPTH: u32 = 12;
pub const DEFAULT_AX_MAX_NODES: u32 = 150;
pub const HARD_CAP_AX_MAX_NODES: u32 = 500;
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Metadata for a visible on-screen window belonging to an allowed sandbox PID tree.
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

/// Request specification for single-window native screenshot capture.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WindowCaptureSpec {
    pub allowed_pids: Vec<u32>,
    #[serde(default)]
    pub window_title_contains: Option<String>,
    #[serde(default)]
    pub resolution: ResolutionTier,
}

/// Captured single-window PNG payload and geometry metadata.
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

/// Single node in a bounded macOS Accessibility (`AXUIElement`) tree.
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

/// Request specification for reading an application's Accessibility tree.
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

/// Result returned by [`NativeUiObserver::read_ax_tree`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxTreeResult {
    pub target_pid: u32,
    pub window_title: String,
    pub nodes: Vec<AxNode>,
    pub truncated: bool,
}

/// Controlled native Accessibility action performed on an allowed sandbox application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeUiAction {
    Press { ax_path: String },
    SetValue { ax_path: String, value: String },
}

/// Request specification for [`NativeUiObserver::perform_native_action`].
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

/// Outcome of a controlled native Accessibility action.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeActionResult {
    pub ok: bool,
    pub target_pid: u32,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<WindowCaptureResult>,
}

/// Enforces mandatory redaction of password values on `AXSecureTextField` nodes.
pub fn redact_sensitive_ax_node(mut node: AxNode) -> AxNode {
    if node.role == "AXSecureTextField"
        || node.subrole.as_deref() == Some("AXSecureTextField")
    {
        node.value = Some(REDACTED_VALUE.to_string());
    }
    node
}

/// Validates that an Accessibility path is strictly non-empty slash-separated non-negative
/// integer indices (e.g. `"0"` or `"0/2/1"`).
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

/// Returns `true` when `pid` is strictly positive and safely convertible to POSIX `pid_t` (`i32`).
pub fn is_valid_pid(pid: u32) -> bool {
    pid > 0 && i32::try_from(pid).is_ok()
}

/// Filters enumerated windows strictly to valid positive `owner_pid ∈ allowed_pids`, `layer == 0`,
/// positive bounds, and optional case-insensitive title substring.
pub fn filter_allowed_windows(
    windows: Vec<NativeWindowInfo>,
    allowed_pids: &[u32],
    title_contains: Option<&str>,
) -> Vec<NativeWindowInfo> {
    let allowed: HashSet<u32> = allowed_pids
        .iter()
        .copied()
        .filter(|&pid| is_valid_pid(pid))
        .collect();
    if allowed.is_empty() {
        return Vec::new();
    }
    let needle = title_contains
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    windows
        .into_iter()
        .filter(|w| {
            is_valid_pid(w.owner_pid)
                && allowed.contains(&w.owner_pid)
                && w.layer == 0
                && w.bounds.width > 0.0
                && w.bounds.height > 0.0
                && needle
                    .as_ref()
                    .is_none_or(|n| w.title.to_ascii_lowercase().contains(n))
        })
        .collect()
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn warpin_macos_free_cstr(ptr: *mut c_char);
    fn warpin_macos_free_bytes(ptr: *mut u8);
    fn warpin_macos_list_windows_json(out_err: *mut *mut c_char) -> *mut c_char;
    fn warpin_macos_capture_window_png(
        window_id: u32,
        expected_owner_pid: u32,
        max_width: u32,
        out_bytes: *mut *mut u8,
        out_len: *mut usize,
        out_img_w: *mut u32,
        out_img_h: *mut u32,
        out_err: *mut *mut c_char,
    ) -> i32;
    fn warpin_macos_read_ax_tree_json(
        target_pid: u32,
        max_depth: u32,
        max_nodes: u32,
        out_err: *mut *mut c_char,
    ) -> *mut c_char;
    fn warpin_macos_perform_ax_action(
        target_pid: u32,
        ax_path_cstr: *const c_char,
        action_kind_cstr: *const c_char,
        value_cstr: *const c_char,
        out_err: *mut *mut c_char,
    ) -> i32;
}

#[cfg(target_os = "macos")]
fn take_cstr(ptr: *mut c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` was allocated by `strdup` inside `macos_ui_observer.m` and freed immediately.
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { warpin_macos_free_cstr(ptr) };
    Some(s)
}

/// PID-bound macOS native window screenshot & `AXUIElement` observer.
#[derive(Clone, Debug)]
pub struct NativeUiObserver {
    permissions: OsPermissionManager,
    permission_context: PermissionContext,
}

impl Default for NativeUiObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeUiObserver {
    pub fn new() -> Self {
        Self {
            permissions: OsPermissionManager::new(),
            permission_context: PermissionContext::default(),
        }
    }

    pub fn with_permission_manager(
        permissions: OsPermissionManager,
        permission_context: PermissionContext,
    ) -> Self {
        Self {
            permissions,
            permission_context,
        }
    }

    fn require_permission(&self, kind: OsPermissionKind) -> Result<(), UiObserverError> {
        let probe = self.permissions.probe(kind);
        if probe.status == PermissionStatus::Granted {
            return Ok(());
        }
        let guide = self.permissions.guide(kind, &self.permission_context);
        Err(UiObserverError::OsPermissionRequired {
            permission: kind,
            guide: Box::new(guide),
            message: format!(
                "macOS '{}' permission is required (current status: {:?})",
                kind, probe.status
            ),
        })
    }

    /// Lists visible on-screen windows strictly belonging to `allowed_pids` (layer == 0, size > 0).
    pub fn list_allowed_windows(
        &self,
        allowed_pids: &[u32],
        title_contains: Option<&str>,
    ) -> Result<Vec<NativeWindowInfo>, UiObserverError> {
        if allowed_pids.is_empty() {
            return Err(UiObserverError::SandboxWindowNotFound(
                "allowed_pids is empty; refusing to inspect non-sandbox windows".to_string(),
            ));
        }
        let all = enumerate_macos_windows()?;
        Ok(filter_allowed_windows(all, allowed_pids, title_contains))
    }

    /// Captures a single window belonging to `spec.allowed_pids` as PNG (<= 2 MiB).
    ///
    /// Never falls back to full-screen capture. Requires macOS `ScreenRecording` permission.
    pub fn capture_window(
        &self,
        spec: &WindowCaptureSpec,
    ) -> Result<WindowCaptureResult, UiObserverError> {
        if spec.allowed_pids.is_empty() {
            return Err(UiObserverError::SandboxWindowNotFound(
                "allowed_pids is empty; refusing to capture any window".to_string(),
            ));
        }
        self.require_permission(OsPermissionKind::ScreenRecording)?;

        let windows =
            self.list_allowed_windows(&spec.allowed_pids, spec.window_title_contains.as_deref())?;
        let target = windows.into_iter().next().ok_or_else(|| {
            UiObserverError::SandboxWindowNotFound(format!(
                "no visible layer-0 window found for allowed_pids {:?}",
                spec.allowed_pids
            ))
        })?;

        let mut raw_ptr: *mut u8 = std::ptr::null_mut();
        let mut raw_len: usize = 0;
        let mut img_w: u32 = 0;
        let mut img_h: u32 = 0;
        let mut err_ptr: *mut c_char = std::ptr::null_mut();

        // SAFETY: Output pointers are valid stack locals; Objective-C allocates `raw_ptr` via malloc.
        let rc = unsafe {
            warpin_macos_capture_window_png(
                target.window_id,
                target.owner_pid,
                spec.resolution.max_width(),
                &mut raw_ptr,
                &mut raw_len,
                &mut img_w,
                &mut img_h,
                &mut err_ptr,
            )
        };
        let err_msg = take_cstr(err_ptr);

        if rc != 0 || raw_ptr.is_null() || raw_len == 0 {
            if !raw_ptr.is_null() {
                unsafe { warpin_macos_free_bytes(raw_ptr) };
            }
            let detail = err_msg.unwrap_or_else(|| "window capture failed".to_string());
            if rc == 2 {
                return Err(UiObserverError::SandboxWindowNotFound(detail));
            }
            return Err(UiObserverError::UiActionFailed(detail));
        }

        // SAFETY: `raw_ptr` holds `raw_len` valid bytes allocated by `malloc`, freed right after copy.
        let raw_png = unsafe { std::slice::from_raw_parts(raw_ptr, raw_len) }.to_vec();
        unsafe { warpin_macos_free_bytes(raw_ptr) };

        let (png_bytes, final_w, final_h) = compress_and_bound_png(&raw_png, spec.resolution)?;

        Ok(WindowCaptureResult {
            window_id: target.window_id,
            owner_pid: target.owner_pid,
            title: target.title,
            bounds: target.bounds,
            image_width: final_w,
            image_height: final_h,
            png_bytes,
        })
    }

    /// Reads the bounded Accessibility (`AXUIElement`) tree of an allowed sandbox PID.
    ///
    /// Requires macOS `Accessibility` permission and redacts `AXSecureTextField` values.
    pub fn read_ax_tree(&self, spec: &AxTreeSpec) -> Result<AxTreeResult, UiObserverError> {
        if spec.allowed_pids.is_empty() {
            return Err(UiObserverError::SandboxWindowNotFound(
                "allowed_pids is empty; refusing to read AX tree".to_string(),
            ));
        }
        self.require_permission(OsPermissionKind::Accessibility)?;

        let target_pid = if let Some(explicit) = spec.target_pid {
            if !is_valid_pid(explicit) || !spec.allowed_pids.contains(&explicit) {
                return Err(UiObserverError::SandboxWindowNotFound(format!(
                    "target_pid {explicit} is invalid or not in allowed_pids {:?}",
                    spec.allowed_pids
                )));
            }
            explicit
        } else {
            // Prefer the PID owning a visible window in `allowed_pids`, else first allowed PID.
            let visible = self.list_allowed_windows(&spec.allowed_pids, None)?;
            visible
                .first()
                .map(|w| w.owner_pid)
                .ok_or_else(|| {
                    UiObserverError::SandboxWindowNotFound(format!(
                        "no visible window found for allowed_pids {:?}",
                        spec.allowed_pids
                    ))
                })?
        };

        let max_depth = spec.max_depth.clamp(1, HARD_CAP_AX_MAX_DEPTH);
        let max_nodes = spec.max_nodes.clamp(1, HARD_CAP_AX_MAX_NODES);
        let mut err_ptr: *mut c_char = std::ptr::null_mut();

        // SAFETY: Objective-C allocates returned JSON C string via `strdup`.
        let json_ptr = unsafe {
            warpin_macos_read_ax_tree_json(target_pid, max_depth, max_nodes, &mut err_ptr)
        };
        let err_msg = take_cstr(err_ptr);
        let Some(json_str) = take_cstr(json_ptr) else {
            return Err(UiObserverError::UiActionFailed(
                err_msg.unwrap_or_else(|| "failed to read AXUIElement tree".to_string()),
            ));
        };

        let mut parsed: AxTreeResult = serde_json::from_str(&json_str).map_err(|err| {
            UiObserverError::UiActionFailed(format!("failed to parse AX tree JSON: {err}"))
        })?;
        // Defense-in-depth Rust-side redaction pass on top of Objective-C redaction.
        parsed.nodes = parsed
            .nodes
            .into_iter()
            .map(redact_sensitive_ax_node)
            .collect();
        Ok(parsed)
    }

    /// Executes a scoped Accessibility action (`AXPress` / `SetValue`) strictly within `allowed_pids`.
    pub fn perform_native_action(
        &self,
        spec: &NativeActionSpec,
    ) -> Result<NativeActionResult, UiObserverError> {
        if spec.allowed_pids.is_empty()
            || !is_valid_pid(spec.target_pid)
            || !spec.allowed_pids.contains(&spec.target_pid)
        {
            return Err(UiObserverError::SandboxWindowNotFound(format!(
                "target_pid {} is invalid or outside allowed_pids {:?}",
                spec.target_pid, spec.allowed_pids
            )));
        }
        self.require_permission(OsPermissionKind::Accessibility)?;

        let (ax_path, action_kind, value_opt) = match &spec.action {
            NativeUiAction::Press { ax_path } => (ax_path.as_str(), "press", None),
            NativeUiAction::SetValue { ax_path, value } => {
                (ax_path.as_str(), "set_value", Some(value.as_str()))
            }
        };
        validate_ax_path(ax_path)?;

        let path_c = CString::new(ax_path)
            .map_err(|_| UiObserverError::UiActionFailed("ax_path contains NUL byte".into()))?;
        let kind_c = CString::new(action_kind)
            .map_err(|_| UiObserverError::UiActionFailed("action kind contains NUL byte".into()))?;
        let val_c = match value_opt {
            Some(v) => Some(CString::new(v).map_err(|_| {
                UiObserverError::UiActionFailed("action value contains NUL byte".into())
            })?),
            None => None,
        };

        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        // SAFETY: Valid NUL-terminated strings; `err_ptr` freed by `take_cstr`.
        let rc = unsafe {
            warpin_macos_perform_ax_action(
                spec.target_pid,
                path_c.as_ptr(),
                kind_c.as_ptr(),
                val_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                &mut err_ptr,
            )
        };
        let err_msg = take_cstr(err_ptr);
        if rc != 0 {
            return Err(UiObserverError::UiActionFailed(
                err_msg.unwrap_or_else(|| "native AX action failed".to_string()),
            ));
        }

        let capture = if spec.capture_after {
            Some(self.capture_window(&WindowCaptureSpec {
                allowed_pids: vec![spec.target_pid],
                window_title_contains: None,
                resolution: spec.resolution,
            })?)
        } else {
            None
        };

        Ok(NativeActionResult {
            ok: true,
            target_pid: spec.target_pid,
            detail: format!("performed native AX '{action_kind}' at '{ax_path}'"),
            capture,
        })
    }
}

#[cfg(target_os = "macos")]
fn enumerate_macos_windows() -> Result<Vec<NativeWindowInfo>, UiObserverError> {
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    // SAFETY: Objective-C returns a `strdup` UTF-8 JSON array string.
    let json_ptr = unsafe { warpin_macos_list_windows_json(&mut err_ptr) };
    let err_msg = take_cstr(err_ptr);
    let Some(json_str) = take_cstr(json_ptr) else {
        return Err(UiObserverError::UiActionFailed(
            err_msg.unwrap_or_else(|| "failed to enumerate macOS windows".to_string()),
        ));
    };
    serde_json::from_str(&json_str).map_err(|err| {
        UiObserverError::UiActionFailed(format!("failed to parse window list JSON: {err}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_text_field_redaction_always_masks_password_values() {
        let by_role = redact_sensitive_ax_node(AxNode {
            ax_path: "0/1/2".into(),
            role: "AXSecureTextField".into(),
            subrole: None,
            title: Some("Password".into()),
            label: None,
            value: Some("super-secret-password".into()),
            enabled: Some(true),
            focused: Some(true),
            frame: None,
            actions: vec![],
        });
        assert_eq!(by_role.value.as_deref(), Some(REDACTED_VALUE));

        let by_subrole = redact_sensitive_ax_node(AxNode {
            ax_path: "0/1/3".into(),
            role: "AXTextField".into(),
            subrole: Some("AXSecureTextField".into()),
            title: None,
            label: Some("PIN".into()),
            value: Some("123456".into()),
            enabled: Some(true),
            focused: Some(false),
            frame: None,
            actions: vec![],
        });
        assert_eq!(by_subrole.value.as_deref(), Some(REDACTED_VALUE));

        let normal = redact_sensitive_ax_node(AxNode {
            ax_path: "0/1/4".into(),
            role: "AXTextField".into(),
            subrole: None,
            title: Some("Username".into()),
            label: None,
            value: Some("alice".into()),
            enabled: Some(true),
            focused: Some(false),
            frame: None,
            actions: vec![],
        });
        assert_eq!(normal.value.as_deref(), Some("alice"));
    }

    #[test]
    fn strict_pid_filter_excludes_other_pids_nonzero_layers_and_zero_bounds() {
        let sample = vec![
            NativeWindowInfo {
                window_id: 1,
                owner_pid: 100,
                owner_name: "HostApp".into(),
                title: "Desktop".into(),
                layer: 0,
                bounds: Rect {
                    x: 0.0,
                    y: 0.0,
                    width: 1200.0,
                    height: 800.0,
                },
            },
            NativeWindowInfo {
                window_id: 2,
                owner_pid: 200,
                owner_name: "SandboxApp".into(),
                title: "Overlay".into(),
                layer: 25,
                bounds: Rect {
                    x: 0.0,
                    y: 0.0,
                    width: 400.0,
                    height: 300.0,
                },
            },
            NativeWindowInfo {
                window_id: 3,
                owner_pid: 200,
                owner_name: "SandboxApp".into(),
                title: "Empty".into(),
                layer: 0,
                bounds: Rect {
                    x: 0.0,
                    y: 0.0,
                    width: 0.0,
                    height: 300.0,
                },
            },
            NativeWindowInfo {
                window_id: 4,
                owner_pid: 200,
                owner_name: "SandboxApp".into(),
                title: "Demo Window".into(),
                layer: 0,
                bounds: Rect {
                    x: 50.0,
                    y: 50.0,
                    width: 640.0,
                    height: 480.0,
                },
            },
        ];

        assert!(filter_allowed_windows(sample.clone(), &[], None).is_empty());
        assert!(filter_allowed_windows(sample.clone(), &[999], None).is_empty());

        let matched = filter_allowed_windows(sample, &[200], Some("demo"));
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].window_id, 4);
        assert_eq!(matched[0].owner_pid, 200);
    }
}
