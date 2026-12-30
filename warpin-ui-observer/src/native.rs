//! Shared native OS observer types, PID-jail filters, password redaction invariants,
//! and cross-platform testable image/input validation helpers.

use std::collections::HashSet;
#[cfg(any(windows, test))]
use std::io::Cursor;

#[cfg(any(windows, test))]
use image::ImageEncoder;
#[cfg(any(windows, test))]
use image::codecs::png::{CompressionType, FilterType as PngFilterType, PngEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::UiObserverError;
#[cfg(any(windows, test))]
use crate::web_cdp::compress_and_bound_png;
use crate::web_cdp::{Rect, ResolutionTier};

pub const DEFAULT_AX_MAX_DEPTH: u32 = 6;
pub const HARD_CAP_AX_MAX_DEPTH: u32 = 12;
pub const DEFAULT_AX_MAX_NODES: u32 = 150;
pub const HARD_CAP_AX_MAX_NODES: u32 = 500;
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Hard cap per axis on raw native window capture dimensions (8192×8192) to prevent allocation DoS.
pub const MAX_CAPTURE_DIMENSION: u32 = 8192;
/// Hard cap on total raw pixels in a single native window capture.
pub const MAX_CAPTURE_PIXELS: u64 = (MAX_CAPTURE_DIMENSION as u64) * (MAX_CAPTURE_DIMENSION as u64);
/// Hard byte cap for `NativeUiAction::SetValue` text payloads (16 KiB).
pub const MAX_NATIVE_TEXT_BYTES: usize = 16 * 1024;
/// Maximum Unicode scalar values retained per Accessibility string attribute.
pub const MAX_AX_STRING_CHARS: usize = 512;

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

/// Captured single-window PNG payload, integrity digest, and geometry metadata.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowCaptureResult {
    pub window_id: u32,
    pub owner_pid: u32,
    pub title: String,
    pub bounds: Rect,
    pub image_width: u32,
    pub image_height: u32,
    pub png_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub png_sha256: String,
}

/// Single node in a bounded native Accessibility / control tree.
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

/// Request specification for reading an application's Accessibility / control tree.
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

/// Result returned by [`crate::NativeUiObserver::read_ax_tree`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxTreeResult {
    pub target_pid: u32,
    pub window_title: String,
    pub nodes: Vec<AxNode>,
    pub truncated: bool,
}

/// Controlled native Accessibility / window action performed strictly on an allowed sandbox app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeUiAction {
    Press {
        ax_path: String,
    },
    SetValue {
        ax_path: String,
        value: String,
    },
    /// Window-relative click targeted directly at a verified sandbox HWND (never global input).
    Click {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ax_path: Option<String>,
        x: i32,
        y: i32,
    },
    /// Scoped key press targeted directly at a verified sandbox HWND (never global input).
    PressKey {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ax_path: Option<String>,
        key: String,
    },
}

/// Request specification for [`crate::NativeUiObserver::perform_native_action`].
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

/// Outcome of a controlled native Accessibility / window action.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeActionResult {
    pub ok: bool,
    pub target_pid: u32,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<WindowCaptureResult>,
}

/// Computes lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Enforces mandatory redaction of password values on `AXSecureTextField` nodes.
pub fn redact_sensitive_ax_node(mut node: AxNode) -> AxNode {
    if node.role == "AXSecureTextField" || node.subrole.as_deref() == Some("AXSecureTextField") {
        node.value = Some(REDACTED_VALUE.to_string());
    }
    node
}

/// Validates that an Accessibility path is strictly non-empty slash-separated non-negative
/// integer indices (e.g. `"0"` or `"0/2/1"`).
pub fn validate_ax_path(ax_path: &str) -> Result<(), UiObserverError> {
    let _ = parse_ax_path_indices(ax_path)?;
    Ok(())
}

/// Parses and validates an Accessibility path into integer child indices.
pub fn parse_ax_path_indices(ax_path: &str) -> Result<Vec<usize>, UiObserverError> {
    if ax_path.is_empty() {
        return Err(UiObserverError::UiActionFailed(
            "invalid ax_path ''; expected slash-separated non-negative indices".to_string(),
        ));
    }
    let mut indices = Vec::new();
    for seg in ax_path.split('/') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(UiObserverError::UiActionFailed(format!(
                "invalid ax_path '{ax_path}'; expected slash-separated non-negative indices"
            )));
        }
        let idx = seg.parse::<usize>().map_err(|_| {
            UiObserverError::UiActionFailed(format!(
                "invalid ax_path '{ax_path}'; index '{seg}' out of range"
            ))
        })?;
        indices.push(idx);
    }
    Ok(indices)
}

/// Returns `true` when `pid` is strictly positive and safely convertible to signed 32-bit PID.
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

/// Truncates a UTF-8 string safely to at most `max_chars` Unicode scalar values.
#[cfg(any(windows, test))]
pub(crate) fn truncate_utf8_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// Validates native window capture dimensions against zero/negative bounds and the 8192×8192 DoS cap.
#[cfg(any(windows, test))]
pub(crate) fn validate_capture_dimensions(
    width: i32,
    height: i32,
) -> Result<(u32, u32), UiObserverError> {
    if width <= 0 || height <= 0 {
        return Err(UiObserverError::SandboxWindowNotFound(format!(
            "target window has empty bounds ({width}x{height})"
        )));
    }
    let w = width as u32;
    let h = height as u32;
    if w > MAX_CAPTURE_DIMENSION || h > MAX_CAPTURE_DIMENSION {
        return Err(UiObserverError::UiActionFailed(format!(
            "target window dimensions {w}x{h} exceed hard capture cap {MAX_CAPTURE_DIMENSION}x{MAX_CAPTURE_DIMENSION}"
        )));
    }
    let pixels = u64::from(w)
        .checked_mul(u64::from(h))
        .ok_or_else(|| UiObserverError::UiActionFailed("capture pixel count overflow".into()))?;
    if pixels > MAX_CAPTURE_PIXELS {
        return Err(UiObserverError::UiActionFailed(format!(
            "target window pixel count {pixels} exceeds hard capture cap {MAX_CAPTURE_PIXELS}"
        )));
    }
    // Verify 4-byte RGBA buffer length fits in `usize`.
    let _byte_len = (pixels as usize)
        .checked_mul(4)
        .ok_or_else(|| UiObserverError::UiActionFailed("capture byte size overflow".into()))?;
    Ok((w, h))
}

/// Converts a top-down 32-bit BGRA DIB pixel buffer to RGBA.
///
/// Classic GDI `PrintWindow` renders opaque surfaces with alpha byte `0x00`; when every pixel has
/// alpha `0x00`, this normalizes alpha to `0xFF` so the captured PNG is visible while preserving
/// real transparency for layered / DirectComposition windows that populate non-zero alpha.
#[cfg(any(windows, test))]
pub(crate) fn bgra_to_rgba(
    bgra: &[u8],
    width: u32,
    height: u32,
) -> Result<Vec<u8>, UiObserverError> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4))
        .ok_or_else(|| UiObserverError::UiActionFailed("BGRA buffer size overflow".into()))?;
    if bgra.len() < expected {
        return Err(UiObserverError::UiActionFailed(format!(
            "BGRA buffer too small: got {} bytes, expected at least {expected}",
            bgra.len()
        )));
    }

    let src = &bgra[..expected];
    let mut rgba = vec![0u8; expected];
    let mut any_non_zero_alpha = false;

    let (dst_chunks, _) = rgba.as_chunks_mut::<4>();
    let (src_chunks, _) = src.as_chunks::<4>();
    for (dst_px, src_px) in dst_chunks.iter_mut().zip(src_chunks.iter()) {
        dst_px[0] = src_px[2]; // R
        dst_px[1] = src_px[1]; // G
        dst_px[2] = src_px[0]; // B
        dst_px[3] = src_px[3]; // A
        if src_px[3] != 0 {
            any_non_zero_alpha = true;
        }
    }

    if !any_non_zero_alpha {
        for dst_px in dst_chunks {
            dst_px[3] = 0xFF;
        }
    }

    Ok(rgba)
}

/// Crops a top-down 32-bit BGRA buffer captured at `full_rect` `(left, top, right, bottom)` down
/// to `crop_rect` when `crop_rect` lies strictly within `full_rect` with positive size.
#[cfg(any(windows, test))]
pub(crate) fn crop_bgra_subrect(
    bgra: &[u8],
    full_w: u32,
    full_h: u32,
    full_origin: (i32, i32),
    crop_rect: (i32, i32, i32, i32),
) -> Option<(Vec<u8>, u32, u32)> {
    let (fx, fy) = full_origin;
    let (cl, ct, cr, cb) = crop_rect;
    let rel_x = cl.checked_sub(fx)?;
    let rel_y = ct.checked_sub(fy)?;
    let crop_w_i = cr.checked_sub(cl)?;
    let crop_h_i = cb.checked_sub(ct)?;
    if rel_x < 0 || rel_y < 0 || crop_w_i <= 0 || crop_h_i <= 0 {
        return None;
    }
    let rx = rel_x as u32;
    let ry = rel_y as u32;
    let cw = crop_w_i as u32;
    let ch = crop_h_i as u32;
    if rx.checked_add(cw)? > full_w || ry.checked_add(ch)? > full_h {
        return None;
    }
    if rx == 0 && ry == 0 && cw == full_w && ch == full_h {
        return None;
    }

    let full_stride = (full_w as usize).checked_mul(4)?;
    let crop_stride = (cw as usize).checked_mul(4)?;
    let full_required = full_stride.checked_mul(full_h as usize)?;
    if bgra.len() < full_required {
        return None;
    }

    let mut out = Vec::with_capacity(crop_stride.checked_mul(ch as usize)?);
    let x_offset = (rx as usize).checked_mul(4)?;
    for row in 0..(ch as usize) {
        let src_row_start = (ry as usize + row)
            .checked_mul(full_stride)?
            .checked_add(x_offset)?;
        out.extend_from_slice(&bgra[src_row_start..src_row_start + crop_stride]);
    }
    Some((out, cw, ch))
}

/// Encodes RGBA8 pixels into PNG, enforces `ResolutionTier` + `MAX_SCREENSHOT_BYTES` (2 MiB),
/// and returns `(png_bytes, final_width, final_height, png_sha256)`.
#[cfg(any(windows, test))]
pub(crate) fn encode_rgba_to_bounded_png(
    rgba: &[u8],
    width: u32,
    height: u32,
    tier: ResolutionTier,
) -> Result<(Vec<u8>, u32, u32, String), UiObserverError> {
    let mut raw_png = Vec::new();
    let encoder = PngEncoder::new_with_quality(
        Cursor::new(&mut raw_png),
        CompressionType::Fast,
        PngFilterType::Adaptive,
    );
    encoder
        .write_image(rgba, width, height, image::ExtendedColorType::Rgba8)
        .map_err(|err| UiObserverError::UiActionFailed(format!("failed to encode PNG: {err}")))?;

    let (png_bytes, final_w, final_h) = compress_and_bound_png(&raw_png, tier)?;
    let sha256 = compute_sha256_hex(&png_bytes);
    Ok((png_bytes, final_w, final_h, sha256))
}

#[cfg(any(windows, test))]
pub(crate) const WIN_ES_PASSWORD: u32 = 0x0020;
#[cfg(any(windows, test))]
pub(crate) const WIN_ES_READONLY: u32 = 0x0800;

/// Returns `true` for Win32 edit-like window classes where `EM_GETPASSWORDCHAR` and `ES_PASSWORD` apply.
#[cfg(any(windows, test))]
pub(crate) fn is_windows_edit_like_class(class_name: &str) -> bool {
    let lower = class_name.to_ascii_lowercase();
    lower == "edit"
        || lower.contains("richedit")
        || lower.contains("edit")
        || lower.contains("textbox")
        || lower.contains("textinput")
        || lower.contains("password")
        || lower.contains("secure")
}

/// Returns `true` for well-known Win32 non-text controls whose low `0x0020` style bit has a
/// documented non-password meaning (e.g. `BS_LEFTTEXT` on `Button`).
#[cfg(any(windows, test))]
fn is_known_non_edit_win32_class(lower: &str) -> bool {
    matches!(
        lower,
        "button"
            | "static"
            | "combobox"
            | "listbox"
            | "scrollbar"
            | "mdiclient"
            | "#32770"
            | "sysheader32"
            | "syslistview32"
            | "systreeview32"
            | "systabcontrol32"
            | "toolbarwindow32"
            | "msctls_statusbar32"
            | "msctls_progress32"
            | "msctls_trackbar32"
            | "msctls_updown32"
    )
}

/// Determines whether a Win32 control must be treated as a password/secure field.
///
/// SECURITY INVARIANT: Whenever this returns `true`, callers MUST NEVER invoke `GetWindowTextW`
/// or `WM_GETTEXT` on the control and MUST immediately redact its value to `"[REDACTED]"`.
#[cfg(any(windows, test))]
pub(crate) fn is_windows_password_control(
    class_name: &str,
    style: u32,
    password_char: u32,
) -> bool {
    if password_char != 0 {
        return true;
    }
    let lower = class_name.to_ascii_lowercase();
    if lower.contains("password") || lower.contains("secure") {
        return true;
    }
    if (style & WIN_ES_PASSWORD) != 0
        && (is_windows_edit_like_class(&lower) || !is_known_non_edit_win32_class(&lower))
    {
        return true;
    }
    false
}

/// Maps a Win32 window class & style onto a macOS-compatible `AX*` role, optional subrole,
/// and supported `AX*` action names.
#[cfg(any(windows, test))]
pub(crate) fn map_windows_control_role(
    class_name: &str,
    style: u32,
    is_top_level: bool,
    is_password: bool,
) -> (&'static str, Option<String>, Vec<String>) {
    if is_password {
        return (
            "AXSecureTextField",
            Some("AXSecureTextField".to_string()),
            Vec::new(),
        );
    }
    if is_top_level {
        let subrole = (!class_name.is_empty()).then(|| class_name.to_string());
        return ("AXWindow", subrole, Vec::new());
    }

    let lower = class_name.to_ascii_lowercase();
    if lower == "button" {
        const BS_TYPEMASK: u32 = 0x0F;
        const BS_CHECKBOX: u32 = 0x02;
        const BS_AUTOCHECKBOX: u32 = 0x03;
        const BS_RADIOBUTTON: u32 = 0x04;
        const BS_3STATE: u32 = 0x05;
        const BS_AUTO3STATE: u32 = 0x06;
        const BS_GROUPBOX: u32 = 0x07;
        const BS_AUTORADIOBUTTON: u32 = 0x09;

        return match style & BS_TYPEMASK {
            BS_CHECKBOX | BS_AUTOCHECKBOX | BS_3STATE | BS_AUTO3STATE => {
                ("AXCheckBox", None, vec!["AXPress".to_string()])
            }
            BS_RADIOBUTTON | BS_AUTORADIOBUTTON => {
                ("AXRadioButton", None, vec!["AXPress".to_string()])
            }
            BS_GROUPBOX => ("AXGroup", None, Vec::new()),
            _ => ("AXButton", None, vec!["AXPress".to_string()]),
        };
    }

    if is_windows_edit_like_class(&lower) {
        let actions = if (style & WIN_ES_READONLY) != 0 {
            Vec::new()
        } else {
            vec!["AXSetValue".to_string()]
        };
        return ("AXTextField", None, actions);
    }

    match lower.as_str() {
        "static" => ("AXStaticText", None, Vec::new()),
        "combobox" => ("AXComboBox", None, vec!["AXPress".to_string()]),
        "listbox" | "syslistview32" => ("AXList", None, Vec::new()),
        "systreeview32" => ("AXOutline", None, Vec::new()),
        "systabcontrol32" => ("AXTabGroup", None, Vec::new()),
        "scrollbar" => ("AXScrollBar", None, Vec::new()),
        "toolbarwindow32" => ("AXToolbar", None, Vec::new()),
        "msctls_statusbar32" => ("AXGroup", Some("StatusBar".to_string()), Vec::new()),
        "#32770" => ("AXSheet", Some("#32770".to_string()), Vec::new()),
        _ => (
            "AXUnknown",
            (!class_name.is_empty()).then(|| class_name.to_string()),
            Vec::new(),
        ),
    }
}

/// Validates window-relative client coordinates and encodes them into Win32 `MAKELPARAM(x, y)`.
#[cfg(any(windows, test))]
pub(crate) fn validate_click_coordinates(
    x: i32,
    y: i32,
    client_w: i32,
    client_h: i32,
) -> Result<isize, UiObserverError> {
    if client_w <= 0 || client_h <= 0 {
        return Err(UiObserverError::UiActionFailed(format!(
            "target window has empty client area ({client_w}x{client_h})"
        )));
    }
    if x < 0 || y < 0 || x >= client_w || y >= client_h {
        return Err(UiObserverError::UiActionFailed(format!(
            "click coordinates ({x}, {y}) are outside target window client bounds ({client_w}x{client_h})"
        )));
    }
    let ux = u16::try_from(x).map_err(|_| {
        UiObserverError::UiActionFailed(format!("click x coordinate {x} exceeds u16 range"))
    })?;
    let uy = u16::try_from(y).map_err(|_| {
        UiObserverError::UiActionFailed(format!("click y coordinate {y} exceeds u16 range"))
    })?;
    let packed = (u32::from(uy) << 16) | u32::from(ux);
    Ok(packed as usize as isize)
}

/// Mapped Win32 virtual key and/or UTF-16 character code for scoped `WM_KEYDOWN`/`WM_CHAR`/`WM_KEYUP`.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WindowsKeySpec {
    pub vk: Option<u16>,
    pub ch: Option<u16>,
}

/// Maps a logical key name (e.g. `"Enter"`, `"Escape"`, `"Tab"`, `"a"`) into Win32 `VK_*` / `WM_CHAR`.
#[cfg(any(windows, test))]
pub(crate) fn map_windows_key_name(key: &str) -> Result<WindowsKeySpec, UiObserverError> {
    if key.is_empty() {
        return Err(UiObserverError::UiActionFailed(
            "press_key requires a non-empty key name".to_string(),
        ));
    }
    if key.contains('\0') {
        return Err(UiObserverError::UiActionFailed(
            "press_key key contains NUL byte".to_string(),
        ));
    }

    let mapped = match key {
        "Enter" | "Return" => Some(WindowsKeySpec {
            vk: Some(0x0D),
            ch: Some(0x0D),
        }),
        "Escape" | "Esc" => Some(WindowsKeySpec {
            vk: Some(0x1B),
            ch: None,
        }),
        "Tab" => Some(WindowsKeySpec {
            vk: Some(0x09),
            ch: Some(0x09),
        }),
        "Backspace" => Some(WindowsKeySpec {
            vk: Some(0x08),
            ch: Some(0x08),
        }),
        "Space" | " " => Some(WindowsKeySpec {
            vk: Some(0x20),
            ch: Some(0x20),
        }),
        "ArrowUp" | "Up" => Some(WindowsKeySpec {
            vk: Some(0x26),
            ch: None,
        }),
        "ArrowDown" | "Down" => Some(WindowsKeySpec {
            vk: Some(0x28),
            ch: None,
        }),
        "ArrowLeft" | "Left" => Some(WindowsKeySpec {
            vk: Some(0x25),
            ch: None,
        }),
        "ArrowRight" | "Right" => Some(WindowsKeySpec {
            vk: Some(0x27),
            ch: None,
        }),
        "Delete" => Some(WindowsKeySpec {
            vk: Some(0x2E),
            ch: None,
        }),
        "Home" => Some(WindowsKeySpec {
            vk: Some(0x24),
            ch: None,
        }),
        "End" => Some(WindowsKeySpec {
            vk: Some(0x23),
            ch: None,
        }),
        "PageUp" => Some(WindowsKeySpec {
            vk: Some(0x21),
            ch: None,
        }),
        "PageDown" => Some(WindowsKeySpec {
            vk: Some(0x22),
            ch: None,
        }),
        "F1" => Some(WindowsKeySpec {
            vk: Some(0x70),
            ch: None,
        }),
        "F2" => Some(WindowsKeySpec {
            vk: Some(0x71),
            ch: None,
        }),
        "F3" => Some(WindowsKeySpec {
            vk: Some(0x72),
            ch: None,
        }),
        "F4" => Some(WindowsKeySpec {
            vk: Some(0x73),
            ch: None,
        }),
        "F5" => Some(WindowsKeySpec {
            vk: Some(0x74),
            ch: None,
        }),
        "F6" => Some(WindowsKeySpec {
            vk: Some(0x75),
            ch: None,
        }),
        "F7" => Some(WindowsKeySpec {
            vk: Some(0x76),
            ch: None,
        }),
        "F8" => Some(WindowsKeySpec {
            vk: Some(0x77),
            ch: None,
        }),
        "F9" => Some(WindowsKeySpec {
            vk: Some(0x78),
            ch: None,
        }),
        "F10" => Some(WindowsKeySpec {
            vk: Some(0x79),
            ch: None,
        }),
        "F11" => Some(WindowsKeySpec {
            vk: Some(0x7A),
            ch: None,
        }),
        "F12" => Some(WindowsKeySpec {
            vk: Some(0x7B),
            ch: None,
        }),
        _ => None,
    };

    if let Some(spec) = mapped {
        return Ok(spec);
    }

    let mut chars = key.chars();
    let Some(c) = chars.next() else {
        return Err(UiObserverError::UiActionFailed(
            "press_key requires a non-empty key".to_string(),
        ));
    };
    if chars.next().is_some() {
        return Err(UiObserverError::UiActionFailed(format!(
            "unsupported multi-character key name '{key}'"
        )));
    }
    if c.is_control() {
        return Err(UiObserverError::UiActionFailed(format!(
            "unsupported control character in press_key: {:?}",
            key
        )));
    }

    let mut utf16 = [0u16; 2];
    let encoded = c.encode_utf16(&mut utf16);
    if encoded.len() != 1 {
        return Err(UiObserverError::UiActionFailed(format!(
            "non-BMP character '{c}' is not supported by single WM_CHAR dispatch"
        )));
    }
    let code_unit = encoded[0];
    let vk = if c.is_ascii_alphabetic() {
        Some(c.to_ascii_uppercase() as u16)
    } else if c.is_ascii_digit() {
        Some(c as u16)
    } else {
        None
    };

    Ok(WindowsKeySpec {
        vk,
        ch: Some(code_unit),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_password_control_detection_covers_es_password_classes_and_password_char() {
        assert!(is_windows_password_control("Edit", WIN_ES_PASSWORD, 0));
        assert!(is_windows_password_control("RICHEDIT50W", WIN_ES_PASSWORD, 0));
        assert!(is_windows_password_control("PasswordBox", 0, 0));
        assert!(is_windows_password_control("CustomSecureField", 0, 0));
        assert!(is_windows_password_control("Edit", 0, '*' as u32));
        // Unknown subclassed control with ES_PASSWORD bit set must also redact conservatively.
        assert!(is_windows_password_control("MySubclassedInput", WIN_ES_PASSWORD, 0));
        // Standard non-password controls remain readable.
        assert!(!is_windows_password_control("Edit", 0, 0));
        assert!(!is_windows_password_control("Button", WIN_ES_PASSWORD, 0)); // BS_LEFTTEXT
        assert!(!is_windows_password_control("Static", 0, 0));
    }

    #[test]
    fn windows_capture_dimension_cap_bgra_conversion_crop_and_png_sha256() {
        assert!(validate_capture_dimensions(0, 100).is_err());
        assert!(validate_capture_dimensions(-10, 100).is_err());
        assert!(validate_capture_dimensions(8193, 100).is_err());
        assert!(validate_capture_dimensions(100, 8193).is_err());
        assert_eq!(validate_capture_dimensions(1280, 720).unwrap(), (1280, 720));

        // Opaque GDI buffer (alpha == 0x00) gets normalized to 0xFF and BGRA -> RGBA swapped.
        let gdi_bgra = vec![
            0x10, 0x20, 0x30, 0x00, // pixel (0,0): B=10, G=20, R=30, A=00
            0x40, 0x50, 0x60, 0x00, // pixel (1,0)
            0x70, 0x80, 0x90, 0x00, // pixel (0,1)
            0xA0, 0xB0, 0xC0, 0x00, // pixel (1,1)
        ];
        let rgba = bgra_to_rgba(&gdi_bgra, 2, 2).unwrap();
        assert_eq!(&rgba[0..4], &[0x30, 0x20, 0x10, 0xFF]);
        assert_eq!(&rgba[12..16], &[0xC0, 0xB0, 0xA0, 0xFF]);

        // Layered buffer with real alpha preserves alpha verbatim.
        let layered_bgra = vec![0x10, 0x20, 0x30, 0x80, 0x40, 0x50, 0x60, 0x00];
        let layered_rgba = bgra_to_rgba(&layered_bgra, 2, 1).unwrap();
        assert_eq!(&layered_rgba[0..4], &[0x30, 0x20, 0x10, 0x80]);
        assert_eq!(&layered_rgba[4..8], &[0x60, 0x50, 0x40, 0x00]);

        // Sub-rect crop extracts the exact inner pixel.
        let (cropped, cw, ch) =
            crop_bgra_subrect(&gdi_bgra, 2, 2, (100, 200), (101, 201, 102, 202)).unwrap();
        assert_eq!((cw, ch), (1, 1));
        assert_eq!(cropped, vec![0xA0, 0xB0, 0xC0, 0x00]);

        // PNG encoding + SHA-256 integrity verification.
        let (png_bytes, fw, fh, sha) =
            encode_rgba_to_bounded_png(&rgba, 2, 2, ResolutionTier::Medium).unwrap();
        assert_eq!((fw, fh), (2, 2));
        assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert_eq!(sha.len(), 64);
        assert_eq!(sha, compute_sha256_hex(&png_bytes));
    }

    #[test]
    fn windows_click_coordinates_key_mapping_and_control_roles() {
        let lp = validate_click_coordinates(120, 45, 640, 480).unwrap();
        assert_eq!(lp as usize, (45usize << 16) | 120usize);
        assert!(validate_click_coordinates(-1, 10, 640, 480).is_err());
        assert!(validate_click_coordinates(640, 10, 640, 480).is_err());
        assert!(validate_click_coordinates(10, 480, 640, 480).is_err());

        assert_eq!(
            map_windows_key_name("Enter").unwrap(),
            WindowsKeySpec {
                vk: Some(0x0D),
                ch: Some(0x0D)
            }
        );
        assert_eq!(
            map_windows_key_name("a").unwrap(),
            WindowsKeySpec {
                vk: Some(b'A' as u16),
                ch: Some(b'a' as u16)
            }
        );
        assert!(map_windows_key_name("").is_err());
        assert!(map_windows_key_name("BadMultiKey").is_err());
        assert!(map_windows_key_name("\0").is_err());

        let (role, subrole, actions) = map_windows_control_role("Edit", WIN_ES_PASSWORD, false, true);
        assert_eq!(role, "AXSecureTextField");
        assert_eq!(subrole.as_deref(), Some("AXSecureTextField"));
        assert!(actions.is_empty());

        let (btn_role, _, btn_actions) = map_windows_control_role("Button", 0, false, false);
        assert_eq!(btn_role, "AXButton");
        assert_eq!(btn_actions, vec!["AXPress".to_string()]);

        assert_eq!(truncate_utf8_chars("你好世界🚀!", 4), "你好世界");
        assert_eq!(truncate_utf8_chars("abc", 10), "abc");
    }
}
