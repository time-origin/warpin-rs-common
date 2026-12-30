//! PID-bound Windows native window capture (`EnumWindows` + `DwmGetWindowAttribute` +
//! `PrintWindow(PW_RENDERFULLCONTENT)`), Win32 control/Accessibility tree traversal with mandatory
//! `ES_PASSWORD` / `EM_GETPASSWORDCHAR` redaction, and strictly HWND-scoped native actions
//! (zero desktop-wide capture or global `SendInput`).

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use warpin_os_permissions::{
    OsPermissionKind, OsPermissionManager, PermissionContext, PermissionStatus,
};
use windows_sys::Win32::Foundation::{
    BOOL, CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, RECT, S_OK, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_CLOAKED, DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute,
};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS,
    DeleteDC, DeleteObject, GetDC, GetWindowDC, HBITMAP, HDC, HGDIOBJ, ReleaseDC, SelectObject,
};
use windows_sys::Win32::Storage::Xps::PrintWindow;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::Controls::EM_GETPASSWORDCHAR;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BM_CLICK, BS_GROUPBOX, BS_TYPEMASK, EnumChildWindows, EnumWindows, GA_PARENT, GUITHREADINFO,
    GWL_EXSTYLE, GWL_STYLE, GetAncestor, GetClassNameW, GetClientRect, GetGUIThreadInfo,
    GetWindowLongPtrW, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, SMTO_ABORTIFHUNG, SMTO_BLOCK,
    SendMessageTimeoutW, WM_CHAR, WM_GETTEXT, WM_GETTEXTLENGTH, WM_KEYDOWN, WM_KEYUP,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_SETTEXT, WS_EX_TOOLWINDOW,
};

use crate::error::UiObserverError;
pub use crate::native::{
    AxNode, AxTreeResult, AxTreeSpec, DEFAULT_AX_MAX_DEPTH, DEFAULT_AX_MAX_NODES,
    HARD_CAP_AX_MAX_DEPTH, HARD_CAP_AX_MAX_NODES, MAX_AX_STRING_CHARS, MAX_CAPTURE_DIMENSION,
    MAX_CAPTURE_PIXELS, MAX_NATIVE_TEXT_BYTES, NativeActionResult, NativeActionSpec,
    NativeUiAction, NativeWindowInfo, REDACTED_VALUE, WindowCaptureResult, WindowCaptureSpec,
    compute_sha256_hex, filter_allowed_windows, is_valid_pid, parse_ax_path_indices,
    redact_sensitive_ax_node, validate_ax_path,
};
use crate::native::{
    bgra_to_rgba, crop_bgra_subrect, encode_rgba_to_bounded_png, is_windows_edit_like_class,
    is_windows_password_control, map_windows_control_role, map_windows_key_name,
    truncate_utf8_chars, validate_capture_dimensions, validate_click_coordinates,
};
use crate::web_cdp::Rect;

const PW_RENDERFULLCONTENT: u32 = 0x0000_0002;
const MK_LBUTTON: WPARAM = 0x0001;
const HARD_CAP_ENUM_TOP_LEVEL_HWNDS: usize = 512;
const HARD_CAP_ENUM_CHILD_HWNDS: usize = 4096;
const MAX_TITLE_UTF16_UNITS: usize = 1024;
const SEND_MSG_TIMEOUT_MS: u32 = 200;
const ACTION_MSG_TIMEOUT_MS: u32 = 1500;
const AX_TRAVERSE_DEADLINE: Duration = Duration::from_secs(5);

// ── RAII Win32 Kernel & GDI Resource Guards (zero leaks on any error path) ──

struct OwnedProcessHandle(HANDLE);

impl OwnedProcessHandle {
    fn open_limited(pid: u32) -> Option<Self> {
        if !is_valid_pid(pid) {
            return None;
        }
        // SAFETY: Read-only minimum-privilege handle for process image name lookup.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h == 0 || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(h))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Exclusively owned Win32 kernel handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = 0;
        }
    }
}

struct OwnedWindowDc {
    hwnd: HWND,
    hdc: HDC,
}

impl OwnedWindowDc {
    fn for_window(hwnd: HWND) -> Option<Self> {
        // SAFETY: Obtains a window DC used solely as format template for `CreateCompatibleDC`.
        let hdc = unsafe { GetWindowDC(hwnd) };
        if hdc != 0 {
            return Some(Self { hwnd, hdc });
        }
        // SAFETY: Fallback screen DC used strictly to create a memory DC (never BitBlt'd!).
        let fallback = unsafe { GetDC(0) };
        if fallback != 0 {
            Some(Self {
                hwnd: 0,
                hdc: fallback,
            })
        } else {
            None
        }
    }

    fn raw(&self) -> HDC {
        self.hdc
    }
}

impl Drop for OwnedWindowDc {
    fn drop(&mut self) {
        if self.hdc != 0 {
            // SAFETY: Matches `GetWindowDC(hwnd)` / `GetDC(0)` with `ReleaseDC`.
            unsafe {
                let _ = ReleaseDC(self.hwnd, self.hdc);
            }
            self.hdc = 0;
        }
    }
}

struct OwnedCompatDc(HDC);

impl OwnedCompatDc {
    fn create(template_dc: HDC) -> Option<Self> {
        // SAFETY: Creates an offscreen memory DC compatible with `template_dc`.
        let dc = unsafe { CreateCompatibleDC(template_dc) };
        if dc != 0 { Some(Self(dc)) } else { None }
    }

    fn raw(&self) -> HDC {
        self.0
    }
}

impl Drop for OwnedCompatDc {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Exclusively owned memory DC created by `CreateCompatibleDC`.
            unsafe {
                let _ = DeleteDC(self.0);
            }
            self.0 = 0;
        }
    }
}

struct OwnedBitmap(HBITMAP);

impl OwnedBitmap {
    fn raw(&self) -> HBITMAP {
        self.0
    }
}

impl Drop for OwnedBitmap {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Exclusively owned GDI bitmap created by `CreateDIBSection`.
            unsafe {
                let _ = DeleteObject(self.0 as HGDIOBJ);
            }
            self.0 = 0;
        }
    }
}

struct SelectedGdiObj {
    hdc: HDC,
    prev: HGDIOBJ,
}

impl SelectedGdiObj {
    fn select(hdc: HDC, obj: HGDIOBJ) -> Option<Self> {
        // SAFETY: `hdc` is a valid memory DC and `obj` is a valid GDI bitmap.
        let prev = unsafe { SelectObject(hdc, obj) };
        if prev == 0 || prev == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self { hdc, prev })
        }
    }
}

impl Drop for SelectedGdiObj {
    fn drop(&mut self) {
        if self.hdc != 0 && self.prev != 0 {
            // SAFETY: Restores original GDI object before `OwnedBitmap` and `OwnedCompatDc` drop.
            unsafe {
                let _ = SelectObject(self.hdc, self.prev);
            }
            self.prev = 0;
        }
    }
}

// ── Win32 Window Inspection & PID-Jail Helpers ──

#[derive(Clone, Debug)]
struct MatchedWindow {
    hwnd: HWND,
    thread_id: u32,
    info: NativeWindowInfo,
}

fn hwnd_owner_pid_and_thread(hwnd: HWND) -> (u32, u32) {
    let mut pid: u32 = 0;
    // SAFETY: Read-only Win32 query on `hwnd`.
    let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    (pid, tid)
}

fn verify_hwnd_in_allowed_pids(
    hwnd: HWND,
    allowed: &HashSet<u32>,
) -> Result<u32, UiObserverError> {
    if hwnd == 0 || unsafe { IsWindow(hwnd) } == 0 {
        return Err(UiObserverError::SandboxWindowNotFound(
            "target HWND is no longer a valid window".to_string(),
        ));
    }
    let (pid, _) = hwnd_owner_pid_and_thread(hwnd);
    if !is_valid_pid(pid) || !allowed.contains(&pid) {
        return Err(UiObserverError::SandboxWindowNotFound(format!(
            "target HWND owner PID {pid} is outside allowed_pids"
        )));
    }
    Ok(pid)
}

fn read_process_image_name(pid: u32) -> String {
    let Some(proc_h) = OwnedProcessHandle::open_limited(pid) else {
        return String::new();
    };
    let mut buf = vec![0u16; 512];
    let mut len = buf.len() as u32;
    // SAFETY: `proc_h` is valid and `buf` has capacity `len` UTF-16 units.
    let ok = unsafe { QueryFullProcessImageNameW(proc_h.raw(), 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 {
        return String::new();
    }
    let full = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
    Path::new(&full)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .unwrap_or(full)
}

fn read_class_name(hwnd: HWND) -> String {
    let mut buf = [0u16; 256];
    // SAFETY: `buf` is valid writable UTF-16 storage of 256 code units.
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())])
}

fn read_window_style(hwnd: HWND) -> u32 {
    // SAFETY: Read-only Win32 window style query.
    unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) as usize as u32 }
}

fn read_window_ex_style(hwnd: HWND) -> u32 {
    // SAFETY: Read-only Win32 extended window style query.
    unsafe { GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as usize as u32 }
}

/// Checks whether a Win32 control HWND is a password/secure control BEFORE any text read.
///
/// Fails **closed** (`true`) if `SendMessageTimeoutW(EM_GETPASSWORDCHAR)` fails or times out on
/// an edit-like control so a hung or protected password control can never leak into `GetWindowTextW`.
fn is_hwnd_password_control(hwnd: HWND, class_name: &str, style: u32) -> bool {
    if is_windows_password_control(class_name, style, 0) {
        return true;
    }
    if is_windows_edit_like_class(class_name) {
        let mut pw_char: usize = 0;
        // SAFETY: `EM_GETPASSWORDCHAR` queries only the masking character (e.g. `*` or `●`), never the secret text.
        let ok = unsafe {
            SendMessageTimeoutW(
                hwnd,
                EM_GETPASSWORDCHAR,
                0,
                0,
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                SEND_MSG_TIMEOUT_MS,
                &mut pw_char,
            )
        };
        if ok == 0 || pw_char != 0 {
            return true;
        }
    }
    false
}

/// Reads top-level or non-password control text safely with strict length bounds.
///
/// Caller MUST verify `!is_hwnd_password_control(...)` BEFORE calling this function.
fn read_non_password_window_text(hwnd: HWND, allow_wm_gettext_fallback: bool) -> String {
    // SAFETY: Safe non-blocking text length query on verified non-password HWND.
    let raw_len = unsafe { GetWindowTextLengthW(hwnd) };
    if raw_len > 0 {
        let capped = (raw_len as usize).min(MAX_TITLE_UTF16_UNITS);
        let mut buf = vec![0u16; capped + 1];
        // SAFETY: `buf` holds `capped + 1` UTF-16 code units including NUL terminator.
        let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if copied > 0 {
            let text = String::from_utf16_lossy(&buf[..(copied as usize).min(capped)]);
            return truncate_utf8_chars(&text, MAX_AX_STRING_CHARS);
        }
    }

    if !allow_wm_gettext_fallback {
        return String::new();
    }

    let mut msg_len: usize = 0;
    // SAFETY: Bounded cross-process `WM_GETTEXTLENGTH` with `SMTO_ABORTIFHUNG` on non-password HWND.
    let len_ok = unsafe {
        SendMessageTimeoutW(
            hwnd,
            WM_GETTEXTLENGTH,
            0,
            0,
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            SEND_MSG_TIMEOUT_MS,
            &mut msg_len,
        )
    };
    if len_ok == 0 || msg_len == 0 {
        return String::new();
    }

    let capped = msg_len.min(MAX_TITLE_UTF16_UNITS);
    let mut buf = vec![0u16; capped + 1];
    let mut copied: usize = 0;
    // SAFETY: `buf` is valid writable memory of `buf.len()` UTF-16 units for `WM_GETTEXT`.
    let text_ok = unsafe {
        SendMessageTimeoutW(
            hwnd,
            WM_GETTEXT,
            buf.len(),
            buf.as_mut_ptr() as LPARAM,
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            SEND_MSG_TIMEOUT_MS,
            &mut copied,
        )
    };
    if text_ok == 0 || copied == 0 {
        return String::new();
    }
    let text = String::from_utf16_lossy(&buf[..copied.min(capped)]);
    truncate_utf8_chars(&text, MAX_AX_STRING_CHARS)
}

fn is_window_cloaked(hwnd: HWND) -> bool {
    let mut cloaked: u32 = 0;
    // SAFETY: `cloaked` is a valid `u32` output buffer for `DWMWA_CLOAKED`.
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED as u32,
            (&mut cloaked as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        )
    };
    hr == S_OK && cloaked != 0
}

fn get_extended_frame_rect(hwnd: HWND) -> Option<RECT> {
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `rect` is a valid `RECT` output buffer for `DWMWA_EXTENDED_FRAME_BOUNDS`.
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS as u32,
            (&mut rect as *mut RECT).cast::<c_void>(),
            size_of::<RECT>() as u32,
        )
    };
    if hr == S_OK && rect.right > rect.left && rect.bottom > rect.top {
        Some(rect)
    } else {
        None
    }
}

fn get_window_raw_rect(hwnd: HWND) -> Option<RECT> {
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `rect` is a valid `RECT` output buffer for `GetWindowRect`.
    let ok = unsafe { GetWindowRect(hwnd, &mut rect) };
    if ok != 0 && rect.right > rect.left && rect.bottom > rect.top {
        Some(rect)
    } else {
        None
    }
}

fn rect_to_bounds(r: RECT) -> Rect {
    Rect {
        x: f64::from(r.left),
        y: f64::from(r.top),
        width: f64::from(r.right.saturating_sub(r.left)),
        height: f64::from(r.bottom.saturating_sub(r.top)),
    }
}

struct TopLevelEnumState<'a> {
    allowed: &'a HashSet<u32>,
    owner_names: HashMap<u32, String>,
    matched: Vec<MatchedWindow>,
}

unsafe extern "system" fn enum_allowed_top_level_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if lparam == 0 {
        return 0;
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `lparam` is a valid pointer to `TopLevelEnumState` kept alive across `EnumWindows`.
        let state = unsafe { &mut *(lparam as *mut TopLevelEnumState<'_>) };
        if state.matched.len() >= HARD_CAP_ENUM_TOP_LEVEL_HWNDS {
            return 0;
        }

        // SECURITY INVARIANT: Verify owning PID FIRST; never inspect or touch any foreign window!
        let (owner_pid, thread_id) = hwnd_owner_pid_and_thread(hwnd);
        if !is_valid_pid(owner_pid) || !state.allowed.contains(&owner_pid) {
            return 1;
        }

        // SAFETY: Read-only visibility checks on PID-verified window.
        if unsafe { IsWindowVisible(hwnd) } == 0 || unsafe { IsIconic(hwnd) } != 0 {
            return 1;
        }
        if is_window_cloaked(hwnd) {
            return 1;
        }

        let Some(rect) = get_extended_frame_rect(hwnd).or_else(|| get_window_raw_rect(hwnd)) else {
            return 1;
        };

        let class_name = read_class_name(hwnd);
        let style = read_window_style(hwnd);
        let title = if is_hwnd_password_control(hwnd, &class_name, style) {
            REDACTED_VALUE.to_string()
        } else {
            if verify_hwnd_in_allowed_pids(hwnd, state.allowed).is_err() {
                return 1;
            }
            read_non_password_window_text(hwnd, false)
        };

        let ex_style = read_window_ex_style(hwnd);
        if (ex_style & WS_EX_TOOLWINDOW) != 0 && title.is_empty() {
            return 1;
        }

        let owner_name = state
            .owner_names
            .entry(owner_pid)
            .or_insert_with(|| read_process_image_name(owner_pid))
            .clone();

        state.matched.push(MatchedWindow {
            hwnd,
            thread_id,
            info: NativeWindowInfo {
                window_id: hwnd as usize as u32,
                owner_pid,
                owner_name,
                title,
                layer: 0,
                bounds: rect_to_bounds(rect),
            },
        });
        1
    }))
    .unwrap_or(0)
}

fn enumerate_allowed_windows_raw(
    allowed_pids: &[u32],
    title_contains: Option<&str>,
) -> Result<Vec<MatchedWindow>, UiObserverError> {
    let allowed: HashSet<u32> = allowed_pids
        .iter()
        .copied()
        .filter(|&pid| is_valid_pid(pid))
        .collect();
    if allowed.is_empty() {
        return Err(UiObserverError::SandboxWindowNotFound(
            "allowed_pids is empty or contains no valid PIDs; refusing to inspect desktop windows"
                .to_string(),
        ));
    }

    let mut state = TopLevelEnumState {
        allowed: &allowed,
        owner_names: HashMap::new(),
        matched: Vec::new(),
    };

    // SAFETY: `enum_allowed_top_level_proc` receives a valid pointer to `state` for the duration of `EnumWindows`.
    unsafe {
        let _ = EnumWindows(
            Some(enum_allowed_top_level_proc),
            (&mut state as *mut TopLevelEnumState<'_>) as LPARAM,
        );
    }

    let needle = title_contains
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    Ok(state
        .matched
        .into_iter()
        .filter(|m| {
            m.info.bounds.width > 0.0
                && m.info.bounds.height > 0.0
                && needle
                    .as_ref()
                    .is_none_or(|n| m.info.title.to_ascii_lowercase().contains(n))
        })
        .collect())
}

struct ChildEnumState<'a> {
    allowed: &'a HashSet<u32>,
    children: Vec<HWND>,
    truncated: bool,
}

unsafe extern "system" fn enum_allowed_child_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if lparam == 0 {
        return 0;
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `lparam` points to `ChildEnumState` kept alive across `EnumChildWindows`.
        let state = unsafe { &mut *(lparam as *mut ChildEnumState<'_>) };
        if state.children.len() >= HARD_CAP_ENUM_CHILD_HWNDS {
            state.truncated = true;
            return 0;
        }

        // SECURITY INVARIANT: Even embedded child HWNDs must belong to `allowed_pids`.
        let (owner_pid, _) = hwnd_owner_pid_and_thread(hwnd);
        if !is_valid_pid(owner_pid) || !state.allowed.contains(&owner_pid) {
            return 1;
        }
        // Only include visible child controls so hidden controls never waste cap budget
        // or receive synthetic actions.
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }

        state.children.push(hwnd);
        1
    }))
    .unwrap_or(0)
}

/// Builds a direct-child adjacency map for a top-level HWND strictly within `allowed`.
fn collect_child_hierarchy(
    root_hwnd: HWND,
    allowed: &HashSet<u32>,
) -> (HashMap<HWND, Vec<HWND>>, bool) {
    let mut state = ChildEnumState {
        allowed,
        children: Vec::new(),
        truncated: false,
    };

    // SAFETY: `root_hwnd` is PID-verified and `state` remains alive for `EnumChildWindows`.
    unsafe {
        let _ = EnumChildWindows(
            root_hwnd,
            Some(enum_allowed_child_proc),
            (&mut state as *mut ChildEnumState<'_>) as LPARAM,
        );
    }

    // First pass: deduplicate and build the full set of valid visible nodes so grouping is
    // invariant to `EnumChildWindows` Z-order.
    let mut unique_children: Vec<HWND> = Vec::with_capacity(state.children.len());
    let mut valid_nodes: HashSet<HWND> = HashSet::with_capacity(state.children.len() + 1);
    valid_nodes.insert(root_hwnd);
    for child in state.children {
        if valid_nodes.insert(child) {
            unique_children.push(child);
        }
    }

    let mut by_parent: HashMap<HWND, Vec<HWND>> = HashMap::new();
    for child in unique_children {
        // SAFETY: Read-only parent query on PID-verified child HWND.
        let parent = unsafe { GetAncestor(child, GA_PARENT) };
        let effective_parent = if parent != 0 && parent != child && valid_nodes.contains(&parent) {
            parent
        } else {
            root_hwnd
        };
        by_parent.entry(effective_parent).or_default().push(child);
    }

    (by_parent, state.truncated)
}

fn get_thread_focus_hwnd(thread_id: u32) -> HWND {
    if thread_id == 0 {
        return 0;
    }
    let mut info: GUITHREADINFO = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<GUITHREADINFO>() as u32;
    // SAFETY: `info` has valid `cbSize` matching `GUITHREADINFO`.
    let ok = unsafe { GetGUIThreadInfo(thread_id, &mut info) };
    if ok != 0 { info.hwndFocus } else { 0 }
}

fn build_ax_node(
    hwnd: HWND,
    ax_path: String,
    is_top_level: bool,
    focus_hwnd: HWND,
    allowed: &HashSet<u32>,
) -> Option<AxNode> {
    // Re-verify PID immediately before reading any attribute or text to close recycled-HWND TOCTOU.
    verify_hwnd_in_allowed_pids(hwnd, allowed).ok()?;

    let class_name = read_class_name(hwnd);
    let style = read_window_style(hwnd);
    let is_password = is_hwnd_password_control(hwnd, &class_name, style);
    let (role, subrole, actions) =
        map_windows_control_role(&class_name, style, is_top_level, is_password);

    // CRITICAL SECURITY INVARIANT: Never call `GetWindowTextW` or `WM_GETTEXT` on password controls.
    let (title, value) = if is_password {
        (None, Some(REDACTED_VALUE.to_string()))
    } else {
        verify_hwnd_in_allowed_pids(hwnd, allowed).ok()?;
        let raw_text = read_non_password_window_text(hwnd, !is_top_level);
        let text_opt = (!raw_text.is_empty()).then_some(raw_text);
        match role {
            "AXTextField" | "AXStaticText" | "AXComboBox" => (None, text_opt),
            _ => (text_opt, None),
        }
    };

    // SAFETY: Read-only Win32 queries on PID-verified `hwnd`.
    let enabled = Some(unsafe { IsWindowEnabled(hwnd) } != 0);
    let focused = Some(focus_hwnd != 0 && focus_hwnd == hwnd);
    let frame = get_window_raw_rect(hwnd).map(rect_to_bounds);

    Some(redact_sensitive_ax_node(AxNode {
        ax_path,
        role: role.to_string(),
        subrole,
        title,
        label: None,
        value,
        enabled,
        focused,
        frame,
        actions,
    }))
}

#[allow(clippy::too_many_arguments)]
fn traverse_hwnd_tree(
    hwnd: HWND,
    ax_path: String,
    depth: u32,
    max_depth: u32,
    max_nodes: u32,
    deadline: Instant,
    focus_hwnd: HWND,
    allowed: &HashSet<u32>,
    by_parent: &HashMap<HWND, Vec<HWND>>,
    visited: &mut HashSet<HWND>,
    nodes: &mut Vec<AxNode>,
    truncated: &mut bool,
) {
    if !visited.insert(hwnd) {
        return;
    }
    if nodes.len() >= max_nodes as usize || Instant::now() >= deadline {
        *truncated = true;
        return;
    }

    let Some(node) = build_ax_node(hwnd, ax_path.clone(), depth == 0, focus_hwnd, allowed) else {
        return;
    };
    nodes.push(node);

    let Some(children) = by_parent.get(&hwnd) else {
        return;
    };
    if children.is_empty() {
        return;
    }
    if depth >= max_depth {
        *truncated = true;
        return;
    }

    for (idx, &child_hwnd) in children.iter().enumerate() {
        if nodes.len() >= max_nodes as usize || Instant::now() >= deadline {
            *truncated = true;
            break;
        }
        let child_path = format!("{ax_path}/{idx}");
        traverse_hwnd_tree(
            child_hwnd,
            child_path,
            depth + 1,
            max_depth,
            max_nodes,
            deadline,
            focus_hwnd,
            allowed,
            by_parent,
            visited,
            nodes,
            truncated,
        );
    }
}

fn resolve_target_hwnd(
    target_pid: u32,
    allowed: &HashSet<u32>,
    ax_path: Option<&str>,
) -> Result<HWND, UiObserverError> {
    let top_windows = enumerate_allowed_windows_raw(&[target_pid], None)?;
    if top_windows.is_empty() {
        return Err(UiObserverError::SandboxWindowNotFound(format!(
            "no visible top-level window found for target_pid {target_pid}"
        )));
    }

    let Some(path_str) = ax_path else {
        let hwnd = top_windows[0].hwnd;
        verify_hwnd_in_allowed_pids(hwnd, allowed)?;
        return Ok(hwnd);
    };

    let indices = parse_ax_path_indices(path_str)?;
    let win_idx = indices[0];
    let root_win = top_windows.get(win_idx).ok_or_else(|| {
        UiObserverError::UiActionFailed(format!(
            "ax_path '{path_str}' window index {win_idx} out of range (found {} windows)",
            top_windows.len()
        ))
    })?;

    let mut current = root_win.hwnd;
    verify_hwnd_in_allowed_pids(current, allowed)?;
    if indices.len() == 1 {
        return Ok(current);
    }

    let (by_parent, _) = collect_child_hierarchy(root_win.hwnd, allowed);
    for &step_idx in &indices[1..] {
        let children = by_parent.get(&current).ok_or_else(|| {
            UiObserverError::UiActionFailed(format!(
                "ax_path '{path_str}' reached node with no child controls"
            ))
        })?;
        let next = *children.get(step_idx).ok_or_else(|| {
            UiObserverError::UiActionFailed(format!(
                "ax_path '{path_str}' child index {step_idx} out of range (found {} children)",
                children.len()
            ))
        })?;
        verify_hwnd_in_allowed_pids(next, allowed)?;
        current = next;
    }

    Ok(current)
}

fn send_msg_bounded(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    timeout_ms: u32,
) -> Result<usize, UiObserverError> {
    let mut result: usize = 0;
    // SAFETY: Caller has strictly verified `hwnd` belongs to `allowed_pids`.
    let ok = unsafe {
        SendMessageTimeoutW(
            hwnd,
            msg,
            wparam,
            lparam,
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            timeout_ms,
            &mut result,
        )
    };
    if ok == 0 {
        return Err(UiObserverError::UiActionFailed(format!(
            "SendMessageTimeoutW(0x{msg:04X}) failed or timed out: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(result)
}

/// PID-bound Windows native window screenshot, control tree, and scoped UI action observer.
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
        if matches!(
            probe.status,
            PermissionStatus::Granted | PermissionStatus::NotApplicable
        ) {
            return Ok(());
        }
        let guide = self.permissions.guide(kind, &self.permission_context);
        Err(UiObserverError::OsPermissionRequired {
            permission: kind,
            guide: Box::new(guide),
            message: format!(
                "Windows '{}' permission denied by policy/provider (status: {:?})",
                kind, probe.status
            ),
        })
    }

    /// Lists visible top-level windows strictly belonging to `allowed_pids` (non-cloaked, size > 0).
    pub fn list_allowed_windows(
        &self,
        allowed_pids: &[u32],
        title_contains: Option<&str>,
    ) -> Result<Vec<NativeWindowInfo>, UiObserverError> {
        let matched = enumerate_allowed_windows_raw(allowed_pids, title_contains)?;
        let infos = matched.into_iter().map(|m| m.info).collect();
        Ok(filter_allowed_windows(infos, allowed_pids, title_contains))
    }

    /// Captures a single window strictly belonging to `spec.allowed_pids` using offscreen
    /// `CreateDIBSection` + `PrintWindow(PW_RENDERFULLCONTENT)` -> PNG (<= 2 MiB) + SHA-256.
    ///
    /// Never falls back to desktop screen capture (`BitBlt` of screen DC).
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

        let allowed_set: HashSet<u32> = spec
            .allowed_pids
            .iter()
            .copied()
            .filter(|&pid| is_valid_pid(pid))
            .collect();
        let windows =
            enumerate_allowed_windows_raw(&spec.allowed_pids, spec.window_title_contains.as_deref())?;
        let target = windows.into_iter().next().ok_or_else(|| {
            UiObserverError::SandboxWindowNotFound(format!(
                "no visible window found for allowed_pids {:?}",
                spec.allowed_pids
            ))
        })?;

        let hwnd = target.hwnd;
        verify_hwnd_in_allowed_pids(hwnd, &allowed_set)?;

        let win_rect = get_window_raw_rect(hwnd).ok_or_else(|| {
            UiObserverError::SandboxWindowNotFound(
                "target window disappeared or has empty bounds".to_string(),
            )
        })?;
        let raw_w = win_rect.right.saturating_sub(win_rect.left);
        let raw_h = win_rect.bottom.saturating_sub(win_rect.top);
        let (cap_w, cap_h) = validate_capture_dimensions(raw_w, raw_h)?;
        let ext_rect = get_extended_frame_rect(hwnd);

        // RAII GDI object stack: `selected` restores old bitmap before `dib` and `mem_dc` drop.
        let template_dc = OwnedWindowDc::for_window(hwnd).ok_or_else(|| {
            UiObserverError::UiActionFailed("failed to acquire template GDI DC".to_string())
        })?;
        let mem_dc = OwnedCompatDc::create(template_dc.raw()).ok_or_else(|| {
            UiObserverError::UiActionFailed("CreateCompatibleDC failed".to_string())
        })?;
        drop(template_dc);

        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: cap_w as i32,
                biHeight: -(cap_h as i32), // Top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [unsafe { std::mem::zeroed() }],
        };

        let mut pv_bits: *mut c_void = null_mut();
        // SAFETY: `mem_dc` is valid, `bmi` describes a bounded 32-bit BGRA top-down DIB <= 8192x8192.
        let hbitmap = unsafe {
            CreateDIBSection(
                mem_dc.raw(),
                &bmi,
                DIB_RGB_COLORS,
                &mut pv_bits,
                0,
                0,
            )
        };
        if hbitmap == 0 || pv_bits.is_null() {
            if hbitmap != 0 {
                unsafe {
                    let _ = DeleteObject(hbitmap as HGDIOBJ);
                }
            }
            return Err(UiObserverError::UiActionFailed(format!(
                "CreateDIBSection({cap_w}x{cap_h}) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let dib = OwnedBitmap(hbitmap);
        let _selected = SelectedGdiObj::select(mem_dc.raw(), dib.raw() as HGDIOBJ).ok_or_else(
            || UiObserverError::UiActionFailed("SelectObject(DIB) failed".to_string()),
        )?;

        // Re-verify PID immediately before invoking `PrintWindow`.
        verify_hwnd_in_allowed_pids(hwnd, &allowed_set)?;

        // SAFETY: `hwnd` is PID-verified and `mem_dc` has the bounded DIB selected.
        let mut printed = unsafe { PrintWindow(hwnd, mem_dc.raw(), PW_RENDERFULLCONTENT) };
        if printed == 0 {
            // Single fallback without DWM composition flag for legacy GDI windows (still window-only!).
            printed = unsafe { PrintWindow(hwnd, mem_dc.raw(), 0) };
        }
        if printed == 0 {
            return Err(UiObserverError::UiActionFailed(format!(
                "PrintWindow failed for HWND 0x{:X}: {}",
                hwnd as usize,
                std::io::Error::last_os_error()
            )));
        }

        // Post-capture PID verification guards against mid-call HWND recycling.
        verify_hwnd_in_allowed_pids(hwnd, &allowed_set)?;

        let byte_len = (cap_w as usize)
            .checked_mul(cap_h as usize)
            .and_then(|p| p.checked_mul(4))
            .ok_or_else(|| UiObserverError::UiActionFailed("DIB byte length overflow".into()))?;
        // SAFETY: `pv_bits` points to `byte_len` valid BGRA bytes owned by `dib` (alive in this scope).
        let raw_bgra = unsafe { std::slice::from_raw_parts(pv_bits.cast::<u8>(), byte_len) }.to_vec();
        drop(_selected);
        drop(dib);
        drop(mem_dc);

        let (final_bgra, final_bgra_w, final_bgra_h, final_bounds) = if let Some(er) = ext_rect
            && let Some((cropped, cw, ch)) = crop_bgra_subrect(
                &raw_bgra,
                cap_w,
                cap_h,
                (win_rect.left, win_rect.top),
                (er.left, er.top, er.right, er.bottom),
            ) {
            (cropped, cw, ch, rect_to_bounds(er))
        } else {
            (raw_bgra, cap_w, cap_h, rect_to_bounds(win_rect))
        };

        let rgba = bgra_to_rgba(&final_bgra, final_bgra_w, final_bgra_h)?;
        let (png_bytes, image_width, image_height, png_sha256) =
            encode_rgba_to_bounded_png(&rgba, final_bgra_w, final_bgra_h, spec.resolution)?;

        Ok(WindowCaptureResult {
            window_id: target.info.window_id,
            owner_pid: target.info.owner_pid,
            title: target.info.title,
            bounds: final_bounds,
            image_width,
            image_height,
            png_bytes,
            png_sha256,
        })
    }

    /// Reads the bounded Win32 control / Accessibility tree strictly within `spec.allowed_pids`.
    ///
    /// Enforces `HARD_CAP_AX_MAX_DEPTH` / `HARD_CAP_AX_MAX_NODES` and NEVER reads text from
    /// `ES_PASSWORD` or `EM_GETPASSWORDCHAR` password controls (redacts to `"[REDACTED]"`).
    pub fn read_ax_tree(&self, spec: &AxTreeSpec) -> Result<AxTreeResult, UiObserverError> {
        if spec.allowed_pids.is_empty() {
            return Err(UiObserverError::SandboxWindowNotFound(
                "allowed_pids is empty; refusing to read native UI tree".to_string(),
            ));
        }
        self.require_permission(OsPermissionKind::Accessibility)?;

        let allowed_set: HashSet<u32> = spec
            .allowed_pids
            .iter()
            .copied()
            .filter(|&pid| is_valid_pid(pid))
            .collect();
        let target_pid = if let Some(explicit) = spec.target_pid {
            if !is_valid_pid(explicit) || !allowed_set.contains(&explicit) {
                return Err(UiObserverError::SandboxWindowNotFound(format!(
                    "target_pid {explicit} is invalid or not in allowed_pids {:?}",
                    spec.allowed_pids
                )));
            }
            explicit
        } else {
            let visible = enumerate_allowed_windows_raw(&spec.allowed_pids, None)?;
            visible
                .first()
                .map(|w| w.info.owner_pid)
                .ok_or_else(|| {
                    UiObserverError::SandboxWindowNotFound(format!(
                        "no visible window found for allowed_pids {:?}",
                        spec.allowed_pids
                    ))
                })?
        };

        let windows = enumerate_allowed_windows_raw(&[target_pid], None)?;
        if windows.is_empty() {
            return Err(UiObserverError::SandboxWindowNotFound(format!(
                "no visible top-level window found for target_pid {target_pid}"
            )));
        }

        let max_depth = spec.max_depth.clamp(1, HARD_CAP_AX_MAX_DEPTH);
        let max_nodes = spec.max_nodes.clamp(1, HARD_CAP_AX_MAX_NODES);
        let deadline = Instant::now() + AX_TRAVERSE_DEADLINE;
        let first_title = windows[0].info.title.clone();
        let mut nodes = Vec::with_capacity((max_nodes as usize).min(64));
        let mut truncated = false;

        for (win_idx, win) in windows.iter().enumerate() {
            if nodes.len() >= max_nodes as usize || Instant::now() >= deadline {
                truncated = true;
                break;
            }
            let focus_hwnd = get_thread_focus_hwnd(win.thread_id);
            let (by_parent, enum_truncated) = collect_child_hierarchy(win.hwnd, &allowed_set);
            if enum_truncated {
                truncated = true;
            }
            let mut visited = HashSet::new();
            traverse_hwnd_tree(
                win.hwnd,
                win_idx.to_string(),
                0,
                max_depth,
                max_nodes,
                deadline,
                focus_hwnd,
                &allowed_set,
                &by_parent,
                &mut visited,
                &mut nodes,
                &mut truncated,
            );
        }

        Ok(AxTreeResult {
            target_pid,
            window_title: first_title,
            nodes,
            truncated,
        })
    }

    /// Performs a strictly PID-verified, HWND-scoped native action (`Press`, `SetValue`, `Click`,
    /// `PressKey`) with ZERO global `SendInput`.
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

        let allowed_set: HashSet<u32> = spec
            .allowed_pids
            .iter()
            .copied()
            .filter(|&pid| is_valid_pid(pid))
            .collect();

        let detail = match &spec.action {
            NativeUiAction::Press { ax_path } => {
                validate_ax_path(ax_path)?;
                let target_hwnd =
                    resolve_target_hwnd(spec.target_pid, &allowed_set, Some(ax_path.as_str()))?;
                verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                if unsafe { IsWindowEnabled(target_hwnd) } == 0 {
                    return Err(UiObserverError::UiActionFailed(format!(
                        "target control at '{ax_path}' is disabled"
                    )));
                }

                let class_name = read_class_name(target_hwnd);
                let style = read_window_style(target_hwnd);
                let is_clickable_button = class_name.eq_ignore_ascii_case("Button")
                    && (style & (BS_TYPEMASK as u32)) != (BS_GROUPBOX as u32);

                if is_clickable_button {
                    verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                    send_msg_bounded(target_hwnd, BM_CLICK, 0, 0, ACTION_MSG_TIMEOUT_MS)?;
                } else {
                    let mut client = RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    if unsafe { GetClientRect(target_hwnd, &mut client) } == 0 {
                        return Err(UiObserverError::UiActionFailed(format!(
                            "GetClientRect failed for control at '{ax_path}'"
                        )));
                    }
                    let cw = client.right.saturating_sub(client.left);
                    let ch = client.bottom.saturating_sub(client.top);
                    let lparam = validate_click_coordinates(cw / 2, ch / 2, cw, ch)?;
                    verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                    send_msg_bounded(
                        target_hwnd,
                        WM_LBUTTONDOWN,
                        MK_LBUTTON,
                        lparam,
                        ACTION_MSG_TIMEOUT_MS,
                    )?;
                    verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                    send_msg_bounded(
                        target_hwnd,
                        WM_LBUTTONUP,
                        0,
                        lparam,
                        ACTION_MSG_TIMEOUT_MS,
                    )?;
                }
                format!("performed native Windows press at '{ax_path}'")
            }
            NativeUiAction::SetValue { ax_path, value } => {
                validate_ax_path(ax_path)?;
                if value.len() > MAX_NATIVE_TEXT_BYTES {
                    return Err(UiObserverError::UiActionFailed(format!(
                        "set_value payload of {} bytes exceeds hard cap of {MAX_NATIVE_TEXT_BYTES} bytes",
                        value.len()
                    )));
                }
                if value.contains('\0') {
                    return Err(UiObserverError::UiActionFailed(
                        "set_value payload contains NUL byte".to_string(),
                    ));
                }

                let target_hwnd =
                    resolve_target_hwnd(spec.target_pid, &allowed_set, Some(ax_path.as_str()))?;
                verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                if unsafe { IsWindowEnabled(target_hwnd) } == 0 {
                    return Err(UiObserverError::UiActionFailed(format!(
                        "target control at '{ax_path}' is disabled"
                    )));
                }

                let class_name = read_class_name(target_hwnd);
                let style = read_window_style(target_hwnd);
                if is_hwnd_password_control(target_hwnd, &class_name, style) {
                    return Err(UiObserverError::UiActionFailed(format!(
                        "refusing to run set_value on password control at '{ax_path}'"
                    )));
                }

                let mut wide: Vec<u16> = value.encode_utf16().collect();
                wide.push(0);
                verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                send_msg_bounded(
                    target_hwnd,
                    WM_SETTEXT,
                    0,
                    wide.as_ptr() as LPARAM,
                    ACTION_MSG_TIMEOUT_MS,
                )?;
                format!("performed native Windows set_value at '{ax_path}'")
            }
            NativeUiAction::Click { ax_path, x, y } => {
                if let Some(p) = ax_path {
                    validate_ax_path(p)?;
                }
                let target_hwnd =
                    resolve_target_hwnd(spec.target_pid, &allowed_set, ax_path.as_deref())?;
                verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;

                let mut client = RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                if unsafe { GetClientRect(target_hwnd, &mut client) } == 0 {
                    return Err(UiObserverError::UiActionFailed(
                        "GetClientRect failed for click target HWND".to_string(),
                    ));
                }
                let cw = client.right.saturating_sub(client.left);
                let ch = client.bottom.saturating_sub(client.top);
                let lparam = validate_click_coordinates(*x, *y, cw, ch)?;

                verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                send_msg_bounded(
                    target_hwnd,
                    WM_LBUTTONDOWN,
                    MK_LBUTTON,
                    lparam,
                    ACTION_MSG_TIMEOUT_MS,
                )?;
                verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                send_msg_bounded(target_hwnd, WM_LBUTTONUP, 0, lparam, ACTION_MSG_TIMEOUT_MS)?;
                format!("performed native Windows window-relative click at ({x}, {y})")
            }
            NativeUiAction::PressKey { ax_path, key } => {
                if let Some(p) = ax_path {
                    validate_ax_path(p)?;
                }
                let key_spec = map_windows_key_name(key)?;
                let target_hwnd =
                    resolve_target_hwnd(spec.target_pid, &allowed_set, ax_path.as_deref())?;
                verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;

                if let Some(vk) = key_spec.vk {
                    verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                    send_msg_bounded(
                        target_hwnd,
                        WM_KEYDOWN,
                        usize::from(vk),
                        1,
                        ACTION_MSG_TIMEOUT_MS,
                    )?;
                }
                if let Some(ch) = key_spec.ch {
                    verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                    send_msg_bounded(
                        target_hwnd,
                        WM_CHAR,
                        usize::from(ch),
                        1,
                        ACTION_MSG_TIMEOUT_MS,
                    )?;
                }
                if let Some(vk) = key_spec.vk {
                    verify_hwnd_in_allowed_pids(target_hwnd, &allowed_set)?;
                    send_msg_bounded(
                        target_hwnd,
                        WM_KEYUP,
                        usize::from(vk),
                        (0xC000_0001u32) as usize as LPARAM,
                        ACTION_MSG_TIMEOUT_MS,
                    )?;
                }
                format!("performed native Windows scoped press_key '{key}'")
            }
        };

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
            detail,
            capture,
        })
    }
}
