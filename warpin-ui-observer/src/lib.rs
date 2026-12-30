//! Pure Rust loopback-guarded CDP web observer and PID-bound macOS/Windows native window,
//! Accessibility/control tree, and scoped UI action observer for the Warpin Harness SDK.

pub mod error;
pub mod native;
pub mod web_cdp;

#[cfg(target_os = "macos")]
pub mod native_macos;
#[cfg(target_os = "windows")]
pub mod native_windows;
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub mod native_stub;

pub use error::{
    ERR_BROWSER_NOT_FOUND, ERR_CDP_PROTOCOL, ERR_NON_LOOPBACK_URL_FORBIDDEN,
    ERR_OS_PERMISSION_REQUIRED, ERR_PLATFORM_NOT_SUPPORTED, ERR_SANDBOX_WINDOW_NOT_FOUND,
    ERR_UI_ACTION_FAILED, UiObserverError,
};
pub use native::{
    AxNode, AxTreeResult, AxTreeSpec, DEFAULT_AX_MAX_DEPTH, DEFAULT_AX_MAX_NODES,
    HARD_CAP_AX_MAX_DEPTH, HARD_CAP_AX_MAX_NODES, MAX_AX_STRING_CHARS, MAX_CAPTURE_DIMENSION,
    MAX_CAPTURE_PIXELS, MAX_NATIVE_TEXT_BYTES, NativeActionResult, NativeActionSpec,
    NativeUiAction, NativeWindowInfo, REDACTED_VALUE, WindowCaptureResult, WindowCaptureSpec,
    compute_sha256_hex, filter_allowed_windows, is_valid_pid, parse_ax_path_indices,
    redact_sensitive_ax_node, validate_ax_path,
};
pub use web_cdp::{
    CdpEventCollector, ConsoleMessage, DomElementSummary, DomSummary, MAX_DIAGNOSTIC_EVENTS,
    MAX_DOM_SUMMARY_BYTES, MAX_DOM_SUMMARY_NODES, MAX_SCREENSHOT_BYTES, NetworkFailure, Rect,
    ResolutionTier, Viewport, WebActionResult, WebActionSpec, WebCdpObserver, WebPageMetrics,
    WebProbeResult, WebProbeSpec, WebUiAction, compress_and_bound_png, discover_browser_binary,
    enforce_dom_summary_caps, is_allowed_cdp_fetch_url, parse_devtools_ws_url,
    validate_loopback_url,
};

#[cfg(target_os = "macos")]
pub use native_macos::NativeUiObserver;

#[cfg(target_os = "windows")]
pub use native_windows::NativeUiObserver;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub use native_stub::NativeUiObserver;
