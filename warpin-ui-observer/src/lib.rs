//! Pure Rust loopback-guarded CDP web observer and PID-bound macOS native window/Accessibility
//! observer for the Warpin Harness SDK.

pub mod error;
pub mod web_cdp;

#[cfg(target_os = "macos")]
pub mod native_macos;
#[cfg(not(target_os = "macos"))]
pub mod native_stub;

pub use error::{
    ERR_BROWSER_NOT_FOUND, ERR_CDP_PROTOCOL, ERR_NON_LOOPBACK_URL_FORBIDDEN,
    ERR_OS_PERMISSION_REQUIRED, ERR_PLATFORM_NOT_SUPPORTED, ERR_SANDBOX_WINDOW_NOT_FOUND,
    ERR_UI_ACTION_FAILED, UiObserverError,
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
pub use native_macos::{
    AxNode, AxTreeResult, AxTreeSpec, DEFAULT_AX_MAX_DEPTH, DEFAULT_AX_MAX_NODES,
    HARD_CAP_AX_MAX_DEPTH, HARD_CAP_AX_MAX_NODES, NativeActionResult, NativeActionSpec,
    NativeUiAction, NativeUiObserver, NativeWindowInfo, REDACTED_VALUE, WindowCaptureResult,
    WindowCaptureSpec, filter_allowed_windows, redact_sensitive_ax_node, validate_ax_path,
};

#[cfg(not(target_os = "macos"))]
pub use native_stub::{
    AxNode, AxTreeResult, AxTreeSpec, DEFAULT_AX_MAX_DEPTH, DEFAULT_AX_MAX_NODES,
    HARD_CAP_AX_MAX_DEPTH, HARD_CAP_AX_MAX_NODES, NativeActionResult, NativeActionSpec,
    NativeUiAction, NativeUiObserver, NativeWindowInfo, REDACTED_VALUE, WindowCaptureResult,
    WindowCaptureSpec, redact_sensitive_ax_node, validate_ax_path,
};
