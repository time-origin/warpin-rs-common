//! Pure Rust Chrome DevTools Protocol (CDP) headless web observer with strict loopback guard,
//! pre-flight CDP `Fetch` request/redirect blocking, proxy isolation, RAII browser cleanup,
//! bounded DOM summary, console/network diagnostics, and PNG capture.

use std::collections::HashMap;
use std::io::Cursor;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use futures::{SinkExt, StreamExt};
use image::codecs::png::{CompressionType, FilterType as PngFilterType, PngEncoder};
use image::imageops::FilterType;
use image::{DynamicImage, ImageEncoder, ImageFormat};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex as AsyncMutex;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use url::{Host, Url};

use crate::error::UiObserverError;

/// Maximum PNG screenshot payload size (2 MiB).
pub const MAX_SCREENSHOT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of interactive DOM nodes emitted in `dom_summary`.
pub const MAX_DOM_SUMMARY_NODES: usize = 120;
/// Maximum serialized byte size of `dom_summary` (16 KiB).
pub const MAX_DOM_SUMMARY_BYTES: usize = 16 * 1024;
/// Maximum console/network entries retained per probe/action.
pub const MAX_DIAGNOSTIC_EVENTS: usize = 200;

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

const PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// Screenshot resolution tier controlling maximum encoded width.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionTier {
    Low,
    #[default]
    Medium,
    High,
}

impl ResolutionTier {
    pub const fn max_width(self) -> u32 {
        match self {
            Self::Low => 800,
            Self::Medium => 1280,
            Self::High => 1920,
        }
    }
}

/// 2D bounding rectangle in pixels/points.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Browser viewport dimensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Viewport {
    pub width: u32,
    pub height: u32,
}

impl Default for Viewport {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 800,
        }
    }
}

/// Console error/warning or uncaught exception observed via CDP `Runtime`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleMessage {
    pub level: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_number: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_ms: Option<i64>,
}

/// Failed network request (`Network.loadingFailed`, HTTP status >= 400, or blocked non-loopback).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFailure {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub error_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
}

/// Interactive DOM element summary entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DomElementSummary {
    pub selector: String,
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub text: String,
    pub rect: Rect,
    pub visible: bool,
    pub disabled: bool,
}

/// Bounded summary of interactive elements and page layout checks.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DomSummary {
    pub elements: Vec<DomElementSummary>,
    pub total_interactive_found: usize,
    pub truncated: bool,
}

/// Lightweight page timing and layout measurements.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WebPageMetrics {
    pub load_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dom_content_loaded_ms: Option<f64>,
    pub scroll_width: f64,
    pub client_width: f64,
    pub scroll_height: f64,
    pub client_height: f64,
}

/// Request specification for [`WebCdpObserver::probe_web`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebProbeSpec {
    pub session_key: String,
    pub url: String,
    #[serde(default)]
    pub viewport: Viewport,
    #[serde(default = "default_wait_ms")]
    pub wait_ms: u64,
    #[serde(default = "default_true")]
    pub capture_screenshot: bool,
    #[serde(default)]
    pub full_page: bool,
    #[serde(default)]
    pub resolution: ResolutionTier,
}

fn default_wait_ms() -> u64 {
    500
}

fn default_true() -> bool {
    true
}

/// Structured result returned by [`WebCdpObserver::probe_web`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebProbeResult {
    pub title: String,
    pub final_url: String,
    pub viewport: Viewport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub console_errors: Vec<ConsoleMessage>,
    pub failed_requests: Vec<NetworkFailure>,
    pub dom_summary: DomSummary,
    pub layout_warnings: Vec<String>,
    pub metrics: WebPageMetrics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_png: Option<Vec<u8>>,
}

/// Controlled interactive action executed inside a loopback web page.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WebUiAction {
    Click {
        #[serde(default)]
        selector: Option<String>,
        #[serde(default)]
        x: Option<f64>,
        #[serde(default)]
        y: Option<f64>,
    },
    Fill {
        selector: String,
        text: String,
        #[serde(default = "default_true")]
        clear_first: bool,
    },
    PressKey {
        key: String,
    },
    Scroll {
        #[serde(default)]
        x: Option<f64>,
        #[serde(default)]
        y: Option<f64>,
        #[serde(default)]
        selector: Option<String>,
    },
    WaitForSelector {
        selector: String,
        #[serde(default = "default_selector_timeout_ms")]
        timeout_ms: u64,
    },
    Navigate {
        url: String,
    },
    EvalReadonly {
        expression: String,
    },
}

fn default_selector_timeout_ms() -> u64 {
    5_000
}

/// Request specification for [`WebCdpObserver::perform_web_action`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebActionSpec {
    pub session_key: String,
    /// Optional loopback URL to navigate to before performing the action if needed.
    #[serde(default)]
    pub url: Option<String>,
    pub action: WebUiAction,
    #[serde(default = "default_action_wait_ms")]
    pub wait_after_ms: u64,
    #[serde(default)]
    pub capture_after: bool,
    #[serde(default)]
    pub resolution: ResolutionTier,
}

fn default_action_wait_ms() -> u64 {
    250
}

/// Result returned by [`WebCdpObserver::perform_web_action`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebActionResult {
    pub ok: bool,
    pub detail: String,
    pub final_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval_result: Option<Value>,
    pub console_errors: Vec<ConsoleMessage>,
    pub failed_requests: Vec<NetworkFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_png: Option<Vec<u8>>,
}

/// Strictly validates that `raw_url` targets loopback `http://127.0.0.1[:port]/...` or
/// `http://localhost[:port]/...` with no embedded credentials.
pub fn validate_loopback_url(raw_url: &str) -> Result<Url, UiObserverError> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        UiObserverError::NonLoopbackUrlForbidden(format!("invalid URL '{trimmed}': {err}"))
    })?;

    if parsed.scheme() != "http" {
        return Err(UiObserverError::NonLoopbackUrlForbidden(format!(
            "scheme '{}' is forbidden; only loopback http://127.0.0.1:* and http://localhost:* are allowed",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(UiObserverError::NonLoopbackUrlForbidden(
            "URL must not contain embedded credentials".to_string(),
        ));
    }

    let allowed_host = match parsed.host() {
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        _ => false,
    };
    if !allowed_host {
        return Err(UiObserverError::NonLoopbackUrlForbidden(format!(
            "host '{}' is forbidden; only 127.0.0.1 or localhost is allowed",
            parsed.host_str().unwrap_or("<none>")
        )));
    }

    Ok(parsed)
}

/// Returns `true` if a CDP `Fetch.requestPaused` URL is allowed to leave the browser.
pub fn is_allowed_cdp_fetch_url(raw_url: &str) -> bool {
    raw_url == "about:blank" || validate_loopback_url(raw_url).is_ok()
}

/// Discovers a locally installed Chromium-family browser binary (respecting `WARPIN_CHROME_BIN`).
pub fn discover_browser_binary() -> Result<PathBuf, UiObserverError> {
    if let Ok(override_path) = std::env::var("WARPIN_CHROME_BIN") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Ok(p);
            }
            return Err(UiObserverError::BrowserNotFound(format!(
                "WARPIN_CHROME_BIN points to missing binary '{}'",
                p.display()
            )));
        }
    }

    let candidates = platform_browser_candidates();
    for path in &candidates {
        if path.is_file() {
            return Ok(path.clone());
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        let names: &[&str] = if cfg!(windows) {
            &["chrome.exe", "chromium.exe", "msedge.exe"]
        } else {
            &[
                "google-chrome",
                "google-chrome-stable",
                "chromium",
                "chromium-browser",
                "microsoft-edge",
            ]
        };
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }

    Err(UiObserverError::BrowserNotFound(
        "no Chrome, Chromium, or Edge binary found; install Google Chrome or set WARPIN_CHROME_BIN"
            .to_string(),
    ))
}

fn platform_browser_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        vec![
            PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            PathBuf::from("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            PathBuf::from("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
            PathBuf::from(
                "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
            ),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        vec![
            PathBuf::from("/usr/bin/google-chrome"),
            PathBuf::from("/usr/bin/google-chrome-stable"),
            PathBuf::from("/usr/bin/chromium"),
            PathBuf::from("/usr/bin/chromium-browser"),
            PathBuf::from("/usr/bin/microsoft-edge"),
        ]
    }
    #[cfg(windows)]
    {
        let mut out = Vec::new();
        for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                let root = PathBuf::from(base);
                out.push(root.join("Google\\Chrome\\Application\\chrome.exe"));
                out.push(root.join("Chromium\\Application\\chrome.exe"));
                out.push(root.join("Microsoft\\Edge\\Application\\msedge.exe"));
            }
        }
        out
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Vec::new()
    }
}

/// Parses Chrome stderr line `DevTools listening on ws://127.0.0.1:<port>/devtools/browser/...`.
pub fn parse_devtools_ws_url(line: &str) -> Option<String> {
    let marker = "DevTools listening on ";
    let idx = line.find(marker)?;
    let ws = line[idx + marker.len()..].trim();
    if ws.starts_with("ws://127.0.0.1:") || ws.starts_with("ws://localhost:") {
        Some(ws.to_string())
    } else {
        None
    }
}

/// Enforces both node-count (<= 120) and serialized byte-size (<= 16 KiB) caps on a [`DomSummary`].
pub fn enforce_dom_summary_caps(mut summary: DomSummary) -> DomSummary {
    if summary.total_interactive_found < summary.elements.len() {
        summary.total_interactive_found = summary.elements.len();
    }
    if summary.elements.len() > MAX_DOM_SUMMARY_NODES {
        summary.elements.truncate(MAX_DOM_SUMMARY_NODES);
        summary.truncated = true;
    }

    for el in &mut summary.elements {
        if el.text.len() > 200 {
            let mut end = 200;
            while end > 0 && !el.text.is_char_boundary(end) {
                end -= 1;
            }
            el.text.truncate(end);
        }
    }

    while !summary.elements.is_empty() {
        let size = serde_json::to_vec(&summary).map_or(usize::MAX, |v| v.len());
        if size <= MAX_DOM_SUMMARY_BYTES {
            break;
        }
        summary.elements.pop();
        summary.truncated = true;
    }
    summary
}

/// Resizes and re-encodes raw PNG bytes according to `tier` while strictly guaranteeing <= 2 MiB.
pub fn compress_and_bound_png(
    raw_png: &[u8],
    tier: ResolutionTier,
) -> Result<(Vec<u8>, u32, u32), UiObserverError> {
    if raw_png.len() < PNG_MAGIC.len() || &raw_png[..8] != PNG_MAGIC {
        return Err(UiObserverError::CdpProtocol(
            "screenshot payload is not a valid PNG".to_string(),
        ));
    }

    let mut img = image::load_from_memory_with_format(raw_png, ImageFormat::Png).map_err(|err| {
        UiObserverError::CdpProtocol(format!("failed to decode PNG screenshot: {err}"))
    })?;

    let target_w = tier.max_width();
    if img.width() > target_w {
        let scale = f64::from(target_w) / f64::from(img.width());
        let target_h = ((f64::from(img.height()) * scale).round() as u32).max(1);
        img = img.resize_exact(target_w, target_h, FilterType::Triangle);
    } else if raw_png.len() <= MAX_SCREENSHOT_BYTES {
        return Ok((raw_png.to_vec(), img.width(), img.height()));
    }

    let mut encoded = encode_dynamic_png(&img)?;
    while encoded.len() > MAX_SCREENSHOT_BYTES && img.width() > 320 {
        let next_w = ((f64::from(img.width()) * 0.75).round() as u32).max(320);
        let next_h = ((f64::from(img.height()) * 0.75).round() as u32).max(180);
        img = img.resize_exact(next_w, next_h, FilterType::Triangle);
        encoded = encode_dynamic_png(&img)?;
    }

    if encoded.len() > MAX_SCREENSHOT_BYTES {
        return Err(UiObserverError::CdpProtocol(format!(
            "screenshot exceeds {} byte limit even after downscaling ({} bytes)",
            MAX_SCREENSHOT_BYTES,
            encoded.len()
        )));
    }

    Ok((encoded, img.width(), img.height()))
}

fn encode_dynamic_png(img: &DynamicImage) -> Result<Vec<u8>, UiObserverError> {
    let rgba = img.to_rgba8();
    let mut out = Vec::new();
    let encoder = PngEncoder::new_with_quality(
        Cursor::new(&mut out),
        CompressionType::Fast,
        PngFilterType::Adaptive,
    );
    encoder
        .write_image(
            rgba.as_raw(),
            rgba.width(),
            rgba.height(),
            image::ExtendedColorType::Rgba8,
        )
        .map_err(|err| {
            UiObserverError::CdpProtocol(format!("failed to re-encode PNG screenshot: {err}"))
        })?;
    Ok(out)
}

#[derive(Clone, Debug)]
struct TrackedRequest {
    url: String,
    method: Option<String>,
    resource_type: Option<String>,
}

/// Stateful parser for CDP Runtime/Network/Page/Fetch events (unit-testable completely offline).
#[derive(Debug, Default)]
pub struct CdpEventCollector {
    pub console_errors: Vec<ConsoleMessage>,
    pub failed_requests: Vec<NetworkFailure>,
    pub main_document_status: Option<u16>,
    pub saw_load_event: bool,
    pub blocked_navigation_url: Option<String>,
    pending_requests: HashMap<String, TrackedRequest>,
}

impl CdpEventCollector {
    pub fn reset_for_turn(&mut self) {
        self.console_errors.clear();
        self.failed_requests.clear();
        self.main_document_status = None;
        self.saw_load_event = false;
        self.blocked_navigation_url = None;
        self.pending_requests.clear();
    }

    /// Processes a single incoming CDP JSON event payload.
    pub fn handle_cdp_event(&mut self, msg: &Value) {
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return;
        };
        let params = msg.get("params").unwrap_or(&Value::Null);

        match method {
            "Page.loadEventFired" => {
                self.saw_load_event = true;
            }
            "Runtime.consoleAPICalled" => {
                let kind = params.get("type").and_then(Value::as_str).unwrap_or("");
                if kind == "error" || kind == "warning" {
                    let text = format_console_args(params.get("args"));
                    let (url, line_number) = extract_stack_location(params.get("stackTrace"));
                    let timestamp_ms = params
                        .get("timestamp")
                        .and_then(Value::as_f64)
                        .map(|t| t as i64);
                    if self.console_errors.len() < MAX_DIAGNOSTIC_EVENTS {
                        self.console_errors.push(ConsoleMessage {
                            level: kind.to_string(),
                            text,
                            url,
                            line_number,
                            timestamp_ms,
                        });
                    }
                }
            }
            "Runtime.exceptionThrown" => {
                if let Some(details) = params.get("exceptionDetails") {
                    let base_text = details
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("Uncaught exception");
                    let desc = details
                        .pointer("/exception/description")
                        .and_then(Value::as_str)
                        .or_else(|| details.pointer("/exception/value").and_then(Value::as_str));
                    let text = match desc {
                        Some(d) if !d.is_empty() && d != base_text => format!("{base_text}: {d}"),
                        _ => base_text.to_string(),
                    };
                    let url = details
                        .get("url")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let line_number = details.get("lineNumber").and_then(Value::as_i64);
                    let timestamp_ms = params
                        .get("timestamp")
                        .and_then(Value::as_f64)
                        .map(|t| t as i64);
                    if self.console_errors.len() < MAX_DIAGNOSTIC_EVENTS {
                        self.console_errors.push(ConsoleMessage {
                            level: "exception".to_string(),
                            text,
                            url,
                            line_number,
                            timestamp_ms,
                        });
                    }
                }
            }
            "Network.requestWillBeSent" => {
                if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                    let url = params
                        .pointer("/request/url")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let method = params
                        .pointer("/request/method")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let resource_type = params
                        .get("type")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if self.pending_requests.len() > 2048 {
                        self.pending_requests.clear();
                    }
                    self.pending_requests.insert(
                        req_id.to_string(),
                        TrackedRequest {
                            url,
                            method,
                            resource_type,
                        },
                    );
                }
            }
            "Network.responseReceived" => {
                let req_id = params
                    .get("requestId")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let tracked = self.pending_requests.get(req_id).cloned();
                let resource_type = params
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| tracked.as_ref().and_then(|t| t.resource_type.clone()));
                let status = params
                    .pointer("/response/status")
                    .and_then(Value::as_u64)
                    .and_then(|s| u16::try_from(s).ok());
                let url = params
                    .pointer("/response/url")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| tracked.as_ref().map(|t| t.url.clone()))
                    .unwrap_or_default();

                if resource_type.as_deref() == Some("Document")
                    && self.main_document_status.is_none()
                    && let Some(code) = status
                {
                    self.main_document_status = Some(code);
                }

                if let Some(code) = status
                    && code >= 400
                    && self.failed_requests.len() < MAX_DIAGNOSTIC_EVENTS
                {
                    let status_text = params
                        .pointer("/response/statusText")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let error_text = if status_text.is_empty() {
                        format!("HTTP {code}")
                    } else {
                        format!("HTTP {code} {status_text}")
                    };
                    self.failed_requests.push(NetworkFailure {
                        url,
                        method: tracked.and_then(|t| t.method),
                        status: Some(code),
                        error_text,
                        resource_type,
                    });
                }
            }
            "Network.loadingFailed" => {
                let req_id = params
                    .get("requestId")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let tracked = self.pending_requests.remove(req_id);
                let error_text = params
                    .get("errorText")
                    .and_then(Value::as_str)
                    .unwrap_or("loading failed")
                    .to_string();
                let resource_type = params
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| tracked.as_ref().and_then(|t| t.resource_type.clone()));
                if self.failed_requests.len() < MAX_DIAGNOSTIC_EVENTS {
                    self.failed_requests.push(NetworkFailure {
                        url: tracked.as_ref().map(|t| t.url.clone()).unwrap_or_default(),
                        method: tracked.and_then(|t| t.method),
                        status: None,
                        error_text,
                        resource_type,
                    });
                }
            }
            _ => {}
        }
    }
}

fn format_console_args(args: Option<&Value>) -> String {
    let Some(arr) = args.and_then(Value::as_array) else {
        return String::new();
    };
    let mut parts = Vec::with_capacity(arr.len());
    for arg in arr {
        if let Some(s) = arg.get("value").and_then(Value::as_str) {
            parts.push(s.to_string());
        } else if let Some(v) = arg.get("value")
            && !v.is_null()
        {
            parts.push(v.to_string());
        } else if let Some(desc) = arg.get("description").and_then(Value::as_str) {
            parts.push(desc.to_string());
        } else if let Some(t) = arg.get("type").and_then(Value::as_str) {
            parts.push(t.to_string());
        }
    }
    parts.join(" ")
}

fn extract_stack_location(stack: Option<&Value>) -> (Option<String>, Option<i64>) {
    let Some(frame) = stack
        .and_then(|s| s.get("callFrames"))
        .and_then(Value::as_array)
        .and_then(|frames| frames.first())
    else {
        return (None, None);
    };
    let url = frame
        .get("url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let line = frame.get("lineNumber").and_then(Value::as_i64);
    (url, line)
}

type CdpWs = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// RAII process-group guard ensuring mid-launch cancellations kill all headless Chrome children
/// while post-reap `Drop` never double-signals a recycled PID.
struct BrowserProcessGuard {
    child: Child,
    pid: u32,
    pgid: u32,
    terminated: bool,
}

impl BrowserProcessGuard {
    fn new(child: Child, pid: u32) -> Self {
        Self {
            child,
            pid,
            pgid: pid,
            terminated: false,
        }
    }

    fn is_alive(&mut self) -> bool {
        if self.terminated {
            return false;
        }
        matches!(self.child.try_wait(), Ok(None))
    }

    async fn shutdown_async(&mut self) {
        if self.terminated {
            return;
        }
        kill_browser_group_sync(self.pid, self.pgid);
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        self.terminated = true;
    }
}

impl Drop for BrowserProcessGuard {
    fn drop(&mut self) {
        if !self.terminated {
            kill_browser_group_sync(self.pid, self.pgid);
            let _ = self.child.start_kill();
            self.terminated = true;
        }
    }
}

struct BrowserSession {
    proc_guard: BrowserProcessGuard,
    _user_data_dir: TempDir,
    ws: CdpWs,
    page_session_id: String,
    next_cmd_id: u64,
    collector: CdpEventCollector,
    current_url: String,
    broken: bool,
}

impl BrowserSession {
    async fn launch(browser_bin: &Path) -> Result<Self, UiObserverError> {
        let user_data_dir = tempfile::Builder::new()
            .prefix("warpin-cdp-")
            .tempdir()
            .map_err(|err| {
                UiObserverError::CdpProtocol(format!(
                    "failed to create isolated browser profile dir: {err}"
                ))
            })?;

        let mut cmd = Command::new(browser_bin);
        // Strip host proxy env variables so Chrome cannot bypass loopback restrictions via a proxy.
        for var in PROXY_ENV_VARS {
            cmd.env_remove(var);
        }

        cmd.arg(format!("--user-data-dir={}", user_data_dir.path().display()))
            .arg("--headless=new")
            .arg("--remote-debugging-port=0")
            .arg("--disable-gpu")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-background-networking")
            .arg("--disable-sync")
            .arg("--disable-extensions")
            .arg("--mute-audio")
            .arg("--no-proxy-server")
            .arg("--proxy-bypass-list=*")
            .arg("--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1")
            .arg("--window-size=1280,800")
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(false);

        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd.spawn().map_err(|err| {
            UiObserverError::BrowserNotFound(format!(
                "failed to launch headless browser '{}': {err}",
                browser_bin.display()
            ))
        })?;
        let pid = child.id().ok_or_else(|| {
            UiObserverError::CdpProtocol("headless browser exited before PID was read".to_string())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            kill_browser_group_sync(pid, pid);
            UiObserverError::CdpProtocol("failed to capture browser stderr".to_string())
        })?;

        // Immediately wrap in RAII guard so any error OR async task cancellation kills `-pgid`.
        let proc_guard = BrowserProcessGuard::new(child, pid);

        let ws_url = read_devtools_ws_url(stderr, Duration::from_secs(15)).await?;

        let (ws, _) = connect_async(&ws_url).await.map_err(|err| {
            UiObserverError::CdpProtocol(format!("CDP WebSocket connect to '{ws_url}' failed: {err}"))
        })?;

        let mut session = Self {
            proc_guard,
            _user_data_dir: user_data_dir,
            ws,
            page_session_id: String::new(),
            next_cmd_id: 1,
            collector: CdpEventCollector::default(),
            current_url: "about:blank".to_string(),
            broken: false,
        };

        let created = session
            .send_raw_command(
                None,
                "Target.createTarget",
                json!({ "url": "about:blank" }),
                Duration::from_secs(10),
            )
            .await?;
        let target_id = created
            .get("targetId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                UiObserverError::CdpProtocol("Target.createTarget missing targetId".to_string())
            })?
            .to_string();

        let attached = session
            .send_raw_command(
                None,
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
                Duration::from_secs(10),
            )
            .await?;
        let page_session_id = attached
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                UiObserverError::CdpProtocol(
                    "Target.attachToTarget missing sessionId".to_string(),
                )
            })?
            .to_string();
        session.page_session_id = page_session_id;

        session
            .send_page_command("Page.enable", json!({}), Duration::from_secs(5))
            .await?;
        session
            .send_page_command("Runtime.enable", json!({}), Duration::from_secs(5))
            .await?;
        session
            .send_page_command("Network.enable", json!({}), Duration::from_secs(5))
            .await?;
        session
            .send_page_command("DOM.enable", json!({}), Duration::from_secs(5))
            .await?;
        // Pre-flight request & redirect gate: intercept every outbound request before it leaves Chrome.
        session
            .send_page_command(
                "Fetch.enable",
                json!({
                    "patterns": [{ "urlPattern": "*", "requestStage": "Request" }]
                }),
                Duration::from_secs(5),
            )
            .await?;

        Ok(session)
    }

    async fn send_page_command(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, UiObserverError> {
        let sid = self.page_session_id.clone();
        self.send_raw_command(Some(&sid), method, params, timeout)
            .await
    }

    async fn handle_incoming_event(&mut self, parsed: &Value) -> Result<(), UiObserverError> {
        if parsed.get("method").and_then(Value::as_str) == Some("Fetch.requestPaused") {
            let params = parsed.get("params").unwrap_or(&Value::Null);
            if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                let url = params
                    .pointer("/request/url")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let method = params
                    .pointer("/request/method")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let resource_type = params
                    .get("resourceType")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let sid = parsed
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .unwrap_or(&self.page_session_id)
                    .to_string();

                let ack_id = self.next_cmd_id;
                self.next_cmd_id = self.next_cmd_id.saturating_add(1);

                let reply = if is_allowed_cdp_fetch_url(url) {
                    json!({
                        "id": ack_id,
                        "sessionId": sid,
                        "method": "Fetch.continueRequest",
                        "params": { "requestId": req_id },
                    })
                } else {
                    if matches!(resource_type.as_deref(), Some("Document"))
                        && self.collector.blocked_navigation_url.is_none()
                    {
                        self.collector.blocked_navigation_url = Some(url.to_string());
                    }
                    if self.collector.failed_requests.len() < MAX_DIAGNOSTIC_EVENTS {
                        self.collector.failed_requests.push(NetworkFailure {
                            url: url.to_string(),
                            method,
                            status: None,
                            error_text: "blocked non-loopback request by loopback policy"
                                .to_string(),
                            resource_type,
                        });
                    }
                    json!({
                        "id": ack_id,
                        "sessionId": sid,
                        "method": "Fetch.failRequest",
                        "params": {
                            "requestId": req_id,
                            "errorReason": "BlockedByClient",
                        },
                    })
                };

                if let Ok(text) = serde_json::to_string(&reply) {
                    let _ = self.ws.send(Message::Text(text.into())).await;
                }
            }
            return Ok(());
        }

        self.collector.handle_cdp_event(parsed);
        Ok(())
    }

    async fn send_raw_command(
        &mut self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, UiObserverError> {
        let id = self.next_cmd_id;
        self.next_cmd_id = self.next_cmd_id.saturating_add(1);

        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            payload["sessionId"] = Value::String(sid.to_string());
        }

        let text = serde_json::to_string(&payload).map_err(|err| {
            UiObserverError::CdpProtocol(format!("failed to serialize CDP request: {err}"))
        })?;
        self.ws
            .send(Message::Text(text.into()))
            .await
            .map_err(|err| {
                UiObserverError::CdpProtocol(format!("CDP WebSocket send '{method}' failed: {err}"))
            })?;

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(UiObserverError::CdpProtocol(format!(
                    "CDP command '{method}' timed out after {}ms",
                    timeout.as_millis()
                )));
            }

            let next_msg = tokio::time::timeout(remaining, self.ws.next())
                .await
                .map_err(|_| {
                    UiObserverError::CdpProtocol(format!(
                        "CDP command '{method}' timed out waiting for response"
                    ))
                })?;

            match next_msg {
                Some(Ok(Message::Text(txt))) => {
                    let parsed: Value = serde_json::from_str(txt.as_str()).map_err(|err| {
                        UiObserverError::CdpProtocol(format!("invalid CDP JSON frame: {err}"))
                    })?;
                    if parsed.get("id").and_then(Value::as_u64) == Some(id) {
                        if let Some(err_obj) = parsed.get("error") {
                            let msg = err_obj
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown CDP error");
                            return Err(UiObserverError::CdpProtocol(format!(
                                "CDP '{method}' error: {msg}"
                            )));
                        }
                        return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
                    }
                    self.handle_incoming_event(&parsed).await?;
                }
                Some(Ok(Message::Ping(data))) => {
                    let _ = self.ws.send(Message::Pong(data)).await;
                }
                Some(Ok(Message::Pong(_)))
                | Some(Ok(Message::Frame(_)))
                | Some(Ok(Message::Binary(_))) => {}
                Some(Ok(Message::Close(_))) | None => {
                    self.broken = true;
                    return Err(UiObserverError::CdpProtocol(
                        "CDP WebSocket connection closed unexpectedly".to_string(),
                    ));
                }
                Some(Err(err)) => {
                    self.broken = true;
                    return Err(UiObserverError::CdpProtocol(format!(
                        "CDP WebSocket read error: {err}"
                    )));
                }
            }
        }
    }

    async fn drain_events(&mut self, duration: Duration, stop_on_load: bool) {
        let deadline = Instant::now() + duration;
        loop {
            if stop_on_load
                && (self.collector.saw_load_event
                    || self.collector.blocked_navigation_url.is_some())
            {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.ws.next()).await {
                Ok(Some(Ok(Message::Text(txt)))) => {
                    if let Ok(parsed) = serde_json::from_str::<Value>(txt.as_str()) {
                        let _ = self.handle_incoming_event(&parsed).await;
                    }
                }
                Ok(Some(Ok(Message::Ping(data)))) => {
                    let _ = self.ws.send(Message::Pong(data)).await;
                }
                Ok(Some(Ok(_))) => {}
                _ => break,
            }
        }
    }

    async fn reset_to_about_blank(&mut self) {
        self.current_url = "about:blank".to_string();
        let _ = self
            .send_page_command(
                "Page.navigate",
                json!({ "url": "about:blank" }),
                Duration::from_secs(3),
            )
            .await;
    }

    async fn capture_png(
        &mut self,
        full_page: bool,
        resolution: ResolutionTier,
    ) -> Result<Vec<u8>, UiObserverError> {
        let result = self
            .send_page_command(
                "Page.captureScreenshot",
                json!({
                    "format": "png",
                    "captureBeyondViewport": full_page,
                }),
                Duration::from_secs(15),
            )
            .await?;
        let b64 = result
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                UiObserverError::CdpProtocol(
                    "Page.captureScreenshot missing base64 data".to_string(),
                )
            })?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|err| {
                UiObserverError::CdpProtocol(format!("invalid screenshot base64: {err}"))
            })?;
        let (bounded, _, _) = compress_and_bound_png(&raw, resolution)?;
        Ok(bounded)
    }

    async fn eval_value_opts(
        &mut self,
        expression: &str,
        throw_on_side_effect: bool,
    ) -> Result<Value, UiObserverError> {
        let mut params = json!({
            "expression": expression,
            "returnByValue": true,
            "awaitPromise": !throw_on_side_effect,
        });
        if throw_on_side_effect {
            params["throwOnSideEffect"] = Value::Bool(true);
        }
        let res = self
            .send_page_command("Runtime.evaluate", params, Duration::from_secs(10))
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            let text = exc
                .pointer("/exception/description")
                .and_then(Value::as_str)
                .or_else(|| exc.get("text").and_then(Value::as_str))
                .unwrap_or("JavaScript evaluation threw an exception");
            return Err(UiObserverError::UiActionFailed(text.to_string()));
        }
        Ok(res
            .pointer("/result/value")
            .cloned()
            .unwrap_or(Value::Null))
    }

    async fn eval_value(&mut self, expression: &str) -> Result<Value, UiObserverError> {
        self.eval_value_opts(expression, false).await
    }

    async fn navigate_loopback(&mut self, url: &str) -> Result<(), UiObserverError> {
        let validated = validate_loopback_url(url)?;
        self.collector.saw_load_event = false;
        self.collector.blocked_navigation_url = None;
        let nav = self
            .send_page_command(
                "Page.navigate",
                json!({ "url": validated.as_str() }),
                Duration::from_secs(15),
            )
            .await?;
        if let Some(blocked) = self.collector.blocked_navigation_url.take() {
            self.reset_to_about_blank().await;
            return Err(UiObserverError::NonLoopbackUrlForbidden(format!(
                "blocked non-loopback navigation/redirect to '{blocked}'"
            )));
        }
        if let Some(err_text) = nav.get("errorText").and_then(Value::as_str)
            && !err_text.is_empty()
        {
            if err_text.contains("ERR_BLOCKED_BY_CLIENT") {
                self.reset_to_about_blank().await;
                return Err(UiObserverError::NonLoopbackUrlForbidden(format!(
                    "navigation blocked by loopback policy: {err_text}"
                )));
            }
            return Err(UiObserverError::CdpProtocol(format!(
                "Page.navigate failed: {err_text}"
            )));
        }
        self.drain_events(Duration::from_secs(10), true).await;
        if let Some(blocked) = self.collector.blocked_navigation_url.take() {
            self.reset_to_about_blank().await;
            return Err(UiObserverError::NonLoopbackUrlForbidden(format!(
                "blocked non-loopback navigation/redirect to '{blocked}'"
            )));
        }
        self.current_url = validated.to_string();
        Ok(())
    }

    async fn shutdown(mut self) {
        self.proc_guard.shutdown_async().await;
    }
}

async fn read_devtools_ws_url(
    stderr: tokio::process::ChildStderr,
    timeout: Duration,
) -> Result<String, UiObserverError> {
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let deadline = Instant::now() + timeout;
    let mut captured_tail = String::new();

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(UiObserverError::CdpProtocol(format!(
                "timed out waiting for browser DevTools WebSocket URL; stderr: {captured_tail}"
            )));
        }
        line.clear();
        match tokio::time::timeout(remaining, reader.read_line(&mut line)).await {
            Ok(Ok(0)) => {
                return Err(UiObserverError::CdpProtocol(format!(
                    "browser exited before publishing DevTools URL; stderr: {captured_tail}"
                )));
            }
            Ok(Ok(_)) => {
                if let Some(ws) = parse_devtools_ws_url(&line) {
                    tokio::spawn(async move {
                        let mut sink = String::new();
                        while let Ok(n) = reader.read_line(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                            sink.clear();
                        }
                    });
                    return Ok(ws);
                }
                if captured_tail.len() < 1024 {
                    captured_tail.push_str(&line);
                }
            }
            Ok(Err(err)) => {
                return Err(UiObserverError::CdpProtocol(format!(
                    "error reading browser stderr: {err}"
                )));
            }
            Err(_) => {
                return Err(UiObserverError::CdpProtocol(format!(
                    "timed out waiting for browser DevTools WebSocket URL; stderr: {captured_tail}"
                )));
            }
        }
    }
}

#[cfg(unix)]
fn kill_browser_group_sync(pid: u32, pgid: u32) {
    if let Ok(pgid_t) = libc::pid_t::try_from(pgid)
        && pgid_t > 1
    {
        // SAFETY: `pgid_t > 1`, so `-pgid_t` signals only our isolated headless browser process group.
        unsafe {
            let _ = libc::kill(-pgid_t, libc::SIGKILL);
        }
    }
    if let Ok(pid_t) = libc::pid_t::try_from(pid)
        && pid_t > 1
    {
        // SAFETY: `pid_t > 1` is the headless browser process we spawned.
        unsafe {
            let _ = libc::kill(pid_t, libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
fn kill_browser_group_sync(_pid: u32, _pgid: u32) {}

struct WebCdpObserverInner {
    sessions: AsyncMutex<HashMap<String, Arc<AsyncMutex<BrowserSession>>>>,
    active_pgids: StdMutex<HashMap<String, (u32, u32)>>,
}

impl Drop for WebCdpObserverInner {
    fn drop(&mut self) {
        if let Ok(map) = self.active_pgids.lock() {
            for &(pid, pgid) in map.values() {
                kill_browser_group_sync(pid, pgid);
            }
        }
    }
}

/// Pure Rust CDP headless browser manager and web observer.
///
/// Reuses isolated headless browser profiles per `session_key` and kills all browser process
/// groups automatically on [`Self::stop_session`] or when the last clone is dropped.
#[derive(Clone)]
pub struct WebCdpObserver {
    inner: Arc<WebCdpObserverInner>,
}

impl Default for WebCdpObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl WebCdpObserver {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(WebCdpObserverInner {
                sessions: AsyncMutex::new(HashMap::new()),
                active_pgids: StdMutex::new(HashMap::new()),
            }),
        }
    }

    async fn get_or_launch_session(
        &self,
        session_key: &str,
    ) -> Result<Arc<AsyncMutex<BrowserSession>>, UiObserverError> {
        if session_key.trim().is_empty() {
            return Err(UiObserverError::UiActionFailed(
                "session_key must not be empty".to_string(),
            ));
        }

        let mut map = self.inner.sessions.lock().await;
        if let Some(existing) = map.get(session_key) {
            let alive = {
                let mut guard = existing.lock().await;
                !guard.broken && guard.proc_guard.is_alive()
            };
            if alive {
                return Ok(Arc::clone(existing));
            }
            if let Some(stale) = map.remove(session_key) {
                if let Ok(mut pgids) = self.inner.active_pgids.lock() {
                    pgids.remove(session_key);
                }
                if let Ok(mutex) = Arc::try_unwrap(stale) {
                    mutex.into_inner().shutdown().await;
                }
            }
        }

        let bin = discover_browser_binary()?;
        let session = BrowserSession::launch(&bin).await?;
        if let Ok(mut pgids) = self.inner.active_pgids.lock() {
            pgids.insert(
                session_key.to_string(),
                (session.proc_guard.pid, session.proc_guard.pgid),
            );
        }
        let arc = Arc::new(AsyncMutex::new(session));
        map.insert(session_key.to_string(), Arc::clone(&arc));
        Ok(arc)
    }

    /// Stops and cleans up the isolated headless browser process group for `session_key`.
    pub async fn stop_session(&self, session_key: &str) -> bool {
        let removed = {
            let mut map = self.inner.sessions.lock().await;
            map.remove(session_key)
        };
        if let Ok(mut pgids) = self.inner.active_pgids.lock() {
            pgids.remove(session_key);
        }
        if let Some(arc) = removed {
            match Arc::try_unwrap(arc) {
                Ok(mutex) => {
                    mutex.into_inner().shutdown().await;
                }
                Err(still_shared) => {
                    let mut guard = still_shared.lock().await;
                    guard.proc_guard.shutdown_async().await;
                }
            }
            true
        } else {
            false
        }
    }

    /// Stops every active headless browser session.
    pub async fn stop_all(&self) {
        let keys: Vec<String> = {
            let map = self.inner.sessions.lock().await;
            map.keys().cloned().collect()
        };
        for key in keys {
            self.stop_session(&key).await;
        }
    }

    /// Navigates to a strictly loopback URL and collects DOM summary, console/network failures,
    /// layout warnings, metrics, and an optional compressed PNG screenshot (<= 2 MiB).
    pub async fn probe_web(&self, spec: WebProbeSpec) -> Result<WebProbeResult, UiObserverError> {
        let validated_url = validate_loopback_url(&spec.url)?;
        let viewport = Viewport {
            width: spec.viewport.width.clamp(240, 3840),
            height: spec.viewport.height.clamp(240, 2160),
        };
        let wait_ms = spec.wait_ms.min(30_000);

        let session_arc = self.get_or_launch_session(&spec.session_key).await?;
        let mut session = session_arc.lock().await;
        let started = Instant::now();

        session.collector.reset_for_turn();

        session
            .send_page_command(
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": viewport.width,
                    "height": viewport.height,
                    "deviceScaleFactor": 1,
                    "mobile": false,
                }),
                Duration::from_secs(5),
            )
            .await?;

        session.navigate_loopback(validated_url.as_str()).await?;
        if wait_ms > 0 {
            session
                .drain_events(Duration::from_millis(wait_ms), false)
                .await;
        }
        if let Some(blocked) = session.collector.blocked_navigation_url.take() {
            session.reset_to_about_blank().await;
            return Err(UiObserverError::NonLoopbackUrlForbidden(format!(
                "blocked non-loopback navigation/redirect to '{blocked}'"
            )));
        }

        let snapshot = session.eval_value(DOM_SUMMARY_JS).await?;
        let final_url = snapshot
            .get("finalUrl")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                UiObserverError::CdpProtocol("DOM snapshot missing finalUrl".to_string())
            })?
            .to_string();

        // Defense-in-depth: reset parked page to about:blank before returning error on forbidden final_url.
        if let Err(err) = validate_loopback_url(&final_url) {
            session.reset_to_about_blank().await;
            return Err(err);
        }
        session.current_url = final_url.clone();

        let title = snapshot
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let raw_dom: DomSummary = snapshot
            .get("domSummary")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let dom_summary = enforce_dom_summary_caps(raw_dom);

        let layout_warnings: Vec<String> = snapshot
            .get("layoutWarnings")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();

        let mut metrics: WebPageMetrics = snapshot
            .get("metrics")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        metrics.load_ms = started.elapsed().as_millis() as u64;

        let screenshot_png = if spec.capture_screenshot {
            Some(session.capture_png(spec.full_page, spec.resolution).await?)
        } else {
            None
        };

        Ok(WebProbeResult {
            title,
            final_url,
            viewport,
            http_status: session.collector.main_document_status,
            console_errors: session.collector.console_errors.clone(),
            failed_requests: session.collector.failed_requests.clone(),
            dom_summary,
            layout_warnings,
            metrics,
            screenshot_png,
        })
    }

    /// Executes a controlled UI action on the session's loopback page and returns delta diagnostics.
    pub async fn perform_web_action(
        &self,
        spec: WebActionSpec,
    ) -> Result<WebActionResult, UiObserverError> {
        if let Some(ref url) = spec.url {
            validate_loopback_url(url)?;
        }
        if let WebUiAction::Navigate { ref url } = spec.action {
            validate_loopback_url(url)?;
        }

        let session_arc = self.get_or_launch_session(&spec.session_key).await?;
        let mut session = session_arc.lock().await;

        if let Some(ref url) = spec.url
            && session.current_url != *url
        {
            session.navigate_loopback(url).await?;
        }

        session.collector.reset_for_turn();
        let mut eval_result: Option<Value> = None;
        let detail: String;

        match spec.action {
            WebUiAction::Click { selector, x, y } => {
                let (cx, cy) = if let Some(sel) = selector {
                    let sel_json = serde_json::to_string(&sel).unwrap_or_else(|_| "\"\"".into());
                    let expr = format!(
                        r#"(() => {{
                            const el = document.querySelector({sel_json});
                            if (!el) return {{ found: false }};
                            el.scrollIntoView({{ behavior: 'instant', block: 'center', inline: 'center' }});
                            const r = el.getBoundingClientRect();
                            return {{ found: true, x: r.left + r.width / 2, y: r.top + r.height / 2, w: r.width, h: r.height }};
                        }})()"#
                    );
                    let loc = session.eval_value(&expr).await?;
                    if !loc.get("found").and_then(Value::as_bool).unwrap_or(false) {
                        return Err(UiObserverError::UiActionFailed(format!(
                            "click selector '{sel}' not found"
                        )));
                    }
                    let px = loc.get("x").and_then(Value::as_f64).unwrap_or(0.0);
                    let py = loc.get("y").and_then(Value::as_f64).unwrap_or(0.0);
                    detail = format!("clicked selector '{sel}' at ({px:.1}, {py:.1})");
                    (px, py)
                } else if let (Some(px), Some(py)) = (x, y) {
                    if !px.is_finite() || !py.is_finite() {
                        return Err(UiObserverError::UiActionFailed(
                            "Click coordinates must be finite numbers".to_string(),
                        ));
                    }
                    detail = format!("clicked coordinates ({px:.1}, {py:.1})");
                    (px, py)
                } else {
                    return Err(UiObserverError::UiActionFailed(
                        "Click action requires either 'selector' or both 'x' and 'y'".to_string(),
                    ));
                };

                for (evt, clicks) in [
                    ("mouseMoved", 0),
                    ("mousePressed", 1),
                    ("mouseReleased", 1),
                ] {
                    session
                        .send_page_command(
                            "Input.dispatchMouseEvent",
                            json!({
                                "type": evt,
                                "x": cx,
                                "y": cy,
                                "button": if evt == "mouseMoved" { "none" } else { "left" },
                                "clickCount": clicks,
                            }),
                            Duration::from_secs(5),
                        )
                        .await?;
                }
            }
            WebUiAction::Fill {
                selector,
                text,
                clear_first,
            } => {
                let sel_json = serde_json::to_string(&selector).unwrap_or_else(|_| "\"\"".into());
                let txt_json = serde_json::to_string(&text).unwrap_or_else(|_| "\"\"".into());
                let expr = format!(
                    r#"(() => {{
                        const el = document.querySelector({sel_json});
                        if (!el) return {{ ok: false, reason: 'selector not found' }};
                        el.focus();
                        const nextVal = {clear_first} ? {txt_json} : ((el.value || '') + {txt_json});
                        const proto = el.tagName === 'TEXTAREA'
                            ? window.HTMLTextAreaElement.prototype
                            : window.HTMLInputElement.prototype;
                        const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                        if (setter) {{ setter.call(el, nextVal); }} else {{ el.value = nextVal; }}
                        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                        el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                        return {{ ok: true }};
                    }})()"#
                );
                let res = session.eval_value(&expr).await?;
                if !res.get("ok").and_then(Value::as_bool).unwrap_or(false) {
                    return Err(UiObserverError::UiActionFailed(format!(
                        "fill failed for selector '{selector}'"
                    )));
                }
                detail = format!("filled selector '{selector}'");
            }
            WebUiAction::PressKey { key } => {
                let (code, vk, text) = map_cdp_key(&key);
                let mut down = json!({
                    "type": "keyDown",
                    "key": key,
                    "code": code,
                    "windowsVirtualKeyCode": vk,
                });
                if let Some(t) = text {
                    down["text"] = Value::String(t);
                }
                session
                    .send_page_command("Input.dispatchKeyEvent", down, Duration::from_secs(5))
                    .await?;
                session
                    .send_page_command(
                        "Input.dispatchKeyEvent",
                        json!({
                            "type": "keyUp",
                            "key": key,
                            "code": code,
                            "windowsVirtualKeyCode": vk,
                        }),
                        Duration::from_secs(5),
                    )
                    .await?;
                detail = format!("pressed key '{key}'");
            }
            WebUiAction::Scroll { x, y, selector } => {
                if let Some(sel) = selector {
                    let sel_json = serde_json::to_string(&sel).unwrap_or_else(|_| "\"\"".into());
                    let expr = format!(
                        r#"(() => {{
                            const el = document.querySelector({sel_json});
                            if (!el) return false;
                            el.scrollIntoView({{ behavior: 'instant', block: 'center' }});
                            return true;
                        }})()"#
                    );
                    let ok = session.eval_value(&expr).await?.as_bool().unwrap_or(false);
                    if !ok {
                        return Err(UiObserverError::UiActionFailed(format!(
                            "scroll selector '{sel}' not found"
                        )));
                    }
                    detail = format!("scrolled selector '{sel}' into view");
                } else {
                    let tx = x.unwrap_or(0.0);
                    let ty = y.unwrap_or(0.0);
                    if !tx.is_finite() || !ty.is_finite() {
                        return Err(UiObserverError::UiActionFailed(
                            "Scroll coordinates must be finite numbers".to_string(),
                        ));
                    }
                    let expr = format!("window.scrollTo({tx}, {ty}); true");
                    session.eval_value(&expr).await?;
                    detail = format!("scrolled window to ({tx}, {ty})");
                }
            }
            WebUiAction::WaitForSelector {
                selector,
                timeout_ms,
            } => {
                let sel_json = serde_json::to_string(&selector).unwrap_or_else(|_| "\"\"".into());
                let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(50, 30_000));
                let expr = format!("document.querySelector({sel_json}) !== null");
                let mut found = false;
                while Instant::now() < deadline {
                    if session.eval_value(&expr).await?.as_bool().unwrap_or(false) {
                        found = true;
                        break;
                    }
                    session.drain_events(Duration::from_millis(50), false).await;
                }
                if !found {
                    return Err(UiObserverError::UiActionFailed(format!(
                        "timed out waiting for selector '{selector}'"
                    )));
                }
                detail = format!("selector '{selector}' became present");
            }
            WebUiAction::Navigate { url } => {
                session.navigate_loopback(&url).await?;
                detail = format!("navigated to '{url}'");
            }
            WebUiAction::EvalReadonly { expression } => {
                if session.current_url != "about:blank" {
                    validate_loopback_url(&session.current_url)?;
                }
                let val = session.eval_value_opts(&expression, true).await?;
                let bytes = serde_json::to_vec(&val).unwrap_or_default();
                eval_result = if bytes.len() > 32 * 1024 {
                    Some(json!({ "truncated": true, "byteLength": bytes.len() }))
                } else {
                    Some(val)
                };
                detail = "evaluated readonly expression".to_string();
            }
        }

        let wait_after = spec.wait_after_ms.min(10_000);
        if wait_after > 0 {
            session
                .drain_events(Duration::from_millis(wait_after), false)
                .await;
        }

        if let Some(blocked) = session.collector.blocked_navigation_url.take() {
            session.reset_to_about_blank().await;
            return Err(UiObserverError::NonLoopbackUrlForbidden(format!(
                "action triggered forbidden non-loopback navigation to '{blocked}'"
            )));
        }

        let final_url = session
            .eval_value("window.location.href")
            .await?
            .as_str()
            .ok_or_else(|| {
                UiObserverError::CdpProtocol(
                    "failed to read string window.location.href after action".to_string(),
                )
            })?
            .to_string();
        if final_url != "about:blank"
            && let Err(err) = validate_loopback_url(&final_url)
        {
            session.reset_to_about_blank().await;
            return Err(err);
        }
        session.current_url = final_url.clone();

        let screenshot_png = if spec.capture_after {
            Some(session.capture_png(false, spec.resolution).await?)
        } else {
            None
        };

        Ok(WebActionResult {
            ok: true,
            detail,
            final_url,
            eval_result,
            console_errors: session.collector.console_errors.clone(),
            failed_requests: session.collector.failed_requests.clone(),
            screenshot_png,
        })
    }
}

fn map_cdp_key(key: &str) -> (String, u32, Option<String>) {
    match key {
        "Enter" => ("Enter".into(), 13, Some("\r".into())),
        "Escape" => ("Escape".into(), 27, None),
        "Tab" => ("Tab".into(), 9, None),
        "Backspace" => ("Backspace".into(), 8, None),
        "Space" | " " => ("Space".into(), 32, Some(" ".into())),
        "ArrowUp" => ("ArrowUp".into(), 38, None),
        "ArrowDown" => ("ArrowDown".into(), 40, None),
        "ArrowLeft" => ("ArrowLeft".into(), 37, None),
        "ArrowRight" => ("ArrowRight".into(), 39, None),
        other => {
            let text = if other.chars().count() == 1 {
                Some(other.to_string())
            } else {
                None
            };
            (other.to_string(), 0, text)
        }
    }
}

const DOM_SUMMARY_JS: &str = r#"(() => {
  const MAX_NODES = 120;
  const selectorFor = (el) => {
    if (el.id && document.querySelectorAll('#' + CSS.escape(el.id)).length === 1) {
      return '#' + CSS.escape(el.id);
    }
    const name = el.getAttribute('name');
    const tag = el.tagName.toLowerCase();
    if (name && document.querySelectorAll(tag + '[name="' + name.replace(/"/g, '\\"') + '"]').length === 1) {
      return tag + '[name="' + name.replace(/"/g, '\\"') + '"]';
    }
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && parts.length < 4) {
      let part = cur.tagName.toLowerCase();
      if (cur.id) {
        parts.unshift('#' + CSS.escape(cur.id));
        break;
      }
      const parent = cur.parentElement;
      if (parent) {
        const siblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
        if (siblings.length > 1) {
          part += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
        }
      }
      parts.unshift(part);
      cur = parent;
    }
    return parts.join(' > ');
  };

  const query = 'button, a[href], input, select, textarea, [role="button"], [role="link"], [role="tab"], [role="checkbox"], [role="menuitem"], [contenteditable="true"]';
  const all = Array.from(document.querySelectorAll(query));
  const elements = [];
  let visibleCount = 0;

  for (const el of all) {
    const style = window.getComputedStyle(el);
    const r = el.getBoundingClientRect();
    const visible = style.display !== 'none' && style.visibility !== 'hidden' && parseFloat(style.opacity || '1') > 0 && r.width > 0 && r.height > 0;
    if (!visible) continue;
    visibleCount += 1;
    if (elements.length >= MAX_NODES) continue;
    const isPassword = el.tagName === 'INPUT' && String(el.type || '').toLowerCase() === 'password';
    const rawValue = isPassword ? '' : (el.value || '');
    const rawText = (el.innerText || el.getAttribute('aria-label') || el.getAttribute('placeholder') || rawValue).trim().replace(/\s+/g, ' ');
    elements.push({
      selector: selectorFor(el),
      tag: el.tagName.toLowerCase(),
      role: el.getAttribute('role') || null,
      text: rawText.slice(0, 160),
      rect: { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) },
      visible: true,
      disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
    });
  }

  const de = document.documentElement;
  const scrollWidth = de ? de.scrollWidth : 0;
  const clientWidth = de ? de.clientWidth : 0;
  const scrollHeight = de ? de.scrollHeight : 0;
  const clientHeight = de ? de.clientHeight : 0;
  const layoutWarnings = [];
  if (scrollWidth > clientWidth + 1) {
    layoutWarnings.push('horizontal_overflow: scrollWidth=' + scrollWidth + ' > clientWidth=' + clientWidth);
  }

  let dcl = null;
  try {
    const nav = performance.getEntriesByType('navigation')[0];
    if (nav && typeof nav.domContentLoadedEventEnd === 'number') {
      dcl = nav.domContentLoadedEventEnd;
    }
  } catch (_) {}

  return {
    title: document.title || '',
    finalUrl: window.location.href || '',
    domSummary: {
      elements,
      total_interactive_found: visibleCount,
      truncated: visibleCount > elements.length,
    },
    layoutWarnings,
    metrics: {
      load_ms: 0,
      dom_content_loaded_ms: dcl,
      scroll_width: scrollWidth,
      client_width: clientWidth,
      scroll_height: scrollHeight,
      client_height: clientHeight,
    },
  };
})()"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_url_guard_strictly_rejects_external_private_and_non_http_urls() {
        assert!(validate_loopback_url("http://127.0.0.1:3000/").is_ok());
        assert!(validate_loopback_url("http://127.0.0.1:5173/app?tab=1#top").is_ok());
        assert!(validate_loopback_url("http://localhost:8080/dashboard").is_ok());
        assert!(validate_loopback_url("http://LOCALHOST:4173/").is_ok());

        for bad in [
            "https://example.com",
            "http://example.com",
            "http://10.0.0.1:3000/",
            "http://172.16.0.5:8080/",
            "http://192.168.1.10/",
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.2:3000/",
            "http://0.0.0.0:3000/",
            "http://localhost.evil.com/",
            "https://127.0.0.1:3000/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "http://user:pass@127.0.0.1:3000/",
            "http://admin@localhost:8080/",
            "",
        ] {
            let err = validate_loopback_url(bad).unwrap_err();
            assert_eq!(
                err.code(),
                crate::error::ERR_NON_LOOPBACK_URL_FORBIDDEN,
                "expected rejection for '{bad}'"
            );
            assert!(!is_allowed_cdp_fetch_url(bad));
        }

        assert!(is_allowed_cdp_fetch_url("about:blank"));
        assert!(is_allowed_cdp_fetch_url("http://127.0.0.1:5173/app.js"));
    }

    #[test]
    fn cdp_event_collector_parses_console_exceptions_and_network_failures() {
        let mut collector = CdpEventCollector::default();

        collector.handle_cdp_event(&json!({
            "method": "Runtime.consoleAPICalled",
            "params": {
                "type": "log",
                "args": [{"type": "string", "value": "ignored info"}]
            }
        }));
        collector.handle_cdp_event(&json!({
            "method": "Runtime.consoleAPICalled",
            "params": {
                "type": "error",
                "args": [{"type": "string", "value": "Submit failed"}, {"type": "number", "value": 500}],
                "stackTrace": { "callFrames": [{ "url": "http://127.0.0.1:3000/app.js", "lineNumber": 42 }] },
                "timestamp": 1700000000000.0
            }
        }));
        collector.handle_cdp_event(&json!({
            "method": "Runtime.exceptionThrown",
            "params": {
                "timestamp": 1700000000001.0,
                "exceptionDetails": {
                    "text": "Uncaught",
                    "url": "http://127.0.0.1:3000/app.js",
                    "lineNumber": 99,
                    "exception": { "description": "TypeError: Cannot read properties of undefined" }
                }
            }
        }));
        collector.handle_cdp_event(&json!({
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": "req-doc",
                "type": "Document",
                "request": { "url": "http://127.0.0.1:3000/", "method": "GET" }
            }
        }));
        collector.handle_cdp_event(&json!({
            "method": "Network.responseReceived",
            "params": {
                "requestId": "req-doc",
                "type": "Document",
                "response": { "url": "http://127.0.0.1:3000/", "status": 200, "statusText": "OK" }
            }
        }));
        collector.handle_cdp_event(&json!({
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": "req-api",
                "type": "Fetch",
                "request": { "url": "http://127.0.0.1:3000/api/items", "method": "POST" }
            }
        }));
        collector.handle_cdp_event(&json!({
            "method": "Network.responseReceived",
            "params": {
                "requestId": "req-api",
                "type": "Fetch",
                "response": { "url": "http://127.0.0.1:3000/api/items", "status": 500, "statusText": "Internal Server Error" }
            }
        }));
        collector.handle_cdp_event(&json!({
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": "req-dead",
                "type": "XHR",
                "request": { "url": "http://127.0.0.1:39999/down", "method": "GET" }
            }
        }));
        collector.handle_cdp_event(&json!({
            "method": "Network.loadingFailed",
            "params": {
                "requestId": "req-dead",
                "type": "XHR",
                "errorText": "net::ERR_CONNECTION_REFUSED"
            }
        }));

        assert_eq!(collector.main_document_status, Some(200));
        assert_eq!(collector.console_errors.len(), 2);
        assert_eq!(collector.console_errors[0].level, "error");
        assert!(collector.console_errors[0].text.contains("Submit failed"));
        assert_eq!(collector.console_errors[1].level, "exception");
        assert!(collector.console_errors[1].text.contains("TypeError"));

        assert_eq!(collector.failed_requests.len(), 2);
        assert_eq!(collector.failed_requests[0].status, Some(500));
        assert_eq!(collector.failed_requests[0].method.as_deref(), Some("POST"));
        assert_eq!(collector.failed_requests[1].status, None);
        assert_eq!(
            collector.failed_requests[1].error_text,
            "net::ERR_CONNECTION_REFUSED"
        );
    }

    #[test]
    fn dom_summary_caps_enforce_node_and_byte_limits() {
        let elements: Vec<DomElementSummary> = (0..250)
            .map(|i| DomElementSummary {
                selector: format!("#btn-{i}"),
                tag: "button".into(),
                role: Some("button".into()),
                text: format!("Interactive Action Button Number {i} with descriptive text"),
                rect: Rect {
                    x: 10.0,
                    y: (i as f64) * 20.0,
                    width: 120.0,
                    height: 36.0,
                },
                visible: true,
                disabled: false,
            })
            .collect();

        let capped = enforce_dom_summary_caps(DomSummary {
            elements,
            total_interactive_found: 250,
            truncated: false,
        });
        assert!(capped.truncated);
        assert!(capped.elements.len() <= MAX_DOM_SUMMARY_NODES);
        assert!(serde_json::to_vec(&capped).unwrap().len() <= MAX_DOM_SUMMARY_BYTES);
    }

    #[test]
    fn parse_devtools_ws_url_extracts_loopback_endpoint() {
        let line = "\nDevTools listening on ws://127.0.0.1:54321/devtools/browser/abc-123\n";
        assert_eq!(
            parse_devtools_ws_url(line).as_deref(),
            Some("ws://127.0.0.1:54321/devtools/browser/abc-123")
        );
        assert_eq!(
            parse_devtools_ws_url("DevTools listening on ws://10.0.0.1:9222/devtools/browser/x"),
            None
        );
    }
}
