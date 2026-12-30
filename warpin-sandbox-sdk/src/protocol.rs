//! Frozen v1 wire protocol types for communicating with `warpin-sandbox serve`.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Single-line JSON readiness handshake emitted on stdout by `warpin-sandbox serve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonHandshake {
    #[serde(alias = "protocol_version")]
    pub protocol_version: String,
    pub url: String,
    pub token: String,
    pub pid: u32,
    #[serde(default, alias = "app_version")]
    pub app_version: String,
    #[serde(default, alias = "window_available")]
    pub window_available: bool,
}

/// Response payload for `GET /v1/health`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxHealth {
    pub status: String,
    #[serde(alias = "protocol_version")]
    pub protocol_version: String,
    #[serde(default, alias = "app_version")]
    pub app_version: String,
    #[serde(default, alias = "window_open")]
    pub window_open: bool,
    #[serde(
        default,
        alias = "window_pid",
        skip_serializing_if = "Option::is_none"
    )]
    pub window_pid: Option<u32>,
    #[serde(
        default,
        alias = "active_process_count",
        skip_serializing_if = "Option::is_none"
    )]
    pub active_process_count: Option<usize>,
}

/// Process isolation level forwarded to `warpin-sandbox serve`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationMode {
    #[default]
    #[serde(alias = "best_effort", alias = "none")]
    StandardProcessGroup,
    #[serde(alias = "strict", alias = "strict_seatbelt")]
    StrictSeatbeltMacOs,
}

/// Lifecycle state of a managed sandbox process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Starting,
    Running,
    Stopping,
    Exited,
    Stopped,
    TimedOut,
    Failed,
}

/// Log stream origin for process output entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
}

/// Filter for reading process logs or matching `log_regex` readiness probes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStreamFilter {
    #[default]
    #[serde(alias = "both")]
    All,
    Stdout,
    Stderr,
}

impl LogStreamFilter {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// Request payload for `POST /v1/sessions/{sid}/processes`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessStartRequest {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(
        default,
        alias = "worktree_rel_path",
        skip_serializing_if = "Option::is_none"
    )]
    pub worktree_rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, alias = "allocate_port")]
    pub allocate_port: bool,
    #[serde(
        default,
        alias = "isolation_mode",
        skip_serializing_if = "Option::is_none"
    )]
    pub isolation_mode: Option<IsolationMode>,
    #[serde(
        default,
        alias = "isolated_home",
        skip_serializing_if = "Option::is_none"
    )]
    pub isolated_home: Option<bool>,
    #[serde(
        default,
        alias = "max_lifetime_secs",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_lifetime_secs: Option<u64>,
}

/// Response payload for `POST /v1/sessions/{sid}/processes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessStartResult {
    #[serde(alias = "process_id")]
    pub process_id: String,
    #[serde(
        default,
        alias = "session_id",
        alias = "sessionKey",
        alias = "session_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_id: Option<String>,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgid: Option<u32>,
    #[serde(
        default,
        alias = "allocated_port",
        skip_serializing_if = "Option::is_none"
    )]
    pub allocated_port: Option<u16>,
    #[serde(default, alias = "started_at_ms")]
    pub started_at_ms: i64,
    pub state: ProcessState,
    #[serde(
        default,
        alias = "isolation_mode",
        skip_serializing_if = "Option::is_none"
    )]
    pub isolation_mode: Option<IsolationMode>,
}

/// Process summary item returned inside `GET /v1/sessions/{sid}/processes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSummary {
    #[serde(alias = "process_id")]
    pub process_id: String,
    #[serde(
        default,
        alias = "session_id",
        alias = "sessionKey",
        alias = "session_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_id: Option<String>,
    #[serde(alias = "program")]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(
        default,
        alias = "workdir",
        skip_serializing_if = "Option::is_none"
    )]
    pub cwd: Option<String>,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgid: Option<u32>,
    #[serde(
        default,
        alias = "allocated_port",
        skip_serializing_if = "Option::is_none"
    )]
    pub allocated_port: Option<u16>,
    #[serde(default, alias = "started_at_ms")]
    pub started_at_ms: i64,
    #[serde(
        default,
        alias = "ended_at_ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub ended_at_ms: Option<i64>,
    #[serde(default, alias = "uptime_ms")]
    pub uptime_ms: u64,
    pub state: ProcessState,
    #[serde(
        default,
        alias = "exit_code",
        skip_serializing_if = "Option::is_none"
    )]
    pub exit_code: Option<i32>,
    #[serde(
        default,
        alias = "isolation_mode",
        skip_serializing_if = "Option::is_none"
    )]
    pub isolation_mode: Option<IsolationMode>,
}

/// Response payload for `GET /v1/sessions/{sid}/processes`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessListResult {
    #[serde(default)]
    pub processes: Vec<ProcessSummary>,
}

/// Readiness probe kind supported by `POST /v1/sessions/{sid}/processes/{pid}/wait-ready`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadyProbeKind {
    #[serde(alias = "http_get")]
    Http,
    #[serde(alias = "tcp_connect")]
    Tcp,
    LogRegex,
    ExitZero,
}

/// Request payload for `POST /v1/sessions/{sid}/processes/{pid}/wait-ready`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessWaitReadyRequest {
    #[serde(alias = "probeKind", alias = "probe_kind", alias = "type")]
    pub kind: ReadyProbeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(
        default,
        alias = "expected_status_ranges",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_status_ranges: Option<Vec<(u16, u16)>>,
    #[serde(
        default,
        alias = "expected_status_min",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_status_min: Option<u16>,
    #[serde(
        default,
        alias = "expected_status_max",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_status_max: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<LogStreamFilter>,
    #[serde(
        default,
        alias = "timeout_ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout_ms: Option<u64>,
}

impl ProcessWaitReadyRequest {
    /// Creates an HTTP readiness probe targeting a loopback URL.
    pub fn http(url: impl Into<String>, timeout_ms: Option<u64>) -> Self {
        Self {
            kind: ReadyProbeKind::Http,
            url: Some(url.into()),
            expected_status_ranges: None,
            expected_status_min: None,
            expected_status_max: None,
            host: None,
            port: None,
            pattern: None,
            stream: None,
            timeout_ms,
        }
    }

    /// Creates a TCP readiness probe targeting a loopback host and port.
    pub fn tcp(host: impl Into<String>, port: u16, timeout_ms: Option<u64>) -> Self {
        Self {
            kind: ReadyProbeKind::Tcp,
            url: None,
            expected_status_ranges: None,
            expected_status_min: None,
            expected_status_max: None,
            host: Some(host.into()),
            port: Some(port),
            pattern: None,
            stream: None,
            timeout_ms,
        }
    }

    /// Creates a log regex readiness probe.
    pub fn log_regex(
        pattern: impl Into<String>,
        stream: Option<LogStreamFilter>,
        timeout_ms: Option<u64>,
    ) -> Self {
        Self {
            kind: ReadyProbeKind::LogRegex,
            url: None,
            expected_status_ranges: None,
            expected_status_min: None,
            expected_status_max: None,
            host: None,
            port: None,
            pattern: Some(pattern.into()),
            stream,
            timeout_ms,
        }
    }

    /// Creates an exit-zero readiness probe.
    pub fn exit_zero(timeout_ms: Option<u64>) -> Self {
        Self {
            kind: ReadyProbeKind::ExitZero,
            url: None,
            expected_status_ranges: None,
            expected_status_min: None,
            expected_status_max: None,
            host: None,
            port: None,
            pattern: None,
            stream: None,
            timeout_ms,
        }
    }
}

/// Response payload for `POST /v1/sessions/{sid}/processes/{pid}/wait-ready`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessWaitReadyResult {
    pub ready: bool,
    #[serde(default, alias = "elapsed_ms", alias = "durationMs")]
    pub elapsed_ms: u64,
    #[serde(
        default,
        alias = "http_status",
        skip_serializing_if = "Option::is_none"
    )]
    pub http_status: Option<u16>,
    #[serde(
        default,
        alias = "matched_line",
        skip_serializing_if = "Option::is_none"
    )]
    pub matched_line: Option<String>,
    #[serde(
        default,
        alias = "exit_code",
        skip_serializing_if = "Option::is_none"
    )]
    pub exit_code: Option<i32>,
    #[serde(
        default,
        alias = "tail_logs",
        deserialize_with = "deserialize_null_default"
    )]
    pub tail_logs: String,
}

/// Query parameters for `GET /v1/sessions/{sid}/processes/{pid}/logs`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessLogsQuery {
    pub cursor: Option<u64>,
    pub max_bytes: Option<usize>,
    pub stream: Option<LogStreamFilter>,
}

/// Single captured log entry from a sandboxed process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub seq: u64,
    pub stream: LogStream,
    #[serde(alias = "timestamp_ms")]
    pub timestamp_ms: i64,
    pub text: String,
}

/// Response payload for `GET /v1/sessions/{sid}/processes/{pid}/logs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessLogSlice {
    #[serde(alias = "process_id")]
    pub process_id: String,
    #[serde(default)]
    pub entries: Vec<LogEntry>,
    #[serde(default, alias = "next_cursor")]
    pub next_cursor: u64,
    #[serde(default, alias = "earliest_cursor")]
    pub earliest_cursor: u64,
    #[serde(default, alias = "dropped_bytes")]
    pub dropped_bytes: u64,
    #[serde(default)]
    pub truncated: bool,
    pub state: ProcessState,
    #[serde(
        default,
        alias = "exit_code",
        skip_serializing_if = "Option::is_none"
    )]
    pub exit_code: Option<i32>,
    #[serde(default, alias = "uptime_ms")]
    pub uptime_ms: u64,
}

/// Request payload for `POST /v1/sessions/{sid}/processes/{pid}/stop`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessStopRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force: Option<bool>,
    #[serde(default, alias = "grace_ms", skip_serializing_if = "Option::is_none")]
    pub grace_ms: Option<u64>,
}

/// Response payload for `POST /v1/sessions/{sid}/processes/{pid}/stop`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessStopResult {
    #[serde(
        default,
        alias = "process_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub process_id: Option<String>,
    pub stopped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<ProcessState>,
    #[serde(
        default,
        alias = "exit_code",
        skip_serializing_if = "Option::is_none"
    )]
    pub exit_code: Option<i32>,
    #[serde(default, alias = "killed_pids_count")]
    pub killed_pids_count: usize,
    #[serde(default, alias = "forced_sigkill")]
    pub forced_sigkill: bool,
    #[serde(default, alias = "duration_ms")]
    pub duration_ms: u64,
}

/// Browser viewport size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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

/// Screenshot resolution tier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionTier {
    Low,
    #[default]
    Medium,
    High,
}

/// 2D bounding rectangle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Console error/warning observed in a web page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleMessage {
    #[serde(default)]
    pub level: String,
    #[serde(
        default,
        alias = "message",
        deserialize_with = "deserialize_null_default"
    )]
    pub text: String,
    #[serde(
        default,
        alias = "source",
        skip_serializing_if = "Option::is_none"
    )]
    pub url: Option<String>,
    #[serde(
        default,
        alias = "line_number",
        alias = "line",
        skip_serializing_if = "Option::is_none"
    )]
    pub line_number: Option<i64>,
    #[serde(
        default,
        alias = "timestamp_ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub timestamp_ms: Option<i64>,
}

/// Failed network request observed in a web page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkFailure {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(
        default,
        alias = "error_text",
        deserialize_with = "deserialize_null_default"
    )]
    pub error_text: String,
    #[serde(
        default,
        alias = "resource_type",
        skip_serializing_if = "Option::is_none"
    )]
    pub resource_type: Option<String>,
}

/// Interactive DOM element summary entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomElementSummary {
    pub selector: String,
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub text: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub rect: Rect,
    #[serde(default)]
    pub visible: bool,
    #[serde(default)]
    pub disabled: bool,
}

/// Bounded summary of interactive DOM elements.
///
/// Accepts both `{ "elements": [...] }` objects and direct `[...]` element arrays emitted by
/// `warpin-sandbox serve`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomSummary {
    #[serde(default)]
    pub elements: Vec<DomElementSummary>,
    #[serde(default)]
    pub total_interactive_found: usize,
    #[serde(default)]
    pub truncated: bool,
}

impl<'de> Deserialize<'de> for DomSummary {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct DomSummaryObj {
            #[serde(default)]
            elements: Vec<DomElementSummary>,
            #[serde(default, alias = "total_interactive_found")]
            total_interactive_found: Option<usize>,
            #[serde(default)]
            truncated: bool,
        }

        let value = Value::deserialize(deserializer)?;
        match value {
            Value::Array(_) => {
                let elements = serde_json::from_value::<Vec<DomElementSummary>>(value)
                    .map_err(serde::de::Error::custom)?;
                let total = elements.len();
                Ok(Self {
                    elements,
                    total_interactive_found: total,
                    truncated: false,
                })
            }
            Value::Object(_) => {
                let obj =
                    serde_json::from_value::<DomSummaryObj>(value).map_err(serde::de::Error::custom)?;
                let total = obj.total_interactive_found.unwrap_or(obj.elements.len());
                Ok(Self {
                    elements: obj.elements,
                    total_interactive_found: total,
                    truncated: obj.truncated,
                })
            }
            Value::Null => Ok(Self::default()),
            other => Err(serde::de::Error::custom(format!(
                "expected DomSummary object or element array, got {other}"
            ))),
        }
    }
}

/// Lightweight page timing and layout measurements.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebPageMetrics {
    #[serde(default, alias = "load_ms")]
    pub load_ms: u64,
    #[serde(
        default,
        alias = "dom_content_loaded_ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub dom_content_loaded_ms: Option<f64>,
    #[serde(default, alias = "scroll_width")]
    pub scroll_width: f64,
    #[serde(default, alias = "client_width")]
    pub client_width: f64,
    #[serde(default, alias = "scroll_height")]
    pub scroll_height: f64,
    #[serde(default, alias = "client_height")]
    pub client_height: f64,
}

/// Request payload for `POST /v1/sessions/{sid}/ui/web-probe`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiWebProbeRequest {
    pub url: String,
    #[serde(
        default,
        alias = "process_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub process_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<Viewport>,
    #[serde(
        default,
        alias = "viewport_width",
        skip_serializing_if = "Option::is_none"
    )]
    pub viewport_width: Option<u32>,
    #[serde(
        default,
        alias = "viewport_height",
        skip_serializing_if = "Option::is_none"
    )]
    pub viewport_height: Option<u32>,
    #[serde(default, alias = "wait_ms", skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    #[serde(
        default,
        alias = "capture_screenshot",
        skip_serializing_if = "Option::is_none"
    )]
    pub capture_screenshot: Option<bool>,
    #[serde(default, alias = "full_page", skip_serializing_if = "Option::is_none")]
    pub full_page: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<ResolutionTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl UiWebProbeRequest {
    /// Returns a normalized copy with `viewport_width`/`viewport_height` populated from `viewport`
    /// so both flat (`viewportWidth`/`viewportHeight`) and nested (`viewport`) daemons see them.
    pub fn normalized_for_wire(&self) -> Self {
        let mut copy = self.clone();
        if let Some(vp) = copy.viewport {
            copy.viewport_width.get_or_insert(vp.width);
            copy.viewport_height.get_or_insert(vp.height);
        }
        copy
    }
}

/// Response payload for `POST /v1/sessions/{sid}/ui/web-probe`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiWebProbeResult {
    #[serde(
        default,
        alias = "snapshot_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default, alias = "final_url")]
    pub final_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<Viewport>,
    #[serde(
        default,
        alias = "http_status",
        skip_serializing_if = "Option::is_none"
    )]
    pub http_status: Option<u16>,
    #[serde(default, alias = "console_errors")]
    pub console_errors: Vec<ConsoleMessage>,
    #[serde(default, alias = "failed_requests")]
    pub failed_requests: Vec<NetworkFailure>,
    #[serde(
        default,
        alias = "dom_summary",
        skip_serializing_if = "Option::is_none"
    )]
    pub dom_summary: Option<DomSummary>,
    #[serde(default, alias = "layout_warnings")]
    pub layout_warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<WebPageMetrics>,
    #[serde(
        default,
        alias = "screenshot_png_base64",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_png_base64: Option<String>,
    #[serde(
        default,
        alias = "screenshot_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_sha256: Option<String>,
    #[serde(
        default,
        alias = "screenshot_width",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_width: Option<u32>,
    #[serde(
        default,
        alias = "screenshot_height",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_height: Option<u32>,
}

/// Request payload for `POST /v1/sessions/{sid}/ui/window-capture`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiWindowCaptureRequest {
    #[serde(alias = "process_id")]
    pub process_id: String,
    #[serde(
        default,
        alias = "window_title_contains",
        skip_serializing_if = "Option::is_none"
    )]
    pub window_title_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<ResolutionTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Response payload for `POST /v1/sessions/{sid}/ui/window-capture`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiWindowCaptureResult {
    #[serde(
        default,
        alias = "snapshot_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub snapshot_id: Option<String>,
    #[serde(alias = "window_id")]
    pub window_id: u32,
    #[serde(alias = "owner_pid")]
    pub owner_pid: u32,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub bounds: Rect,
    #[serde(
        default,
        alias = "image_width",
        alias = "screenshotWidth",
        alias = "screenshot_width"
    )]
    pub image_width: u32,
    #[serde(
        default,
        alias = "image_height",
        alias = "screenshotHeight",
        alias = "screenshot_height"
    )]
    pub image_height: u32,
    #[serde(
        default,
        alias = "screenshot_png_base64",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_png_base64: Option<String>,
    #[serde(
        default,
        alias = "screenshot_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_sha256: Option<String>,
}

/// Single node in an OS Accessibility (`AXUIElement`) tree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AxNode {
    #[serde(alias = "ax_path")]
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

/// Request payload for `POST /v1/sessions/{sid}/ui/ax-tree`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiAxTreeRequest {
    #[serde(alias = "process_id")]
    pub process_id: String,
    #[serde(
        default,
        alias = "target_pid",
        skip_serializing_if = "Option::is_none"
    )]
    pub target_pid: Option<u32>,
    #[serde(
        default,
        alias = "max_depth",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_depth: Option<u32>,
    #[serde(
        default,
        alias = "max_nodes",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_nodes: Option<u32>,
}

/// Response payload for `POST /v1/sessions/{sid}/ui/ax-tree`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiAxTreeResult {
    #[serde(alias = "target_pid")]
    pub target_pid: u32,
    #[serde(default, alias = "window_title")]
    pub window_title: String,
    #[serde(default)]
    pub nodes: Vec<AxNode>,
    #[serde(default)]
    pub truncated: bool,
}

/// Target surface for `POST /v1/sessions/{sid}/ui/action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiActionTarget {
    Web,
    #[serde(alias = "native")]
    NativeWindow,
}

/// Controlled web or native UI interaction dispatched through `/v1/sessions/{sid}/ui/action`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UiAction {
    Click {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        x: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        y: Option<f64>,
    },
    Fill {
        selector: String,
        text: String,
        #[serde(
            default,
            rename = "clearFirst",
            alias = "clear_first",
            skip_serializing_if = "Option::is_none"
        )]
        clear_first: Option<bool>,
    },
    PressKey {
        key: String,
    },
    Scroll {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        x: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        y: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<String>,
    },
    WaitForSelector {
        selector: String,
        #[serde(
            default,
            rename = "timeoutMs",
            alias = "timeout_ms",
            skip_serializing_if = "Option::is_none"
        )]
        timeout_ms: Option<u64>,
    },
    Navigate {
        url: String,
    },
    EvalReadonly {
        expression: String,
    },
    #[serde(alias = "press")]
    AxPress {
        #[serde(rename = "axPath", alias = "ax_path")]
        ax_path: String,
    },
    #[serde(alias = "set_value")]
    AxSetValue {
        #[serde(rename = "axPath", alias = "ax_path")]
        ax_path: String,
        value: String,
    },
}

/// Request payload for `POST /v1/sessions/{sid}/ui/action`.
///
/// Serializes to the flat camelCase wire format expected by `warpin-sandbox serve`
/// (`{ target, action: "click"|..., selector?, axPath?, text?, key?, x?, y?, ... }`), while
/// deserializing both flat and nested formats cleanly.
#[derive(Clone, Debug, PartialEq)]
pub struct UiActionRequest {
    pub target: UiActionTarget,
    pub process_id: Option<String>,
    pub url: Option<String>,
    pub target_pid: Option<u32>,
    pub action: UiAction,
    pub wait_after_ms: Option<u64>,
    pub capture_after: Option<bool>,
    pub resolution: Option<ResolutionTier>,
    pub label: Option<String>,
}

impl Serialize for UiActionRequest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = Map::new();
        map.insert(
            "target".to_string(),
            serde_json::to_value(self.target).map_err(serde::ser::Error::custom)?,
        );
        if let Some(pid) = &self.process_id {
            map.insert("processId".to_string(), Value::String(pid.clone()));
        }
        if let Some(url) = &self.url {
            map.insert("url".to_string(), Value::String(url.clone()));
        }
        if let Some(tpid) = self.target_pid {
            map.insert("targetPid".to_string(), Value::from(tpid));
        }
        if let Some(cap) = self.capture_after {
            map.insert("captureAfter".to_string(), Value::Bool(cap));
        }
        if let Some(res) = self.resolution {
            map.insert(
                "resolution".to_string(),
                serde_json::to_value(res).map_err(serde::ser::Error::custom)?,
            );
        }
        if let Some(label) = &self.label {
            map.insert("label".to_string(), Value::String(label.clone()));
        }

        let mut timeout_ms = self.wait_after_ms;
        match &self.action {
            UiAction::Click { selector, x, y } => {
                map.insert("action".to_string(), Value::String("click".to_string()));
                if let Some(s) = selector {
                    map.insert("selector".to_string(), Value::String(s.clone()));
                }
                if let Some(v) = x {
                    map.insert("x".to_string(), Value::from(*v));
                }
                if let Some(v) = y {
                    map.insert("y".to_string(), Value::from(*v));
                }
            }
            UiAction::Fill {
                selector,
                text,
                clear_first,
            } => {
                map.insert("action".to_string(), Value::String("fill".to_string()));
                map.insert("selector".to_string(), Value::String(selector.clone()));
                map.insert("text".to_string(), Value::String(text.clone()));
                if let Some(cf) = clear_first {
                    map.insert("clearFirst".to_string(), Value::Bool(*cf));
                }
            }
            UiAction::PressKey { key } => {
                map.insert("action".to_string(), Value::String("press_key".to_string()));
                map.insert("key".to_string(), Value::String(key.clone()));
            }
            UiAction::Scroll { x, y, selector } => {
                map.insert("action".to_string(), Value::String("scroll".to_string()));
                if let Some(s) = selector {
                    map.insert("selector".to_string(), Value::String(s.clone()));
                }
                if let Some(v) = x {
                    map.insert("x".to_string(), Value::from(*v));
                }
                if let Some(v) = y {
                    map.insert("y".to_string(), Value::from(*v));
                }
            }
            UiAction::WaitForSelector {
                selector,
                timeout_ms: wait_timeout,
            } => {
                map.insert(
                    "action".to_string(),
                    Value::String("wait_for_selector".to_string()),
                );
                map.insert("selector".to_string(), Value::String(selector.clone()));
                if wait_timeout.is_some() {
                    timeout_ms = *wait_timeout;
                }
            }
            UiAction::Navigate { url } => {
                map.insert("action".to_string(), Value::String("navigate".to_string()));
                map.insert("url".to_string(), Value::String(url.clone()));
            }
            UiAction::EvalReadonly { expression } => {
                map.insert(
                    "action".to_string(),
                    Value::String("eval_readonly".to_string()),
                );
                map.insert("text".to_string(), Value::String(expression.clone()));
                map.insert("expression".to_string(), Value::String(expression.clone()));
            }
            UiAction::AxPress { ax_path } => {
                map.insert("action".to_string(), Value::String("ax_press".to_string()));
                map.insert("axPath".to_string(), Value::String(ax_path.clone()));
            }
            UiAction::AxSetValue { ax_path, value } => {
                map.insert(
                    "action".to_string(),
                    Value::String("ax_set_value".to_string()),
                );
                map.insert("axPath".to_string(), Value::String(ax_path.clone()));
                map.insert("text".to_string(), Value::String(value.clone()));
                map.insert("value".to_string(), Value::String(value.clone()));
            }
        }
        if let Some(ms) = timeout_ms {
            map.insert("timeoutMs".to_string(), Value::from(ms));
        }
        if let Some(ms) = self.wait_after_ms {
            map.insert("waitAfterMs".to_string(), Value::from(ms));
        }

        Value::Object(map).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for UiActionRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Value::deserialize(deserializer)?;
        let obj = raw
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("UiActionRequest must be a JSON object"))?;

        let target: UiActionTarget = obj
            .get("target")
            .ok_or_else(|| serde::de::Error::missing_field("target"))
            .and_then(|v| serde_json::from_value(v.clone()).map_err(serde::de::Error::custom))?;

        let process_id = obj
            .get("processId")
            .or_else(|| obj.get("process_id"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let url = obj.get("url").and_then(Value::as_str).map(ToOwned::to_owned);
        let target_pid = obj
            .get("targetPid")
            .or_else(|| obj.get("target_pid"))
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let wait_after_ms = obj
            .get("waitAfterMs")
            .or_else(|| obj.get("wait_after_ms"))
            .or_else(|| obj.get("timeoutMs"))
            .or_else(|| obj.get("timeout_ms"))
            .and_then(Value::as_u64);
        let capture_after = obj
            .get("captureAfter")
            .or_else(|| obj.get("capture_after"))
            .and_then(Value::as_bool);
        let resolution = obj
            .get("resolution")
            .and_then(|v| serde_json::from_value::<ResolutionTier>(v.clone()).ok());
        let label = obj
            .get("label")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let action_val = obj
            .get("action")
            .ok_or_else(|| serde::de::Error::missing_field("action"))?;

        let action = if action_val.is_object() {
            serde_json::from_value::<UiAction>(action_val.clone())
                .map_err(serde::de::Error::custom)?
        } else if let Some(kind) = action_val.as_str() {
            let selector = obj
                .get("selector")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let ax_path = obj
                .get("axPath")
                .or_else(|| obj.get("ax_path"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let text = obj
                .get("text")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let key = obj.get("key").and_then(Value::as_str).map(ToOwned::to_owned);
            let x = obj.get("x").and_then(Value::as_f64);
            let y = obj.get("y").and_then(Value::as_f64);
            let clear_first = obj
                .get("clearFirst")
                .or_else(|| obj.get("clear_first"))
                .and_then(Value::as_bool);
            let timeout_ms = obj
                .get("timeoutMs")
                .or_else(|| obj.get("timeout_ms"))
                .and_then(Value::as_u64);

            match kind {
                "click" => UiAction::Click { selector, x, y },
                "fill" => UiAction::Fill {
                    selector: selector.unwrap_or_default(),
                    text: text.unwrap_or_default(),
                    clear_first,
                },
                "press_key" => UiAction::PressKey {
                    key: key.unwrap_or_default(),
                },
                "scroll" => UiAction::Scroll { x, y, selector },
                "wait_for_selector" => UiAction::WaitForSelector {
                    selector: selector.unwrap_or_default(),
                    timeout_ms,
                },
                "navigate" => UiAction::Navigate {
                    url: url.clone().unwrap_or_default(),
                },
                "eval_readonly" => UiAction::EvalReadonly {
                    expression: obj
                        .get("expression")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                        .or(text)
                        .unwrap_or_default(),
                },
                "ax_press" | "press" => UiAction::AxPress {
                    ax_path: ax_path.unwrap_or_default(),
                },
                "ax_set_value" | "set_value" => UiAction::AxSetValue {
                    ax_path: ax_path.unwrap_or_default(),
                    value: obj
                        .get("value")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                        .or(text)
                        .unwrap_or_default(),
                },
                other => {
                    return Err(serde::de::Error::custom(format!(
                        "unknown ui action kind '{other}'"
                    )));
                }
            }
        } else {
            return Err(serde::de::Error::custom(
                "UiActionRequest.action must be a string or object",
            ));
        };

        Ok(Self {
            target,
            process_id,
            url,
            target_pid,
            action,
            wait_after_ms,
            capture_after,
            resolution,
            label,
        })
    }
}

/// Response payload for `POST /v1/sessions/{sid}/ui/action`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiActionResult {
    pub ok: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub detail: String,
    #[serde(
        default,
        alias = "final_url",
        skip_serializing_if = "Option::is_none"
    )]
    pub final_url: Option<String>,
    #[serde(
        default,
        alias = "target_pid",
        skip_serializing_if = "Option::is_none"
    )]
    pub target_pid: Option<u32>,
    #[serde(
        default,
        alias = "eval_result",
        skip_serializing_if = "Option::is_none"
    )]
    pub eval_result: Option<Value>,
    #[serde(
        default,
        alias = "console_errors",
        alias = "afterConsoleErrors",
        alias = "after_console_errors"
    )]
    pub console_errors: Vec<ConsoleMessage>,
    #[serde(
        default,
        alias = "failed_requests",
        alias = "afterFailedRequests",
        alias = "after_failed_requests"
    )]
    pub failed_requests: Vec<NetworkFailure>,
    #[serde(
        default,
        alias = "snapshot_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub snapshot_id: Option<String>,
    #[serde(
        default,
        alias = "screenshot_png_base64",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_png_base64: Option<String>,
    #[serde(
        default,
        alias = "screenshot_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_sha256: Option<String>,
    #[serde(
        default,
        alias = "screenshot_width",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_width: Option<u32>,
    #[serde(
        default,
        alias = "screenshot_height",
        skip_serializing_if = "Option::is_none"
    )]
    pub screenshot_height: Option<u32>,
}

/// Visual regression verdict attached to a snapshot timeline item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotVerdict {
    Pass,
    Fail,
    Info,
}

/// Single entry in the session visual regression snapshot timeline.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotRecord {
    #[serde(alias = "snapshot_id", alias = "id")]
    pub snapshot_id: String,
    #[serde(
        default,
        alias = "process_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub process_id: Option<String>,
    #[serde(
        default,
        alias = "sourceKind",
        alias = "source_kind",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(
        default,
        alias = "summary",
        skip_serializing_if = "Option::is_none"
    )]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<SnapshotVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(
        default,
        alias = "windowTitle",
        alias = "window_title",
        skip_serializing_if = "Option::is_none"
    )]
    pub title: Option<String>,
    #[serde(
        default,
        alias = "screenshotSha256",
        alias = "screenshot_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub sha256: Option<String>,
    #[serde(
        default,
        alias = "screenshotWidth",
        alias = "screenshot_width",
        skip_serializing_if = "Option::is_none"
    )]
    pub width: Option<u32>,
    #[serde(
        default,
        alias = "screenshotHeight",
        alias = "screenshot_height",
        skip_serializing_if = "Option::is_none"
    )]
    pub height: Option<u32>,
    #[serde(
        default,
        alias = "captured_at",
        skip_serializing_if = "Option::is_none"
    )]
    pub captured_at: Option<String>,
    #[serde(
        default,
        alias = "created_at_ms",
        alias = "timestampMs",
        alias = "timestamp_ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub created_at_ms: Option<i64>,
    #[serde(
        default,
        alias = "image_url",
        alias = "imagePath",
        alias = "image_path",
        skip_serializing_if = "Option::is_none"
    )]
    pub image_url: Option<String>,
}

/// Aggregated web/native diagnostics stored for the session.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDiagnostics {
    #[serde(default, alias = "console_errors")]
    pub console_errors: Vec<ConsoleMessage>,
    #[serde(default, alias = "failed_requests")]
    pub failed_requests: Vec<NetworkFailure>,
    #[serde(default, alias = "layout_warnings")]
    pub layout_warnings: Vec<String>,
}

/// Wire-compatible representation of `warpin_os_permissions::PermissionGuide`
/// (pure serde struct with zero native FFI build dependency).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsPermissionGuide {
    #[serde(default)]
    pub platform: String,
    #[serde(default, alias = "kind")]
    pub permission: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, alias = "action_kind")]
    pub action_kind: String,
    #[serde(default, alias = "can_open_settings")]
    pub can_open_settings: bool,
    #[serde(default, alias = "requires_app_restart")]
    pub requires_app_restart: bool,
    #[serde(
        default,
        alias = "settings_uri",
        skip_serializing_if = "Option::is_none"
    )]
    pub settings_uri: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default, alias = "message")]
    pub summary: String,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default, alias = "fallback_tips")]
    pub fallback_tips: Vec<String>,
}

/// Response payload for `GET /v1/sessions/{sid}/snapshots`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotListResult {
    #[serde(default)]
    pub snapshots: Vec<SnapshotRecord>,
    #[serde(
        default,
        alias = "latest_diagnostics",
        skip_serializing_if = "Option::is_none"
    )]
    pub latest_diagnostics: Option<SessionDiagnostics>,
    #[serde(
        default,
        alias = "latest_ax_tree",
        skip_serializing_if = "Option::is_none"
    )]
    pub latest_ax_tree: Option<UiAxTreeResult>,
    #[serde(
        default,
        alias = "os_permission_guide",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_permission_guide: Option<OsPermissionGuide>,
}

/// Request payload for `POST /v1/sessions/{sid}/snapshots`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotRecordRequest {
    #[serde(
        default,
        alias = "snapshot_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<SnapshotVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(
        default,
        alias = "summary",
        skip_serializing_if = "Option::is_none"
    )]
    pub note: Option<String>,
}

/// Response payload for `POST /v1/sessions/{sid}/snapshots`.
///
/// Accepts both `{ "snapshot": { ... } }` envelopes (including `UpdateSnapshotResponse`)
/// and flat `SnapshotRecord` payloads.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotRecordResult {
    pub snapshot: SnapshotRecord,
}

impl<'de> Deserialize<'de> for SnapshotRecordResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        if let Some(inner) = value.get("snapshot") {
            let snapshot = serde_json::from_value::<SnapshotRecord>(inner.clone())
                .map_err(serde::de::Error::custom)?;
            Ok(Self { snapshot })
        } else {
            let snapshot =
                serde_json::from_value::<SnapshotRecord>(value).map_err(serde::de::Error::custom)?;
            Ok(Self { snapshot })
        }
    }
}

/// Tab identifier in the standalone Warpin Sandbox Simulator window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulatorTab {
    Live,
    Compare,
    Diagnostics,
}

/// Active focus descriptor returned by `POST /v1/sessions/{sid}/window/open`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowFocus {
    #[serde(default, alias = "session_id")]
    pub session_id: String,
    #[serde(
        default,
        alias = "process_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub process_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab: Option<SimulatorTab>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Request payload for `POST /v1/sessions/{sid}/window/open`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowOpenRequest {
    #[serde(
        default,
        alias = "process_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub process_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab: Option<SimulatorTab>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Response payload for `POST /v1/sessions/{sid}/window/open`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowOpenResult {
    pub opened: bool,
    #[serde(default, alias = "already_open")]
    pub already_open: bool,
    #[serde(
        default,
        alias = "window_pid",
        skip_serializing_if = "Option::is_none"
    )]
    pub window_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus: Option<WindowFocus>,
}

/// Request payload for `POST /v1/sessions/{sid}/window/close`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowCloseRequest {
    #[serde(default, alias = "stop_processes")]
    pub stop_processes: bool,
}

/// Response payload for `POST /v1/sessions/{sid}/window/close`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowCloseResult {
    pub closed: bool,
    #[serde(default, alias = "stopped_processes")]
    pub stopped_processes: bool,
    #[serde(
        default,
        alias = "stopped_processes_count",
        alias = "stoppedCount",
        alias = "stopped_count",
        skip_serializing_if = "Option::is_none"
    )]
    pub stopped_processes_count: Option<usize>,
}

/// Response payload for `DELETE /v1/sessions/{sid}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionCleanupResult {
    #[serde(
        default,
        alias = "session_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_id: Option<String>,
    #[serde(alias = "deleted")]
    pub cleaned: bool,
    #[serde(
        default,
        alias = "stopped_processes_count",
        alias = "stoppedProcesses",
        alias = "stopped_processes",
        skip_serializing_if = "Option::is_none"
    )]
    pub stopped_processes_count: Option<usize>,
}

/// Recognized SSE event types emitted by `GET /v1/sessions/{sid}/events`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SandboxEventKind {
    ProcessStarted,
    ProcessStopped,
    ProcessLog,
    SnapshotAdded,
    SnapshotUpdated,
    DiagnosticsUpdated,
    WindowFocus,
    WindowClose,
    Other(String),
}

impl SandboxEventKind {
    pub fn parse(event_name: &str) -> Self {
        match event_name.trim() {
            "process_started" => Self::ProcessStarted,
            "process_stopped" => Self::ProcessStopped,
            "process_log" => Self::ProcessLog,
            "snapshot_added" => Self::SnapshotAdded,
            "snapshot_updated" => Self::SnapshotUpdated,
            "diagnostics_updated" => Self::DiagnosticsUpdated,
            "window_focus" => Self::WindowFocus,
            "window_close" => Self::WindowClose,
            other => Self::Other(other.to_string()),
        }
    }
}

/// Single Server-Sent Event frame emitted by `GET /v1/sessions/{sid}/events`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub event: String,
    pub data: Value,
}

impl SandboxEvent {
    /// Returns the classified [`SandboxEventKind`] for this event.
    pub fn kind(&self) -> SandboxEventKind {
        SandboxEventKind::parse(&self.event)
    }
}
