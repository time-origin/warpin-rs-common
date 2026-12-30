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

fn extract_terminal_mode_value<E: serde::de::Error>(value: Value) -> Result<Option<String>, E> {
    match value {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        Value::Object(map) => {
            if let Some(kind) = map.get("kind").and_then(Value::as_str) {
                Ok(Some(kind.to_owned()))
            } else {
                Err(E::custom(
                    "terminalMode object must contain a string 'kind' field",
                ))
            }
        }
        other => Err(E::custom(format!(
            "expected terminalMode string or object, got {other}"
        ))),
    }
}

fn deserialize_opt_terminal_mode<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    match value {
        None => Ok(None),
        Some(v) => extract_terminal_mode_value(v),
    }
}

fn deserialize_terminal_mode<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    extract_terminal_mode_value(value)?.ok_or_else(|| {
        serde::de::Error::custom("terminalMode cannot be null")
    })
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
pub enum IsolationMode {
    #[default]
    #[serde(
        rename = "standard",
        alias = "standard_process_group",
        alias = "best_effort",
        alias = "none"
    )]
    StandardProcessGroup,
    #[serde(
        rename = "strict_seatbelt",
        alias = "strict_seatbelt_mac_os",
        alias = "strict_seatbelt_macos",
        alias = "strict",
        alias = "seatbelt"
    )]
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
    ResourceLimitExceeded,
    Failed,
}

/// Log stream origin for process output entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
    Pty,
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
    Pty,
}

impl LogStreamFilter {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
            Self::Pty => "pty",
        }
    }
}

/// Structured termination metadata recorded when a process exits, is stopped, times out,
/// or trips a hard resource circuit breaker (Protocol `1.1.0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminationReasonView {
    pub kind: String,
    #[serde(default, alias = "limit_value")]
    pub limit_value: u64,
    #[serde(default, alias = "observed_value")]
    pub observed_value: u64,
    #[serde(default)]
    pub message: String,
}

/// Aggregated resource usage snapshot across an entire managed process tree (Protocol `1.1.0`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessResourceUsageView {
    #[serde(default, alias = "rss_bytes")]
    pub rss_bytes: u64,
    #[serde(default, alias = "peak_rss_bytes")]
    pub peak_rss_bytes: u64,
    #[serde(default, alias = "cpu_percent")]
    pub cpu_percent: f64,
    #[serde(default, alias = "cpu_time_ms")]
    pub cpu_time_ms: u64,
    #[serde(default, alias = "process_count")]
    pub process_count: usize,
    #[serde(default, alias = "sampled_at_ms")]
    pub sampled_at_ms: i64,
}

/// Effective per-process resource caps enforced by the sandbox daemon (Protocol `1.1.0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveResourceLimitsView {
    #[serde(default, alias = "max_memory_mb")]
    pub max_memory_mb: u64,
    #[serde(default, alias = "max_cpu_time_secs")]
    pub max_cpu_time_secs: u64,
    #[serde(default, alias = "max_tree_processes")]
    pub max_tree_processes: usize,
    #[serde(default, alias = "max_lifetime_secs")]
    pub max_lifetime_secs: u64,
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
    /// Terminal mode (`"pipe"` or `"pty"`). Omitted for `1.0.0` compatibility when `None`.
    #[serde(
        default,
        alias = "terminal_mode",
        deserialize_with = "deserialize_opt_terminal_mode",
        skip_serializing_if = "Option::is_none"
    )]
    pub terminal_mode: Option<String>,
    /// Requested PTY column width (clamped server-side).
    #[serde(
        default,
        alias = "pty_cols",
        skip_serializing_if = "Option::is_none"
    )]
    pub pty_cols: Option<u16>,
    /// Requested PTY row height (clamped server-side).
    #[serde(
        default,
        alias = "pty_rows",
        skip_serializing_if = "Option::is_none"
    )]
    pub pty_rows: Option<u16>,
    /// Enables writable stdin pipe in `"pipe"` terminal mode.
    #[serde(
        default,
        alias = "enable_stdin",
        skip_serializing_if = "Option::is_none"
    )]
    pub enable_stdin: Option<bool>,
    /// Optional per-process resident memory hard limit in MiB.
    #[serde(
        default,
        alias = "max_memory_mb",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_memory_mb: Option<u64>,
    /// Optional per-process cumulative CPU time hard limit in seconds.
    #[serde(
        default,
        alias = "max_cpu_time_secs",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_cpu_time_secs: Option<u64>,
    /// Optional per-process tree descendant process count hard limit.
    #[serde(
        default,
        alias = "max_tree_processes",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_tree_processes: Option<usize>,
}

/// Alias matching `warpin-sandbox` daemon wire naming (`StartProcessRequest`).
pub type StartProcessRequest = ProcessStartRequest;

/// Response payload for `POST /v1/sessions/{sid}/processes`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessStartResult {
    pub process_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocated_port: Option<u16>,
    #[serde(default)]
    pub started_at_ms: i64,
    pub state: ProcessState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_mode: Option<IsolationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_open: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<TerminationReasonView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_usage: Option<ProcessResourceUsageView>,
}

impl<'de> Deserialize<'de> for ProcessStartResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawStart {
            #[serde(alias = "process_id")]
            process_id: String,
            #[serde(default, alias = "session_id")]
            session_id: Option<String>,
            #[serde(default, alias = "session_key")]
            session_key: Option<String>,
            pid: u32,
            #[serde(default)]
            pgid: Option<u32>,
            #[serde(default, alias = "allocated_port")]
            allocated_port: Option<u16>,
            #[serde(default, alias = "started_at_ms")]
            started_at_ms: i64,
            state: ProcessState,
            #[serde(default, alias = "isolation_mode")]
            isolation_mode: Option<IsolationMode>,
            #[serde(
                default,
                alias = "terminal_mode",
                deserialize_with = "deserialize_opt_terminal_mode"
            )]
            terminal_mode: Option<String>,
            #[serde(default, alias = "stdin_open")]
            stdin_open: Option<bool>,
            #[serde(default, alias = "termination_reason")]
            termination_reason: Option<TerminationReasonView>,
            #[serde(default, alias = "resource_usage")]
            resource_usage: Option<ProcessResourceUsageView>,
        }

        let raw = RawStart::deserialize(deserializer)?;
        Ok(Self {
            process_id: raw.process_id,
            session_id: raw.session_id.or(raw.session_key),
            pid: raw.pid,
            pgid: raw.pgid,
            allocated_port: raw.allocated_port,
            started_at_ms: raw.started_at_ms,
            state: raw.state,
            isolation_mode: raw.isolation_mode,
            terminal_mode: raw.terminal_mode,
            stdin_open: raw.stdin_open,
            termination_reason: raw.termination_reason,
            resource_usage: raw.resource_usage,
        })
    }
}

/// Process summary item returned inside `GET /v1/sessions/{sid}/processes`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSummary {
    pub process_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocated_port: Option<u16>,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<i64>,
    #[serde(default)]
    pub uptime_ms: u64,
    pub state: ProcessState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_mode: Option<IsolationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_open: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<TerminationReasonView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_usage: Option<ProcessResourceUsageView>,
}

/// Alias matching `warpin-sandbox` daemon wire naming (`SandboxProcessView`).
pub type SandboxProcessView = ProcessSummary;

impl<'de> Deserialize<'de> for ProcessSummary {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawSummary {
            #[serde(alias = "process_id")]
            process_id: String,
            #[serde(default, alias = "session_id")]
            session_id: Option<String>,
            #[serde(default, alias = "session_key")]
            session_key: Option<String>,
            #[serde(default)]
            command: Option<String>,
            #[serde(default)]
            program: Option<String>,
            #[serde(default)]
            args: Vec<String>,
            #[serde(default)]
            cwd: Option<String>,
            #[serde(default)]
            workdir: Option<String>,
            pid: u32,
            #[serde(default)]
            pgid: Option<u32>,
            #[serde(default, alias = "allocated_port")]
            allocated_port: Option<u16>,
            #[serde(default, alias = "started_at_ms")]
            started_at_ms: i64,
            #[serde(default, alias = "ended_at_ms")]
            ended_at_ms: Option<i64>,
            #[serde(default, alias = "uptime_ms")]
            uptime_ms: u64,
            state: ProcessState,
            #[serde(default, alias = "exit_code")]
            exit_code: Option<i32>,
            #[serde(default, alias = "isolation_mode")]
            isolation_mode: Option<IsolationMode>,
            #[serde(
                default,
                alias = "terminal_mode",
                deserialize_with = "deserialize_opt_terminal_mode"
            )]
            terminal_mode: Option<String>,
            #[serde(default, alias = "stdin_open")]
            stdin_open: Option<bool>,
            #[serde(default, alias = "termination_reason")]
            termination_reason: Option<TerminationReasonView>,
            #[serde(default, alias = "resource_usage")]
            resource_usage: Option<ProcessResourceUsageView>,
        }

        let raw = RawSummary::deserialize(deserializer)?;
        let command = raw
            .command
            .or(raw.program)
            .ok_or_else(|| serde::de::Error::missing_field("command"))?;
        Ok(Self {
            process_id: raw.process_id,
            session_id: raw.session_id.or(raw.session_key),
            command,
            args: raw.args,
            cwd: raw.cwd.or(raw.workdir),
            pid: raw.pid,
            pgid: raw.pgid,
            allocated_port: raw.allocated_port,
            started_at_ms: raw.started_at_ms,
            ended_at_ms: raw.ended_at_ms,
            uptime_ms: raw.uptime_ms,
            state: raw.state,
            exit_code: raw.exit_code,
            isolation_mode: raw.isolation_mode,
            terminal_mode: raw.terminal_mode,
            stdin_open: raw.stdin_open,
            termination_reason: raw.termination_reason,
            resource_usage: raw.resource_usage,
        })
    }
}

/// Response payload for `GET /v1/sessions/{sid}/processes`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessListResult {
    #[serde(default)]
    pub processes: Vec<ProcessSummary>,
}

/// Request payload for `POST /v1/sessions/{sid}/processes/{pid}/stdin` (Protocol `1.1.0`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteStdinRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    #[serde(
        default,
        alias = "close_stdin",
        skip_serializing_if = "Option::is_none"
    )]
    pub close_stdin: Option<bool>,
}

impl WriteStdinRequest {
    /// Creates a UTF-8 text stdin write request.
    pub fn utf8(data: impl Into<String>, close_stdin: bool) -> Self {
        Self {
            data: Some(data.into()),
            key: None,
            encoding: Some("utf8".to_string()),
            close_stdin: if close_stdin { Some(true) } else { None },
        }
    }

    /// Creates a named control/navigation key request (e.g. `"enter"`, `"up"`, `"ctrl_c"`).
    pub fn key(key: impl Into<String>) -> Self {
        Self {
            data: None,
            key: Some(key.into()),
            encoding: None,
            close_stdin: None,
        }
    }

    /// Creates an EOF-only request closing stdin (or sending EOT in PTY mode).
    pub fn close_only() -> Self {
        Self {
            data: None,
            key: None,
            encoding: None,
            close_stdin: Some(true),
        }
    }
}

/// Response payload for `POST /v1/sessions/{sid}/processes/{pid}/stdin` (Protocol `1.1.0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteStdinResponse {
    #[serde(alias = "process_id")]
    pub process_id: String,
    #[serde(default, alias = "bytes_written")]
    pub bytes_written: usize,
    #[serde(default, alias = "stdin_open")]
    pub stdin_open: bool,
    #[serde(default, alias = "closed_stdin")]
    pub closed_stdin: bool,
}

/// Request payload for `POST /v1/sessions/{sid}/processes/{pid}/resize` (Protocol `1.1.0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResizePtyRequest {
    pub cols: u16,
    pub rows: u16,
}

/// Response payload for `POST /v1/sessions/{sid}/processes/{pid}/resize` (Protocol `1.1.0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResizePtyResponse {
    #[serde(alias = "process_id")]
    pub process_id: String,
    pub cols: u16,
    pub rows: u16,
}

/// Response payload for `GET /v1/sessions/{sid}/processes/{pid}/terminal` (Protocol `1.1.0`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalScreenResponse {
    #[serde(alias = "process_id")]
    pub process_id: String,
    #[serde(
        alias = "terminal_mode",
        deserialize_with = "deserialize_terminal_mode"
    )]
    pub terminal_mode: String,
    pub cols: u16,
    pub rows: u16,
    #[serde(default, alias = "cursor_row")]
    pub cursor_row: u16,
    #[serde(default, alias = "cursor_col")]
    pub cursor_col: u16,
    #[serde(default, alias = "alternate_screen")]
    pub alternate_screen: bool,
    #[serde(
        default,
        alias = "plain_text",
        deserialize_with = "deserialize_null_default"
    )]
    pub plain_text: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub lines: Vec<String>,
    #[serde(
        default,
        alias = "ansi_lines",
        deserialize_with = "deserialize_null_default"
    )]
    pub ansi_lines: Vec<String>,
    pub state: ProcessState,
    #[serde(
        default,
        alias = "exit_code",
        skip_serializing_if = "Option::is_none"
    )]
    pub exit_code: Option<i32>,
    #[serde(default, alias = "updated_at_ms")]
    pub updated_at_ms: i64,
    #[serde(
        default,
        alias = "resource_usage",
        skip_serializing_if = "Option::is_none"
    )]
    pub resource_usage: Option<ProcessResourceUsageView>,
    #[serde(
        default,
        alias = "termination_reason",
        skip_serializing_if = "Option::is_none"
    )]
    pub termination_reason: Option<TerminationReasonView>,
}

/// Response payload for `GET /v1/sessions/{sid}/processes/{pid}/metrics` (Protocol `1.1.0`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessMetricsResponse {
    pub process_id: String,
    pub session_id: String,
    pub pid: u32,
    pub pgid: u32,
    pub state: ProcessState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub uptime_ms: u64,
    pub limits: EffectiveResourceLimitsView,
    pub usage: ProcessResourceUsageView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination_reason: Option<TerminationReasonView>,
}

impl<'de> Deserialize<'de> for ProcessMetricsResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawProcessMetrics {
            #[serde(alias = "process_id")]
            process_id: String,
            #[serde(default, alias = "session_id")]
            session_id: Option<String>,
            #[serde(default, alias = "session_key")]
            session_key: Option<String>,
            pid: u32,
            #[serde(default)]
            pgid: u32,
            state: ProcessState,
            #[serde(default, alias = "exit_code")]
            exit_code: Option<i32>,
            #[serde(default, alias = "uptime_ms")]
            uptime_ms: u64,
            #[serde(default)]
            limits: EffectiveResourceLimitsView,
            #[serde(default)]
            usage: ProcessResourceUsageView,
            #[serde(default, alias = "termination_reason")]
            termination_reason: Option<TerminationReasonView>,
        }

        let raw = RawProcessMetrics::deserialize(deserializer)?;
        let session_id = raw
            .session_id
            .or(raw.session_key)
            .ok_or_else(|| serde::de::Error::missing_field("sessionId"))?;
        Ok(Self {
            process_id: raw.process_id,
            session_id,
            pid: raw.pid,
            pgid: raw.pgid,
            state: raw.state,
            exit_code: raw.exit_code,
            uptime_ms: raw.uptime_ms,
            limits: raw.limits,
            usage: raw.usage,
            termination_reason: raw.termination_reason,
        })
    }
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessWaitReadyResult {
    pub ready: bool,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub tail_logs: String,
}

impl<'de> Deserialize<'de> for ProcessWaitReadyResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawWaitReady {
            ready: bool,
            #[serde(default, alias = "elapsed_ms")]
            elapsed_ms: Option<u64>,
            #[serde(default, alias = "duration_ms")]
            duration_ms: Option<u64>,
            #[serde(default, alias = "http_status")]
            http_status: Option<u16>,
            #[serde(default, alias = "matched_line")]
            matched_line: Option<String>,
            #[serde(default, alias = "exit_code")]
            exit_code: Option<i32>,
            #[serde(
                default,
                alias = "tail_logs",
                deserialize_with = "deserialize_null_default"
            )]
            tail_logs: String,
        }

        let raw = RawWaitReady::deserialize(deserializer)?;
        Ok(Self {
            ready: raw.ready,
            elapsed_ms: raw.elapsed_ms.or(raw.duration_ms).unwrap_or_default(),
            http_status: raw.http_status,
            matched_line: raw.matched_line,
            exit_code: raw.exit_code,
            tail_logs: raw.tail_logs,
        })
    }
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
///
/// Tolerantly deserializes dual compatibility keys (`text` + `message`, `url` + `source`,
/// `lineNumber` + `line`) emitted simultaneously by `warpin-sandbox serve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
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

impl<'de> Deserialize<'de> for ConsoleMessage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawConsoleMessage {
            #[serde(default)]
            level: String,
            #[serde(default)]
            text: Option<String>,
            #[serde(default)]
            message: Option<String>,
            #[serde(default)]
            url: Option<String>,
            #[serde(default)]
            source: Option<String>,
            #[serde(default, alias = "line_number")]
            line_number: Option<i64>,
            #[serde(default)]
            line: Option<i64>,
            #[serde(default, alias = "timestamp_ms")]
            timestamp_ms: Option<i64>,
        }

        let raw = RawConsoleMessage::deserialize(deserializer)?;
        Ok(Self {
            level: raw.level,
            text: raw.text.or(raw.message).unwrap_or_default(),
            url: raw.url.or(raw.source),
            line_number: raw.line_number.or(raw.line),
            timestamp_ms: raw.timestamp_ms,
        })
    }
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
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiWindowCaptureResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    pub window_id: u32,
    pub owner_pid: u32,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub bounds: Rect,
    #[serde(default)]
    pub image_width: u32,
    #[serde(default)]
    pub image_height: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_png_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_sha256: Option<String>,
}

impl<'de> Deserialize<'de> for UiWindowCaptureResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawCapture {
            #[serde(default, alias = "snapshot_id")]
            snapshot_id: Option<String>,
            #[serde(alias = "window_id")]
            window_id: u32,
            #[serde(alias = "owner_pid")]
            owner_pid: u32,
            #[serde(default)]
            title: String,
            #[serde(default)]
            bounds: Rect,
            #[serde(default, alias = "image_width")]
            image_width: Option<u32>,
            #[serde(default, alias = "screenshot_width")]
            screenshot_width: Option<u32>,
            #[serde(default, alias = "image_height")]
            image_height: Option<u32>,
            #[serde(default, alias = "screenshot_height")]
            screenshot_height: Option<u32>,
            #[serde(default, alias = "screenshot_png_base64")]
            screenshot_png_base64: Option<String>,
            #[serde(default, alias = "screenshot_sha256")]
            screenshot_sha256: Option<String>,
        }

        let raw = RawCapture::deserialize(deserializer)?;
        Ok(Self {
            snapshot_id: raw.snapshot_id,
            window_id: raw.window_id,
            owner_pid: raw.owner_pid,
            title: raw.title,
            bounds: raw.bounds,
            image_width: raw.image_width.or(raw.screenshot_width).unwrap_or_default(),
            image_height: raw
                .image_height
                .or(raw.screenshot_height)
                .unwrap_or_default(),
            screenshot_png_base64: raw.screenshot_png_base64,
            screenshot_sha256: raw.screenshot_sha256,
        })
    }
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
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiActionResult {
    pub ok: bool,
    #[serde(default)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval_result: Option<Value>,
    #[serde(default)]
    pub console_errors: Vec<ConsoleMessage>,
    #[serde(default)]
    pub failed_requests: Vec<NetworkFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_png_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_height: Option<u32>,
}

impl<'de> Deserialize<'de> for UiActionResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawUiActionResult {
            ok: bool,
            #[serde(default, deserialize_with = "deserialize_null_default")]
            detail: String,
            #[serde(default, alias = "final_url")]
            final_url: Option<String>,
            #[serde(default, alias = "target_pid")]
            target_pid: Option<u32>,
            #[serde(default, alias = "eval_result")]
            eval_result: Option<Value>,
            #[serde(default, alias = "console_errors")]
            console_errors: Option<Vec<ConsoleMessage>>,
            #[serde(default, alias = "after_console_errors")]
            after_console_errors: Option<Vec<ConsoleMessage>>,
            #[serde(default, alias = "failed_requests")]
            failed_requests: Option<Vec<NetworkFailure>>,
            #[serde(default, alias = "after_failed_requests")]
            after_failed_requests: Option<Vec<NetworkFailure>>,
            #[serde(default, alias = "snapshot_id")]
            snapshot_id: Option<String>,
            #[serde(default, alias = "screenshot_png_base64")]
            screenshot_png_base64: Option<String>,
            #[serde(default, alias = "screenshot_sha256")]
            screenshot_sha256: Option<String>,
            #[serde(default, alias = "screenshot_width")]
            screenshot_width: Option<u32>,
            #[serde(default, alias = "screenshot_height")]
            screenshot_height: Option<u32>,
        }

        let raw = RawUiActionResult::deserialize(deserializer)?;
        Ok(Self {
            ok: raw.ok,
            detail: raw.detail,
            final_url: raw.final_url,
            target_pid: raw.target_pid,
            eval_result: raw.eval_result,
            console_errors: raw
                .console_errors
                .or(raw.after_console_errors)
                .unwrap_or_default(),
            failed_requests: raw
                .failed_requests
                .or(raw.after_failed_requests)
                .unwrap_or_default(),
            snapshot_id: raw.snapshot_id,
            screenshot_png_base64: raw.screenshot_png_base64,
            screenshot_sha256: raw.screenshot_sha256,
            screenshot_width: raw.screenshot_width,
            screenshot_height: raw.screenshot_height,
        })
    }
}

/// Visual regression verdict attached to a snapshot timeline item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotVerdict {
    Pass,
    Fail,
    Warning,
    Info,
}

/// Single entry in the session visual regression snapshot timeline.
///
/// Tolerantly coalesces dual compatibility keys (`snapshotId` + `id`, `imageUrl` + `imagePath`,
/// `note` + `summary`, `sha256` + `screenshotSha256`, `width` + `screenshotWidth`,
/// `height` + `screenshotHeight`, `kind` + `sourceKind`, `title` + `windowTitle`).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotRecord {
    pub snapshot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<SnapshotVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
}

impl<'de> Deserialize<'de> for SnapshotRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawSnapshotRecord {
            #[serde(default, alias = "snapshot_id")]
            snapshot_id: Option<String>,
            #[serde(default)]
            id: Option<String>,
            #[serde(default, alias = "process_id")]
            process_id: Option<String>,
            #[serde(default)]
            kind: Option<String>,
            #[serde(default, alias = "source_kind")]
            source_kind: Option<String>,
            #[serde(default)]
            label: Option<String>,
            #[serde(default)]
            note: Option<String>,
            #[serde(default)]
            summary: Option<String>,
            #[serde(default)]
            verdict: Option<SnapshotVerdict>,
            #[serde(default)]
            url: Option<String>,
            #[serde(default)]
            title: Option<String>,
            #[serde(default, alias = "window_title")]
            window_title: Option<String>,
            #[serde(default)]
            sha256: Option<String>,
            #[serde(default, alias = "screenshot_sha256")]
            screenshot_sha256: Option<String>,
            #[serde(default)]
            width: Option<u32>,
            #[serde(default, alias = "screenshot_width")]
            screenshot_width: Option<u32>,
            #[serde(default)]
            height: Option<u32>,
            #[serde(default, alias = "screenshot_height")]
            screenshot_height: Option<u32>,
            #[serde(default, alias = "captured_at")]
            captured_at: Option<String>,
            #[serde(default, alias = "created_at_ms")]
            created_at_ms: Option<i64>,
            #[serde(default, alias = "timestamp_ms")]
            timestamp_ms: Option<i64>,
            #[serde(default, alias = "image_url")]
            image_url: Option<String>,
            #[serde(default, alias = "image_path")]
            image_path: Option<String>,
        }

        let raw = RawSnapshotRecord::deserialize(deserializer)?;
        let snapshot_id = raw
            .snapshot_id
            .or(raw.id)
            .ok_or_else(|| serde::de::Error::missing_field("snapshotId"))?;
        Ok(Self {
            snapshot_id,
            process_id: raw.process_id,
            kind: raw.kind.or(raw.source_kind),
            label: raw.label,
            note: raw.note.or(raw.summary),
            verdict: raw.verdict,
            url: raw.url,
            title: raw.title.or(raw.window_title),
            sha256: raw.sha256.or(raw.screenshot_sha256),
            width: raw.width.or(raw.screenshot_width),
            height: raw.height.or(raw.screenshot_height),
            captured_at: raw.captured_at,
            created_at_ms: raw.created_at_ms.or(raw.timestamp_ms),
            image_url: raw.image_url.or(raw.image_path),
        })
    }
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
///
/// Tolerantly coalesces dual keys (`permission` + `kind`, `summary` + `message`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OsPermissionGuide {
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub permission: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub action_kind: String,
    #[serde(default)]
    pub can_open_settings: bool,
    #[serde(default)]
    pub requires_app_restart: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_uri: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default)]
    pub fallback_tips: Vec<String>,
}

impl<'de> Deserialize<'de> for OsPermissionGuide {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawGuide {
            #[serde(default)]
            platform: String,
            #[serde(default)]
            permission: Option<String>,
            #[serde(default)]
            kind: Option<String>,
            #[serde(default)]
            status: String,
            #[serde(default, alias = "action_kind")]
            action_kind: String,
            #[serde(default, alias = "can_open_settings")]
            can_open_settings: bool,
            #[serde(default, alias = "requires_app_restart")]
            requires_app_restart: bool,
            #[serde(default, alias = "settings_uri")]
            settings_uri: Option<String>,
            #[serde(default)]
            title: String,
            #[serde(default)]
            summary: Option<String>,
            #[serde(default)]
            message: Option<String>,
            #[serde(default)]
            steps: Vec<String>,
            #[serde(default, alias = "fallback_tips")]
            fallback_tips: Vec<String>,
        }

        let raw = RawGuide::deserialize(deserializer)?;
        Ok(Self {
            platform: raw.platform,
            permission: raw.permission.or(raw.kind).unwrap_or_default(),
            status: raw.status,
            action_kind: raw.action_kind,
            can_open_settings: raw.can_open_settings,
            requires_app_restart: raw.requires_app_restart,
            settings_uri: raw.settings_uri,
            title: raw.title,
            summary: raw.summary.or(raw.message).unwrap_or_default(),
            steps: raw.steps,
            fallback_tips: raw.fallback_tips,
        })
    }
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
    Terminal,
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
///
/// Tolerantly coalesces dual keys (`stoppedProcessesCount` + `stoppedCount`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowCloseResult {
    pub closed: bool,
    #[serde(default)]
    pub stopped_processes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_processes_count: Option<usize>,
}

impl<'de> Deserialize<'de> for WindowCloseResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawWindowCloseResult {
            closed: bool,
            #[serde(default, alias = "stopped_processes")]
            stopped_processes: bool,
            #[serde(default, alias = "stopped_processes_count")]
            stopped_processes_count: Option<usize>,
            #[serde(default, alias = "stopped_count")]
            stopped_count: Option<usize>,
        }

        let raw = RawWindowCloseResult::deserialize(deserializer)?;
        Ok(Self {
            closed: raw.closed,
            stopped_processes: raw.stopped_processes,
            stopped_processes_count: raw.stopped_processes_count.or(raw.stopped_count),
        })
    }
}

/// Response payload for `DELETE /v1/sessions/{sid}`.
///
/// Tolerantly coalesces dual keys (`cleaned` + `deleted`, `stoppedProcessesCount` + `stoppedProcesses`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionCleanupResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub cleaned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_processes_count: Option<usize>,
}

impl<'de> Deserialize<'de> for SessionCleanupResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawSessionCleanupResult {
            #[serde(default, alias = "session_id")]
            session_id: Option<String>,
            #[serde(default)]
            cleaned: Option<bool>,
            #[serde(default)]
            deleted: Option<bool>,
            #[serde(default, alias = "stopped_processes_count")]
            stopped_processes_count: Option<usize>,
            #[serde(default, alias = "stopped_processes")]
            stopped_processes: Option<usize>,
        }

        let raw = RawSessionCleanupResult::deserialize(deserializer)?;
        let cleaned = raw
            .cleaned
            .or(raw.deleted)
            .ok_or_else(|| serde::de::Error::missing_field("cleaned"))?;
        Ok(Self {
            session_id: raw.session_id,
            cleaned,
            stopped_processes_count: raw.stopped_processes_count.or(raw.stopped_processes),
        })
    }
}

/// Recognized SSE event types emitted by `GET /v1/sessions/{sid}/events`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SandboxEventKind {
    ProcessStarted,
    ProcessStopped,
    ProcessLog,
    ProcessMetrics,
    TerminalUpdate,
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
            "process_metrics" => Self::ProcessMetrics,
            "terminal_update" => Self::TerminalUpdate,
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
