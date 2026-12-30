//! Typed loopback HTTP/JSON + SSE client and process lifecycle manager for `warpin-sandbox serve`.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::{Stream, StreamExt};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::redirect::Policy;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;
use url::{Host, Url};

use crate::error::SandboxSdkError;
use crate::manifest::is_valid_version;
use crate::protocol::{
    DaemonHandshake, ProcessListResult, ProcessLogSlice, ProcessLogsQuery, ProcessMetricsResponse,
    ProcessStartRequest, ProcessStartResult, ProcessStopRequest, ProcessStopResult,
    ProcessWaitReadyRequest, ProcessWaitReadyResult, ResizePtyRequest, ResizePtyResponse,
    SandboxEvent, SandboxHealth, SessionCleanupResult, SnapshotListResult, SnapshotRecordRequest,
    SnapshotRecordResult, TerminalScreenResponse, UiActionRequest, UiActionResult, UiAxTreeRequest,
    UiAxTreeResult, UiWebProbeRequest, UiWebProbeResult, UiWindowCaptureRequest,
    UiWindowCaptureResult, WindowCloseRequest, WindowCloseResult, WindowOpenRequest,
    WindowOpenResult, WriteStdinRequest, WriteStdinResponse,
};

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HANDSHAKE_STDERR_BYTES: usize = 16 * 1024;
const MAX_SSE_EVENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_PATH_SEGMENT_LEN: usize = 256;

/// Strictly validates that `raw_url` is a loopback HTTP URL (`http://127.0.0.1[:port]...`,
/// `http://localhost[:port]...`, or `http://[::1][:port]...`) with no embedded credentials.
pub fn validate_loopback_url(raw_url: &str) -> Result<Url, SandboxSdkError> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        SandboxSdkError::NonLoopbackUrlForbidden(format!("invalid daemon URL '{trimmed}': {err}"))
    })?;

    if parsed.scheme() != "http" {
        return Err(SandboxSdkError::NonLoopbackUrlForbidden(format!(
            "daemon URL scheme '{}' is forbidden; only loopback http:// is permitted",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SandboxSdkError::NonLoopbackUrlForbidden(
            "daemon URL must not contain embedded credentials".to_string(),
        ));
    }

    let is_loopback = match parsed.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(domain)) => {
            if domain.eq_ignore_ascii_case("localhost") {
                true
            } else {
                domain
                    .parse::<IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false)
            }
        }
        None => false,
    };

    if !is_loopback {
        return Err(SandboxSdkError::NonLoopbackUrlForbidden(format!(
            "daemon URL host '{}' is forbidden; only loopback (127.0.0.1 / localhost / ::1) is permitted",
            parsed.host_str().unwrap_or("<none>")
        )));
    }

    Ok(parsed)
}

/// Validates that a `--bind` socket address is strictly loopback (`127.0.0.1:<port>`,
/// `[::1]:<port>`, or `localhost:<port>`).
pub fn validate_loopback_bind_addr(addr: &str) -> Result<(), SandboxSdkError> {
    let trimmed = addr.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if sock.ip().is_loopback() {
            return Ok(());
        }
        return Err(SandboxSdkError::NonLoopbackUrlForbidden(format!(
            "bind address '{trimmed}' is non-loopback"
        )));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && port_str.parse::<u16>().is_ok()
    {
        return Ok(());
    }
    Err(SandboxSdkError::NonLoopbackUrlForbidden(format!(
        "invalid or non-loopback bind address '{trimmed}'"
    )))
}

fn validate_path_segment<'a>(label: &str, value: &'a str) -> Result<&'a str, SandboxSdkError> {
    if value.is_empty()
        || value.len() > MAX_PATH_SEGMENT_LEN
        || value == "."
        || value == ".."
        || value.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%' | b'&')
        })
    {
        return Err(SandboxSdkError::InvalidArgument(format!(
            "invalid {label} path segment: {value:?}"
        )));
    }
    Ok(value)
}

/// Options for spawning a managed `warpin-sandbox serve` daemon via [`SandboxClient::spawn`].
#[derive(Clone, Debug)]
pub struct SpawnDaemonOptions {
    pub binary_path: PathBuf,
    pub bind_addr: String,
    pub workspace_root: Option<PathBuf>,
    pub owner_pid: Option<u32>,
    pub extra_args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub startup_timeout: Duration,
    pub request_timeout: Duration,
}

impl SpawnDaemonOptions {
    /// Creates default options targeting `127.0.0.1:0` with `--owner-pid` set to the current process.
    pub fn new(binary_path: impl Into<PathBuf>) -> Self {
        Self {
            binary_path: binary_path.into(),
            bind_addr: "127.0.0.1:0".to_string(),
            workspace_root: None,
            owner_pid: Some(std::process::id()),
            extra_args: Vec::new(),
            env: BTreeMap::new(),
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

/// Live SSE event stream returned by [`SandboxClient::subscribe_events`].
///
/// Dropping this stream immediately aborts the underlying HTTP streaming reader task so no
/// background connections or tasks leak.
pub struct SandboxEventStream {
    rx: mpsc::Receiver<Result<SandboxEvent, SandboxSdkError>>,
    reader_task: JoinHandle<()>,
}

impl SandboxEventStream {
    /// Awaits the next [`SandboxEvent`] from the daemon SSE stream.
    pub async fn next_event(&mut self) -> Option<Result<SandboxEvent, SandboxSdkError>> {
        self.rx.recv().await
    }

    /// Aborts the background stream reader and closes the channel.
    pub fn close(self) {
        self.reader_task.abort();
    }
}

impl Drop for SandboxEventStream {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

impl Stream for SandboxEventStream {
    type Item = Result<SandboxEvent, SandboxSdkError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

struct OwnedDaemonHandle {
    child: AsyncMutex<Option<Child>>,
    pid: u32,
    drain_tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl OwnedDaemonHandle {
    fn abort_drains(&self) {
        if let Ok(mut tasks) = self.drain_tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
    }

    async fn shutdown(&self) -> Result<(), SandboxSdkError> {
        let mut guard = self.child.lock().await;
        if let Some(mut child) = guard.take() {
            terminate_child_gracefully(&mut child, self.pid).await;
        }
        self.abort_drains();
        Ok(())
    }
}

impl Drop for OwnedDaemonHandle {
    fn drop(&mut self) {
        self.abort_drains();
        if let Ok(mut guard) = self.child.try_lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.start_kill();
                // `kill_on_drop(true)` was set on the Command so Tokio reaps the child asynchronously.
                drop(child);
            }
        } else {
            #[cfg(unix)]
            {
                if self.pid > 0 {
                    // Best-effort SIGKILL if an async shutdown lock was somehow held at drop time.
                    unsafe {
                        let _ = libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
                    }
                }
            }
        }
    }
}

/// Ultra-thin, strongly typed loopback HTTP/JSON + SSE client for `warpin-sandbox serve`.
#[derive(Clone)]
pub struct SandboxClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
    sse_http: reqwest::Client,
    handshake: Option<DaemonHandshake>,
    owned: Option<Arc<OwnedDaemonHandle>>,
}

impl std::fmt::Debug for SandboxClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxClient")
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .field("is_owned", &self.owned.is_some())
            .finish()
    }
}

impl SandboxClient {
    /// Connects to an already-running loopback `warpin-sandbox serve` instance.
    ///
    /// Does NOT terminate the daemon when dropped or when [`Self::shutdown`] is called.
    pub fn connect(
        url: impl AsRef<str>,
        token: impl Into<String>,
    ) -> Result<Self, SandboxSdkError> {
        Self::connect_with_timeout(url, token, DEFAULT_REQUEST_TIMEOUT)
    }

    /// Connects to an already-running loopback daemon with a custom per-request HTTP timeout.
    pub fn connect_with_timeout(
        url: impl AsRef<str>,
        token: impl Into<String>,
        request_timeout: Duration,
    ) -> Result<Self, SandboxSdkError> {
        let parsed = validate_loopback_url(url.as_ref())?;
        let token_str = token.into();
        if token_str.trim().is_empty() {
            return Err(SandboxSdkError::InvalidArgument(
                "daemon Bearer token must not be empty".to_string(),
            ));
        }

        let (http, sse_http) = build_loopback_clients(&token_str, request_timeout)?;
        let base_url = parsed.as_str().trim_end_matches('/').to_string();

        Ok(Self {
            base_url,
            token: token_str,
            http,
            sse_http,
            handshake: None,
            owned: None,
        })
    }

    /// Spawns `warpin-sandbox serve --mode=http --bind=<bind_addr> ...`, parses the single-line
    /// stdout JSON readiness handshake, enforces strict loopback URL validation, and takes
    /// ownership of the child process (cleaned up automatically on [`Self::shutdown`] or `Drop`).
    pub async fn spawn(options: SpawnDaemonOptions) -> Result<Self, SandboxSdkError> {
        validate_loopback_bind_addr(&options.bind_addr)?;

        let mut cmd = Command::new(&options.binary_path);
        cmd.arg("serve")
            .arg("--mode=http")
            .arg(format!("--bind={}", options.bind_addr));
        if let Some(root) = &options.workspace_root {
            cmd.arg(format!("--workspace-root={}", root.display()));
        }
        if let Some(owner_pid) = options.owner_pid {
            cmd.arg(format!("--owner-pid={owner_pid}"));
        }
        for arg in &options.extra_args {
            cmd.arg(arg);
        }
        for (k, v) in &options.env {
            cmd.env(k, v);
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            SandboxSdkError::SpawnFailed(format!(
                "failed to spawn '{}': {err}",
                options.binary_path.display()
            ))
        })?;

        let child_pid = child.id().unwrap_or(0);
        let stdout = child.stdout.take().ok_or_else(|| {
            SandboxSdkError::SpawnFailed("spawned daemon stdout pipe unavailable".to_string())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            SandboxSdkError::SpawnFailed("spawned daemon stderr pipe unavailable".to_string())
        })?;

        // Drain stderr continuously in the background so the child can never deadlock on pipe fill.
        let stderr_tail = Arc::new(StdMutex::new(Vec::<u8>::new()));
        let stderr_tail_bg = Arc::clone(&stderr_tail);
        let stderr_task = tokio::spawn(async move {
            let mut reader = stderr;
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = stderr_tail_bg.lock() {
                    guard.extend_from_slice(&buf[..n]);
                    if guard.len() > MAX_HANDSHAKE_STDERR_BYTES {
                        let excess = guard.len() - MAX_HANDSHAKE_STDERR_BYTES;
                        guard.drain(..excess);
                    }
                }
            }
        });

        let mut stdout_reader = BufReader::new(stdout);
        let handshake_result = tokio::time::timeout(
            options.startup_timeout,
            read_handshake_line(&mut stdout_reader),
        )
        .await;

        let handshake = match handshake_result {
            Ok(Ok(hs)) => hs,
            Ok(Err(err)) => {
                terminate_child_gracefully(&mut child, child_pid).await;
                stderr_task.abort();
                let tail = read_stderr_tail(&stderr_tail);
                return Err(SandboxSdkError::HandshakeInvalid(format!(
                    "{err}; stderr: {tail}"
                )));
            }
            Err(_) => {
                terminate_child_gracefully(&mut child, child_pid).await;
                stderr_task.abort();
                let tail = read_stderr_tail(&stderr_tail);
                return Err(SandboxSdkError::HandshakeTimeout(format!(
                    "timed out after {:?} waiting for warpin-sandbox handshake JSON; stderr: {tail}",
                    options.startup_timeout
                )));
            }
        };

        if let Err(err) = validate_handshake(&handshake) {
            terminate_child_gracefully(&mut child, child_pid).await;
            stderr_task.abort();
            return Err(err);
        }

        // Continue draining stdout after handshake so subsequent daemon stdout never stalls.
        let stdout_task = tokio::spawn(async move {
            let mut line = String::new();
            while let Ok(n) = stdout_reader.read_line(&mut line).await {
                if n == 0 {
                    break;
                }
                line.clear();
            }
        });

        let (http, sse_http) = build_loopback_clients(&handshake.token, options.request_timeout)?;
        let parsed = validate_loopback_url(&handshake.url)?;
        let base_url = parsed.as_str().trim_end_matches('/').to_string();
        let owned = Arc::new(OwnedDaemonHandle {
            child: AsyncMutex::new(Some(child)),
            pid: if handshake.pid > 0 {
                handshake.pid
            } else {
                child_pid
            },
            drain_tasks: StdMutex::new(vec![stdout_task, stderr_task]),
        });

        Ok(Self {
            base_url,
            token: handshake.token.clone(),
            http,
            sse_http,
            handshake: Some(handshake),
            owned: Some(owned),
        })
    }

    /// Returns the validated loopback base URL of the daemon.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the parsed startup handshake when created via [`Self::spawn`].
    pub fn handshake(&self) -> Option<&DaemonHandshake> {
        self.handshake.as_ref()
    }

    /// Returns `true` if this client owns a spawned child daemon process.
    pub fn is_owned(&self) -> bool {
        self.owned.is_some()
    }

    /// Returns the active Bearer token (for passing to sibling components when explicitly required).
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Gracefully terminates and reaps the spawned daemon if owned; no-op for `connect()` clients.
    pub async fn shutdown(&self) -> Result<(), SandboxSdkError> {
        if let Some(owned) = &self.owned {
            owned.shutdown().await?;
        }
        Ok(())
    }

    // ── Frozen v1 REST + SSE Endpoints ───────────────────────────────────────────────

    /// 1. `GET /v1/health`
    pub async fn health(&self) -> Result<SandboxHealth, SandboxSdkError> {
        self.get_json("/v1/health", &[]).await
    }

    /// 2. `POST /v1/sessions/{sid}/processes`
    pub async fn start_process(
        &self,
        session_id: &str,
        req: &ProcessStartRequest,
    ) -> Result<ProcessStartResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        self.post_json(&format!("/v1/sessions/{sid}/processes"), req)
            .await
    }

    /// 3. `GET /v1/sessions/{sid}/processes`
    pub async fn list_processes(
        &self,
        session_id: &str,
    ) -> Result<ProcessListResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        self.get_json(&format!("/v1/sessions/{sid}/processes"), &[])
            .await
    }

    /// 4. `POST /v1/sessions/{sid}/processes/{pid}/wait-ready`
    pub async fn wait_ready(
        &self,
        session_id: &str,
        process_id: &str,
        req: &ProcessWaitReadyRequest,
    ) -> Result<ProcessWaitReadyResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let pid = validate_path_segment("process_id", process_id)?;
        self.post_json(
            &format!("/v1/sessions/{sid}/processes/{pid}/wait-ready"),
            req,
        )
        .await
    }

    /// 5. `GET /v1/sessions/{sid}/processes/{pid}/logs?cursor=&max_bytes=&stream=`
    pub async fn read_logs(
        &self,
        session_id: &str,
        process_id: &str,
        query: &ProcessLogsQuery,
    ) -> Result<ProcessLogSlice, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let pid = validate_path_segment("process_id", process_id)?;
        let mut params: Vec<(&'static str, String)> = Vec::new();
        if let Some(cursor) = query.cursor {
            params.push(("cursor", cursor.to_string()));
        }
        if let Some(max_bytes) = query.max_bytes {
            params.push(("max_bytes", max_bytes.to_string()));
        }
        if let Some(stream) = query.stream {
            params.push(("stream", stream.as_str().to_string()));
        }
        self.get_json(&format!("/v1/sessions/{sid}/processes/{pid}/logs"), &params)
            .await
    }

    /// 6. `POST /v1/sessions/{sid}/processes/{pid}/stop`
    pub async fn stop_process(
        &self,
        session_id: &str,
        process_id: &str,
        req: &ProcessStopRequest,
    ) -> Result<ProcessStopResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let pid = validate_path_segment("process_id", process_id)?;
        self.post_json(&format!("/v1/sessions/{sid}/processes/{pid}/stop"), req)
            .await
    }

    /// 6b. `POST /v1/sessions/{sid}/processes/{pid}/stdin` (Protocol `1.1.0`)
    pub async fn write_stdin(
        &self,
        session_id: &str,
        process_id: &str,
        req: &WriteStdinRequest,
    ) -> Result<WriteStdinResponse, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let pid = validate_path_segment("process_id", process_id)?;
        self.post_json(&format!("/v1/sessions/{sid}/processes/{pid}/stdin"), req)
            .await
    }

    /// 6c. `POST /v1/sessions/{sid}/processes/{pid}/resize` (Protocol `1.1.0`)
    pub async fn resize_pty(
        &self,
        session_id: &str,
        process_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<ResizePtyResponse, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let pid = validate_path_segment("process_id", process_id)?;
        let req = ResizePtyRequest { cols, rows };
        self.post_json(&format!("/v1/sessions/{sid}/processes/{pid}/resize"), &req)
            .await
    }

    /// 6d. `GET /v1/sessions/{sid}/processes/{pid}/terminal` (Protocol `1.1.0`)
    pub async fn read_terminal(
        &self,
        session_id: &str,
        process_id: &str,
    ) -> Result<TerminalScreenResponse, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let pid = validate_path_segment("process_id", process_id)?;
        self.get_json(&format!("/v1/sessions/{sid}/processes/{pid}/terminal"), &[])
            .await
    }

    /// 6e. `GET /v1/sessions/{sid}/processes/{pid}/metrics` (Protocol `1.1.0`)
    pub async fn read_metrics(
        &self,
        session_id: &str,
        process_id: &str,
    ) -> Result<ProcessMetricsResponse, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let pid = validate_path_segment("process_id", process_id)?;
        self.get_json(&format!("/v1/sessions/{sid}/processes/{pid}/metrics"), &[])
            .await
    }

    /// 7. `POST /v1/sessions/{sid}/ui/web-probe`
    pub async fn web_probe(
        &self,
        session_id: &str,
        req: &UiWebProbeRequest,
    ) -> Result<UiWebProbeResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let normalized = req.normalized_for_wire();
        self.post_json(&format!("/v1/sessions/{sid}/ui/web-probe"), &normalized)
            .await
    }

    /// 8. `POST /v1/sessions/{sid}/ui/window-capture`
    pub async fn window_capture(
        &self,
        session_id: &str,
        req: &UiWindowCaptureRequest,
    ) -> Result<UiWindowCaptureResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        self.post_json(&format!("/v1/sessions/{sid}/ui/window-capture"), req)
            .await
    }

    /// 9. `POST /v1/sessions/{sid}/ui/ax-tree`
    pub async fn ax_tree(
        &self,
        session_id: &str,
        req: &UiAxTreeRequest,
    ) -> Result<UiAxTreeResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        self.post_json(&format!("/v1/sessions/{sid}/ui/ax-tree"), req)
            .await
    }

    /// 10. `POST /v1/sessions/{sid}/ui/action`
    pub async fn ui_action(
        &self,
        session_id: &str,
        req: &UiActionRequest,
    ) -> Result<UiActionResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        self.post_json(&format!("/v1/sessions/{sid}/ui/action"), req)
            .await
    }

    /// 11. `GET /v1/sessions/{sid}/snapshots`
    pub async fn list_snapshots(
        &self,
        session_id: &str,
    ) -> Result<SnapshotListResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        self.get_json(&format!("/v1/sessions/{sid}/snapshots"), &[])
            .await
    }

    /// 11b. `GET /v1/sessions/{sid}/snapshots/{snapshot_id}/image` (raw PNG bytes)
    pub async fn get_snapshot_image(
        &self,
        session_id: &str,
        snapshot_id: &str,
    ) -> Result<Vec<u8>, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let snap = validate_path_segment("snapshot_id", snapshot_id)?;
        let url = format!("{}/v1/sessions/{sid}/snapshots/{snap}/image", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| SandboxSdkError::HttpTransport(format!("GET {url} failed: {err}")))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(SandboxSdkError::from_daemon_response(
                status.as_u16(),
                &body,
            ));
        }
        let bytes = resp.bytes().await.map_err(|err| {
            SandboxSdkError::HttpTransport(format!("reading image body from {url} failed: {err}"))
        })?;
        Ok(bytes.to_vec())
    }

    /// 12. `POST /v1/sessions/{sid}/snapshots`
    pub async fn record_snapshot(
        &self,
        session_id: &str,
        req: &SnapshotRecordRequest,
    ) -> Result<SnapshotRecordResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        self.post_json(&format!("/v1/sessions/{sid}/snapshots"), req)
            .await
    }

    /// 13. `POST /v1/sessions/{sid}/window/open`
    pub async fn open_window(
        &self,
        session_id: &str,
        req: &WindowOpenRequest,
    ) -> Result<WindowOpenResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        self.post_json(&format!("/v1/sessions/{sid}/window/open"), req)
            .await
    }

    /// 14. `POST /v1/sessions/{sid}/window/close`
    pub async fn close_window(
        &self,
        session_id: &str,
        req: &WindowCloseRequest,
    ) -> Result<WindowCloseResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        self.post_json(&format!("/v1/sessions/{sid}/window/close"), req)
            .await
    }

    /// 15. `DELETE /v1/sessions/{sid}`
    pub async fn delete_session(
        &self,
        session_id: &str,
    ) -> Result<SessionCleanupResult, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let url = format!("{}/v1/sessions/{sid}", self.base_url);
        let resp = self
            .http
            .delete(&url)
            .send()
            .await
            .map_err(|err| SandboxSdkError::HttpTransport(format!("DELETE {url} failed: {err}")))?;
        decode_json_response(resp, &url).await
    }

    /// 16. `GET /v1/sessions/{sid}/events` (live Server-Sent Events stream)
    pub async fn subscribe_events(
        &self,
        session_id: &str,
    ) -> Result<SandboxEventStream, SandboxSdkError> {
        let sid = validate_path_segment("session_id", session_id)?;
        let url = format!("{}/v1/sessions/{sid}/events", self.base_url);
        let resp = self
            .sse_http
            .get(&url)
            .header(ACCEPT, "text/event-stream")
            .send()
            .await
            .map_err(|err| {
                SandboxSdkError::HttpTransport(format!("SSE GET {url} failed: {err}"))
            })?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(SandboxSdkError::from_daemon_response(
                status.as_u16(),
                &body,
            ));
        }

        let (tx, rx) = mpsc::channel(128);
        let reader_task = tokio::spawn(async move {
            let mut stream = resp.bytes_stream();
            let mut parser = SseFrameParser::default();

            while let Some(chunk_res) = stream.next().await {
                match chunk_res {
                    Ok(bytes) => {
                        match parser.push(&bytes) {
                            Ok(events) => {
                                for evt in events {
                                    if tx.send(Ok(evt)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(err) => {
                                let _ = tx.send(Err(err)).await;
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        let _ = tx
                            .send(Err(SandboxSdkError::SseProtocol(format!(
                                "SSE stream transport error: {err}"
                            ))))
                            .await;
                        return;
                    }
                }
            }
        });

        Ok(SandboxEventStream { rx, reader_task })
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&'static str, String)],
    ) -> Result<T, SandboxSdkError> {
        let mut parsed_url = Url::parse(&format!("{}{}", self.base_url, path))
            .map_err(|err| SandboxSdkError::InvalidArgument(format!("invalid request URL: {err}")))?;
        if !query.is_empty() {
            let mut pairs = parsed_url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        let url_str = parsed_url.as_str().to_string();
        let resp = self
            .http
            .get(parsed_url)
            .send()
            .await
            .map_err(|err| SandboxSdkError::HttpTransport(format!("GET {url_str} failed: {err}")))?;
        decode_json_response(resp, &url_str).await
    }

    async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, SandboxSdkError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .post(&url)
            .json(body)
            .send()
            .await
            .map_err(|err| SandboxSdkError::HttpTransport(format!("POST {url} failed: {err}")))?;
        decode_json_response(resp, &url).await
    }
}

fn build_loopback_clients(
    token: &str,
    request_timeout: Duration,
) -> Result<(reqwest::Client, reqwest::Client), SandboxSdkError> {
    let mut headers = HeaderMap::new();
    let auth_val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|err| {
        SandboxSdkError::InvalidArgument(format!("invalid Bearer token header value: {err}"))
    })?;
    headers.insert(AUTHORIZATION, auth_val);

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .default_headers(headers.clone())
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .timeout(request_timeout)
        .build()
        .map_err(|err| {
            SandboxSdkError::HttpTransport(format!("failed to build loopback HTTP client: {err}"))
        })?;

    // SSE connections stay open indefinitely; apply only a connect timeout.
    let sse_http = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .default_headers(headers)
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .build()
        .map_err(|err| {
            SandboxSdkError::HttpTransport(format!("failed to build loopback SSE client: {err}"))
        })?;

    Ok((http, sse_http))
}

async fn decode_json_response<T: DeserializeOwned>(
    resp: reqwest::Response,
    url: &str,
) -> Result<T, SandboxSdkError> {
    let status = resp.status();
    let text = resp.text().await.map_err(|err| {
        SandboxSdkError::HttpTransport(format!("failed to read response body from {url}: {err}"))
    })?;
    if !status.is_success() {
        return Err(SandboxSdkError::from_daemon_response(
            status.as_u16(),
            &text,
        ));
    }
    serde_json::from_str(&text).map_err(SandboxSdkError::Json)
}

async fn read_handshake_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<DaemonHandshake, String> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|err| format!("failed reading daemon stdout: {err}"))?;
        if n == 0 {
            return Err("daemon stdout closed before emitting readiness handshake".to_string());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(handshake) = serde_json::from_str::<DaemonHandshake>(trimmed) {
            return Ok(handshake);
        }
    }
}

fn validate_handshake(handshake: &DaemonHandshake) -> Result<(), SandboxSdkError> {
    if !handshake.protocol_version.starts_with("1.")
        || !is_valid_version(&handshake.protocol_version)
    {
        return Err(SandboxSdkError::HandshakeInvalid(format!(
            "unsupported daemon protocolVersion '{}' (expected 1.x semver, e.g. 1.0.0 or 1.1.0)",
            handshake.protocol_version
        )));
    }
    let _ = validate_loopback_url(&handshake.url)?;
    if handshake.token.trim().is_empty() {
        return Err(SandboxSdkError::HandshakeInvalid(
            "daemon handshake returned empty Bearer token".to_string(),
        ));
    }
    Ok(())
}

fn read_stderr_tail(stderr_tail: &Arc<StdMutex<Vec<u8>>>) -> String {
    stderr_tail
        .lock()
        .map(|buf| String::from_utf8_lossy(&buf).trim().to_string())
        .unwrap_or_default()
}

async fn terminate_child_gracefully(child: &mut Child, pid: u32) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }

    #[cfg(unix)]
    {
        if pid > 0 {
            unsafe {
                let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
            if tokio::time::timeout(Duration::from_millis(1500), child.wait())
                .await
                .is_ok()
            {
                return;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }

    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

#[derive(Default)]
struct SseFrameParser {
    line_buf: Vec<u8>,
    event_name: Option<String>,
    event_id: Option<String>,
    data_lines: Vec<String>,
    accumulated_bytes: usize,
}

impl SseFrameParser {
    fn push(&mut self, chunk: &[u8]) -> Result<Vec<SandboxEvent>, SandboxSdkError> {
        let mut events = Vec::new();
        for &byte in chunk {
            if byte == b'\n' {
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                let line = String::from_utf8(std::mem::take(&mut self.line_buf)).map_err(|err| {
                    SandboxSdkError::SseProtocol(format!("invalid UTF-8 in SSE stream: {err}"))
                })?;
                if let Some(evt) = self.process_line(&line)? {
                    events.push(evt);
                }
            } else {
                self.line_buf.push(byte);
                if self.line_buf.len() > MAX_SSE_EVENT_BYTES {
                    return Err(SandboxSdkError::SseProtocol(format!(
                        "SSE line exceeded maximum allowed size ({MAX_SSE_EVENT_BYTES} bytes)"
                    )));
                }
            }
        }
        Ok(events)
    }

    fn process_line(&mut self, line: &str) -> Result<Option<SandboxEvent>, SandboxSdkError> {
        if line.is_empty() {
            return self.flush_event();
        }
        if line.starts_with(':') {
            // Comment / heartbeat line.
            return Ok(None);
        }

        let (field, raw_val) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        self.accumulated_bytes = self.accumulated_bytes.saturating_add(raw_val.len());
        if self.accumulated_bytes > MAX_SSE_EVENT_BYTES {
            return Err(SandboxSdkError::SseProtocol(format!(
                "SSE event exceeded maximum allowed size ({MAX_SSE_EVENT_BYTES} bytes)"
            )));
        }

        match field {
            "event" => {
                self.event_name = Some(raw_val.to_string());
            }
            "id" => {
                if !raw_val.contains('\0') {
                    self.event_id = Some(raw_val.to_string());
                }
            }
            "data" => {
                self.data_lines.push(raw_val.to_string());
            }
            _ => {}
        }
        Ok(None)
    }

    fn flush_event(&mut self) -> Result<Option<SandboxEvent>, SandboxSdkError> {
        let had_data = !self.data_lines.is_empty();
        let event_name = self.event_name.take();
        let event_id = self.event_id.take();
        let data_lines = std::mem::take(&mut self.data_lines);
        self.accumulated_bytes = 0;

        if !had_data {
            return Ok(None);
        }

        let raw_data = data_lines.join("\n");
        let parsed_data = serde_json::from_str::<Value>(&raw_data)
            .unwrap_or(Value::String(raw_data));

        Ok(Some(SandboxEvent {
            id: event_id,
            event: event_name.unwrap_or_else(|| "message".to_string()),
            data: parsed_data,
        }))
    }
}
