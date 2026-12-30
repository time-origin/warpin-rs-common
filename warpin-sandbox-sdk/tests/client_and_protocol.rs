use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_stream::wrappers::UnboundedReceiverStream;

use warpin_sandbox_sdk::{
    AxNode, ConsoleMessage, DomElementSummary, DomSummary, ERR_NON_LOOPBACK_URL_FORBIDDEN,
    ERR_OS_PERMISSION_REQUIRED, ERR_PATH_OUTSIDE_PROJECT, IsolationMode, LogEntry, LogStream,
    LogStreamFilter, NetworkFailure, OsPermissionGuide, ProcessListResult, ProcessLogSlice,
    ProcessLogsQuery, ProcessStartRequest, ProcessStartResult, ProcessState, ProcessStopRequest,
    ProcessStopResult, ProcessSummary, ProcessWaitReadyRequest, ProcessWaitReadyResult, Rect,
    ResolutionTier, SandboxClient, SandboxEventKind, SandboxHealth, SandboxSdkError,
    SessionCleanupResult, SessionDiagnostics, SimulatorTab, SnapshotListResult, SnapshotRecord,
    SnapshotRecordRequest, SnapshotRecordResult, SnapshotVerdict, SpawnDaemonOptions, UiAction,
    UiActionRequest, UiActionResult, UiActionTarget, UiAxTreeRequest, UiAxTreeResult,
    UiWebProbeRequest, UiWebProbeResult, UiWindowCaptureRequest, UiWindowCaptureResult, Viewport,
    WebPageMetrics, WindowCloseRequest, WindowCloseResult, WindowFocus, WindowOpenRequest,
    WindowOpenResult, validate_loopback_bind_addr, validate_loopback_url,
};

const TEST_TOKEN: &str = "warpin-test-bearer-token-256bit";
const SAMPLE_PNG: &[u8] = b"\x89PNG\r\n\x1a\nmock-png-bytes";

type CapturedLogQuery = (Option<u64>, Option<usize>, Option<String>);
type SseSender = tokio::sync::mpsc::UnboundedSender<Result<Event, Infallible>>;

#[derive(Clone)]
struct MockDaemonState {
    expected_token: String,
    session_owner: String,
    last_log_query: Arc<Mutex<Option<CapturedLogQuery>>>,
    permission_denied_for_window: Arc<Mutex<bool>>,
    sse_tx: Arc<Mutex<Option<SseSender>>>,
}

fn check_auth(headers: &HeaderMap, expected: &str) -> Result<(), Response> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if auth == Some(&format!("Bearer {expected}")) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": {
                    "code": "UNAUTHORIZED",
                    "message": "missing or invalid Bearer token"
                }
            })),
        )
            .into_response())
    }
}

fn check_session(sid: &str, expected: &str) -> Result<(), Response> {
    if sid == expected {
        Ok(())
    } else {
        Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": {
                    "code": "NOT_FOUND",
                    "message": format!("session '{sid}' not found")
                }
            })),
        )
            .into_response())
    }
}

#[derive(Deserialize)]
struct LogsQueryParams {
    cursor: Option<u64>,
    max_bytes: Option<usize>,
    stream: Option<String>,
}

async fn spawn_mock_daemon(
    state: MockDaemonState,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/v1/health",
            get(|State(st): State<MockDaemonState>, headers: HeaderMap| async move {
                if let Err(resp) = check_auth(&headers, &st.expected_token) {
                    return resp;
                }
                Json(SandboxHealth {
                    status: "ok".to_string(),
                    protocol_version: "1.0.0".to_string(),
                    app_version: "0.1.0".to_string(),
                    window_open: false,
                    window_pid: None,
                    active_process_count: Some(1),
                })
                .into_response()
            }),
        )
        .route(
            "/v1/sessions/{sid}/processes",
            post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>,
                 Json(req): Json<ProcessStartRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    if req.cwd.as_deref() == Some("/etc/outside") {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({
                                "error": {
                                    "code": ERR_PATH_OUTSIDE_PROJECT,
                                    "message": "cwd escapes workspace root"
                                }
                            })),
                        )
                            .into_response();
                    }
                    Json(ProcessStartResult {
                        process_id: "proc-1".to_string(),
                        session_id: Some(sid),
                        pid: 4242,
                        pgid: Some(4242),
                        allocated_port: if req.allocate_port { Some(43123) } else { None },
                        started_at_ms: 1_700_000_000_000,
                        state: ProcessState::Running,
                        isolation_mode: req.isolation_mode,
                    })
                    .into_response()
                },
            )
            .get(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(ProcessListResult {
                        processes: vec![ProcessSummary {
                            process_id: "proc-1".to_string(),
                            session_id: Some(sid),
                            command: "node".to_string(),
                            args: vec!["server.js".to_string()],
                            cwd: Some("/workspace".to_string()),
                            pid: 4242,
                            pgid: Some(4242),
                            allocated_port: Some(43123),
                            started_at_ms: 1_700_000_000_000,
                            ended_at_ms: None,
                            uptime_ms: 500,
                            state: ProcessState::Running,
                            exit_code: None,
                            isolation_mode: Some(IsolationMode::StandardProcessGroup),
                        }],
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/processes/{pid}/wait-ready",
            post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path((sid, _pid)): Path<(String, String)>,
                 Json(_req): Json<ProcessWaitReadyRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(ProcessWaitReadyResult {
                        ready: true,
                        elapsed_ms: 120,
                        http_status: Some(200),
                        matched_line: None,
                        exit_code: None,
                        tail_logs: "Server listening on 127.0.0.1:43123".to_string(),
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/processes/{pid}/logs",
            get(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path((sid, pid)): Path<(String, String)>,
                 Query(q): Query<LogsQueryParams>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    *st.last_log_query.lock().unwrap() = Some((q.cursor, q.max_bytes, q.stream));
                    Json(ProcessLogSlice {
                        process_id: pid,
                        entries: vec![LogEntry {
                            seq: 11,
                            stream: LogStream::Stderr,
                            timestamp_ms: 1_700_000_000_500,
                            text: "warning: sample stderr".to_string(),
                        }],
                        next_cursor: 12,
                        earliest_cursor: 1,
                        dropped_bytes: 0,
                        truncated: false,
                        state: ProcessState::Running,
                        exit_code: None,
                        uptime_ms: 550,
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/processes/{pid}/stop",
            post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path((sid, pid)): Path<(String, String)>,
                 Json(req): Json<ProcessStopRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(ProcessStopResult {
                        process_id: Some(pid),
                        stopped: true,
                        state: Some(ProcessState::Stopped),
                        exit_code: Some(0),
                        killed_pids_count: 2,
                        forced_sigkill: req.force.unwrap_or(false),
                        duration_ms: 85,
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/ui/web-probe",
            post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>,
                 Json(req): Json<UiWebProbeRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    if !req.url.starts_with("http://127.0.0.1") {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({
                                "code": ERR_NON_LOOPBACK_URL_FORBIDDEN,
                                "message": "non-loopback URL blocked"
                            })),
                        )
                            .into_response();
                    }
                    Json(UiWebProbeResult {
                        snapshot_id: Some("snap-web-1".to_string()),
                        title: "Demo App".to_string(),
                        final_url: req.url,
                        viewport: Some(req.viewport.unwrap_or_default()),
                        http_status: Some(200),
                        console_errors: vec![ConsoleMessage {
                            level: "error".to_string(),
                            text: "Uncaught ReferenceError".to_string(),
                            url: Some("http://127.0.0.1:43123/app.js".to_string()),
                            line_number: Some(12),
                            timestamp_ms: Some(1_700_000_000_900),
                        }],
                        failed_requests: vec![NetworkFailure {
                            url: "http://127.0.0.1:43123/api/data".to_string(),
                            method: Some("GET".to_string()),
                            status: Some(500),
                            error_text: "HTTP 500".to_string(),
                            resource_type: Some("fetch".to_string()),
                        }],
                        dom_summary: Some(DomSummary {
                            elements: vec![DomElementSummary {
                                selector: "#submit-btn".to_string(),
                                tag: "button".to_string(),
                                role: Some("button".to_string()),
                                text: "Submit".to_string(),
                                rect: Rect {
                                    x: 10.0,
                                    y: 20.0,
                                    width: 120.0,
                                    height: 40.0,
                                },
                                visible: true,
                                disabled: false,
                            }],
                            total_interactive_found: 1,
                            truncated: false,
                        }),
                        layout_warnings: vec!["horizontal overflow detected".to_string()],
                        metrics: Some(WebPageMetrics {
                            load_ms: 42,
                            dom_content_loaded_ms: Some(25.5),
                            scroll_width: 1400.0,
                            client_width: 1280.0,
                            scroll_height: 800.0,
                            client_height: 800.0,
                        }),
                        screenshot_png_base64: Some("iVBORw0KGgo=".to_string()),
                        screenshot_sha256: Some(
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                .to_string(),
                        ),
                        screenshot_width: Some(1280),
                        screenshot_height: Some(800),
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/ui/window-capture",
            post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>,
                 Json(_req): Json<UiWindowCaptureRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    if *st.permission_denied_for_window.lock().unwrap() {
                        let guide = OsPermissionGuide {
                            platform: "mac_os".to_string(),
                            permission: "screen_recording".to_string(),
                            status: "denied".to_string(),
                            action_kind: "open_system_settings".to_string(),
                            can_open_settings: true,
                            requires_app_restart: true,
                            settings_uri: Some(
                                "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
                                    .to_string(),
                            ),
                            title: "Screen Recording Required".to_string(),
                            summary: "Enable Screen Recording for Warpin Sandbox.".to_string(),
                            steps: vec!["Open System Settings".to_string()],
                            fallback_tips: vec!["Restart Warpin Sandbox after granting.".to_string()],
                        };
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({
                                "error": {
                                    "code": ERR_OS_PERMISSION_REQUIRED,
                                    "message": "macOS Screen Recording permission is required",
                                    "osPermissionGuide": guide
                                }
                            })),
                        )
                            .into_response();
                    }
                    Json(UiWindowCaptureResult {
                        snapshot_id: Some("snap-win-1".to_string()),
                        window_id: 901,
                        owner_pid: 4242,
                        title: "Native Demo".to_string(),
                        bounds: Rect {
                            x: 0.0,
                            y: 0.0,
                            width: 800.0,
                            height: 600.0,
                        },
                        image_width: 800,
                        image_height: 600,
                        screenshot_png_base64: Some("iVBORw0KGgo=".to_string()),
                        screenshot_sha256: Some(
                            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                                .to_string(),
                        ),
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/ui/ax-tree",
            post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>,
                 Json(_req): Json<UiAxTreeRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(UiAxTreeResult {
                        target_pid: 4242,
                        window_title: "Native Demo".to_string(),
                        nodes: vec![AxNode {
                            ax_path: "0/1".to_string(),
                            role: "AXButton".to_string(),
                            subrole: None,
                            title: Some("Run".to_string()),
                            label: Some("Run".to_string()),
                            value: None,
                            enabled: Some(true),
                            focused: Some(false),
                            frame: None,
                            actions: vec!["AXPress".to_string()],
                        }],
                        truncated: false,
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/ui/action",
            post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>,
                 Json(req): Json<UiActionRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(UiActionResult {
                        ok: true,
                        detail: format!("executed {:?}", req.target),
                        final_url: req.url,
                        target_pid: req.target_pid,
                        eval_result: Some(json!({"clicked": true})),
                        console_errors: vec![],
                        failed_requests: vec![],
                        snapshot_id: Some("snap-act-1".to_string()),
                        screenshot_png_base64: Some("iVBORw0KGgo=".to_string()),
                        screenshot_sha256: None,
                        screenshot_width: Some(1280),
                        screenshot_height: Some(800),
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/snapshots",
            get(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(SnapshotListResult {
                        snapshots: vec![SnapshotRecord {
                            snapshot_id: "snap-web-1".to_string(),
                            process_id: Some("proc-1".to_string()),
                            kind: Some("web_probe".to_string()),
                            label: Some("before-fix".to_string()),
                            note: Some("overflow on banner".to_string()),
                            verdict: Some(SnapshotVerdict::Fail),
                            url: Some("http://127.0.0.1:43123/".to_string()),
                            title: Some("Demo App".to_string()),
                            sha256: None,
                            width: Some(1280),
                            height: Some(800),
                            captured_at: Some("2026-12-30T10:30:00Z".to_string()),
                            created_at_ms: Some(1_700_000_001_000),
                            image_url: Some(
                                "/v1/sessions/sess-alpha/snapshots/snap-web-1/image".to_string(),
                            ),
                        }],
                        latest_diagnostics: Some(SessionDiagnostics::default()),
                        latest_ax_tree: None,
                        os_permission_guide: None,
                    })
                    .into_response()
                },
            )
            .post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>,
                 Json(req): Json<SnapshotRecordRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(SnapshotRecordResult {
                        snapshot: SnapshotRecord {
                            snapshot_id: req
                                .snapshot_id
                                .unwrap_or_else(|| "snap-web-1".to_string()),
                            process_id: Some("proc-1".to_string()),
                            kind: Some("web_probe".to_string()),
                            label: req.label,
                            note: req.note,
                            verdict: req.verdict,
                            url: None,
                            title: None,
                            sha256: None,
                            width: Some(1280),
                            height: Some(800),
                            captured_at: Some("2026-12-30T10:31:00Z".to_string()),
                            created_at_ms: Some(1_700_000_002_000),
                            image_url: None,
                        },
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/snapshots/{snap_id}/image",
            get(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path((sid, _snap_id)): Path<(String, String)>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    (StatusCode::OK, [(header::CONTENT_TYPE, "image/png")], SAMPLE_PNG)
                        .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/window/open",
            post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>,
                 Json(req): Json<WindowOpenRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(WindowOpenResult {
                        opened: true,
                        already_open: false,
                        window_pid: Some(9988),
                        focus: Some(WindowFocus {
                            session_id: sid,
                            process_id: req.process_id,
                            port: req.port,
                            tab: req.tab,
                            label: req.label,
                        }),
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/window/close",
            post(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>,
                 Json(req): Json<WindowCloseRequest>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(WindowCloseResult {
                        closed: true,
                        stopped_processes: req.stop_processes,
                        stopped_processes_count: Some(if req.stop_processes { 1 } else { 0 }),
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}",
            delete(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    Json(SessionCleanupResult {
                        session_id: Some(sid),
                        cleaned: true,
                        stopped_processes_count: Some(1),
                    })
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sessions/{sid}/events",
            get(
                |State(st): State<MockDaemonState>,
                 headers: HeaderMap,
                 Path(sid): Path<String>| async move {
                    if let Err(resp) = check_auth(&headers, &st.expected_token) {
                        return resp;
                    }
                    if let Err(resp) = check_session(&sid, &st.session_owner) {
                        return resp;
                    }
                    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                    let _ = tx.send(Ok(Event::default()
                        .id("evt-1")
                        .event("process_started")
                        .data(r#"{"processId":"proc-1","port":43123}"#)));
                    let _ = tx.send(Ok(Event::default().comment("heartbeat")));
                    let _ = tx.send(Ok(Event::default()
                        .id("evt-2")
                        .event("snapshot_added")
                        .data(r#"{"snapshotId":"snap-web-1"}"#)));
                    *st.sse_tx.lock().unwrap() = Some(tx);
                    Sse::new(UnboundedReceiverStream::new(rx)).into_response()
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

#[test]
fn loopback_url_and_bind_guards_block_non_loopback() {
    assert!(validate_loopback_url("http://127.0.0.1:8080").is_ok());
    assert!(validate_loopback_url("http://localhost:8080").is_ok());
    assert!(validate_loopback_url("http://[::1]:8080").is_ok());

    for bad in [
        "http://0.0.0.0:8080",
        "http://example.com:8080",
        "http://192.168.1.10:8080",
        "https://127.0.0.1:8080",
        "http://user:pass@127.0.0.1:8080",
    ] {
        let err = validate_loopback_url(bad).unwrap_err();
        assert_eq!(err.code(), ERR_NON_LOOPBACK_URL_FORBIDDEN, "for url {bad}");
    }

    assert!(validate_loopback_bind_addr("127.0.0.1:0").is_ok());
    assert!(validate_loopback_bind_addr("[::1]:0").is_ok());
    assert!(validate_loopback_bind_addr("localhost:9000").is_ok());
    assert_eq!(
        validate_loopback_bind_addr("0.0.0.0:8080")
            .unwrap_err()
            .code(),
        ERR_NON_LOOPBACK_URL_FORBIDDEN
    );
}

#[tokio::test]
async fn client_exercises_all_v1_endpoints_auth_401_403_404_and_sse() {
    let state = MockDaemonState {
        expected_token: TEST_TOKEN.to_string(),
        session_owner: "sess-alpha".to_string(),
        last_log_query: Arc::new(Mutex::new(None)),
        permission_denied_for_window: Arc::new(Mutex::new(false)),
        sse_tx: Arc::new(Mutex::new(None)),
    };
    let (addr, server) = spawn_mock_daemon(state.clone()).await;
    let url = format!("http://{addr}");

    // Non-loopback connect rejected locally before network call.
    assert_eq!(
        SandboxClient::connect("http://evil.example.com:8080", TEST_TOKEN)
            .unwrap_err()
            .code(),
        ERR_NON_LOOPBACK_URL_FORBIDDEN
    );

    // Wrong Bearer token -> HTTP 401 preserved cleanly.
    let bad_auth = SandboxClient::connect(&url, "wrong-token").unwrap();
    let err_401 = bad_auth.health().await.unwrap_err();
    assert!(err_401.is_unauthorized());
    assert_eq!(err_401.http_status(), Some(401));

    let client = SandboxClient::connect(&url, TEST_TOKEN).unwrap();
    assert!(!client.is_owned());

    // Path traversal segment rejected client-side.
    let bad_sid = client.list_processes("../other").await.unwrap_err();
    assert_eq!(bad_sid.code(), "INVALID_ARGUMENT");

    // Cross-session access -> HTTP 404 preserved cleanly.
    let err_404 = client.list_processes("sess-beta").await.unwrap_err();
    assert!(err_404.is_not_found());
    assert_eq!(err_404.http_status(), Some(404));

    // 1. GET /v1/health
    let health = client.health().await.unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.protocol_version, "1.0.0");
    assert_eq!(health.active_process_count, Some(1));

    // 2. POST /v1/sessions/{sid}/processes (+ ERR_PATH_OUTSIDE_PROJECT 403 check)
    let path_err = client
        .start_process(
            "sess-alpha",
            &ProcessStartRequest {
                command: "node".to_string(),
                cwd: Some("/etc/outside".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(path_err.is_forbidden());
    assert_eq!(path_err.code(), ERR_PATH_OUTSIDE_PROJECT);

    let started = client
        .start_process(
            "sess-alpha",
            &ProcessStartRequest {
                command: "node".to_string(),
                args: vec!["server.js".to_string()],
                cwd: Some("/workspace".to_string()),
                worktree_rel_path: None,
                env: BTreeMap::from([("NODE_ENV".to_string(), "test".to_string())]),
                allocate_port: true,
                isolation_mode: Some(IsolationMode::StandardProcessGroup),
                isolated_home: Some(true),
                max_lifetime_secs: Some(300),
            },
        )
        .await
        .unwrap();
    assert_eq!(started.process_id, "proc-1");
    assert_eq!(started.allocated_port, Some(43123));

    // 3. GET /v1/sessions/{sid}/processes
    let listed = client.list_processes("sess-alpha").await.unwrap();
    assert_eq!(listed.processes.len(), 1);
    assert_eq!(listed.processes[0].command, "node");

    // 4. POST /v1/sessions/{sid}/processes/{pid}/wait-ready
    let ready = client
        .wait_ready(
            "sess-alpha",
            "proc-1",
            &ProcessWaitReadyRequest::http("http://127.0.0.1:43123/health", Some(5_000)),
        )
        .await
        .unwrap();
    assert!(ready.ready);
    assert_eq!(ready.http_status, Some(200));

    // 5. GET /v1/sessions/{sid}/processes/{pid}/logs
    let logs = client
        .read_logs(
            "sess-alpha",
            "proc-1",
            &ProcessLogsQuery {
                cursor: Some(10),
                max_bytes: Some(4096),
                stream: Some(LogStreamFilter::Stderr),
            },
        )
        .await
        .unwrap();
    assert_eq!(logs.next_cursor, 12);
    assert_eq!(logs.entries.len(), 1);
    assert_eq!(
        *state.last_log_query.lock().unwrap(),
        Some((Some(10), Some(4096), Some("stderr".to_string())))
    );

    // 7. POST /v1/sessions/{sid}/ui/web-probe (+ non-loopback daemon 403)
    let non_loopback_probe_err = client
        .web_probe(
            "sess-alpha",
            &UiWebProbeRequest {
                url: "https://example.com".to_string(),
                process_id: None,
                viewport: None,
                viewport_width: None,
                viewport_height: None,
                wait_ms: None,
                capture_screenshot: Some(true),
                full_page: None,
                resolution: None,
                label: None,
            },
        )
        .await
        .unwrap_err();
    assert!(non_loopback_probe_err.is_forbidden());
    assert_eq!(non_loopback_probe_err.code(), ERR_NON_LOOPBACK_URL_FORBIDDEN);

    let probe = client
        .web_probe(
            "sess-alpha",
            &UiWebProbeRequest {
                url: "http://127.0.0.1:43123/".to_string(),
                process_id: Some("proc-1".to_string()),
                viewport: Some(Viewport {
                    width: 1280,
                    height: 800,
                }),
                viewport_width: None,
                viewport_height: None,
                wait_ms: Some(250),
                capture_screenshot: Some(true),
                full_page: Some(false),
                resolution: Some(ResolutionTier::Medium),
                label: Some("before-fix".to_string()),
            },
        )
        .await
        .unwrap();
    assert_eq!(probe.snapshot_id.as_deref(), Some("snap-web-1"));
    assert_eq!(probe.console_errors.len(), 1);
    assert_eq!(probe.failed_requests.len(), 1);

    // 8. POST /v1/sessions/{sid}/ui/window-capture (success + ERR_OS_PERMISSION_REQUIRED round-trip)
    let capture = client
        .window_capture(
            "sess-alpha",
            &UiWindowCaptureRequest {
                process_id: "proc-1".to_string(),
                window_title_contains: Some("Native".to_string()),
                resolution: Some(ResolutionTier::High),
                label: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(capture.window_id, 901);

    *state.permission_denied_for_window.lock().unwrap() = true;
    let perm_err = client
        .window_capture(
            "sess-alpha",
            &UiWindowCaptureRequest {
                process_id: "proc-1".to_string(),
                window_title_contains: None,
                resolution: None,
                label: None,
            },
        )
        .await
        .unwrap_err();
    assert!(perm_err.is_forbidden());
    assert!(perm_err.is_os_permission_required());
    assert_eq!(perm_err.code(), ERR_OS_PERMISSION_REQUIRED);
    let guide = perm_err
        .os_permission_guide()
        .expect("must preserve osPermissionGuide");
    assert_eq!(guide.platform, "mac_os");
    assert_eq!(guide.permission, "screen_recording");
    assert!(guide.can_open_settings);
    assert!(guide
        .settings_uri
        .as_deref()
        .unwrap()
        .contains("Privacy_ScreenCapture"));

    // 9. POST /v1/sessions/{sid}/ui/ax-tree
    let ax = client
        .ax_tree(
            "sess-alpha",
            &UiAxTreeRequest {
                process_id: "proc-1".to_string(),
                target_pid: Some(4242),
                max_depth: Some(6),
                max_nodes: Some(150),
            },
        )
        .await
        .unwrap();
    assert_eq!(ax.nodes.len(), 1);
    assert_eq!(ax.nodes[0].role, "AXButton");

    // 10. POST /v1/sessions/{sid}/ui/action
    let act = client
        .ui_action(
            "sess-alpha",
            &UiActionRequest {
                target: UiActionTarget::Web,
                process_id: Some("proc-1".to_string()),
                url: Some("http://127.0.0.1:43123/".to_string()),
                target_pid: None,
                action: UiAction::Click {
                    selector: Some("#submit-btn".to_string()),
                    x: None,
                    y: None,
                },
                wait_after_ms: Some(100),
                capture_after: Some(true),
                resolution: Some(ResolutionTier::Medium),
                label: Some("after-click".to_string()),
            },
        )
        .await
        .unwrap();
    assert!(act.ok);
    assert_eq!(act.snapshot_id.as_deref(), Some("snap-act-1"));

    // 11. GET /v1/sessions/{sid}/snapshots & 11b. GET .../image
    let snaps = client.list_snapshots("sess-alpha").await.unwrap();
    assert_eq!(snaps.snapshots.len(), 1);
    let png = client
        .get_snapshot_image("sess-alpha", "snap-web-1")
        .await
        .unwrap();
    assert_eq!(png, SAMPLE_PNG);

    // 12. POST /v1/sessions/{sid}/snapshots
    let recorded = client
        .record_snapshot(
            "sess-alpha",
            &SnapshotRecordRequest {
                snapshot_id: Some("snap-web-1".to_string()),
                verdict: Some(SnapshotVerdict::Pass),
                label: Some("after-fix".to_string()),
                note: Some("overflow resolved".to_string()),
            },
        )
        .await
        .unwrap();
    assert_eq!(recorded.snapshot.verdict, Some(SnapshotVerdict::Pass));
    assert_eq!(recorded.snapshot.label.as_deref(), Some("after-fix"));

    // 13. POST /v1/sessions/{sid}/window/open
    let win_open = client
        .open_window(
            "sess-alpha",
            &WindowOpenRequest {
                process_id: Some("proc-1".to_string()),
                port: Some(43123),
                tab: Some(SimulatorTab::Live),
                label: Some("Live Preview".to_string()),
            },
        )
        .await
        .unwrap();
    assert!(win_open.opened);
    assert_eq!(win_open.window_pid, Some(9988));
    assert_eq!(win_open.focus.as_ref().unwrap().tab, Some(SimulatorTab::Live));

    // 14. POST /v1/sessions/{sid}/window/close
    let win_close = client
        .close_window(
            "sess-alpha",
            &WindowCloseRequest {
                stop_processes: false,
            },
        )
        .await
        .unwrap();
    assert!(win_close.closed);
    assert_eq!(win_close.stopped_processes_count, Some(0));

    // 16. GET /v1/sessions/{sid}/events (401/404 enforcement + live SSE delivery)
    let sse_401 = bad_auth
        .subscribe_events("sess-alpha")
        .await
        .err()
        .expect("wrong token must fail SSE with 401");
    assert!(sse_401.is_unauthorized());
    let sse_404 = client
        .subscribe_events("sess-beta")
        .await
        .err()
        .expect("cross-session SSE must fail with 404");
    assert!(sse_404.is_not_found());

    let mut events = client.subscribe_events("sess-alpha").await.unwrap();
    let evt1 = tokio::time::timeout(Duration::from_secs(3), events.next_event())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(evt1.id.as_deref(), Some("evt-1"));
    assert_eq!(evt1.kind(), SandboxEventKind::ProcessStarted);
    assert_eq!(evt1.data["port"], 43123);

    // Also verify `futures::Stream` implementation works seamlessly.
    let evt2 = tokio::time::timeout(Duration::from_secs(3), events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(evt2.id.as_deref(), Some("evt-2"));
    assert_eq!(evt2.kind(), SandboxEventKind::SnapshotAdded);

    // Push a live runtime event while connected.
    if let Some(tx) = state.sse_tx.lock().unwrap().as_ref() {
        let _ = tx.send(Ok(Event::default()
            .id("evt-3")
            .event("window_focus")
            .data(r#"{"tab":"compare"}"#)));
    }
    let evt3 = tokio::time::timeout(Duration::from_secs(3), events.next_event())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(evt3.kind(), SandboxEventKind::WindowFocus);
    assert_eq!(evt3.data["tab"], "compare");
    events.close();

    // 6. POST /v1/sessions/{sid}/processes/{pid}/stop
    let stopped = client
        .stop_process(
            "sess-alpha",
            "proc-1",
            &ProcessStopRequest {
                force: Some(false),
                grace_ms: Some(1000),
            },
        )
        .await
        .unwrap();
    assert!(stopped.stopped);
    assert_eq!(stopped.killed_pids_count, 2);

    // 15. DELETE /v1/sessions/{sid}
    let cleaned = client.delete_session("sess-alpha").await.unwrap();
    assert!(cleaned.cleaned);
    assert_eq!(cleaned.session_id.as_deref(), Some("sess-alpha"));

    // Verify flat SnapshotRecordResult deserialization tolerance as well.
    let flat_snap: SnapshotRecordResult = serde_json::from_value(json!({
        "snapshotId": "snap-flat",
        "verdict": "info"
    }))
    .unwrap();
    assert_eq!(flat_snap.snapshot.snapshot_id, "snap-flat");
    assert_eq!(flat_snap.snapshot.verdict, Some(SnapshotVerdict::Info));

    server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn spawn_parses_handshake_verifies_args_and_cleans_up_on_drop_and_shutdown() {
    use std::os::unix::fs::PermissionsExt;

    let state = MockDaemonState {
        expected_token: TEST_TOKEN.to_string(),
        session_owner: "sess-spawn".to_string(),
        last_log_query: Arc::new(Mutex::new(None)),
        permission_denied_for_window: Arc::new(Mutex::new(false)),
        sse_tx: Arc::new(Mutex::new(None)),
    };
    let (addr, server) = spawn_mock_daemon(state).await;

    let tmp = tempfile::TempDir::new().unwrap();
    let args_log = tmp.path().join("args.txt");
    let script_path = tmp.path().join("fake-warpin-sandbox.sh");
    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$@" > "{args_log}"
echo "non-json startup banner"
printf '{{"protocolVersion":"1.0.0","url":"http://{addr}","token":"{TEST_TOKEN}","pid":%d,"appVersion":"0.1.0","windowAvailable":true}}\n' "$$"
trap 'exit 0' TERM INT
while true; do sleep 0.2; done
"#,
        args_log = args_log.display(),
        addr = addr,
    );
    std::fs::write(&script_path, script).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Test 1: Spawn + health + explicit shutdown() terminates child cleanly.
    let mut opts = SpawnDaemonOptions::new(&script_path);
    opts.workspace_root = Some(tmp.path().to_path_buf());
    opts.owner_pid = Some(std::process::id());
    let client = SandboxClient::spawn(opts).await.unwrap();
    assert!(client.is_owned());
    let child_pid = client.handshake().unwrap().pid;
    assert!(child_pid > 0);

    let health = client.health().await.unwrap();
    assert_eq!(health.status, "ok");

    let recorded_args = std::fs::read_to_string(&args_log).unwrap();
    assert!(recorded_args.contains("serve"));
    assert!(recorded_args.contains("--mode=http"));
    assert!(recorded_args.contains("--bind=127.0.0.1:0"));
    assert!(recorded_args.contains("--workspace-root="));
    assert!(recorded_args.contains("--owner-pid="));

    client.shutdown().await.unwrap();
    assert!(wait_for_pid_exit(child_pid, Duration::from_secs(2)).await);

    // Test 2: Spawn + Drop (without calling shutdown()) also kills child cleanly (no zombie leak).
    let client2 = SandboxClient::spawn(SpawnDaemonOptions::new(&script_path))
        .await
        .unwrap();
    let child_pid2 = client2.handshake().unwrap().pid;
    assert_eq!(client2.health().await.unwrap().status, "ok");
    drop(client2);
    assert!(wait_for_pid_exit(child_pid2, Duration::from_secs(2)).await);

    // Test 3: Spawn rejecting a non-loopback handshake URL kills the spawned process immediately.
    let evil_script = tmp.path().join("evil-handshake.sh");
    std::fs::write(
        &evil_script,
        r#"#!/bin/sh
printf '{"protocolVersion":"1.0.0","url":"http://evil.example.com:9999","token":"abc","pid":%d,"appVersion":"0.1.0","windowAvailable":false}\n' "$$"
while true; do sleep 0.2; done
"#,
    )
    .unwrap();
    std::fs::set_permissions(&evil_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let err = SandboxClient::spawn(SpawnDaemonOptions::new(&evil_script))
        .await
        .unwrap_err();
    assert!(matches!(err, SandboxSdkError::NonLoopbackUrlForbidden(_)));

    // Test 4: Spawn timeout cleans up hung child process.
    let slow_script = tmp.path().join("slow-handshake.sh");
    std::fs::write(&slow_script, "#!/bin/sh\nsleep 10\n").unwrap();
    std::fs::set_permissions(&slow_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut timeout_opts = SpawnDaemonOptions::new(&slow_script);
    timeout_opts.startup_timeout = Duration::from_millis(150);
    let err = SandboxClient::spawn(timeout_opts).await.unwrap_err();
    assert_eq!(err.code(), "HANDSHAKE_TIMEOUT");

    // Test 5: Premature exit reports HANDSHAKE_INVALID with captured stderr.
    let crash_script = tmp.path().join("crash-handshake.sh");
    std::fs::write(&crash_script, "#!/bin/sh\necho 'fatal boot err' >&2\nexit 2\n").unwrap();
    std::fs::set_permissions(&crash_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let err = SandboxClient::spawn(SpawnDaemonOptions::new(&crash_script))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "HANDSHAKE_INVALID");
    assert!(err.to_string().contains("fatal boot err"));

    server.abort();
}

#[cfg(unix)]
async fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
        if !alive {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[test]
fn daemon_error_envelope_parser_supports_nested_and_flat_formats() {
    let nested = SandboxSdkError::from_daemon_response(
        403,
        r#"{"error":{"code":"ERR_PATH_OUTSIDE_PROJECT","message":"escaped","details":{"path":"/etc"}}}"#,
    );
    assert_eq!(nested.http_status(), Some(403));
    assert_eq!(nested.code(), ERR_PATH_OUTSIDE_PROJECT);

    let flat = SandboxSdkError::from_daemon_response(
        401,
        r#"{"code":"UNAUTHORIZED","message":"bad token"}"#,
    );
    assert!(flat.is_unauthorized());
    assert_eq!(flat.code(), "UNAUTHORIZED");

    let plain = SandboxSdkError::from_daemon_response(404, "not found");
    assert!(plain.is_not_found());
    assert_eq!(plain.code(), "NOT_FOUND");
    let _v: Value = json!({"ok": true});
}

#[test]
fn wire_compatibility_with_warpin_sandbox_serve_payloads() {
    // 1. UiActionRequest serializes to flat wire fields expected by warpin-sandbox serve.
    let click_req = UiActionRequest {
        target: UiActionTarget::Web,
        process_id: Some("proc-1".to_string()),
        url: Some("http://127.0.0.1:43123/".to_string()),
        target_pid: None,
        action: UiAction::Click {
            selector: Some("#go".to_string()),
            x: None,
            y: None,
        },
        wait_after_ms: Some(300),
        capture_after: Some(true),
        resolution: Some(ResolutionTier::Medium),
        label: Some("click-go".to_string()),
    };
    let click_val = serde_json::to_value(&click_req).unwrap();
    assert_eq!(click_val["target"], "web");
    assert_eq!(click_val["action"], "click");
    assert_eq!(click_val["selector"], "#go");
    assert_eq!(click_val["timeoutMs"], 300);

    // 2. UiWebProbeResult accepts array-style domSummary + ConsoleErrorView aliases from warpin-sandbox serve.
    let probe: UiWebProbeResult = serde_json::from_value(json!({
        "snapshotId": "snap-1",
        "title": "App",
        "finalUrl": "http://127.0.0.1:43123/",
        "consoleErrors": [{ "level": "error", "message": "boom", "source": "app.js", "line": 7 }],
        "failedRequests": [{ "url": "http://127.0.0.1:43123/api", "status": 500, "errorText": null }],
        "domSummary": [{ "selector": "#go", "tag": "button", "text": null, "rect": null, "visible": true, "disabled": false }],
        "layoutWarnings": []
    }))
    .unwrap();
    assert_eq!(probe.console_errors[0].text, "boom");
    assert_eq!(probe.console_errors[0].url.as_deref(), Some("app.js"));
    assert_eq!(probe.console_errors[0].line_number, Some(7));
    assert_eq!(probe.dom_summary.as_ref().unwrap().elements.len(), 1);

    // 3. WindowCloseResult & SessionCleanupResult accept warpin-sandbox serve field names.
    let closed: WindowCloseResult = serde_json::from_value(json!({
        "closed": true,
        "stoppedProcesses": true,
        "stoppedCount": 2
    }))
    .unwrap();
    assert!(closed.closed);
    assert!(closed.stopped_processes);
    assert_eq!(closed.stopped_processes_count, Some(2));

    let deleted: SessionCleanupResult = serde_json::from_value(json!({
        "sessionId": "sess-1",
        "deleted": true,
        "stoppedProcesses": 3
    }))
    .unwrap();
    assert!(deleted.cleaned);
    assert_eq!(deleted.stopped_processes_count, Some(3));

    // 4. Dual compatibility keys emitted simultaneously by real warpin-sandbox serve must NEVER fail with duplicate field!
    let dual_delete: SessionCleanupResult = serde_json::from_value(json!({
        "sessionId": "sess-1",
        "cleaned": true,
        "deleted": true,
        "stoppedProcesses": 2,
        "stoppedProcessesCount": 2
    }))
    .unwrap();
    assert!(dual_delete.cleaned);
    assert_eq!(dual_delete.stopped_processes_count, Some(2));

    let dual_close: WindowCloseResult = serde_json::from_value(json!({
        "closed": true,
        "stoppedProcesses": true,
        "stoppedCount": 1,
        "stoppedProcessesCount": 1
    }))
    .unwrap();
    assert!(dual_close.closed);
    assert_eq!(dual_close.stopped_processes_count, Some(1));

    let dual_console: ConsoleMessage = serde_json::from_value(json!({
        "level": "error",
        "message": "ReferenceError",
        "text": "ReferenceError",
        "source": "http://127.0.0.1:8080/app.js",
        "url": "http://127.0.0.1:8080/app.js",
        "line": 14,
        "lineNumber": 14
    }))
    .unwrap();
    assert_eq!(dual_console.text, "ReferenceError");
    assert_eq!(dual_console.line_number, Some(14));

    let dual_snapshot: SnapshotRecord = serde_json::from_value(json!({
        "snapshotId": "snap-9",
        "id": "snap-9",
        "sourceKind": "web",
        "kind": "web",
        "label": "check",
        "verdict": "warning",
        "summary": "minor layout shift",
        "note": "minor layout shift",
        "imagePath": "/v1/sessions/s1/snapshots/snap-9/image",
        "imageUrl": "/v1/sessions/s1/snapshots/snap-9/image",
        "screenshotSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "screenshotWidth": 1280,
        "width": 1280,
        "screenshotHeight": 800,
        "height": 800
    }))
    .unwrap();
    assert_eq!(dual_snapshot.snapshot_id, "snap-9");
    assert_eq!(dual_snapshot.verdict, Some(SnapshotVerdict::Warning));
    assert_eq!(
        dual_snapshot.image_url.as_deref(),
        Some("/v1/sessions/s1/snapshots/snap-9/image")
    );

    // 5. IsolationMode accepts real daemon wire strings ("standard", "strict_seatbelt", "strict_seatbelt_macos", "strict_seatbelt_mac_os").
    let proc_view: ProcessStartResult = serde_json::from_value(json!({
        "processId": "p-1",
        "sessionId": "s-1",
        "pid": 1234,
        "pgid": 1234,
        "state": "running",
        "startedAtMs": 1700000000000_i64,
        "isolationMode": "standard"
    }))
    .unwrap();
    assert_eq!(
        proc_view.isolation_mode,
        Some(IsolationMode::StandardProcessGroup)
    );
    assert_eq!(
        serde_json::to_value(IsolationMode::StandardProcessGroup).unwrap(),
        json!("standard")
    );
    assert_eq!(
        serde_json::to_value(IsolationMode::StrictSeatbeltMacOs).unwrap(),
        json!("strict_seatbelt")
    );
    for strict_variant in [
        "strict_seatbelt",
        "strict_seatbelt_macos",
        "strict_seatbelt_mac_os",
        "strict",
    ] {
        let parsed: IsolationMode = serde_json::from_value(json!(strict_variant)).unwrap();
        assert_eq!(parsed, IsolationMode::StrictSeatbeltMacOs);
    }
}
