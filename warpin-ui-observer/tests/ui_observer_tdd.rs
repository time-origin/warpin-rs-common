use axum::http::StatusCode;
use axum::response::{Html, Redirect};
use axum::routing::get;
use axum::Router;
use tokio::net::TcpListener;
use warpin_ui_observer::{
    ERR_NON_LOOPBACK_URL_FORBIDDEN, ERR_UI_ACTION_FAILED, ResolutionTier, Viewport, WebActionSpec,
    WebCdpObserver, WebProbeSpec, WebUiAction, discover_browser_binary, validate_loopback_url,
};

#[cfg(target_os = "macos")]
mod macos_tests {
    use std::sync::Arc;
    use warpin_os_permissions::{
        GuideActionKind, OpenSettingsResult, OsPermissionKind, OsPermissionManager,
        OsPermissionProvider, OsPlatform, PermissionContext, PermissionError, PermissionGuide,
        PermissionProbeResult, PermissionStatus,
    };
    use warpin_ui_observer::{
        AxTreeSpec, ERR_OS_PERMISSION_REQUIRED, ERR_SANDBOX_WINDOW_NOT_FOUND, NativeActionSpec,
        NativeUiAction, NativeUiObserver, ResolutionTier, WindowCaptureSpec,
    };

    struct FixedStatusProvider {
        status: PermissionStatus,
    }

    impl OsPermissionProvider for FixedStatusProvider {
        fn platform(&self) -> OsPlatform {
            OsPlatform::MacOs
        }

        fn supported_permissions(&self) -> &'static [OsPermissionKind] {
            &[
                OsPermissionKind::ScreenRecording,
                OsPermissionKind::Accessibility,
            ]
        }

        fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult {
            PermissionProbeResult {
                platform: OsPlatform::MacOs,
                permission: kind,
                status: self.status,
                is_authoritative: true,
                detail: Some("test provider".into()),
            }
        }

        fn guide(&self, kind: OsPermissionKind, _ctx: &PermissionContext) -> PermissionGuide {
            PermissionGuide {
                platform: OsPlatform::MacOs,
                permission: kind,
                status: self.status,
                action_kind: GuideActionKind::OpenSystemSettings,
                can_open_settings: true,
                requires_app_restart: true,
                settings_uri: Some(
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
                        .into(),
                ),
                title: format!("Enable {kind}"),
                summary: "Permission required for window observation".into(),
                steps: vec!["Open System Settings".into()],
                fallback_tips: vec![],
            }
        }

        fn open_settings(
            &self,
            kind: OsPermissionKind,
        ) -> Result<OpenSettingsResult, PermissionError> {
            Ok(OpenSettingsResult {
                platform: OsPlatform::MacOs,
                permission: kind,
                opened: false,
                settings_uri: None,
                error: None,
            })
        }

        fn request_permission(
            &self,
            kind: OsPermissionKind,
        ) -> Result<PermissionProbeResult, PermissionError> {
            Ok(self.probe(kind))
        }
    }

    #[test]
    fn macos_strict_pid_tree_rejects_empty_and_non_matching_pids_without_fullscreen_fallback() {
        let mut mgr = OsPermissionManager::new().with_platform_override(OsPlatform::MacOs);
        mgr.register_provider(Arc::new(FixedStatusProvider {
            status: PermissionStatus::Granted,
        }));
        let observer = NativeUiObserver::with_permission_manager(mgr, PermissionContext::new("Test"));

        // 1. Empty allowed_pids rejected immediately.
        let err_empty = observer
            .capture_window(&WindowCaptureSpec {
                allowed_pids: vec![],
                window_title_contains: None,
                resolution: ResolutionTier::Medium,
            })
            .unwrap_err();
        assert_eq!(err_empty.code(), ERR_SANDBOX_WINDOW_NOT_FOUND);

        // 2. Bogus non-existent PID rejected even when real desktop windows exist on macOS!
        let err_non_matching = observer
            .capture_window(&WindowCaptureSpec {
                allowed_pids: vec![u32::MAX - 7],
                window_title_contains: None,
                resolution: ResolutionTier::Medium,
            })
            .unwrap_err();
        assert_eq!(err_non_matching.code(), ERR_SANDBOX_WINDOW_NOT_FOUND);

        // 3. AX tree and native actions also enforce allowed_pids strictly.
        let ax_err = observer
            .read_ax_tree(&AxTreeSpec {
                allowed_pids: vec![u32::MAX - 7],
                target_pid: Some(1),
                max_depth: 4,
                max_nodes: 50,
            })
            .unwrap_err();
        assert_eq!(ax_err.code(), ERR_SANDBOX_WINDOW_NOT_FOUND);

        let act_err = observer
            .perform_native_action(&NativeActionSpec {
                allowed_pids: vec![12345],
                target_pid: 99999,
                action: NativeUiAction::Press {
                    ax_path: "0/0".into(),
                },
                capture_after: false,
                resolution: ResolutionTier::Low,
            })
            .unwrap_err();
        assert_eq!(act_err.code(), ERR_SANDBOX_WINDOW_NOT_FOUND);

        // 4. Malformed ax_path is rejected cleanly before FFI traversal.
        let bad_path = observer
            .perform_native_action(&NativeActionSpec {
                allowed_pids: vec![std::process::id()],
                target_pid: std::process::id(),
                action: NativeUiAction::Press {
                    ax_path: "abc/def".into(),
                },
                capture_after: false,
                resolution: ResolutionTier::Low,
            })
            .unwrap_err();
        assert_eq!(bad_path.code(), warpin_ui_observer::ERR_UI_ACTION_FAILED);
    }

    #[test]
    fn macos_missing_tcc_permission_returns_structured_guide() {
        let mut mgr = OsPermissionManager::new().with_platform_override(OsPlatform::MacOs);
        mgr.register_provider(Arc::new(FixedStatusProvider {
            status: PermissionStatus::Denied,
        }));
        let observer =
            NativeUiObserver::with_permission_manager(mgr, PermissionContext::new("TestHost"));

        let screen_err = observer
            .capture_window(&WindowCaptureSpec {
                allowed_pids: vec![std::process::id()],
                window_title_contains: None,
                resolution: ResolutionTier::Medium,
            })
            .unwrap_err();
        assert_eq!(screen_err.code(), ERR_OS_PERMISSION_REQUIRED);
        let (kind, guide) = screen_err.permission_guide().unwrap();
        assert_eq!(kind, OsPermissionKind::ScreenRecording);
        assert!(guide.can_open_settings);
        assert!(guide.settings_uri.is_some());

        let ax_err = observer
            .read_ax_tree(&AxTreeSpec {
                allowed_pids: vec![std::process::id()],
                target_pid: Some(std::process::id()),
                max_depth: 6,
                max_nodes: 150,
            })
            .unwrap_err();
        assert_eq!(ax_err.code(), ERR_OS_PERMISSION_REQUIRED);
        let (ax_kind, _) = ax_err.permission_guide().unwrap();
        assert_eq!(ax_kind, OsPermissionKind::Accessibility);
    }
}

#[cfg(target_os = "windows")]
mod windows_tests {
    use warpin_ui_observer::{
        AxTreeSpec, ERR_SANDBOX_WINDOW_NOT_FOUND, ERR_UI_ACTION_FAILED, NativeActionSpec,
        NativeUiAction, NativeUiObserver, ResolutionTier, WindowCaptureSpec,
    };

    #[test]
    fn windows_strict_pid_tree_rejects_empty_and_non_matching_pids() {
        let observer = NativeUiObserver::new();

        let err_empty = observer
            .capture_window(&WindowCaptureSpec {
                allowed_pids: vec![],
                window_title_contains: None,
                resolution: ResolutionTier::Medium,
            })
            .unwrap_err();
        assert_eq!(err_empty.code(), ERR_SANDBOX_WINDOW_NOT_FOUND);

        let err_bogus = observer
            .capture_window(&WindowCaptureSpec {
                allowed_pids: vec![u32::MAX - 7],
                window_title_contains: None,
                resolution: ResolutionTier::Medium,
            })
            .unwrap_err();
        assert_eq!(err_bogus.code(), ERR_SANDBOX_WINDOW_NOT_FOUND);

        let ax_err = observer
            .read_ax_tree(&AxTreeSpec {
                allowed_pids: vec![u32::MAX - 7],
                target_pid: Some(1),
                max_depth: 4,
                max_nodes: 50,
            })
            .unwrap_err();
        assert_eq!(ax_err.code(), ERR_SANDBOX_WINDOW_NOT_FOUND);

        let act_err = observer
            .perform_native_action(&NativeActionSpec {
                allowed_pids: vec![12345],
                target_pid: 99999,
                action: NativeUiAction::Press {
                    ax_path: "0/0".into(),
                },
                capture_after: false,
                resolution: ResolutionTier::Low,
            })
            .unwrap_err();
        assert_eq!(act_err.code(), ERR_SANDBOX_WINDOW_NOT_FOUND);

        let bad_path = observer
            .perform_native_action(&NativeActionSpec {
                allowed_pids: vec![std::process::id()],
                target_pid: std::process::id(),
                action: NativeUiAction::Press {
                    ax_path: "abc/def".into(),
                },
                capture_after: false,
                resolution: ResolutionTier::Low,
            })
            .unwrap_err();
        assert_eq!(bad_path.code(), ERR_UI_ACTION_FAILED);
    }
}

#[tokio::test]
async fn cdp_probe_and_action_reject_non_loopback_urls_before_browser_launch() {
    let observer = WebCdpObserver::new();
    for bad in [
        "https://example.com",
        "http://10.0.0.1:8080",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,hi",
    ] {
        assert!(validate_loopback_url(bad).is_err());
        let err = observer
            .probe_web(WebProbeSpec {
                session_key: "ssrf-guard".into(),
                url: bad.into(),
                viewport: Viewport::default(),
                wait_ms: 100,
                capture_screenshot: false,
                full_page: false,
                resolution: ResolutionTier::Low,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), ERR_NON_LOOPBACK_URL_FORBIDDEN);

        let nav_err = observer
            .perform_web_action(WebActionSpec {
                session_key: "ssrf-guard".into(),
                url: None,
                action: WebUiAction::Navigate { url: bad.into() },
                wait_after_ms: 50,
                capture_after: false,
                resolution: ResolutionTier::Low,
            })
            .await
            .unwrap_err();
        assert_eq!(nav_err.code(), ERR_NON_LOOPBACK_URL_FORBIDDEN);
    }
}

#[tokio::test]
async fn real_headless_chrome_cdp_probe_console_500_click_and_png_validation() {
    if discover_browser_binary().is_err() {
        eprintln!("Skipping live headless Chrome CDP E2E: no Chrome/Chromium/Edge binary on host");
        return;
    }

    const TEST_HTML: &str = r#"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Warpin CDP Fixture</title></head>
<body style="margin:0; font-family: sans-serif;">
  <div style="width: 1800px; height: 40px; background: #eee;">Wide overflow banner</div>
  <h1>Fixture Page</h1>
  <input id="name-input" type="text" placeholder="Enter name" />
  <input id="pw-input" type="password" value="TOP_SECRET_PASSWORD_999" />
  <button id="action-btn">Click Me</button>
  <div id="status">idle</div>
  <script>
    console.error("BOOT_CONSOLE_ERR_1");
    fetch("/api/fail").catch(() => {});
    document.getElementById("action-btn").addEventListener("click", () => {
      const val = document.getElementById("name-input").value;
      document.getElementById("status").textContent = "clicked:" + val;
      console.error("CLICK_CONSOLE_ERR_2");
    });
  </script>
</body>
</html>"#;

    let app = Router::new()
        .route("/", get(|| async { Html(TEST_HTML) }))
        .route(
            "/api/fail",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        )
        .route(
            "/redirect-external",
            get(|| async { Redirect::temporary("http://example.com/") }),
        )
        .route(
            "/redirect-imds",
            get(|| async { Redirect::temporary("http://169.254.169.254/latest/meta-data/") }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let observer = WebCdpObserver::new();
    let base_url = format!("http://127.0.0.1:{}/", addr.port());

    let probe = observer
        .probe_web(WebProbeSpec {
            session_key: "cdp-e2e".into(),
            url: base_url.clone(),
            viewport: Viewport {
                width: 1280,
                height: 800,
            },
            wait_ms: 400,
            capture_screenshot: true,
            full_page: false,
            resolution: ResolutionTier::Medium,
        })
        .await
        .unwrap();

    assert_eq!(probe.title, "Warpin CDP Fixture");
    assert_eq!(probe.http_status, Some(200));
    assert!(
        probe
            .console_errors
            .iter()
            .any(|c| c.text.contains("BOOT_CONSOLE_ERR_1")),
        "expected BOOT_CONSOLE_ERR_1 in {:?}",
        probe.console_errors
    );
    assert!(
        probe
            .failed_requests
            .iter()
            .any(|r| r.status == Some(500) && r.url.contains("/api/fail")),
        "expected HTTP 500 /api/fail in {:?}",
        probe.failed_requests
    );
    assert!(
        probe
            .dom_summary
            .elements
            .iter()
            .any(|el| el.selector == "#action-btn"),
        "expected #action-btn in DOM summary: {:?}",
        probe.dom_summary.elements
    );
    // Password field value MUST never leak into DOM summary.
    assert!(
        probe
            .dom_summary
            .elements
            .iter()
            .all(|el| !el.text.contains("TOP_SECRET_PASSWORD_999")),
        "password input value leaked into DOM summary: {:?}",
        probe.dom_summary.elements
    );
    assert!(
        probe
            .layout_warnings
            .iter()
            .any(|w| w.contains("horizontal_overflow")),
        "expected horizontal_overflow warning in {:?}",
        probe.layout_warnings
    );

    let png = probe.screenshot_png.expect("expected screenshot PNG");
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(png.len() <= 2 * 1024 * 1024);

    // Fill input, then click button and verify state change + delta console error + post-action PNG.
    let fill_res = observer
        .perform_web_action(WebActionSpec {
            session_key: "cdp-e2e".into(),
            url: None,
            action: WebUiAction::Fill {
                selector: "#name-input".into(),
                text: "warpin".into(),
                clear_first: true,
            },
            wait_after_ms: 100,
            capture_after: false,
            resolution: ResolutionTier::Low,
        })
        .await
        .unwrap();
    assert!(fill_res.ok);

    let click_res = observer
        .perform_web_action(WebActionSpec {
            session_key: "cdp-e2e".into(),
            url: None,
            action: WebUiAction::Click {
                selector: Some("#action-btn".into()),
                x: None,
                y: None,
            },
            wait_after_ms: 200,
            capture_after: true,
            resolution: ResolutionTier::Low,
        })
        .await
        .unwrap();
    assert!(click_res.ok);
    assert!(
        click_res
            .console_errors
            .iter()
            .any(|c| c.text.contains("CLICK_CONSOLE_ERR_2")),
        "expected delta console error CLICK_CONSOLE_ERR_2 in {:?}",
        click_res.console_errors
    );
    assert!(
        click_res
            .screenshot_png
            .as_deref()
            .is_some_and(|b| b.starts_with(b"\x89PNG\r\n\x1a\n"))
    );

    let eval_res = observer
        .perform_web_action(WebActionSpec {
            session_key: "cdp-e2e".into(),
            url: None,
            action: WebUiAction::EvalReadonly {
                expression: "document.getElementById('status').textContent".into(),
            },
            wait_after_ms: 50,
            capture_after: false,
            resolution: ResolutionTier::Low,
        })
        .await
        .unwrap();
    assert_eq!(
        eval_res.eval_result.and_then(|v| v.as_str().map(str::to_string)),
        Some("clicked:warpin".to_string())
    );

    // EvalReadonly must reject side-effectful JS via CDP `throwOnSideEffect: true`.
    let side_effect_err = observer
        .perform_web_action(WebActionSpec {
            session_key: "cdp-e2e".into(),
            url: None,
            action: WebUiAction::EvalReadonly {
                expression: "document.title = 'mutated'".into(),
            },
            wait_after_ms: 50,
            capture_after: false,
            resolution: ResolutionTier::Low,
        })
        .await
        .unwrap_err();
    assert_eq!(side_effect_err.code(), ERR_UI_ACTION_FAILED);

    // Non-finite Scroll coordinates must be rejected.
    let nan_scroll_err = observer
        .perform_web_action(WebActionSpec {
            session_key: "cdp-e2e".into(),
            url: None,
            action: WebUiAction::Scroll {
                x: Some(f64::NAN),
                y: Some(0.0),
                selector: None,
            },
            wait_after_ms: 50,
            capture_after: false,
            resolution: ResolutionTier::Low,
        })
        .await
        .unwrap_err();
    assert_eq!(nan_scroll_err.code(), ERR_UI_ACTION_FAILED);

    // HTTP 302 redirect from loopback to external domain or cloud IMDS MUST be blocked pre-flight!
    for redir_path in ["/redirect-external", "/redirect-imds"] {
        let redir_err = observer
            .probe_web(WebProbeSpec {
                session_key: "cdp-e2e".into(),
                url: format!("http://127.0.0.1:{}{}", addr.port(), redir_path),
                viewport: Viewport::default(),
                wait_ms: 200,
                capture_screenshot: false,
                full_page: false,
                resolution: ResolutionTier::Low,
            })
            .await
            .unwrap_err();
        assert_eq!(
            redir_err.code(),
            ERR_NON_LOOPBACK_URL_FORBIDDEN,
            "expected pre-flight block on {redir_path}, got {redir_err:?}"
        );
    }

    // Session stays clean after blocked redirect and can still probe valid loopback pages.
    let recovery = observer
        .probe_web(WebProbeSpec {
            session_key: "cdp-e2e".into(),
            url: base_url,
            viewport: Viewport::default(),
            wait_ms: 150,
            capture_screenshot: false,
            full_page: false,
            resolution: ResolutionTier::Low,
        })
        .await
        .unwrap();
    assert_eq!(recovery.title, "Warpin CDP Fixture");

    assert!(observer.stop_session("cdp-e2e").await);
    server.abort();
}
