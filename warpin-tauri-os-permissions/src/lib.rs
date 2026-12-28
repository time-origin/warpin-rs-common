//! Thin independent Tauri v2 plugin wrapping [`warpin_os_permissions`].
//!
//! Exposes 5 IPC commands under plugin `"warpin-os-permissions"` (`plugin:warpin-os-permissions|<cmd>`):
//! - `detect_platform`
//! - `probe_permission`
//! - `get_permission_guide`
//! - `open_permission_settings`
//! - `request_permission`

pub mod config;

use tauri::{Manager, State, WebviewWindow};

pub use config::{CallerCheckFn, ERR_CALLER_UNAUTHORIZED, PLUGIN_NAME, TauriOsPermissionsConfig};
pub use warpin_os_permissions::{
    ERR_INVALID_SETTINGS_URI, ERR_OPEN_SETTINGS_FAILED, ERR_REQUEST_FAILED,
    ERR_UNSUPPORTED_PERMISSION, ERR_UNSUPPORTED_PLATFORM, GuideActionKind,
    HarmonyOsPermissionBridge, HarmonyOsPermissionProvider, LinuxPermissionProvider,
    MacOsPermissionProvider, OpenSettingsResult, OsPermissionKind, OsPermissionManager,
    OsPermissionProvider, OsPlatform, PermissionContext, PermissionError, PermissionGuide,
    PermissionProbeResult, PermissionStatus, PlatformDetectionResult, WindowsPermissionProvider,
    detect_current_platform,
};

/// Command names registered under plugin `"warpin-os-permissions"`.
pub const PLUGIN_COMMANDS: &[&str] = &[
    "detect_platform",
    "probe_permission",
    "get_permission_guide",
    "open_permission_settings",
    "request_permission",
];

/// Standalone Tauri command handlers exported for both plugin registration and custom host wiring.
pub mod commands {
    use super::*;

    /// Returns the detected runtime OS platform and its supported permission kinds.
    #[tauri::command]
    pub fn detect_platform<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriOsPermissionsConfig<R>>,
    ) -> Result<PlatformDetectionResult, String> {
        config.check_caller(&window)?;
        Ok(config.manager().detect_platform())
    }

    /// Probes the current authorization status for `permission`.
    #[tauri::command]
    pub fn probe_permission<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriOsPermissionsConfig<R>>,
        permission: OsPermissionKind,
    ) -> Result<PermissionProbeResult, String> {
        config.check_caller(&window)?;
        Ok(config.manager().probe(permission))
    }

    /// Generates a localized, contextual permission guide for `permission`.
    #[tauri::command]
    #[allow(clippy::too_many_arguments)]
    pub fn get_permission_guide<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriOsPermissionsConfig<R>>,
        permission: OsPermissionKind,
        locale: Option<String>,
        app_name: Option<String>,
        file_name: Option<String>,
        media_category: Option<String>,
    ) -> Result<PermissionGuide, String> {
        config.check_caller(&window)?;

        let effective_app_name = app_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| config.app_name())
            .unwrap_or_default();

        let effective_locale = locale
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| config.default_locale());

        let mut ctx = PermissionContext::new(effective_app_name).with_locale(effective_locale);
        if let Some(name) = file_name.filter(|s| !s.trim().is_empty()) {
            ctx = ctx.with_file_name(name);
        }
        if let Some(category) = media_category.filter(|s| !s.trim().is_empty()) {
            ctx = ctx.with_media_category(category);
        }

        Ok(config.manager().guide(permission, &ctx))
    }

    /// Opens the OS System Settings pane for `permission` using the provider's hardcoded URI allowlist.
    #[tauri::command]
    pub async fn open_permission_settings<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriOsPermissionsConfig<R>>,
        permission: OsPermissionKind,
    ) -> Result<OpenSettingsResult, String> {
        config.check_caller(&window)?;
        let manager = config.manager().clone();
        tauri::async_runtime::spawn_blocking(move || manager.open_settings(permission))
            .await
            .map_err(|err| format!("{ERR_OPEN_SETTINGS_FAILED}: background task failed: {err}"))?
            .map_err(|err| err.to_string())
    }

    /// Triggers a sanctioned native permission prompt for `permission` when supported by the OS.
    #[tauri::command]
    pub async fn request_permission<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriOsPermissionsConfig<R>>,
        permission: OsPermissionKind,
    ) -> Result<PermissionProbeResult, String> {
        config.check_caller(&window)?;
        let manager = config.manager().clone();
        tauri::async_runtime::spawn_blocking(move || manager.request_permission(permission))
            .await
            .map_err(|err| format!("{ERR_REQUEST_FAILED}: background task failed: {err}"))?
            .map_err(|err| err.to_string())
    }
}

/// Initializes the `"warpin-os-permissions"` Tauri v2 plugin.
pub fn init<R: tauri::Runtime>(
    config: TauriOsPermissionsConfig<R>,
) -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new(PLUGIN_NAME)
        .invoke_handler(tauri::generate_handler![
            commands::detect_platform,
            commands::probe_permission,
            commands::get_permission_guide,
            commands::open_permission_settings,
            commands::request_permission,
        ])
        .setup(move |app, _api| {
            let fallback_name = app
                .config()
                .product_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| app.package_info().name.clone());
            let resolved_config = config.clone().with_fallback_app_name(fallback_name);
            app.manage(resolved_config);
            Ok(())
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tauri::test::{MockRuntime, get_ipc_response, mock_builder};
    use tauri::webview::InvokeRequest;
    use tauri::{Url, WebviewUrl, WebviewWindowBuilder};

    struct StubProvider;

    impl OsPermissionProvider for StubProvider {
        fn platform(&self) -> OsPlatform {
            OsPlatform::MacOs
        }

        fn supported_permissions(&self) -> &'static [OsPermissionKind] {
            &[
                OsPermissionKind::AppDataContainers,
                OsPermissionKind::Accessibility,
            ]
        }

        fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult {
            PermissionProbeResult {
                platform: OsPlatform::MacOs,
                permission: kind,
                status: PermissionStatus::Denied,
                is_authoritative: true,
                detail: Some("stub probe".to_string()),
            }
        }

        fn guide(&self, kind: OsPermissionKind, ctx: &PermissionContext) -> PermissionGuide {
            MacOsPermissionProvider::new().guide(kind, ctx)
        }

        fn open_settings(
            &self,
            kind: OsPermissionKind,
        ) -> Result<OpenSettingsResult, PermissionError> {
            Ok(OpenSettingsResult {
                platform: OsPlatform::MacOs,
                permission: kind,
                opened: true,
                settings_uri: Some(
                    MacOsPermissionProvider::settings_uri_for(kind).to_string(),
                ),
                error: None,
            })
        }

        fn request_permission(
            &self,
            kind: OsPermissionKind,
        ) -> Result<PermissionProbeResult, PermissionError> {
            Ok(PermissionProbeResult {
                platform: OsPlatform::MacOs,
                permission: kind,
                status: PermissionStatus::Granted,
                is_authoritative: true,
                detail: Some("stub prompt granted".to_string()),
            })
        }
    }

    fn make_request(cmd: &str, body: serde_json::Value) -> InvokeRequest {
        let local_url = if cfg!(any(windows, target_os = "android")) {
            "http://tauri.localhost"
        } else {
            "tauri://localhost"
        };
        InvokeRequest {
            cmd: format!("plugin:{PLUGIN_NAME}|{cmd}"),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: Url::parse(local_url).unwrap(),
            body: tauri::ipc::InvokeBody::Json(body),
            headers: Default::default(),
            invoke_key: tauri::test::INVOKE_KEY.to_string(),
        }
    }

    fn build_mock_app(config: TauriOsPermissionsConfig<MockRuntime>) -> tauri::App<MockRuntime> {
        use std::collections::BTreeMap;
        use tauri::ipc::RuntimeAuthority;
        use tauri::utils::acl::{
            Permission,
            capability::Capability,
            manifest::Manifest,
            resolved::Resolved,
        };

        let permission: Permission = serde_json::from_value(serde_json::json!({
            "identifier": "allow-all",
            "commands": { "allow": PLUGIN_COMMANDS }
        }))
        .unwrap();
        let manifest = Manifest {
            permissions: [(permission.identifier.clone(), permission)].into(),
            ..Default::default()
        };
        let acl: BTreeMap<String, Manifest> = [(PLUGIN_NAME.to_string(), manifest)].into();
        let cap: Capability = serde_json::from_value(serde_json::json!({
            "identifier": "test-default",
            "windows": ["main", "untrusted"],
            "permissions": [format!("{PLUGIN_NAME}:allow-all")]
        }))
        .unwrap();
        let resolved = Resolved::resolve(
            &acl,
            [("test-default".to_string(), cap)].into(),
            tauri::utils::platform::Target::current(),
        )
        .unwrap();

        let mut context = tauri::test::mock_context(tauri::test::noop_assets());
        *context.runtime_authority_mut() = RuntimeAuthority::new(acl, resolved);

        let app = mock_builder()
            .plugin(init(config))
            .build(context)
            .expect("mock tauri app should build");
        WebviewWindowBuilder::new(&app, "main", WebviewUrl::default())
            .build()
            .expect("main window should build");
        WebviewWindowBuilder::new(&app, "untrusted", WebviewUrl::default())
            .build()
            .expect("untrusted window should build");
        app
    }

    #[test]
    fn all_five_commands_succeed_from_main_window_with_camel_case_wire_contract() {
        let manager = OsPermissionManager::new()
            .with_platform_override(OsPlatform::MacOs)
            .with_provider(Arc::new(StubProvider));
        let config = TauriOsPermissionsConfig::default()
            .with_app_name("WarpinTestApp")
            .with_manager(manager);
        let app = build_mock_app(config);
        let main = app.get_webview_window("main").unwrap();

        // 1. detect_platform
        let raw = get_ipc_response(&main, make_request("detect_platform", serde_json::json!({})))
            .expect("detect_platform should succeed");
        let detected: PlatformDetectionResult = raw.deserialize().unwrap();
        assert_eq!(detected.platform, OsPlatform::MacOs);
        assert_eq!(
            detected.supported_permissions,
            vec![
                OsPermissionKind::AppDataContainers,
                OsPermissionKind::Accessibility,
            ]
        );

        // 2. probe_permission
        let raw = get_ipc_response(
            &main,
            make_request(
                "probe_permission",
                serde_json::json!({ "permission": "accessibility" }),
            ),
        )
        .expect("probe_permission should succeed");
        let probed: PermissionProbeResult = raw.deserialize().unwrap();
        assert_eq!(probed.permission, OsPermissionKind::Accessibility);
        assert_eq!(probed.status, PermissionStatus::Denied);
        assert!(probed.is_authoritative);

        // 3. get_permission_guide with flat camelCase args (PDF document -> no copy-paste tip!)
        let raw = get_ipc_response(
            &main,
            make_request(
                "get_permission_guide",
                serde_json::json!({
                    "permission": "app_data_containers",
                    "locale": "zh-CN",
                    "fileName": "report.pdf",
                    "mediaCategory": "document"
                }),
            ),
        )
        .expect("get_permission_guide should succeed");
        let guide: PermissionGuide = raw.deserialize().unwrap();
        assert_eq!(guide.platform, OsPlatform::MacOs);
        assert_eq!(guide.permission, OsPermissionKind::AppDataContainers);
        assert!(guide.can_open_settings);
        assert!(guide.requires_app_restart);
        assert!(guide.summary.contains("WarpinTestApp"));
        assert!(guide.summary.contains("report.pdf"));
        let tips = guide.fallback_tips.join(" ");
        assert!(!tips.contains("Cmd+V") && !tips.contains("粘贴"));

        // 3b. get_permission_guide with explicit appName override & image mediaCategory
        let raw = get_ipc_response(
            &main,
            make_request(
                "get_permission_guide",
                serde_json::json!({
                    "permission": "app_data_containers",
                    "locale": "en",
                    "appName": "OverrideApp",
                    "fileName": "snap.png",
                    "mediaCategory": "image"
                }),
            ),
        )
        .expect("get_permission_guide override should succeed");
        let img_guide: PermissionGuide = raw.deserialize().unwrap();
        assert!(img_guide.summary.contains("OverrideApp"));
        assert!(img_guide.fallback_tips.join(" ").contains("Cmd+V"));

        // 4. open_permission_settings
        let raw = get_ipc_response(
            &main,
            make_request(
                "open_permission_settings",
                serde_json::json!({ "permission": "full_disk_access" }),
            ),
        )
        .expect("open_permission_settings should succeed");
        let opened: OpenSettingsResult = raw.deserialize().unwrap();
        assert!(opened.opened);
        assert_eq!(
            opened.settings_uri.as_deref(),
            Some("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
        );

        // 5. request_permission
        let raw = get_ipc_response(
            &main,
            make_request(
                "request_permission",
                serde_json::json!({ "permission": "accessibility" }),
            ),
        )
        .expect("request_permission should succeed");
        let requested: PermissionProbeResult = raw.deserialize().unwrap();
        assert_eq!(requested.status, PermissionStatus::Granted);
    }

    #[test]
    fn untrusted_window_is_rejected_on_every_command_and_custom_caller_check_works() {
        let manager = OsPermissionManager::new()
            .with_platform_override(OsPlatform::MacOs)
            .with_provider(Arc::new(StubProvider));
        let app = build_mock_app(TauriOsPermissionsConfig::default().with_manager(manager));
        let untrusted = app.get_webview_window("untrusted").unwrap();

        let requests = [
            ("detect_platform", serde_json::json!({})),
            (
                "probe_permission",
                serde_json::json!({ "permission": "accessibility" }),
            ),
            (
                "get_permission_guide",
                serde_json::json!({ "permission": "full_disk_access" }),
            ),
            (
                "open_permission_settings",
                serde_json::json!({ "permission": "full_disk_access" }),
            ),
            (
                "request_permission",
                serde_json::json!({ "permission": "accessibility" }),
            ),
        ];

        for (cmd, body) in requests {
            let err = get_ipc_response(&untrusted, make_request(cmd, body))
                .expect_err(&format!("{cmd} must reject untrusted window"));
            let msg = err.as_str().expect("error payload should be a JSON string");
            assert!(
                msg.starts_with(ERR_CALLER_UNAUTHORIZED),
                "expected {ERR_CALLER_UNAUTHORIZED} for {cmd}, got: {msg}"
            );
        }

        // Custom caller check can explicitly authorize a named secondary window.
        let custom_manager = OsPermissionManager::new()
            .with_platform_override(OsPlatform::Windows);
        let custom_app = build_mock_app(
            TauriOsPermissionsConfig::default()
                .with_manager(custom_manager)
                .with_caller_check(Arc::new(|w| {
                    if w.label() == "untrusted" {
                        Ok(())
                    } else {
                        Err(format!("{ERR_CALLER_UNAUTHORIZED}: denied"))
                    }
                })),
        );
        let allowed = custom_app.get_webview_window("untrusted").unwrap();
        let raw = get_ipc_response(
            &allowed,
            make_request("detect_platform", serde_json::json!({})),
        )
        .expect("custom caller check should allow 'untrusted'");
        let detected: PlatformDetectionResult = raw.deserialize().unwrap();
        assert_eq!(detected.platform, OsPlatform::Windows);
    }

    #[test]
    fn fallback_app_name_uses_package_name_when_not_configured() {
        let manager = OsPermissionManager::new()
            .with_platform_override(OsPlatform::Windows);
        let app = build_mock_app(TauriOsPermissionsConfig::default().with_manager(manager));
        let main = app.get_webview_window("main").unwrap();

        let raw = get_ipc_response(
            &main,
            make_request(
                "get_permission_guide",
                serde_json::json!({
                    "permission": "microphone",
                    "locale": "en"
                }),
            ),
        )
        .expect("get_permission_guide should succeed");
        let guide: PermissionGuide = raw.deserialize().unwrap();
        // Should fall back to the host Tauri app package name rather than generic "this app".
        assert!(!guide.summary.contains("this app"));
    }

    #[test]
    fn structured_provider_errors_propagate_over_ipc() {
        // Linux provider rejects open_permission_settings and request_permission with UNSUPPORTED_PLATFORM.
        let linux_manager = OsPermissionManager::new().with_platform_override(OsPlatform::Linux);
        let linux_app = build_mock_app(TauriOsPermissionsConfig::default().with_manager(linux_manager));
        let main = linux_app.get_webview_window("main").unwrap();

        let open_err = get_ipc_response(
            &main,
            make_request(
                "open_permission_settings",
                serde_json::json!({ "permission": "microphone" }),
            ),
        )
        .expect_err("linux open_permission_settings should reject");
        assert!(
            open_err
                .as_str()
                .unwrap()
                .starts_with(ERR_UNSUPPORTED_PLATFORM)
        );

        let req_err = get_ipc_response(
            &main,
            make_request(
                "request_permission",
                serde_json::json!({ "permission": "microphone" }),
            ),
        )
        .expect_err("linux request_permission should reject");
        assert!(
            req_err
                .as_str()
                .unwrap()
                .starts_with(ERR_UNSUPPORTED_PLATFORM)
        );

        // Windows provider rejects macOS-only AppDataContainers with UNSUPPORTED_PERMISSION.
        let win_manager = OsPermissionManager::new().with_platform_override(OsPlatform::Windows);
        let win_app = build_mock_app(TauriOsPermissionsConfig::default().with_manager(win_manager));
        let win_main = win_app.get_webview_window("main").unwrap();

        let perm_err = get_ipc_response(
            &win_main,
            make_request(
                "open_permission_settings",
                serde_json::json!({ "permission": "app_data_containers" }),
            ),
        )
        .expect_err("windows app_data_containers open_settings should reject");
        assert!(
            perm_err
                .as_str()
                .unwrap()
                .starts_with(ERR_UNSUPPORTED_PERMISSION)
        );
    }
}
