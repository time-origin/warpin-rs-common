//! Shared JSON envelope wire protocol, request DTOs, and pure dispatchers used by both
//! the C-ABI dynamic library (`cdylib`) and the synchronous CLI binary.

use serde::{Deserialize, Serialize};
use warpin_os_permissions_core::{
    OpenSettingsResult, OsPermissionKind, OsPermissionManager, OsPlatform, PermissionContext,
    PermissionError, PermissionGuide, PermissionProbeResult, PlatformDetectionResult,
};

/// Frozen C-ABI / JSON envelope protocol version.
pub const ABI_VERSION: &str = "1";

/// Canonical component identifier emitted by `version` / `warpin_perm_abi_version`.
pub const COMPONENT_NAME: &str = "warpin-os-permissions";

/// Crate semantic version compiled into this artifact.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Strict upper bound on incoming request JSON size (64 KiB).
pub const MAX_REQUEST_JSON_BYTES: usize = 65_536;

/// Error code for malformed requests, null/invalid UTF-8/oversized inputs, or invalid CLI flags.
pub const ERR_INVALID_REQUEST: &str = "INVALID_REQUEST";

/// Error code for unexpected internal failures or panics caught at the FFI boundary.
pub const ERR_INTERNAL: &str = "INTERNAL_ERROR";

/// Structured error body in `{"ok":false,"error":{"code":"...","message":"..."}}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Serialize)]
struct SuccessEnvelope<'a, T: Serialize> {
    ok: bool,
    data: &'a T,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    ok: bool,
    error: ErrorBodyRef<'a>,
}

#[derive(Serialize)]
struct ErrorBodyRef<'a> {
    code: &'a str,
    message: &'a str,
}

/// Version metadata payload returned by `warpin_perm_abi_version` and `warpin-os-permissions version`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbiVersionInfo {
    pub abi_version: String,
    pub crate_version: String,
    pub component: String,
}

impl AbiVersionInfo {
    /// Returns the compiled ABI and crate metadata for this library/CLI.
    pub fn current() -> Self {
        Self {
            abi_version: ABI_VERSION.to_string(),
            crate_version: CRATE_VERSION.to_string(),
            component: COMPONENT_NAME.to_string(),
        }
    }
}

/// Request payload for `probe`, `open_settings`, and `request`.
///
/// Uses `deny_unknown_fields` so caller-supplied fields such as arbitrary `settingsUri` or `uri`
/// are rejected immediately as `INVALID_REQUEST`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PermissionActionRequest {
    pub permission: OsPermissionKind,
    #[serde(default)]
    pub platform_override: Option<OsPlatform>,
}

/// Request payload for `guide`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PermissionGuideRequest {
    pub permission: OsPermissionKind,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub media_category: Option<String>,
    #[serde(default)]
    pub platform_override: Option<OsPlatform>,
}

impl PermissionGuideRequest {
    /// Converts this request DTO into its permission kind, optional platform override,
    /// and normalized [`PermissionContext`].
    pub fn into_parts(self) -> (OsPermissionKind, Option<OsPlatform>, PermissionContext) {
        let mut ctx = PermissionContext::new(self.app_name.unwrap_or_default());
        if let Some(locale) = self.locale.filter(|s| !s.trim().is_empty()) {
            ctx = ctx.with_locale(locale);
        }
        if let Some(file_name) = self.file_name.filter(|s| !s.trim().is_empty()) {
            ctx = ctx.with_file_name(file_name);
        }
        if let Some(media_category) = self.media_category.filter(|s| !s.trim().is_empty()) {
            ctx = ctx.with_media_category(media_category);
        }
        (self.permission, self.platform_override, ctx)
    }
}

/// Encodes a successful JSON envelope: `{"ok":true,"data":<data>}`.
pub fn encode_ok<T: Serialize>(data: &T) -> String {
    serde_json::to_string(&SuccessEnvelope { ok: true, data }).unwrap_or_else(|err| {
        encode_error(
            ERR_INTERNAL,
            &format!("failed to serialize success payload: {err}"),
        )
    })
}

/// Encodes an error JSON envelope: `{"ok":false,"error":{"code":"...","message":"..."}}`.
pub fn encode_error(code: &str, message: &str) -> String {
    serde_json::to_string(&ErrorEnvelope {
        ok: false,
        error: ErrorBodyRef { code, message },
    })
    .unwrap_or_else(|_| {
        r#"{"ok":false,"error":{"code":"INTERNAL_ERROR","message":"failed to serialize error envelope"}}"#
            .to_string()
    })
}

/// Encodes a [`PermissionError`] into the canonical error JSON envelope.
pub fn encode_permission_error(err: &PermissionError) -> String {
    let code = err.code();
    let rendered = err.to_string();
    let detail = rendered
        .strip_prefix(code)
        .and_then(|rest| rest.strip_prefix(": "))
        .unwrap_or(&rendered);
    encode_error(code, detail)
}

/// Builds an [`OsPermissionManager`] honoring an optional platform override.
pub fn build_manager(platform_override: Option<OsPlatform>) -> OsPermissionManager {
    let manager = OsPermissionManager::new();
    match platform_override {
        Some(platform) => manager.with_platform_override(platform),
        None => manager,
    }
}

/// Parses a canonical `snake_case` [`OsPlatform`] identifier.
pub fn parse_platform(raw: &str) -> Result<OsPlatform, String> {
    match raw {
        "mac_os" => Ok(OsPlatform::MacOs),
        "windows" => Ok(OsPlatform::Windows),
        "harmony_os" => Ok(OsPlatform::HarmonyOs),
        "linux" => Ok(OsPlatform::Linux),
        "unknown" => Ok(OsPlatform::Unknown),
        other => Err(format!(
            "invalid platform '{other}': expected one of mac_os, windows, harmony_os, linux, unknown"
        )),
    }
}

/// Parses a canonical `snake_case` [`OsPermissionKind`] identifier.
pub fn parse_permission(raw: &str) -> Result<OsPermissionKind, String> {
    match raw {
        "full_disk_access" => Ok(OsPermissionKind::FullDiskAccess),
        "app_data_containers" => Ok(OsPermissionKind::AppDataContainers),
        "files_and_folders" => Ok(OsPermissionKind::FilesAndFolders),
        "accessibility" => Ok(OsPermissionKind::Accessibility),
        "screen_recording" => Ok(OsPermissionKind::ScreenRecording),
        "automation" => Ok(OsPermissionKind::Automation),
        "app_management" => Ok(OsPermissionKind::AppManagement),
        "microphone" => Ok(OsPermissionKind::Microphone),
        "camera" => Ok(OsPermissionKind::Camera),
        "notifications" => Ok(OsPermissionKind::Notifications),
        other => Err(format!(
            "invalid permission '{other}': expected one of full_disk_access, app_data_containers, files_and_folders, accessibility, screen_recording, automation, app_management, microphone, camera, notifications"
        )),
    }
}

fn parse_request_json<T: for<'de> Deserialize<'de>>(raw_json: &str) -> Result<T, String> {
    if raw_json.len() > MAX_REQUEST_JSON_BYTES {
        return Err(format!(
            "request_json exceeds maximum allowed size of {MAX_REQUEST_JSON_BYTES} bytes"
        ));
    }
    serde_json::from_str(raw_json).map_err(|err| format!("invalid request JSON: {err}"))
}

/// Dispatches `abi_version` and returns the JSON envelope string.
pub fn dispatch_abi_version() -> String {
    encode_ok(&AbiVersionInfo::current())
}

/// Dispatches `detect_platform` and returns the JSON envelope string.
pub fn dispatch_detect_platform(platform_override: Option<OsPlatform>) -> String {
    let result: PlatformDetectionResult = build_manager(platform_override).detect_platform();
    encode_ok(&result)
}

/// Dispatches a JSON `probe` request and returns the JSON envelope string.
pub fn dispatch_probe_json(raw_json: &str) -> String {
    match parse_request_json::<PermissionActionRequest>(raw_json) {
        Ok(req) => {
            let result: PermissionProbeResult =
                build_manager(req.platform_override).probe(req.permission);
            encode_ok(&result)
        }
        Err(msg) => encode_error(ERR_INVALID_REQUEST, &msg),
    }
}

/// Dispatches a JSON `guide` request and returns the JSON envelope string.
pub fn dispatch_guide_json(raw_json: &str) -> String {
    match parse_request_json::<PermissionGuideRequest>(raw_json) {
        Ok(req) => {
            let (permission, platform_override, ctx) = req.into_parts();
            let result: PermissionGuide =
                build_manager(platform_override).guide(permission, &ctx);
            encode_ok(&result)
        }
        Err(msg) => encode_error(ERR_INVALID_REQUEST, &msg),
    }
}

/// Dispatches a JSON `open_settings` request using the supplied manager.
pub(crate) fn dispatch_open_settings_with_manager(
    manager: &OsPermissionManager,
    raw_json: &str,
) -> String {
    match parse_request_json::<PermissionActionRequest>(raw_json) {
        Ok(req) => {
            let effective = match req.platform_override {
                Some(platform) => manager.clone().with_platform_override(platform),
                None => manager.clone(),
            };
            match effective.open_settings(req.permission) {
                Ok(result) => encode_ok::<OpenSettingsResult>(&result),
                Err(err) => encode_permission_error(&err),
            }
        }
        Err(msg) => encode_error(ERR_INVALID_REQUEST, &msg),
    }
}

/// Dispatches a JSON `open_settings` request and returns the JSON envelope string.
pub fn dispatch_open_settings_json(raw_json: &str) -> String {
    let manager = OsPermissionManager::new();
    dispatch_open_settings_with_manager(&manager, raw_json)
}

/// Dispatches a JSON `request` call using the supplied manager.
pub(crate) fn dispatch_request_with_manager(
    manager: &OsPermissionManager,
    raw_json: &str,
) -> String {
    match parse_request_json::<PermissionActionRequest>(raw_json) {
        Ok(req) => {
            let effective = match req.platform_override {
                Some(platform) => manager.clone().with_platform_override(platform),
                None => manager.clone(),
            };
            match effective.request_permission(req.permission) {
                Ok(result) => encode_ok::<PermissionProbeResult>(&result),
                Err(err) => encode_permission_error(&err),
            }
        }
        Err(msg) => encode_error(ERR_INVALID_REQUEST, &msg),
    }
}

/// Dispatches a JSON `request` call and returns the JSON envelope string.
pub fn dispatch_request_json(raw_json: &str) -> String {
    let manager = OsPermissionManager::new();
    dispatch_request_with_manager(&manager, raw_json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use warpin_os_permissions_core::{
        GuideActionKind, MacOsPermissionProvider, OsPermissionProvider, PermissionStatus,
    };

    struct MockOkProvider;

    impl OsPermissionProvider for MockOkProvider {
        fn platform(&self) -> OsPlatform {
            OsPlatform::MacOs
        }

        fn supported_permissions(&self) -> &'static [OsPermissionKind] {
            &[OsPermissionKind::Accessibility, OsPermissionKind::FullDiskAccess]
        }

        fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult {
            PermissionProbeResult {
                platform: OsPlatform::MacOs,
                permission: kind,
                status: PermissionStatus::Granted,
                is_authoritative: true,
                detail: Some("mock probe".to_string()),
            }
        }

        fn guide(&self, kind: OsPermissionKind, ctx: &PermissionContext) -> PermissionGuide {
            PermissionGuide {
                platform: OsPlatform::MacOs,
                permission: kind,
                status: PermissionStatus::Granted,
                action_kind: GuideActionKind::OpenSystemSettings,
                can_open_settings: true,
                requires_app_restart: false,
                settings_uri: Some(MacOsPermissionProvider::settings_uri_for(kind).to_string()),
                title: format!("Mock guide for {}", ctx.display_app_name()),
                summary: "Mock summary".to_string(),
                steps: vec!["Step 1".to_string()],
                fallback_tips: Vec::new(),
            }
        }

        fn open_settings(
            &self,
            kind: OsPermissionKind,
        ) -> Result<OpenSettingsResult, PermissionError> {
            Ok(OpenSettingsResult {
                platform: OsPlatform::MacOs,
                permission: kind,
                opened: true,
                settings_uri: Some(MacOsPermissionProvider::settings_uri_for(kind).to_string()),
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
                detail: Some("mock request granted".to_string()),
            })
        }
    }

    #[test]
    fn open_settings_and_request_happy_path_envelopes_match_contract() {
        let manager = OsPermissionManager::new()
            .with_platform_override(OsPlatform::MacOs)
            .with_provider(Arc::new(MockOkProvider));

        let open_json = dispatch_open_settings_with_manager(
            &manager,
            r#"{"permission":"full_disk_access","platformOverride":"mac_os"}"#,
        );
        let open_val: serde_json::Value = serde_json::from_str(&open_json).unwrap();
        assert_eq!(open_val["ok"], true);
        assert_eq!(open_val["data"]["platform"], "mac_os");
        assert_eq!(open_val["data"]["permission"], "full_disk_access");
        assert_eq!(open_val["data"]["opened"], true);
        assert_eq!(
            open_val["data"]["settingsUri"],
            "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
        );

        let req_json = dispatch_request_with_manager(
            &manager,
            r#"{"permission":"accessibility","platformOverride":"mac_os"}"#,
        );
        let req_val: serde_json::Value = serde_json::from_str(&req_json).unwrap();
        assert_eq!(req_val["ok"], true);
        assert_eq!(req_val["data"]["platform"], "mac_os");
        assert_eq!(req_val["data"]["permission"], "accessibility");
        assert_eq!(req_val["data"]["status"], "granted");
        assert_eq!(req_val["data"]["isAuthoritative"], true);
    }

    #[test]
    fn unknown_fields_such_as_arbitrary_settings_uri_are_rejected() {
        let injected = dispatch_open_settings_json(
            r#"{"permission":"full_disk_access","settingsUri":"https://evil.example.com"}"#,
        );
        let val: serde_json::Value = serde_json::from_str(&injected).unwrap();
        assert_eq!(val["ok"], false);
        assert_eq!(val["error"]["code"], ERR_INVALID_REQUEST);
    }

    #[test]
    fn platform_and_permission_parsers_cover_all_canonical_variants() {
        for platform in [
            OsPlatform::MacOs,
            OsPlatform::Windows,
            OsPlatform::HarmonyOs,
            OsPlatform::Linux,
            OsPlatform::Unknown,
        ] {
            assert_eq!(parse_platform(platform.as_str()).unwrap(), platform);
        }
        assert!(parse_platform("darwin").is_err());

        for &kind in OsPermissionKind::ALL {
            assert_eq!(parse_permission(kind.as_str()).unwrap(), kind);
        }
        assert!(parse_permission("root_access").is_err());
    }
}
