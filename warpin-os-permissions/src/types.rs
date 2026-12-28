//! Core cross-OS permission types, contextual guidance structures, and structured errors.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

use crate::platform::OsPlatform;

pub const ERR_UNSUPPORTED_PLATFORM: &str = "UNSUPPORTED_PLATFORM";
pub const ERR_UNSUPPORTED_PERMISSION: &str = "UNSUPPORTED_PERMISSION";
pub const ERR_INVALID_SETTINGS_URI: &str = "INVALID_SETTINGS_URI";
pub const ERR_OPEN_SETTINGS_FAILED: &str = "OPEN_SETTINGS_FAILED";
pub const ERR_REQUEST_FAILED: &str = "REQUEST_FAILED";

/// Normalized cross-OS system privacy permission categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsPermissionKind {
    FullDiskAccess,
    AppDataContainers,
    FilesAndFolders,
    Accessibility,
    ScreenRecording,
    Automation,
    AppManagement,
    Microphone,
    Camera,
    Notifications,
}

impl OsPermissionKind {
    /// All permission kinds defined by the SDK.
    pub const ALL: &'static [OsPermissionKind] = &[
        Self::FullDiskAccess,
        Self::AppDataContainers,
        Self::FilesAndFolders,
        Self::Accessibility,
        Self::ScreenRecording,
        Self::Automation,
        Self::AppManagement,
        Self::Microphone,
        Self::Camera,
        Self::Notifications,
    ];

    /// Returns the canonical `snake_case` identifier for this permission kind.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::FullDiskAccess => "full_disk_access",
            Self::AppDataContainers => "app_data_containers",
            Self::FilesAndFolders => "files_and_folders",
            Self::Accessibility => "accessibility",
            Self::ScreenRecording => "screen_recording",
            Self::Automation => "automation",
            Self::AppManagement => "app_management",
            Self::Microphone => "microphone",
            Self::Camera => "camera",
            Self::Notifications => "notifications",
        }
    }
}

impl fmt::Display for OsPermissionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Probe result status for an OS privacy permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionStatus {
    Granted,
    Denied,
    NotDetermined,
    Restricted,
    NotApplicable,
    Unsupported,
}

/// Primary remediation action recommended by a [`PermissionGuide`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuideActionKind {
    OpenSystemSettings,
    TriggerSystemPrompt,
    ManualStepsOnly,
    Unsupported,
}

/// Optional caller-provided context used to tailor localized guidance and fallback tips.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionContext {
    #[serde(default)]
    pub app_name: String,
    #[serde(default = "default_locale")]
    pub locale: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_category: Option<String>,
}

fn default_locale() -> String {
    "en".to_string()
}

impl Default for PermissionContext {
    fn default() -> Self {
        Self {
            app_name: String::new(),
            locale: default_locale(),
            file_name: None,
            media_category: None,
        }
    }
}

impl PermissionContext {
    /// Creates a new [`PermissionContext`] with the given application display name.
    pub fn new(app_name: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            ..Self::default()
        }
    }

    pub fn with_locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = locale.into();
        self
    }

    pub fn with_file_name(mut self, file_name: impl Into<String>) -> Self {
        self.file_name = Some(file_name.into());
        self
    }

    pub fn with_media_category(mut self, media_category: impl Into<String>) -> Self {
        self.media_category = Some(media_category.into());
        self
    }

    /// Returns `true` when the requested locale targets Chinese (`zh`, `zh-CN`, `zh-Hans`, etc.).
    pub fn is_zh(&self) -> bool {
        let lower = self.locale.trim().to_ascii_lowercase();
        lower == "zh" || lower.starts_with("zh-") || lower.starts_with("zh_")
    }

    /// Returns a sanitized display name for the application, falling back to a localized generic term.
    pub fn display_app_name(&self) -> String {
        let cleaned = sanitize_inline_label(&self.app_name);
        if !cleaned.is_empty() {
            cleaned
        } else if self.is_zh() {
            "当前应用".to_string()
        } else {
            "this app".to_string()
        }
    }

    /// Returns a sanitized single-line file name if present and non-empty.
    pub fn display_file_name(&self) -> Option<String> {
        self.file_name
            .as_deref()
            .map(sanitize_inline_label)
            .filter(|s| !s.is_empty())
    }

    /// Resolves the normalized media category (`"image"`, `"document"`, `"video"`, `"audio"`, or `"other"`).
    ///
    /// Explicit `media_category` takes precedence; if omitted or empty, infers conservatively from
    /// `file_name`'s extension. Never classifies unknown files as `"image"`.
    pub fn resolved_media_category(&self) -> Option<&'static str> {
        if let Some(raw) = self.media_category.as_deref() {
            match raw.trim().to_ascii_lowercase().as_str() {
                "image" | "img" | "photo" | "picture" => return Some("image"),
                "document" | "doc" | "pdf" | "text" | "spreadsheet" | "presentation" => {
                    return Some("document");
                }
                "video" | "movie" => return Some("video"),
                "audio" | "sound" | "voice" => return Some("audio"),
                "other" | "file" | "archive" | "binary" => return Some("other"),
                "" => {}
                _ => return Some("other"),
            }
        }

        let name = self.file_name.as_deref()?.trim();
        let ext = Path::new(name).extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tif" | "tiff" | "heic" | "heif"
            | "ico" | "avif" => Some("image"),
            "mp4" | "mov" | "m4v" | "webm" | "mkv" | "avi" | "wmv" | "flv" | "ts" => Some("video"),
            "mp3" | "wav" | "m4a" | "aac" | "flac" | "ogg" | "opus" | "wma" | "aiff" => {
                Some("audio")
            }
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "csv"
            | "json" | "xml" | "rtf" | "pages" | "numbers" | "key" | "zip" | "tar" | "gz" => {
                Some("document")
            }
            _ => Some("other"),
        }
    }
}

fn sanitize_inline_label(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Localized, actionable user guidance for granting or working around an OS permission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionGuide {
    pub platform: OsPlatform,
    pub permission: OsPermissionKind,
    pub status: PermissionStatus,
    pub action_kind: GuideActionKind,
    pub can_open_settings: bool,
    pub requires_app_restart: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_uri: Option<String>,
    pub title: String,
    pub summary: String,
    pub steps: Vec<String>,
    pub fallback_tips: Vec<String>,
}

/// Result of probing an OS permission state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionProbeResult {
    pub platform: OsPlatform,
    pub permission: OsPermissionKind,
    pub status: PermissionStatus,
    pub is_authoritative: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Result of attempting to open the OS System Settings page for a permission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSettingsResult {
    pub platform: OsPlatform,
    pub permission: OsPermissionKind,
    pub opened: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Platform detection summary including permissions supported by the active provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformDetectionResult {
    pub platform: OsPlatform,
    pub supported_permissions: Vec<OsPermissionKind>,
}

/// Structured error type returned by permission providers and the manager.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PermissionError {
    #[error("UNSUPPORTED_PLATFORM: {0}")]
    UnsupportedPlatform(String),

    #[error("UNSUPPORTED_PERMISSION: {0}")]
    UnsupportedPermission(String),

    #[error("INVALID_SETTINGS_URI: {0}")]
    InvalidSettingsUri(String),

    #[error("OPEN_SETTINGS_FAILED: {0}")]
    OpenSettingsFailed(String),

    #[error("REQUEST_FAILED: {0}")]
    RequestFailed(String),
}

impl PermissionError {
    /// Returns the stable machine-readable error code for this error variant.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedPlatform(_) => ERR_UNSUPPORTED_PLATFORM,
            Self::UnsupportedPermission(_) => ERR_UNSUPPORTED_PERMISSION,
            Self::InvalidSettingsUri(_) => ERR_INVALID_SETTINGS_URI,
            Self::OpenSettingsFailed(_) => ERR_OPEN_SETTINGS_FAILED,
            Self::RequestFailed(_) => ERR_REQUEST_FAILED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_serialize_to_expected_snake_case() {
        let kind_cases = [
            (OsPermissionKind::FullDiskAccess, "\"full_disk_access\""),
            (
                OsPermissionKind::AppDataContainers,
                "\"app_data_containers\"",
            ),
            (OsPermissionKind::FilesAndFolders, "\"files_and_folders\""),
            (OsPermissionKind::Accessibility, "\"accessibility\""),
            (OsPermissionKind::ScreenRecording, "\"screen_recording\""),
            (OsPermissionKind::Automation, "\"automation\""),
            (OsPermissionKind::AppManagement, "\"app_management\""),
            (OsPermissionKind::Microphone, "\"microphone\""),
            (OsPermissionKind::Camera, "\"camera\""),
            (OsPermissionKind::Notifications, "\"notifications\""),
        ];
        for (kind, expected) in kind_cases {
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, expected);
            let parsed: OsPermissionKind = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, kind);
        }

        let status_cases = [
            (PermissionStatus::Granted, "\"granted\""),
            (PermissionStatus::Denied, "\"denied\""),
            (PermissionStatus::NotDetermined, "\"not_determined\""),
            (PermissionStatus::Restricted, "\"restricted\""),
            (PermissionStatus::NotApplicable, "\"not_applicable\""),
            (PermissionStatus::Unsupported, "\"unsupported\""),
        ];
        for (status, expected) in status_cases {
            assert_eq!(serde_json::to_string(&status).unwrap(), expected);
        }

        let action_cases = [
            (
                GuideActionKind::OpenSystemSettings,
                "\"open_system_settings\"",
            ),
            (
                GuideActionKind::TriggerSystemPrompt,
                "\"trigger_system_prompt\"",
            ),
            (GuideActionKind::ManualStepsOnly, "\"manual_steps_only\""),
            (GuideActionKind::Unsupported, "\"unsupported\""),
        ];
        for (action, expected) in action_cases {
            assert_eq!(serde_json::to_string(&action).unwrap(), expected);
        }
    }

    #[test]
    fn structs_serialize_to_camel_case_wire_contract() {
        let guide = PermissionGuide {
            platform: OsPlatform::MacOs,
            permission: OsPermissionKind::AppDataContainers,
            status: PermissionStatus::Denied,
            action_kind: GuideActionKind::OpenSystemSettings,
            can_open_settings: true,
            requires_app_restart: true,
            settings_uri: Some(
                "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
                    .to_string(),
            ),
            title: "Title".to_string(),
            summary: "Summary".to_string(),
            steps: vec!["Step 1".to_string()],
            fallback_tips: vec!["Tip 1".to_string()],
        };
        let value = serde_json::to_value(&guide).unwrap();
        assert_eq!(value["platform"], "mac_os");
        assert_eq!(value["permission"], "app_data_containers");
        assert_eq!(value["status"], "denied");
        assert_eq!(value["actionKind"], "open_system_settings");
        assert_eq!(value["canOpenSettings"], true);
        assert_eq!(value["requiresAppRestart"], true);
        assert!(value.get("settingsUri").is_some());
        assert!(value.get("fallbackTips").is_some());

        let probe = PermissionProbeResult {
            platform: OsPlatform::MacOs,
            permission: OsPermissionKind::Accessibility,
            status: PermissionStatus::Granted,
            is_authoritative: true,
            detail: Some("ok".to_string()),
        };
        let probe_val = serde_json::to_value(&probe).unwrap();
        assert_eq!(probe_val["isAuthoritative"], true);

        let opened = OpenSettingsResult {
            platform: OsPlatform::MacOs,
            permission: OsPermissionKind::FullDiskAccess,
            opened: true,
            settings_uri: Some(
                "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
                    .to_string(),
            ),
            error: None,
        };
        let opened_val = serde_json::to_value(&opened).unwrap();
        assert_eq!(opened_val["opened"], true);
        assert!(opened_val.get("settingsUri").is_some());
        assert!(opened_val.get("error").is_none());

        let detection = PlatformDetectionResult {
            platform: OsPlatform::MacOs,
            supported_permissions: vec![OsPermissionKind::FullDiskAccess],
        };
        let detection_val = serde_json::to_value(&detection).unwrap();
        assert_eq!(detection_val["platform"], "mac_os");
        assert_eq!(
            detection_val["supportedPermissions"],
            serde_json::json!(["full_disk_access"])
        );
    }

    #[test]
    fn context_infers_media_category_accurately() {
        assert_eq!(
            PermissionContext::new("App")
                .with_media_category("image")
                .resolved_media_category(),
            Some("image")
        );
        assert_eq!(
            PermissionContext::new("App")
                .with_file_name("scan.PDF")
                .resolved_media_category(),
            Some("document")
        );
        assert_eq!(
            PermissionContext::new("App")
                .with_file_name("clip.mp4")
                .resolved_media_category(),
            Some("video")
        );
        assert_eq!(
            PermissionContext::new("App")
                .with_file_name("voice.m4a")
                .resolved_media_category(),
            Some("audio")
        );
        assert_eq!(
            PermissionContext::new("App")
                .with_file_name("photo.PNG")
                .resolved_media_category(),
            Some("image")
        );
        // Explicit media_category takes precedence over file_name.
        assert_eq!(
            PermissionContext::new("App")
                .with_file_name("photo.png")
                .with_media_category("document")
                .resolved_media_category(),
            Some("document")
        );
        // Unknown or omitted context never falsely resolves as "image".
        assert_eq!(PermissionContext::new("App").resolved_media_category(), None);
        assert_eq!(
            PermissionContext::new("App")
                .with_file_name("archive.bin")
                .resolved_media_category(),
            Some("other")
        );
    }

    #[test]
    fn permission_errors_expose_structured_codes() {
        let cases = [
            (
                PermissionError::UnsupportedPlatform("x".into()),
                ERR_UNSUPPORTED_PLATFORM,
            ),
            (
                PermissionError::UnsupportedPermission("x".into()),
                ERR_UNSUPPORTED_PERMISSION,
            ),
            (
                PermissionError::InvalidSettingsUri("x".into()),
                ERR_INVALID_SETTINGS_URI,
            ),
            (
                PermissionError::OpenSettingsFailed("x".into()),
                ERR_OPEN_SETTINGS_FAILED,
            ),
            (
                PermissionError::RequestFailed("x".into()),
                ERR_REQUEST_FAILED,
            ),
        ];
        for (err, code) in cases {
            assert_eq!(err.code(), code);
            assert!(err.to_string().starts_with(&format!("{code}: ")));
        }
    }
}
