//! Windows permission provider with strictly allowlisted `ms-settings:` URI catalog,
//! localized `zh-CN` / `en` guidance, and `NotApplicable` reporting for macOS-only permissions.

use crate::platform::OsPlatform;
use crate::provider::OsPermissionProvider;
use crate::types::{
    GuideActionKind, OpenSettingsResult, OsPermissionKind, PermissionContext, PermissionError,
    PermissionGuide, PermissionProbeResult, PermissionStatus,
};

const URI_WIN_FILES: &str = "ms-settings:privacy-broadfilesystemaccess";
const URI_WIN_MICROPHONE: &str = "ms-settings:privacy-microphone";
const URI_WIN_CAMERA: &str = "ms-settings:privacy-webcam";
const URI_WIN_NOTIFICATIONS: &str = "ms-settings:notifications";

/// Exact hardcoded allowlist of Windows `ms-settings:` URIs this provider may open.
pub const ALLOWED_WINDOWS_SETTINGS_URIS: &[&str] = &[
    URI_WIN_FILES,
    URI_WIN_MICROPHONE,
    URI_WIN_CAMERA,
    URI_WIN_NOTIFICATIONS,
];

const SUPPORTED_WINDOWS_PERMISSIONS: &[OsPermissionKind] = &[
    OsPermissionKind::FilesAndFolders,
    OsPermissionKind::Microphone,
    OsPermissionKind::Camera,
    OsPermissionKind::Notifications,
];

/// Validates that a URI is strictly in [`ALLOWED_WINDOWS_SETTINGS_URIS`].
pub fn validate_windows_settings_uri(uri: &str) -> Result<&'static str, PermissionError> {
    if !uri.starts_with("ms-settings:")
        || uri.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PermissionError::InvalidSettingsUri(format!(
            "rejected non-sanctioned Windows settings URI: {uri:?}"
        )));
    }
    ALLOWED_WINDOWS_SETTINGS_URIS
        .iter()
        .copied()
        .find(|&allowed| allowed == uri)
        .ok_or_else(|| {
            PermissionError::InvalidSettingsUri(format!(
                "Windows settings URI is not in the static allowlist: {uri:?}"
            ))
        })
}

/// Built-in Windows permission provider.
#[derive(Clone, Debug, Default)]
pub struct WindowsPermissionProvider;

impl WindowsPermissionProvider {
    pub const fn new() -> Self {
        Self
    }

    /// Returns the allowlisted `ms-settings:` URI for `kind`, or `None` when not applicable on Windows.
    pub const fn settings_uri_for(kind: OsPermissionKind) -> Option<&'static str> {
        match kind {
            OsPermissionKind::FilesAndFolders => Some(URI_WIN_FILES),
            OsPermissionKind::Microphone => Some(URI_WIN_MICROPHONE),
            OsPermissionKind::Camera => Some(URI_WIN_CAMERA),
            OsPermissionKind::Notifications => Some(URI_WIN_NOTIFICATIONS),
            OsPermissionKind::FullDiskAccess
            | OsPermissionKind::AppDataContainers
            | OsPermissionKind::Accessibility
            | OsPermissionKind::ScreenRecording
            | OsPermissionKind::Automation
            | OsPermissionKind::AppManagement => None,
        }
    }
}

impl OsPermissionProvider for WindowsPermissionProvider {
    fn platform(&self) -> OsPlatform {
        OsPlatform::Windows
    }

    fn supported_permissions(&self) -> &'static [OsPermissionKind] {
        SUPPORTED_WINDOWS_PERMISSIONS
    }

    fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult {
        match Self::settings_uri_for(kind) {
            Some(uri) => PermissionProbeResult {
                platform: OsPlatform::Windows,
                permission: kind,
                status: PermissionStatus::NotDetermined,
                is_authoritative: false,
                detail: Some(format!(
                    "Windows desktop apps manage this permission in Settings ({uri})"
                )),
            },
            None => PermissionProbeResult {
                platform: OsPlatform::Windows,
                permission: kind,
                status: PermissionStatus::NotApplicable,
                is_authoritative: true,
                detail: Some(format!(
                    "permission '{kind}' is not applicable on Windows"
                )),
            },
        }
    }

    fn guide(&self, kind: OsPermissionKind, ctx: &PermissionContext) -> PermissionGuide {
        let app = ctx.display_app_name();
        let Some(uri) = Self::settings_uri_for(kind) else {
            let (title, summary, fallback_tips) = if ctx.is_zh() {
                (
                    "Windows 无需单独配置此系统权限".to_string(),
                    format!(
                        "Windows 系统不存在与「{kind}」对应的独立隐私开关，通常无需额外授权即可由 {app} 正常使用。"
                    ),
                    vec![
                        "若遇到本地文件读取受限，请检查文件是否被其他程序占用，或检查 Windows 安全中心的「受控文件夹访问」设置。"
                            .to_string(),
                    ],
                )
            } else {
                (
                    "Not required on Windows".to_string(),
                    format!(
                        "Windows does not require a separate '{kind}' privacy toggle for {app}."
                    ),
                    vec![
                        "If file access fails on Windows, verify the file is not locked by another process and check Windows Security Controlled Folder Access."
                            .to_string(),
                    ],
                )
            };

            return PermissionGuide {
                platform: OsPlatform::Windows,
                permission: kind,
                status: PermissionStatus::NotApplicable,
                action_kind: GuideActionKind::Unsupported,
                can_open_settings: false,
                requires_app_restart: false,
                settings_uri: None,
                title,
                summary,
                steps: Vec::new(),
                fallback_tips,
            };
        };

        let (title, summary, steps, fallback_tips) = if ctx.is_zh() {
            match kind {
                OsPermissionKind::FilesAndFolders => (
                    "检查 Windows 文件系统访问权限".to_string(),
                    format!("请在 Windows「隐私和安全性 → 文件系统」中确认允许 {app} 访问本地文件。"),
                    vec![
                        "点击「前往系统设置授权」，打开「设置 → 隐私和安全性 → 文件系统」。"
                            .to_string(),
                        "开启「允许应用访问文件系统」并在列表中允许本应用。".to_string(),
                        "返回应用并重试文件操作。".to_string(),
                    ],
                    vec![
                        "也可以先将文件保存到「桌面」或「下载」目录后，通过「+ 附件」选择器选取。".to_string(),
                    ],
                ),
                OsPermissionKind::Microphone => (
                    "需要授予 Windows「麦克风」权限".to_string(),
                    format!("请在 Windows 隐私设置中允许 {app} 访问麦克风。"),
                    vec![
                        "点击「前往系统设置授权」，打开「设置 → 隐私和安全性 → 麦克风」。"
                            .to_string(),
                        "确保「麦克风访问」和「允许桌面应用访问你的麦克风」均已开启。".to_string(),
                        "返回应用后重试语音或录音功能。".to_string(),
                    ],
                    vec!["若系统策略禁止麦克风访问，也可导入已录制的音频文件。".to_string()],
                ),
                OsPermissionKind::Camera => (
                    "需要授予 Windows「相机」权限".to_string(),
                    format!("请在 Windows 隐私设置中允许 {app} 访问摄像头。"),
                    vec![
                        "点击「前往系统设置授权」，打开「设置 → 隐私和安全性 → 相机」。"
                            .to_string(),
                        "确保「相机访问」和「允许桌面应用访问你的相机」均已开启。".to_string(),
                        "返回应用后重试拍摄功能。".to_string(),
                    ],
                    vec!["也可直接从本地文件夹选择已有图片或视频文件。".to_string()],
                ),
                OsPermissionKind::Notifications => (
                    "需要开启 Windows「通知」权限".to_string(),
                    format!("请在 Windows 系统设置中允许 {app} 显示桌面通知。"),
                    vec![
                        "点击「前往系统设置授权」，打开「设置 → 系统 → 通知」。".to_string(),
                        format!("确保通知总开关已开启，并在应用列表中开启「{app}」。"),
                        "返回应用即可正常接收通知提醒。".to_string(),
                    ],
                    vec!["如开启了「勿扰模式」，请确认已将本应用加入优先通知列表。".to_string()],
                ),
                _ => unreachable!("guarded by settings_uri_for"),
            }
        } else {
            match kind {
                OsPermissionKind::FilesAndFolders => (
                    "Check Windows File System access".to_string(),
                    format!("Verify that Windows Privacy & Security allows {app} to access local files."),
                    vec![
                        "Click 'Open System Settings' to open Settings → Privacy & security → File system."
                            .to_string(),
                        "Enable 'Let apps access your file system' and allow this app.".to_string(),
                        "Return to the app and retry.".to_string(),
                    ],
                    vec![
                        "You can also save the file to Desktop or Downloads and select it via the '+ Attach' picker."
                            .to_string(),
                    ],
                ),
                OsPermissionKind::Microphone => (
                    "Grant Windows Microphone permission".to_string(),
                    format!("Allow {app} to access your microphone in Windows Privacy settings."),
                    vec![
                        "Click 'Open System Settings' to open Settings → Privacy & security → Microphone."
                            .to_string(),
                        "Turn on 'Microphone access' and 'Let desktop apps access your microphone'."
                            .to_string(),
                        "Return to the app and retry.".to_string(),
                    ],
                    vec!["You can also attach a pre-recorded audio file via the file picker.".to_string()],
                ),
                OsPermissionKind::Camera => (
                    "Grant Windows Camera permission".to_string(),
                    format!("Allow {app} to access your camera in Windows Privacy settings."),
                    vec![
                        "Click 'Open System Settings' to open Settings → Privacy & security → Camera."
                            .to_string(),
                        "Turn on 'Camera access' and 'Let desktop apps access your camera'."
                            .to_string(),
                        "Return to the app and retry.".to_string(),
                    ],
                    vec!["You can also select existing images or videos from disk.".to_string()],
                ),
                OsPermissionKind::Notifications => (
                    "Enable Windows Notifications".to_string(),
                    format!("Allow {app} to display desktop notifications in Windows Settings."),
                    vec![
                        "Click 'Open System Settings' to open Settings → System → Notifications."
                            .to_string(),
                        format!("Ensure Notifications are enabled and turn on '{app}' in the app list."),
                        "Return to the app to receive alerts.".to_string(),
                    ],
                    vec!["If Do Not Disturb is active, add this app to priority notifications.".to_string()],
                ),
                _ => unreachable!("guarded by settings_uri_for"),
            }
        };

        PermissionGuide {
            platform: OsPlatform::Windows,
            permission: kind,
            status: PermissionStatus::NotDetermined,
            action_kind: GuideActionKind::OpenSystemSettings,
            can_open_settings: true,
            requires_app_restart: false,
            settings_uri: Some(uri.to_string()),
            title,
            summary,
            steps,
            fallback_tips,
        }
    }

    fn open_settings(&self, kind: OsPermissionKind) -> Result<OpenSettingsResult, PermissionError> {
        let Some(raw_uri) = Self::settings_uri_for(kind) else {
            return Err(PermissionError::UnsupportedPermission(format!(
                "permission '{kind}' has no Windows System Settings page"
            )));
        };
        let uri = validate_windows_settings_uri(raw_uri)?;

        #[cfg(target_os = "windows")]
        {
            use std::process::{Command, Stdio};

            Command::new("explorer.exe")
                .arg(uri)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|err| {
                    PermissionError::OpenSettingsFailed(format!(
                        "failed to invoke explorer.exe for {kind}: {err}"
                    ))
                })?;

            Ok(OpenSettingsResult {
                platform: OsPlatform::Windows,
                permission: kind,
                opened: true,
                settings_uri: Some(uri.to_string()),
                error: None,
            })
        }

        #[cfg(not(target_os = "windows"))]
        {
            let _ = uri;
            Err(PermissionError::UnsupportedPlatform(
                "Windows Settings can only be opened on Windows".to_string(),
            ))
        }
    }

    fn request_permission(
        &self,
        kind: OsPermissionKind,
    ) -> Result<PermissionProbeResult, PermissionError> {
        if Self::settings_uri_for(kind).is_none() {
            return Err(PermissionError::UnsupportedPermission(format!(
                "permission '{kind}' is not applicable on Windows"
            )));
        }

        #[cfg(not(target_os = "windows"))]
        {
            Err(PermissionError::UnsupportedPlatform(
                "Windows permission requests can only run on Windows".to_string(),
            ))
        }

        #[cfg(target_os = "windows")]
        {
            Err(PermissionError::UnsupportedPermission(format!(
                "Windows desktop permission '{kind}' is managed via System Settings; call open_settings() instead"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_uri_catalog_and_not_applicable_permissions() {
        let provider = WindowsPermissionProvider::new();
        assert_eq!(provider.platform(), OsPlatform::Windows);

        assert_eq!(
            WindowsPermissionProvider::settings_uri_for(OsPermissionKind::FilesAndFolders),
            Some("ms-settings:privacy-broadfilesystemaccess")
        );
        assert_eq!(
            WindowsPermissionProvider::settings_uri_for(OsPermissionKind::Microphone),
            Some("ms-settings:privacy-microphone")
        );
        assert_eq!(
            WindowsPermissionProvider::settings_uri_for(OsPermissionKind::Camera),
            Some("ms-settings:privacy-webcam")
        );
        assert_eq!(
            WindowsPermissionProvider::settings_uri_for(OsPermissionKind::Notifications),
            Some("ms-settings:notifications")
        );

        for macos_only in [
            OsPermissionKind::AppDataContainers,
            OsPermissionKind::FullDiskAccess,
            OsPermissionKind::AppManagement,
        ] {
            assert_eq!(
                WindowsPermissionProvider::settings_uri_for(macos_only),
                None
            );
            let probe = provider.probe(macos_only);
            assert_eq!(probe.status, PermissionStatus::NotApplicable);

            let guide = provider.guide(
                macos_only,
                &PermissionContext::new("DemoApp").with_locale("zh-CN"),
            );
            assert_eq!(guide.status, PermissionStatus::NotApplicable);
            assert_eq!(guide.action_kind, GuideActionKind::Unsupported);
            assert!(!guide.can_open_settings);
            assert!(guide.settings_uri.is_none());

            let err = provider.open_settings(macos_only).unwrap_err();
            assert_eq!(err.code(), crate::types::ERR_UNSUPPORTED_PERMISSION);
        }

        let err = validate_windows_settings_uri("ms-settings:evil&calc.exe").unwrap_err();
        assert_eq!(err.code(), crate::types::ERR_INVALID_SETTINGS_URI);
    }

    #[test]
    fn windows_localized_guides_populate_uri_and_steps() {
        let provider = WindowsPermissionProvider::new();
        for locale in ["zh-CN", "en"] {
            let ctx = PermissionContext::new("DemoApp").with_locale(locale);
            let guide = provider.guide(OsPermissionKind::Microphone, &ctx);
            assert_eq!(guide.platform, OsPlatform::Windows);
            assert_eq!(guide.action_kind, GuideActionKind::OpenSystemSettings);
            assert!(guide.can_open_settings);
            assert_eq!(
                guide.settings_uri.as_deref(),
                Some("ms-settings:privacy-microphone")
            );
            assert!(!guide.steps.is_empty());
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn windows_open_settings_returns_unsupported_platform_on_non_windows() {
        let provider = WindowsPermissionProvider::new();
        let err = provider
            .open_settings(OsPermissionKind::Microphone)
            .unwrap_err();
        assert_eq!(err.code(), crate::types::ERR_UNSUPPORTED_PLATFORM);
    }
}
