//! Built-in OS permission providers for macOS, Windows, HarmonyOS, and Linux.

pub mod harmonyos;
pub mod linux;
pub mod macos;
pub mod windows;

pub use harmonyos::{
    HarmonyOsPermissionBridge, HarmonyOsPermissionProvider, OHOS_PERM_CAMERA, OHOS_PERM_MICROPHONE,
    OHOS_PERM_NOTIFICATION_CONTROLLER, OHOS_PERM_READ_AUDIO, OHOS_PERM_READ_IMAGEVIDEO,
    OHOS_PERM_READ_WRITE_DOCUMENTS_DIRECTORY,
};
pub use linux::LinuxPermissionProvider;
pub use macos::{MacOsPermissionProvider, validate_macos_settings_uri};
pub use windows::{WindowsPermissionProvider, validate_windows_settings_uri};

use crate::platform::OsPlatform;
use crate::types::{
    GuideActionKind, OsPermissionKind, PermissionContext, PermissionGuide, PermissionStatus,
};

/// Builds a safe, localized fallback guide when a platform has no registered provider.
pub(crate) fn unsupported_platform_guide(
    platform: OsPlatform,
    kind: OsPermissionKind,
    ctx: &PermissionContext,
) -> PermissionGuide {
    let app = ctx.display_app_name();
    let (title, summary, fallback_tips) = if ctx.is_zh() {
        (
            "当前系统不支持自动权限引导".to_string(),
            format!(
                "当前运行平台（{platform}）未注册针对「{kind}」的系统权限提供程序，{app} 无法自动跳转到系统隐私设置。"
            ),
            vec![
                "请检查目标文件或系统设备的本机访问权限设置。".to_string(),
                "若涉及文件上传，可将文件保存到本地常用目录后通过文件选择器重新选取。".to_string(),
            ],
        )
    } else {
        (
            "Automatic permission guidance unavailable".to_string(),
            format!(
                "Platform '{platform}' does not have a registered permission provider for '{kind}', so {app} cannot open system privacy settings automatically."
            ),
            vec![
                "Check local operating system file or device permissions manually.".to_string(),
                "For file access issues, save the file to a standard local folder and select it through the file picker.".to_string(),
            ],
        )
    };

    PermissionGuide {
        platform,
        permission: kind,
        status: PermissionStatus::Unsupported,
        action_kind: GuideActionKind::Unsupported,
        can_open_settings: false,
        requires_app_restart: false,
        settings_uri: None,
        title,
        summary,
        steps: Vec::new(),
        fallback_tips,
    }
}
