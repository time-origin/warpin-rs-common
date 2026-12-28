//! Graceful Linux fallback permission provider (returns `NotApplicable`/`Unsupported` with zero panics).

use crate::platform::OsPlatform;
use crate::provider::OsPermissionProvider;
use crate::types::{
    GuideActionKind, OpenSettingsResult, OsPermissionKind, PermissionContext, PermissionError,
    PermissionGuide, PermissionProbeResult, PermissionStatus,
};

/// Built-in Linux fallback permission provider.
#[derive(Clone, Debug, Default)]
pub struct LinuxPermissionProvider;

impl LinuxPermissionProvider {
    pub const fn new() -> Self {
        Self
    }
}

impl OsPermissionProvider for LinuxPermissionProvider {
    fn platform(&self) -> OsPlatform {
        OsPlatform::Linux
    }

    fn supported_permissions(&self) -> &'static [OsPermissionKind] {
        &[]
    }

    fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult {
        PermissionProbeResult {
            platform: OsPlatform::Linux,
            permission: kind,
            status: PermissionStatus::NotApplicable,
            is_authoritative: false,
            detail: Some(
                "Linux does not expose a unified OS privacy permission gate for this capability"
                    .to_string(),
            ),
        }
    }

    fn guide(&self, kind: OsPermissionKind, ctx: &PermissionContext) -> PermissionGuide {
        let app = ctx.display_app_name();
        let (title, summary, fallback_tips) = if ctx.is_zh() {
            (
                "Linux 无需统一系统隐私授权".to_string(),
                format!(
                    "Linux 桌面环境未提供针对「{kind}」的统一系统隐私设置页，{app} 依赖标准文件系统权限或桌面 Portal 授权。"
                ),
                vec![
                    "如遇文件读取失败，请检查目标文件的读写权限（chmod/chown）或 Flatpak/Snap 沙盒权限。"
                        .to_string(),
                    "也可通过系统文件选择器选取目标文件。".to_string(),
                ],
            )
        } else {
            (
                "No unified system privacy prompt on Linux".to_string(),
                format!(
                    "Linux desktops do not expose a single system privacy toggle for '{kind}'; {app} relies on POSIX permissions or XDG Desktop Portals."
                ),
                vec![
                    "Check POSIX file permissions or Flatpak/Snap sandbox portals if access is denied."
                        .to_string(),
                    "Use the desktop file picker to grant portal access to specific files."
                        .to_string(),
                ],
            )
        };

        PermissionGuide {
            platform: OsPlatform::Linux,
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
        }
    }

    fn open_settings(&self, kind: OsPermissionKind) -> Result<OpenSettingsResult, PermissionError> {
        Err(PermissionError::UnsupportedPlatform(format!(
            "Linux does not provide a unified OS settings URI for '{kind}'"
        )))
    }

    fn request_permission(
        &self,
        kind: OsPermissionKind,
    ) -> Result<PermissionProbeResult, PermissionError> {
        Err(PermissionError::UnsupportedPlatform(format!(
            "Linux does not provide a unified runtime permission prompt API for '{kind}'"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_provider_handles_all_permissions_gracefully() {
        let provider = LinuxPermissionProvider::new();
        assert_eq!(provider.platform(), OsPlatform::Linux);
        assert!(provider.supported_permissions().is_empty());

        let ctx = PermissionContext::new("DemoApp").with_locale("en");
        for &kind in OsPermissionKind::ALL {
            let probe = provider.probe(kind);
            assert_eq!(probe.platform, OsPlatform::Linux);
            assert_eq!(probe.status, PermissionStatus::NotApplicable);

            let guide = provider.guide(kind, &ctx);
            assert_eq!(guide.action_kind, GuideActionKind::Unsupported);
            assert!(!guide.can_open_settings);
            assert!(guide.settings_uri.is_none());

            assert_eq!(
                provider.open_settings(kind).unwrap_err().code(),
                crate::types::ERR_UNSUPPORTED_PLATFORM
            );
            assert_eq!(
                provider.request_permission(kind).unwrap_err().code(),
                crate::types::ERR_UNSUPPORTED_PLATFORM
            );
        }
    }
}
