//! HarmonyOS / OpenHarmony permission provider with official `ohos.permission.*`
//! descriptor mappings, localized guidance, and an explicit native bridge hook contract
//! ready for incremental ArkTS / OHOS NAPI integration.

use std::fmt;
use std::sync::Arc;

use crate::platform::OsPlatform;
use crate::provider::OsPermissionProvider;
use crate::types::{
    GuideActionKind, OpenSettingsResult, OsPermissionKind, PermissionContext, PermissionError,
    PermissionGuide, PermissionProbeResult, PermissionStatus,
};

pub const OHOS_PERM_READ_IMAGEVIDEO: &str = "ohos.permission.READ_IMAGEVIDEO";
pub const OHOS_PERM_READ_AUDIO: &str = "ohos.permission.READ_AUDIO";
pub const OHOS_PERM_READ_WRITE_DOCUMENTS_DIRECTORY: &str =
    "ohos.permission.READ_WRITE_DOCUMENTS_DIRECTORY";
pub const OHOS_PERM_MICROPHONE: &str = "ohos.permission.MICROPHONE";
pub const OHOS_PERM_CAMERA: &str = "ohos.permission.CAMERA";
pub const OHOS_PERM_NOTIFICATION_CONTROLLER: &str = "ohos.permission.NOTIFICATION_CONTROLLER";

const SUPPORTED_HARMONY_PERMISSIONS: &[OsPermissionKind] = &[
    OsPermissionKind::FilesAndFolders,
    OsPermissionKind::Microphone,
    OsPermissionKind::Camera,
    OsPermissionKind::Notifications,
];

/// Hook contract for incremental ArkTS / OHOS NAPI native permission integration.
///
/// Host applications targeting HarmonyOS / OpenHarmony can implement this trait to wire
/// `abilityAccessCtrl.createAtManager()` (`checkAccessTokenSync`, `requestPermissionsFromUser`,
/// `requestPermissionOnSetting`) into [`HarmonyOsPermissionProvider`].
pub trait HarmonyOsPermissionBridge: Send + Sync {
    /// Checks the current status of the mapped `ohos.permission.*` descriptors.
    fn probe(&self, kind: OsPermissionKind, descriptors: &[&str]) -> PermissionProbeResult;

    /// Opens the HarmonyOS system settings / app permission management page for `kind`.
    fn open_settings(
        &self,
        kind: OsPermissionKind,
        descriptors: &[&str],
    ) -> Result<OpenSettingsResult, PermissionError>;

    /// Triggers a HarmonyOS runtime permission dialog (`requestPermissionsFromUser`) for `kind`.
    fn request_permission(
        &self,
        kind: OsPermissionKind,
        descriptors: &[&str],
    ) -> Result<PermissionProbeResult, PermissionError>;
}

/// Built-in HarmonyOS / OpenHarmony permission provider.
#[derive(Clone, Default)]
pub struct HarmonyOsPermissionProvider {
    bridge: Option<Arc<dyn HarmonyOsPermissionBridge>>,
}

impl fmt::Debug for HarmonyOsPermissionProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HarmonyOsPermissionProvider")
            .field("has_native_bridge", &self.bridge.is_some())
            .finish()
    }
}

impl HarmonyOsPermissionProvider {
    pub const fn new() -> Self {
        Self { bridge: None }
    }

    /// Creates a provider wired to an ArkTS / OHOS NAPI [`HarmonyOsPermissionBridge`].
    pub fn with_bridge(bridge: Arc<dyn HarmonyOsPermissionBridge>) -> Self {
        Self {
            bridge: Some(bridge),
        }
    }

    /// Returns whether a native HarmonyOS bridge hook is attached.
    pub fn has_bridge(&self) -> bool {
        self.bridge.is_some()
    }

    /// Returns the HarmonyOS / OpenHarmony `ohos.permission.*` descriptors for `kind`.
    pub const fn ohos_permissions_for(kind: OsPermissionKind) -> &'static [&'static str] {
        match kind {
            OsPermissionKind::FilesAndFolders => &[
                OHOS_PERM_READ_WRITE_DOCUMENTS_DIRECTORY,
                OHOS_PERM_READ_IMAGEVIDEO,
                OHOS_PERM_READ_AUDIO,
            ],
            OsPermissionKind::Microphone => &[OHOS_PERM_MICROPHONE],
            OsPermissionKind::Camera => &[OHOS_PERM_CAMERA],
            OsPermissionKind::Notifications => &[OHOS_PERM_NOTIFICATION_CONTROLLER],
            OsPermissionKind::FullDiskAccess
            | OsPermissionKind::AppDataContainers
            | OsPermissionKind::Accessibility
            | OsPermissionKind::ScreenRecording
            | OsPermissionKind::Automation
            | OsPermissionKind::AppManagement => &[],
        }
    }

    /// Returns the most relevant `ohos.permission.*` descriptor given `kind` and optional `ctx`.
    pub fn contextual_descriptors(
        kind: OsPermissionKind,
        ctx: &PermissionContext,
    ) -> &'static [&'static str] {
        if kind == OsPermissionKind::FilesAndFolders {
            match ctx.resolved_media_category() {
                Some("image") | Some("video") => &[OHOS_PERM_READ_IMAGEVIDEO],
                Some("audio") => &[OHOS_PERM_READ_AUDIO],
                Some("document") => &[OHOS_PERM_READ_WRITE_DOCUMENTS_DIRECTORY],
                _ => Self::ohos_permissions_for(kind),
            }
        } else {
            Self::ohos_permissions_for(kind)
        }
    }
}

impl OsPermissionProvider for HarmonyOsPermissionProvider {
    fn platform(&self) -> OsPlatform {
        OsPlatform::HarmonyOs
    }

    fn supported_permissions(&self) -> &'static [OsPermissionKind] {
        SUPPORTED_HARMONY_PERMISSIONS
    }

    fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult {
        let descriptors = Self::ohos_permissions_for(kind);
        if descriptors.is_empty() {
            return PermissionProbeResult {
                platform: OsPlatform::HarmonyOs,
                permission: kind,
                status: PermissionStatus::NotApplicable,
                is_authoritative: true,
                detail: Some(format!(
                    "permission '{kind}' is not applicable on HarmonyOS"
                )),
            };
        }

        if let Some(bridge) = &self.bridge {
            return bridge.probe(kind, descriptors);
        }

        PermissionProbeResult {
            platform: OsPlatform::HarmonyOs,
            permission: kind,
            status: PermissionStatus::NotDetermined,
            is_authoritative: false,
            detail: Some(format!(
                "HarmonyOS native bridge not attached (descriptors: {})",
                descriptors.join(", ")
            )),
        }
    }

    fn guide(&self, kind: OsPermissionKind, ctx: &PermissionContext) -> PermissionGuide {
        let descriptors = Self::contextual_descriptors(kind, ctx);
        let app = ctx.display_app_name();
        if descriptors.is_empty() {
            let (title, summary) = if ctx.is_zh() {
                (
                    "鸿蒙系统无需单独配置此权限".to_string(),
                    format!("HarmonyOS / OpenHarmony 不使用「{kind}」权限开关，{app} 无需此项系统授权。"),
                )
            } else {
                (
                    "Not required on HarmonyOS".to_string(),
                    format!("HarmonyOS / OpenHarmony does not use '{kind}' for {app}."),
                )
            };
            return PermissionGuide {
                platform: OsPlatform::HarmonyOs,
                permission: kind,
                status: PermissionStatus::NotApplicable,
                action_kind: GuideActionKind::Unsupported,
                can_open_settings: false,
                requires_app_restart: false,
                settings_uri: None,
                title,
                summary,
                steps: Vec::new(),
                fallback_tips: Vec::new(),
            };
        }

        let probe = self.probe(kind);
        let can_open_settings = self.bridge.is_some();
        let action_kind = if can_open_settings {
            GuideActionKind::OpenSystemSettings
        } else {
            GuideActionKind::ManualStepsOnly
        };
        let desc_list = descriptors.join(", ");

        let (title, summary, steps, fallback_tips) = if ctx.is_zh() {
            match kind {
                OsPermissionKind::FilesAndFolders => (
                    "需要授予鸿蒙文件与媒体访问权限".to_string(),
                    format!(
                        "请在鸿蒙系统「设置 → 隐私和安全 / 应用权限管理」中为 {app} 开启对应权限（{desc_list}）。"
                    ),
                    vec![
                        "打开系统「设置 → 隐私和安全 / 应用权限管理」。".to_string(),
                        format!("找到「{app}」，进入「权限」页面。"),
                        format!("开启文件、图片视频或音频读取权限（{desc_list}）后返回应用重试。"),
                    ],
                    vec![
                        "也可直接使用系统文件选择器（Picker）逐个选取文件，无需常驻全局存储权限。"
                            .to_string(),
                    ],
                ),
                OsPermissionKind::Microphone => (
                    "需要授予鸿蒙「麦克风」权限".to_string(),
                    format!(
                        "请在「设置 → 隐私和安全 / 应用权限管理」中允许 {app} 使用麦克风（{desc_list}）。"
                    ),
                    vec![
                        "打开系统「设置 → 隐私和安全 / 应用权限管理」。".to_string(),
                        format!("找到「{app}」并开启「麦克风」权限（{desc_list}）。"),
                        "返回应用后重试语音输入或录音。".to_string(),
                    ],
                    vec!["若不便开启麦克风，也可通过文件选择器导入本地音频文件。".to_string()],
                ),
                OsPermissionKind::Camera => (
                    "需要授予鸿蒙「相机」权限".to_string(),
                    format!(
                        "请在「设置 → 隐私和安全 / 应用权限管理」中允许 {app} 访问相机（{desc_list}）。"
                    ),
                    vec![
                        "打开系统「设置 → 隐私和安全 / 应用权限管理」。".to_string(),
                        format!("找到「{app}」并开启「相机」权限（{desc_list}）。"),
                        "返回应用后重试拍摄。".to_string(),
                    ],
                    vec!["也可使用系统图库选择器直接选择已有照片或视频。".to_string()],
                ),
                OsPermissionKind::Notifications => (
                    "需要开启鸿蒙「通知」权限".to_string(),
                    format!(
                        "请在「设置 → 隐私和安全 / 应用权限管理」或通知管理中为 {app} 开启通知权限（{desc_list}）。"
                    ),
                    vec![
                        "打开系统「设置 → 隐私和安全 / 应用权限管理」（或「设置 → 通知和状态栏」）。"
                            .to_string(),
                        format!("选择「{app}」并开启「允许通知」（{desc_list}）。"),
                        "返回应用即可接收任务提醒。".to_string(),
                    ],
                    vec!["请同时检查设备是否处于免打扰模式。".to_string()],
                ),
                _ => unreachable!("guarded by empty descriptors"),
            }
        } else {
            match kind {
                OsPermissionKind::FilesAndFolders => (
                    "Grant HarmonyOS file & media access".to_string(),
                    format!(
                        "Enable the required storage/media permission ({desc_list}) for {app} in HarmonyOS Settings → Privacy & Security / App Permissions."
                    ),
                    vec![
                        "Open Settings → Privacy & Security / App Permissions.".to_string(),
                        format!("Select '{app}' and open its Permissions page."),
                        format!("Allow access for {desc_list}, then return to the app and retry."),
                    ],
                    vec![
                        "You can also use the HarmonyOS system file/photo Picker to grant one-time access to selected files."
                            .to_string(),
                    ],
                ),
                OsPermissionKind::Microphone => (
                    "Grant HarmonyOS Microphone permission".to_string(),
                    format!(
                        "Allow {app} to access the microphone ({desc_list}) in Settings → Privacy & Security / App Permissions."
                    ),
                    vec![
                        "Open Settings → Privacy & Security / App Permissions.".to_string(),
                        format!("Select '{app}' and enable Microphone ({desc_list})."),
                        "Return to the app and retry.".to_string(),
                    ],
                    vec!["Alternatively, attach a previously recorded audio file via the file picker.".to_string()],
                ),
                OsPermissionKind::Camera => (
                    "Grant HarmonyOS Camera permission".to_string(),
                    format!(
                        "Allow {app} to access the camera ({desc_list}) in Settings → Privacy & Security / App Permissions."
                    ),
                    vec![
                        "Open Settings → Privacy & Security / App Permissions.".to_string(),
                        format!("Select '{app}' and enable Camera ({desc_list})."),
                        "Return to the app and retry.".to_string(),
                    ],
                    vec!["Alternatively, choose existing photos or videos via the system picker.".to_string()],
                ),
                OsPermissionKind::Notifications => (
                    "Enable HarmonyOS Notifications".to_string(),
                    format!(
                        "Allow {app} to post notifications ({desc_list}) in Settings → Privacy & Security / App Permissions."
                    ),
                    vec![
                        "Open Settings → Privacy & Security / App Permissions (or Notifications)."
                            .to_string(),
                        format!("Select '{app}' and enable Notifications ({desc_list})."),
                        "Return to the app to receive updates.".to_string(),
                    ],
                    vec!["Verify that Do Not Disturb is not silencing notifications.".to_string()],
                ),
                _ => unreachable!("guarded by empty descriptors"),
            }
        };

        PermissionGuide {
            platform: OsPlatform::HarmonyOs,
            permission: kind,
            status: probe.status,
            action_kind,
            can_open_settings,
            requires_app_restart: false,
            settings_uri: None,
            title,
            summary,
            steps,
            fallback_tips,
        }
    }

    fn open_settings(&self, kind: OsPermissionKind) -> Result<OpenSettingsResult, PermissionError> {
        let descriptors = Self::ohos_permissions_for(kind);
        if descriptors.is_empty() {
            return Err(PermissionError::UnsupportedPermission(format!(
                "permission '{kind}' is not applicable on HarmonyOS"
            )));
        }
        if let Some(bridge) = &self.bridge {
            return bridge.open_settings(kind, descriptors);
        }
        Err(PermissionError::UnsupportedPlatform(
            "HarmonyOS open_settings requires an attached ArkTS / OHOS NAPI HarmonyOsPermissionBridge"
                .to_string(),
        ))
    }

    fn request_permission(
        &self,
        kind: OsPermissionKind,
    ) -> Result<PermissionProbeResult, PermissionError> {
        let descriptors = Self::ohos_permissions_for(kind);
        if descriptors.is_empty() {
            return Err(PermissionError::UnsupportedPermission(format!(
                "permission '{kind}' is not applicable on HarmonyOS"
            )));
        }
        if let Some(bridge) = &self.bridge {
            return bridge.request_permission(kind, descriptors);
        }
        Err(PermissionError::UnsupportedPlatform(
            "HarmonyOS request_permission requires an attached ArkTS / OHOS NAPI HarmonyOsPermissionBridge"
                .to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHarmonyBridge;

    impl HarmonyOsPermissionBridge for MockHarmonyBridge {
        fn probe(&self, kind: OsPermissionKind, descriptors: &[&str]) -> PermissionProbeResult {
            PermissionProbeResult {
                platform: OsPlatform::HarmonyOs,
                permission: kind,
                status: PermissionStatus::Granted,
                is_authoritative: true,
                detail: Some(format!("bridge probed {}", descriptors.join(","))),
            }
        }

        fn open_settings(
            &self,
            kind: OsPermissionKind,
            descriptors: &[&str],
        ) -> Result<OpenSettingsResult, PermissionError> {
            Ok(OpenSettingsResult {
                platform: OsPlatform::HarmonyOs,
                permission: kind,
                opened: true,
                settings_uri: Some(format!("ohos://permissions/{}", descriptors[0])),
                error: None,
            })
        }

        fn request_permission(
            &self,
            kind: OsPermissionKind,
            descriptors: &[&str],
        ) -> Result<PermissionProbeResult, PermissionError> {
            Ok(PermissionProbeResult {
                platform: OsPlatform::HarmonyOs,
                permission: kind,
                status: PermissionStatus::Granted,
                is_authoritative: true,
                detail: Some(format!("bridge requested {}", descriptors.join(","))),
            })
        }
    }

    #[test]
    fn harmonyos_descriptor_mapping_and_localized_guides() {
        let provider = HarmonyOsPermissionProvider::new();
        assert!(!provider.has_bridge());
        assert_eq!(
            HarmonyOsPermissionProvider::ohos_permissions_for(OsPermissionKind::Microphone),
            &[OHOS_PERM_MICROPHONE]
        );
        assert_eq!(
            HarmonyOsPermissionProvider::ohos_permissions_for(OsPermissionKind::Camera),
            &[OHOS_PERM_CAMERA]
        );
        assert_eq!(
            HarmonyOsPermissionProvider::ohos_permissions_for(OsPermissionKind::Notifications),
            &[OHOS_PERM_NOTIFICATION_CONTROLLER]
        );
        assert_eq!(
            HarmonyOsPermissionProvider::ohos_permissions_for(OsPermissionKind::FilesAndFolders),
            &[
                OHOS_PERM_READ_WRITE_DOCUMENTS_DIRECTORY,
                OHOS_PERM_READ_IMAGEVIDEO,
                OHOS_PERM_READ_AUDIO,
            ]
        );

        let img_ctx = PermissionContext::new("DemoApp")
            .with_locale("zh-CN")
            .with_media_category("image");
        let guide = provider.guide(OsPermissionKind::FilesAndFolders, &img_ctx);
        assert_eq!(guide.platform, OsPlatform::HarmonyOs);
        assert_eq!(guide.action_kind, GuideActionKind::ManualStepsOnly);
        assert!(!guide.can_open_settings);
        assert!(guide.summary.contains("设置 → 隐私和安全 / 应用权限管理"));
        assert!(guide.summary.contains(OHOS_PERM_READ_IMAGEVIDEO));

        let err = provider
            .open_settings(OsPermissionKind::Camera)
            .unwrap_err();
        assert_eq!(err.code(), crate::types::ERR_UNSUPPORTED_PLATFORM);

        let na = provider.probe(OsPermissionKind::AppDataContainers);
        assert_eq!(na.status, PermissionStatus::NotApplicable);
    }

    #[test]
    fn harmonyos_provider_delegates_to_attached_native_bridge() {
        let provider = HarmonyOsPermissionProvider::with_bridge(Arc::new(MockHarmonyBridge));
        assert!(provider.has_bridge());

        let probe = provider.probe(OsPermissionKind::Camera);
        assert_eq!(probe.status, PermissionStatus::Granted);
        assert!(probe.is_authoritative);

        let guide = provider.guide(
            OsPermissionKind::Camera,
            &PermissionContext::new("DemoApp").with_locale("en"),
        );
        assert!(guide.can_open_settings);
        assert_eq!(guide.action_kind, GuideActionKind::OpenSystemSettings);
        assert_eq!(guide.status, PermissionStatus::Granted);

        let opened = provider.open_settings(OsPermissionKind::Camera).unwrap();
        assert!(opened.opened);
        assert_eq!(
            opened.settings_uri.as_deref(),
            Some("ohos://permissions/ohos.permission.CAMERA")
        );

        let requested = provider
            .request_permission(OsPermissionKind::Microphone)
            .unwrap();
        assert_eq!(requested.status, PermissionStatus::Granted);
    }
}
