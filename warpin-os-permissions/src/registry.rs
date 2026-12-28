//! Runtime-aware cross-OS permission manager with incremental provider registration.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use crate::platform::{OsPlatform, detect_current_platform};
use crate::provider::OsPermissionProvider;
use crate::providers::{
    HarmonyOsPermissionProvider, LinuxPermissionProvider, MacOsPermissionProvider,
    WindowsPermissionProvider, unsupported_platform_guide,
};
use crate::types::{
    OpenSettingsResult, OsPermissionKind, PermissionContext, PermissionError, PermissionGuide,
    PermissionProbeResult, PermissionStatus, PlatformDetectionResult,
};

/// Central runtime dispatcher for cross-OS permission probing, guidance, and settings deep-linking.
///
/// Auto-registers built-in providers for macOS, Windows, HarmonyOS, and Linux, detects the current
/// OS via [`detect_current_platform`], and supports incremental runtime overrides via
/// [`Self::register_provider`] and [`Self::with_platform_override`].
#[derive(Clone)]
pub struct OsPermissionManager {
    platform: OsPlatform,
    providers: HashMap<OsPlatform, Arc<dyn OsPermissionProvider>>,
}

impl fmt::Debug for OsPermissionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut registered: Vec<OsPlatform> = self.providers.keys().copied().collect();
        registered.sort_by_key(OsPlatform::as_str);
        f.debug_struct("OsPermissionManager")
            .field("platform", &self.platform)
            .field("registered_platforms", &registered)
            .finish()
    }
}

impl Default for OsPermissionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl OsPermissionManager {
    /// Creates a new manager with all built-in OS providers registered and runtime platform detected.
    pub fn new() -> Self {
        let mut manager = Self {
            platform: detect_current_platform(),
            providers: HashMap::new(),
        };
        manager.register_provider(Arc::new(MacOsPermissionProvider::new()));
        manager.register_provider(Arc::new(WindowsPermissionProvider::new()));
        manager.register_provider(Arc::new(HarmonyOsPermissionProvider::new()));
        manager.register_provider(Arc::new(LinuxPermissionProvider::new()));
        manager
    }

    /// Overrides the active target platform (useful for tests and cross-OS guide generation).
    pub fn with_platform_override(mut self, platform: OsPlatform) -> Self {
        self.platform = platform;
        self
    }

    /// Builder-style variant of [`Self::register_provider`].
    pub fn with_provider(mut self, provider: Arc<dyn OsPermissionProvider>) -> Self {
        self.register_provider(provider);
        self
    }

    /// Registers or replaces a provider for `provider.platform()`.
    ///
    /// Returns the previously registered provider for that platform, if any.
    pub fn register_provider(
        &mut self,
        provider: Arc<dyn OsPermissionProvider>,
    ) -> Option<Arc<dyn OsPermissionProvider>> {
        self.providers.insert(provider.platform(), provider)
    }

    /// Returns the active platform selected on this manager.
    pub const fn current_platform(&self) -> OsPlatform {
        self.platform
    }

    /// Returns a cloned handle to the provider registered for `platform`, if any.
    pub fn provider_for(&self, platform: OsPlatform) -> Option<Arc<dyn OsPermissionProvider>> {
        self.providers.get(&platform).map(Arc::clone)
    }

    /// Returns the permissions supported by the active platform's provider.
    pub fn supported_permissions(&self) -> &'static [OsPermissionKind] {
        self.providers
            .get(&self.platform)
            .map_or(&[], |provider| provider.supported_permissions())
    }

    /// Returns the active platform along with its supported permissions.
    pub fn detect_platform(&self) -> PlatformDetectionResult {
        PlatformDetectionResult {
            platform: self.platform,
            supported_permissions: self.supported_permissions().to_vec(),
        }
    }

    /// Probes the current state of `kind` using the active platform's provider.
    pub fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult {
        match self.providers.get(&self.platform) {
            Some(provider) => provider.probe(kind),
            None => PermissionProbeResult {
                platform: self.platform,
                permission: kind,
                status: PermissionStatus::Unsupported,
                is_authoritative: false,
                detail: Some(format!(
                    "no permission provider registered for platform '{}'",
                    self.platform
                )),
            },
        }
    }

    /// Probes multiple permissions in order using the active platform's provider.
    pub fn probe_many(&self, kinds: &[OsPermissionKind]) -> Vec<PermissionProbeResult> {
        kinds.iter().map(|&kind| self.probe(kind)).collect()
    }

    /// Generates a localized, contextual permission guide for `kind` on the active platform.
    pub fn guide(&self, kind: OsPermissionKind, ctx: &PermissionContext) -> PermissionGuide {
        self.guide_for_platform(self.platform, kind, ctx)
    }

    /// Generates a localized, contextual permission guide for `kind` targeting an explicit `platform`.
    pub fn guide_for_platform(
        &self,
        platform: OsPlatform,
        kind: OsPermissionKind,
        ctx: &PermissionContext,
    ) -> PermissionGuide {
        match self.providers.get(&platform) {
            Some(provider) => provider.guide(kind, ctx),
            None => unsupported_platform_guide(platform, kind, ctx),
        }
    }

    /// Opens the OS System Settings page for `kind` on the active platform.
    pub fn open_settings(
        &self,
        kind: OsPermissionKind,
    ) -> Result<OpenSettingsResult, PermissionError> {
        match self.providers.get(&self.platform) {
            Some(provider) => provider.open_settings(kind),
            None => Err(PermissionError::UnsupportedPlatform(format!(
                "no permission provider registered for platform '{}'",
                self.platform
            ))),
        }
    }

    /// Requests `kind` via the active platform's native prompt API when supported.
    pub fn request_permission(
        &self,
        kind: OsPermissionKind,
    ) -> Result<PermissionProbeResult, PermissionError> {
        match self.providers.get(&self.platform) {
            Some(provider) => provider.request_permission(kind),
            None => Err(PermissionError::UnsupportedPlatform(format!(
                "no permission provider registered for platform '{}'",
                self.platform
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::GuideActionKind;

    struct CustomTestProvider {
        platform: OsPlatform,
    }

    impl OsPermissionProvider for CustomTestProvider {
        fn platform(&self) -> OsPlatform {
            self.platform
        }

        fn supported_permissions(&self) -> &'static [OsPermissionKind] {
            &[OsPermissionKind::Camera]
        }

        fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult {
            PermissionProbeResult {
                platform: self.platform,
                permission: kind,
                status: PermissionStatus::Granted,
                is_authoritative: true,
                detail: Some("custom provider".to_string()),
            }
        }

        fn guide(&self, kind: OsPermissionKind, ctx: &PermissionContext) -> PermissionGuide {
            PermissionGuide {
                platform: self.platform,
                permission: kind,
                status: PermissionStatus::Granted,
                action_kind: GuideActionKind::ManualStepsOnly,
                can_open_settings: false,
                requires_app_restart: false,
                settings_uri: None,
                title: format!("Custom guide for {}", ctx.display_app_name()),
                summary: "Custom summary".to_string(),
                steps: vec!["Custom step".to_string()],
                fallback_tips: Vec::new(),
            }
        }

        fn open_settings(
            &self,
            kind: OsPermissionKind,
        ) -> Result<OpenSettingsResult, PermissionError> {
            Ok(OpenSettingsResult {
                platform: self.platform,
                permission: kind,
                opened: true,
                settings_uri: Some("custom://settings".to_string()),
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
    fn manager_auto_registers_all_builtin_providers_and_dispatches_by_override() {
        let base = OsPermissionManager::new();
        assert!(base.provider_for(OsPlatform::MacOs).is_some());
        assert!(base.provider_for(OsPlatform::Windows).is_some());
        assert!(base.provider_for(OsPlatform::HarmonyOs).is_some());
        assert!(base.provider_for(OsPlatform::Linux).is_some());
        assert!(base.provider_for(OsPlatform::Unknown).is_none());

        let mac_mgr = OsPermissionManager::new().with_platform_override(OsPlatform::MacOs);
        assert_eq!(mac_mgr.current_platform(), OsPlatform::MacOs);
        assert_eq!(mac_mgr.supported_permissions().len(), 10);
        let probes = mac_mgr.probe_many(&[
            OsPermissionKind::Accessibility,
            OsPermissionKind::ScreenRecording,
        ]);
        assert_eq!(probes.len(), 2);
        assert_eq!(probes[0].permission, OsPermissionKind::Accessibility);
        assert_eq!(probes[1].permission, OsPermissionKind::ScreenRecording);

        let win_mgr = OsPermissionManager::new().with_platform_override(OsPlatform::Windows);
        assert_eq!(win_mgr.detect_platform().platform, OsPlatform::Windows);
        assert_eq!(
            win_mgr.probe(OsPermissionKind::AppDataContainers).status,
            PermissionStatus::NotApplicable
        );

        let harmony_mgr = OsPermissionManager::new().with_platform_override(OsPlatform::HarmonyOs);
        assert_eq!(harmony_mgr.supported_permissions().len(), 4);

        let linux_mgr = OsPermissionManager::new().with_platform_override(OsPlatform::Linux);
        assert!(linux_mgr.supported_permissions().is_empty());

        let unknown_mgr = OsPermissionManager::new().with_platform_override(OsPlatform::Unknown);
        assert_eq!(
            unknown_mgr.probe(OsPermissionKind::Camera).status,
            PermissionStatus::Unsupported
        );
        let unknown_guide = unknown_mgr.guide(
            OsPermissionKind::Camera,
            &PermissionContext::new("App").with_locale("zh-CN"),
        );
        assert_eq!(unknown_guide.action_kind, GuideActionKind::Unsupported);
        assert_eq!(
            unknown_mgr
                .open_settings(OsPermissionKind::Camera)
                .unwrap_err()
                .code(),
            crate::types::ERR_UNSUPPORTED_PLATFORM
        );
        assert_eq!(
            unknown_mgr
                .request_permission(OsPermissionKind::Camera)
                .unwrap_err()
                .code(),
            crate::types::ERR_UNSUPPORTED_PLATFORM
        );
    }

    #[test]
    fn manager_allows_incremental_custom_provider_registration() {
        let mut mgr = OsPermissionManager::new().with_platform_override(OsPlatform::Unknown);
        let previous = mgr.register_provider(Arc::new(CustomTestProvider {
            platform: OsPlatform::Unknown,
        }));
        assert!(previous.is_none());

        assert_eq!(mgr.supported_permissions(), &[OsPermissionKind::Camera]);
        let probe = mgr.probe(OsPermissionKind::Camera);
        assert_eq!(probe.status, PermissionStatus::Granted);
        assert!(probe.is_authoritative);

        let opened = mgr.open_settings(OsPermissionKind::Camera).unwrap();
        assert!(opened.opened);
        assert_eq!(opened.settings_uri.as_deref(), Some("custom://settings"));

        // Replacing an existing built-in provider returns the prior provider.
        let replaced = mgr.register_provider(Arc::new(CustomTestProvider {
            platform: OsPlatform::HarmonyOs,
        }));
        assert!(replaced.is_some());
        let harmony_guide = mgr.guide_for_platform(
            OsPlatform::HarmonyOs,
            OsPermissionKind::Camera,
            &PermissionContext::new("HarmonyHost"),
        );
        assert_eq!(harmony_guide.title, "Custom guide for HarmonyHost");
    }

    #[test]
    fn exhaustive_matrix_across_all_platforms_permissions_and_locales_never_panics() {
        let platforms = [
            OsPlatform::MacOs,
            OsPlatform::Windows,
            OsPlatform::HarmonyOs,
            OsPlatform::Linux,
            OsPlatform::Unknown,
        ];
        let locales = ["zh-CN", "en"];

        for platform in platforms {
            let mgr = OsPermissionManager::new().with_platform_override(platform);
            for &kind in OsPermissionKind::ALL {
                let probe = mgr.probe(kind);
                assert_eq!(probe.platform, platform);
                assert_eq!(probe.permission, kind);

                for locale in locales {
                    let ctx = PermissionContext::new("ExampleApp")
                        .with_locale(locale)
                        .with_file_name("report.pdf")
                        .with_media_category("document");
                    let guide = mgr.guide(kind, &ctx);
                    assert_eq!(guide.platform, platform);
                    assert_eq!(guide.permission, kind);
                    assert!(!guide.title.trim().is_empty());
                    assert!(!guide.summary.trim().is_empty());

                    // Ensure ZERO business/product coupling leaks into open SDK copy.
                    let all_text = format!(
                        "{} {} {} {}",
                        guide.title,
                        guide.summary,
                        guide.steps.join(" "),
                        guide.fallback_tips.join(" ")
                    )
                    .to_ascii_lowercase();
                    for forbidden in ["astro nexus", "astronexus", "tinyverses", "ade"] {
                        assert!(
                            !all_text.contains(forbidden),
                            "found forbidden coupling '{forbidden}' in guide ({platform}, {kind}, {locale})"
                        );
                    }
                }
            }
        }
    }
}
