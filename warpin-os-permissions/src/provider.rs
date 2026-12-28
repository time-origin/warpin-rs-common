//! Pluggable per-OS permission provider trait.

use crate::platform::OsPlatform;
use crate::types::{
    OpenSettingsResult, OsPermissionKind, PermissionContext, PermissionError, PermissionGuide,
    PermissionProbeResult,
};

/// Platform-specific permission backend implemented per OS family.
///
/// Built-in implementations cover macOS, Windows, HarmonyOS, and Linux, and host applications
/// may register custom or upgraded providers via [`crate::OsPermissionManager::register_provider`].
pub trait OsPermissionProvider: Send + Sync {
    /// Returns the OS platform handled by this provider.
    fn platform(&self) -> OsPlatform;

    /// Returns the permission kinds supported by this platform provider.
    fn supported_permissions(&self) -> &'static [OsPermissionKind];

    /// Probes the current authorization status for `kind`.
    fn probe(&self, kind: OsPermissionKind) -> PermissionProbeResult;

    /// Builds a localized, contextual remediation guide for `kind`.
    fn guide(&self, kind: OsPermissionKind, ctx: &PermissionContext) -> PermissionGuide;

    /// Opens the OS System Settings pane for `kind` using an internal hardcoded URI allowlist.
    fn open_settings(&self, kind: OsPermissionKind) -> Result<OpenSettingsResult, PermissionError>;

    /// Triggers a sanctioned native permission prompt for `kind` when supported by the OS.
    fn request_permission(
        &self,
        kind: OsPermissionKind,
    ) -> Result<PermissionProbeResult, PermissionError>;
}
