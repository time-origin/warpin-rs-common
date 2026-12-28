//! Pure cross-OS privacy permission probing, localized guidance, and sanctioned
//! System Settings deep-linking SDK (zero Tauri or UI framework dependency).
//!
//! Built-in providers cover macOS, Windows, HarmonyOS, and Linux, with incremental
//! extensibility via [`OsPermissionManager::register_provider`].

pub mod platform;
pub mod provider;
pub mod providers;
pub mod registry;
pub mod types;

pub use platform::{OsPlatform, detect_current_platform, detect_platform_for};
pub use provider::OsPermissionProvider;
pub use providers::{
    HarmonyOsPermissionBridge, HarmonyOsPermissionProvider, LinuxPermissionProvider,
    MacOsPermissionProvider, OHOS_PERM_CAMERA, OHOS_PERM_MICROPHONE,
    OHOS_PERM_NOTIFICATION_CONTROLLER, OHOS_PERM_READ_AUDIO, OHOS_PERM_READ_IMAGEVIDEO,
    OHOS_PERM_READ_WRITE_DOCUMENTS_DIRECTORY, WindowsPermissionProvider,
    validate_macos_settings_uri, validate_windows_settings_uri,
};
pub use registry::OsPermissionManager;
pub use types::{
    ERR_INVALID_SETTINGS_URI, ERR_OPEN_SETTINGS_FAILED, ERR_REQUEST_FAILED,
    ERR_UNSUPPORTED_PERMISSION, ERR_UNSUPPORTED_PLATFORM, GuideActionKind, OpenSettingsResult,
    OsPermissionKind, PermissionContext, PermissionError, PermissionGuide, PermissionProbeResult,
    PermissionStatus, PlatformDetectionResult,
};
