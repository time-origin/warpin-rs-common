# warpin-os-permissions

Pure, framework-independent Cross-OS privacy permission SDK for Rust (zero Tauri or UI framework dependency). Usable from CLI tools, desktop agents, Tauri apps, Electron/Node/Python FFI bridges, and HarmonyOS native bindings.

## Capabilities

- **Runtime OS detection** (`detect_current_platform`): identifies `mac_os`, `windows`, `harmony_os` (`target_env = "ohos"` or `OHOS_API_VERSION` / `HARMONYOS` runtime markers), `linux`, and `unknown`.
- **Pluggable provider architecture** (`OsPermissionProvider` + `OsPermissionManager`):
  - **`MacOsPermissionProvider`**:
    - Official `ApplicationServices` (`AXIsProcessTrusted` / `AXIsProcessTrustedWithOptions`) and `CoreGraphics` (`CGPreflightScreenCaptureAccess` / `CGRequestScreenCaptureAccess`) probes and prompts.
    - Non-invasive heuristic `FullDiskAccess` / `AppDataContainers` probe (never reads `TCC.db` or user data).
    - Strictly allowlisted Apple System Settings URI launcher via `/usr/bin/open` (zero shell invocation, never accepts caller-supplied URIs).
    - Localized (`zh-CN` / `en`) guidance with `media_category`-aware fallback tips (never tells PDF/video/audio users to copy-paste as image).
  - **`WindowsPermissionProvider`**: strictly allowlisted `ms-settings:` URI catalog (`explorer.exe` launch on Windows), localized guidance, and `NotApplicable` reporting for macOS-only permissions.
  - **`HarmonyOsPermissionProvider`**: OpenHarmony / HarmonyOS `ohos.permission.*` descriptor catalog, localized guidance, and an explicit `HarmonyOsPermissionBridge` trait hook for incremental ArkTS / OHOS NAPI integration.
  - **`LinuxPermissionProvider`**: graceful `NotApplicable` / `Unsupported` fallback with zero panics.
  - **Incremental extensibility**: call `OsPermissionManager::register_provider(...)` to override or add platform providers at runtime.

## Quick Example

```rust
use warpin_os_permissions::{
    OsPermissionKind, OsPermissionManager, OsPlatform, PermissionContext,
};

let manager = OsPermissionManager::new().with_platform_override(OsPlatform::MacOs);
let ctx = PermissionContext::new("MyApp")
    .with_locale("zh-CN")
    .with_file_name("report.pdf")
    .with_media_category("document");

let guide = manager.guide(OsPermissionKind::AppDataContainers, &ctx);
assert!(guide.can_open_settings);
assert!(guide.requires_app_restart);
```
