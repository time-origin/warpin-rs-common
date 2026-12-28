# warpin-tauri-os-permissions

Thin, independent Tauri v2 plugin crate wrapping [`warpin-os-permissions`](../warpin-os-permissions) for cross-OS privacy permission probing, localized guidance, and sanctioned System Settings deep-linking (paired 1:1 with `@warpin/os-permissions`).

Zero dependency on `warpin-tauri-harness` or any application-specific crate.

## Plugin Commands (`plugin:warpin-os-permissions|<cmd>`)

Every command enforces `caller_check(&window)?` (default: `window.label() == "main"`) before executing:

- `detect_platform()` → `{ platform, supportedPermissions }`
- `probe_permission({ permission })` → `PermissionProbeResult`
- `get_permission_guide({ permission, locale?, appName?, fileName?, mediaCategory? })` → `PermissionGuide`
- `open_permission_settings({ permission })` → `OpenSettingsResult`
- `request_permission({ permission })` → `PermissionProbeResult`

## Registration

```rust,ignore
use warpin_tauri_os_permissions::TauriOsPermissionsConfig;

tauri::Builder::default()
    .plugin(warpin_tauri_os_permissions::init(
        TauriOsPermissionsConfig::default().with_app_name("MyApp"),
    ))
```

Add `"warpin-os-permissions:default"` to your Tauri capability file (e.g. `capabilities/default.json`).

> **Note for integrators:** If your Tauri app enables `removeUnusedCommands: true` in `tauri.conf.json`, keep the plugin commands referenced or disable unused-command stripping for `warpin-tauri-os-permissions` because the Cargo package name (`warpin-tauri-os-permissions`) differs from the runtime plugin ACL key (`warpin-os-permissions`).
