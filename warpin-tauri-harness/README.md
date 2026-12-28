# warpin-tauri-harness

Open Tauri v2 desktop harness plugin crate paired 1:1 with `@warpin/tauri-harness-bridge`:

- **Universal OS drag-and-drop** (`macos_drag` + `WindowEvent::DragDrop`):
  - Sandboxed container & standard file URLs with security-scoped access and bounded synchronous snapshot capture (`<= 20 MiB`).
  - `NSFilePromiseReceiver` support (Feishu/Lark, Apple Photos, Mail, iCloud) into isolated cache staging with automatic cleanup.
  - Pure pasteboard memory media capture (`public.png`, `public.jpeg`, `public.webp`, `public.tiff` -> PNG, `public.mpeg-4`) via bounded `staging_token`.
- **Native OS file picker** (`pick_local_files`): opens the non-blocking native macOS `NSOpenPanel` dialog on the main UI thread, authorizes selected regular files into `DroppedFileAllowlist`, and returns canonical paths for the same 3-tier classification and streaming upload pipeline.
- **Zero-Base64 binary IPC** (`read_authorized_file_bytes` via `tauri::ipc::Response`) plus backward-compatible `read_local_file_for_upload`.
- **Native streaming presigned upload** (`stream_upload_authorized_file` + `cancel_stream_upload`) in 64 KiB chunks up to 200 MiB with strict HTTPS + SSRF/DNS-rebinding protection and `warpin-harness://upload-progress` events.
- **Workspace file search** (`search_workspace_files`) with symlink-escape protection and ignored-dir filtering.
- **Isolated runtime profiles** (`ClientRuntimeProfile` / `--sandbox-profile=<id>` + `WARPIN_SANDBOX_PROFILE`).

Register in a Tauri v2 app:

```rust,ignore
let config = warpin_tauri_harness::TauriHarnessConfig::default();
tauri::Builder::default()
    .plugin(warpin_tauri_harness::init(config))
```

Add `"warpin-harness:default"` to your app's capability permissions (e.g. `capabilities/default.json`).

> **Notes for integrators:**
> - Clipboard helpers (`read_clipboard_payload` / `write_clipboard_text`) in `@warpin/tauri-harness-bridge` are intentionally host-provided (with browser Clipboard API fallback) and are not registered as plugin commands by `warpin-tauri-harness`.
> - If your Tauri app enables `removeUnusedCommands: true` in `tauri.conf.json`, keep the plugin commands referenced or disable unused-command stripping for `warpin-tauri-harness` because the Cargo package name (`warpin-tauri-harness`) differs from the runtime plugin ACL key (`warpin-harness`).
