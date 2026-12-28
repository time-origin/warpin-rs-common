//! Open Tauri v2 desktop harness plugin paired 1:1 with `@warpin/tauri-harness-bridge`.
//!
//! Provides:
//! - Universal OS drag-and-drop authorization, snapshots, promised files, and staged pasteboard media
//! - Zero-Base64 raw binary IPC reads (`read_authorized_file_bytes`) and Base64 compatibility reads
//! - Native chunked streaming presigned uploads (`stream_upload_authorized_file` + `cancel_stream_upload`)
//! - Symlink-safe workspace file search (`search_workspace_files`)
//! - General-purpose runtime profiles (`ClientRuntimeProfile` / `--sandbox-profile=<id>`)

pub mod allowlist;
pub mod config;
pub mod error;
pub mod ingest;
#[cfg(target_os = "macos")]
pub mod macos_drag;
pub mod picker;
pub mod runtime_profile;
pub mod upload;

#[cfg(target_os = "macos")]
use std::path::PathBuf;
use tauri::{Emitter, Manager, State, WebviewWindow};

pub use allowlist::{DroppedFileAllowlist, StagedMediaDescriptor, WeakDroppedFileAllowlist};
pub use config::{
    CallerCheckFn, DEFAULT_MAX_DIRECT_READ_BYTES, DEFAULT_MAX_STREAM_UPLOAD_BYTES,
    DEFAULT_OVERSIZED_THRESHOLD_BYTES, EVENT_DRAG_PAYLOAD, EVENT_UPLOAD_PROGRESS,
    HARD_MAX_DIRECT_READ_BYTES, HARD_MAX_STREAM_UPLOAD_BYTES, PLUGIN_NAME, TauriHarnessConfig,
    UploadUrlCheckFn,
};
pub use error::{
    ERR_CALLER_UNAUTHORIZED, ERR_FILE_CONTAINER_PERMISSION_DENIED, ERR_FILE_NOT_FOUND,
    ERR_FILE_OPEN_FAILED, ERR_FILE_PERMISSION_DENIED, ERR_FILE_READ_FAILED, ERR_FILE_TOO_LARGE,
    ERR_FILE_UNREADABLE, ERR_INVALID_PATH, ERR_NATIVE_PICKER_FAILED, ERR_NATIVE_PICKER_UNAVAILABLE,
    ERR_NOT_A_REGULAR_FILE, ERR_PATH_TRAVERSAL_REJECTED, ERR_PRESIGNED_UPLOAD_FAILED,
    ERR_PRESIGNED_UPLOAD_URL_REJECTED, ERR_UPLOAD_CANCELLED, ERR_UPLOAD_PATH_NOT_AUTHORIZED,
    HarnessIpcError, classify_file_io_error, is_macos_app_container_path,
    is_permission_denied_io_error,
};
pub use ingest::{
    AuthorizedFileBytes, DroppedPathClassification, DroppedPathKind, LocalFileUploadPayload,
    NativeDragPayloadEvent, WorkspaceFileEntry, classify_and_prune_allowlist,
    classify_dropped_paths_inner, infer_mime_from_path, read_authorized_file_bytes_inner,
    read_authorized_local_file_for_upload, search_workspace_files_inner,
};
pub use picker::{authorize_picked_paths, pick_local_files_inner};
pub use runtime_profile::{
    ClientRuntimeProfile, DEFAULT_SANDBOX_PROFILE_ENV_VAR, RuntimeProfileBuilder,
    RuntimeProfileMode, parse_sandbox_profile_arg, validate_sandbox_profile_id,
};
pub use upload::{
    ActiveStreamUploads, STREAM_CHUNK_SIZE, StreamUploadRequest, StreamUploadResult,
    UploadProgressEvent, is_blocked_resolved_ip_for_desktop_hostname,
    stream_upload_authorized_file_inner,
};

/// Command names registered under plugin `"warpin-harness"` (`plugin:warpin-harness|<cmd>`).
pub const PLUGIN_COMMANDS: &[&str] = &[
    "classify_dropped_paths",
    "search_workspace_files",
    "read_authorized_file_bytes",
    "read_local_file_for_upload",
    "stream_upload_authorized_file",
    "cancel_stream_upload",
    "get_client_runtime_profile",
    "pick_local_files",
];

/// Standalone Tauri command handlers exported for both plugin registration and custom host wiring.
pub mod commands {
    use super::*;

    #[tauri::command]
    pub fn classify_dropped_paths<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriHarnessConfig<R>>,
        allowlist: State<'_, DroppedFileAllowlist>,
        paths: Vec<String>,
        workspace_root: Option<String>,
        oversized_threshold_bytes: Option<u64>,
    ) -> Result<Vec<DroppedPathClassification>, String> {
        config.check_caller(&window)?;
        let host_max = config.oversized_threshold_bytes();
        let threshold = oversized_threshold_bytes
            .filter(|&v| v > 0)
            .map_or(host_max, |v| v.min(host_max));
        Ok(classify_and_prune_allowlist(
            &allowlist,
            &paths,
            workspace_root.as_deref(),
            threshold,
        ))
    }

    #[tauri::command]
    pub fn search_workspace_files<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriHarnessConfig<R>>,
        workspace_root: String,
        query: String,
        limit: Option<usize>,
    ) -> Result<Vec<WorkspaceFileEntry>, String> {
        config.check_caller(&window)?;
        search_workspace_files_inner(&workspace_root, &query, limit)
    }

    /// Zero-Base64 raw binary IPC read returning `Vec<u8>` via `tauri::ipc::Response`.
    #[tauri::command]
    pub fn read_authorized_file_bytes<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriHarnessConfig<R>>,
        allowlist: State<'_, DroppedFileAllowlist>,
        path: Option<String>,
        staging_token: Option<String>,
        max_bytes: Option<u64>,
    ) -> Result<tauri::ipc::Response, String> {
        config.check_caller(&window)?;
        let data = read_authorized_file_bytes_inner(
            &allowlist,
            path.as_deref(),
            staging_token.as_deref(),
            max_bytes,
            config.max_direct_read_bytes(),
        )
        .map_err(String::from)?;
        Ok(tauri::ipc::Response::new(data.bytes))
    }

    /// Backward-compatible Base64 JSON upload read helper.
    #[tauri::command]
    pub fn read_local_file_for_upload<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriHarnessConfig<R>>,
        allowlist: State<'_, DroppedFileAllowlist>,
        path: String,
        max_bytes: Option<u64>,
    ) -> Result<LocalFileUploadPayload, String> {
        config.check_caller(&window)?;
        read_authorized_local_file_for_upload(
            &allowlist,
            &path,
            max_bytes,
            config.max_direct_read_bytes(),
        )
        .map_err(String::from)
    }

    /// Native 64 KiB chunked streaming upload directly to a validated presigned URL.
    #[tauri::command]
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_upload_authorized_file<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriHarnessConfig<R>>,
        allowlist: State<'_, DroppedFileAllowlist>,
        active_uploads: State<'_, ActiveStreamUploads>,
        upload_id: String,
        path: Option<String>,
        staging_token: Option<String>,
        upload_url: String,
        method: Option<String>,
        headers: Option<std::collections::BTreeMap<String, String>>,
        content_type: Option<String>,
        max_bytes: Option<u64>,
    ) -> Result<StreamUploadResult, String> {
        config.check_caller(&window)?;
        let cfg_clone = config.inner().clone();
        let allowlist_clone = allowlist.inner().clone();
        let active_clone = active_uploads.inner().clone();
        let emit_window = window.clone();

        let request = StreamUploadRequest {
            upload_id,
            path,
            staging_token,
            upload_url,
            method,
            headers,
            content_type,
            max_bytes,
        };

        stream_upload_authorized_file_inner(
            &cfg_clone,
            &allowlist_clone,
            &active_clone,
            request,
            move |progress| {
                let _ = emit_window.emit(EVENT_UPLOAD_PROGRESS, progress);
            },
        )
        .await
        .map_err(String::from)
    }

    /// Signals cancellation for an in-flight `stream_upload_authorized_file` invocation.
    #[tauri::command]
    pub fn cancel_stream_upload<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriHarnessConfig<R>>,
        active_uploads: State<'_, ActiveStreamUploads>,
        upload_id: String,
    ) -> Result<bool, String> {
        config.check_caller(&window)?;
        Ok(active_uploads.cancel(&upload_id))
    }

    /// Returns the active standard or sandbox `ClientRuntimeProfile`.
    #[tauri::command]
    pub fn get_client_runtime_profile<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriHarnessConfig<R>>,
        profile: State<'_, ClientRuntimeProfile>,
    ) -> Result<ClientRuntimeProfile, String> {
        config.check_caller(&window)?;
        Ok(profile.inner().clone())
    }

    /// Opens a native OS Open File dialog on the main UI thread, authorizes every
    /// selected regular file via `DroppedFileAllowlist::record_paths`, and returns
    /// their canonical paths (empty `Vec` if cancelled).
    #[tauri::command]
    pub async fn pick_local_files<R: tauri::Runtime>(
        window: WebviewWindow<R>,
        config: State<'_, TauriHarnessConfig<R>>,
        allowlist: State<'_, DroppedFileAllowlist>,
        multiple: Option<bool>,
        title: Option<String>,
    ) -> Result<Vec<String>, String> {
        config.check_caller(&window)?;
        let allowlist_clone = allowlist.inner().clone();
        pick_local_files_inner(&window, &allowlist_clone, multiple.unwrap_or(true), title)
            .await
            .map_err(String::from)
    }
}

#[cfg(target_os = "macos")]
fn resolve_promise_staging_root<R: tauri::Runtime>(
    config: &TauriHarnessConfig<R>,
    profile: &ClientRuntimeProfile,
) -> PathBuf {
    config
        .promise_staging_root()
        .cloned()
        .unwrap_or_else(|| profile.promise_staging_dir())
}

/// Initializes the `"warpin-harness"` Tauri v2 plugin with managed state, OS drag-drop
/// allowlist recording, macOS native drag hooks, and all harness IPC commands.
pub fn init<R: tauri::Runtime>(config: TauriHarnessConfig<R>) -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new(PLUGIN_NAME)
        .invoke_handler(tauri::generate_handler![
            commands::classify_dropped_paths,
            commands::search_workspace_files,
            commands::read_authorized_file_bytes,
            commands::read_local_file_for_upload,
            commands::stream_upload_authorized_file,
            commands::cancel_stream_upload,
            commands::get_client_runtime_profile,
            commands::pick_local_files,
        ])
        .setup(move |app, _api| {
            let profile = match config.runtime_profile() {
                Some(existing) => existing.clone(),
                None => ClientRuntimeProfile::resolve_from_env(&app.config().identifier)?,
            };
            let allowlist = DroppedFileAllowlist::new();
            let active_uploads = ActiveStreamUploads::new();

            #[cfg(target_os = "macos")]
            let promise_root = resolve_promise_staging_root(&config, &profile);

            app.manage(config.clone());
            app.manage(profile);
            app.manage(allowlist.clone());
            app.manage(active_uploads);

            #[cfg(target_os = "macos")]
            if let Some(main_window) = app.get_webview_window("main") {
                macos_drag::install_drag_hook(
                    &main_window,
                    &allowlist,
                    promise_root,
                    config.max_direct_read_bytes(),
                    config.max_stream_upload_bytes(),
                );
            }

            Ok(())
        })
        .on_webview_ready(|webview| {
            #[cfg(target_os = "macos")]
            if webview.label() == "main" {
                let app = webview.app_handle();
                if let (Some(window), Some(config), Some(allowlist), Some(profile)) = (
                    app.get_webview_window(webview.label()),
                    app.try_state::<TauriHarnessConfig<R>>(),
                    app.try_state::<DroppedFileAllowlist>(),
                    app.try_state::<ClientRuntimeProfile>(),
                ) {
                    let promise_root = resolve_promise_staging_root(&config, &profile);
                    macos_drag::install_drag_hook(
                        &window,
                        &allowlist,
                        promise_root,
                        config.max_direct_read_bytes(),
                        config.max_stream_upload_bytes(),
                    );
                }
            }
            #[cfg(not(target_os = "macos"))]
            let _ = webview;
        })
        .on_event(|app, event| {
            if let tauri::RunEvent::WindowEvent {
                label,
                event: tauri::WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }),
                ..
            } = event
            {
                let allowed = match (
                    app.get_webview_window(label),
                    app.try_state::<TauriHarnessConfig<R>>(),
                ) {
                    (Some(wv), Some(cfg)) => cfg.check_caller(&wv).is_ok(),
                    _ => label == "main",
                };
                if allowed && let Some(allowlist) = app.try_state::<DroppedFileAllowlist>() {
                    allowlist.record_os_dropped_paths(paths);
                }
            }
        })
        .build()
}
