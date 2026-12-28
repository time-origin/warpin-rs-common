//! Native OS Open File picker (`pick_local_files`) integrated directly with
//! `DroppedFileAllowlist` so selected files enter the same 3-tier classification
//! and native streaming upload pipeline without WebView `<input type="file">` CSP issues.

use std::collections::HashSet;
#[cfg(target_os = "macos")]
use std::ffi::{CStr, CString, c_char, c_void};
use std::fs;
use std::path::{Path, PathBuf};
use tauri::WebviewWindow;

use crate::allowlist::DroppedFileAllowlist;
#[cfg(target_os = "macos")]
use crate::error::ERR_NATIVE_PICKER_FAILED;
#[cfg(not(target_os = "macos"))]
use crate::error::ERR_NATIVE_PICKER_UNAVAILABLE;
use crate::error::HarnessIpcError;
use crate::ingest::has_parent_dir_component;

#[cfg(target_os = "macos")]
const MAX_PICKER_TITLE_CHARS: usize = 256;

#[cfg(target_os = "macos")]
type WarpinMacosPickerCallback = extern "C" fn(
    ctx: *mut c_void,
    paths_utf8: *const *const c_char,
    path_count: usize,
    error_utf8: *const c_char,
);

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn warpin_macos_pick_local_files(
        ns_window_ptr: *mut c_void,
        allow_multiple: bool,
        title_utf8: *const c_char,
        callback: WarpinMacosPickerCallback,
        ctx: *mut c_void,
    ) -> bool;

    #[cfg(test)]
    fn warpin_macos_picker_filter_paths_for_test(
        input_paths_utf8: *const *const c_char,
        input_count: usize,
        callback: WarpinMacosPickerCallback,
        ctx: *mut c_void,
    );

    #[cfg(test)]
    fn warpin_macos_picker_test_delivery_dealloc(
        deliver_before_release: bool,
        callback: WarpinMacosPickerCallback,
        ctx: *mut c_void,
    );
}

#[cfg(target_os = "macos")]
struct PickerCallbackCtx {
    sender: Option<tokio::sync::oneshot::Sender<Result<Vec<String>, String>>>,
}

#[cfg(target_os = "macos")]
extern "C" fn ffi_on_picker_complete(
    ctx_ptr: *mut c_void,
    paths_utf8: *const *const c_char,
    path_count: usize,
    error_utf8: *const c_char,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ctx_ptr.is_null() {
            return;
        }
        // SAFETY: ObjC invokes `ffi_on_picker_complete` at most once per `Box::into_raw` context.
        let mut boxed = unsafe { Box::from_raw(ctx_ptr.cast::<PickerCallbackCtx>()) };
        let Some(sender) = boxed.sender.take() else {
            return;
        };

        if !error_utf8.is_null() {
            let reason = unsafe { CStr::from_ptr(error_utf8) }
                .to_string_lossy()
                .into_owned();
            let _ = sender.send(Err(reason));
            return;
        }

        let mut selected = Vec::with_capacity(if paths_utf8.is_null() { 0 } else { path_count });
        if !paths_utf8.is_null() && path_count > 0 {
            let ptrs = unsafe { std::slice::from_raw_parts(paths_utf8, path_count) };
            for &ptr in ptrs {
                if !ptr.is_null()
                    && let Ok(s) = unsafe { CStr::from_ptr(ptr) }.to_str()
                    && !s.is_empty()
                {
                    selected.push(s.to_string());
                }
            }
        }
        let _ = sender.send(Ok(selected));
    }));
}

/// Canonicalizes, filters to regular files only, deduplicates, and immediately authorizes
/// paths returned by a trusted native OS file picker dialog in `allowlist`.
///
/// # Security
/// Only pass paths returned directly by a native OS dialog (`NSOpenPanel`); NEVER pass
/// untrusted paths supplied by WebView JavaScript.
pub fn authorize_picked_paths(
    allowlist: &DroppedFileAllowlist,
    raw_paths: Vec<String>,
) -> Vec<String> {
    let mut canonical_paths: Vec<PathBuf> = Vec::with_capacity(raw_paths.len());
    let mut seen: HashSet<PathBuf> = HashSet::with_capacity(raw_paths.len());

    for raw in raw_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            continue;
        }
        let path = Path::new(trimmed);
        if has_parent_dir_component(path) {
            continue;
        }
        let Ok(canonical) = fs::canonicalize(path) else {
            continue;
        };
        let Ok(meta) = fs::metadata(&canonical) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if seen.insert(canonical.clone()) {
            canonical_paths.push(canonical);
        }
    }

    if !canonical_paths.is_empty() {
        allowlist.record_paths(&canonical_paths);
    }

    canonical_paths
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

/// Opens the native OS Open File dialog without blocking the Tauri async worker or UI thread,
/// authorizes all selected regular files via `allowlist.record_paths(&paths)`, and returns
/// their canonical paths (or an empty `Vec` if the user cancels).
pub async fn pick_local_files_inner<R: tauri::Runtime>(
    window: &WebviewWindow<R>,
    allowlist: &DroppedFileAllowlist,
    multiple: bool,
    title: Option<String>,
) -> Result<Vec<String>, HarnessIpcError> {
    #[cfg(target_os = "macos")]
    {
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Vec<String>, String>>();
        let win_for_main = window.clone();

        let sanitized_title = title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(MAX_PICKER_TITLE_CHARS).collect::<String>());

        // Move `tx` directly into the main-thread closure so if the main loop drops the
        // queued task without executing it, `tx` drops immediately and `rx.await` wakes
        // cleanly instead of deadlocking.
        if let Err(err) = window.run_on_main_thread(move || {
            let ns_window_ptr = win_for_main.ns_window().unwrap_or(std::ptr::null_mut());
            let title_cstr = sanitized_title
                .as_deref()
                .and_then(|s| CString::new(s).ok());
            let title_ptr = title_cstr
                .as_ref()
                .map_or(std::ptr::null(), |c| c.as_ptr());

            let raw_ctx = Box::into_raw(Box::new(PickerCallbackCtx { sender: Some(tx) }));
            let started = unsafe {
                warpin_macos_pick_local_files(
                    ns_window_ptr,
                    multiple,
                    title_ptr,
                    ffi_on_picker_complete,
                    raw_ctx.cast::<c_void>(),
                )
            };
            if !started {
                // SAFETY: `warpin_macos_pick_local_files` returns `false` only before retaining
                // or invoking `callback`, so we still uniquely own `raw_ctx`.
                let mut boxed = unsafe { Box::from_raw(raw_ctx) };
                if let Some(sender) = boxed.sender.take() {
                    let _ = sender.send(Err("failed to present native macOS file picker".to_string()));
                }
            }
        }) {
            return Err(HarnessIpcError::new(
                ERR_NATIVE_PICKER_FAILED,
                format!("failed to schedule native file picker on main thread: {err}"),
            ));
        }

        let raw_paths = match rx.await {
            Ok(Ok(paths)) => paths,
            Ok(Err(reason)) => return Err(HarnessIpcError::new(ERR_NATIVE_PICKER_FAILED, reason)),
            Err(_) => {
                return Err(HarnessIpcError::new(
                    ERR_NATIVE_PICKER_FAILED,
                    "native file picker did not complete",
                ));
            }
        };

        Ok(authorize_picked_paths(allowlist, raw_paths))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (window, allowlist, multiple, title);
        Err(HarnessIpcError::new(
            ERR_NATIVE_PICKER_UNAVAILABLE,
            "native picker not implemented on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_MAX_DIRECT_READ_BYTES;
    use crate::ingest::read_authorized_file_bytes_inner;
    use tempfile::TempDir;

    #[test]
    fn authorize_picked_paths_canonicalizes_dedups_authorizes_files_and_rejects_dirs_and_traversal() {
        let tmp = TempDir::new().unwrap();
        let file_a = tmp.path().join("video_22mb.mp4");
        let file_b = tmp.path().join("report.pdf");
        let sub_dir = tmp.path().join("folder.app");
        fs::write(&file_a, b"mp4-bytes").unwrap();
        fs::write(&file_b, b"%PDF-1.4").unwrap();
        fs::create_dir_all(&sub_dir).unwrap();

        let canonical_a = fs::canonicalize(&file_a).unwrap();
        let canonical_b = fs::canonicalize(&file_b).unwrap();
        let canonical_dir = fs::canonicalize(&sub_dir).unwrap();

        let allowlist = DroppedFileAllowlist::new();

        // Cancel (empty Vec) is a clean no-op.
        assert!(authorize_picked_paths(&allowlist, Vec::new()).is_empty());

        let traversal = format!("{}/../report.pdf", sub_dir.display());
        let picked = authorize_picked_paths(
            &allowlist,
            vec![
                file_a.to_string_lossy().into_owned(),
                file_a.to_string_lossy().into_owned(), // duplicate
                sub_dir.to_string_lossy().into_owned(), // directory / bundle rejected
                tmp.path().join("missing.mp4").to_string_lossy().into_owned(),
                traversal,
                "bad\0path.mp4".to_string(),
                "".to_string(),
                file_b.to_string_lossy().into_owned(),
            ],
        );

        assert_eq!(
            picked,
            vec![
                canonical_a.to_string_lossy().into_owned(),
                canonical_b.to_string_lossy().into_owned(),
            ]
        );
        assert!(allowlist.contains_canonical(&canonical_a));
        assert!(allowlist.contains_canonical(&canonical_b));
        assert!(!allowlist.contains_canonical(&canonical_dir));

        // Immediately readable via authorized IPC read pipeline!
        let read = read_authorized_file_bytes_inner(
            &allowlist,
            Some(&picked[0]),
            None,
            None,
            DEFAULT_MAX_DIRECT_READ_BYTES,
        )
        .unwrap();
        assert_eq!(read.bytes, b"mp4-bytes");

        // Feeds directly into `classify_and_prune_allowlist` without losing authorization
        // for external uploadable files while pruning workspace-local ones.
        let workspace = tmp.path().join("ws");
        fs::create_dir_all(&workspace).unwrap();
        let ws_file = workspace.join("local.mp4");
        fs::write(&ws_file, b"ws-video").unwrap();
        let picked_ws = authorize_picked_paths(
            &allowlist,
            vec![
                ws_file.to_string_lossy().into_owned(),
                file_a.to_string_lossy().into_owned(),
            ],
        );
        let classified = crate::ingest::classify_and_prune_allowlist(
            &allowlist,
            &picked_ws,
            Some(&workspace.to_string_lossy()),
            crate::config::DEFAULT_OVERSIZED_THRESHOLD_BYTES,
        );
        assert_eq!(classified.len(), 2);
        assert_eq!(classified[0].kind, crate::ingest::DroppedPathKind::WorkspaceLocal);
        assert_eq!(classified[0].rel_path.as_deref(), Some("local.mp4"));
        assert!(!allowlist.contains_canonical(&fs::canonicalize(&ws_file).unwrap()));
        assert_eq!(classified[1].kind, crate::ingest::DroppedPathKind::ExternalUploadable);
        assert!(allowlist.contains_canonical(&canonical_a));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_objc_picker_filter_resolves_symlinks_rejects_directories_and_handles_empty() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let real_file = tmp.path().join("clip.mp4");
        fs::write(&real_file, b"real-video").unwrap();
        let sym_to_file = tmp.path().join("alias_clip.mp4");
        symlink(&real_file, &sym_to_file).unwrap();

        let dir_path = tmp.path().join("nested_bundle.app");
        fs::create_dir_all(&dir_path).unwrap();
        let sym_to_dir = tmp.path().join("alias_dir");
        symlink(&dir_path, &sym_to_dir).unwrap();

        let missing = tmp.path().join("ghost.mp4");

        let inputs: Vec<CString> = [
            &real_file,
            &sym_to_file,
            &dir_path,
            &sym_to_dir,
            &missing,
        ]
        .iter()
        .map(|p| CString::new(p.to_string_lossy().as_ref()).unwrap())
        .collect();
        let ptrs: Vec<*const c_char> = inputs.iter().map(|c| c.as_ptr()).collect();

        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Vec<String>, String>>();
        let raw_ctx = Box::into_raw(Box::new(PickerCallbackCtx { sender: Some(tx) }));
        unsafe {
            warpin_macos_picker_filter_paths_for_test(
                ptrs.as_ptr(),
                ptrs.len(),
                ffi_on_picker_complete,
                raw_ctx.cast::<c_void>(),
            );
        }

        let filtered = rx.await.unwrap().unwrap();
        let allowlist = DroppedFileAllowlist::new();
        let authorized = authorize_picked_paths(&allowlist, filtered);
        let expected = fs::canonicalize(&real_file)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(authorized, vec![expected]);
        assert!(allowlist.contains_canonical(&fs::canonicalize(&real_file).unwrap()));
        assert!(!allowlist.contains_canonical(&fs::canonicalize(&dir_path).unwrap()));

        // Empty list (cancel simulation) completes cleanly with empty Vec.
        let (tx2, rx2) = tokio::sync::oneshot::channel::<Result<Vec<String>, String>>();
        let raw_ctx2 = Box::into_raw(Box::new(PickerCallbackCtx { sender: Some(tx2) }));
        unsafe {
            warpin_macos_picker_filter_paths_for_test(
                std::ptr::null(),
                0,
                ffi_on_picker_complete,
                raw_ctx2.cast::<c_void>(),
            );
        }
        assert!(rx2.await.unwrap().unwrap().is_empty());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_objc_picker_delivery_dealloc_invokes_callback_exactly_once_without_double_free() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingCtx {
            calls: &'static AtomicUsize,
            sender: Option<tokio::sync::oneshot::Sender<Result<Vec<String>, String>>>,
        }

        extern "C" fn counting_callback(
            ctx_ptr: *mut c_void,
            paths_utf8: *const *const c_char,
            path_count: usize,
            error_utf8: *const c_char,
        ) {
            if ctx_ptr.is_null() {
                return;
            }
            let mut boxed = unsafe { Box::from_raw(ctx_ptr.cast::<CountingCtx>()) };
            boxed.calls.fetch_add(1, Ordering::SeqCst);
            let Some(sender) = boxed.sender.take() else {
                return;
            };
            if !error_utf8.is_null() {
                let msg = unsafe { CStr::from_ptr(error_utf8) }
                    .to_string_lossy()
                    .into_owned();
                let _ = sender.send(Err(msg));
                return;
            }
            let _ = (paths_utf8, path_count);
            let _ = sender.send(Ok(Vec::new()));
        }

        // Case 1: Undelivered delivery object deallocated (simulating GCD/AppKit dropping block)
        // MUST invoke callback exactly once with dismissal error and wake rx.await cleanly!
        static UNDELIVERED_CALLS: AtomicUsize = AtomicUsize::new(0);
        let (tx1, rx1) = tokio::sync::oneshot::channel();
        let ctx1 = Box::into_raw(Box::new(CountingCtx {
            calls: &UNDELIVERED_CALLS,
            sender: Some(tx1),
        }));
        unsafe {
            warpin_macos_picker_test_delivery_dealloc(
                false,
                counting_callback,
                ctx1.cast::<c_void>(),
            );
        }
        let err_msg = rx1
            .await
            .unwrap()
            .expect_err("undelivered dealloc must send dismissal error");
        assert!(err_msg.contains("dismissed before completion"));
        assert_eq!(UNDELIVERED_CALLS.load(Ordering::SeqCst), 1);

        // Case 2: Already-delivered object receiving duplicate call + dealloc
        // MUST invoke callback exactly once (zero double-free)!
        static DELIVERED_CALLS: AtomicUsize = AtomicUsize::new(0);
        let (tx2, rx2) = tokio::sync::oneshot::channel();
        let ctx2 = Box::into_raw(Box::new(CountingCtx {
            calls: &DELIVERED_CALLS,
            sender: Some(tx2),
        }));
        unsafe {
            warpin_macos_picker_test_delivery_dealloc(
                true,
                counting_callback,
                ctx2.cast::<c_void>(),
            );
        }
        assert!(rx2.await.unwrap().unwrap().is_empty());
        assert_eq!(DELIVERED_CALLS.load(Ordering::SeqCst), 1);
    }
}
