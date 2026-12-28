//! macOS native drag-and-drop bridge backed by `objc/macos_drag.m`.
//!
//! Covers:
//! 1. Sandboxed container & standard file URLs (Finder, WeChat, WeCom, QQ, DingTalk, Messages, Mail)
//!    with security-scoped resource access + synchronous bounded snapshot (`<= 20 MiB`).
//! 2. `NSFilePromiseReceiver` drags (Feishu/Lark, Apple Photos, Mail, iCloud) into isolated cache
//!    staging `<cache>/warpin-drag-promises/<uuid>/` with automatic cleanup.
//! 3. Pure pasteboard memory media (`public.png`, `public.jpeg`, `public.webp`, `public.tiff` -> PNG,
//!    `public.mpeg-4`) via bounded `staging_token`.

#[cfg(test)]
use std::ffi::c_int;
use std::ffi::{CStr, c_char, c_void};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use tauri::{Emitter, WebviewWindow};

use crate::allowlist::{DroppedFileAllowlist, WeakDroppedFileAllowlist};
use crate::config::{
    EVENT_DRAG_PAYLOAD, HARD_MAX_DIRECT_READ_BYTES, HARD_MAX_STREAM_UPLOAD_BYTES,
};
use crate::ingest::{NativeDragPayloadEvent, infer_mime_from_path};

#[repr(C)]
struct WarpinMacosDragCallbacks {
    on_file_url: extern "C" fn(
        ctx: *mut c_void,
        path_utf8: *const c_char,
        total_url_count: usize,
        fallback_pb_bytes: *const u8,
        fallback_pb_len: usize,
        fallback_pb_mime_utf8: *const c_char,
    ),
    on_promised_files: extern "C" fn(
        ctx: *mut c_void,
        paths_utf8: *const *const c_char,
        path_count: usize,
        cleanup_dir_utf8: *const c_char,
    ),
    on_staged_media: extern "C" fn(
        ctx: *mut c_void,
        file_name_utf8: *const c_char,
        media_type_utf8: *const c_char,
        bytes: *const u8,
        len: usize,
    ),
    get_promise_root: extern "C" fn(ctx: *mut c_void, out_buf: *mut c_char, out_cap: usize) -> usize,
}

unsafe extern "C" {
    fn warpin_macos_drag_install(
        webview_ptr: *mut c_void,
        max_staged_bytes: u64,
        callbacks: *const WarpinMacosDragCallbacks,
        ctx: *mut c_void,
    ) -> bool;

    #[cfg(test)]
    fn warpin_macos_drag_inspect_pasteboard(
        pb_ptr: *mut c_void,
        max_staged_bytes: u64,
        callbacks: *const WarpinMacosDragCallbacks,
        ctx: *mut c_void,
    ) -> c_int;
}

type EventEmitterFn = Arc<dyn Fn(NativeDragPayloadEvent) + Send + Sync>;

struct DragHookContext {
    allowlist: WeakDroppedFileAllowlist,
    promise_root: PathBuf,
    max_direct_bytes: u64,
    max_stream_bytes: u64,
    emit_payload: EventEmitterFn,
}

static HOOK_CONTEXT: Mutex<Option<Arc<DragHookContext>>> = Mutex::new(None);

fn active_hook_context() -> Option<Arc<DragHookContext>> {
    HOOK_CONTEXT.lock().ok()?.clone()
}

fn read_bounded_file_bytes(canonical: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let file = File::open(canonical).ok()?;
    let mut buffer = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buffer)
        .ok()?;
    if (buffer.len() as u64) > max_bytes {
        return None;
    }
    Some(buffer)
}

fn handle_file_url_callback(
    ctx: &DragHookContext,
    path_str: &str,
    total_url_count: usize,
    fallback_pb: Option<(&str, &[u8])>,
) {
    let Some(allowlist) = ctx.allowlist.upgrade() else {
        return;
    };
    let path = Path::new(path_str);
    if path.as_os_str().is_empty() || path_str.contains('\0') {
        return;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return;
    }

    // Authorize canonical path synchronously BEFORE wry emits `tauri://drag-drop`.
    allowlist.record_os_dropped_paths([path]);

    if fs::symlink_metadata(path).is_err() {
        return;
    }
    let Ok(canonical) = fs::canonicalize(path) else {
        return;
    };
    let Ok(meta) = fs::metadata(&canonical) else {
        return;
    };
    let max_direct = ctx.max_direct_bytes.clamp(1, HARD_MAX_DIRECT_READ_BYTES);
    if !meta.is_file() || meta.len() > max_direct {
        return;
    }

    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| canonical.to_string_lossy().into_owned());
    let inferred_mime = infer_mime_from_path(&canonical);

    if let Some(bytes) = read_bounded_file_bytes(&canonical, max_direct) {
        allowlist.record_snapshot(canonical, file_name, inferred_mime, bytes);
    } else if total_url_count == 1
        && inferred_mime.starts_with("image/")
        && let Some((pb_mime, pb_bytes)) = fallback_pb
        && !pb_bytes.is_empty()
        && (pb_bytes.len() as u64) <= max_direct
    {
        allowlist.record_snapshot(
            canonical,
            file_name,
            pb_mime.to_string(),
            pb_bytes.to_vec(),
        );
    }
}

fn handle_promised_files_callback(
    ctx: &DragHookContext,
    raw_paths: &[String],
    cleanup_dir: Option<PathBuf>,
) {
    // Strictly validate that cleanup_dir is a canonical subdirectory under ctx.promise_root!
    let Ok(canonical_root) = fs::canonicalize(&ctx.promise_root) else {
        return;
    };
    let Some(raw_batch_dir) = cleanup_dir else {
        return;
    };
    let Ok(canonical_batch_dir) = fs::canonicalize(&raw_batch_dir) else {
        return;
    };
    if !canonical_batch_dir.is_dir()
        || !canonical_batch_dir.starts_with(&canonical_root)
        || canonical_batch_dir == canonical_root
    {
        return;
    }

    let Some(allowlist) = ctx.allowlist.upgrade() else {
        let _ = fs::remove_dir_all(&canonical_batch_dir);
        return;
    };

    let max_stream = ctx.max_stream_bytes.clamp(1, HARD_MAX_STREAM_UPLOAD_BYTES);
    let mut accepted = Vec::new();
    for raw in raw_paths {
        let path = Path::new(raw);
        let Ok(sym_meta) = fs::symlink_metadata(path) else {
            continue;
        };

        // Check whether the entry's own parent lies strictly inside canonical_batch_dir.
        let parent_inside_batch = path
            .parent()
            .and_then(|p| fs::canonicalize(p).ok())
            .is_some_and(|cp| cp.starts_with(&canonical_batch_dir));

        // NEVER follow symlinks or delete targets outside staging!
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            if parent_inside_batch && sym_meta.file_type().is_symlink() {
                // Only remove the symlink entry itself inside batchDir; never touch its target!
                let _ = fs::remove_file(path);
            }
            continue;
        }

        let Ok(canonical) = fs::canonicalize(path) else {
            continue;
        };
        if !canonical.starts_with(&canonical_batch_dir) {
            continue;
        }
        if sym_meta.len() > max_stream {
            let _ = fs::remove_file(&canonical);
            continue;
        }

        if let Some(tracked_canonical) =
            allowlist.record_promise_file(&canonical, canonical_batch_dir.clone())
        {
            accepted.push(tracked_canonical.to_string_lossy().into_owned());
        } else {
            let _ = fs::remove_file(&canonical);
        }
    }

    if accepted.is_empty() {
        let _ = fs::remove_dir(&canonical_batch_dir);
        return;
    }

    (ctx.emit_payload)(NativeDragPayloadEvent::PromisedFiles { paths: accepted });
}

fn handle_staged_media_callback(
    ctx: &DragHookContext,
    file_name: &str,
    media_type: &str,
    bytes: &[u8],
) {
    let Some(allowlist) = ctx.allowlist.upgrade() else {
        return;
    };
    let max_direct = ctx.max_direct_bytes.clamp(1, HARD_MAX_DIRECT_READ_BYTES);
    if bytes.is_empty() || (bytes.len() as u64) > max_direct {
        return;
    }

    if let Some(descriptor) = allowlist.record_staged_media(
        file_name.to_string(),
        media_type.to_string(),
        bytes.to_vec(),
    ) {
        (ctx.emit_payload)(NativeDragPayloadEvent::StagedMedia {
            items: vec![descriptor],
        });
    }
}

extern "C" fn ffi_on_file_url(
    ctx_ptr: *mut c_void,
    path_utf8: *const c_char,
    total_url_count: usize,
    fallback_pb_bytes: *const u8,
    fallback_pb_len: usize,
    fallback_pb_mime_utf8: *const c_char,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if path_utf8.is_null() {
            return;
        }
        let ctx_opt = resolve_ctx(ctx_ptr);
        let Some(ctx) = ctx_opt else {
            return;
        };
        let Ok(path_str) = unsafe { CStr::from_ptr(path_utf8) }.to_str() else {
            return;
        };
        let fallback = if !fallback_pb_bytes.is_null()
            && fallback_pb_len > 0
            && !fallback_pb_mime_utf8.is_null()
        {
            unsafe { CStr::from_ptr(fallback_pb_mime_utf8) }
                .to_str()
                .ok()
                .map(|mime| (mime, unsafe { std::slice::from_raw_parts(fallback_pb_bytes, fallback_pb_len) }))
        } else {
            None
        };
        handle_file_url_callback(&ctx, path_str, total_url_count, fallback);
    }));
}

extern "C" fn ffi_on_promised_files(
    ctx_ptr: *mut c_void,
    paths_utf8: *const *const c_char,
    path_count: usize,
    cleanup_dir_utf8: *const c_char,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if paths_utf8.is_null() || path_count == 0 {
            return;
        }
        let Some(ctx) = resolve_ctx(ctx_ptr) else {
            return;
        };
        let ptrs = unsafe { std::slice::from_raw_parts(paths_utf8, path_count) };
        let mut paths = Vec::with_capacity(path_count);
        for &p in ptrs {
            if !p.is_null()
                && let Ok(s) = unsafe { CStr::from_ptr(p) }.to_str()
            {
                paths.push(s.to_string());
            }
        }
        let cleanup_dir = if !cleanup_dir_utf8.is_null() {
            unsafe { CStr::from_ptr(cleanup_dir_utf8) }
                .to_str()
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        } else {
            None
        };
        handle_promised_files_callback(&ctx, &paths, cleanup_dir);
    }));
}

extern "C" fn ffi_on_staged_media(
    ctx_ptr: *mut c_void,
    file_name_utf8: *const c_char,
    media_type_utf8: *const c_char,
    bytes: *const u8,
    len: usize,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if file_name_utf8.is_null() || media_type_utf8.is_null() || bytes.is_null() || len == 0 {
            return;
        }
        let Some(ctx) = resolve_ctx(ctx_ptr) else {
            return;
        };
        let Ok(file_name) = unsafe { CStr::from_ptr(file_name_utf8) }.to_str() else {
            return;
        };
        let Ok(media_type) = unsafe { CStr::from_ptr(media_type_utf8) }.to_str() else {
            return;
        };
        let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
        handle_staged_media_callback(&ctx, file_name, media_type, slice);
    }));
}

extern "C" fn ffi_get_promise_root(
    ctx_ptr: *mut c_void,
    out_buf: *mut c_char,
    out_cap: usize,
) -> usize {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if out_buf.is_null() || out_cap == 0 {
            return 0;
        }
        let Some(ctx) = resolve_ctx(ctx_ptr) else {
            return 0;
        };
        let root_str = ctx.promise_root.to_string_lossy();
        let bytes = root_str.as_bytes();
        if bytes.is_empty() || bytes.len() >= out_cap {
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf.cast::<u8>(), bytes.len());
            *out_buf.add(bytes.len()) = 0;
        }
        bytes.len()
    }))
    .unwrap_or(0)
}

fn resolve_ctx(ctx_ptr: *mut c_void) -> Option<Arc<DragHookContext>> {
    if !ctx_ptr.is_null() {
        // SAFETY: Test helpers pass a valid `&Arc<DragHookContext>` pointer alive for the call.
        let borrowed = unsafe { &*(ctx_ptr as *const Arc<DragHookContext>) };
        return Some(Arc::clone(borrowed));
    }
    active_hook_context()
}

fn build_callbacks() -> WarpinMacosDragCallbacks {
    WarpinMacosDragCallbacks {
        on_file_url: ffi_on_file_url,
        on_promised_files: ffi_on_promised_files,
        on_staged_media: ffi_on_staged_media,
        get_promise_root: ffi_get_promise_root,
    }
}

/// Installs the macOS AppKit drag hook on `window` once.
pub fn install_drag_hook<R: tauri::Runtime>(
    window: &WebviewWindow<R>,
    allowlist: &DroppedFileAllowlist,
    promise_root: PathBuf,
    max_direct_bytes: u64,
    max_stream_bytes: u64,
) {
    let win_clone = window.clone();
    let emit_payload: EventEmitterFn = Arc::new(move |payload| {
        let _ = win_clone.emit(EVENT_DRAG_PAYLOAD, payload);
    });

    let ctx = Arc::new(DragHookContext {
        allowlist: allowlist.downgrade(),
        promise_root,
        max_direct_bytes: max_direct_bytes.clamp(1, HARD_MAX_DIRECT_READ_BYTES),
        max_stream_bytes: max_stream_bytes.clamp(1, HARD_MAX_STREAM_UPLOAD_BYTES),
        emit_payload,
    });

    if let Ok(mut slot) = HOOK_CONTEXT.lock() {
        *slot = Some(ctx);
    }

    let max_staged = max_direct_bytes.clamp(1, HARD_MAX_DIRECT_READ_BYTES);
    let _ = window.with_webview(move |webview| {
        let callbacks = build_callbacks();
        let installed = unsafe {
            warpin_macos_drag_install(
                webview.inner(),
                max_staged,
                &callbacks,
                std::ptr::null_mut(),
            )
        };
        if !installed {
            tracing::warn!("warpin-tauri-harness: macOS drag hook installation skipped");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::read_authorized_file_bytes_inner;
    use std::ffi::CString;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    unsafe extern "C" {
        fn warpin_macos_test_pb_create() -> *mut c_void;
        fn warpin_macos_test_pb_destroy(pb_ptr: *mut c_void);
        fn warpin_macos_test_pb_add_file_url(pb_ptr: *mut c_void, path_utf8: *const c_char)
            -> bool;
        fn warpin_macos_test_pb_set_data(
            pb_ptr: *mut c_void,
            uti_utf8: *const c_char,
            bytes: *const u8,
            len: usize,
        ) -> bool;
        fn warpin_macos_test_pb_set_tiff_rgb_pixel(pb_ptr: *mut c_void) -> bool;
    }

    struct TestPasteboard(*mut c_void);
    impl TestPasteboard {
        fn new() -> Self {
            Self(unsafe { warpin_macos_test_pb_create() })
        }
    }
    impl Drop for TestPasteboard {
        fn drop(&mut self) {
            unsafe { warpin_macos_test_pb_destroy(self.0) };
        }
    }

    #[test]
    fn captures_file_url_snapshot_and_handles_container_eperm_fallback() {
        let tmp = TempDir::new().unwrap();
        let img = tmp.path().join("sample.png");
        let original = b"\x89PNG\r\n\x1a\nfrom-disk";
        fs::write(&img, original).unwrap();
        let canonical = fs::canonicalize(&img).unwrap();

        let allowlist = DroppedFileAllowlist::new();
        let emitted = Arc::new(Mutex::new(Vec::<NativeDragPayloadEvent>::new()));
        let emitted_clone = Arc::clone(&emitted);
        let ctx = Arc::new(DragHookContext {
            allowlist: allowlist.downgrade(),
            promise_root: tmp.path().join("promises"),
            max_direct_bytes: HARD_MAX_DIRECT_READ_BYTES,
            max_stream_bytes: HARD_MAX_STREAM_UPLOAD_BYTES,
            emit_payload: Arc::new(move |ev| emitted_clone.lock().unwrap().push(ev)),
        });

        let pb = TestPasteboard::new();
        let c_path = CString::new(img.to_string_lossy().as_ref()).unwrap();
        assert!(unsafe { warpin_macos_test_pb_add_file_url(pb.0, c_path.as_ptr()) });

        let callbacks = build_callbacks();
        let flags = unsafe {
            warpin_macos_drag_inspect_pasteboard(
                pb.0,
                HARD_MAX_DIRECT_READ_BYTES,
                &callbacks,
                (&ctx as *const Arc<DragHookContext>) as *mut c_void,
            )
        };
        assert_ne!(flags & 1, 0);
        assert!(allowlist.contains_canonical(&canonical));

        // Overwrite disk to prove snapshot bytes are served!
        fs::write(&img, b"MUTATED").unwrap();
        let read = read_authorized_file_bytes_inner(
            &allowlist,
            Some(&img.to_string_lossy()),
            None,
            None,
            HARD_MAX_DIRECT_READ_BYTES,
        )
        .unwrap();
        assert_eq!(read.bytes, original);

        // Now test unreadable single image file with pasteboard PNG fallback
        let locked = tmp.path().join("locked.png");
        fs::write(&locked, b"unreadable").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let pb2 = TestPasteboard::new();
        let c_locked = CString::new(locked.to_string_lossy().as_ref()).unwrap();
        assert!(unsafe { warpin_macos_test_pb_add_file_url(pb2.0, c_locked.as_ptr()) });
        let pb_png = b"\x89PNG\r\n\x1a\npasteboard-fallback";
        let c_uti = CString::new("public.png").unwrap();
        assert!(unsafe {
            warpin_macos_test_pb_set_data(pb2.0, c_uti.as_ptr(), pb_png.as_ptr(), pb_png.len())
        });

        let _ = unsafe {
            warpin_macos_drag_inspect_pasteboard(
                pb2.0,
                HARD_MAX_DIRECT_READ_BYTES,
                &callbacks,
                (&ctx as *const Arc<DragHookContext>) as *mut c_void,
            )
        };
        let fallback_read = read_authorized_file_bytes_inner(
            &allowlist,
            Some(&locked.to_string_lossy()),
            None,
            None,
            HARD_MAX_DIRECT_READ_BYTES,
        )
        .unwrap();
        assert_eq!(fallback_read.bytes, pb_png);

        let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o644));
    }

    #[test]
    fn converts_pure_pasteboard_tiff_to_png_and_emits_staged_media_event() {
        let tmp = TempDir::new().unwrap();
        let allowlist = DroppedFileAllowlist::new();
        let emitted = Arc::new(Mutex::new(Vec::<NativeDragPayloadEvent>::new()));
        let emitted_clone = Arc::clone(&emitted);
        let ctx = Arc::new(DragHookContext {
            allowlist: allowlist.downgrade(),
            promise_root: tmp.path().join("promises"),
            max_direct_bytes: HARD_MAX_DIRECT_READ_BYTES,
            max_stream_bytes: HARD_MAX_STREAM_UPLOAD_BYTES,
            emit_payload: Arc::new(move |ev| emitted_clone.lock().unwrap().push(ev)),
        });

        let pb = TestPasteboard::new();
        assert!(unsafe { warpin_macos_test_pb_set_tiff_rgb_pixel(pb.0) });

        let callbacks = build_callbacks();
        let flags = unsafe {
            warpin_macos_drag_inspect_pasteboard(
                pb.0,
                HARD_MAX_DIRECT_READ_BYTES,
                &callbacks,
                (&ctx as *const Arc<DragHookContext>) as *mut c_void,
            )
        };
        assert_ne!(flags & 4, 0, "expected FLAG_HANDLED_STAGED_MEDIA");

        let events = emitted.lock().unwrap();
        assert_eq!(events.len(), 1);
        let NativeDragPayloadEvent::StagedMedia { items } = &events[0] else {
            panic!("expected StagedMedia event");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].media_type, "image/png");
        assert!(items[0].file_name.ends_with(".png"));

        let raw = read_authorized_file_bytes_inner(
            &allowlist,
            None,
            Some(&items[0].staging_token),
            None,
            HARD_MAX_DIRECT_READ_BYTES,
        )
        .unwrap();
        assert!(
            raw.bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            "converted TIFF must be valid PNG"
        );
    }

    #[test]
    fn promised_files_callback_registers_valid_files_emits_event_and_deletes_oversized() {
        let tmp = TempDir::new().unwrap();
        let batch_dir = tmp.path().join("batch-1");
        fs::create_dir_all(&batch_dir).unwrap();
        let ok_file = batch_dir.join("slide.pdf");
        fs::write(&ok_file, b"%PDF-1.4 ok").unwrap();
        let huge_file = batch_dir.join("too-big.mp4");
        File::create(&huge_file).unwrap().set_len(2048).unwrap();

        // Symlink inside batch_dir pointing to a victim file outside staging!
        let victim = tmp.path().join("victim-do-not-delete.txt");
        fs::write(&victim, b"PRECIOUS-USER-DATA").unwrap();
        let symlink_escape = batch_dir.join("sneaky.txt");
        std::os::unix::fs::symlink(&victim, &symlink_escape).unwrap();

        let allowlist = DroppedFileAllowlist::new();
        let emitted = Arc::new(Mutex::new(Vec::<NativeDragPayloadEvent>::new()));
        let emitted_clone = Arc::clone(&emitted);
        let ctx = DragHookContext {
            allowlist: allowlist.downgrade(),
            promise_root: tmp.path().to_path_buf(),
            max_direct_bytes: 1024,
            max_stream_bytes: 1024,
            emit_payload: Arc::new(move |ev| emitted_clone.lock().unwrap().push(ev)),
        };

        handle_promised_files_callback(
            &ctx,
            &[
                ok_file.to_string_lossy().into_owned(),
                huge_file.to_string_lossy().into_owned(),
                symlink_escape.to_string_lossy().into_owned(),
            ],
            Some(batch_dir.clone()),
        );

        // Oversized promised file must be immediately deleted; symlink must be rejected AND victim MUST survive!
        assert!(!huge_file.exists());
        assert!(!symlink_escape.exists());
        assert!(victim.exists(), "victim file outside staging MUST NEVER be deleted");
        assert!(!allowlist.contains_canonical(&fs::canonicalize(&victim).unwrap()));
        assert!(ok_file.exists());

        let events = emitted.lock().unwrap();
        assert_eq!(events.len(), 1);
        let NativeDragPayloadEvent::PromisedFiles { paths } = &events[0] else {
            panic!("expected PromisedFiles event");
        };
        assert_eq!(paths.len(), 1);

        // Reading the promised file consumes and auto-deletes it from temp staging!
        let read = read_authorized_file_bytes_inner(
            &allowlist,
            Some(&paths[0]),
            None,
            None,
            1024,
        )
        .unwrap();
        assert_eq!(read.bytes, b"%PDF-1.4 ok");
        assert!(!ok_file.exists());
        assert!(!batch_dir.exists());
    }
}
