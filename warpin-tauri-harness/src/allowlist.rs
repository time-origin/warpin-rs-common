//! Bounded OS-drop allowlist, drag snapshot cache, staged pasteboard media tokens,
//! and auto-cleaned promised file tracking.
//!
//! Security invariants:
//! - ONLY trusted native OS user gestures (`macos_drag` / `WindowEvent::DragDrop` /
//!   native OS file picker `NSOpenPanel`) may authorize paths, record snapshots, register
//!   staged memory media tokens, or track promised temp files — NEVER untrusted WebView
//!   path arguments from Tauri IPC commands.
//! - Evicting a path removes BOTH its allowlist entry and any cached snapshot AND
//!   deletes any tracked promised temp file on disk.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::config::HARD_MAX_DIRECT_READ_BYTES;
use crate::error::{ERR_FILE_TOO_LARGE, ERR_UPLOAD_PATH_NOT_AUTHORIZED, HarnessIpcError};

pub const MAX_ALLOWLIST_ENTRIES: usize = 256;
pub const MAX_DRAG_SNAPSHOT_ENTRIES: usize = 8;
pub const MAX_DRAG_SNAPSHOT_TOTAL_BYTES: usize = 40 * 1024 * 1024;
pub const DRAG_SNAPSHOT_TTL: Duration = Duration::from_secs(60);

pub const MAX_STAGED_MEDIA_ENTRIES: usize = 8;
pub const MAX_STAGED_MEDIA_TOTAL_BYTES: usize = 40 * 1024 * 1024;
pub const STAGED_MEDIA_TTL: Duration = Duration::from_secs(60);

pub const MAX_PROMISE_FILES: usize = 64;
pub const PROMISE_FILE_TTL: Duration = Duration::from_secs(300);

/// Single-use in-memory snapshot captured synchronously during a native OS drop.
#[derive(Clone, Debug)]
pub struct DragSnapshot {
    pub file_name: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
    recorded_at: Instant,
}

/// Public descriptor emitted to the WebView for pure pasteboard memory media.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedMediaDescriptor {
    pub staging_token: String,
    pub file_name: String,
    pub media_type: String,
    pub size_bytes: u64,
}

/// Single-use staged memory media item retrieved by `staging_token`.
#[derive(Clone, Debug)]
pub struct StagedMediaItem {
    pub staging_token: String,
    pub file_name: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
    recorded_at: Instant,
}

#[derive(Clone, Debug)]
struct TrackedPromiseFile {
    canonical_path: PathBuf,
    cleanup_dir: PathBuf,
    recorded_at: Instant,
}

impl TrackedPromiseFile {
    fn delete_from_disk(&self) {
        // Defense in depth: NEVER delete anything outside the canonicalized promise staging batch dir
        // and NEVER unlink a symlink target outside staging.
        if !self.canonical_path.starts_with(&self.cleanup_dir) {
            return;
        }
        if let Ok(meta) = fs::symlink_metadata(&self.canonical_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            let _ = fs::remove_file(&self.canonical_path);
        }
        // Only removes if empty (never touches sibling promised files still in flight).
        let _ = fs::remove_dir(&self.cleanup_dir);
    }
}

#[derive(Default)]
struct AllowlistState {
    paths: VecDeque<PathBuf>,
    snapshots: VecDeque<(PathBuf, DragSnapshot)>,
    snapshot_total_bytes: usize,
    staged_media: VecDeque<StagedMediaItem>,
    staged_media_total_bytes: usize,
    promise_files: VecDeque<TrackedPromiseFile>,
}

impl Drop for AllowlistState {
    fn drop(&mut self) {
        for tracked in self.promise_files.drain(..) {
            tracked.delete_from_disk();
        }
    }
}

impl AllowlistState {
    fn prune_expired_snapshots(&mut self, now: Instant) {
        self.snapshots.retain(|(_, snap)| {
            let alive = now.saturating_duration_since(snap.recorded_at) <= DRAG_SNAPSHOT_TTL;
            if !alive {
                self.snapshot_total_bytes =
                    self.snapshot_total_bytes.saturating_sub(snap.bytes.len());
            }
            alive
        });
        debug_assert_eq!(
            self.snapshot_total_bytes,
            self.snapshots
                .iter()
                .map(|(_, s)| s.bytes.len())
                .sum::<usize>()
        );
    }

    fn prune_expired_staged_media(&mut self, now: Instant) {
        self.staged_media.retain(|item| {
            let alive = now.saturating_duration_since(item.recorded_at) <= STAGED_MEDIA_TTL;
            if !alive {
                self.staged_media_total_bytes =
                    self.staged_media_total_bytes.saturating_sub(item.bytes.len());
            }
            alive
        });
        debug_assert_eq!(
            self.staged_media_total_bytes,
            self.staged_media
                .iter()
                .map(|s| s.bytes.len())
                .sum::<usize>()
        );
    }

    fn prune_expired_promises(&mut self, now: Instant) {
        let mut expired_paths = Vec::new();
        self.promise_files.retain(|tracked| {
            let alive = now.saturating_duration_since(tracked.recorded_at) <= PROMISE_FILE_TTL;
            if !alive {
                tracked.delete_from_disk();
                expired_paths.push(tracked.canonical_path.clone());
            }
            alive
        });
        for expired in expired_paths {
            self.paths.retain(|entry| entry != &expired);
            self.evict_snapshot_only(&expired);
        }
    }

    fn evict_snapshot_only(&mut self, canonical: &Path) {
        self.snapshots.retain(|(path, snap)| {
            let keep = path != canonical;
            if !keep {
                self.snapshot_total_bytes =
                    self.snapshot_total_bytes.saturating_sub(snap.bytes.len());
            }
            keep
        });
        debug_assert_eq!(
            self.snapshot_total_bytes,
            self.snapshots
                .iter()
                .map(|(_, s)| s.bytes.len())
                .sum::<usize>()
        );
    }

    fn evict_canonical(&mut self, canonical: &Path) {
        self.paths.retain(|entry| entry != canonical);
        self.evict_snapshot_only(canonical);
        self.promise_files.retain(|tracked| {
            let keep = tracked.canonical_path != canonical;
            if !keep {
                tracked.delete_from_disk();
            }
            keep
        });
    }

    fn insert_canonical_path(&mut self, canonical: PathBuf) {
        if let Some(pos) = self.paths.iter().position(|existing| existing == &canonical) {
            self.paths.remove(pos);
        }
        self.paths.push_back(canonical);
        while self.paths.len() > MAX_ALLOWLIST_ENTRIES {
            if let Some(evicted) = self.paths.pop_front() {
                self.evict_snapshot_only(&evicted);
                self.promise_files.retain(|tracked| {
                    let keep = tracked.canonical_path != evicted;
                    if !keep {
                        tracked.delete_from_disk();
                    }
                    keep
                });
            }
        }
    }
}

/// Shared, thread-safe OS-dropped file authorization state managed by the Tauri plugin.
#[derive(Clone, Default)]
pub struct DroppedFileAllowlist {
    inner: Arc<Mutex<AllowlistState>>,
}

/// Weak handle used by macOS native drag hooks so swizzled handlers never pin state forever.
#[derive(Clone)]
pub struct WeakDroppedFileAllowlist {
    inner: Weak<Mutex<AllowlistState>>,
}

impl WeakDroppedFileAllowlist {
    pub fn upgrade(&self) -> Option<DroppedFileAllowlist> {
        self.inner
            .upgrade()
            .map(|inner| DroppedFileAllowlist { inner })
    }
}

impl DroppedFileAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn downgrade(&self) -> WeakDroppedFileAllowlist {
        WeakDroppedFileAllowlist {
            inner: Arc::downgrade(&self.inner),
        }
    }

    /// Authorizes canonicalized paths delivered by a trusted native OS user gesture
    /// (drag-and-drop hook or native OS file picker dialog such as macOS `NSOpenPanel`).
    ///
    /// # Security
    /// NEVER call this with untrusted path arguments supplied by WebView JavaScript;
    /// only paths emitted directly by trusted native OS drag events or native OS dialogs
    /// may be authorized.
    pub fn record_paths<I, P>(&self, paths: I)
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        guard.prune_expired_promises(Instant::now());
        for path in paths {
            let Ok(canonical) = fs::canonicalize(path.as_ref()) else {
                continue;
            };
            guard.insert_canonical_path(canonical);
        }
    }

    /// Authorizes canonicalized paths delivered by a native OS drag-and-drop hook.
    ///
    /// Equivalent to [`Self::record_paths`].
    pub fn record_os_dropped_paths<I, P>(&self, paths: I)
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        self.record_paths(paths);
    }

    /// Registers a promised file received into isolated cache staging by a native OS drag hook.
    /// Rejects symlinks and any path that resolves outside `cleanup_dir`.
    /// The file is automatically deleted when consumed, evicted, expired, or on shutdown.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn record_promise_file(
        &self,
        path: &Path,
        cleanup_dir: PathBuf,
    ) -> Option<PathBuf> {
        self.record_promise_file_at(path, cleanup_dir, Instant::now())
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn record_promise_file_at(
        &self,
        path: &Path,
        cleanup_dir: PathBuf,
        now: Instant,
    ) -> Option<PathBuf> {
        let sym_meta = fs::symlink_metadata(path).ok()?;
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return None;
        }
        let canonical_dir = fs::canonicalize(&cleanup_dir).ok()?;
        if !canonical_dir.is_dir() {
            return None;
        }
        let canonical = fs::canonicalize(path).ok()?;
        if !canonical.starts_with(&canonical_dir) || canonical == canonical_dir {
            return None;
        }

        let Ok(mut guard) = self.inner.lock() else {
            return None;
        };
        guard.prune_expired_promises(now);

        if let Some(pos) = guard
            .promise_files
            .iter()
            .position(|existing| existing.canonical_path == canonical)
        {
            guard.promise_files.remove(pos);
        }

        while guard.promise_files.len() >= MAX_PROMISE_FILES {
            if let Some(evicted) = guard.promise_files.pop_front() {
                evicted.delete_from_disk();
                guard.paths.retain(|p| p != &evicted.canonical_path);
                guard.evict_snapshot_only(&evicted.canonical_path);
            }
        }

        guard.insert_canonical_path(canonical.clone());
        guard.promise_files.push_back(TrackedPromiseFile {
            canonical_path: canonical.clone(),
            cleanup_dir: canonical_dir,
            recorded_at: now,
        });
        Some(canonical)
    }

    /// Marks a tracked promise file as consumed, deleting the temporary file immediately
    /// and evicting it from the allowlist. Non-promise user files are left untouched on disk.
    pub(crate) fn consume_promise_file_if_tracked(&self, canonical: &Path) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        if let Some(pos) = guard
            .promise_files
            .iter()
            .position(|tracked| tracked.canonical_path == canonical)
        {
            if let Some(tracked) = guard.promise_files.remove(pos) {
                tracked.delete_from_disk();
            }
            guard.paths.retain(|entry| entry != canonical);
            guard.evict_snapshot_only(canonical);
            return true;
        }
        false
    }

    /// Records a bounded, single-use in-memory drag snapshot captured by a native OS drag hook.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn record_snapshot(
        &self,
        canonical: PathBuf,
        file_name: String,
        media_type: String,
        bytes: Vec<u8>,
    ) {
        self.record_snapshot_at(canonical, file_name, media_type, bytes, Instant::now());
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn record_snapshot_at(
        &self,
        canonical: PathBuf,
        file_name: String,
        media_type: String,
        bytes: Vec<u8>,
        now: Instant,
    ) {
        if (bytes.len() as u64) > HARD_MAX_DIRECT_READ_BYTES {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        guard.prune_expired_snapshots(now);

        if let Some(pos) = guard
            .snapshots
            .iter()
            .position(|(existing, _)| existing == &canonical)
            && let Some((_, old)) = guard.snapshots.remove(pos)
        {
            guard.snapshot_total_bytes = guard.snapshot_total_bytes.saturating_sub(old.bytes.len());
        }

        let incoming_len = bytes.len();
        while guard.snapshots.len() >= MAX_DRAG_SNAPSHOT_ENTRIES
            || guard.snapshot_total_bytes.saturating_add(incoming_len)
                > MAX_DRAG_SNAPSHOT_TOTAL_BYTES
        {
            let Some((_, evicted)) = guard.snapshots.pop_front() else {
                break;
            };
            guard.snapshot_total_bytes = guard
                .snapshot_total_bytes
                .saturating_sub(evicted.bytes.len());
        }

        if guard.snapshot_total_bytes.saturating_add(incoming_len) > MAX_DRAG_SNAPSHOT_TOTAL_BYTES {
            return;
        }

        guard.snapshot_total_bytes = guard.snapshot_total_bytes.saturating_add(incoming_len);
        guard.snapshots.push_back((
            canonical,
            DragSnapshot {
                file_name,
                media_type,
                bytes,
                recorded_at: now,
            },
        ));
    }

    pub(crate) fn take_snapshot(&self, canonical: &Path, max_bytes: u64) -> Option<DragSnapshot> {
        self.take_snapshot_at(canonical, max_bytes, Instant::now())
    }

    pub(crate) fn take_snapshot_at(
        &self,
        canonical: &Path,
        max_bytes: u64,
        now: Instant,
    ) -> Option<DragSnapshot> {
        let mut guard = self.inner.lock().ok()?;
        guard.prune_expired_snapshots(now);
        let pos = guard
            .snapshots
            .iter()
            .position(|(path, _)| path == canonical)?;
        if (guard.snapshots[pos].1.bytes.len() as u64) > max_bytes {
            return None;
        }
        let (_, snap) = guard.snapshots.remove(pos)?;
        guard.snapshot_total_bytes = guard
            .snapshot_total_bytes
            .saturating_sub(snap.bytes.len());
        Some(snap)
    }

    /// Registers bounded in-memory pasteboard media captured by a native OS drag hook and returns
    /// its public descriptor containing the generated `staging_token`.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn record_staged_media(
        &self,
        file_name: String,
        media_type: String,
        bytes: Vec<u8>,
    ) -> Option<StagedMediaDescriptor> {
        self.record_staged_media_at(file_name, media_type, bytes, Instant::now())
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn record_staged_media_at(
        &self,
        file_name: String,
        media_type: String,
        bytes: Vec<u8>,
        now: Instant,
    ) -> Option<StagedMediaDescriptor> {
        if bytes.is_empty() || (bytes.len() as u64) > HARD_MAX_DIRECT_READ_BYTES {
            return None;
        }
        let mut guard = self.inner.lock().ok()?;
        guard.prune_expired_staged_media(now);

        let incoming_len = bytes.len();
        while guard.staged_media.len() >= MAX_STAGED_MEDIA_ENTRIES
            || guard.staged_media_total_bytes.saturating_add(incoming_len)
                > MAX_STAGED_MEDIA_TOTAL_BYTES
        {
            let Some(evicted) = guard.staged_media.pop_front() else {
                break;
            };
            guard.staged_media_total_bytes = guard
                .staged_media_total_bytes
                .saturating_sub(evicted.bytes.len());
        }

        if guard.staged_media_total_bytes.saturating_add(incoming_len)
            > MAX_STAGED_MEDIA_TOTAL_BYTES
        {
            return None;
        }

        let token = Uuid::new_v4().to_string();
        let descriptor = StagedMediaDescriptor {
            staging_token: token.clone(),
            file_name: file_name.clone(),
            media_type: media_type.clone(),
            size_bytes: incoming_len as u64,
        };

        guard.staged_media_total_bytes = guard.staged_media_total_bytes.saturating_add(incoming_len);
        guard.staged_media.push_back(StagedMediaItem {
            staging_token: token,
            file_name,
            media_type,
            bytes,
            recorded_at: now,
        });
        Some(descriptor)
    }

    /// Consumes a single-use staged pasteboard media item by `staging_token`.
    pub(crate) fn take_staged_media(
        &self,
        staging_token: &str,
        max_bytes: u64,
    ) -> Result<StagedMediaItem, HarnessIpcError> {
        self.take_staged_media_at(staging_token, max_bytes, Instant::now())
    }

    pub(crate) fn take_staged_media_at(
        &self,
        staging_token: &str,
        max_bytes: u64,
        now: Instant,
    ) -> Result<StagedMediaItem, HarnessIpcError> {
        let trimmed = staging_token.trim();
        if trimmed.is_empty() {
            return Err(HarnessIpcError::new(
                ERR_UPLOAD_PATH_NOT_AUTHORIZED,
                "staging token must not be empty",
            ));
        }
        let mut guard = self.inner.lock().map_err(|_| {
            HarnessIpcError::new(
                ERR_UPLOAD_PATH_NOT_AUTHORIZED,
                "staged media store unavailable",
            )
        })?;
        guard.prune_expired_staged_media(now);
        let Some(pos) = guard
            .staged_media
            .iter()
            .position(|item| item.staging_token == trimmed)
        else {
            return Err(HarnessIpcError::new(
                ERR_UPLOAD_PATH_NOT_AUTHORIZED,
                "staging token is invalid, expired, or already consumed",
            ));
        };

        let item_len = guard.staged_media[pos].bytes.len() as u64;
        if item_len > max_bytes {
            return Err(HarnessIpcError::new(
                ERR_FILE_TOO_LARGE,
                format!("staged media size ({item_len} bytes) exceeds allowed limit ({max_bytes} bytes)"),
            ));
        }

        let item = guard.staged_media.remove(pos).ok_or_else(|| {
            HarnessIpcError::new(
                ERR_UPLOAD_PATH_NOT_AUTHORIZED,
                "staging token already consumed",
            )
        })?;
        guard.staged_media_total_bytes = guard
            .staged_media_total_bytes
            .saturating_sub(item.bytes.len());
        Ok(item)
    }

    /// Evicts allowlist entries, snapshots, AND deletes any tracked promise temp files for `paths`.
    pub fn evict_paths<I, P>(&self, paths: I)
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        guard.prune_expired_promises(Instant::now());
        for path in paths {
            let raw = path.as_ref();
            guard.evict_canonical(raw);
            if let Ok(canonical) = fs::canonicalize(raw) {
                guard.evict_canonical(&canonical);
            }
        }
    }

    pub fn contains_canonical(&self, canonical: &Path) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        guard.prune_expired_promises(Instant::now());
        guard.paths.iter().any(|entry| entry == canonical)
    }

    #[cfg(test)]
    pub(crate) fn has_snapshot_canonical(&self, canonical: &Path) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|guard| guard.snapshots.iter().any(|(path, _)| path == canonical))
    }

    #[cfg(test)]
    pub(crate) fn has_staged_token(&self, token: &str) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|guard| guard.staged_media.iter().any(|item| item.staging_token == token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn staged_media_is_single_use_bounded_and_expires_on_ttl() {
        let allowlist = DroppedFileAllowlist::new();
        let desc = allowlist
            .record_staged_media(
                "clip.png".to_string(),
                "image/png".to_string(),
                b"\x89PNG\r\n\x1a\npayload".to_vec(),
            )
            .unwrap();
        assert_eq!(desc.file_name, "clip.png");
        assert_eq!(desc.media_type, "image/png");
        assert_eq!(desc.size_bytes, 15);
        assert!(allowlist.has_staged_token(&desc.staging_token));

        // Oversized cap error does not consume the token.
        let too_small = allowlist
            .take_staged_media(&desc.staging_token, 4)
            .unwrap_err();
        assert_eq!(too_small.code, ERR_FILE_TOO_LARGE);
        assert!(allowlist.has_staged_token(&desc.staging_token));

        // First valid take succeeds and consumes the token.
        let taken = allowlist.take_staged_media(&desc.staging_token, 1024).unwrap();
        assert_eq!(taken.bytes, b"\x89PNG\r\n\x1a\npayload");
        assert!(!allowlist.has_staged_token(&desc.staging_token));

        // Second take fails as unauthorized.
        let replay = allowlist
            .take_staged_media(&desc.staging_token, 1024)
            .unwrap_err();
        assert_eq!(replay.code, ERR_UPLOAD_PATH_NOT_AUTHORIZED);

        // Single entry > 20 MiB rejected on insert.
        assert!(
            allowlist
                .record_staged_media(
                    "huge.png".to_string(),
                    "image/png".to_string(),
                    vec![0u8; (HARD_MAX_DIRECT_READ_BYTES as usize) + 1],
                )
                .is_none()
        );

        // TTL expiry removes token cleanly.
        let t0 = Instant::now();
        let exp = allowlist
            .record_staged_media_at(
                "ttl.png".to_string(),
                "image/png".to_string(),
                b"ttl".to_vec(),
                t0,
            )
            .unwrap();
        let expired_err = allowlist
            .take_staged_media_at(&exp.staging_token, 1024, t0 + Duration::from_secs(61))
            .unwrap_err();
        assert_eq!(expired_err.code, ERR_UPLOAD_PATH_NOT_AUTHORIZED);
    }

    #[test]
    fn promise_files_are_auto_deleted_on_consume_evict_ttl_and_drop() {
        let tmp = TempDir::new().unwrap();

        // 1) Delete on consume
        let allowlist = DroppedFileAllowlist::new();
        let dir1 = tmp.path().join("p1");
        fs::create_dir_all(&dir1).unwrap();
        let file1 = dir1.join("feishu.pdf");
        fs::write(&file1, b"%PDF-1.4").unwrap();
        let canonical1 = allowlist
            .record_promise_file(&file1, dir1.clone())
            .unwrap();
        assert!(allowlist.contains_canonical(&canonical1));
        assert!(allowlist.consume_promise_file_if_tracked(&canonical1));
        assert!(!file1.exists());
        assert!(!dir1.exists());
        assert!(!allowlist.contains_canonical(&canonical1));

        // 2) Delete on evict_paths
        let dir2 = tmp.path().join("p2");
        fs::create_dir_all(&dir2).unwrap();
        let file2 = dir2.join("oversized.mp4");
        fs::write(&file2, b"video").unwrap();
        allowlist
            .record_promise_file(&file2, dir2.clone())
            .unwrap();
        allowlist.evict_paths([&file2]);
        assert!(!file2.exists());
        assert!(!dir2.exists());

        // 3) Delete on TTL expiry
        let t0 = Instant::now();
        let dir3 = tmp.path().join("p3");
        fs::create_dir_all(&dir3).unwrap();
        let file3 = dir3.join("stale.png");
        fs::write(&file3, b"png").unwrap();
        allowlist
            .record_promise_file_at(&file3, dir3.clone(), t0)
            .unwrap();
        // Trigger prune at t0 + 301s
        let dir4 = tmp.path().join("p4");
        fs::create_dir_all(&dir4).unwrap();
        let file4 = dir4.join("fresh.png");
        fs::write(&file4, b"png").unwrap();
        allowlist
            .record_promise_file_at(&file4, dir4.clone(), t0 + Duration::from_secs(301))
            .unwrap();
        assert!(!file3.exists());
        assert!(file4.exists());

        // 4) Symlink escape inside staging dir MUST be rejected and NEVER touch victim target
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let victim = tmp.path().join("victim.txt");
            fs::write(&victim, b"DO-NOT-DELETE").unwrap();
            let dir_sym = tmp.path().join("p-sym");
            fs::create_dir_all(&dir_sym).unwrap();
            let link = dir_sym.join("escape.txt");
            symlink(&victim, &link).unwrap();

            assert!(allowlist.record_promise_file(&link, dir_sym.clone()).is_none());
            assert!(!allowlist.contains_canonical(&fs::canonicalize(&victim).unwrap()));
            assert!(victim.exists());
        }

        // 5) Delete remaining tracked promise files on Drop
        drop(allowlist);
        assert!(!file4.exists());
        assert!(!dir4.exists());
    }
}
