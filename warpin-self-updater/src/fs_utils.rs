use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use uuid::Uuid;

use crate::error::SelfUpdateError;

/// Top-level protected OS root directory names (matched ASCII case-insensitively).
const PROTECTED_TOP_LEVEL_ROOTS: &[&str] = &[
    "system", "usr", "bin", "sbin", "library", "private", "etc", "var", "dev", "cores",
];

/// Exact top-level container directories that must never be targeted directly as a bundle or state root.
const PROTECTED_EXACT_CONTAINERS: &[&str] = &["applications", "users", "volumes"];

/// Maximum allowed size for small JSON metadata files (256 KiB).
pub const MAX_METADATA_FILE_BYTES: usize = 256 * 1024;

/// Maximum allowed size for `Info.plist` files (4 MiB).
pub const MAX_PLIST_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Validate an updater-managed path strictly (fail-closed):
/// - Must be absolute
/// - Must contain no NUL / CR / LF characters
/// - Must contain no `.` or `..` components
/// - Must not be `/` or under protected OS paths (`/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/private`, `/etc`, `/var`, `/dev`, `/cores`)
/// - Must not be exact `/Applications`, `/Users`, `/Volumes`
/// - Must have NO symlink ancestors and must NOT itself be a symlink
/// - If `must_exist` is true, the path must exist; otherwise all existing ancestors must be real non-symlink directories
pub fn validate_strict_path(path: &Path, must_exist: bool) -> Result<(), SelfUpdateError> {
    validate_path_syntax(path)?;

    let normal_components = collect_normal_components(path)?;
    check_not_protected_os_path(path, &normal_components)?;
    check_no_symlinks_along_path(path, must_exist)
}

/// Validate an executable binary path (such as `warpin-updater` installed in `/usr/local/bin` or `target/`).
/// Still rejects relative paths, `..`, `.`, control characters, and symlinks, while allowing `/usr/local/bin`.
pub fn validate_binary_path(path: &Path) -> Result<(), SelfUpdateError> {
    validate_path_syntax(path)?;
    let _ = collect_normal_components(path)?;
    check_no_symlinks_along_path(path, true)?;

    let meta = fs::symlink_metadata(path)
        .map_err(|e| SelfUpdateError::io(format!("stat binary '{}'", path.display()), e))?;
    if !meta.is_file() {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "updater binary path must be a regular file".to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(SelfUpdateError::InvalidPath {
                path: path.to_path_buf(),
                reason: "updater binary is not executable".to_string(),
            });
        }
    }
    Ok(())
}

fn validate_path_syntax(path: &Path) -> Result<(), SelfUpdateError> {
    if path.as_os_str().is_empty() {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must not be empty".to_string(),
        });
    }
    if !path.is_absolute() {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must be absolute".to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw = path.as_os_str().as_bytes();
        if raw.iter().any(|b| *b == 0 || *b == b'\n' || *b == b'\r') {
            return Err(SelfUpdateError::InvalidPath {
                path: path.to_path_buf(),
                reason: "path contains forbidden control or NUL bytes".to_string(),
            });
        }
    }
    #[cfg(not(unix))]
    {
        let s = path.to_string_lossy();
        if s.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
            return Err(SelfUpdateError::InvalidPath {
                path: path.to_path_buf(),
                reason: "path contains forbidden control or NUL characters".to_string(),
            });
        }
    }
    Ok(())
}

fn collect_normal_components(path: &Path) -> Result<Vec<&OsStr>, SelfUpdateError> {
    let mut normals = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::Prefix(_) => {}
            Component::Normal(seg) => normals.push(seg),
            Component::ParentDir => {
                return Err(SelfUpdateError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: "path traversal ('..') is forbidden".to_string(),
                });
            }
            Component::CurDir => {
                return Err(SelfUpdateError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: "relative component ('.') is forbidden".to_string(),
                });
            }
        }
    }
    Ok(normals)
}

fn check_not_protected_os_path(
    path: &Path,
    normals: &[&OsStr],
) -> Result<(), SelfUpdateError> {
    let Some(first) = normals.first() else {
        return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
    };
    let first_str = first.to_string_lossy();
    if PROTECTED_TOP_LEVEL_ROOTS
        .iter()
        .any(|root| first_str.eq_ignore_ascii_case(root))
    {
        return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
    }
    if normals.len() == 1
        && PROTECTED_EXACT_CONTAINERS
            .iter()
            .any(|root| first_str.eq_ignore_ascii_case(root))
    {
        return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
    }
    Ok(())
}

fn check_no_symlinks_along_path(path: &Path, must_exist: bool) -> Result<(), SelfUpdateError> {
    let components: Vec<Component<'_>> = path.components().collect();
    let total = components.len();
    let mut current = PathBuf::new();

    for (idx, comp) in components.into_iter().enumerate() {
        current.push(comp);
        let is_last = idx + 1 == total;
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SelfUpdateError::SymlinkNotAllowed(current));
                }
                if !is_last && !meta.is_dir() {
                    return Err(SelfUpdateError::InvalidPath {
                        path: path.to_path_buf(),
                        reason: format!(
                            "ancestor '{}' is not a directory",
                            current.display()
                        ),
                    });
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if must_exist {
                    return Err(SelfUpdateError::PathNotFound(path.to_path_buf()));
                }
                break;
            }
            Err(e) => {
                return Err(SelfUpdateError::io(
                    format!("inspect path component '{}'", current.display()),
                    e,
                ));
            }
        }
    }

    Ok(())
}

/// Check whether two existing paths refer to the exact same filesystem entity
/// (handles case-insensitive APFS via `(dev, ino)` equality).
pub fn paths_are_same_entity(a: &Path, b: &Path) -> Result<bool, SelfUpdateError> {
    let meta_a = fs::symlink_metadata(a)
        .map_err(|e| SelfUpdateError::io(format!("stat '{}'", a.display()), e))?;
    let meta_b = fs::symlink_metadata(b)
        .map_err(|e| SelfUpdateError::io(format!("stat '{}'", b.display()), e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta_a.dev() == meta_b.dev() && meta_a.ino() == meta_b.ino() {
            return Ok(true);
        }
    }

    let canon_a = fs::canonicalize(a)
        .map_err(|e| SelfUpdateError::io(format!("canonicalize '{}'", a.display()), e))?;
    let canon_b = fs::canonicalize(b)
        .map_err(|e| SelfUpdateError::io(format!("canonicalize '{}'", b.display()), e))?;
    Ok(canon_a == canon_b)
}

/// Compare two validated absolute paths (without `.`/`..`/symlinks) for containment or equality.
/// Uses ASCII case-insensitive component matching on macOS to match APFS default semantics.
pub fn path_is_same_or_descendant(candidate: &Path, ancestor: &Path) -> bool {
    let cand_comps: Vec<Component<'_>> = candidate.components().collect();
    let anc_comps: Vec<Component<'_>> = ancestor.components().collect();
    if cand_comps.len() < anc_comps.len() {
        return false;
    }
    anc_comps.iter().zip(cand_comps.iter()).all(|(a, b)| {
        #[cfg(target_os = "macos")]
        {
            a.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
        }
        #[cfg(not(target_os = "macos"))]
        {
            a == b
        }
    })
}

/// Check if `candidate` is strictly inside `ancestor` (must have more path components).
pub fn path_is_strictly_within(candidate: &Path, ancestor: &Path) -> bool {
    let cand_len = candidate.components().count();
    let anc_len = ancestor.components().count();
    cand_len > anc_len && path_is_same_or_descendant(candidate, ancestor)
}

/// Return true if either path equals or contains the other.
pub fn paths_overlap(a: &Path, b: &Path) -> bool {
    path_is_same_or_descendant(a, b) || path_is_same_or_descendant(b, a)
}

/// Create a directory tree safely with `0700` permissions on Unix, verifying no symlinks exist.
pub fn ensure_dir_secure(dir: &Path) -> Result<(), SelfUpdateError> {
    validate_strict_path(dir, false)?;

    let mut current = PathBuf::new();
    for comp in dir.components() {
        current.push(comp);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SelfUpdateError::SymlinkNotAllowed(current));
                }
                if !meta.is_dir() {
                    return Err(SelfUpdateError::InvalidPath {
                        path: current,
                        reason: "expected directory, found non-directory".to_string(),
                    });
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = fs::DirBuilder::new();
                    builder.mode(0o700);
                    match builder.create(&current) {
                        Ok(()) => {}
                        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                            let meta = fs::symlink_metadata(&current).map_err(|e2| {
                                SelfUpdateError::io(
                                    format!("re-stat directory '{}'", current.display()),
                                    e2,
                                )
                            })?;
                            if meta.file_type().is_symlink() {
                                return Err(SelfUpdateError::SymlinkNotAllowed(current));
                            }
                            if !meta.is_dir() {
                                return Err(SelfUpdateError::InvalidPath {
                                    path: current,
                                    reason: "expected directory, found non-directory".to_string(),
                                });
                            }
                        }
                        Err(err) => {
                            return Err(SelfUpdateError::io(
                                format!("create directory '{}'", current.display()),
                                err,
                            ));
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir(&current).map_err(|err| {
                        SelfUpdateError::io(
                            format!("create directory '{}'", current.display()),
                            err,
                        )
                    })?;
                }
            }
            Err(e) => {
                return Err(SelfUpdateError::io(
                    format!("inspect directory '{}'", current.display()),
                    e,
                ));
            }
        }
    }
    Ok(())
}

/// Atomically write bytes to `target` using a `0600` temp file in the same directory + `fsync` + `rename`.
pub fn write_file_atomic_0600(target: &Path, bytes: &[u8]) -> Result<(), SelfUpdateError> {
    validate_strict_path(target, false)?;

    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(SelfUpdateError::SymlinkNotAllowed(target.to_path_buf()));
        }
        if !meta.is_file() {
            return Err(SelfUpdateError::InvalidPath {
                path: target.to_path_buf(),
                reason: "target file path exists and is not a regular file".to_string(),
            });
        }
    }

    let parent = target.parent().ok_or_else(|| SelfUpdateError::InvalidPath {
        path: target.to_path_buf(),
        reason: "file path has no parent directory".to_string(),
    })?;
    ensure_dir_secure(parent)?;

    let tmp_name = format!(".warpin-tmp-{}-{}", std::process::id(), Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| SelfUpdateError::io(format!("create temp file '{}'", tmp_path.display()), e))?;

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SelfUpdateError::io(
            format!("write temp file '{}'", tmp_path.display()),
            e,
        ));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SelfUpdateError::io(
            format!(
                "atomic rename '{}' -> '{}'",
                tmp_path.display(),
                target.display()
            ),
            e,
        ));
    }

    // Best-effort parent directory fsync for crash durability.
    if let Ok(dir_handle) = File::open(parent) {
        let _ = dir_handle.sync_all();
    }

    Ok(())
}

/// Open a regular file for reading with `O_NOFOLLOW` and a strict upper size bound.
pub fn read_file_bounded_nofollow(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, SelfUpdateError> {
    validate_strict_path(path, true)?;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return SelfUpdateError::SymlinkNotAllowed(path.to_path_buf());
        }
        SelfUpdateError::io(format!("open file '{}'", path.display()), e)
    })?;

    let meta = file
        .metadata()
        .map_err(|e| SelfUpdateError::io(format!("fstat '{}'", path.display()), e))?;
    if !meta.is_file() {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "expected a regular file".to_string(),
        });
    }
    if meta.len() > max_bytes as u64 {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!(
                "file size {} exceeds maximum allowed {} bytes",
                meta.len(),
                max_bytes
            ),
        });
    }

    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| SelfUpdateError::io(format!("read '{}'", path.display()), e))?;
    if buf.len() > max_bytes {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!("file grew past maximum allowed {max_bytes} bytes while reading"),
        });
    }
    Ok(buf)
}

/// Open a log file safely with `0600` permissions and `O_NOFOLLOW`.
pub fn open_log_file_0600(path: &Path, truncate: bool) -> Result<File, SelfUpdateError> {
    validate_strict_path(path, false)?;

    let parent = path.parent().ok_or_else(|| SelfUpdateError::InvalidPath {
        path: path.to_path_buf(),
        reason: "log path has no parent directory".to_string(),
    })?;
    ensure_dir_secure(parent)?;

    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return SelfUpdateError::SymlinkNotAllowed(path.to_path_buf());
        }
        SelfUpdateError::io(format!("open log file '{}'", path.display()), e)
    })?;

    let meta = file
        .metadata()
        .map_err(|e| SelfUpdateError::io(format!("fstat log file '{}'", path.display()), e))?;
    if !meta.is_file() {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "log path must be a regular file".to_string(),
        });
    }
    Ok(file)
}

/// Remove a file safely if it exists, refusing symlinks or directories.
pub fn remove_file_if_exists_nofollow(path: &Path) -> Result<(), SelfUpdateError> {
    validate_strict_path(path, false)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SelfUpdateError::SymlinkNotAllowed(path.to_path_buf()));
            }
            if !meta.is_file() {
                return Err(SelfUpdateError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: "refusing to remove non-regular file".to_string(),
                });
            }
            fs::remove_file(path)
                .map_err(|e| SelfUpdateError::io(format!("remove file '{}'", path.display()), e))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SelfUpdateError::io(
            format!("stat file '{}'", path.display()),
            e,
        )),
    }
}

/// Read at most the trailing `max_bytes` of a log file as valid UTF-8 without loading huge files.
pub fn read_bounded_tail_utf8(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<String>, SelfUpdateError> {
    if max_bytes == 0 {
        return Ok(None);
    }
    validate_strict_path(path, false)?;

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SelfUpdateError::SymlinkNotAllowed(path.to_path_buf()));
            }
            if !meta.is_file() {
                return Err(SelfUpdateError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: "log file is not a regular file".to_string(),
                });
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SelfUpdateError::io(
                format!("stat log '{}'", path.display()),
                e,
            ));
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return SelfUpdateError::SymlinkNotAllowed(path.to_path_buf());
        }
        SelfUpdateError::io(format!("open log '{}'", path.display()), e)
    })?;

    let meta = file
        .metadata()
        .map_err(|e| SelfUpdateError::io(format!("fstat log '{}'", path.display()), e))?;
    if !meta.is_file() {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "log path is not a regular file".to_string(),
        });
    }

    let len = meta.len();
    if len == 0 {
        return Ok(None);
    }

    let start = len.saturating_sub(max_bytes as u64);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| SelfUpdateError::io(format!("seek log '{}'", path.display()), e))?;

    let mut raw = Vec::with_capacity((len - start) as usize);
    file.take(max_bytes as u64)
        .read_to_end(&mut raw)
        .map_err(|e| SelfUpdateError::io(format!("read tail '{}'", path.display()), e))?;

    if raw.is_empty() {
        return Ok(None);
    }

    // If we sought into the middle of a multi-byte UTF-8 sequence, skip up to 3 leading continuation bytes.
    let mut slice: &[u8] = &raw;
    if start > 0 {
        let mut skipped = 0usize;
        while !slice.is_empty() && skipped < 3 && (slice[0] & 0b1100_0000) == 0b1000_0000 {
            slice = &slice[1..];
            skipped += 1;
        }
    }

    let decoded = String::from_utf8_lossy(slice);
    if decoded.is_empty() {
        return Ok(None);
    }

    // Guarantee output is strictly <= max_bytes bytes at a valid UTF-8 boundary.
    if decoded.len() <= max_bytes {
        Ok(Some(decoded.into_owned()))
    } else {
        let mut cut = decoded.len() - max_bytes;
        while cut < decoded.len() && !decoded.is_char_boundary(cut) {
            cut += 1;
        }
        Ok(Some(decoded[cut..].to_string()))
    }
}

/// Exclusive process-level advisory file lock (`flock`) on `<state_dir>/updater.lock`.
/// Automatically released when dropped or when the owning process terminates.
#[derive(Debug)]
pub struct StateLockGuard {
    file: File,
    path: PathBuf,
}

impl StateLockGuard {
    /// Lock file name inside `state_dir`.
    pub const LOCK_FILE_NAME: &'static str = "updater.lock";

    /// Acquire an exclusive non-blocking lock on `<state_dir>/updater.lock`.
    pub fn try_acquire(state_dir: &Path) -> Result<Self, SelfUpdateError> {
        ensure_dir_secure(state_dir)?;
        let lock_path = state_dir.join(Self::LOCK_FILE_NAME);
        validate_strict_path(&lock_path, false)?;

        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }

        let file = opts.open(&lock_path).map_err(|e| {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return SelfUpdateError::SymlinkNotAllowed(lock_path.clone());
            }
            SelfUpdateError::io(format!("open lockfile '{}'", lock_path.display()), e)
        })?;

        let meta = file
            .metadata()
            .map_err(|e| SelfUpdateError::io(format!("fstat lockfile '{}'", lock_path.display()), e))?;
        if !meta.is_file() {
            return Err(SelfUpdateError::InvalidPath {
                path: lock_path,
                reason: "lockfile is not a regular file".to_string(),
            });
        }

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(SelfUpdateError::LockContended(lock_path));
                }
                return Err(SelfUpdateError::io(
                    format!("flock '{}'", lock_path.display()),
                    err,
                ));
            }
        }

        #[cfg(not(unix))]
        {
            // Fallback using Rust std non-blocking file locking when available.
            if let Err(e) = file.try_lock() {
                return match e {
                    std::fs::TryLockError::WouldBlock => Err(SelfUpdateError::LockContended(lock_path)),
                    std::fs::TryLockError::Error(io_err) => Err(SelfUpdateError::io(
                        format!("lock '{}'", lock_path.display()),
                        io_err,
                    )),
                };
            }
        }

        Ok(Self {
            file,
            path: lock_path,
        })
    }

    /// Non-blockingly probe whether `<state_dir>/updater.lock` is currently held by another process.
    pub fn is_locked(state_dir: &Path) -> Result<bool, SelfUpdateError> {
        let lock_path = state_dir.join(Self::LOCK_FILE_NAME);
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SelfUpdateError::SymlinkNotAllowed(lock_path));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(SelfUpdateError::io(
                    format!("stat lockfile '{}'", lock_path.display()),
                    e,
                ));
            }
        }

        match Self::try_acquire(state_dir) {
            Ok(guard) => {
                drop(guard);
                Ok(false)
            }
            Err(SelfUpdateError::LockContended(_)) => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// Return the path of the held lockfile.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `self.file` is still open and valid during Drop.
            let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        }
        #[cfg(not(unix))]
        {
            let _ = self.file.unlock();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_workspace_tmp() -> tempfile::TempDir {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("target")
            .join("test-tmp");
        fs::create_dir_all(&base).unwrap();
        tempfile::Builder::new()
            .prefix("fs-utils-")
            .tempdir_in(base)
            .unwrap()
    }

    #[test]
    fn rejects_relative_traversal_and_protected_paths() {
        assert!(matches!(
            validate_strict_path(Path::new("relative/App.app"), false),
            Err(SelfUpdateError::InvalidPath { .. })
        ));
        assert!(matches!(
            validate_strict_path(Path::new("/Applications/../System/App.app"), false),
            Err(SelfUpdateError::InvalidPath { .. })
        ));
        for protected in [
            "/",
            "/System",
            "/System/Library/CoreServices/Finder.app",
            "/system/library/CoreServices/Finder.app",
            "/usr/local/App.app",
            "/bin/sh",
            "/sbin/init",
            "/Library/App.app",
            "/library/App.app",
            "/private/tmp/App.app",
            "/etc/hosts",
            "/var/tmp/App.app",
            "/Applications",
            "/Users",
        ] {
            let res = validate_strict_path(Path::new(protected), false);
            assert!(
                matches!(res, Err(SelfUpdateError::ProtectedPath(_))),
                "expected ProtectedPath for {protected}, got {res:?}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn rejects_symlink_and_symlink_ancestor() {
        let dir = test_workspace_tmp();
        let real_dir = dir.path().join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = dir.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        assert!(matches!(
            validate_strict_path(&link_dir, false),
            Err(SelfUpdateError::SymlinkNotAllowed(_))
        ));
        assert!(matches!(
            validate_strict_path(&link_dir.join("MyApp.app"), false),
            Err(SelfUpdateError::SymlinkNotAllowed(_))
        ));
    }

    #[test]
    fn bounded_utf8_tail_respects_multibyte_boundaries() {
        let dir = test_workspace_tmp();
        let log_path = dir.path().join("crash.log");
        // Each Chinese character is 3 bytes in UTF-8.
        let text = "中文崩溃日志-".repeat(200);
        fs::write(&log_path, &text).unwrap();

        let tail = read_bounded_tail_utf8(&log_path, 64).unwrap().unwrap();
        assert!(tail.len() <= 64);
        assert!(text.ends_with(&tail));
    }

    #[test]
    fn state_lock_is_exclusive_and_releases_on_drop() {
        let dir = test_workspace_tmp();
        let guard = StateLockGuard::try_acquire(dir.path()).unwrap();
        assert!(matches!(
            StateLockGuard::try_acquire(dir.path()),
            Err(SelfUpdateError::LockContended(_))
        ));
        assert!(StateLockGuard::is_locked(dir.path()).unwrap());
        drop(guard);
        assert!(!StateLockGuard::is_locked(dir.path()).unwrap());
        let _guard2 = StateLockGuard::try_acquire(dir.path()).unwrap();
    }
}
