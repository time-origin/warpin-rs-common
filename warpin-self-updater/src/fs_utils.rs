use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "macos")]
use std::sync::OnceLock;

use uuid::Uuid;

use crate::error::SelfUpdateError;

/// Top-level protected OS root directory names on Unix/macOS (matched with Unicode case-folding and macOS `(dev, ino)` + `F_GETPATH`).
#[cfg(not(windows))]
const PROTECTED_TOP_LEVEL_ROOTS: &[&str] = &[
    "system", "usr", "bin", "sbin", "library", "private", "etc", "var", "dev", "cores", ".vol",
    ".nofollow", ".resolve", ".file",
];

/// Exact top-level container directories on Unix/macOS that must never be targeted directly as a bundle or state root.
#[cfg(not(windows))]
const PROTECTED_EXACT_CONTAINERS: &[&str] = &["applications", "users", "volumes"];

/// Top-level protected OS root directory names on Windows (case-insensitive, checked on every drive letter).
const WINDOWS_PROTECTED_TOP_LEVEL_ROOTS: &[&str] = &[
    "windows",
    "programdata",
    "system volume information",
    "$recycle.bin",
];

/// Exact top-level container directories on Windows that must never be targeted directly as a bundle or state root.
const WINDOWS_PROTECTED_EXACT_CONTAINERS: &[&str] = &[
    "program files",
    "program files (x86)",
    "users",
];

/// Maximum allowed size for small JSON metadata files (256 KiB).
pub const MAX_METADATA_FILE_BYTES: usize = 256 * 1024;

/// Maximum allowed size for `Info.plist` files (4 MiB).
pub const MAX_PLIST_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Perform Unicode full case-folding (handles APFS case-folding such as `U+017F` `ſ` -> `S` -> `s`).
fn unicode_case_fold(s: &str) -> String {
    // Uppercasing then lowercasing folds codepoints like U+017F (ſ -> S -> s) and U+212A (K -> k).
    s.to_uppercase().to_lowercase()
}

/// Return `true` if `meta` represents a symlink or (on Windows) any NTFS reparse point
/// (`FILE_ATTRIBUTE_REPARSE_POINT`, `0x0400`), including directory junctions and mount points.
pub(crate) fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Return `true` if `raw` starts with a Windows UNC, verbatim (`\\?\`), Win32 device (`\\.\`),
/// or NT object manager (`\??\`) prefix (using either `\` or `/` separators).
fn is_windows_unc_or_device_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && matches!(bytes[0], b'\\' | b'/')
        && matches!(bytes[1], b'\\' | b'/')
    {
        return true;
    }
    if bytes.len() >= 4
        && matches!(bytes[0], b'\\' | b'/')
        && bytes[1] == b'?'
        && bytes[2] == b'?'
        && matches!(bytes[3], b'\\' | b'/')
    {
        return true;
    }
    false
}

/// Strip Windows verbatim drive prefix (`\\?\C:\...` -> `C:\...`) ONLY when followed by a local
/// ASCII drive letter (`X:\`), keeping `\\?\UNC\...` or volume GUID paths intact so callers reject them.
#[cfg(any(windows, test))]
pub(crate) fn strip_windows_verbatim_drive_prefix(raw: &str) -> &str {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return rest;
        }
    }
    raw
}

/// Validate a Windows path string strictly (fail-closed, cross-platform testable):
/// - Rejects empty paths, NUL/CR/LF control characters
/// - Rejects UNC, verbatim, device, and NT object paths (`\\?\`, `\\.\`, `\??\`, `\\server\share`, `//server/share`)
/// - Requires a drive-qualified absolute path (`X:\...` or `X:/...`)
/// - Rejects `.` / `..` traversal, empty-after-trim trailing-dot/space segments, and NTFS Alternate Data Streams (`:`)
/// - Rejects drive roots (`C:\`, `D:\`) and protected OS roots case-insensitively (`Windows`, `ProgramData`, `System Volume Information`, `$Recycle.Bin`, including trailing `.`/` ` Win32 normalization spoofs)
/// - Rejects exact top-level containers (`Program Files`, `Program Files (x86)`, `Users`) unless `allow_exact_container` is `true`
pub fn validate_windows_path_rules(
    raw: &str,
    allow_exact_container: bool,
) -> Result<(), SelfUpdateError> {
    let path_buf = PathBuf::from(raw);
    if raw.is_empty() {
        return Err(SelfUpdateError::InvalidPath {
            path: path_buf,
            reason: "path must not be empty".to_string(),
        });
    }
    if raw.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
        return Err(SelfUpdateError::InvalidPath {
            path: path_buf,
            reason: "path contains forbidden control or NUL characters".to_string(),
        });
    }
    if is_windows_unc_or_device_prefix(raw) {
        return Err(SelfUpdateError::ProtectedPath(path_buf));
    }

    let bytes = raw.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return Err(SelfUpdateError::InvalidPath {
            path: path_buf,
            reason: "Windows path must be an absolute drive-letter path (e.g. C:\\...)".to_string(),
        });
    }

    let rest = &raw[3..];
    let mut segments: Vec<&str> = Vec::new();
    for seg in rest.split(['\\', '/']) {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." {
            return Err(SelfUpdateError::InvalidPath {
                path: path_buf,
                reason: "path traversal ('..') is forbidden".to_string(),
            });
        }
        if seg == "." {
            return Err(SelfUpdateError::InvalidPath {
                path: path_buf,
                reason: "relative component ('.') is forbidden".to_string(),
            });
        }
        if seg.contains(':') {
            return Err(SelfUpdateError::InvalidPath {
                path: path_buf,
                reason: "colon / NTFS alternate data stream syntax is forbidden in path segments"
                    .to_string(),
            });
        }
        // Win32 strips trailing dots and spaces from path components; reject components that collapse to empty.
        let win32_effective = seg.trim_end_matches(['.', ' ']);
        if win32_effective.is_empty() {
            return Err(SelfUpdateError::InvalidPath {
                path: path_buf,
                reason: "path component collapses to empty after Windows trailing dot/space normalization".to_string(),
            });
        }
        segments.push(win32_effective);
    }

    let Some(first) = segments.first() else {
        // Exact drive root (`C:\`, `D:\`, etc.) is forbidden.
        return Err(SelfUpdateError::ProtectedPath(path_buf));
    };

    let folded = unicode_case_fold(first);
    let lowered = first.to_lowercase();

    if WINDOWS_PROTECTED_TOP_LEVEL_ROOTS
        .iter()
        .any(|root| folded == *root || lowered == *root)
    {
        return Err(SelfUpdateError::ProtectedPath(path_buf));
    }

    if !allow_exact_container
        && segments.len() == 1
        && WINDOWS_PROTECTED_EXACT_CONTAINERS
            .iter()
            .any(|root| folded == *root || lowered == *root)
    {
        return Err(SelfUpdateError::ProtectedPath(path_buf));
    }

    Ok(())
}

/// Validate a Windows path syntactically (for binary paths like `warpin-updater.exe`):
/// rejects empty, control chars, UNC/device prefixes, non-drive paths, traversal, and ADS,
/// while not rejecting protected top-level containers.
#[cfg(windows)]
fn validate_windows_binary_path_syntax(path: &Path) -> Result<(), SelfUpdateError> {
    let raw = path.to_str().ok_or_else(|| SelfUpdateError::InvalidPath {
        path: path.to_path_buf(),
        reason: "Windows path must be valid Unicode".to_string(),
    })?;
    if is_windows_unc_or_device_prefix(raw) {
        return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
    }
    let bytes = raw.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "Windows binary path must be an absolute drive-letter path".to_string(),
        });
    }
    for seg in raw[3..].split(['\\', '/']).filter(|s| !s.is_empty()) {
        if seg == ".." || seg == "." || seg.contains(':') || seg.trim_end_matches(['.', ' ']).is_empty() {
            return Err(SelfUpdateError::InvalidPath {
                path: path.to_path_buf(),
                reason: format!("disallowed Windows binary path component '{seg}'"),
            });
        }
    }
    Ok(())
}

/// Validate an updater-managed path strictly (fail-closed):
/// - Must be absolute
/// - Must contain no NUL / CR / LF characters
/// - Must contain no `.` or `..` components
/// - On macOS/Unix: rejects `/` and protected OS paths (`/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/private`, `/etc`, `/var`, `/dev`, `/cores`, `/.vol`, `/.nofollow`, `/.resolve`, `/.file`, or any root dot-entry) and exact `/Applications`, `/Users`, `/Volumes`, plus verifies `(dev, ino)` and kernel `F_GETPATH` on macOS
/// - On Windows: rejects UNC/device paths (`\\?\`, `\\.\`, `\??\`, `\\server\share`), drive roots (`C:\`), protected OS roots (`Windows`, `ProgramData`, `System Volume Information`, `$Recycle.Bin`), exact `Program Files` / `Program Files (x86)` / `Users`, NTFS ADS (`:`), verifies kernel `GetFinalPathNameByHandleW`, and rejects symlinks & NTFS directory junctions via `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`)
/// - Must have NO symlink/reparse-point ancestors and must NOT itself be a symlink/reparse point
/// - If `must_exist` is true, the path must exist; otherwise all existing ancestors must be real non-symlink directories
pub fn validate_strict_path(path: &Path, must_exist: bool) -> Result<(), SelfUpdateError> {
    validate_path_syntax(path)?;

    #[cfg(windows)]
    {
        let raw = path.to_str().ok_or_else(|| SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "Windows path must be valid Unicode".to_string(),
        })?;
        validate_windows_path_rules(raw, false)?;
    }

    let normal_components = collect_normal_components(path)?;
    #[cfg(not(windows))]
    check_not_protected_os_path(path, &normal_components)?;

    check_no_symlinks_and_kernel_protected(path, must_exist, normal_components.len())
}

/// Validate an executable binary path (such as `warpin-updater` installed in `/usr/local/bin` or `target/`).
/// Still rejects relative paths, `..`, `.`, control characters, UNC/device paths, and symlinks/reparse points.
pub fn validate_binary_path(path: &Path) -> Result<(), SelfUpdateError> {
    validate_path_syntax(path)?;
    #[cfg(windows)]
    validate_windows_binary_path_syntax(path)?;
    let _ = collect_normal_components(path)?;
    check_no_symlinks_only(path, true)?;

    let meta = fs::symlink_metadata(path)
        .map_err(|e| SelfUpdateError::io(format!("stat binary '{}'", path.display()), e))?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(path.to_path_buf()));
    }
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

/// Verify `path` is neither `/` nor located at/under a forbidden OS root
/// (`/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/private`, `/etc`, `/var`,
/// `/dev`, `/cores`, or any top-level dot-entry like `/.vol`).
/// Unlike [`check_not_protected_os_path`], this permits exact top-level containers
/// (`/Applications`, `/Users`, `/Volumes`) when validating the already-existing parent
/// of a validated child destination path.
#[cfg(not(windows))]
fn check_not_protected_top_level_root(
    path: &Path,
    normals: &[&OsStr],
) -> Result<(), SelfUpdateError> {
    let Some(first) = normals.first() else {
        return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
    };
    let first_str = first.to_string_lossy();
    // Reject all top-level hidden/pseudo-filesystem roots (`/.vol`, `/.nofollow`, `/.resolve`, `/.file`, etc.).
    if first_str.starts_with('.') {
        return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
    }
    let folded = unicode_case_fold(&first_str);
    let lowered = first_str.to_lowercase();

    if PROTECTED_TOP_LEVEL_ROOTS
        .iter()
        .any(|root| folded == *root || lowered == *root)
    {
        return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(not(windows))]
fn check_not_protected_os_path(
    path: &Path,
    normals: &[&OsStr],
) -> Result<(), SelfUpdateError> {
    check_not_protected_top_level_root(path, normals)?;
    if normals.len() == 1
        && let Some(first) = normals.first()
    {
        let first_str = first.to_string_lossy();
        let folded = unicode_case_fold(&first_str);
        let lowered = first_str.to_lowercase();
        if PROTECTED_EXACT_CONTAINERS
            .iter()
            .any(|root| folded == *root || lowered == *root)
        {
            return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
struct MacosProtectedInodes {
    protected_roots: Vec<(u64, u64)>,
    protected_exact_containers: Vec<(u64, u64)>,
}

#[cfg(target_os = "macos")]
fn macos_protected_inodes() -> &'static MacosProtectedInodes {
    use std::os::unix::fs::MetadataExt;

    static CACHE: OnceLock<MacosProtectedInodes> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut protected_roots = Vec::new();
        for p in [
            "/System",
            "/usr",
            "/bin",
            "/sbin",
            "/Library",
            "/private",
            "/etc",
            "/var",
            "/dev",
            "/cores",
            "/.vol",
            "/.nofollow",
            "/.resolve",
            "/.file",
            "/private/etc",
            "/private/var",
            "/private/tmp",
        ] {
            if let Ok(m) = fs::symlink_metadata(p) {
                protected_roots.push((m.dev(), m.ino()));
            }
            if let Ok(m) = fs::metadata(p) {
                let pair = (m.dev(), m.ino());
                if !protected_roots.contains(&pair) {
                    protected_roots.push(pair);
                }
            }
        }

        let mut protected_exact_containers = Vec::new();
        for p in ["/Applications", "/Users", "/Volumes"] {
            if let Ok(m) = fs::symlink_metadata(p) {
                protected_exact_containers.push((m.dev(), m.ino()));
            }
        }

        MacosProtectedInodes {
            protected_roots,
            protected_exact_containers,
        }
    })
}

/// Ask the macOS kernel for the real canonical path of an existing non-symlink filesystem entry via `F_GETPATH`.
#[cfg(target_os = "macos")]
pub(crate) fn macos_kernel_getpath_nofollow(path: &Path) -> Option<PathBuf> {
    use std::ffi::CString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // `O_EVTONLY | O_NOFOLLOW | O_CLOEXEC` opens a vnode reference without following symlinks
    // and without requiring directory read permission on restricted OS entries.
    // SAFETY: `c_path` is a valid NUL-terminated path pointer.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_EVTONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }

    let mut buf = [0u8; 4096];
    // SAFETY: `fd` is a valid open descriptor and `buf` is at least `MAXPATHLEN` (1024) bytes.
    let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
    // SAFETY: closing our owned file descriptor.
    unsafe {
        libc::close(fd);
    }
    if rc == -1 {
        return None;
    }

    let nul_pos = buf.iter().position(|b| *b == 0)?;
    if nul_pos == 0 {
        return None;
    }
    Some(PathBuf::from(std::ffi::OsString::from_vec(
        buf[..nul_pos].to_vec(),
    )))
}

/// Ask the Windows kernel for the canonical normalized DOS path of an existing non-reparse entry
/// via `GetFinalPathNameByHandleW` without following reparse points (`FILE_FLAG_OPEN_REPARSE_POINT`).
#[cfg(windows)]
pub(crate) fn windows_kernel_getpath_nofollow(path: &Path) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let handle = file.as_raw_handle() as HANDLE;

    // Confirm on the opened handle that it is NOT a reparse point before asking for final path.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is an open file/directory handle owned by `file`.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return None;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return None;
    }

    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `handle` is valid and `buf` has length `buf.len()`.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                VOLUME_NAME_DOS | FILE_NAME_NORMALIZED,
            )
        };
        if len == 0 {
            return None;
        }
        let len_usize = len as usize;
        if len_usize < buf.len() {
            let os = OsString::from_wide(&buf[..len_usize]);
            let s = os.to_str()?;
            return Some(PathBuf::from(strip_windows_verbatim_drive_prefix(s)));
        }
        if len_usize > 32_768 {
            return None;
        }
        buf.resize(len_usize + 1, 0);
    }
}

/// Query `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` from an open Windows `File` handle.
#[cfg(windows)]
fn windows_file_id_from_file(file: &File) -> Option<(u32, u32, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file.as_raw_handle()` is a valid open handle owned by `file`.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0 {
        return None;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return None;
    }
    Some((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

/// Query `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` for an existing non-reparse path on Windows.
#[cfg(windows)]
fn windows_path_file_id_nofollow(path: &Path) -> Option<(u32, u32, u32)> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    windows_file_id_from_file(&file)
}

/// Rename `src` to `dst`, retrying briefly on Windows transient `ERROR_SHARING_VIOLATION` /
/// `ERROR_ACCESS_DENIED` (e.g., Defender or handle-close drain immediately after process exit).
pub(crate) fn rename_path_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::time::Duration;
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};

        const MAX_ATTEMPTS: usize = 10;
        let mut last_err = None;
        for attempt in 0..MAX_ATTEMPTS {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let transient = matches!(
                        e.raw_os_error(),
                        Some(code)
                            if code == ERROR_SHARING_VIOLATION as i32
                                || code == ERROR_ACCESS_DENIED as i32
                    );
                    if !transient || attempt + 1 == MAX_ATTEMPTS {
                        return Err(e);
                    }
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

fn check_no_symlinks_only(path: &Path, must_exist: bool) -> Result<(), SelfUpdateError> {
    let components: Vec<Component<'_>> = path.components().collect();
    let total = components.len();
    let mut current = PathBuf::new();

    for (idx, comp) in components.into_iter().enumerate() {
        let is_prefix = matches!(comp, Component::Prefix(_));
        current.push(comp);
        if is_prefix {
            // On Windows, `Component::Prefix("C:")` without `RootDir` is drive-relative; wait for `RootDir`.
            continue;
        }
        let is_last = idx + 1 == total;
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_symlink_or_reparse_point(&meta) {
                    return Err(SelfUpdateError::SymlinkNotAllowed(current));
                }
                if !is_last && !meta.is_dir() {
                    return Err(SelfUpdateError::InvalidPath {
                        path: path.to_path_buf(),
                        reason: format!("ancestor '{}' is not a directory", current.display()),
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

fn check_no_symlinks_and_kernel_protected(
    path: &Path,
    must_exist: bool,
    total_normal_components: usize,
) -> Result<(), SelfUpdateError> {
    let components: Vec<Component<'_>> = path.components().collect();
    let total = components.len();
    let mut current = PathBuf::new();
    let mut normal_depth = 0usize;

    for (idx, comp) in components.into_iter().enumerate() {
        let is_prefix = matches!(comp, Component::Prefix(_));
        let is_normal = matches!(comp, Component::Normal(_));
        current.push(comp);
        if is_normal {
            normal_depth += 1;
        }
        if is_prefix {
            // On Windows, `Component::Prefix("C:")` without `RootDir` is drive-relative; wait for `RootDir`.
            continue;
        }
        let is_last = idx + 1 == total;

        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_symlink_or_reparse_point(&meta) {
                    return Err(SelfUpdateError::SymlinkNotAllowed(current));
                }
                if !is_last && !meta.is_dir() {
                    return Err(SelfUpdateError::InvalidPath {
                        path: path.to_path_buf(),
                        reason: format!("ancestor '{}' is not a directory", current.display()),
                    });
                }

                #[cfg(target_os = "macos")]
                if normal_depth > 0 {
                    use std::os::unix::fs::MetadataExt;
                    let dev_ino = (meta.dev(), meta.ino());
                    let protected = macos_protected_inodes();
                    if protected.protected_roots.contains(&dev_ino) {
                        return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
                    }
                    if total_normal_components == 1
                        && is_last
                        && protected.protected_exact_containers.contains(&dev_ino)
                    {
                        return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
                    }
                    // Verify the kernel-authoritative path (`F_GETPATH`) on this vnode as well.
                    if let Some(real_path) = macos_kernel_getpath_nofollow(&current)
                        && let Ok(real_normals) = collect_normal_components(&real_path)
                    {
                        // Check top-level protected roots on every prefix; check exact containers
                        // only when `current` is the full target path itself (`is_last`).
                        if let Some(first) = real_normals.first() {
                            let first_str = first.to_string_lossy();
                            let folded = unicode_case_fold(&first_str);
                            if first_str.starts_with('.')
                                || PROTECTED_TOP_LEVEL_ROOTS
                                    .iter()
                                    .any(|root| folded == *root)
                            {
                                return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
                            }
                            if is_last
                                && real_normals.len() == 1
                                && PROTECTED_EXACT_CONTAINERS
                                    .iter()
                                    .any(|root| folded == *root)
                            {
                                return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
                            }
                        } else {
                            return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
                        }
                    }
                }

                #[cfg(windows)]
                if normal_depth > 0 {
                    // Verify kernel-authoritative DOS path (`GetFinalPathNameByHandleW`) to defeat
                    // 8.3 short-name (`PROGRA~3`), `subst` drive, and case/trailing-dot spoofing.
                    if let Some(real_path) = windows_kernel_getpath_nofollow(&current) {
                        let real_str = real_path.to_string_lossy();
                        let allow_exact_container = !is_last || total_normal_components > 1;
                        if validate_windows_path_rules(&real_str, allow_exact_container).is_err() {
                            return Err(SelfUpdateError::ProtectedPath(path.to_path_buf()));
                        }
                    }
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

    let _ = (total_normal_components, normal_depth);
    Ok(())
}

/// Resolve an already-validated path (which may have non-existent suffix components) into a
/// kernel-canonical prefix + remaining suffix for accurate APFS/NTFS overlap/containment checks.
fn resolve_for_comparison(path: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        // Walk from full path upward until we find the deepest existing non-symlink prefix,
        // ask the kernel for its exact canonical path via `F_GETPATH`, and append remaining suffix.
        let mut suffix_rev: Vec<&OsStr> = Vec::new();
        let mut probe = path;
        loop {
            if let Ok(meta) = fs::symlink_metadata(probe)
                && !is_symlink_or_reparse_point(&meta)
                && let Some(mut real) = macos_kernel_getpath_nofollow(probe)
            {
                for seg in suffix_rev.into_iter().rev() {
                    real.push(seg);
                }
                return real;
            }
            let Some(name) = probe.file_name() else {
                return path.to_path_buf();
            };
            suffix_rev.push(name);
            let Some(parent) = probe.parent() else {
                return path.to_path_buf();
            };
            probe = parent;
        }
    }
    #[cfg(windows)]
    {
        let mut suffix_rev: Vec<&OsStr> = Vec::new();
        let mut probe = path;
        loop {
            if let Ok(meta) = fs::symlink_metadata(probe)
                && !is_symlink_or_reparse_point(&meta)
                && let Some(mut real) = windows_kernel_getpath_nofollow(probe)
            {
                for seg in suffix_rev.into_iter().rev() {
                    real.push(seg);
                }
                return real;
            }
            let Some(name) = probe.file_name() else {
                return path.to_path_buf();
            };
            suffix_rev.push(name);
            let Some(parent) = probe.parent() else {
                return path.to_path_buf();
            };
            probe = parent;
        }
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        path.to_path_buf()
    }
}

/// Check whether two existing paths refer to the exact same filesystem entity
/// (handles APFS `(dev, ino)` and NTFS `(volume_serial, file_index)` identity).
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
    #[cfg(windows)]
    {
        let _ = (&meta_a, &meta_b);
        if let (Some(id_a), Some(id_b)) = (
            windows_path_file_id_nofollow(a),
            windows_path_file_id_nofollow(b),
        ) {
            return Ok(id_a == id_b);
        }
    }

    let canon_a = fs::canonicalize(a)
        .map_err(|e| SelfUpdateError::io(format!("canonicalize '{}'", a.display()), e))?;
    let canon_b = fs::canonicalize(b)
        .map_err(|e| SelfUpdateError::io(format!("canonicalize '{}'", b.display()), e))?;
    Ok(canon_a == canon_b)
}

/// Compare two validated absolute paths (without `.`/`..`/symlinks) for containment or equality.
/// On macOS/Windows, resolves existing prefixes via kernel path queries, verifies inode/file-index
/// ancestor matching, and applies Unicode full case-folding.
pub fn path_is_same_or_descendant(candidate: &Path, ancestor: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(anc_meta) = fs::symlink_metadata(ancestor) {
            let anc_id = (anc_meta.dev(), anc_meta.ino());
            let mut cur = PathBuf::new();
            for comp in candidate.components() {
                cur.push(comp);
                if let Ok(m) = fs::symlink_metadata(&cur)
                    && (m.dev(), m.ino()) == anc_id
                {
                    return true;
                }
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(anc_id) = windows_path_file_id_nofollow(ancestor) {
            let mut cur = PathBuf::new();
            for comp in candidate.components() {
                let is_prefix = matches!(comp, Component::Prefix(_));
                cur.push(comp);
                if is_prefix {
                    continue;
                }
                if windows_path_file_id_nofollow(&cur) == Some(anc_id) {
                    return true;
                }
            }
        }
    }

    let resolved_cand = resolve_for_comparison(candidate);
    let resolved_anc = resolve_for_comparison(ancestor);
    let cand_comps: Vec<Component<'_>> = resolved_cand.components().collect();
    let anc_comps: Vec<Component<'_>> = resolved_anc.components().collect();
    if cand_comps.len() < anc_comps.len() {
        return false;
    }
    anc_comps.iter().zip(cand_comps.iter()).all(|(a, b)| {
        #[cfg(any(target_os = "macos", windows))]
        {
            unicode_case_fold(&a.as_os_str().to_string_lossy())
                == unicode_case_fold(&b.as_os_str().to_string_lossy())
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            a == b
        }
    })
}

/// Check whether two validated paths resolve to the exact same logical path (handling APFS/NTFS case-folding).
pub fn paths_canonically_equal(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (fs::symlink_metadata(a), fs::symlink_metadata(b))
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            return true;
        }
    }
    #[cfg(windows)]
    {
        if let (Some(id_a), Some(id_b)) = (
            windows_path_file_id_nofollow(a),
            windows_path_file_id_nofollow(b),
        ) && id_a == id_b
        {
            return true;
        }
    }
    let ra = resolve_for_comparison(a);
    let rb = resolve_for_comparison(b);
    let ca: Vec<Component<'_>> = ra.components().collect();
    let cb: Vec<Component<'_>> = rb.components().collect();
    if ca.len() != cb.len() {
        return false;
    }
    ca.iter().zip(cb.iter()).all(|(x, y)| {
        #[cfg(any(target_os = "macos", windows))]
        {
            unicode_case_fold(&x.as_os_str().to_string_lossy())
                == unicode_case_fold(&y.as_os_str().to_string_lossy())
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            x == y
        }
    })
}

/// Check if `candidate` is strictly inside `ancestor` (must have more path components).
pub fn path_is_strictly_within(candidate: &Path, ancestor: &Path) -> bool {
    let resolved_cand = resolve_for_comparison(candidate);
    let resolved_anc = resolve_for_comparison(ancestor);
    let cand_len = resolved_cand.components().count();
    let anc_len = resolved_anc.components().count();
    cand_len > anc_len && path_is_same_or_descendant(&resolved_cand, &resolved_anc)
}

/// Return true if either path equals or contains the other.
pub fn paths_overlap(a: &Path, b: &Path) -> bool {
    path_is_same_or_descendant(a, b) || path_is_same_or_descendant(b, a)
}

/// Create a directory tree safely with `0700` permissions on Unix, verifying no symlinks/reparse points exist.
pub fn ensure_dir_secure(dir: &Path) -> Result<(), SelfUpdateError> {
    validate_strict_path(dir, false)?;

    let mut current = PathBuf::new();
    for comp in dir.components() {
        let is_prefix = matches!(comp, Component::Prefix(_));
        current.push(comp);
        if is_prefix {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_symlink_or_reparse_point(&meta) {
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
                            if is_symlink_or_reparse_point(&meta) {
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
                    match fs::create_dir(&current) {
                        Ok(()) => {}
                        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                            let meta = fs::symlink_metadata(&current).map_err(|e2| {
                                SelfUpdateError::io(
                                    format!("re-stat directory '{}'", current.display()),
                                    e2,
                                )
                            })?;
                            if is_symlink_or_reparse_point(&meta) {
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

/// Ensure the parent directory of a validated child destination path (`dst`) exists and is safe.
///
/// Unlike [`ensure_dir_secure`], this helper allows `dst.parent()` to be an **already-existing**
/// top-level container directory such as `/Applications`, `/Users`, `/Volumes` (macOS/Unix) or
/// `C:\Program Files`, `C:\Program Files (x86)`, `C:\Users` (Windows) — ONLY because `dst` itself
/// is first strictly validated via [`validate_strict_path`].
pub fn ensure_parent_dir_for_validated_child(dst: &Path) -> Result<(), SelfUpdateError> {
    validate_strict_path(dst, false)?;

    let parent = dst.parent().ok_or_else(|| SelfUpdateError::InvalidPath {
        path: dst.to_path_buf(),
        reason: "destination path has no parent directory".to_string(),
    })?;

    #[cfg(not(windows))]
    {
        let parent_normals = collect_normal_components(parent)?;
        check_not_protected_top_level_root(parent, &parent_normals)?;
    }
    #[cfg(windows)]
    {
        let parent_str = parent.to_str().ok_or_else(|| SelfUpdateError::InvalidPath {
            path: parent.to_path_buf(),
            reason: "Windows parent path must be valid Unicode".to_string(),
        })?;
        validate_windows_path_rules(parent_str, true)?;
    }

    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) {
                return Err(SelfUpdateError::SymlinkNotAllowed(parent.to_path_buf()));
            }
            if !meta.is_dir() {
                return Err(SelfUpdateError::InvalidPath {
                    path: parent.to_path_buf(),
                    reason: "parent path exists and is not a directory".to_string(),
                });
            }

            #[cfg(target_os = "macos")]
            {
                use std::os::unix::fs::MetadataExt;
                let dev_ino = (meta.dev(), meta.ino());
                let protected = macos_protected_inodes();
                if protected.protected_roots.contains(&dev_ino) {
                    return Err(SelfUpdateError::ProtectedPath(parent.to_path_buf()));
                }
                if let Some(real_path) = macos_kernel_getpath_nofollow(parent) {
                    let real_normals = collect_normal_components(&real_path)?;
                    check_not_protected_top_level_root(parent, &real_normals)?;
                }
            }

            #[cfg(windows)]
            {
                if let Some(real_path) = windows_kernel_getpath_nofollow(parent) {
                    let real_str = real_path.to_string_lossy();
                    if validate_windows_path_rules(&real_str, true).is_err() {
                        return Err(SelfUpdateError::ProtectedPath(parent.to_path_buf()));
                    }
                }
            }

            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => ensure_dir_secure(parent),
        Err(e) => Err(SelfUpdateError::io(
            format!("inspect parent directory '{}'", parent.display()),
            e,
        )),
    }
}

/// Atomically write bytes to `target` using a `0600` temp file in the same directory + `fsync` + `rename`.
pub fn write_file_atomic_0600(target: &Path, bytes: &[u8]) -> Result<(), SelfUpdateError> {
    validate_strict_path(target, false)?;

    if let Ok(meta) = fs::symlink_metadata(target) {
        if is_symlink_or_reparse_point(&meta) {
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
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

    if let Err(e) = rename_path_atomic(&tmp_path, target) {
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

/// Open a regular file for reading with `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` and a strict upper size bound.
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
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
    if is_symlink_or_reparse_point(&meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(path.to_path_buf()));
    }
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

/// Open a log file safely with `0600` permissions (Unix) and nofollow / no-reparse semantics.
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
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
    if is_symlink_or_reparse_point(&meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "log path must be a regular file".to_string(),
        });
    }
    Ok(file)
}

/// Remove a file safely if it exists, refusing symlinks/reparse points or directories.
pub fn remove_file_if_exists_nofollow(path: &Path) -> Result<(), SelfUpdateError> {
    validate_strict_path(path, false)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) {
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
            if is_symlink_or_reparse_point(&meta) {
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
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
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
    if is_symlink_or_reparse_point(&meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(path.to_path_buf()));
    }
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

/// Exclusive process-level file lock (`flock` on Unix, Win32 `LockFileEx` on Windows)
/// on `<state_dir>/updater.lock`.
/// Verifies post-lock file identity (`(dev, ino)` on Unix, volume/file-index on Windows)
/// against path metadata to close unlink-recreate races, and automatically releases on drop or process exit.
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

        const MAX_INODE_RETRIES: usize = 5;
        for _ in 0..MAX_INODE_RETRIES {
            let mut opts = OpenOptions::new();
            opts.create(true).read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::{
                    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
                    FILE_SHARE_WRITE,
                };
                opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }

            let file = opts.open(&lock_path).map_err(|e| {
                #[cfg(unix)]
                if e.raw_os_error() == Some(libc::ELOOP) {
                    return SelfUpdateError::SymlinkNotAllowed(lock_path.clone());
                }
                SelfUpdateError::io(format!("open lockfile '{}'", lock_path.display()), e)
            })?;

            let fd_meta = file.metadata().map_err(|e| {
                SelfUpdateError::io(format!("fstat lockfile '{}'", lock_path.display()), e)
            })?;
            if is_symlink_or_reparse_point(&fd_meta) {
                return Err(SelfUpdateError::SymlinkNotAllowed(lock_path));
            }
            if !fd_meta.is_file() {
                return Err(SelfUpdateError::InvalidPath {
                    path: lock_path,
                    reason: "lockfile is not a regular file".to_string(),
                });
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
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

                // Post-flock inode verification: ensure `lock_path` was not unlinked/replaced before we locked it.
                match fs::symlink_metadata(&lock_path) {
                    Ok(path_meta) => {
                        if path_meta.file_type().is_symlink() {
                            // SAFETY: unlock before returning error.
                            let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
                            return Err(SelfUpdateError::SymlinkNotAllowed(lock_path));
                        }
                        if path_meta.dev() == fd_meta.dev() && path_meta.ino() == fd_meta.ino() {
                            return Ok(Self {
                                file,
                                path: lock_path,
                            });
                        }
                        // Unlink-recreate race detected; release stale fd lock and retry on current path.
                        let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
                        continue;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
                        continue;
                    }
                    Err(e) => {
                        let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
                        return Err(SelfUpdateError::io(
                            format!("re-stat lockfile '{}'", lock_path.display()),
                            e,
                        ));
                    }
                }
            }

            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::Foundation::{
                    ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, HANDLE,
                };
                use windows_sys::Win32::Storage::FileSystem::{
                    LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, UnlockFileEx,
                };
                use windows_sys::Win32::System::IO::OVERLAPPED;

                let handle = file.as_raw_handle() as HANDLE;
                let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
                // SAFETY: `handle` is an open file handle owned by `file`; `overlapped` is zero-initialized
                // at byte offset 0 and we lock the full 64-bit byte range without blocking.
                let ok = unsafe {
                    LockFileEx(
                        handle,
                        LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                        0,
                        u32::MAX,
                        u32::MAX,
                        &mut overlapped,
                    )
                };
                if ok == 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == ErrorKind::WouldBlock
                        || err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32)
                        || err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
                    {
                        return Err(SelfUpdateError::LockContended(lock_path));
                    }
                    return Err(SelfUpdateError::io(
                        format!("LockFileEx '{}'", lock_path.display()),
                        err,
                    ));
                }

                // Post-lock identity verification to close unlink/recreate races on Windows as well.
                let fd_id = windows_file_id_from_file(&file);
                match fs::symlink_metadata(&lock_path) {
                    Ok(path_meta) => {
                        if is_symlink_or_reparse_point(&path_meta) {
                            let mut ul: OVERLAPPED = unsafe { std::mem::zeroed() };
                            let _ = unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut ul) };
                            return Err(SelfUpdateError::SymlinkNotAllowed(lock_path));
                        }
                        if fd_id.is_some() && windows_path_file_id_nofollow(&lock_path) == fd_id {
                            return Ok(Self {
                                file,
                                path: lock_path,
                            });
                        }
                        let mut ul: OVERLAPPED = unsafe { std::mem::zeroed() };
                        let _ = unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut ul) };
                        continue;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        let mut ul: OVERLAPPED = unsafe { std::mem::zeroed() };
                        let _ = unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut ul) };
                        continue;
                    }
                    Err(e) => {
                        let mut ul: OVERLAPPED = unsafe { std::mem::zeroed() };
                        let _ = unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut ul) };
                        return Err(SelfUpdateError::io(
                            format!("re-stat lockfile '{}'", lock_path.display()),
                            e,
                        ));
                    }
                }
            }

            #[cfg(not(any(unix, windows)))]
            {
                if let Err(e) = file.try_lock() {
                    return match e {
                        std::fs::TryLockError::WouldBlock => {
                            Err(SelfUpdateError::LockContended(lock_path))
                        }
                        std::fs::TryLockError::Error(io_err) => Err(SelfUpdateError::io(
                            format!("lock '{}'", lock_path.display()),
                            io_err,
                        )),
                    };
                }
                return Ok(Self {
                    file,
                    path: lock_path,
                });
            }
        }

        Err(SelfUpdateError::LockContended(lock_path))
    }

    /// Non-mutating read-only probe checking whether `<state_dir>/updater.lock` is currently held
    /// by an exclusive writer. Never creates or modifies `updater.lock`, and probes with a shared
    /// non-blocking lock (`LOCK_SH | LOCK_NB` on Unix, `LockFileEx(LOCKFILE_FAIL_IMMEDIATELY)` on Windows).
    pub fn is_locked(state_dir: &Path) -> Result<bool, SelfUpdateError> {
        let lock_path = state_dir.join(Self::LOCK_FILE_NAME);
        validate_strict_path(&lock_path, false)?;

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            };
            opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let file = match opts.open(&lock_path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                #[cfg(unix)]
                if e.raw_os_error() == Some(libc::ELOOP) {
                    return Err(SelfUpdateError::SymlinkNotAllowed(lock_path));
                }
                return Err(SelfUpdateError::io(
                    format!("open lockfile read-only '{}'", lock_path.display()),
                    e,
                ));
            }
        };

        let meta = file.metadata().map_err(|e| {
            SelfUpdateError::io(format!("fstat lockfile '{}'", lock_path.display()), e)
        })?;
        if is_symlink_or_reparse_point(&meta) {
            return Err(SelfUpdateError::SymlinkNotAllowed(lock_path));
        }
        if !meta.is_file() {
            return Err(SelfUpdateError::InvalidPath {
                path: lock_path,
                reason: "lockfile is not a regular file".to_string(),
            });
        }

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file.as_raw_fd()` is a valid open descriptor; shared lock probe does not block writers
            // except during the microsecond before immediate `LOCK_UN`, and never contends with other readers.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
            if rc == 0 {
                let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
                Ok(false)
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    Ok(true)
                } else {
                    Err(SelfUpdateError::io(
                        format!("probe flock '{}'", lock_path.display()),
                        err,
                    ))
                }
            }
        }

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::{
                ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, HANDLE,
            };
            use windows_sys::Win32::Storage::FileSystem::{
                LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, UnlockFileEx,
            };
            use windows_sys::Win32::System::IO::OVERLAPPED;

            let handle = file.as_raw_handle() as HANDLE;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            // SAFETY: `handle` is a valid read-only file handle; omitting `LOCKFILE_EXCLUSIVE_LOCK`
            // requests a non-blocking shared probe lock that fails with `ERROR_LOCK_VIOLATION` iff
            // an exclusive writer currently holds the lock.
            let ok = unsafe {
                LockFileEx(
                    handle,
                    LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut overlapped,
                )
            };
            if ok != 0 {
                let mut ul: OVERLAPPED = unsafe { std::mem::zeroed() };
                let _ = unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut ul) };
                Ok(false)
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32)
                    || err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
                {
                    Ok(true)
                } else {
                    Err(SelfUpdateError::io(
                        format!("probe LockFileEx '{}'", lock_path.display()),
                        err,
                    ))
                }
            }
        }

        #[cfg(not(any(unix, windows)))]
        {
            match file.try_lock_shared() {
                Ok(()) => {
                    let _ = file.unlock();
                    Ok(false)
                }
                Err(std::fs::TryLockError::WouldBlock) => Ok(true),
                Err(std::fs::TryLockError::Error(e)) => Err(SelfUpdateError::io(
                    format!("probe lock '{}'", lock_path.display()),
                    e,
                )),
            }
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
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
            use windows_sys::Win32::System::IO::OVERLAPPED;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            // SAFETY: `self.file` is still open and valid during Drop.
            let _ = unsafe {
                UnlockFileEx(
                    self.file.as_raw_handle() as HANDLE,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut overlapped,
                )
            };
        }
        #[cfg(not(any(unix, windows)))]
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
    #[cfg(unix)]
    fn rejects_relative_traversal_protected_unicode_and_volfs_paths() {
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
            // APFS Unicode 9.0 case-folding bypass vectors (U+017F 'ſ' -> 's')
            "/\u{017f}ystem",
            "/\u{017f}ystem/Library/CoreServices/Finder.app",
            "/u\u{017f}r/local/App.app",
            "/\u{017f}bin/init",
            "/Application\u{017f}",
            "/U\u{017f}ers",
            "/Volume\u{017f}",
            "/Core\u{017f}/foo",
            // macOS volfs / pseudo-root entries
            "/.vol",
            "/.vol/16777220/2",
            "/.nofollow/System/App.app",
            "/.resolve/System/App.app",
            "/.file/id=6571367.2",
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
    #[cfg(target_os = "macos")]
    fn paths_overlap_detects_apfs_unicode_case_folding_alias() {
        let dir = test_workspace_tmp();
        let app = dir.path().join("Sample.app");
        fs::create_dir_all(&app).unwrap();
        let aliased = dir.path().join("\u{017f}ample.app");
        assert!(paths_overlap(&app, &aliased));
        assert!(paths_canonically_equal(&app, &aliased));
        assert!(path_is_strictly_within(
            &aliased.join("Contents/Info.plist"),
            &app
        ));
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
        let text = "中文崩溃日志-".repeat(200);
        fs::write(&log_path, &text).unwrap();

        let tail = read_bounded_tail_utf8(&log_path, 64).unwrap().unwrap();
        assert!(tail.len() <= 64);
        assert!(text.ends_with(&tail));
    }

    #[test]
    fn state_lock_is_exclusive_and_is_locked_never_creates_lockfile() {
        let dir = test_workspace_tmp();
        let lock_path = dir.path().join(StateLockGuard::LOCK_FILE_NAME);
        assert!(!lock_path.exists());
        assert!(!StateLockGuard::is_locked(dir.path()).unwrap());
        assert!(
            !lock_path.exists(),
            "read-only is_locked must not create updater.lock"
        );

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

    #[test]
    #[cfg(target_os = "macos")]
    fn ensure_parent_dir_for_validated_child_allows_applications_child_and_siblings() {
        assert!(
            ensure_parent_dir_for_validated_child(Path::new(
                "/Applications/Astro Nexus Client.app"
            ))
            .is_ok()
        );
        // EXDEV move temp bundle and rollback sibling-aside bundle inside /Applications must also succeed.
        assert!(
            ensure_parent_dir_for_validated_child(Path::new(
                "/Applications/.warpin-move-1234-abcd.app"
            ))
            .is_ok()
        );
        assert!(
            ensure_parent_dir_for_validated_child(Path::new(
                "/Applications/.warpin-failed-tx1-deadbeef.app"
            ))
            .is_ok()
        );
    }

    #[test]
    #[cfg(unix)]
    fn ensure_parent_dir_for_validated_child_rejects_containers_os_roots_unicode_and_root_children()
    {
        for protected in [
            "/",
            "/Applications",
            "/Users",
            "/Volumes",
            "/Application\u{017f}",
            "/Foo.app",
            "/System/Foo.app",
            "/\u{017f}ystem/Foo.app",
            "/usr/local/Foo.app",
            "/Library/Foo.app",
            "/private/tmp/Foo.app",
            "/.vol/16777220/2/Foo.app",
        ] {
            let res = ensure_parent_dir_for_validated_child(Path::new(protected));
            assert!(
                matches!(res, Err(SelfUpdateError::ProtectedPath(_))),
                "expected ProtectedPath for {protected}, got {res:?}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn ensure_parent_dir_for_validated_child_rejects_symlink_and_creates_missing_nested_parent() {
        let dir = test_workspace_tmp();

        // Symlinked parent dir must fail with SymlinkNotAllowed.
        let real_dir = dir.path().join("real-parent");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = dir.path().join("link-parent");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        assert!(matches!(
            ensure_parent_dir_for_validated_child(&link_dir.join("MyApp.app")),
            Err(SelfUpdateError::SymlinkNotAllowed(_))
        ));

        // Regular file as parent must fail with InvalidPath.
        let file_parent = dir.path().join("not-a-dir");
        fs::write(&file_parent, b"file").unwrap();
        assert!(matches!(
            ensure_parent_dir_for_validated_child(&file_parent.join("MyApp.app")),
            Err(SelfUpdateError::InvalidPath { .. })
        ));

        // Missing nested non-protected parent falls back to ensure_dir_secure and creates it (0700).
        let nested_dst = dir.path().join("nested/a/b/MyApp.app");
        ensure_parent_dir_for_validated_child(&nested_dst).unwrap();
        let created_parent = nested_dst.parent().unwrap();
        assert!(created_parent.is_dir());
        assert!(!nested_dst.exists());
    }

    #[test]
    fn windows_path_rules_reject_protected_dirs_unc_device_traversal_and_ads() {
        // UNC, verbatim, device, and NT object manager prefixes -> ProtectedPath
        for unc_or_dev in [
            r"\\?\C:\Apps\MyApp",
            r"\\?\C:\Windows\System32",
            r"\\?\UNC\server\share\MyApp",
            r"\\.\C:\Apps\MyApp",
            r"\\.\PhysicalDrive0",
            r"\??\C:\Windows\System32",
            r"\\server\share\MyApp",
            "//server/share/MyApp",
            "//?/C:/Apps/MyApp",
            "//./PhysicalDrive0",
        ] {
            let res = validate_windows_path_rules(unc_or_dev, false);
            assert!(
                matches!(res, Err(SelfUpdateError::ProtectedPath(_))),
                "expected ProtectedPath for UNC/device '{unc_or_dev}', got {res:?}"
            );
            // Even when allow_exact_container=true, UNC/device must STILL be rejected!
            assert!(matches!(
                validate_windows_path_rules(unc_or_dev, true),
                Err(SelfUpdateError::ProtectedPath(_))
            ));
        }

        // Protected OS roots & drive roots (case-insensitive + trailing dot/space spoofs) -> ProtectedPath
        for protected in [
            r"C:\",
            r"c:\",
            r"D:\",
            "C:/",
            r"C:\Windows",
            r"c:\windows",
            r"C:\WINDOWS\System32\cmd.exe",
            r"D:\Windows\App",
            r"C:\Windows.\System32",
            r"C:\Windows \System32",
            r"C:\ProgramData",
            r"c:\programdata\Astro",
            r"C:\System Volume Information",
            r"c:\system volume information\tracking.log",
            r"C:\$Recycle.Bin",
            r"c:\$recycle.bin\S-1-5-21",
        ] {
            let res = validate_windows_path_rules(protected, false);
            assert!(
                matches!(res, Err(SelfUpdateError::ProtectedPath(_))),
                "expected ProtectedPath for '{protected}', got {res:?}"
            );
            // Must remain rejected even with allow_exact_container=true
            assert!(
                matches!(
                    validate_windows_path_rules(protected, true),
                    Err(SelfUpdateError::ProtectedPath(_))
                ),
                "expected ProtectedPath (parent mode) for '{protected}'"
            );
        }

        // Exact containers rejected when allow_exact_container=false, allowed as existing parent when true
        for exact_container in [
            r"C:\Program Files",
            r"c:\program files",
            r"C:\Program Files\",
            r"C:\Program Files.",
            r"C:\Program Files (x86)",
            r"c:\program files (x86)",
            r"C:\Users",
            r"c:\users",
            r"C:\Users ",
        ] {
            assert!(
                matches!(
                    validate_windows_path_rules(exact_container, false),
                    Err(SelfUpdateError::ProtectedPath(_))
                ),
                "expected ProtectedPath for exact container '{exact_container}'"
            );
            assert!(
                validate_windows_path_rules(exact_container, true).is_ok(),
                "expected exact container '{exact_container}' allowed as validated child parent"
            );
        }

        // Invalid syntax / traversal / relative / drive-relative / ADS / control chars -> InvalidPath
        for invalid in [
            "",
            r"relative\MyApp",
            r"C:MyApp",
            r"\Windows\System32",
            r"1:\Apps\MyApp",
            r"C:\Program Files\..\Windows\System32",
            r"C:\Program Files\.\MyApp",
            r"C:\Apps\MyApp\...",
            r"C:\Apps\MyApp:stream",
            "C:\\Apps\\MyApp\0evil",
            "C:\\Apps\\MyApp\nevil",
            "C:\\Apps\\MyApp\revil",
        ] {
            let res = validate_windows_path_rules(invalid, false);
            assert!(
                matches!(res, Err(SelfUpdateError::InvalidPath { .. })),
                "expected InvalidPath for '{invalid}', got {res:?}"
            );
        }

        // Valid Windows app and state paths -> Ok
        for valid in [
            r"C:\Program Files\Astro Nexus Client",
            r"C:\Program Files (x86)\Astro Nexus Client",
            r"C:\Users\alice\AppData\Local\Astro Nexus Client",
            r"C:\Users\alice\AppData\Local\Astro\self-updater",
            r"D:\Apps\Astro Nexus Client",
            "C:/Program Files/Astro Nexus Client",
        ] {
            assert!(
                validate_windows_path_rules(valid, false).is_ok(),
                "expected Ok for valid Windows path '{valid}'"
            );
        }
    }

    #[test]
    fn strip_windows_verbatim_drive_prefix_preserves_unc_and_strips_local_drive() {
        assert_eq!(
            strip_windows_verbatim_drive_prefix(r"\\?\C:\Program Files\App"),
            r"C:\Program Files\App"
        );
        assert_eq!(
            strip_windows_verbatim_drive_prefix(r"\\?\D:\Apps"),
            r"D:\Apps"
        );
        // Must NOT strip UNC or volume GUID prefixes so callers reject them as ProtectedPath!
        assert_eq!(
            strip_windows_verbatim_drive_prefix(r"\\?\UNC\server\share\App"),
            r"\\?\UNC\server\share\App"
        );
        assert_eq!(
            strip_windows_verbatim_drive_prefix(r"\\?\Volume{1234}\App"),
            r"\\?\Volume{1234}\App"
        );
    }
}
