use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "macos")]
use std::sync::OnceLock;

use uuid::Uuid;

use crate::error::SelfUpdateError;

/// Top-level protected OS root directory names (matched with Unicode case-folding and macOS `(dev, ino)` + `F_GETPATH`).
const PROTECTED_TOP_LEVEL_ROOTS: &[&str] = &[
    "system", "usr", "bin", "sbin", "library", "private", "etc", "var", "dev", "cores", ".vol",
    ".nofollow", ".resolve", ".file",
];

/// Exact top-level container directories that must never be targeted directly as a bundle or state root.
const PROTECTED_EXACT_CONTAINERS: &[&str] = &["applications", "users", "volumes"];

/// Maximum allowed size for small JSON metadata files (256 KiB).
pub const MAX_METADATA_FILE_BYTES: usize = 256 * 1024;

/// Maximum allowed size for `Info.plist` files (4 MiB).
pub const MAX_PLIST_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Perform Unicode full case-folding (handles APFS case-folding such as `U+017F` `ſ` -> `S` -> `s`).
fn unicode_case_fold(s: &str) -> String {
    // Uppercasing then lowercasing folds codepoints like U+017F (ſ -> S -> s) and U+212A (K -> k).
    s.to_uppercase().to_lowercase()
}

/// Validate an updater-managed path strictly (fail-closed):
/// - Must be absolute
/// - Must contain no NUL / CR / LF characters
/// - Must contain no `.` or `..` components
/// - Must not be `/` or under protected OS paths (`/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/private`, `/etc`, `/var`, `/dev`, `/cores`, `/.vol`, `/.nofollow`, `/.resolve`, `/.file`, or any root dot-entry)
/// - Must not be exact `/Applications`, `/Users`, `/Volumes`
/// - On macOS, verifies `(dev, ino)` and kernel `F_GETPATH` on every existing non-symlink prefix to defeat APFS Unicode case-folding/NFD and volfs bypasses
/// - Must have NO symlink ancestors and must NOT itself be a symlink
/// - If `must_exist` is true, the path must exist; otherwise all existing ancestors must be real non-symlink directories
pub fn validate_strict_path(path: &Path, must_exist: bool) -> Result<(), SelfUpdateError> {
    validate_path_syntax(path)?;

    let normal_components = collect_normal_components(path)?;
    check_not_protected_os_path(path, &normal_components)?;
    check_no_symlinks_and_kernel_protected(path, must_exist, normal_components.len())
}

/// Validate an executable binary path (such as `warpin-updater` installed in `/usr/local/bin` or `target/`).
/// Still rejects relative paths, `..`, `.`, control characters, and symlinks, while allowing `/usr/local/bin`.
pub fn validate_binary_path(path: &Path) -> Result<(), SelfUpdateError> {
    validate_path_syntax(path)?;
    let _ = collect_normal_components(path)?;
    check_no_symlinks_only(path, true)?;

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

/// Verify `path` is neither `/` nor located at/under a forbidden OS root
/// (`/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/private`, `/etc`, `/var`,
/// `/dev`, `/cores`, or any top-level dot-entry like `/.vol`).
/// Unlike [`check_not_protected_os_path`], this permits exact top-level containers
/// (`/Applications`, `/Users`, `/Volumes`) when validating the already-existing parent
/// of a validated child destination path.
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

fn check_no_symlinks_only(path: &Path, must_exist: bool) -> Result<(), SelfUpdateError> {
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
        let is_normal = matches!(comp, Component::Normal(_));
        current.push(comp);
        if is_normal {
            normal_depth += 1;
        }
        let is_last = idx + 1 == total;

        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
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

    let _ = total_normal_components;
    Ok(())
}

/// Resolve an already-validated path (which may have non-existent suffix components) into a
/// kernel-canonical prefix + Unicode-case-folded suffix for accurate APFS overlap/containment checks.
fn resolve_for_comparison(path: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        // Walk from full path upward until we find the deepest existing non-symlink prefix,
        // ask the kernel for its exact canonical path via `F_GETPATH`, and append remaining suffix.
        let mut suffix_rev: Vec<&OsStr> = Vec::new();
        let mut probe = path;
        loop {
            if let Ok(meta) = fs::symlink_metadata(probe)
                && !meta.file_type().is_symlink()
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
    #[cfg(not(target_os = "macos"))]
    {
        path.to_path_buf()
    }
}

/// Check whether two existing paths refer to the exact same filesystem entity
/// (handles APFS case-folding/NFD via `(dev, ino)` equality).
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
/// On macOS, resolves existing prefixes via `F_GETPATH`, verifies `(dev, ino)` ancestor matching,
/// and applies Unicode full case-folding to defeat APFS Unicode/NFD alias bypasses.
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

    let resolved_cand = resolve_for_comparison(candidate);
    let resolved_anc = resolve_for_comparison(ancestor);
    let cand_comps: Vec<Component<'_>> = resolved_cand.components().collect();
    let anc_comps: Vec<Component<'_>> = resolved_anc.components().collect();
    if cand_comps.len() < anc_comps.len() {
        return false;
    }
    anc_comps.iter().zip(cand_comps.iter()).all(|(a, b)| {
        #[cfg(target_os = "macos")]
        {
            unicode_case_fold(&a.as_os_str().to_string_lossy())
                == unicode_case_fold(&b.as_os_str().to_string_lossy())
        }
        #[cfg(not(target_os = "macos"))]
        {
            a == b
        }
    })
}

/// Check whether two validated paths resolve to the exact same logical path (handling APFS Unicode case-folding).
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
    let ra = resolve_for_comparison(a);
    let rb = resolve_for_comparison(b);
    let ca: Vec<Component<'_>> = ra.components().collect();
    let cb: Vec<Component<'_>> = rb.components().collect();
    if ca.len() != cb.len() {
        return false;
    }
    ca.iter().zip(cb.iter()).all(|(x, y)| {
        #[cfg(target_os = "macos")]
        {
            unicode_case_fold(&x.as_os_str().to_string_lossy())
                == unicode_case_fold(&y.as_os_str().to_string_lossy())
        }
        #[cfg(not(target_os = "macos"))]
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

/// Ensure the parent directory of a validated child destination path (`dst`) exists and is safe.
///
/// Unlike [`ensure_dir_secure`], this helper allows `dst.parent()` to be an **already-existing**
/// top-level container directory such as `/Applications`, `/Users`, or `/Volumes` — ONLY because
/// `dst` itself is first strictly validated via [`validate_strict_path`].
///
/// Security invariants:
/// - `dst` itself MUST pass `validate_strict_path(dst, false)` (rejecting exact `/Applications`,
///   `/Users`, `/Volumes`, `/`, forbidden OS roots, APFS Unicode case-folding bypasses, volfs,
///   traversal, and any symlink ancestor).
/// - `dst.parent()` MUST exist as `Some(parent)` and MUST NOT be `/` or under any forbidden OS
///   root (`/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/private`, `/etc`, `/var`, `/dev`,
///   `/cores`, `/.vol`, etc.) — verified both syntactically and on macOS via `(dev, ino)` + `F_GETPATH`.
/// - If `parent` ALREADY exists, it MUST be a real non-symlink directory.
/// - If `parent` does NOT exist (`ErrorKind::NotFound`), falls back to [`ensure_dir_secure`],
///   which still refuses to create protected container roots or paths under forbidden OS roots.
pub fn ensure_parent_dir_for_validated_child(dst: &Path) -> Result<(), SelfUpdateError> {
    validate_strict_path(dst, false)?;

    let parent = dst.parent().ok_or_else(|| SelfUpdateError::InvalidPath {
        path: dst.to_path_buf(),
        reason: "destination path has no parent directory".to_string(),
    })?;

    let parent_normals = collect_normal_components(parent)?;
    check_not_protected_top_level_root(parent, &parent_normals)?;

    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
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
/// Verifies post-`flock` `(dev, ino)` identity against `symlink_metadata` to close unlink-recreate races,
/// and is automatically released on drop or process exit.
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

            #[cfg(not(unix))]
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
    /// by an exclusive writer. Never creates or modifies `updater.lock`, and probes with `LOCK_SH | LOCK_NB`.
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

        #[cfg(not(unix))]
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
}
