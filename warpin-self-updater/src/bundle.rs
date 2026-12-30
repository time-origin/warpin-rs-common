use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
#[cfg(not(windows))]
use std::io::Cursor;
use std::io::{Read, Seek, SeekFrom};
#[cfg(not(windows))]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::SelfUpdateError;
#[cfg(not(windows))]
use crate::fs_utils::MAX_PLIST_FILE_BYTES;
use crate::fs_utils::{
    MAX_METADATA_FILE_BYTES, ensure_parent_dir_for_validated_child, is_symlink_or_reparse_point,
    read_file_bounded_nofollow, rename_path_atomic, validate_strict_path,
};
use crate::types::validate_app_name;

const MH_MAGIC_64: u32 = 0xfeed_facf;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const MAX_FAT_ARCH_COUNT: u32 = 64;

/// PE32+ (64-bit) Optional Header magic (`IMAGE_NT_OPTIONAL_HDR64_MAGIC`).
const PE32_PLUS_OPTIONAL_HEADER_MAGIC: u16 = 0x020b;
/// COFF characteristic bit marking a DLL image (`IMAGE_FILE_DLL`).
const IMAGE_FILE_DLL: u16 = 0x2000;

/// Maximum bytes retained per stream (stdout/stderr) by `run_command_with_timeout` while still draining full output.
const MAX_CAPTURED_STREAM_BYTES: usize = 256 * 1024;

/// Mach-O `CPU_TYPE_ARM64` (`CPU_ARCH_ABI64 | CPU_TYPE_ARM`).
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
/// Mach-O `CPU_TYPE_X86_64` (`CPU_ARCH_ABI64 | CPU_TYPE_X86`).
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;

/// PE COFF `IMAGE_FILE_MACHINE_AMD64` (`0x8664`).
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
/// PE COFF `IMAGE_FILE_MACHINE_ARM64` (`0xAA64`).
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;

/// Optional manifest placed inside a Windows app directory (`<AppDir>\warpin-app.json`) to pin
/// the main executable relative path and application version explicitly.
const WINDOWS_APP_MANIFEST_FILE: &str = "warpin-app.json";

#[cfg(windows)]
pub(crate) const BUNDLE_TEMP_SUFFIX: &str = "";
#[cfg(not(windows))]
pub(crate) const BUNDLE_TEMP_SUFFIX: &str = ".app";

/// Return the platform-native directory name for `app_name`:
/// - macOS / Unix: `<app_name>.app`
/// - Windows: `<app_name>` (directory containing `<app_name>.exe` or configured executable)
pub fn bundle_dir_name(app_name: &str) -> String {
    #[cfg(windows)]
    {
        app_name.to_string()
    }
    #[cfg(not(windows))]
    {
        format!("{app_name}.app")
    }
}

#[derive(Debug, Deserialize)]
struct WindowsAppManifest {
    executable: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    app_name: Option<String>,
}

/// Validated metadata extracted from a macOS `.app` bundle or Windows app directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBundleInfo {
    pub bundle_path: PathBuf,
    pub bundle_stem: String,
    pub executable_rel_path: PathBuf,
    pub executable_path: PathBuf,
    pub version: String,
    pub executable_sha256: String,
}

/// Inspect and strictly validate an application bundle directory on disk:
/// - On macOS/Unix: validates `.app` bundle (`Contents/Info.plist`, `Contents/MacOS/<exec>`,
///   Mach-O host architecture + SHA-256 on a single `O_NOFOLLOW` descriptor).
/// - On Windows: validates `<AppDir>\` directory (`warpin-app.json` or `<app_name>.exe`,
///   PE32+ host architecture + SHA-256 on a single `FILE_FLAG_OPEN_REPARSE_POINT` handle).
pub fn inspect_app_bundle(
    bundle_path: &Path,
    require_host_arch: bool,
) -> Result<AppBundleInfo, SelfUpdateError> {
    inspect_app_bundle_with_hint(bundle_path, None, require_host_arch)
}

pub(crate) fn inspect_app_bundle_with_hint(
    bundle_path: &Path,
    preferred_app_name: Option<&str>,
    require_host_arch: bool,
) -> Result<AppBundleInfo, SelfUpdateError> {
    #[cfg(windows)]
    {
        inspect_windows_app_dir(bundle_path, preferred_app_name, require_host_arch)
    }
    #[cfg(not(windows))]
    {
        let _ = preferred_app_name;
        inspect_macos_app_bundle(bundle_path, require_host_arch)
    }
}

/// Inspect and strictly validate a macOS `.app` bundle directory on disk.
/// Uses a single `O_NOFOLLOW` file descriptor for both Mach-O architecture verification
/// and SHA-256 digest computation to avoid intra-function TOCTOU races.
#[cfg(not(windows))]
fn inspect_macos_app_bundle(
    bundle_path: &Path,
    require_host_macho: bool,
) -> Result<AppBundleInfo, SelfUpdateError> {
    validate_strict_path(bundle_path, true)?;

    let bundle_meta = fs::symlink_metadata(bundle_path).map_err(|e| {
        SelfUpdateError::io(format!("stat bundle '{}'", bundle_path.display()), e)
    })?;
    if is_symlink_or_reparse_point(&bundle_meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(bundle_path.to_path_buf()));
    }
    if !bundle_meta.is_dir() {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "bundle path must be a directory".to_string(),
        });
    }

    let file_name = bundle_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "bundle directory name must be valid UTF-8".to_string(),
        })?;
    let Some(bundle_stem) = file_name.strip_suffix(".app") else {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "bundle directory must end with '.app'".to_string(),
        });
    };
    if bundle_stem.is_empty() {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "bundle name before '.app' must be non-empty".to_string(),
        });
    }

    let contents_dir = bundle_path.join("Contents");
    ensure_real_dir(&contents_dir, bundle_path, "Contents")?;

    let plist_path = contents_dir.join("Info.plist");
    ensure_real_file(&plist_path, bundle_path, "Contents/Info.plist")?;

    let macos_dir = contents_dir.join("MacOS");
    ensure_real_dir(&macos_dir, bundle_path, "Contents/MacOS")?;

    let plist_bytes = read_file_bounded_nofollow(&plist_path, MAX_PLIST_FILE_BYTES)?;
    let plist_val = plist::Value::from_reader(Cursor::new(plist_bytes)).map_err(|e| {
        SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: format!("failed to parse Contents/Info.plist: {e}"),
        }
    })?;
    let dict = plist_val
        .as_dictionary()
        .ok_or_else(|| SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "Contents/Info.plist root must be a dictionary".to_string(),
        })?;

    let exec_rel_str = dict
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "Contents/Info.plist is missing non-empty CFBundleExecutable".to_string(),
        })?;

    let executable_rel_path = validate_relative_executable_path(bundle_path, exec_rel_str)?;
    let executable_path = macos_dir.join(&executable_rel_path);

    // Walk every intermediate segment under Contents/MacOS ensuring zero symlinks.
    let mut cur = macos_dir.clone();
    for comp in executable_rel_path.components() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur).map_err(|e| SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: format!(
                "CFBundleExecutable path '{}' not accessible: {e}",
                cur.display()
            ),
        })?;
        if is_symlink_or_reparse_point(&meta) {
            return Err(SelfUpdateError::SymlinkNotAllowed(cur));
        }
    }

    let canon_macos = fs::canonicalize(&macos_dir)
        .map_err(|e| SelfUpdateError::io(format!("canonicalize '{}'", macos_dir.display()), e))?;
    let canon_exec = fs::canonicalize(&executable_path).map_err(|e| {
        SelfUpdateError::io(format!("canonicalize '{}'", executable_path.display()), e)
    })?;
    if !canon_exec.starts_with(&canon_macos) {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "CFBundleExecutable escapes Contents/MacOS".to_string(),
        });
    }

    // Open executable ONCE with O_NOFOLLOW and reuse the single descriptor for metadata, Mach-O check, and SHA-256.
    let mut exec_file = open_regular_file_nofollow(&executable_path)?;
    let exec_meta = exec_file.metadata().map_err(|e| {
        SelfUpdateError::io(format!("fstat '{}'", executable_path.display()), e)
    })?;
    if !exec_meta.is_file() {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: format!(
                "main executable '{}' is not a regular file",
                executable_path.display()
            ),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if exec_meta.permissions().mode() & 0o111 == 0 {
            return Err(SelfUpdateError::InvalidBundle {
                path: bundle_path.to_path_buf(),
                reason: format!(
                    "main executable '{}' lacks execute permission",
                    executable_path.display()
                ),
            });
        }
    }

    if require_host_macho {
        let (expected_cpu, expected_name) = expected_host_macho_cputype()?;
        verify_macho_file_has_cputype(
            &mut exec_file,
            exec_meta.len(),
            &executable_path,
            expected_cpu,
            expected_name,
        )?;
    }

    exec_file.seek(SeekFrom::Start(0)).map_err(|e| {
        SelfUpdateError::io(format!("rewind '{}'", executable_path.display()), e)
    })?;
    let executable_sha256 = compute_reader_sha256(&mut exec_file, &executable_path)?;

    let version = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            dict.get("CFBundleVersion")
                .and_then(|v| v.as_string())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("0.0.0")
        .to_string();

    Ok(AppBundleInfo {
        bundle_path: bundle_path.to_path_buf(),
        bundle_stem: bundle_stem.to_string(),
        executable_rel_path,
        executable_path,
        version,
        executable_sha256,
    })
}

/// Inspect and strictly validate a Windows installed/portable app directory (`<AppDir>\`).
///
/// Executable resolution order (fail-closed, zero path traversal, zero symlinks/reparse points):
/// 1. Optional `<AppDir>\warpin-app.json` (`{ "executable": "...", "version": "...", "app_name": "..." }`)
/// 2. `<AppDir>\<preferred_app_name>.exe` when `preferred_app_name` is supplied
/// 3. `<AppDir>\<dir_name>.exe` matching the app directory's own name (e.g. `Astro Nexus Client.exe`)
/// 4. A single unambiguous top-level `.exe` (excluding `warpin-updater.exe` and `unins*.exe`/`uninstall.exe`)
///
/// Opens the resolved `.exe` ONCE (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows / `O_NOFOLLOW` on Unix)
/// and verifies both the PE32+ host architecture (when `require_host_pe64` is true) and SHA-256 on
/// that same file handle to prevent TOCTOU races.
pub fn inspect_windows_app_dir(
    bundle_path: &Path,
    preferred_app_name: Option<&str>,
    require_host_pe64: bool,
) -> Result<AppBundleInfo, SelfUpdateError> {
    validate_strict_path(bundle_path, true)?;

    let bundle_meta = fs::symlink_metadata(bundle_path).map_err(|e| {
        SelfUpdateError::io(format!("stat bundle '{}'", bundle_path.display()), e)
    })?;
    if is_symlink_or_reparse_point(&bundle_meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(bundle_path.to_path_buf()));
    }
    if !bundle_meta.is_dir() {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "Windows app bundle path must be a directory".to_string(),
        });
    }

    let dir_name = bundle_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "Windows app directory name must be non-empty valid UTF-8".to_string(),
        })?;

    let mut manifest_version: Option<String> = None;
    let mut manifest_app_name: Option<String> = None;
    let mut chosen_rel: Option<PathBuf> = None;

    let manifest_path = bundle_path.join(WINDOWS_APP_MANIFEST_FILE);
    match fs::symlink_metadata(&manifest_path) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) {
                return Err(SelfUpdateError::SymlinkNotAllowed(manifest_path));
            }
            if !meta.is_file() {
                return Err(SelfUpdateError::InvalidBundle {
                    path: bundle_path.to_path_buf(),
                    reason: format!("{WINDOWS_APP_MANIFEST_FILE} must be a regular file"),
                });
            }
            let raw = read_file_bounded_nofollow(&manifest_path, MAX_METADATA_FILE_BYTES)?;
            let parsed: WindowsAppManifest =
                serde_json::from_slice(&raw).map_err(|e| SelfUpdateError::InvalidBundle {
                    path: bundle_path.to_path_buf(),
                    reason: format!("failed to parse {WINDOWS_APP_MANIFEST_FILE}: {e}"),
                })?;
            let rel = validate_windows_relative_exe_path(bundle_path, &parsed.executable)?;
            chosen_rel = Some(rel);
            manifest_version = parsed.version.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
            if let Some(name) = parsed.app_name {
                validate_app_name(&name)?;
                manifest_app_name = Some(name);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(SelfUpdateError::io(
                format!("stat '{}'", manifest_path.display()),
                e,
            ));
        }
    }

    if chosen_rel.is_none()
        && let Some(hint) = preferred_app_name
    {
        validate_app_name(hint)?;
        let exe_name = ensure_exe_suffix(hint);
        let candidate = bundle_path.join(&exe_name);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if is_symlink_or_reparse_point(&meta) {
                    return Err(SelfUpdateError::SymlinkNotAllowed(candidate));
                }
                if meta.is_file() {
                    chosen_rel = Some(PathBuf::from(exe_name));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SelfUpdateError::io(
                    format!("stat '{}'", candidate.display()),
                    e,
                ));
            }
        }
    }

    if chosen_rel.is_none() {
        let exe_name = ensure_exe_suffix(dir_name);
        let candidate = bundle_path.join(&exe_name);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if is_symlink_or_reparse_point(&meta) {
                    return Err(SelfUpdateError::SymlinkNotAllowed(candidate));
                }
                if meta.is_file() {
                    chosen_rel = Some(PathBuf::from(exe_name));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SelfUpdateError::io(
                    format!("stat '{}'", candidate.display()),
                    e,
                ));
            }
        }
    }

    if chosen_rel.is_none() {
        let mut discovered: Vec<String> = Vec::new();
        for entry in fs::read_dir(bundle_path)
            .map_err(|e| SelfUpdateError::io(format!("read dir '{}'", bundle_path.display()), e))?
        {
            let entry = entry.map_err(|e| {
                SelfUpdateError::io(format!("iterate '{}'", bundle_path.display()), e)
            })?;
            let name_os = entry.file_name();
            let Some(name_str) = name_os.to_str() else {
                continue;
            };
            let lower = name_str.to_ascii_lowercase();
            if !lower.ends_with(".exe") {
                continue;
            }
            if is_ignored_windows_helper_exe(&lower) {
                continue;
            }
            let entry_path = entry.path();
            let meta = fs::symlink_metadata(&entry_path).map_err(|e| {
                SelfUpdateError::io(format!("stat '{}'", entry_path.display()), e)
            })?;
            if is_symlink_or_reparse_point(&meta) {
                return Err(SelfUpdateError::SymlinkNotAllowed(entry_path));
            }
            if meta.is_file() {
                discovered.push(name_str.to_string());
            }
        }
        discovered.sort();
        match discovered.len() {
            1 => chosen_rel = Some(PathBuf::from(discovered.remove(0))),
            0 => {
                return Err(SelfUpdateError::InvalidBundle {
                    path: bundle_path.to_path_buf(),
                    reason: format!(
                        "no main .exe executable found in Windows app directory (expected '{}.exe' or {WINDOWS_APP_MANIFEST_FILE})",
                        dir_name
                    ),
                });
            }
            _ => {
                return Err(SelfUpdateError::InvalidBundle {
                    path: bundle_path.to_path_buf(),
                    reason: format!(
                        "ambiguous Windows app directory with multiple .exe files ({}); provide app_name or {WINDOWS_APP_MANIFEST_FILE}",
                        discovered.join(", ")
                    ),
                });
            }
        }
    }

    let executable_rel_path = chosen_rel.expect("executable_rel_path resolved above");
    let executable_path = bundle_path.join(&executable_rel_path);

    // Walk every intermediate segment inside `bundle_path` ensuring zero symlinks / reparse points.
    let mut cur = bundle_path.to_path_buf();
    for comp in executable_rel_path.components() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur).map_err(|e| SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: format!(
                "Windows executable path '{}' not accessible: {e}",
                cur.display()
            ),
        })?;
        if is_symlink_or_reparse_point(&meta) {
            return Err(SelfUpdateError::SymlinkNotAllowed(cur));
        }
    }

    let canon_bundle = fs::canonicalize(bundle_path)
        .map_err(|e| SelfUpdateError::io(format!("canonicalize '{}'", bundle_path.display()), e))?;
    let canon_exec = fs::canonicalize(&executable_path).map_err(|e| {
        SelfUpdateError::io(format!("canonicalize '{}'", executable_path.display()), e)
    })?;
    if !canon_exec.starts_with(&canon_bundle) {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "Windows executable escapes app bundle directory".to_string(),
        });
    }

    // Open executable ONCE with nofollow/no-reparse and reuse the exact same file handle for PE32+ check and SHA-256.
    let mut exec_file = open_regular_file_nofollow(&executable_path)?;
    let exec_meta = exec_file.metadata().map_err(|e| {
        SelfUpdateError::io(format!("fstat '{}'", executable_path.display()), e)
    })?;
    if is_symlink_or_reparse_point(&exec_meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(executable_path));
    }
    if !exec_meta.is_file() {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: format!(
                "main executable '{}' is not a regular file",
                executable_path.display()
            ),
        });
    }

    if require_host_pe64 {
        let (expected_machine, expected_name) = expected_host_pe_machine()?;
        verify_pe64_file_has_machine(
            &mut exec_file,
            exec_meta.len(),
            &executable_path,
            expected_machine,
            expected_name,
        )?;
    }

    exec_file.seek(SeekFrom::Start(0)).map_err(|e| {
        SelfUpdateError::io(format!("rewind '{}'", executable_path.display()), e)
    })?;
    let executable_sha256 = compute_reader_sha256(&mut exec_file, &executable_path)?;

    let bundle_stem = manifest_app_name
        .or_else(|| preferred_app_name.map(str::to_string))
        .unwrap_or_else(|| {
            executable_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(dir_name)
                .to_string()
        });

    Ok(AppBundleInfo {
        bundle_path: bundle_path.to_path_buf(),
        bundle_stem,
        executable_rel_path,
        executable_path,
        version: manifest_version.unwrap_or_else(|| "0.0.0".to_string()),
        executable_sha256,
    })
}

fn ensure_exe_suffix(name: &str) -> String {
    if name.to_ascii_lowercase().ends_with(".exe") {
        name.to_string()
    } else {
        format!("{name}.exe")
    }
}

fn is_ignored_windows_helper_exe(lower_file_name: &str) -> bool {
    lower_file_name == "warpin-updater.exe"
        || lower_file_name == "uninstall.exe"
        || lower_file_name.starts_with("unins")
}

fn validate_windows_relative_exe_path(
    bundle_path: &Path,
    exec_rel: &str,
) -> Result<PathBuf, SelfUpdateError> {
    let trimmed = exec_rel.trim();
    if trimmed.is_empty()
        || trimmed != exec_rel
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.contains(':')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
    {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: format!("unsafe Windows executable path '{exec_rel}'"),
        });
    }

    let mut clean = PathBuf::new();
    let mut last_seg: Option<&str> = None;
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." || seg.trim_end_matches(['.', ' ']).is_empty()
        {
            return Err(SelfUpdateError::InvalidBundle {
                path: bundle_path.to_path_buf(),
                reason: format!("Windows executable '{exec_rel}' contains disallowed path traversal or empty segment"),
            });
        }
        clean.push(seg);
        last_seg = Some(seg);
    }

    let Some(file_name) = last_seg else {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "Windows executable path is empty".to_string(),
        });
    };
    if !file_name.to_ascii_lowercase().ends_with(".exe") {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: format!("Windows executable '{exec_rel}' must end with '.exe'"),
        });
    }
    Ok(clean)
}

fn open_regular_file_nofollow(path: &Path) -> Result<File, SelfUpdateError> {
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
        SelfUpdateError::io(format!("open '{}'", path.display()), e)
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
            reason: "expected regular file".to_string(),
        });
    }
    Ok(file)
}

#[cfg(not(windows))]
fn ensure_real_dir(path: &Path, bundle: &Path, label: &str) -> Result<(), SelfUpdateError> {
    let meta = fs::symlink_metadata(path).map_err(|e| SelfUpdateError::InvalidBundle {
        path: bundle.to_path_buf(),
        reason: format!("missing '{label}': {e}"),
    })?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(path.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle.to_path_buf(),
            reason: format!("'{label}' must be a directory"),
        });
    }
    Ok(())
}

#[cfg(not(windows))]
fn ensure_real_file(path: &Path, bundle: &Path, label: &str) -> Result<(), SelfUpdateError> {
    let meta = fs::symlink_metadata(path).map_err(|e| SelfUpdateError::InvalidBundle {
        path: bundle.to_path_buf(),
        reason: format!("missing '{label}': {e}"),
    })?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle.to_path_buf(),
            reason: format!("'{label}' must be a regular file"),
        });
    }
    Ok(())
}

#[cfg(not(windows))]
fn validate_relative_executable_path(
    bundle_path: &Path,
    exec_rel: &str,
) -> Result<PathBuf, SelfUpdateError> {
    if exec_rel.contains('\0') || exec_rel.contains('\\') || exec_rel.starts_with('/') {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: format!("unsafe CFBundleExecutable '{exec_rel}'"),
        });
    }
    let rel = Path::new(exec_rel);
    let mut clean = PathBuf::new();
    let mut count = 0usize;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                clean.push(seg);
                count += 1;
            }
            _ => {
                return Err(SelfUpdateError::InvalidBundle {
                    path: bundle_path.to_path_buf(),
                    reason: format!(
                        "CFBundleExecutable '{exec_rel}' contains disallowed path traversal"
                    ),
                });
            }
        }
    }
    if count == 0 {
        return Err(SelfUpdateError::InvalidBundle {
            path: bundle_path.to_path_buf(),
            reason: "CFBundleExecutable is empty".to_string(),
        });
    }
    Ok(clean)
}

/// Compute lowercase hex SHA-256 of a regular non-symlink file via streaming I/O.
pub fn compute_file_sha256_nofollow(path: &Path) -> Result<String, SelfUpdateError> {
    let mut file = open_regular_file_nofollow(path)?;
    compute_reader_sha256(&mut file, path)
}

fn compute_reader_sha256(reader: &mut File, path: &Path) -> Result<String, SelfUpdateError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| SelfUpdateError::io(format!("read '{}' for SHA-256", path.display()), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Return the Mach-O `cputype` expected for the current host architecture.
pub fn expected_host_macho_cputype() -> Result<(u32, &'static str), SelfUpdateError> {
    match std::env::consts::ARCH {
        "aarch64" => Ok((CPU_TYPE_ARM64, "arm64")),
        "x86_64" => Ok((CPU_TYPE_X86_64, "x86_64")),
        other => Err(SelfUpdateError::UnsupportedPlatform(format!(
            "unsupported host architecture '{other}' for Mach-O verification"
        ))),
    }
}

/// Verify that the executable at `path` is a valid 64-bit thin or universal Mach-O binary
/// containing a slice matching the current host architecture (`arm64` or `x86_64`).
pub fn verify_macho_host_arch(path: &Path) -> Result<(), SelfUpdateError> {
    let (expected_cpu, expected_name) = expected_host_macho_cputype()?;
    verify_macho_has_cputype(path, expected_cpu, expected_name)
}

/// Verify that `path` is a valid Mach-O binary containing a verified 64-bit slice for `expected_cpu`.
pub fn verify_macho_has_cputype(
    path: &Path,
    expected_cpu: u32,
    expected_name: &str,
) -> Result<(), SelfUpdateError> {
    let mut file = open_regular_file_nofollow(path)?;
    let file_len = file
        .metadata()
        .map_err(|e| SelfUpdateError::io(format!("fstat Mach-O '{}'", path.display()), e))?
        .len();
    verify_macho_file_has_cputype(&mut file, file_len, path, expected_cpu, expected_name)
}

fn verify_macho_file_has_cputype(
    file: &mut File,
    file_len: u64,
    path: &Path,
    expected_cpu: u32,
    expected_name: &str,
) -> Result<(), SelfUpdateError> {
    let found_cpus = parse_macho_64_cputypes(file, file_len, path)?;
    if found_cpus.contains(&expected_cpu) {
        return Ok(());
    }

    let found_desc = if found_cpus.is_empty() {
        "none".to_string()
    } else {
        found_cpus
            .iter()
            .map(|c| cputype_name(*c))
            .collect::<Vec<_>>()
            .join(", ")
    };

    Err(SelfUpdateError::ArchitectureMismatch {
        path: path.to_path_buf(),
        expected: expected_name.to_string(),
        found: found_desc,
    })
}

fn cputype_name(cpu: u32) -> String {
    match cpu {
        CPU_TYPE_ARM64 => "arm64".to_string(),
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        other => format!("0x{other:08x}"),
    }
}

fn read_thin_macho_64_cputype(
    file: &mut File,
    offset: u64,
    slice_len: u64,
) -> std::io::Result<Option<u32>> {
    if slice_len < 32 {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut header = [0u8; 8];
    if file.read_exact(&mut header).is_err() {
        return Ok(None);
    }
    let magic_le = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let magic_be = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    if magic_le == MH_MAGIC_64 {
        let cpu = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        Ok(Some(cpu))
    } else if magic_be == MH_MAGIC_64 {
        let cpu = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        Ok(Some(cpu))
    } else {
        Ok(None)
    }
}

fn parse_macho_64_cputypes(
    file: &mut File,
    file_len: u64,
    path: &Path,
) -> Result<Vec<u32>, SelfUpdateError> {
    if file_len < 8 {
        return Err(SelfUpdateError::ArchitectureMismatch {
            path: path.to_path_buf(),
            expected: "Mach-O 64-bit".to_string(),
            found: "file too short to be Mach-O".to_string(),
        });
    }

    let mut head = [0u8; 8];
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.read_exact(&mut head))
        .map_err(|e| SelfUpdateError::io(format!("read Mach-O header '{}'", path.display()), e))?;

    let magic_be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    let magic_le = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);

    if magic_le == MH_MAGIC_64 || magic_be == MH_MAGIC_64 {
        if let Some(cpu) = read_thin_macho_64_cputype(file, 0, file_len)
            .map_err(|e| SelfUpdateError::io(format!("read thin Mach-O '{}'", path.display()), e))?
        {
            return Ok(vec![cpu]);
        }
        return Err(SelfUpdateError::ArchitectureMismatch {
            path: path.to_path_buf(),
            expected: "Mach-O 64-bit".to_string(),
            found: "truncated thin Mach-O header".to_string(),
        });
    }

    if magic_be == FAT_MAGIC {
        let nfat = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        if nfat == 0 || nfat > MAX_FAT_ARCH_COUNT {
            return Err(SelfUpdateError::ArchitectureMismatch {
                path: path.to_path_buf(),
                expected: "Mach-O universal".to_string(),
                found: format!("invalid fat arch count {nfat}"),
            });
        }
        let table_bytes = (nfat as usize) * 20;
        if 8u64 + table_bytes as u64 > file_len {
            return Err(SelfUpdateError::ArchitectureMismatch {
                path: path.to_path_buf(),
                expected: "Mach-O universal".to_string(),
                found: "truncated FAT arch table".to_string(),
            });
        }
        let mut table = vec![0u8; table_bytes];
        file.read_exact(&mut table).map_err(|e| {
            SelfUpdateError::io(format!("read FAT table '{}'", path.display()), e)
        })?;

        let mut cpus = Vec::new();
        for i in 0..(nfat as usize) {
            let entry = &table[i * 20..(i + 1) * 20];
            let declared_cpu = u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let offset = u32::from_be_bytes([entry[8], entry[9], entry[10], entry[11]]) as u64;
            let size = u32::from_be_bytes([entry[12], entry[13], entry[14], entry[15]]) as u64;
            if offset.checked_add(size).is_none_or(|end| end > file_len) {
                continue;
            }
            if let Ok(Some(slice_cpu)) = read_thin_macho_64_cputype(file, offset, size)
                && slice_cpu == declared_cpu
            {
                cpus.push(slice_cpu);
            }
        }
        return Ok(cpus);
    }

    if magic_be == FAT_MAGIC_64 {
        let nfat = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        if nfat == 0 || nfat > MAX_FAT_ARCH_COUNT {
            return Err(SelfUpdateError::ArchitectureMismatch {
                path: path.to_path_buf(),
                expected: "Mach-O universal64".to_string(),
                found: format!("invalid fat64 arch count {nfat}"),
            });
        }
        let table_bytes = (nfat as usize) * 32;
        if 8u64 + table_bytes as u64 > file_len {
            return Err(SelfUpdateError::ArchitectureMismatch {
                path: path.to_path_buf(),
                expected: "Mach-O universal64".to_string(),
                found: "truncated FAT64 arch table".to_string(),
            });
        }
        let mut table = vec![0u8; table_bytes];
        file.read_exact(&mut table).map_err(|e| {
            SelfUpdateError::io(format!("read FAT64 table '{}'", path.display()), e)
        })?;

        let mut cpus = Vec::new();
        for i in 0..(nfat as usize) {
            let entry = &table[i * 32..(i + 1) * 32];
            let declared_cpu = u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let offset = u64::from_be_bytes([
                entry[8], entry[9], entry[10], entry[11], entry[12], entry[13], entry[14],
                entry[15],
            ]);
            let size = u64::from_be_bytes([
                entry[16], entry[17], entry[18], entry[19], entry[20], entry[21], entry[22],
                entry[23],
            ]);
            if offset.checked_add(size).is_none_or(|end| end > file_len) {
                continue;
            }
            if let Ok(Some(slice_cpu)) = read_thin_macho_64_cputype(file, offset, size)
                && slice_cpu == declared_cpu
            {
                cpus.push(slice_cpu);
            }
        }
        return Ok(cpus);
    }

    Err(SelfUpdateError::ArchitectureMismatch {
        path: path.to_path_buf(),
        expected: "Mach-O 64-bit".to_string(),
        found: format!("non-Mach-O magic 0x{magic_be:08x}"),
    })
}

/// Return the PE COFF `Machine` constant expected for the current host architecture.
pub fn expected_host_pe_machine() -> Result<(u16, &'static str), SelfUpdateError> {
    match std::env::consts::ARCH {
        "x86_64" => Ok((IMAGE_FILE_MACHINE_AMD64, "x86_64")),
        "aarch64" => Ok((IMAGE_FILE_MACHINE_ARM64, "arm64")),
        other => Err(SelfUpdateError::UnsupportedPlatform(format!(
            "unsupported host architecture '{other}' for PE32+ verification"
        ))),
    }
}

/// Parse and validate a PE32+ (64-bit) executable header (`MZ` -> `e_lfanew` -> `PE\0\0` -> COFF `Machine`
/// -> Optional Header magic `0x020B`), returning the COFF `Machine` field.
/// Rejects truncated headers, out-of-bounds `e_lfanew`, 32-bit PE32 (`0x010B`), and DLL images (`IMAGE_FILE_DLL`).
pub fn parse_pe64_machine<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    path: &Path,
) -> Result<u16, SelfUpdateError> {
    if file_len < 64 {
        return Err(SelfUpdateError::ArchitectureMismatch {
            path: path.to_path_buf(),
            expected: "PE32+ (64-bit)".to_string(),
            found: "file too short to contain DOS header".to_string(),
        });
    }

    let mut dos = [0u8; 64];
    reader
        .seek(SeekFrom::Start(0))
        .and_then(|_| reader.read_exact(&mut dos))
        .map_err(|e| SelfUpdateError::io(format!("read PE DOS header '{}'", path.display()), e))?;

    if &dos[0..2] != b"MZ" {
        return Err(SelfUpdateError::ArchitectureMismatch {
            path: path.to_path_buf(),
            expected: "PE32+ (64-bit)".to_string(),
            found: format!("non-PE DOS signature 0x{:02x}{:02x}", dos[0], dos[1]),
        });
    }

    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if e_lfanew < 64 || e_lfanew.checked_add(26).is_none_or(|end| end > file_len) {
        return Err(SelfUpdateError::ArchitectureMismatch {
            path: path.to_path_buf(),
            expected: "PE32+ (64-bit)".to_string(),
            found: format!("invalid or truncated e_lfanew offset {e_lfanew}"),
        });
    }

    // Read 4-byte PE signature + 20-byte IMAGE_FILE_HEADER + 2-byte OptionalHeader.Magic.
    let mut nt = [0u8; 26];
    reader
        .seek(SeekFrom::Start(e_lfanew))
        .and_then(|_| reader.read_exact(&mut nt))
        .map_err(|e| SelfUpdateError::io(format!("read PE NT header '{}'", path.display()), e))?;

    if &nt[0..4] != b"PE\0\0" {
        return Err(SelfUpdateError::ArchitectureMismatch {
            path: path.to_path_buf(),
            expected: "PE32+ (64-bit)".to_string(),
            found: "missing PE\\0\\0 signature".to_string(),
        });
    }

    let machine = u16::from_le_bytes([nt[4], nt[5]]);
    let size_of_optional_header = u16::from_le_bytes([nt[20], nt[21]]) as u64;
    let characteristics = u16::from_le_bytes([nt[22], nt[23]]);
    let optional_magic = u16::from_le_bytes([nt[24], nt[25]]);

    if (characteristics & IMAGE_FILE_DLL) != 0 {
        return Err(SelfUpdateError::ArchitectureMismatch {
            path: path.to_path_buf(),
            expected: "PE32+ executable".to_string(),
            found: "PE DLL image (IMAGE_FILE_DLL)".to_string(),
        });
    }

    if size_of_optional_header < 2
        || e_lfanew
            .checked_add(24)
            .and_then(|o| o.checked_add(size_of_optional_header))
            .is_none_or(|end| end > file_len)
    {
        return Err(SelfUpdateError::ArchitectureMismatch {
            path: path.to_path_buf(),
            expected: "PE32+ (64-bit)".to_string(),
            found: "missing or truncated PE optional header".to_string(),
        });
    }

    if optional_magic != PE32_PLUS_OPTIONAL_HEADER_MAGIC {
        return Err(SelfUpdateError::ArchitectureMismatch {
            path: path.to_path_buf(),
            expected: "PE32+ (64-bit)".to_string(),
            found: format!("non-PE32+ optional header magic 0x{optional_magic:04x}"),
        });
    }

    Ok(machine)
}

/// Verify that `path` is a valid PE32+ executable matching the current host architecture (`x86_64` or `arm64`).
pub fn verify_pe64_host_arch(path: &Path) -> Result<(), SelfUpdateError> {
    let (expected_machine, expected_name) = expected_host_pe_machine()?;
    verify_pe64_has_machine(path, expected_machine, expected_name)
}

/// Verify that `path` is a valid PE32+ executable with COFF `Machine == expected_machine`.
pub fn verify_pe64_has_machine(
    path: &Path,
    expected_machine: u16,
    expected_name: &str,
) -> Result<(), SelfUpdateError> {
    let mut file = open_regular_file_nofollow(path)?;
    let file_len = file
        .metadata()
        .map_err(|e| SelfUpdateError::io(format!("fstat PE '{}'", path.display()), e))?
        .len();
    verify_pe64_file_has_machine(&mut file, file_len, path, expected_machine, expected_name)
}

fn verify_pe64_file_has_machine(
    file: &mut File,
    file_len: u64,
    path: &Path,
    expected_machine: u16,
    expected_name: &str,
) -> Result<(), SelfUpdateError> {
    let found_machine = parse_pe64_machine(file, file_len, path)?;
    if found_machine == expected_machine {
        return Ok(());
    }
    Err(SelfUpdateError::ArchitectureMismatch {
        path: path.to_path_buf(),
        expected: expected_name.to_string(),
        found: pe_machine_name(found_machine),
    })
}

fn pe_machine_name(machine: u16) -> String {
    match machine {
        IMAGE_FILE_MACHINE_AMD64 => "x86_64 (AMD64)".to_string(),
        IMAGE_FILE_MACHINE_ARM64 => "arm64 (ARM64)".to_string(),
        0x014c => "x86 (I386)".to_string(),
        other => format!("0x{other:04x}"),
    }
}

/// Verify code signature for an application bundle or executable:
/// - On macOS: runs `/usr/bin/codesign --verify --strict --deep -- <bundle_path>`.
/// - On Windows: verifies Authenticode signature via bounded `powershell.exe -NoProfile -NonInteractive`
///   `Get-AuthenticodeSignature -LiteralPath $env:WARPIN_AUTHENTICODE_TARGET` checking `Status -eq 'Valid'`.
///   Accepts either a `.exe` file path or a Windows app directory (resolving its main `.exe`).
pub fn verify_codesign(bundle_or_exe_path: &Path) -> Result<(), SelfUpdateError> {
    #[cfg(target_os = "macos")]
    {
        let output = run_command_with_timeout(
            "/usr/bin/codesign",
            &[
                "--verify",
                "--strict",
                "--deep",
                "--verbose=2",
                "--",
                &bundle_or_exe_path.to_string_lossy(),
            ],
            Duration::from_secs(30),
        )?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("exited with status {}", output.status)
            };
            return Err(SelfUpdateError::CodesignFailed {
                path: bundle_or_exe_path.to_path_buf(),
                detail,
            });
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        validate_strict_path(bundle_or_exe_path, true)?;
        let meta = fs::symlink_metadata(bundle_or_exe_path).map_err(|e| {
            SelfUpdateError::io(format!("stat '{}'", bundle_or_exe_path.display()), e)
        })?;
        if is_symlink_or_reparse_point(&meta) {
            return Err(SelfUpdateError::SymlinkNotAllowed(
                bundle_or_exe_path.to_path_buf(),
            ));
        }

        let target_exe = if meta.is_dir() {
            inspect_windows_app_dir(bundle_or_exe_path, None, false)?.executable_path
        } else if meta.is_file() {
            bundle_or_exe_path.to_path_buf()
        } else {
            return Err(SelfUpdateError::InvalidPath {
                path: bundle_or_exe_path.to_path_buf(),
                reason: "Authenticode verification target must be a file or app directory"
                    .to_string(),
            });
        };

        verify_windows_authenticode_file(&target_exe)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = bundle_or_exe_path;
        Err(SelfUpdateError::UnsupportedPlatform(
            "code signature verification is only supported on macOS and Windows".to_string(),
        ))
    }
}

/// Platform-dispatched helper verifying the bundle's code signature:
/// - macOS verifies the entire `.app` bundle directory (`codesign --verify --strict --deep`)
/// - Windows verifies Authenticode on the exact resolved `.exe` file
pub(crate) fn verify_bundle_signature(
    bundle_path: &Path,
    executable_path: &Path,
) -> Result<(), SelfUpdateError> {
    #[cfg(windows)]
    {
        let _ = bundle_path;
        verify_codesign(executable_path)
    }
    #[cfg(not(windows))]
    {
        let _ = executable_path;
        verify_codesign(bundle_path)
    }
}

#[cfg(windows)]
fn resolve_windows_powershell_exe() -> String {
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let candidate = PathBuf::from(sysroot)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && !is_symlink_or_reparse_point(&meta)
            && meta.is_file()
        {
            return candidate.to_string_lossy().into_owned();
        }
    }
    "powershell.exe".to_string()
}

#[cfg(windows)]
fn verify_windows_authenticode_file(exe_path: &Path) -> Result<(), SelfUpdateError> {
    validate_strict_path(exe_path, true)?;
    let meta = fs::symlink_metadata(exe_path)
        .map_err(|e| SelfUpdateError::io(format!("stat '{}'", exe_path.display()), e))?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(exe_path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(SelfUpdateError::InvalidPath {
            path: exe_path.to_path_buf(),
            reason: "Authenticode target must be a regular file".to_string(),
        });
    }

    // Pass target file path strictly via environment variable + `-LiteralPath` to prevent any
    // PowerShell command injection or wildcard expansion.
    const PS_AUTH_SCRIPT: &str = "$ErrorActionPreference='Stop'; \
        $p=$env:WARPIN_AUTHENTICODE_TARGET; \
        if ([string]::IsNullOrWhiteSpace($p)) { Write-Error 'missing target path'; exit 2 }; \
        $sig=Get-AuthenticodeSignature -LiteralPath $p; \
        if ($null -eq $sig) { Write-Error 'null authenticode signature result'; exit 3 }; \
        Write-Output ('Status=' + $sig.Status + ';Message=' + $sig.StatusMessage); \
        if ($sig.Status -eq 'Valid') { exit 0 } else { exit 1 }";

    let ps_exe = resolve_windows_powershell_exe();
    let output = run_command_with_timeout_env(
        &ps_exe,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            PS_AUTH_SCRIPT,
        ],
        &[("WARPIN_AUTHENTICODE_TARGET", exe_path.as_os_str())],
        Duration::from_secs(30),
    )?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let status_valid = stdout
        .lines()
        .any(|line| line.trim().starts_with("Status=Valid;"));

    if !output.status.success() || !status_valid {
        let detail = if !stderr.is_empty() && !stdout.is_empty() {
            format!("{stdout} ({stderr})")
        } else if !stdout.is_empty() {
            stdout
        } else if !stderr.is_empty() {
            stderr
        } else {
            format!("powershell exited with status {}", output.status)
        };
        return Err(SelfUpdateError::CodesignFailed {
            path: exe_path.to_path_buf(),
            detail,
        });
    }
    Ok(())
}

/// Copy an application bundle cleanly into `dst` (using `ditto -X` + `xattr -c -r -s` on macOS,
/// or recursive nofollow/no-reparse copy on Windows/other platforms).
pub fn stage_copy_bundle(src: &Path, dst: &Path) -> Result<(), SelfUpdateError> {
    validate_strict_path(src, true)?;
    validate_strict_path(dst, false)?;

    if fs::symlink_metadata(dst).is_ok() {
        return Err(SelfUpdateError::InvalidPath {
            path: dst.to_path_buf(),
            reason: "staging destination already exists".to_string(),
        });
    }
    ensure_parent_dir_for_validated_child(dst)?;

    #[cfg(target_os = "macos")]
    {
        let output = Command::new("/usr/bin/ditto")
            .arg("-X")
            .arg(src)
            .arg(dst)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| SelfUpdateError::io("spawn /usr/bin/ditto", e))?;
        if !output.status.success() {
            let _ = fs::remove_dir_all(dst);
            return Err(SelfUpdateError::CommandFailed {
                command: "/usr/bin/ditto".to_string(),
                detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let xattr_out = Command::new("/usr/bin/xattr")
            .args(["-c", "-r", "-s"])
            .arg(dst)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| SelfUpdateError::io("spawn /usr/bin/xattr", e))?;
        if !xattr_out.status.success() {
            tracing::warn!(
                path = %dst.display(),
                stderr = %String::from_utf8_lossy(&xattr_out.stderr).trim(),
                "xattr -c -r -s returned non-zero; continuing to post-stage verification"
            );
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        if let Err(err) = copy_dir_recursive_nofollow(src, dst) {
            let _ = fs::remove_dir_all(dst);
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(any(not(target_os = "macos"), test))]
fn copy_dir_recursive_nofollow(src: &Path, dst: &Path) -> Result<(), SelfUpdateError> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| SelfUpdateError::io(format!("stat '{}'", src.display()), e))?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(SelfUpdateError::SymlinkNotAllowed(src.to_path_buf()));
    }
    if meta.is_dir() {
        fs::create_dir(dst)
            .map_err(|e| SelfUpdateError::io(format!("create dir '{}'", dst.display()), e))?;
        for entry in fs::read_dir(src)
            .map_err(|e| SelfUpdateError::io(format!("read dir '{}'", src.display()), e))?
        {
            let entry = entry
                .map_err(|e| SelfUpdateError::io(format!("iterate '{}'", src.display()), e))?;
            copy_dir_recursive_nofollow(&entry.path(), &dst.join(entry.file_name()))?;
        }
        Ok(())
    } else if meta.is_file() {
        let mut src_file = open_regular_file_nofollow(src)?;
        let mut dst_opts = OpenOptions::new();
        dst_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            dst_opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
            dst_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut dst_file = dst_opts.open(dst).map_err(|e| {
            SelfUpdateError::io(format!("create staged file '{}'", dst.display()), e)
        })?;
        std::io::copy(&mut src_file, &mut dst_file).map_err(|e| {
            SelfUpdateError::io(
                format!("copy '{}' -> '{}'", src.display(), dst.display()),
                e,
            )
        })?;
        drop(dst_file);
        fs::set_permissions(dst, meta.permissions()).map_err(|e| {
            SelfUpdateError::io(format!("set permissions '{}'", dst.display()), e)
        })?;
        Ok(())
    } else {
        Err(SelfUpdateError::InvalidPath {
            path: src.to_path_buf(),
            reason: "unsupported special file inside bundle".to_string(),
        })
    }
}

/// Atomically move an application bundle from `src` to `dst`, with safe same-filesystem
/// copy+rename fallback only if `rename` returns cross-device (`EXDEV` / `ERROR_NOT_SAME_DEVICE`).
pub fn atomic_move_bundle(src: &Path, dst: &Path) -> Result<(), SelfUpdateError> {
    validate_strict_path(src, true)?;
    validate_strict_path(dst, false)?;

    if fs::symlink_metadata(dst).is_ok() {
        return Err(SelfUpdateError::InvalidPath {
            path: dst.to_path_buf(),
            reason: "destination already exists".to_string(),
        });
    }

    ensure_parent_dir_for_validated_child(dst)?;
    let parent = dst.parent().ok_or_else(|| SelfUpdateError::InvalidPath {
        path: dst.to_path_buf(),
        reason: "destination has no parent directory".to_string(),
    })?;

    match rename_path_atomic(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if is_cross_device_error(&e) => {
            let sibling_tmp = parent.join(format!(
                ".warpin-move-{}-{}{}",
                std::process::id(),
                Uuid::new_v4(),
                BUNDLE_TEMP_SUFFIX
            ));
            if let Err(copy_err) = stage_copy_bundle(src, &sibling_tmp) {
                let _ = fs::remove_dir_all(&sibling_tmp);
                return Err(copy_err);
            }
            if let Err(ren_err) = rename_path_atomic(&sibling_tmp, dst) {
                let _ = fs::remove_dir_all(&sibling_tmp);
                return Err(SelfUpdateError::io(
                    format!(
                        "atomic rename '{}' -> '{}'",
                        sibling_tmp.display(),
                        dst.display()
                    ),
                    ren_err,
                ));
            }
            if let Err(rm_err) = fs::remove_dir_all(src) {
                tracing::warn!(
                    src = %src.display(),
                    error = %rm_err,
                    "cross-device move succeeded but failed to clean up source bundle"
                );
            }
            Ok(())
        }
        Err(e) => Err(SelfUpdateError::io(
            format!("move bundle '{}' -> '{}'", src.display(), dst.display()),
            e,
        )),
    }
}

fn is_cross_device_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EXDEV)
    }
    #[cfg(windows)]
    {
        err.raw_os_error()
            == Some(windows_sys::Win32::Foundation::ERROR_NOT_SAME_DEVICE as i32)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

/// Best-effort macOS LaunchServices registration (`lsregister -f`) with a short timeout.
pub fn best_effort_lsregister(bundle_path: &Path) {
    #[cfg(target_os = "macos")]
    {
        const LSREGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
        if !Path::new(LSREGISTER).is_file() {
            return;
        }
        match run_command_with_timeout(
            LSREGISTER,
            &["-f", &bundle_path.to_string_lossy()],
            Duration::from_secs(5),
        ) {
            Ok(out) if out.status.success() => {
                tracing::debug!(path = %bundle_path.display(), "lsregister -f refreshed bundle");
            }
            Ok(out) => {
                tracing::warn!(
                    path = %bundle_path.display(),
                    status = %out.status,
                    "lsregister -f returned non-zero (best-effort ignored)"
                );
            }
            Err(e) => {
                tracing::warn!(
                    path = %bundle_path.display(),
                    error = %e,
                    "lsregister -f failed (best-effort ignored)"
                );
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = bundle_path;
    }
}

fn drain_stream_bounded<R: Read>(mut reader: R, max_capture: usize) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured.len() < max_capture {
                    let remaining = max_capture - captured.len();
                    captured.extend_from_slice(&chunk[..n.min(remaining)]);
                }
            }
        }
    }
    captured
}

/// Run a child command with a strict wall-clock timeout while draining stdout & stderr
/// concurrently on bounded reader threads so large output (> 64 KiB pipe buffer) never deadlocks.
#[cfg(any(target_os = "macos", all(unix, test)))]
pub(crate) fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, SelfUpdateError> {
    run_command_with_timeout_env(program, args, &[], timeout)
}

/// Run a child command with extra environment variables and a strict wall-clock timeout while
/// draining stdout & stderr concurrently on bounded reader threads.
pub(crate) fn run_command_with_timeout_env(
    program: &str,
    args: &[&str],
    envs: &[(&str, &OsStr)],
    timeout: Duration,
) -> Result<std::process::Output, SelfUpdateError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| SelfUpdateError::io(format!("spawn {program}"), e))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || {
        stdout_pipe
            .map(|r| drain_stream_bounded(r, MAX_CAPTURED_STREAM_BYTES))
            .unwrap_or_default()
    });
    let stderr_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|r| drain_stream_bounded(r, MAX_CAPTURED_STREAM_BYTES))
            .unwrap_or_default()
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(SelfUpdateError::CommandFailed {
                        command: program.to_string(),
                        detail: format!("timed out after {}s", timeout.as_secs()),
                    });
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(SelfUpdateError::io(format!("poll {program}"), e));
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn test_workspace_tmp() -> tempfile::TempDir {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("target")
            .join("test-tmp");
        fs::create_dir_all(&base).unwrap();
        tempfile::Builder::new()
            .prefix("bundle-unit-")
            .tempdir_in(base)
            .unwrap()
    }

    fn make_fake_thin_macho_64(cputype: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&cputype.to_le_bytes());
        buf
    }

    #[test]
    fn macho_parser_accepts_thin_and_fat_and_rejects_mismatch() {
        let dir = test_workspace_tmp();

        let arm64_path = dir.path().join("bin_arm64");
        fs::write(&arm64_path, make_fake_thin_macho_64(CPU_TYPE_ARM64)).unwrap();
        assert!(verify_macho_has_cputype(&arm64_path, CPU_TYPE_ARM64, "arm64").is_ok());
        assert!(matches!(
            verify_macho_has_cputype(&arm64_path, CPU_TYPE_X86_64, "x86_64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));

        let fat_path = dir.path().join("bin_universal");
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat.extend_from_slice(&2u32.to_be_bytes());
        fat.extend_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
        fat.extend_from_slice(&3u32.to_be_bytes());
        fat.extend_from_slice(&64u32.to_be_bytes());
        fat.extend_from_slice(&64u32.to_be_bytes());
        fat.extend_from_slice(&12u32.to_be_bytes());
        fat.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&128u32.to_be_bytes());
        fat.extend_from_slice(&64u32.to_be_bytes());
        fat.extend_from_slice(&14u32.to_be_bytes());
        fat.resize(64, 0);
        fat.extend_from_slice(&make_fake_thin_macho_64(CPU_TYPE_X86_64));
        fat.extend_from_slice(&make_fake_thin_macho_64(CPU_TYPE_ARM64));
        fs::write(&fat_path, &fat).unwrap();

        assert!(verify_macho_has_cputype(&fat_path, CPU_TYPE_ARM64, "arm64").is_ok());
        assert!(verify_macho_has_cputype(&fat_path, CPU_TYPE_X86_64, "x86_64").is_ok());

        let script_path = dir.path().join("script.sh");
        let mut f = File::create(&script_path).unwrap();
        writeln!(f, "#!/bin/sh\necho hi").unwrap();
        assert!(matches!(
            verify_macho_has_cputype(&script_path, CPU_TYPE_ARM64, "arm64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));
    }

    #[test]
    #[cfg(unix)]
    fn run_command_with_timeout_drains_large_stdout_and_stderr_without_deadlock() {
        // Write 200 KiB to stdout AND 200 KiB to stderr (far exceeding macOS 64 KiB pipe buffer).
        let started = Instant::now();
        let output = run_command_with_timeout(
            "/bin/sh",
            &[
                "-c",
                "head -c 204800 /dev/zero | tr '\\0' 'A'; head -c 204800 /dev/zero | tr '\\0' 'B' >&2",
            ],
            Duration::from_secs(5),
        )
        .expect("large output command must not deadlock");
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 204_800);
        assert_eq!(output.stderr.len(), 204_800);
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[test]
    #[cfg(unix)]
    fn stage_copy_and_atomic_move_reject_containers_and_symlinks_and_create_nested_parent() {
        let dir = test_workspace_tmp();
        let src = dir.path().join("Src.app");
        fs::create_dir_all(src.join("Contents/MacOS")).unwrap();
        fs::write(src.join("Contents/Info.plist"), b"<plist/>").unwrap();

        // Exact container `/Applications` must still be rejected by both helpers.
        assert!(matches!(
            stage_copy_bundle(&src, Path::new("/Applications")),
            Err(SelfUpdateError::ProtectedPath(_))
        ));
        assert!(matches!(
            atomic_move_bundle(&src, Path::new("/Applications")),
            Err(SelfUpdateError::ProtectedPath(_))
        ));

        // Symlinked parent directory must be rejected by both helpers.
        let real_parent = dir.path().join("real-parent");
        fs::create_dir_all(&real_parent).unwrap();
        let link_parent = dir.path().join("link-parent");
        std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
        assert!(matches!(
            stage_copy_bundle(&src, &link_parent.join("Dst.app")),
            Err(SelfUpdateError::SymlinkNotAllowed(_))
        ));
        assert!(matches!(
            atomic_move_bundle(&src, &link_parent.join("Dst.app")),
            Err(SelfUpdateError::SymlinkNotAllowed(_))
        ));

        // Missing nested non-protected parent is created via ensure_parent_dir_for_validated_child.
        let staged = dir.path().join("nested-stage/sub/Staged.app");
        stage_copy_bundle(&src, &staged).unwrap();
        assert!(staged.join("Contents/Info.plist").is_file());

        let moved = dir.path().join("nested-dest/sub/Moved.app");
        atomic_move_bundle(&staged, &moved).unwrap();
        assert!(!staged.exists());
        assert!(moved.join("Contents/Info.plist").is_file());
    }

    fn make_fake_pe64(machine: u16, optional_magic: u16, characteristics: u16) -> Vec<u8> {
        let e_lfanew: usize = 0x80;
        let opt_size: u16 = 0x00f0;
        let mut buf = vec![0u8; e_lfanew + 24 + opt_size as usize];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
        buf[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        buf[e_lfanew + 4..e_lfanew + 6].copy_from_slice(&machine.to_le_bytes());
        buf[e_lfanew + 20..e_lfanew + 22].copy_from_slice(&opt_size.to_le_bytes());
        buf[e_lfanew + 22..e_lfanew + 24].copy_from_slice(&characteristics.to_le_bytes());
        buf[e_lfanew + 24..e_lfanew + 26].copy_from_slice(&optional_magic.to_le_bytes());
        buf
    }

    #[test]
    fn pe64_parser_validates_amd64_arm64_and_rejects_invalid_or_truncated() {
        let dir = test_workspace_tmp();

        // Valid PE32+ AMD64 executable
        let amd64_path = dir.path().join("app_amd64.exe");
        fs::write(
            &amd64_path,
            make_fake_pe64(IMAGE_FILE_MACHINE_AMD64, PE32_PLUS_OPTIONAL_HEADER_MAGIC, 0x0022),
        )
        .unwrap();
        assert!(verify_pe64_has_machine(&amd64_path, IMAGE_FILE_MACHINE_AMD64, "x86_64").is_ok());
        assert!(matches!(
            verify_pe64_has_machine(&amd64_path, IMAGE_FILE_MACHINE_ARM64, "arm64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));

        // Valid PE32+ ARM64 executable
        let arm64_path = dir.path().join("app_arm64.exe");
        fs::write(
            &arm64_path,
            make_fake_pe64(IMAGE_FILE_MACHINE_ARM64, PE32_PLUS_OPTIONAL_HEADER_MAGIC, 0x0022),
        )
        .unwrap();
        assert!(verify_pe64_has_machine(&arm64_path, IMAGE_FILE_MACHINE_ARM64, "arm64").is_ok());
        assert!(matches!(
            verify_pe64_has_machine(&arm64_path, IMAGE_FILE_MACHINE_AMD64, "x86_64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));

        // Reject 32-bit PE32 (optional header magic 0x010b)
        let pe32_path = dir.path().join("app_x86.exe");
        fs::write(&pe32_path, make_fake_pe64(0x014c, 0x010b, 0x0002)).unwrap();
        assert!(matches!(
            verify_pe64_has_machine(&pe32_path, IMAGE_FILE_MACHINE_AMD64, "x86_64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));

        // Reject PE32+ DLL (IMAGE_FILE_DLL characteristic set)
        let dll_path = dir.path().join("lib.dll");
        fs::write(
            &dll_path,
            make_fake_pe64(
                IMAGE_FILE_MACHINE_AMD64,
                PE32_PLUS_OPTIONAL_HEADER_MAGIC,
                IMAGE_FILE_DLL | 0x0022,
            ),
        )
        .unwrap();
        assert!(matches!(
            verify_pe64_has_machine(&dll_path, IMAGE_FILE_MACHINE_AMD64, "x86_64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));

        // Reject truncated file (< 64 bytes)
        let trunc_dos = dir.path().join("trunc_dos.exe");
        fs::write(&trunc_dos, b"MZ\x90\x00").unwrap();
        assert!(matches!(
            verify_pe64_has_machine(&trunc_dos, IMAGE_FILE_MACHINE_AMD64, "x86_64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));

        // Reject non-MZ magic
        let not_pe = dir.path().join("not_pe.exe");
        fs::write(&not_pe, vec![0x7f; 256]).unwrap();
        assert!(matches!(
            verify_pe64_has_machine(&not_pe, IMAGE_FILE_MACHINE_AMD64, "x86_64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));

        // Reject out-of-bounds e_lfanew
        let mut oob = vec![0u8; 128];
        oob[0..2].copy_from_slice(b"MZ");
        oob[60..64].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        let oob_path = dir.path().join("oob_lfanew.exe");
        fs::write(&oob_path, &oob).unwrap();
        assert!(matches!(
            verify_pe64_has_machine(&oob_path, IMAGE_FILE_MACHINE_AMD64, "x86_64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));

        // Reject corrupt PE\0\0 signature
        let mut bad_pe = make_fake_pe64(
            IMAGE_FILE_MACHINE_AMD64,
            PE32_PLUS_OPTIONAL_HEADER_MAGIC,
            0x0022,
        );
        bad_pe[0x80..0x84].copy_from_slice(b"NE\0\0");
        let bad_pe_path = dir.path().join("bad_sig.exe");
        fs::write(&bad_pe_path, &bad_pe).unwrap();
        assert!(matches!(
            verify_pe64_has_machine(&bad_pe_path, IMAGE_FILE_MACHINE_AMD64, "x86_64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));

        // Reject truncated optional header
        let mut trunc_opt = make_fake_pe64(
            IMAGE_FILE_MACHINE_AMD64,
            PE32_PLUS_OPTIONAL_HEADER_MAGIC,
            0x0022,
        );
        trunc_opt.truncate(0x80 + 28);
        let trunc_opt_path = dir.path().join("trunc_opt.exe");
        fs::write(&trunc_opt_path, &trunc_opt).unwrap();
        assert!(matches!(
            verify_pe64_has_machine(&trunc_opt_path, IMAGE_FILE_MACHINE_AMD64, "x86_64"),
            Err(SelfUpdateError::ArchitectureMismatch { .. })
        ));
    }

    #[test]
    fn windows_app_dir_inspection_resolves_exe_manifest_and_rejects_traversal_and_ambiguity() {
        let dir = test_workspace_tmp();
        let (host_machine, _) = expected_host_pe_machine().unwrap();
        let valid_pe = make_fake_pe64(host_machine, PE32_PLUS_OPTIONAL_HEADER_MAGIC, 0x0022);

        // 1. Standard `<AppDir>\<AppName>.exe` layout with helper `warpin-updater.exe` ignored
        let app_dir = dir.path().join("Astro Nexus Client");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(app_dir.join("Astro Nexus Client.exe"), &valid_pe).unwrap();
        fs::write(app_dir.join("warpin-updater.exe"), &valid_pe).unwrap();

        let info = inspect_windows_app_dir(&app_dir, None, true).unwrap();
        assert_eq!(info.bundle_stem, "Astro Nexus Client");
        assert_eq!(
            info.executable_rel_path,
            PathBuf::from("Astro Nexus Client.exe")
        );
        assert_eq!(info.executable_sha256.len(), 64);

        // 2. Explicit `warpin-app.json` configured executable + version
        let manifest_dir = dir.path().join("PortableApp");
        fs::create_dir_all(manifest_dir.join("bin")).unwrap();
        fs::write(manifest_dir.join("bin/Astro.exe"), &valid_pe).unwrap();
        fs::write(
            manifest_dir.join(WINDOWS_APP_MANIFEST_FILE),
            r#"{"executable":"bin/Astro.exe","version":"2.3.4","app_name":"Astro Nexus Client"}"#,
        )
        .unwrap();
        let m_info = inspect_windows_app_dir(&manifest_dir, None, true).unwrap();
        assert_eq!(m_info.version, "2.3.4");
        assert_eq!(m_info.bundle_stem, "Astro Nexus Client");
        assert_eq!(m_info.executable_rel_path, PathBuf::from("bin/Astro.exe"));

        // 3. Reject traversal in `warpin-app.json`
        let escape_dir = dir.path().join("EscapeApp");
        fs::create_dir_all(&escape_dir).unwrap();
        fs::write(
            escape_dir.join(WINDOWS_APP_MANIFEST_FILE),
            r#"{"executable":"..\\Astro Nexus Client\\Astro Nexus Client.exe"}"#,
        )
        .unwrap();
        assert!(matches!(
            inspect_windows_app_dir(&escape_dir, None, false),
            Err(SelfUpdateError::InvalidBundle { .. })
        ));

        // 4. Reject ambiguous multi-exe directory when no hint or manifest matches
        let ambig_dir = dir.path().join("Ambiguous");
        fs::create_dir_all(&ambig_dir).unwrap();
        fs::write(ambig_dir.join("one.exe"), &valid_pe).unwrap();
        fs::write(ambig_dir.join("two.exe"), &valid_pe).unwrap();
        assert!(matches!(
            inspect_windows_app_dir(&ambig_dir, None, false),
            Err(SelfUpdateError::InvalidBundle { .. })
        ));
        // But passing explicit preferred_app_name resolves deterministically
        let hinted = inspect_windows_app_dir(&ambig_dir, Some("two"), true).unwrap();
        assert_eq!(hinted.executable_rel_path, PathBuf::from("two.exe"));

        // 5. copy_dir_recursive_nofollow copies normal tree and rejects symlinks
        let copied = dir.path().join("CopiedApp");
        copy_dir_recursive_nofollow(&app_dir, &copied).unwrap();
        assert!(copied.join("Astro Nexus Client.exe").is_file());

        #[cfg(unix)]
        {
            let linked_dir = dir.path().join("WithSymlink");
            fs::create_dir_all(&linked_dir).unwrap();
            std::os::unix::fs::symlink(
                app_dir.join("Astro Nexus Client.exe"),
                linked_dir.join("Evil.exe"),
            )
            .unwrap();
            let dst_link = dir.path().join("CopiedWithSymlink");
            assert!(matches!(
                copy_dir_recursive_nofollow(&linked_dir, &dst_link),
                Err(SelfUpdateError::SymlinkNotAllowed(_))
            ));
        }
    }
}
