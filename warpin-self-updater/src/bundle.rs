use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::SelfUpdateError;
use crate::fs_utils::{
    MAX_PLIST_FILE_BYTES, ensure_parent_dir_for_validated_child, read_file_bounded_nofollow,
    validate_strict_path,
};

const MH_MAGIC_64: u32 = 0xfeed_facf;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const MAX_FAT_ARCH_COUNT: u32 = 64;

/// Maximum bytes retained per stream (stdout/stderr) by `run_command_with_timeout` while still draining full output.
const MAX_CAPTURED_STREAM_BYTES: usize = 256 * 1024;

/// Mach-O `CPU_TYPE_ARM64` (`CPU_ARCH_ABI64 | CPU_TYPE_ARM`).
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
/// Mach-O `CPU_TYPE_X86_64` (`CPU_ARCH_ABI64 | CPU_TYPE_X86`).
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;

/// Validated metadata extracted from a macOS `.app` bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBundleInfo {
    pub bundle_path: PathBuf,
    pub bundle_stem: String,
    pub executable_rel_path: PathBuf,
    pub executable_path: PathBuf,
    pub version: String,
    pub executable_sha256: String,
}

/// Inspect and strictly validate a `.app` bundle directory on disk.
/// Uses a single `O_NOFOLLOW` file descriptor for both Mach-O architecture verification
/// and SHA-256 digest computation to avoid intra-function TOCTOU races.
pub fn inspect_app_bundle(
    bundle_path: &Path,
    require_host_macho: bool,
) -> Result<AppBundleInfo, SelfUpdateError> {
    validate_strict_path(bundle_path, true)?;

    let bundle_meta = fs::symlink_metadata(bundle_path).map_err(|e| {
        SelfUpdateError::io(format!("stat bundle '{}'", bundle_path.display()), e)
    })?;
    if bundle_meta.file_type().is_symlink() {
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
        if meta.file_type().is_symlink() {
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

fn open_regular_file_nofollow(path: &Path) -> Result<File, SelfUpdateError> {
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
        SelfUpdateError::io(format!("open '{}'", path.display()), e)
    })?;

    let meta = file
        .metadata()
        .map_err(|e| SelfUpdateError::io(format!("fstat '{}'", path.display()), e))?;
    if !meta.is_file() {
        return Err(SelfUpdateError::InvalidPath {
            path: path.to_path_buf(),
            reason: "expected regular file".to_string(),
        });
    }
    Ok(file)
}

fn ensure_real_dir(path: &Path, bundle: &Path, label: &str) -> Result<(), SelfUpdateError> {
    let meta = fs::symlink_metadata(path).map_err(|e| SelfUpdateError::InvalidBundle {
        path: bundle.to_path_buf(),
        reason: format!("missing '{label}': {e}"),
    })?;
    if meta.file_type().is_symlink() {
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

fn ensure_real_file(path: &Path, bundle: &Path, label: &str) -> Result<(), SelfUpdateError> {
    let meta = fs::symlink_metadata(path).map_err(|e| SelfUpdateError::InvalidBundle {
        path: bundle.to_path_buf(),
        reason: format!("missing '{label}': {e}"),
    })?;
    if meta.file_type().is_symlink() {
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

/// Run `/usr/bin/codesign --verify --strict --deep -- <bundle_path>` on macOS.
pub fn verify_codesign(bundle_path: &Path) -> Result<(), SelfUpdateError> {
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
                &bundle_path.to_string_lossy(),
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
                path: bundle_path.to_path_buf(),
                detail,
            });
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = bundle_path;
        Err(SelfUpdateError::UnsupportedPlatform(
            "codesign verification is only supported on macOS".to_string(),
        ))
    }
}

/// Copy a `.app` bundle cleanly into `dst` (using `ditto -X` + `xattr -c -r -s` on macOS).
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
        copy_dir_recursive_nofollow(src, dst)
    }
}

#[cfg(not(target_os = "macos"))]
fn copy_dir_recursive_nofollow(src: &Path, dst: &Path) -> Result<(), SelfUpdateError> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| SelfUpdateError::io(format!("stat '{}'", src.display()), e))?;
    if meta.file_type().is_symlink() {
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
        fs::copy(src, dst).map_err(|e| {
            SelfUpdateError::io(
                format!("copy '{}' -> '{}'", src.display(), dst.display()),
                e,
            )
        })?;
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

/// Atomically move a `.app` bundle from `src` to `dst`, with safe same-filesystem
/// copy+rename fallback only if `rename` returns `EXDEV`.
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

    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if is_cross_device_error(&e) => {
            let sibling_tmp = parent.join(format!(
                ".warpin-move-{}-{}.app",
                std::process::id(),
                Uuid::new_v4()
            ));
            if let Err(copy_err) = stage_copy_bundle(src, &sibling_tmp) {
                let _ = fs::remove_dir_all(&sibling_tmp);
                return Err(copy_err);
            }
            if let Err(ren_err) = fs::rename(&sibling_tmp, dst) {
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
    #[cfg(not(unix))]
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
pub(crate) fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, SelfUpdateError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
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
}
