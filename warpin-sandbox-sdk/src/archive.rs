//! Safe, bounded, pure-Rust `.tar.gz` extractor and test archiver.
//!
//! Security guarantees:
//! - Anti-gzip-bomb cap on total decompressed stream bytes AND total extracted file bytes (default 512 MiB).
//! - Rejects `..`, `.`, empty segments, NUL bytes, backslashes, absolute paths, and drive prefixes.
//! - Rejects duplicate entry paths, hardlinks, device nodes, FIFOs, and overwriting files/dirs with symlinks.
//! - Full POSIX segment-by-segment symlink chain resolution rejecting any direct, chained, reverse-order,
//!   or cyclic symlink that escapes the extraction root (deferred until after validation so no escaping
//!   symlink is ever written to disk).
//! - Rejects writing files or creating directories through symlink ancestors (anti-symlink-pivot).
//! - Preserves Unix executable mode bits and strictly-contained macOS `.app` internal symlinks.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

use crate::error::SandboxSdkError;

/// Maximum number of archive entries allowed in a single bundle (prevents inode bombs).
pub const MAX_ARCHIVE_ENTRIES: usize = 65_536;
const MAX_PAX_HEADER_BYTES: usize = 1024 * 1024;
const MAX_GNU_LONG_PATH_BYTES: usize = 64 * 1024;
const MAX_SYMLINK_EXPANSIONS: usize = 40;

/// Summary of safely extracted archive contents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractedArchive {
    pub files: Vec<String>,
    pub symlinks: Vec<(String, String)>,
    pub total_written_bytes: u64,
    pub total_decompressed_bytes: u64,
}

/// Validates that `file_name` is a single plain filename with no path separators or traversal.
pub fn assert_safe_file_name(file_name: &str) -> Result<&str, SandboxSdkError> {
    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('\0')
        || file_name.contains('/')
        || file_name.contains('\\')
        || has_windows_drive_prefix(file_name)
    {
        return Err(SandboxSdkError::UnsafeArchive(format!(
            "invalid archive fileName (path traversal rejected): {file_name:?}"
        )));
    }
    Ok(file_name)
}

/// Validates and normalizes an archive entry path, rejecting traversal, absolute paths,
/// backslashes, NUL bytes, and Windows drive letters.
pub fn sanitize_archive_entry_path(raw_path: &str) -> Result<String, SandboxSdkError> {
    if raw_path.is_empty() || raw_path.contains('\0') || raw_path.contains('\\') {
        return Err(SandboxSdkError::UnsafeArchive(format!(
            "invalid archive entry path: {raw_path:?}"
        )));
    }

    let mut cleaned = raw_path;
    while let Some(stripped) = cleaned.strip_prefix("./") {
        cleaned = stripped;
    }
    while let Some(stripped) = cleaned.strip_suffix('/') {
        cleaned = stripped;
    }
    if cleaned.is_empty() || cleaned == "." {
        return Ok(String::new());
    }
    if cleaned.starts_with('/') || has_windows_drive_prefix(cleaned) {
        return Err(SandboxSdkError::UnsafeArchive(format!(
            "absolute archive entry path is forbidden: {raw_path:?}"
        )));
    }

    let mut parts = Vec::new();
    for part in cleaned.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(SandboxSdkError::UnsafeArchive(format!(
                "path traversal segment rejected in archive entry: {raw_path:?}"
            )));
        }
        parts.push(part);
    }

    Ok(parts.join("/"))
}

/// Resolves a single symlink target lexically relative to `link_rel_path`'s parent inside the
/// extraction root. Rejects absolute targets, Windows drive prefixes, backslashes, NUL bytes,
/// and any `..` that escapes above the extraction root.
pub fn resolve_contained_symlink_target(
    link_rel_path: &str,
    raw_target: &str,
) -> Result<String, SandboxSdkError> {
    validate_raw_symlink_target(link_rel_path, raw_target)?;

    let mut stack: Vec<&str> = match link_rel_path.rsplit_once('/') {
        Some((parent, _)) => parent.split('/').filter(|s| !s.is_empty()).collect(),
        None => Vec::new(),
    };

    for seg in raw_target.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return Err(SandboxSdkError::UnsafeArchive(format!(
                        "symlink '{link_rel_path}' -> '{raw_target}' escapes extraction root"
                    )));
                }
            }
            other => stack.push(other),
        }
    }

    Ok(stack.join("/"))
}

fn validate_raw_symlink_target(link_rel_path: &str, raw_target: &str) -> Result<(), SandboxSdkError> {
    if raw_target.is_empty() || raw_target.contains('\0') || raw_target.contains('\\') {
        return Err(SandboxSdkError::UnsafeArchive(format!(
            "invalid symlink target for '{link_rel_path}': {raw_target:?}"
        )));
    }
    if raw_target.starts_with('/') || has_windows_drive_prefix(raw_target) {
        return Err(SandboxSdkError::UnsafeArchive(format!(
            "absolute symlink target is forbidden for '{link_rel_path}': {raw_target:?}"
        )));
    }
    Ok(())
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

struct BoundedReader<R> {
    inner: R,
    limit: u64,
    read_total: u64,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            limit,
            read_total: 0,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.read_total);
        if remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n > 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "decompressed archive exceeded maximum allowed size of {} bytes",
                        self.limit
                    ),
                ));
            }
            return Ok(0);
        }
        let max_to_read = (buf.len() as u64).min(remaining) as usize;
        let n = self.inner.read(&mut buf[..max_to_read])?;
        self.read_total = self.read_total.saturating_add(n as u64);
        Ok(n)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeenKind {
    Directory,
    File,
    Symlink,
}

/// Safely extracts a `.tar.gz` byte slice into `dest_dir` with strict decompression-bomb,
/// path-traversal, duplicate-entry, and full segment-by-segment chained-symlink-escape guards.
pub fn extract_tar_gz_safe(
    archive_bytes: &[u8],
    dest_dir: &Path,
    max_decompressed_bytes: u64,
) -> Result<ExtractedArchive, SandboxSdkError> {
    fs::create_dir_all(dest_dir)?;

    let decoder = GzDecoder::new(Cursor::new(archive_bytes));
    let mut reader = BoundedReader::new(decoder, max_decompressed_bytes);

    let mut extracted = ExtractedArchive::default();
    let mut entry_count: usize = 0;
    let mut pax_global: HashMap<String, String> = HashMap::new();
    let mut pax_next: HashMap<String, String> = HashMap::new();
    let mut gnu_long_name: Option<String> = None;
    let mut gnu_long_link: Option<String> = None;
    let mut seen_paths: HashMap<String, SeenKind> = HashMap::new();
    let mut dir_prefixes: HashSet<String> = HashSet::new();
    // Maps symlink relative path -> RAW (uncollapsed) relative symlink target for exact POSIX expansion.
    let mut symlink_raw_targets: HashMap<String, String> = HashMap::new();
    let mut deferred_symlinks: Vec<(String, String)> = Vec::new();

    let mut header = [0u8; 512];
    loop {
        if !read_block_or_eof(&mut reader, &mut header)? {
            break;
        }

        if header.iter().all(|&b| b == 0) {
            break;
        }

        verify_tar_checksum(&header)?;

        let raw_name = read_tar_string(&header[0..100]);
        let mode = read_tar_number(&header[100..108])? as u32;
        #[cfg(not(unix))]
        let _ = mode;
        let header_size = read_tar_number(&header[124..136])?;
        let type_flag = header[156];
        let raw_linkname = read_tar_string(&header[157..257]);
        let prefix = read_tar_string(&header[345..500]);

        // Metadata headers (`x`, `g`, `L`, `K`) MUST always use their own `header_size`,
        // NEVER `pax_next["size"]` or `pax_global["size"]`.
        match type_flag {
            b'x' | b'g' => {
                if header_size as usize > MAX_PAX_HEADER_BYTES {
                    return Err(SandboxSdkError::UnsafeArchive(
                        "PAX extended header exceeds safety limit".to_string(),
                    ));
                }
                let pad_len = (512 - (header_size % 512)) % 512;
                let data = read_exact_vec(&mut reader, header_size as usize)?;
                skip_exact(&mut reader, pad_len)?;
                let text = String::from_utf8(data).map_err(|err| {
                    SandboxSdkError::UnsafeArchive(format!("invalid UTF-8 in PAX header: {err}"))
                })?;
                let parsed = parse_pax_headers(&text)?;
                if type_flag == b'x' {
                    pax_next.extend(parsed);
                } else {
                    pax_global.extend(parsed);
                }
                continue;
            }
            b'L' | b'K' => {
                if header_size as usize > MAX_GNU_LONG_PATH_BYTES {
                    return Err(SandboxSdkError::UnsafeArchive(
                        "GNU long path header exceeds safety limit".to_string(),
                    ));
                }
                let pad_len = (512 - (header_size % 512)) % 512;
                let data = read_exact_vec(&mut reader, header_size as usize)?;
                skip_exact(&mut reader, pad_len)?;
                let trimmed = data.split(|&b| b == 0).next().unwrap_or_default();
                let text = String::from_utf8(trimmed.to_vec()).map_err(|err| {
                    SandboxSdkError::UnsafeArchive(format!(
                        "invalid UTF-8 in GNU long path header: {err}"
                    ))
                })?;
                if type_flag == b'L' {
                    gnu_long_name = Some(text);
                } else {
                    gnu_long_link = Some(text);
                }
                continue;
            }
            _ => {}
        }

        let effective_size = pax_next
            .get("size")
            .or_else(|| pax_global.get("size"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(header_size);
        let pad_len = (512 - (effective_size % 512)) % 512;

        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(SandboxSdkError::UnsafeArchive(format!(
                "archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES})"
            )));
        }

        let combined_name = pax_next
            .remove("path")
            .or_else(|| gnu_long_name.take())
            .or_else(|| pax_global.get("path").cloned())
            .unwrap_or_else(|| {
                if prefix.is_empty() {
                    raw_name
                } else {
                    format!("{prefix}/{raw_name}")
                }
            });

        let combined_link = pax_next
            .remove("linkpath")
            .or_else(|| gnu_long_link.take())
            .or_else(|| pax_global.get("linkpath").cloned())
            .unwrap_or(raw_linkname);

        pax_next.clear();

        let safe_rel = sanitize_archive_entry_path(&combined_name)?;

        match type_flag {
            b'5' => {
                // Directory
                skip_exact(&mut reader, effective_size.saturating_add(pad_len))?;
                if safe_rel.is_empty() {
                    continue;
                }
                ensure_no_symlink_in_ancestors(&safe_rel, &symlink_raw_targets)?;
                if let Some(prev) = seen_paths.get(&safe_rel)
                    && *prev != SeenKind::Directory
                {
                    return Err(SandboxSdkError::UnsafeArchive(format!(
                        "directory entry collides with existing non-directory entry: {safe_rel}"
                    )));
                }
                seen_paths.insert(safe_rel.clone(), SeenKind::Directory);
                record_dir_prefixes(&safe_rel, true, &mut dir_prefixes);

                let target_path = ensure_real_ancestors_and_join(dest_dir, &safe_rel, true)?;
                fs::create_dir_all(&target_path)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let dir_mode = if mode > 0 { (mode & 0o777) | 0o700 } else { 0o755 };
                    fs::set_permissions(&target_path, fs::Permissions::from_mode(dir_mode))?;
                }
            }
            b'0' | 0 => {
                // Regular file
                if safe_rel.is_empty() {
                    return Err(SandboxSdkError::UnsafeArchive(
                        "regular file entry has empty path".to_string(),
                    ));
                }
                ensure_no_symlink_in_ancestors(&safe_rel, &symlink_raw_targets)?;
                if seen_paths.contains_key(&safe_rel) || dir_prefixes.contains(&safe_rel) {
                    return Err(SandboxSdkError::UnsafeArchive(format!(
                        "duplicate or colliding archive entry path rejected: {safe_rel}"
                    )));
                }
                let new_total = extracted
                    .total_written_bytes
                    .saturating_add(effective_size);
                if new_total > max_decompressed_bytes {
                    return Err(SandboxSdkError::UnsafeArchive(format!(
                        "extracted file payload exceeds limit of {max_decompressed_bytes} bytes"
                    )));
                }

                seen_paths.insert(safe_rel.clone(), SeenKind::File);
                record_dir_prefixes(&safe_rel, false, &mut dir_prefixes);

                let target_path = ensure_real_ancestors_and_join(dest_dir, &safe_rel, false)?;
                if fs::symlink_metadata(&target_path).is_ok() {
                    return Err(SandboxSdkError::UnsafeArchive(format!(
                        "refusing to overwrite existing path while extracting file: {safe_rel}"
                    )));
                }

                let mut file = File::create(&target_path)?;
                copy_exact(&mut reader, &mut file, effective_size)?;
                file.flush()?;
                skip_exact(&mut reader, pad_len)?;

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let file_mode = if mode > 0 { mode & 0o777 } else { 0o644 };
                    fs::set_permissions(&target_path, fs::Permissions::from_mode(file_mode))?;
                }

                extracted.total_written_bytes = new_total;
                extracted.files.push(safe_rel);
            }
            b'2' => {
                // Symlink — strictly validated (including full segment-by-segment chains)
                // before any symlink is materialized on disk.
                skip_exact(&mut reader, effective_size.saturating_add(pad_len))?;
                if safe_rel.is_empty() {
                    return Err(SandboxSdkError::UnsafeArchive(
                        "symlink entry has empty path".to_string(),
                    ));
                }
                ensure_no_symlink_in_ancestors(&safe_rel, &symlink_raw_targets)?;
                if seen_paths.contains_key(&safe_rel) || dir_prefixes.contains(&safe_rel) {
                    return Err(SandboxSdkError::UnsafeArchive(format!(
                        "refusing to create duplicate or colliding symlink entry: {safe_rel}"
                    )));
                }
                let _ = resolve_contained_symlink_target(&safe_rel, &combined_link)?;

                seen_paths.insert(safe_rel.clone(), SeenKind::Symlink);
                record_dir_prefixes(&safe_rel, false, &mut dir_prefixes);
                symlink_raw_targets.insert(safe_rel.clone(), combined_link.clone());
                deferred_symlinks.push((safe_rel, combined_link));
            }
            b'1' => {
                return Err(SandboxSdkError::UnsafeArchive(format!(
                    "hardlinks inside archive are forbidden: {combined_name}"
                )));
            }
            other => {
                return Err(SandboxSdkError::UnsafeArchive(format!(
                    "unsupported tar entry type '{other}' for '{combined_name}'"
                )));
            }
        }
    }

    // Drain any trailing zero blocks / gzip trailer to validate CRC32 and decompression cap.
    let mut drain_buf = [0u8; 4096];
    loop {
        let n = reader.read(&mut drain_buf).map_err(map_reader_err)?;
        if n == 0 {
            break;
        }
    }

    // Full POSIX segment-by-segment symlink chain & cycle validation BEFORE creating symlinks on disk.
    validate_symlink_chains(&symlink_raw_targets)?;

    for (safe_rel, raw_target) in deferred_symlinks {
        let target_path = ensure_real_ancestors_and_join(dest_dir, &safe_rel, false)?;
        if fs::symlink_metadata(&target_path).is_ok() {
            return Err(SandboxSdkError::UnsafeArchive(format!(
                "refusing to overwrite existing path with symlink: {safe_rel}"
            )));
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&raw_target, &target_path)?;
        }
        #[cfg(not(unix))]
        {
            let _ = &target_path;
        }
        extracted.symlinks.push((safe_rel, raw_target));
    }

    extracted.total_decompressed_bytes = reader.read_total;
    Ok(extracted)
}

fn ensure_no_symlink_in_ancestors(
    safe_rel: &str,
    symlink_raw_targets: &HashMap<String, String>,
) -> Result<(), SandboxSdkError> {
    let mut prefix = String::new();
    let segments: Vec<&str> = safe_rel.split('/').collect();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if symlink_raw_targets.contains_key(&prefix) {
            return Err(SandboxSdkError::UnsafeArchive(format!(
                "refusing to traverse symlink ancestor '{prefix}' while extracting '{safe_rel}'"
            )));
        }
    }
    Ok(())
}

fn record_dir_prefixes(safe_rel: &str, include_self: bool, dir_prefixes: &mut HashSet<String>) {
    let segments: Vec<&str> = safe_rel.split('/').collect();
    let count = if include_self {
        segments.len()
    } else {
        segments.len().saturating_sub(1)
    };
    let mut prefix = String::new();
    for seg in &segments[..count] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        dir_prefixes.insert(prefix.clone());
    }
}

/// Performs full POSIX segment-by-segment symlink resolution for every symlink in the archive.
/// Expands intermediate symlink prefixes (e.g. `a/b/sub -> ../..` followed by
/// `a/b/escape -> sub/../../etc/passwd`) and rejects any escape above root or symlink cycle.
fn validate_symlink_chains(
    symlink_raw_targets: &HashMap<String, String>,
) -> Result<(), SandboxSdkError> {
    for (link_rel, raw_target) in symlink_raw_targets {
        validate_raw_symlink_target(link_rel, raw_target)?;

        let mut resolved: Vec<String> = match link_rel.rsplit_once('/') {
            Some((parent, _)) => parent
                .split('/')
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
            None => Vec::new(),
        };

        let mut pending: VecDeque<String> = raw_target
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let mut expansions: usize = 0;
        while let Some(seg) = pending.pop_front() {
            match seg.as_str() {
                "" | "." => continue,
                ".." => {
                    if resolved.pop().is_none() {
                        return Err(SandboxSdkError::UnsafeArchive(format!(
                            "chained symlink '{link_rel}' -> '{raw_target}' escapes extraction root"
                        )));
                    }
                }
                other => {
                    resolved.push(other.to_owned());
                    let candidate = resolved.join("/");
                    if let Some(next_raw_target) = symlink_raw_targets.get(&candidate) {
                        expansions += 1;
                        if expansions > MAX_SYMLINK_EXPANSIONS {
                            return Err(SandboxSdkError::UnsafeArchive(format!(
                                "symlink cycle or chain depth exceeded while resolving '{link_rel}'"
                            )));
                        }
                        validate_raw_symlink_target(&candidate, next_raw_target)?;
                        // Replace the symlink segment with its target segments relative to its parent.
                        resolved.pop();
                        for target_seg in next_raw_target.split('/').rev() {
                            if !target_seg.is_empty() {
                                pending.push_front(target_seg.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Ensures every ancestor component under `dest_dir` is a real directory (NEVER a symlink),
/// preventing symlink-pivot escapes during extraction.
fn ensure_real_ancestors_and_join(
    dest_dir: &Path,
    safe_rel: &str,
    is_dir: bool,
) -> Result<PathBuf, SandboxSdkError> {
    let mut cur = dest_dir.to_path_buf();
    let segments: Vec<&str> = safe_rel.split('/').collect();
    let ancestor_count = if is_dir {
        segments.len()
    } else {
        segments.len().saturating_sub(1)
    };

    for seg in &segments[..ancestor_count] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SandboxSdkError::UnsafeArchive(format!(
                        "refusing to traverse symlink ancestor while extracting '{safe_rel}'"
                    )));
                }
                if !meta.is_dir() {
                    return Err(SandboxSdkError::UnsafeArchive(format!(
                        "non-directory ancestor collision while extracting '{safe_rel}'"
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(err) => return Err(SandboxSdkError::Io(err)),
        }
    }

    if !is_dir
        && let Some(file_name) = segments.last()
    {
        cur.push(file_name);
    }
    Ok(cur)
}

/// Verifies `candidate` stays strictly within `root` after canonicalization (used for post-install
/// executable checks and cached receipt verification).
pub fn assert_path_within_root(root: &Path, rel_path: &str) -> Result<PathBuf, SandboxSdkError> {
    let safe_rel = sanitize_archive_entry_path(rel_path)?;
    if safe_rel.is_empty() {
        return Err(SandboxSdkError::UnsafeArchive(
            "relative path must not be empty".to_string(),
        ));
    }
    let joined = root.join(&safe_rel);
    for comp in Path::new(&safe_rel).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(SandboxSdkError::UnsafeArchive(format!(
                "non-normal path component in '{rel_path}'"
            )));
        }
    }
    let canonical_root = fs::canonicalize(root)?;
    let canonical_target = fs::canonicalize(&joined)?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(SandboxSdkError::UnsafeArchive(format!(
            "resolved path '{rel_path}' escapes root directory"
        )));
    }
    Ok(joined)
}

fn map_reader_err(err: io::Error) -> SandboxSdkError {
    if err.kind() == io::ErrorKind::InvalidData {
        SandboxSdkError::UnsafeArchive(err.to_string())
    } else {
        SandboxSdkError::Io(err)
    }
}

fn read_block_or_eof<R: Read>(reader: &mut R, buf: &mut [u8; 512]) -> Result<bool, SandboxSdkError> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..]).map_err(map_reader_err)?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(SandboxSdkError::UnsafeArchive(
                "truncated tar header block".to_string(),
            ));
        }
        filled += n;
    }
    Ok(true)
}

fn read_exact_vec<R: Read>(reader: &mut R, len: usize) -> Result<Vec<u8>, SandboxSdkError> {
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        let n = reader.read(&mut buf[filled..]).map_err(map_reader_err)?;
        if n == 0 {
            return Err(SandboxSdkError::UnsafeArchive(
                "unexpected EOF inside tar entry payload".to_string(),
            ));
        }
        filled += n;
    }
    Ok(buf)
}

fn copy_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
) -> Result<(), SandboxSdkError> {
    let mut buf = [0u8; 16 * 1024];
    while remaining > 0 {
        let to_read = (buf.len() as u64).min(remaining) as usize;
        let n = reader.read(&mut buf[..to_read]).map_err(map_reader_err)?;
        if n == 0 {
            return Err(SandboxSdkError::UnsafeArchive(
                "unexpected EOF while extracting tar file".to_string(),
            ));
        }
        writer.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

fn skip_exact<R: Read>(reader: &mut R, mut remaining: u64) -> Result<(), SandboxSdkError> {
    let mut buf = [0u8; 4096];
    while remaining > 0 {
        let to_read = (buf.len() as u64).min(remaining) as usize;
        let n = reader.read(&mut buf[..to_read]).map_err(map_reader_err)?;
        if n == 0 {
            return Err(SandboxSdkError::UnsafeArchive(
                "unexpected EOF while skipping tar padding".to_string(),
            ));
        }
        remaining -= n as u64;
    }
    Ok(())
}

fn verify_tar_checksum(header: &[u8; 512]) -> Result<(), SandboxSdkError> {
    let expected = read_tar_number(&header[148..156])?;
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (idx, &byte) in header.iter().enumerate() {
        let b = if (148..156).contains(&idx) { b' ' } else { byte };
        unsigned_sum += b as u64;
        signed_sum += (b as i8) as i64;
    }
    if expected == unsigned_sum || (signed_sum >= 0 && expected == signed_sum as u64) {
        Ok(())
    } else {
        Err(SandboxSdkError::UnsafeArchive(format!(
            "corrupt tar header checksum (expected {expected}, computed {unsigned_sum})"
        )))
    }
}

fn read_tar_string(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn read_tar_number(slice: &[u8]) -> Result<u64, SandboxSdkError> {
    if slice.is_empty() {
        return Ok(0);
    }
    // Support GNU base-256 (high bit set) for large files.
    if slice[0] & 0x80 != 0 {
        let mut val: u64 = 0;
        for &b in &slice[1..] {
            val = val
                .checked_shl(8)
                .ok_or_else(|| {
                    SandboxSdkError::UnsafeArchive("base-256 tar field overflow".to_string())
                })?
                | (b as u64);
        }
        return Ok(val);
    }
    let s = read_tar_string(slice);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|err| {
        SandboxSdkError::UnsafeArchive(format!(
            "malformed octal tar header value '{trimmed}': {err}"
        ))
    })
}

fn parse_pax_headers(content: &str) -> Result<HashMap<String, String>, SandboxSdkError> {
    let mut records = HashMap::new();
    let bytes = content.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        let Some(rel_space) = bytes[cursor..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = std::str::from_utf8(&bytes[cursor..cursor + rel_space]).map_err(|_| {
            SandboxSdkError::UnsafeArchive("malformed PAX record length".to_string())
        })?;
        let record_len: usize = len_str.parse().map_err(|_| {
            SandboxSdkError::UnsafeArchive(format!("malformed PAX record length '{len_str}'"))
        })?;
        if record_len == 0 || cursor + record_len > bytes.len() {
            return Err(SandboxSdkError::UnsafeArchive(
                "truncated PAX header record".to_string(),
            ));
        }
        let body = &bytes[cursor + rel_space + 1..cursor + record_len];
        let body_str = std::str::from_utf8(body)
            .map_err(|_| SandboxSdkError::UnsafeArchive("non-UTF-8 PAX record".to_string()))?
            .trim_end_matches('\n');
        if let Some((k, v)) = body_str.split_once('=') {
            records.insert(k.to_string(), v.to_string());
        }
        cursor += record_len;
    }
    Ok(records)
}

/// Entry descriptor for [`create_tar_gz`] (useful for deterministic test fixtures and packaging).
#[derive(Clone, Debug)]
pub enum TarInputEntry {
    File {
        path: String,
        content: Vec<u8>,
        mode: u32,
    },
    Directory {
        path: String,
        mode: u32,
    },
    Symlink {
        path: String,
        target: String,
    },
    Hardlink {
        path: String,
        target: String,
    },
}

/// Pure-Rust USTAR+PAX `.tar.gz` packager for deterministic test suites and tooling.
pub fn create_tar_gz(entries: &[TarInputEntry]) -> Result<Vec<u8>, SandboxSdkError> {
    let mut tar_bytes = Vec::new();
    for entry in entries {
        match entry {
            TarInputEntry::File {
                path,
                content,
                mode,
            } => {
                write_pax_if_needed(&mut tar_bytes, Some(path.as_str()), None);
                write_ustar_header(&mut tar_bytes, path, *mode, content.len() as u64, b'0', "");
                tar_bytes.extend_from_slice(content);
                let rem = content.len() % 512;
                if rem != 0 {
                    tar_bytes.resize(tar_bytes.len() + (512 - rem), 0);
                }
            }
            TarInputEntry::Directory { path, mode } => {
                write_pax_if_needed(&mut tar_bytes, Some(path.as_str()), None);
                write_ustar_header(&mut tar_bytes, path, *mode, 0, b'5', "");
            }
            TarInputEntry::Symlink { path, target } => {
                write_pax_if_needed(&mut tar_bytes, Some(path.as_str()), Some(target.as_str()));
                write_ustar_header(&mut tar_bytes, path, 0o777, 0, b'2', target);
            }
            TarInputEntry::Hardlink { path, target } => {
                write_pax_if_needed(&mut tar_bytes, Some(path.as_str()), Some(target.as_str()));
                write_ustar_header(&mut tar_bytes, path, 0o644, 0, b'1', target);
            }
        }
    }
    // End-of-archive marker: two 512-byte zero blocks.
    tar_bytes.resize(tar_bytes.len() + 1024, 0);

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_bytes)?;
    Ok(encoder.finish()?)
}

fn write_pax_if_needed(out: &mut Vec<u8>, path: Option<&str>, linkpath: Option<&str>) {
    let mut pax_body = String::new();
    if let Some(p) = path
        && p.len() > 100
    {
        pax_body.push_str(&format_pax_record("path", p));
    }
    if let Some(lp) = linkpath
        && lp.len() > 100
    {
        pax_body.push_str(&format_pax_record("linkpath", lp));
    }
    if pax_body.is_empty() {
        return;
    }
    let bytes = pax_body.as_bytes();
    write_ustar_header(out, "PaxHeader/entry", 0o644, bytes.len() as u64, b'x', "");
    out.extend_from_slice(bytes);
    let rem = bytes.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

fn format_pax_record(key: &str, value: &str) -> String {
    let suffix = format!(" {key}={value}\n");
    let mut total = suffix.len() + 1;
    loop {
        let len_str = total.to_string();
        if len_str.len() + suffix.len() == total {
            return format!("{len_str}{suffix}");
        }
        total = len_str.len() + suffix.len();
    }
}

fn write_ustar_header(
    out: &mut Vec<u8>,
    name: &str,
    mode: u32,
    size: u64,
    type_flag: u8,
    linkname: &str,
) {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len().min(100);
    header[..name_len].copy_from_slice(&name_bytes[..name_len]);

    write_octal(&mut header[100..108], mode as u64);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], size);
    write_octal(&mut header[136..148], 0);
    header[148..156].copy_from_slice(b"        ");
    header[156] = type_flag;

    let link_bytes = linkname.as_bytes();
    let link_len = link_bytes.len().min(100);
    header[157..157 + link_len].copy_from_slice(&link_bytes[..link_len]);

    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u64 = header.iter().map(|&b| b as u64).sum();
    let cksum_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_str.as_bytes());
    out.extend_from_slice(&header);
}

fn write_octal(dest: &mut [u8], val: u64) {
    let width = dest.len() - 1;
    let formatted = format!("{val:0width$o}");
    let bytes = formatted.as_bytes();
    let copy_len = bytes.len().min(width);
    dest[..copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    dest[width] = 0;
}
