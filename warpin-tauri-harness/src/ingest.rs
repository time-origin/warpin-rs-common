//! Native desktop file drop classification, workspace file search, and bounded
//! upload reads (both zero-Base64 binary IPC and backward-compatible Base64 JSON).

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::allowlist::{DroppedFileAllowlist, StagedMediaDescriptor};
use crate::config::{DEFAULT_OVERSIZED_THRESHOLD_BYTES, HARD_MAX_DIRECT_READ_BYTES};
use crate::error::{
    ERR_FILE_NOT_FOUND, ERR_FILE_OPEN_FAILED, ERR_FILE_READ_FAILED, ERR_FILE_TOO_LARGE,
    ERR_FILE_UNREADABLE, ERR_INVALID_PATH, ERR_NOT_A_REGULAR_FILE, ERR_PATH_TRAVERSAL_REJECTED,
    ERR_UPLOAD_PATH_NOT_AUTHORIZED, HarnessIpcError, classify_file_io_error,
    is_permission_denied_io_error,
};

const DEFAULT_SEARCH_LIMIT: usize = 30;
const MAX_SEARCH_LIMIT: usize = 200;
const MAX_SEARCH_VISITED_ENTRIES: usize = 20_000;
const MAX_SEARCH_DEPTH: usize = 16;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".worktrees",
    "dist",
    "dist-mainline",
    ".venv",
    "__pycache__",
    ".next",
    ".cache",
    "build",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DroppedPathKind {
    WorkspaceLocal,
    ExternalUploadable,
    ExternalOversized,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DroppedPathClassification {
    pub kind: DroppedPathKind,
    pub original_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub file_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceFileEntry {
    pub rel_path: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_dir: Option<bool>,
}

/// Backward-compatible Base64 upload payload returned by `read_local_file_for_upload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalFileUploadPayload {
    pub file_name: String,
    pub media_type: String,
    pub size_bytes: u64,
    pub content_base64: String,
}

/// Raw binary read result used by `read_authorized_file_bytes` (zero Base64 overhead).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedFileBytes {
    pub file_name: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

/// Event payload emitted on `warpin-harness://drag-payload` by native OS drag hooks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeDragPayloadEvent {
    PromisedFiles { paths: Vec<String> },
    StagedMedia { items: Vec<StagedMediaDescriptor> },
}

pub(crate) fn has_parent_dir_component(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

pub(crate) fn extract_file_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

/// Infers a standard MIME type from a file's extension.
pub fn infer_mime_from_path(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "md" | "markdown" => "text/markdown",
        "txt" | "log" => "text/plain",
        "csv" => "text/csv",
        "tsv" => "text/tab-separated-values",
        "json" => "application/json",
        "jsonl" | "ndjson" => "application/x-ndjson",
        "yaml" | "yml" => "application/yaml",
        "toml" => "application/toml",
        "xml" => "application/xml",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" | "cjs" => "text/javascript",
        "ts" | "tsx" => "text/typescript",
        "py" => "text/x-python",
        "rs" => "text/x-rust",
        "sh" => "text/x-shellscript",
        "sql" => "text/x-sql",
        "pdf" => "application/pdf",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "doc" => "application/msword",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "ppt" => "application/vnd.ms-powerpoint",
        "odt" => "application/vnd.oasis.opendocument.text",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "xls" => "application/vnd.ms-excel",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "tif" | "tiff" => "image/tiff",
        "heic" => "image/heic",
        "heif" => "image/heif",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "ogg" => "audio/ogg",
        "opus" => "audio/opus",
        "flac" => "audio/flac",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "tgz" => "application/gzip",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn format_safe_relative_path(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(seg) => {
                let s = seg.to_str()?;
                if s.is_empty() || s.contains('\0') {
                    return None;
                }
                parts.push(s);
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn path_lies_under_workspace_lexically(
    raw_path: &Path,
    raw_workspace_root: &Path,
    canonical_workspace_root: &Path,
) -> bool {
    if raw_path.starts_with(raw_workspace_root) || raw_path.starts_with(canonical_workspace_root) {
        return true;
    }
    if let Some(parent) = raw_path.parent()
        && let Ok(canonical_parent) = fs::canonicalize(parent)
        && canonical_parent.starts_with(canonical_workspace_root)
    {
        return true;
    }
    false
}

fn rejected(
    original_path: &str,
    file_name: String,
    reason: impl Into<String>,
) -> DroppedPathClassification {
    DroppedPathClassification {
        kind: DroppedPathKind::Rejected,
        original_path: original_path.to_string(),
        rel_path: None,
        file_name,
        size_bytes: None,
        media_type: None,
        reason: Some(reason.into()),
    }
}

/// Classifies dropped OS paths relative to an optional bound workspace root.
/// External files are NEVER copied into any user workspace directory.
pub fn classify_dropped_paths_inner(
    paths: &[String],
    workspace_root: Option<&str>,
    oversized_threshold_bytes: u64,
) -> Vec<DroppedPathClassification> {
    let threshold = if oversized_threshold_bytes == 0 {
        DEFAULT_OVERSIZED_THRESHOLD_BYTES
    } else {
        oversized_threshold_bytes
    };

    let bound_workspace = workspace_root
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .and_then(|raw| {
            let raw_path = PathBuf::from(raw);
            if has_parent_dir_component(&raw_path) {
                return None;
            }
            let canonical = fs::canonicalize(&raw_path).ok()?;
            if canonical.is_dir() {
                Some((raw_path, canonical))
            } else {
                None
            }
        });

    paths
        .iter()
        .map(|raw_str| classify_single_dropped_path(raw_str, bound_workspace.as_ref(), threshold))
        .collect()
}

fn classify_single_dropped_path(
    raw_str: &str,
    bound_workspace: Option<&(PathBuf, PathBuf)>,
    oversized_threshold_bytes: u64,
) -> DroppedPathClassification {
    let trimmed = raw_str.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return rejected(raw_str, String::new(), "Empty or invalid path rejected.");
    }

    let raw_path = Path::new(trimmed);
    let file_name = extract_file_name(raw_path);

    if has_parent_dir_component(raw_path) {
        return rejected(
            raw_str,
            file_name,
            "Path traversal segments ('..') are not allowed.",
        );
    }

    let sym_meta = match fs::symlink_metadata(raw_path) {
        Ok(meta) => meta,
        Err(_) => {
            return rejected(
                raw_str,
                file_name,
                "Dropped path does not exist or is unreadable.",
            );
        }
    };

    let is_symlink = sym_meta.file_type().is_symlink();
    let canonical_target = match fs::canonicalize(raw_path) {
        Ok(path) => path,
        Err(_) => {
            return rejected(
                raw_str,
                file_name,
                if is_symlink {
                    "Broken symbolic link rejected."
                } else {
                    "Unable to resolve canonical path."
                },
            );
        }
    };

    let target_meta = match fs::metadata(&canonical_target) {
        Ok(meta) => meta,
        Err(_) => return rejected(raw_str, file_name, "Unable to inspect file metadata."),
    };

    if target_meta.is_dir() {
        return rejected(
            raw_str,
            file_name,
            "Directories cannot be attached directly.",
        );
    }
    if !target_meta.is_file() {
        return rejected(raw_str, file_name, "Only regular files can be attached.");
    }

    let size_bytes = target_meta.len();
    let media_type = infer_mime_from_path(&canonical_target);

    if let Some((raw_root, canonical_root)) = bound_workspace {
        let lexically_inside =
            path_lies_under_workspace_lexically(raw_path, raw_root, canonical_root);
        let canonically_inside = canonical_target.starts_with(canonical_root);

        if lexically_inside && !canonically_inside {
            return rejected(
                raw_str,
                file_name,
                "Symbolic link inside workspace points outside the bound workspace root.",
            );
        }

        if canonically_inside {
            let Some(rel) = canonical_target
                .strip_prefix(canonical_root)
                .ok()
                .and_then(format_safe_relative_path)
            else {
                return rejected(
                    raw_str,
                    file_name,
                    "Unable to derive safe relative workspace path.",
                );
            };
            return DroppedPathClassification {
                kind: DroppedPathKind::WorkspaceLocal,
                original_path: raw_str.to_string(),
                rel_path: Some(rel),
                file_name,
                size_bytes: Some(size_bytes),
                media_type: Some(media_type),
                reason: None,
            };
        }
    }

    if size_bytes > oversized_threshold_bytes {
        let limit_label = if oversized_threshold_bytes.is_multiple_of(1024 * 1024) {
            format!("{} MiB", oversized_threshold_bytes / (1024 * 1024))
        } else {
            format!("{oversized_threshold_bytes} bytes")
        };
        return DroppedPathClassification {
            kind: DroppedPathKind::ExternalOversized,
            original_path: raw_str.to_string(),
            rel_path: None,
            file_name,
            size_bytes: Some(size_bytes),
            media_type: Some(media_type),
            reason: Some(format!(
                "File exceeds the {limit_label} external attachment limit; move it into the bound workspace or inspect it locally via ADE."
            )),
        };
    }

    DroppedPathClassification {
        kind: DroppedPathKind::ExternalUploadable,
        original_path: raw_str.to_string(),
        rel_path: None,
        file_name,
        size_bytes: Some(size_bytes),
        media_type: Some(media_type),
        reason: None,
    }
}

/// Classifies dropped paths AND evicts allowlist entries, snapshots, and tracked promise
/// temp files for all paths classified as `WorkspaceLocal`, `ExternalOversized`, or `Rejected`.
///
/// Security invariant: NEVER grants new allowlist entries from IPC arguments.
pub fn classify_and_prune_allowlist(
    allowlist: &DroppedFileAllowlist,
    paths: &[String],
    workspace_root: Option<&str>,
    oversized_threshold_bytes: u64,
) -> Vec<DroppedPathClassification> {
    let results = classify_dropped_paths_inner(paths, workspace_root, oversized_threshold_bytes);
    let disallowed_paths: Vec<&str> = results
        .iter()
        .filter(|item| item.kind != DroppedPathKind::ExternalUploadable)
        .map(|item| item.original_path.as_str())
        .collect();
    allowlist.evict_paths(disallowed_paths);
    results
}

/// Searches regular files under `workspace_root` while skipping ignored directories and
/// rejecting symlink escapes outside the canonical workspace root.
pub fn search_workspace_files_inner(
    workspace_root: &str,
    query: &str,
    limit: Option<usize>,
) -> Result<Vec<WorkspaceFileEntry>, String> {
    let trimmed_root = workspace_root.trim();
    if trimmed_root.is_empty() || trimmed_root.contains('\0') {
        return Err("workspace_root must not be empty".to_string());
    }
    let root_path = Path::new(trimmed_root);
    if has_parent_dir_component(root_path) {
        return Err("workspace_root must not contain '..' segments".to_string());
    }
    let canonical_root =
        fs::canonicalize(root_path).map_err(|_| "workspace_root does not exist".to_string())?;
    if !canonical_root.is_dir() {
        return Err("workspace_root must be a directory".to_string());
    }

    let effective_limit = limit
        .unwrap_or(DEFAULT_SEARCH_LIMIT)
        .clamp(1, MAX_SEARCH_LIMIT);
    let needle = query.trim().to_ascii_lowercase();

    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    queue.push_back((canonical_root.clone(), 0));
    visited_dirs.insert(canonical_root.clone());

    let mut matches: Vec<(u8, usize, WorkspaceFileEntry)> = Vec::new();
    let mut visited_entries: usize = 0;

    while let Some((dir, depth)) = queue.pop_front() {
        if visited_entries >= MAX_SEARCH_VISITED_ENTRIES {
            break;
        }
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };

        for entry_res in read_dir {
            if visited_entries >= MAX_SEARCH_VISITED_ENTRIES {
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            visited_entries += 1;

            let name = entry.file_name().to_string_lossy().into_owned();
            if name.is_empty() || name == ".DS_Store" {
                continue;
            }

            let entry_path = entry.path();
            let Ok(sym_meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };

            // Never follow symlinked directories to avoid cycles and root escapes.
            if sym_meta.file_type().is_symlink() {
                let Ok(canonical_target) = fs::canonicalize(&entry_path) else {
                    continue;
                };
                if !canonical_target.starts_with(&canonical_root) {
                    continue;
                }
                let Ok(target_meta) = fs::metadata(&canonical_target) else {
                    continue;
                };
                if !target_meta.is_file() {
                    continue;
                }
                let Some(rel_path) = entry_path
                    .strip_prefix(&canonical_root)
                    .ok()
                    .and_then(format_safe_relative_path)
                else {
                    continue;
                };
                maybe_collect_match(
                    &needle,
                    rel_path,
                    name,
                    target_meta.len(),
                    &canonical_target,
                    &mut matches,
                );
                continue;
            }

            if sym_meta.is_dir() {
                if IGNORED_DIRS.iter().any(|ignored| *ignored == name) {
                    continue;
                }
                if depth < MAX_SEARCH_DEPTH && visited_dirs.insert(entry_path.clone()) {
                    queue.push_back((entry_path, depth + 1));
                }
                continue;
            }

            if sym_meta.is_file() {
                let Some(rel_path) = entry_path
                    .strip_prefix(&canonical_root)
                    .ok()
                    .and_then(format_safe_relative_path)
                else {
                    continue;
                };
                maybe_collect_match(
                    &needle,
                    rel_path,
                    name,
                    sym_meta.len(),
                    &entry_path,
                    &mut matches,
                );
            }
        }
    }

    matches.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.rel_path.cmp(&b.2.rel_path))
    });
    matches.truncate(effective_limit);
    Ok(matches.into_iter().map(|(_, _, entry)| entry).collect())
}

fn maybe_collect_match(
    needle: &str,
    rel_path: String,
    name: String,
    size_bytes: u64,
    file_path: &Path,
    out: &mut Vec<(u8, usize, WorkspaceFileEntry)>,
) {
    let rank = if needle.is_empty() {
        3
    } else {
        let lower_name = name.to_ascii_lowercase();
        let lower_rel = rel_path.to_ascii_lowercase();
        if lower_name == needle {
            0
        } else if lower_name.starts_with(needle) {
            1
        } else if lower_name.contains(needle) {
            2
        } else if lower_rel.contains(needle) {
            3
        } else {
            return;
        }
    };

    let rel_len = rel_path.len();
    out.push((
        rank,
        rel_len,
        WorkspaceFileEntry {
            rel_path,
            name,
            size_bytes: Some(size_bytes),
            media_type: Some(infer_mime_from_path(file_path)),
            is_dir: Some(false),
        },
    ));
}

pub(crate) fn read_canonical_file_bytes(
    canonical: &Path,
    display_name: String,
    effective_max: u64,
) -> Result<AuthorizedFileBytes, HarnessIpcError> {
    // Open first and inspect via fstat (`file.metadata()`) to close the stat->open TOCTOU gap.
    let file = File::open(canonical)
        .map_err(|err| classify_file_io_error(ERR_FILE_OPEN_FAILED, canonical, &err))?;
    let meta = file.metadata().map_err(|err| {
        if is_permission_denied_io_error(&err) || err.kind() == std::io::ErrorKind::NotFound {
            classify_file_io_error(ERR_FILE_UNREADABLE, canonical, &err)
        } else {
            HarnessIpcError::new(ERR_FILE_UNREADABLE, "failed to inspect file metadata")
        }
    })?;
    if !meta.is_file() {
        return Err(HarnessIpcError::new(
            ERR_NOT_A_REGULAR_FILE,
            "only regular files can be uploaded",
        ));
    }
    if meta.len() > effective_max {
        return Err(HarnessIpcError::new(
            ERR_FILE_TOO_LARGE,
            format!(
                "file size ({} bytes) exceeds allowed limit ({effective_max} bytes)",
                meta.len()
            ),
        ));
    }

    let mut buffer =
        Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(1024 * 1024));
    file.take(effective_max.saturating_add(1))
        .read_to_end(&mut buffer)
        .map_err(|err| classify_file_io_error(ERR_FILE_READ_FAILED, canonical, &err))?;

    if (buffer.len() as u64) > effective_max {
        return Err(HarnessIpcError::new(
            ERR_FILE_TOO_LARGE,
            format!("file grew beyond allowed limit ({effective_max} bytes)"),
        ));
    }

    Ok(AuthorizedFileBytes {
        file_name: display_name,
        media_type: infer_mime_from_path(canonical),
        bytes: buffer,
    })
}

/// Reads raw bounded bytes (`<= 20 MiB`) from either an OS-dropped `path` OR a `staging_token`.
/// Consumes any cached drag snapshot or staged media entry and auto-deletes tracked promise files.
pub fn read_authorized_file_bytes_inner(
    allowlist: &DroppedFileAllowlist,
    path: Option<&str>,
    staging_token: Option<&str>,
    max_bytes: Option<u64>,
    config_max_direct_bytes: u64,
) -> Result<AuthorizedFileBytes, HarnessIpcError> {
    let hard_cap = config_max_direct_bytes.clamp(1, HARD_MAX_DIRECT_READ_BYTES);
    let effective_max = max_bytes.unwrap_or(hard_cap).clamp(1, hard_cap);

    let trimmed_path = path.map(str::trim).filter(|s| !s.is_empty());
    let trimmed_token = staging_token.map(str::trim).filter(|s| !s.is_empty());

    match (trimmed_path, trimmed_token) {
        (Some(_), Some(_)) => Err(HarnessIpcError::new(
            ERR_INVALID_PATH,
            "specify either path or stagingToken, not both",
        )),
        (None, None) => Err(HarnessIpcError::new(
            ERR_INVALID_PATH,
            "either path or stagingToken must be provided",
        )),
        (None, Some(token)) => {
            let item = allowlist.take_staged_media(token, effective_max)?;
            Ok(AuthorizedFileBytes {
                file_name: item.file_name,
                media_type: item.media_type,
                bytes: item.bytes,
            })
        }
        (Some(raw_str), None) => {
            if raw_str.contains('\0') {
                return Err(HarnessIpcError::new(
                    ERR_INVALID_PATH,
                    "file path must not contain NUL bytes",
                ));
            }
            let raw_path = Path::new(raw_str);
            if has_parent_dir_component(raw_path) {
                return Err(HarnessIpcError::new(
                    ERR_PATH_TRAVERSAL_REJECTED,
                    "'..' segments are not allowed",
                ));
            }
            let canonical = fs::canonicalize(raw_path).map_err(|err| {
                classify_file_io_error(ERR_FILE_NOT_FOUND, raw_path, &err)
            })?;
            if !allowlist.contains_canonical(&canonical) {
                return Err(HarnessIpcError::new(
                    ERR_UPLOAD_PATH_NOT_AUTHORIZED,
                    "file was not authorized by a native OS drop",
                ));
            }

            if let Some(snapshot) = allowlist.take_snapshot(&canonical, effective_max) {
                let file_name = if snapshot.file_name.is_empty() {
                    extract_file_name(raw_path)
                } else {
                    snapshot.file_name
                };
                allowlist.consume_promise_file_if_tracked(&canonical);
                return Ok(AuthorizedFileBytes {
                    file_name,
                    media_type: snapshot.media_type,
                    bytes: snapshot.bytes,
                });
            }

            let data = read_canonical_file_bytes(&canonical, extract_file_name(raw_path), effective_max)?;
            allowlist.consume_promise_file_if_tracked(&canonical);
            Ok(data)
        }
    }
}

/// Backward-compatible JSON/Base64 read helper for `read_local_file_for_upload`.
pub fn read_authorized_local_file_for_upload(
    allowlist: &DroppedFileAllowlist,
    path: &str,
    max_bytes: Option<u64>,
    config_max_direct_bytes: u64,
) -> Result<LocalFileUploadPayload, HarnessIpcError> {
    let data = read_authorized_file_bytes_inner(
        allowlist,
        Some(path),
        None,
        max_bytes,
        config_max_direct_bytes,
    )?;
    let size_bytes = data.bytes.len() as u64;
    let content_base64 = base64::engine::general_purpose::STANDARD.encode(&data.bytes);
    Ok(LocalFileUploadPayload {
        file_name: data.file_name,
        media_type: data.media_type,
        size_bytes,
        content_base64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_MAX_DIRECT_READ_BYTES;
    use std::io::{ErrorKind, Write};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    #[test]
    fn classifies_workspace_local_external_uploadable_oversized_and_rejects_traversal_without_copying()
    {
        let root = TempDir::new().unwrap();
        let workspace = root.path().join("proj-a");
        let external = root.path().join("desktop");
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::create_dir_all(&external).unwrap();

        let local_file = workspace.join("src/main.rs");
        fs::write(&local_file, "fn main() {}\n").unwrap();

        let ext_small = external.join("brief.pdf");
        fs::write(&ext_small, b"%PDF-1.4\nhello\n").unwrap();

        let ext_big = external.join("big_video.mp4");
        {
            let f = File::create(&ext_big).unwrap();
            f.set_len(60 * 1024 * 1024).unwrap();
        }

        let traversal_path = format!("{}/src/../../desktop/brief.pdf", workspace.display());
        let missing_path = workspace.join("src/missing.txt");

        let workspace_entries_before: Vec<_> = fs::read_dir(&workspace)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();

        let results = classify_dropped_paths_inner(
            &[
                local_file.to_string_lossy().into_owned(),
                ext_small.to_string_lossy().into_owned(),
                ext_big.to_string_lossy().into_owned(),
                traversal_path,
                missing_path.to_string_lossy().into_owned(),
                workspace.to_string_lossy().into_owned(),
            ],
            Some(&workspace.to_string_lossy()),
            50 * 1024 * 1024,
        );

        assert_eq!(results.len(), 6);
        assert_eq!(results[0].kind, DroppedPathKind::WorkspaceLocal);
        assert_eq!(results[0].rel_path.as_deref(), Some("src/main.rs"));
        assert_eq!(results[1].kind, DroppedPathKind::ExternalUploadable);
        assert_eq!(results[1].media_type.as_deref(), Some("application/pdf"));
        assert_eq!(results[2].kind, DroppedPathKind::ExternalOversized);
        assert_eq!(results[2].media_type.as_deref(), Some("video/mp4"));
        assert_eq!(results[3].kind, DroppedPathKind::Rejected);
        assert_eq!(results[4].kind, DroppedPathKind::Rejected);
        assert_eq!(results[5].kind, DroppedPathKind::Rejected);

        let workspace_entries_after: Vec<_> = fs::read_dir(&workspace)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(workspace_entries_before, workspace_entries_after);
    }

    #[test]
    fn infers_video_and_audio_mime_types() {
        for (file, expected) in [
            ("clip.mp4", "video/mp4"),
            ("clip.webm", "video/webm"),
            ("clip.mov", "video/quicktime"),
            ("clip.mkv", "video/x-matroska"),
            ("voice.mp3", "audio/mpeg"),
            ("voice.wav", "audio/wav"),
            ("voice.m4a", "audio/mp4"),
            ("voice.aac", "audio/aac"),
            ("voice.ogg", "audio/ogg"),
            ("voice.opus", "audio/opus"),
            ("voice.flac", "audio/flac"),
        ] {
            assert_eq!(infer_mime_from_path(Path::new(file)), expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escaping_bound_workspace_and_evicts_allowlist_and_promise_files() {
        use std::os::unix::fs::symlink;

        let root = TempDir::new().unwrap();
        let workspace = root.path().join("proj-a");
        let outside = root.path().join("outside");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let secret = outside.join("secret.txt");
        fs::write(&secret, "TOP_SECRET").unwrap();
        let canonical_secret = fs::canonicalize(&secret).unwrap();

        let escape_link = workspace.join("escape.txt");
        symlink(&secret, &escape_link).unwrap();

        let dir_escape_link = workspace.join("outside-dir");
        symlink(&outside, &dir_escape_link).unwrap();

        let safe_file = workspace.join("ok.md");
        fs::write(&safe_file, "# safe\n").unwrap();

        let allowlist = DroppedFileAllowlist::new();
        allowlist.record_os_dropped_paths([&escape_link]);
        allowlist.record_snapshot(
            canonical_secret.clone(),
            "escape.txt".to_string(),
            "text/plain".to_string(),
            b"secret-snap".to_vec(),
        );

        let classified = classify_and_prune_allowlist(
            &allowlist,
            &[escape_link.to_string_lossy().into_owned()],
            Some(&workspace.to_string_lossy()),
            DEFAULT_OVERSIZED_THRESHOLD_BYTES,
        );
        assert_eq!(classified[0].kind, DroppedPathKind::Rejected);
        assert!(!allowlist.contains_canonical(&canonical_secret));
        assert!(!allowlist.has_snapshot_canonical(&canonical_secret));

        let denied = read_authorized_file_bytes_inner(
            &allowlist,
            Some(&escape_link.to_string_lossy()),
            None,
            Some(1024),
            DEFAULT_MAX_DIRECT_READ_BYTES,
        )
        .unwrap_err();
        assert_eq!(denied.code, ERR_UPLOAD_PATH_NOT_AUTHORIZED);

        let found = search_workspace_files_inner(&workspace.to_string_lossy(), "", Some(50))
            .unwrap();
        let rels: Vec<&str> = found.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(rels, vec!["ok.md"]);
    }

    #[test]
    fn zero_base64_read_supports_os_dropped_paths_snapshots_staging_tokens_and_hard_cap() {
        let root = TempDir::new().unwrap();
        let note = root.path().join("notes.md");
        let mut f = File::create(&note).unwrap();
        f.write_all(b"Hello Harness!").unwrap();
        drop(f);
        let canonical = fs::canonicalize(&note).unwrap();

        let allowlist = DroppedFileAllowlist::new();
        // Unauthorized path rejected
        let unauth = read_authorized_file_bytes_inner(
            &allowlist,
            Some(&note.to_string_lossy()),
            None,
            None,
            DEFAULT_MAX_DIRECT_READ_BYTES,
        )
        .unwrap_err();
        assert_eq!(unauth.code, ERR_UPLOAD_PATH_NOT_AUTHORIZED);

        // Authorized path with snapshot consumes snapshot first, then falls back to disk
        allowlist.record_os_dropped_paths([&note]);
        allowlist.record_snapshot(
            canonical.clone(),
            "notes.md".to_string(),
            "text/markdown".to_string(),
            b"SNAP-BYTES".to_vec(),
        );
        let snap_res = read_authorized_file_bytes_inner(
            &allowlist,
            Some(&note.to_string_lossy()),
            None,
            Some(1024),
            DEFAULT_MAX_DIRECT_READ_BYTES,
        )
        .unwrap();
        assert_eq!(snap_res.bytes, b"SNAP-BYTES");
        assert!(!allowlist.has_snapshot_canonical(&canonical));

        let disk_res = read_authorized_local_file_for_upload(
            &allowlist,
            &note.to_string_lossy(),
            Some(1024),
            DEFAULT_MAX_DIRECT_READ_BYTES,
        )
        .unwrap();
        assert_eq!(disk_res.size_bytes, 14);
        assert_eq!(
            disk_res.content_base64,
            base64::engine::general_purpose::STANDARD.encode(b"Hello Harness!")
        );

        // Staged token raw binary read
        let desc = allowlist
            .record_staged_media(
                "clip.png".to_string(),
                "image/png".to_string(),
                vec![0x89, b'P', b'N', b'G'],
            )
            .unwrap();
        let staged_res = read_authorized_file_bytes_inner(
            &allowlist,
            None,
            Some(&desc.staging_token),
            None,
            DEFAULT_MAX_DIRECT_READ_BYTES,
        )
        .unwrap();
        assert_eq!(staged_res.bytes, vec![0x89, b'P', b'N', b'G']);

        // Hard 20 MiB cap enforced even when caller asks for 50 MiB
        let over_20 = root.path().join("over20.bin");
        File::create(&over_20)
            .unwrap()
            .set_len(HARD_MAX_DIRECT_READ_BYTES + 1)
            .unwrap();
        allowlist.record_os_dropped_paths([&over_20]);
        let too_large = read_authorized_file_bytes_inner(
            &allowlist,
            Some(&over_20.to_string_lossy()),
            None,
            Some(50 * 1024 * 1024),
            DEFAULT_MAX_DIRECT_READ_BYTES,
        )
        .unwrap_err();
        assert_eq!(too_large.code, ERR_FILE_TOO_LARGE);

        // Snapshot TTL check
        let t0 = Instant::now();
        allowlist.record_snapshot_at(
            canonical.clone(),
            "notes.md".to_string(),
            "text/markdown".to_string(),
            b"EPHEMERAL".to_vec(),
            t0,
        );
        assert!(
            allowlist
                .take_snapshot_at(&canonical, 1024, t0 + Duration::from_secs(61))
                .is_none()
        );
    }

    #[test]
    fn classifies_container_and_generic_permission_denied_io_errors() {
        let wechat_path = Path::new(
            "/Users/alice/Library/Containers/com.tencent.xinWeChat/Data/Documents/pic.png",
        );
        let group_path = Path::new(
            "/Users/alice/Library/Group Containers/group.example/shared/pic.jpg",
        );
        let desktop_path = Path::new("/Users/alice/Desktop/pic.png");

        let perm_err = std::io::Error::new(ErrorKind::PermissionDenied, "Operation not permitted");
        assert_eq!(
            classify_file_io_error(ERR_FILE_OPEN_FAILED, wechat_path, &perm_err).code,
            crate::error::ERR_FILE_CONTAINER_PERMISSION_DENIED
        );
        assert_eq!(
            classify_file_io_error(ERR_FILE_OPEN_FAILED, group_path, &perm_err).code,
            crate::error::ERR_FILE_CONTAINER_PERMISSION_DENIED
        );
        assert_eq!(
            classify_file_io_error(ERR_FILE_OPEN_FAILED, desktop_path, &perm_err).code,
            crate::error::ERR_FILE_PERMISSION_DENIED
        );

        #[cfg(unix)]
        {
            let eperm = std::io::Error::from_raw_os_error(1);
            assert_eq!(
                classify_file_io_error(ERR_FILE_OPEN_FAILED, wechat_path, &eperm).code,
                crate::error::ERR_FILE_CONTAINER_PERMISSION_DENIED
            );
        }
    }

    #[test]
    fn search_workspace_files_skips_ignored_dirs_and_ranks_matches() {
        let root = TempDir::new().unwrap();
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::create_dir_all(root.path().join(".git/objects")).unwrap();
        fs::create_dir_all(root.path().join("node_modules/pkg")).unwrap();
        fs::create_dir_all(root.path().join("target/debug")).unwrap();

        fs::write(root.path().join("src/main.rs"), "fn main() {}").unwrap();
        fs::write(root.path().join("src/main_helper.rs"), "pub fn help() {}").unwrap();
        fs::write(root.path().join("README.md"), "# readme").unwrap();
        fs::write(root.path().join(".git/objects/main.rs"), "ignored").unwrap();
        fs::write(root.path().join("node_modules/pkg/main.js"), "ignored").unwrap();
        fs::write(root.path().join("target/debug/main.bin"), "ignored").unwrap();

        let results =
            search_workspace_files_inner(&root.path().to_string_lossy(), "main", Some(10)).unwrap();
        let rels: Vec<&str> = results.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(rels, vec!["src/main.rs", "src/main_helper.rs"]);
        assert_eq!(results[0].media_type.as_deref(), Some("text/x-rust"));

        let limited =
            search_workspace_files_inner(&root.path().to_string_lossy(), "", Some(1)).unwrap();
        assert_eq!(limited.len(), 1);
    }

    #[test]
    fn classify_and_prune_deletes_promise_temp_files_for_oversized_and_workspace_local() {
        let root = TempDir::new().unwrap();
        let workspace = root.path().join("workspace");
        let promise_dir = root.path().join("promises/batch-1");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&promise_dir).unwrap();

        let oversized_promise = promise_dir.join("big.mp4");
        fs::write(&oversized_promise, vec![0u8; 4096]).unwrap();

        let allowlist = DroppedFileAllowlist::new();
        let canonical = allowlist
            .record_promise_file(&oversized_promise, promise_dir.clone())
            .unwrap();
        assert!(allowlist.contains_canonical(&canonical));

        let classified = classify_and_prune_allowlist(
            &allowlist,
            &[oversized_promise.to_string_lossy().into_owned()],
            Some(&workspace.to_string_lossy()),
            1024,
        );
        assert_eq!(classified[0].kind, DroppedPathKind::ExternalOversized);
        assert!(!allowlist.contains_canonical(&canonical));
        assert!(
            !oversized_promise.exists(),
            "oversized promised temp file must be deleted on prune"
        );
        assert!(!promise_dir.exists());
    }
}
