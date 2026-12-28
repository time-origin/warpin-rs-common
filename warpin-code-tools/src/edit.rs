use std::fs::{File, Permissions};
use std::io::{BufReader, Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff};
use tempfile::NamedTempFile;

use crate::{CodeToolError, WorkspaceJail};

pub const DEFAULT_MAX_WRITE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const MAX_EDIT_FILE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

/// Single targeted replacement within `edit_file`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    pub target: String,
    pub replacement: String,
    #[serde(default)]
    pub replace_all: bool,
}

/// Request parameters for optimistic-lock atomic text editing (`edit_file`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditFileRequest {
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    pub edits: Vec<TextEdit>,
}

/// Result returned by `edit_file` including before/after hashes and unified diff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditFileResult {
    pub rel_path: String,
    pub before_sha256: String,
    pub after_sha256: String,
    pub hunks_applied: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unified_diff: String,
}

/// Request parameters for bounded atomic file writes (`write_file`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFileRequest {
    pub rel_path: String,
    pub content: String,
    #[serde(default)]
    pub create_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

/// Result returned by `write_file`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFileResult {
    pub rel_path: String,
    pub created: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha256: Option<String>,
    pub after_sha256: String,
    pub bytes_written: usize,
    pub unified_diff: String,
}

/// Request parameters for safe deletion inside the jail (`delete_file`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteFileRequest {
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
}

/// Kind of filesystem entry removed by `delete_file`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletedKind {
    File,
    EmptyDirectory,
}

/// Result returned by `delete_file`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteFileResult {
    pub rel_path: String,
    pub deleted_kind: DeletedKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_sha256: Option<String>,
}

struct PlannedSpan<'a> {
    edit_index: usize,
    start: usize,
    end: usize,
    replacement: &'a str,
}

/// Applies one or more exact text edits atomically to an existing UTF-8 file inside `jail`.
///
/// Validates optimistic lock (`expected_sha256`), empty/missing/ambiguous targets, and
/// overlapping byte spans against the pre-edit content BEFORE writing anything to disk.
pub fn edit_file(
    jail: &WorkspaceJail,
    req: &EditFileRequest,
) -> Result<EditFileResult, CodeToolError> {
    let resolved = jail.resolve_existing_write(&req.rel_path)?;
    if req.edits.is_empty() {
        return Err(CodeToolError::InvalidEdit {
            path: resolved.rel_path,
            reason: "edits list must not be empty".to_owned(),
        });
    }

    let meta = std::fs::metadata(&resolved.abs_path)
        .map_err(|err| CodeToolError::io(format!("stat '{}'", resolved.rel_path), err))?;
    if meta.len() as usize > MAX_EDIT_FILE_BYTES {
        return Err(CodeToolError::SizeLimitExceeded {
            actual: meta.len() as usize,
            limit: MAX_EDIT_FILE_BYTES,
        });
    }
    let existing_perms = meta.permissions();

    let raw_bytes = std::fs::read(&resolved.abs_path)
        .map_err(|err| CodeToolError::io(format!("reading '{}'", resolved.rel_path), err))?;
    let before_sha256 = sha256_hex(&raw_bytes);

    if let Some(expected_raw) = req.expected_sha256.as_deref() {
        let expected = expected_raw.trim().to_ascii_lowercase();
        if expected != before_sha256 {
            return Err(CodeToolError::Sha256Conflict {
                expected,
                actual: before_sha256,
            });
        }
    }

    let before_content = String::from_utf8(raw_bytes).map_err(|_| {
        CodeToolError::BinaryOrInvalidUtf8 {
            path: resolved.rel_path.clone(),
        }
    })?;

    let mut planned: Vec<PlannedSpan<'_>> = Vec::new();
    for (edit_index, edit) in req.edits.iter().enumerate() {
        if edit.target.is_empty() {
            return Err(CodeToolError::InvalidEdit {
                path: resolved.rel_path,
                reason: format!("edit[{edit_index}] target must not be empty"),
            });
        }

        let matches: Vec<(usize, &str)> = before_content.match_indices(&edit.target).collect();
        if matches.is_empty() {
            let hint = build_missing_target_hint(&before_content, &edit.target);
            return Err(CodeToolError::EditTargetNotFound {
                path: resolved.rel_path,
                edit_index,
                hint,
            });
        }
        if matches.len() > 1 && !edit.replace_all {
            return Err(CodeToolError::AmbiguousEditTarget {
                path: resolved.rel_path,
                edit_index,
                matches: matches.len(),
            });
        }

        for (start, matched_str) in matches {
            planned.push(PlannedSpan {
                edit_index,
                start,
                end: start + matched_str.len(),
                replacement: &edit.replacement,
            });
        }
    }

    planned.sort_by_key(|s| (s.start, s.end, s.edit_index));
    for pair in planned.windows(2) {
        let prev = &pair[0];
        let curr = &pair[1];
        if curr.start < prev.end {
            return Err(CodeToolError::OverlappingEdits {
                path: resolved.rel_path,
                first_index: prev.edit_index,
                first_start: prev.start,
                first_end: prev.end,
                second_index: curr.edit_index,
                second_start: curr.start,
                second_end: curr.end,
            });
        }
    }

    let mut after_content = String::with_capacity(before_content.len());
    let mut cursor = 0usize;
    for span in &planned {
        after_content.push_str(&before_content[cursor..span.start]);
        after_content.push_str(span.replacement);
        cursor = span.end;
    }
    after_content.push_str(&before_content[cursor..]);

    let after_sha256 = sha256_hex(after_content.as_bytes());
    let (unified_diff, added_lines, removed_lines) = compute_unified_diff(
        &before_content,
        &after_content,
        &format!("a/{}", resolved.rel_path),
        &format!("b/{}", resolved.rel_path),
    );

    atomic_write_bytes(
        &resolved.abs_path,
        after_content.as_bytes(),
        false,
        Some(existing_perms),
    )?;

    Ok(EditFileResult {
        rel_path: resolved.rel_path,
        before_sha256,
        after_sha256,
        hunks_applied: planned.len(),
        added_lines,
        removed_lines,
        unified_diff,
    })
}

/// Atomically creates or overwrites a UTF-8 file inside `jail`, creating safe parent
/// directories as needed and respecting `create_only`, `expected_sha256`, and `max_bytes`.
pub fn write_file(
    jail: &WorkspaceJail,
    req: &WriteFileRequest,
) -> Result<WriteFileResult, CodeToolError> {
    let cap = match req.max_bytes {
        Some(0) => {
            return Err(CodeToolError::InvalidInput {
                message: "max_bytes must be >= 1".to_owned(),
            });
        }
        Some(n) => n,
        None => DEFAULT_MAX_WRITE_BYTES,
    };
    if req.content.len() > cap {
        return Err(CodeToolError::SizeLimitExceeded {
            actual: req.content.len(),
            limit: cap,
        });
    }

    let resolved = jail.resolve_write(&req.rel_path)?;
    let (created, before_sha256, before_text, existing_perms) =
        match std::fs::metadata(&resolved.abs_path) {
            Ok(meta) => {
                if meta.is_dir() {
                    return Err(CodeToolError::NotAFile {
                        path: resolved.rel_path,
                    });
                }
                if req.create_only {
                    return Err(CodeToolError::AlreadyExists {
                        path: resolved.rel_path,
                    });
                }
                let actual_sha = sha256_file_streaming(&resolved.abs_path)?;
                if let Some(expected_raw) = req.expected_sha256.as_deref() {
                    let expected = expected_raw.trim().to_ascii_lowercase();
                    if expected != actual_sha {
                        return Err(CodeToolError::Sha256Conflict {
                            expected,
                            actual: actual_sha,
                        });
                    }
                }
                let text = if meta.len() as usize <= MAX_EDIT_FILE_BYTES {
                    std::fs::read(&resolved.abs_path)
                        .ok()
                        .and_then(|raw| String::from_utf8(raw).ok())
                } else {
                    None
                };
                (false, Some(actual_sha), text, Some(meta.permissions()))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if req.expected_sha256.is_some() {
                    return Err(CodeToolError::NotFound {
                        path: resolved.rel_path,
                    });
                }
                (true, None, Some(String::new()), None)
            }
            Err(err) => {
                return Err(CodeToolError::io(
                    format!("inspecting '{}'", resolved.rel_path),
                    err,
                ));
            }
        };

    if let Some(parent) = resolved.abs_path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            CodeToolError::io(format!("creating parent dirs for '{}'", resolved.rel_path), err)
        })?;
        // Re-verify parent canonical path remains inside jail after creation.
        let canonical_parent = std::fs::canonicalize(parent).map_err(|err| {
            CodeToolError::io(format!("verifying parent of '{}'", resolved.rel_path), err)
        })?;
        if !jail.is_within_root(&canonical_parent) {
            return Err(CodeToolError::PathEscape {
                path: resolved.rel_path,
                reason: "parent directory escapes workspace root".to_owned(),
            });
        }
    }

    let after_sha256 = sha256_hex(req.content.as_bytes());
    let unified_diff = match before_text {
        Some(ref before) => {
            let old_hdr = if created {
                "/dev/null".to_owned()
            } else {
                format!("a/{}", resolved.rel_path)
            };
            let new_hdr = format!("b/{}", resolved.rel_path);
            compute_unified_diff(before, &req.content, &old_hdr, &new_hdr).0
        }
        None => String::new(),
    };

    atomic_write_bytes(
        &resolved.abs_path,
        req.content.as_bytes(),
        req.create_only,
        existing_perms,
    )?;

    Ok(WriteFileResult {
        rel_path: resolved.rel_path,
        created,
        before_sha256,
        after_sha256,
        bytes_written: req.content.len(),
        unified_diff,
    })
}

/// Safely deletes a regular file or empty directory inside `jail` (refuses workspace root,
/// symlinks, non-empty directories, and `.git` internals).
pub fn delete_file(
    jail: &WorkspaceJail,
    req: &DeleteFileRequest,
) -> Result<DeleteFileResult, CodeToolError> {
    let resolved = jail.resolve_delete(&req.rel_path)?;
    let meta = std::fs::symlink_metadata(&resolved.abs_path)
        .map_err(|err| CodeToolError::io(format!("stat '{}'", resolved.rel_path), err))?;

    if meta.file_type().is_file() {
        let actual_sha = sha256_file_streaming(&resolved.abs_path)?;
        if let Some(expected_raw) = req.expected_sha256.as_deref() {
            let expected = expected_raw.trim().to_ascii_lowercase();
            if expected != actual_sha {
                return Err(CodeToolError::Sha256Conflict {
                    expected,
                    actual: actual_sha,
                });
            }
        }
        std::fs::remove_file(&resolved.abs_path)
            .map_err(|err| CodeToolError::io(format!("deleting '{}'", resolved.rel_path), err))?;
        return Ok(DeleteFileResult {
            rel_path: resolved.rel_path,
            deleted_kind: DeletedKind::File,
            deleted_sha256: Some(actual_sha),
        });
    }

    if meta.file_type().is_dir() {
        if req.expected_sha256.is_some() {
            return Err(CodeToolError::InvalidInput {
                message: "expected_sha256 is only supported when deleting regular files".to_owned(),
            });
        }
        std::fs::remove_dir(&resolved.abs_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::DirectoryNotEmpty {
                CodeToolError::InvalidInput {
                    message: format!("refusing to delete non-empty directory '{}'", resolved.rel_path),
                }
            } else {
                CodeToolError::io(format!("removing directory '{}'", resolved.rel_path), err)
            }
        })?;
        return Ok(DeleteFileResult {
            rel_path: resolved.rel_path,
            deleted_kind: DeletedKind::EmptyDirectory,
            deleted_sha256: None,
        });
    }

    Err(CodeToolError::InvalidPath {
        path: resolved.rel_path,
        reason: "only regular files and empty directories may be deleted".to_owned(),
    })
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn sha256_file_streaming(abs_path: &Path) -> Result<String, CodeToolError> {
    let file = File::open(abs_path)
        .map_err(|err| CodeToolError::io(format!("opening '{}' for sha256", abs_path.display()), err))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8_192];
    loop {
        let n = reader.read(&mut buf).map_err(|err| {
            CodeToolError::io(format!("hashing '{}'", abs_path.display()), err)
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn atomic_write_bytes(
    abs_path: &Path,
    bytes: &[u8],
    create_only: bool,
    preserve_perms: Option<Permissions>,
) -> Result<(), CodeToolError> {
    let parent = abs_path.parent().ok_or_else(|| CodeToolError::InvalidPath {
        path: abs_path.display().to_string(),
        reason: "target path has no parent directory".to_owned(),
    })?;

    let mut tmp = NamedTempFile::new_in(parent)
        .map_err(|err| CodeToolError::io(format!("creating temp file in '{}'", parent.display()), err))?;
    tmp.write_all(bytes)
        .map_err(|err| CodeToolError::io(format!("writing temp file for '{}'", abs_path.display()), err))?;
    tmp.flush()
        .map_err(|err| CodeToolError::io(format!("flushing temp file for '{}'", abs_path.display()), err))?;
    let _ = tmp.as_file().sync_all();

    #[cfg(unix)]
    if let Some(perms) = preserve_perms {
        std::fs::set_permissions(tmp.path(), perms).map_err(|err| {
            CodeToolError::io(
                format!("preserving permissions for '{}'", abs_path.display()),
                err,
            )
        })?;
    }
    #[cfg(not(unix))]
    let _ = preserve_perms;

    if create_only {
        tmp.persist_noclobber(abs_path).map_err(|err| {
            if err.error.kind() == std::io::ErrorKind::AlreadyExists {
                CodeToolError::AlreadyExists {
                    path: abs_path.display().to_string(),
                }
            } else {
                CodeToolError::io(format!("persisting '{}'", abs_path.display()), err.error)
            }
        })?;
    } else {
        tmp.persist(abs_path).map_err(|err| {
            CodeToolError::io(format!("persisting '{}'", abs_path.display()), err.error)
        })?;
    }

    Ok(())
}

fn compute_unified_diff(
    before: &str,
    after: &str,
    old_header: &str,
    new_header: &str,
) -> (String, usize, usize) {
    let diff = TextDiff::from_lines(before, after);
    let mut added = 0usize;
    let mut removed = 0usize;
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => added += 1,
            ChangeTag::Delete => removed += 1,
            ChangeTag::Equal => {}
        }
    }
    if added == 0 && removed == 0 {
        return (String::new(), 0, 0);
    }
    let unified = diff
        .unified_diff()
        .context_radius(3)
        .header(old_header, new_header)
        .to_string();
    (unified, added, removed)
}

fn build_missing_target_hint(content: &str, target: &str) -> String {
    let norm_content = content.replace("\r\n", "\n");
    let norm_target = target.replace("\r\n", "\n");
    if norm_content.contains(&norm_target) {
        return "target not found verbatim; CRLF vs LF line endings differ".to_owned();
    }

    let first_non_empty = target
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    if !first_non_empty.is_empty()
        && let Some((idx, _)) = content
            .lines()
            .enumerate()
            .find(|(_, line)| line.trim().contains(first_non_empty))
    {
        return format!(
            "exact target not found; first line appears near line {} (check indentation or surrounding lines)",
            idx + 1
        );
    }

    "target substring not found in file".to_owned()
}
