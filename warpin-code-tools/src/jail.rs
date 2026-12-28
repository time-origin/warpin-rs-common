use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::CodeToolError;

/// Strict subdirectory under a Git repository root where linked worktrees are confined.
pub const WORKTREES_DIR_NAME: &str = ".worktrees";

/// Internal directory used by non-Git checkpoint fallback (protected from direct mutation).
pub const CHECKPOINTS_DIR_NAME: &str = ".warpin-checkpoints";

/// Canonicalized absolute path paired with its normalized POSIX-style relative path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPath {
    pub abs_path: PathBuf,
    pub rel_path: String,
}

/// Validates a worktree name against `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`.
pub fn validate_worktree_name(name: &str) -> Result<(), CodeToolError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(CodeToolError::InvalidWorktreeName {
            name: name.to_owned(),
            reason: "worktree name length must be 1..=64 ASCII characters".to_owned(),
        });
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CodeToolError::InvalidWorktreeName {
            name: name.to_owned(),
            reason: "worktree name must start with an ASCII letter or digit".to_owned(),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CodeToolError::InvalidWorktreeName {
            name: name.to_owned(),
            reason: "worktree name may contain only ASCII letters, digits, '.', '_', or '-'"
                .to_owned(),
        });
    }
    Ok(())
}

/// Canonicalized workspace boundary that enforces path safety, symlink containment,
/// optional `.worktrees/<name>` confinement, and `.git` internal write protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceJail {
    root: PathBuf,
    repo_root: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalkMode {
    ReadFile,
    ExistingDir,
    ExistingWriteFile,
    WriteFile,
    Delete,
}

impl WalkMode {
    fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::ExistingWriteFile | Self::WriteFile | Self::Delete
        )
    }
}

impl WorkspaceJail {
    /// Creates a new `WorkspaceJail` rooted at an existing directory.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, CodeToolError> {
        let raw_root = root.as_ref();
        let meta = std::fs::metadata(raw_root).map_err(|err| CodeToolError::InvalidRoot {
            path: raw_root.display().to_string(),
            reason: err.to_string(),
        })?;
        if !meta.is_dir() {
            return Err(CodeToolError::InvalidRoot {
                path: raw_root.display().to_string(),
                reason: "workspace root is not a directory".to_owned(),
            });
        }
        let canonical =
            std::fs::canonicalize(raw_root).map_err(|err| CodeToolError::InvalidRoot {
                path: raw_root.display().to_string(),
                reason: err.to_string(),
            })?;
        Ok(Self {
            root: canonical,
            repo_root: None,
        })
    }

    /// Creates a `WorkspaceJail` confined strictly to `<repo_root>/.worktrees/<name>`,
    /// validating `worktree_rel_path` has the exact form `.worktrees/<name>`.
    pub fn with_worktree(
        repo_root: impl AsRef<Path>,
        worktree_rel_path: impl AsRef<str>,
    ) -> Result<Self, CodeToolError> {
        let base = Self::new(repo_root)?;
        let raw_rel = worktree_rel_path.as_ref();
        let components = parse_rel_components(raw_rel, false)?;
        if components.len() != 2 || components[0] != WORKTREES_DIR_NAME {
            return Err(CodeToolError::PathEscape {
                path: raw_rel.to_owned(),
                reason: format!(
                    "worktree_rel_path must strictly match '{WORKTREES_DIR_NAME}/<name>'"
                ),
            });
        }
        let wt_name = &components[1];
        validate_worktree_name(wt_name)?;

        // Ensure `<repo_root>/.worktrees` itself does not symlink outside `repo_root`.
        let worktrees_dir = base.root.join(WORKTREES_DIR_NAME);
        let wt_dir_meta =
            std::fs::symlink_metadata(&worktrees_dir).map_err(|err| CodeToolError::InvalidRoot {
                path: worktrees_dir.display().to_string(),
                reason: err.to_string(),
            })?;
        if wt_dir_meta.file_type().is_symlink() {
            let resolved = std::fs::canonicalize(&worktrees_dir).map_err(|err| {
                CodeToolError::PathEscape {
                    path: raw_rel.to_owned(),
                    reason: format!("cannot resolve {WORKTREES_DIR_NAME} symlink: {err}"),
                }
            })?;
            if !resolved.starts_with(&base.root) {
                return Err(CodeToolError::PathEscape {
                    path: raw_rel.to_owned(),
                    reason: format!("{WORKTREES_DIR_NAME} symlink escapes repository root"),
                });
            }
        }

        let wt_abs = worktrees_dir.join(wt_name);
        let wt_meta = std::fs::metadata(&wt_abs).map_err(|err| CodeToolError::InvalidRoot {
            path: wt_abs.display().to_string(),
            reason: err.to_string(),
        })?;
        if !wt_meta.is_dir() {
            return Err(CodeToolError::InvalidRoot {
                path: wt_abs.display().to_string(),
                reason: "worktree path is not a directory".to_owned(),
            });
        }
        let canonical_wt =
            std::fs::canonicalize(&wt_abs).map_err(|err| CodeToolError::InvalidRoot {
                path: wt_abs.display().to_string(),
                reason: err.to_string(),
            })?;
        if !canonical_wt.starts_with(&base.root) {
            return Err(CodeToolError::PathEscape {
                path: raw_rel.to_owned(),
                reason: "worktree resolves outside repository root".to_owned(),
            });
        }
        let expected_rel = Path::new(WORKTREES_DIR_NAME).join(wt_name);
        let actual_rel = canonical_wt
            .strip_prefix(&base.root)
            .map_err(|_| CodeToolError::PathEscape {
                path: raw_rel.to_owned(),
                reason: "worktree resolves outside repository root".to_owned(),
            })?;
        if actual_rel != expected_rel {
            return Err(CodeToolError::PathEscape {
                path: raw_rel.to_owned(),
                reason: format!(
                    "worktree resolves to '{}' instead of '{WORKTREES_DIR_NAME}/{wt_name}'",
                    actual_rel.display()
                ),
            });
        }

        Ok(Self {
            root: canonical_wt,
            repo_root: Some(base.root),
        })
    }

    /// Convenience constructor for `<repo_root>/.worktrees/<name>`.
    pub fn for_worktree_name(repo_root: impl AsRef<Path>, name: &str) -> Result<Self, CodeToolError> {
        validate_worktree_name(name)?;
        Self::with_worktree(repo_root, format!("{WORKTREES_DIR_NAME}/{name}"))
    }

    /// Returns the canonicalized workspace root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the canonicalized parent repository root when constructed with a worktree.
    pub fn repo_root(&self) -> Option<&Path> {
        self.repo_root.as_deref()
    }

    /// Checks whether an already-canonicalized path resides within this jail root.
    pub fn is_within_root(&self, canonical_path: &Path) -> bool {
        canonical_path.starts_with(&self.root)
    }

    /// Returns a working directory path suitable for spawning external `git` commands
    /// (stripping the Windows `\\?\` verbatim prefix when present).
    pub(crate) fn git_working_dir(&self) -> PathBuf {
        strip_windows_verbatim_prefix(&self.root)
    }

    /// Validates and normalizes a non-root relative POSIX path (rejects absolute paths,
    /// `..`, NUL bytes, control characters, backslashes, and Windows drive prefixes).
    pub fn normalize_rel_path(&self, raw: &str) -> Result<String, CodeToolError> {
        let components = parse_rel_components(raw, false)?;
        Ok(components.join("/"))
    }

    /// Resolves an existing regular file strictly inside the jail for reading.
    pub fn resolve_read(&self, rel_path: &str) -> Result<ResolvedPath, CodeToolError> {
        let components = parse_rel_components(rel_path, false)?;
        self.walk_and_verify(rel_path, &components, WalkMode::ReadFile)
    }

    /// Resolves an existing directory strictly inside the jail (or the jail root when `None`, `""`, or `"."`).
    pub fn resolve_existing_dir(
        &self,
        rel_path: Option<&str>,
    ) -> Result<ResolvedPath, CodeToolError> {
        let Some(raw) = rel_path else {
            return Ok(ResolvedPath {
                abs_path: self.root.clone(),
                rel_path: String::new(),
            });
        };
        let components = parse_rel_components(raw, true)?;
        if components.is_empty() {
            return Ok(ResolvedPath {
                abs_path: self.root.clone(),
                rel_path: String::new(),
            });
        }
        self.walk_and_verify(raw, &components, WalkMode::ExistingDir)
    }

    /// Resolves an existing regular file strictly inside the jail for in-place modification
    /// (rejects `.git` internals and symlink escapes).
    pub fn resolve_existing_write(&self, rel_path: &str) -> Result<ResolvedPath, CodeToolError> {
        let components = parse_rel_components(rel_path, false)?;
        self.walk_and_verify(rel_path, &components, WalkMode::ExistingWriteFile)
    }

    /// Resolves an existing or new regular file path strictly inside the jail for writing
    /// (checks all existing ancestors for symlink escapes and blocks `.git` internal mutations).
    pub fn resolve_write(&self, rel_path: &str) -> Result<ResolvedPath, CodeToolError> {
        let components = parse_rel_components(rel_path, false)?;
        self.walk_and_verify(rel_path, &components, WalkMode::WriteFile)
    }

    /// Resolves an existing regular file or directory strictly inside the jail for deletion
    /// without following a leaf symlink (refuses workspace root, symlinks, and `.git` internals).
    pub fn resolve_delete(&self, rel_path: &str) -> Result<ResolvedPath, CodeToolError> {
        let components = parse_rel_components(rel_path, false)?;
        self.walk_and_verify(rel_path, &components, WalkMode::Delete)
    }

    /// Converts an absolute path inside the jail into a normalized POSIX-style relative string.
    pub fn to_rel_posix(&self, abs_path: &Path) -> Result<String, CodeToolError> {
        let rel = abs_path
            .strip_prefix(&self.root)
            .map_err(|_| CodeToolError::PathEscape {
                path: abs_path.display().to_string(),
                reason: "path is outside workspace root".to_owned(),
            })?;
        let mut parts = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(os) => parts.push(os.to_string_lossy().into_owned()),
                Component::CurDir => {}
                _ => {
                    return Err(CodeToolError::PathEscape {
                        path: abs_path.display().to_string(),
                        reason: "unexpected non-normal component in relative path".to_owned(),
                    });
                }
            }
        }
        Ok(parts.join("/"))
    }

    fn canonical_internal_mutation_error(
        &self,
        canonical: &Path,
        normalized_rel: &str,
    ) -> Option<CodeToolError> {
        if let Ok(rel) = canonical.strip_prefix(&self.root) {
            if path_has_component_ci(rel, ".git") {
                return Some(CodeToolError::GitInternalMutationForbidden {
                    path: normalized_rel.to_owned(),
                });
            }
            if path_has_component_ci(rel, CHECKPOINTS_DIR_NAME) {
                return Some(CodeToolError::CheckpointStoreMutationForbidden {
                    path: normalized_rel.to_owned(),
                });
            }
        }
        if let Some(repo_root) = &self.repo_root
            && let Ok(rel) = canonical.strip_prefix(repo_root)
        {
            if path_has_component_ci(rel, ".git") {
                return Some(CodeToolError::GitInternalMutationForbidden {
                    path: normalized_rel.to_owned(),
                });
            }
            if path_has_component_ci(rel, CHECKPOINTS_DIR_NAME) {
                return Some(CodeToolError::CheckpointStoreMutationForbidden {
                    path: normalized_rel.to_owned(),
                });
            }
        }
        None
    }

    fn classify_symlink_escape(
        &self,
        current_dir: &Path,
        link_path: &Path,
        raw_rel: &str,
        reason_if_inside: &str,
    ) -> CodeToolError {
        if let Ok(target) = std::fs::read_link(link_path) {
            let resolved_lexical = lexically_resolve(current_dir, &target);
            if !resolved_lexical.starts_with(&self.root) {
                return CodeToolError::PathEscape {
                    path: raw_rel.to_owned(),
                    reason: format!("symlink target '{}' escapes workspace root", target.display()),
                };
            }
            if let Ok(rel) = resolved_lexical.strip_prefix(&self.root) {
                if path_has_component_ci(rel, ".git") {
                    return CodeToolError::GitInternalMutationForbidden {
                        path: raw_rel.to_owned(),
                    };
                }
                if path_has_component_ci(rel, CHECKPOINTS_DIR_NAME) {
                    return CodeToolError::CheckpointStoreMutationForbidden {
                        path: raw_rel.to_owned(),
                    };
                }
            }
        }
        CodeToolError::InvalidPath {
            path: raw_rel.to_owned(),
            reason: reason_if_inside.to_owned(),
        }
    }

    fn walk_and_verify(
        &self,
        raw: &str,
        components: &[String],
        mode: WalkMode,
    ) -> Result<ResolvedPath, CodeToolError> {
        let normalized_rel = components.join("/");

        if mode.is_mutating() {
            if components_have_component_ci(components, ".git") {
                return Err(CodeToolError::GitInternalMutationForbidden {
                    path: normalized_rel,
                });
            }
            if components_have_component_ci(components, CHECKPOINTS_DIR_NAME) {
                return Err(CodeToolError::CheckpointStoreMutationForbidden {
                    path: normalized_rel,
                });
            }
        }

        let mut current = self.root.clone();

        for (idx, comp) in components.iter().enumerate() {
            let is_last = idx + 1 == components.len();
            let next = current.join(comp);

            if mode == WalkMode::Delete && is_last {
                let meta = match std::fs::symlink_metadata(&next) {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        return Err(CodeToolError::NotFound {
                            path: normalized_rel,
                        });
                    }
                    Err(err) => {
                        return Err(CodeToolError::io(
                            format!("inspecting '{normalized_rel}'"),
                            err,
                        ));
                    }
                };
                if meta.file_type().is_symlink() {
                    return Err(self.classify_symlink_escape(
                        &current,
                        &next,
                        &normalized_rel,
                        "refusing to delete symlink directly",
                    ));
                }
                let canonical_parent = std::fs::canonicalize(&current).map_err(|err| {
                    CodeToolError::io(format!("canonicalizing parent of '{normalized_rel}'"), err)
                })?;
                if !canonical_parent.starts_with(&self.root) {
                    return Err(CodeToolError::PathEscape {
                        path: normalized_rel,
                        reason: "parent directory escapes workspace root".to_owned(),
                    });
                }
                if let Some(err) =
                    self.canonical_internal_mutation_error(&canonical_parent, &normalized_rel)
                {
                    return Err(err);
                }
                return Ok(ResolvedPath {
                    abs_path: canonical_parent.join(comp),
                    rel_path: normalized_rel,
                });
            }

            match std::fs::symlink_metadata(&next) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        match std::fs::canonicalize(&next) {
                            Ok(resolved) => {
                                if !resolved.starts_with(&self.root) {
                                    return Err(CodeToolError::PathEscape {
                                        path: normalized_rel,
                                        reason: "symlink target escapes workspace root".to_owned(),
                                    });
                                }
                                if mode.is_mutating()
                                    && let Some(err) = self.canonical_internal_mutation_error(
                                        &resolved,
                                        &normalized_rel,
                                    )
                                {
                                    return Err(err);
                                }
                                current = resolved;
                            }
                            Err(err) if err.kind() == ErrorKind::NotFound => {
                                let escape_err = self.classify_symlink_escape(
                                    &current,
                                    &next,
                                    &normalized_rel,
                                    "dangling symlink cannot be traversed",
                                );
                                match escape_err {
                                    CodeToolError::PathEscape { .. }
                                    | CodeToolError::GitInternalMutationForbidden { .. }
                                    | CodeToolError::CheckpointStoreMutationForbidden { .. } => {
                                        return Err(escape_err);
                                    }
                                    other => {
                                        if matches!(
                                            mode,
                                            WalkMode::ReadFile
                                                | WalkMode::ExistingDir
                                                | WalkMode::ExistingWriteFile
                                        ) {
                                            return Err(CodeToolError::NotFound {
                                                path: normalized_rel,
                                            });
                                        }
                                        return Err(other);
                                    }
                                }
                            }
                            Err(err) => {
                                return Err(CodeToolError::io(
                                    format!("resolving symlink '{normalized_rel}'"),
                                    err,
                                ));
                            }
                        }
                    } else {
                        current = next;
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    if mode == WalkMode::WriteFile {
                        let canonical_existing = std::fs::canonicalize(&current).map_err(|e| {
                            CodeToolError::io(
                                format!("canonicalizing ancestor of '{normalized_rel}'"),
                                e,
                            )
                        })?;
                        if !canonical_existing.starts_with(&self.root) {
                            return Err(CodeToolError::PathEscape {
                                path: normalized_rel,
                                reason: "existing ancestor escapes workspace root".to_owned(),
                            });
                        }
                        if let Some(err) = self.canonical_internal_mutation_error(
                            &canonical_existing,
                            &normalized_rel,
                        ) {
                            return Err(err);
                        }
                        let mut target = canonical_existing;
                        for rem in &components[idx..] {
                            target.push(rem);
                        }
                        return Ok(ResolvedPath {
                            abs_path: target,
                            rel_path: normalized_rel,
                        });
                    }
                    return Err(CodeToolError::NotFound {
                        path: normalized_rel,
                    });
                }
                Err(err) => {
                    return Err(CodeToolError::io(
                        format!("inspecting component '{comp}' of '{raw}'"),
                        err,
                    ));
                }
            }
        }

        let canonical = std::fs::canonicalize(&current)
            .map_err(|err| CodeToolError::io(format!("canonicalizing '{normalized_rel}'"), err))?;
        if !canonical.starts_with(&self.root) {
            return Err(CodeToolError::PathEscape {
                path: normalized_rel,
                reason: "resolved path escapes workspace root".to_owned(),
            });
        }
        if mode.is_mutating()
            && let Some(err) = self.canonical_internal_mutation_error(&canonical, &normalized_rel)
        {
            return Err(err);
        }

        let meta = std::fs::metadata(&canonical)
            .map_err(|err| CodeToolError::io(format!("reading metadata of '{normalized_rel}'"), err))?;

        match mode {
            WalkMode::ReadFile | WalkMode::ExistingWriteFile => {
                if !meta.is_file() {
                    return Err(CodeToolError::NotAFile {
                        path: normalized_rel,
                    });
                }
            }
            WalkMode::ExistingDir => {
                if !meta.is_dir() {
                    return Err(CodeToolError::NotADirectory {
                        path: normalized_rel,
                    });
                }
            }
            WalkMode::WriteFile => {
                if meta.is_dir() {
                    return Err(CodeToolError::NotAFile {
                        path: normalized_rel,
                    });
                }
            }
            WalkMode::Delete => {}
        }

        Ok(ResolvedPath {
            abs_path: canonical,
            rel_path: normalized_rel,
        })
    }
}

pub(crate) fn parse_rel_components(
    raw: &str,
    allow_root: bool,
) -> Result<Vec<String>, CodeToolError> {
    if raw.contains('\0') {
        return Err(CodeToolError::InvalidPath {
            path: raw.replace('\0', "\\0"),
            reason: "path must not contain NUL bytes".to_owned(),
        });
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CodeToolError::InvalidPath {
            path: raw.to_owned(),
            reason: "path must not contain ASCII control characters".to_owned(),
        });
    }

    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(CodeToolError::PathEscape {
            path: raw.to_owned(),
            reason: "absolute paths are forbidden inside workspace jail".to_owned(),
        });
    }

    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(CodeToolError::PathEscape {
            path: raw.to_owned(),
            reason: "drive-prefixed paths are forbidden inside workspace jail".to_owned(),
        });
    }

    if raw.contains('\\') {
        if raw.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(CodeToolError::PathEscape {
                path: raw.to_owned(),
                reason: "parent directory traversal ('..') is forbidden".to_owned(),
            });
        }
        return Err(CodeToolError::InvalidPath {
            path: raw.to_owned(),
            reason: "backslashes are not allowed; use '/' path separators".to_owned(),
        });
    }

    if allow_root && (raw.is_empty() || raw == "." || raw == "./") {
        return Ok(Vec::new());
    }

    let trimmed = if allow_root {
        raw.strip_suffix('/').unwrap_or(raw)
    } else {
        raw
    };

    if trimmed.is_empty() {
        return Err(CodeToolError::InvalidPath {
            path: raw.to_owned(),
            reason: "path must not be empty".to_owned(),
        });
    }

    let mut out = Vec::new();
    for segment in trimmed.split('/') {
        if segment == ".." {
            return Err(CodeToolError::PathEscape {
                path: raw.to_owned(),
                reason: "parent directory traversal ('..') is forbidden".to_owned(),
            });
        }
        if segment.is_empty() {
            return Err(CodeToolError::InvalidPath {
                path: raw.to_owned(),
                reason: "path contains empty segment or trailing slash".to_owned(),
            });
        }
        if segment == "." {
            continue;
        }
        out.push(segment.to_owned());
    }

    if !allow_root && out.is_empty() {
        return Err(CodeToolError::InvalidPath {
            path: raw.to_owned(),
            reason: "path must not refer to workspace root".to_owned(),
        });
    }

    Ok(out)
}

fn components_have_component_ci(components: &[String], target: &str) -> bool {
    components.iter().any(|c| c.eq_ignore_ascii_case(target))
}

fn path_has_component_ci(path: &Path, target: &str) -> bool {
    path.components().any(|comp| match comp {
        Component::Normal(os) => os.to_string_lossy().eq_ignore_ascii_case(target),
        _ => false,
    })
}

fn lexically_resolve(base: &Path, target: &Path) -> PathBuf {
    let mut stack = PathBuf::new();
    let combined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    };
    for comp in combined.components() {
        match comp {
            Component::Prefix(p) => stack.push(p.as_os_str()),
            Component::RootDir => stack.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(seg) => stack.push(seg),
        }
    }
    stack
}

#[cfg(windows)]
pub(crate) fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(not(windows))]
pub(crate) fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rel_components_normalizes_and_rejects_bad_inputs() {
        assert_eq!(
            parse_rel_components("./src/lib.rs", false).unwrap(),
            vec!["src", "lib.rs"]
        );
        assert_eq!(parse_rel_components("", true).unwrap(), Vec::<String>::new());
        assert_eq!(parse_rel_components(".", true).unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_rel_components("src/", true).unwrap(),
            vec!["src"]
        );
        assert!(matches!(
            parse_rel_components("a/../b", false),
            Err(CodeToolError::PathEscape { .. })
        ));
        assert!(matches!(
            parse_rel_components("D:foo/bar", false),
            Err(CodeToolError::PathEscape { .. })
        ));
        assert!(matches!(
            parse_rel_components("a//b", false),
            Err(CodeToolError::InvalidPath { .. })
        ));
    }
}
