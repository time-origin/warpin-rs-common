use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use uuid::Uuid;

use crate::edit::{atomic_write_bytes, sha256_hex};
use crate::jail::{
    CHECKPOINTS_DIR_NAME, WORKTREES_DIR_NAME, parse_rel_components, strip_windows_verbatim_prefix,
    validate_worktree_name,
};
use crate::read::floor_char_boundary;
use crate::search::collect_workspace_files;
use crate::{CodeToolError, WorkspaceJail};

pub const DEFAULT_GIT_DIFF_MAX_BYTES: usize = 128 * 1024; // 128 KiB
pub const HARD_GIT_DIFF_MAX_BYTES: usize = 128 * 1024; // 128 KiB

const GIT_EMPTY_TREE_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const CHECKPOINT_STORE_DIR_GIT: &str = "warpin-checkpoints";
const CHECKPOINT_STORE_DIR_NONGIT: &str = ".warpin-checkpoints";

/// Structured repository status returned by `git_status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitStatusResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    pub detached: bool,
    pub clean: bool,
    pub staged: Vec<String>,
    pub unstaged: Vec<String>,
    pub untracked: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmerged: Vec<String>,
}

/// Diff target selector for `git_diff`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitDiffMode {
    #[default]
    Unstaged,
    Staged,
    BaseRef,
}

/// Request parameters for `git_diff`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitDiffRequest {
    #[serde(default)]
    pub mode: GitDiffMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

/// Per-file diff statistics returned by `git_diff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFileStat {
    pub path: String,
    pub status: String,
    pub added: usize,
    pub removed: usize,
}

/// Bounded unified diff and per-file stats returned by `git_diff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitDiffResult {
    pub unified_diff: String,
    pub truncated: bool,
    pub total_diff_bytes: usize,
    pub files: Vec<DiffFileStat>,
}

/// Action variants for `git_worktree`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum GitWorktreeRequest {
    List,
    Create {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_ref: Option<String>,
    },
    Remove {
        name: String,
        #[serde(default)]
        force: bool,
    },
}

/// Metadata describing a single Git worktree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub abs_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub is_main: bool,
    pub detached: bool,
}

/// Result returned by `git_worktree`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitWorktreeResult {
    Listed { worktrees: Vec<WorktreeInfo> },
    Created { worktree: WorktreeInfo },
    Removed { name: String, rel_path: String },
}

/// Metadata record persisted for each anonymous-tree checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub checkpoint_id: String,
    pub label: String,
    pub tree_sha: String,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_head: Option<String>,
    pub file_count: usize,
    pub changed_files: Vec<String>,
}

/// Result returned by `checkpoint_restore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRestoreResult {
    pub restored_checkpoint_id: String,
    pub restored_tree_sha: String,
    pub safety_checkpoint_id: String,
    pub restored_files: Vec<String>,
    pub removed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
}

#[derive(Clone, Debug)]
struct GitRepoContext {
    work_tree: PathBuf,
    git_dir: PathBuf,
    git_common_dir: PathBuf,
    main_repo_root: PathBuf,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CheckpointIndex {
    version: u32,
    checkpoints: Vec<CheckpointRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct NonGitTreeEntry {
    rel_path: String,
    blob_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unix_mode: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct NonGitTreeManifest {
    entries: Vec<NonGitTreeEntry>,
}

/// Inspects branch, HEAD commit, and staged/unstaged/untracked paths without invoking a shell.
pub fn git_status(jail: &WorkspaceJail) -> Result<GitStatusResult, CodeToolError> {
    let ctx = resolve_git_context(jail)?;
    let stdout = run_git_bytes(
        &ctx.work_tree,
        &[
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain=v2",
            "--branch",
            "-z",
        ],
        &[],
    )?;

    let mut branch: Option<String> = None;
    let mut head_sha: Option<String> = None;
    let mut detached = false;
    let mut staged = BTreeSet::new();
    let mut unstaged = BTreeSet::new();
    let mut untracked = BTreeSet::new();
    let mut unmerged = BTreeSet::new();

    let records: Vec<&[u8]> = stdout.split(|&b| b == 0).collect();
    let mut i = 0usize;
    while i < records.len() {
        let rec = records[i];
        i += 1;
        if rec.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(rec);
        if let Some(rest) = line.strip_prefix("# branch.oid ") {
            let val = rest.trim();
            if val != "(initial)" && !val.is_empty() {
                head_sha = Some(val.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("# branch.head ") {
            let val = rest.trim();
            if val == "(detached)" {
                detached = true;
                branch = None;
            } else if !val.is_empty() {
                detached = false;
                branch = Some(val.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("1 ") {
            // `1 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>`
            let parts: Vec<&str> = rest.splitn(8, ' ').collect();
            if parts.len() == 8 {
                let xy = parts[0].as_bytes();
                let path = parts[7].to_owned();
                if xy.len() == 2 {
                    if xy[0] != b'.' {
                        staged.insert(path.clone());
                    }
                    if xy[1] != b'.' {
                        unstaged.insert(path);
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("2 ") {
            // `2 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <X><score> <path>\0<origPath>`
            let parts: Vec<&str> = rest.splitn(9, ' ').collect();
            if parts.len() == 9 {
                let xy = parts[0].as_bytes();
                let path = parts[8].to_owned();
                if xy.len() == 2 {
                    if xy[0] != b'.' {
                        staged.insert(path.clone());
                    }
                    if xy[1] != b'.' {
                        unstaged.insert(path);
                    }
                }
            }
            // Consume NUL-delimited original path emitted for rename/copy records.
            if i < records.len() {
                i += 1;
            }
        } else if let Some(rest) = line.strip_prefix("u ") {
            // `u <XY> <sub> <m1> <m2> <m3> <mW> <h1> <h2> <h3> <path>`
            let parts: Vec<&str> = rest.splitn(10, ' ').collect();
            if parts.len() == 10 {
                unmerged.insert(parts[9].to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("? ") {
            untracked.insert(rest.to_owned());
        }
    }

    let clean = staged.is_empty()
        && unstaged.is_empty()
        && untracked.is_empty()
        && unmerged.is_empty();

    Ok(GitStatusResult {
        branch,
        head_sha,
        detached,
        clean,
        staged: staged.into_iter().collect(),
        unstaged: unstaged.into_iter().collect(),
        untracked: untracked.into_iter().collect(),
        unmerged: unmerged.into_iter().collect(),
    })
}

/// Computes bounded unified diff (capped at 128 KiB) and per-file stats without a shell.
pub fn git_diff(
    jail: &WorkspaceJail,
    req: &GitDiffRequest,
) -> Result<GitDiffResult, CodeToolError> {
    let ctx = resolve_git_context(jail)?;
    let max_bytes = match req.max_bytes {
        Some(0) => {
            return Err(CodeToolError::InvalidInput {
                message: "max_bytes must be >= 1".to_owned(),
            });
        }
        Some(n) => n.min(HARD_GIT_DIFF_MAX_BYTES),
        None => DEFAULT_GIT_DIFF_MAX_BYTES,
    };

    if let Some(ref base) = req.base_ref {
        validate_git_ref_token(base, "base_ref")?;
    }

    let mut clean_paths = Vec::with_capacity(req.paths.len());
    for raw in &req.paths {
        clean_paths.push(jail.normalize_rel_path(raw)?);
    }

    let mut scope_args: Vec<String> = Vec::new();
    match req.mode {
        GitDiffMode::Staged => {
            scope_args.push("--cached".to_owned());
            if let Some(ref base) = req.base_ref {
                scope_args.push(base.clone());
            }
        }
        GitDiffMode::Unstaged => {
            if let Some(ref base) = req.base_ref {
                scope_args.push(base.clone());
            }
        }
        GitDiffMode::BaseRef => {
            let base = req.base_ref.as_deref().unwrap_or("HEAD");
            validate_git_ref_token(base, "base_ref")?;
            scope_args.push(base.to_owned());
        }
    }

    let build_args = |extra: &[&str]| -> Vec<String> {
        let mut args = vec!["-c".to_owned(), "core.quotepath=false".to_owned(), "diff".to_owned()];
        for e in extra {
            args.push((*e).to_owned());
        }
        args.extend(scope_args.iter().cloned());
        args.push("--".to_owned());
        args.extend(clean_paths.iter().cloned());
        args
    };

    let raw_diff_bytes = run_git_bytes(&ctx.work_tree, &build_args(&["--no-color"]), &[])?;
    let total_diff_bytes = raw_diff_bytes.len();
    let full_diff_str = String::from_utf8_lossy(&raw_diff_bytes);
    let (unified_diff, truncated) = if full_diff_str.len() > max_bytes {
        let cut = floor_char_boundary(&full_diff_str, max_bytes);
        (full_diff_str[..cut].to_owned(), true)
    } else {
        (full_diff_str.into_owned(), false)
    };

    let status_bytes = run_git_bytes(&ctx.work_tree, &build_args(&["--name-status", "-z"]), &[])?;
    let numstat_bytes = run_git_bytes(&ctx.work_tree, &build_args(&["--numstat", "-z"]), &[])?;

    let statuses = parse_name_status_z(&status_bytes);
    let numstats = parse_numstat_z(&numstat_bytes);

    let mut all_paths = BTreeSet::new();
    for k in statuses.keys() {
        all_paths.insert(k.clone());
    }
    for k in numstats.keys() {
        all_paths.insert(k.clone());
    }

    let mut files = Vec::with_capacity(all_paths.len());
    for path in all_paths {
        let status = statuses
            .get(&path)
            .cloned()
            .unwrap_or_else(|| "M".to_owned());
        let (added, removed) = numstats.get(&path).copied().unwrap_or((0, 0));
        files.push(DiffFileStat {
            path,
            status,
            added,
            removed,
        });
    }

    Ok(GitDiffResult {
        unified_diff,
        truncated,
        total_diff_bytes,
        files,
    })
}

/// Manages Git linked worktrees strictly confined to `<repo_root>/.worktrees/<name>`,
/// ensuring `.worktrees/` is present in `.git/info/exclude` and refusing removal of the main checkout.
pub fn git_worktree(
    jail: &WorkspaceJail,
    req: &GitWorktreeRequest,
) -> Result<GitWorktreeResult, CodeToolError> {
    let ctx = resolve_git_context(jail)?;
    if ctx.main_repo_root != jail.root() && jail.repo_root() != Some(ctx.main_repo_root.as_path())
    {
        return Err(CodeToolError::PathEscape {
            path: ctx.main_repo_root.display().to_string(),
            reason: "git main repository root is outside workspace jail".to_owned(),
        });
    }

    match req {
        GitWorktreeRequest::List => {
            let worktrees = list_worktrees(&ctx)?;
            Ok(GitWorktreeResult::Listed { worktrees })
        }
        GitWorktreeRequest::Create {
            name,
            branch,
            base_ref,
        } => {
            validate_worktree_name(name)?;
            if let Some(b) = branch.as_deref() {
                validate_git_ref_token(b, "branch")?;
            }
            if let Some(r) = base_ref.as_deref() {
                validate_git_ref_token(r, "base_ref")?;
            }

            ensure_worktrees_excluded(&ctx.git_common_dir)?;

            let worktrees_dir = ctx.main_repo_root.join(WORKTREES_DIR_NAME);
            if let Ok(meta) = std::fs::symlink_metadata(&worktrees_dir) {
                if meta.file_type().is_symlink() {
                    let resolved = std::fs::canonicalize(&worktrees_dir).map_err(|err| {
                        CodeToolError::PathEscape {
                            path: WORKTREES_DIR_NAME.to_owned(),
                            reason: format!("cannot resolve {WORKTREES_DIR_NAME} symlink: {err}"),
                        }
                    })?;
                    if !resolved.starts_with(&ctx.main_repo_root) {
                        return Err(CodeToolError::PathEscape {
                            path: WORKTREES_DIR_NAME.to_owned(),
                            reason: format!("{WORKTREES_DIR_NAME} symlink escapes repository root"),
                        });
                    }
                }
            } else {
                std::fs::create_dir_all(&worktrees_dir).map_err(|err| {
                    CodeToolError::io(
                        format!("creating '{}'", worktrees_dir.display()),
                        err,
                    )
                })?;
            }

            let target_path = worktrees_dir.join(name);
            if std::fs::symlink_metadata(&target_path).is_ok() {
                return Err(CodeToolError::AlreadyExists {
                    path: format!("{WORKTREES_DIR_NAME}/{name}"),
                });
            }

            let target_arg = strip_windows_verbatim_prefix(&target_path)
                .to_string_lossy()
                .into_owned();
            let mut args: Vec<String> = vec!["worktree".to_owned(), "add".to_owned()];

            if let Some(branch_name) = branch.as_deref() {
                let branch_exists = git_local_branch_exists(&ctx.main_repo_root, branch_name);
                if branch_exists && base_ref.is_none() {
                    args.push(target_arg);
                    args.push(branch_name.to_owned());
                } else {
                    args.push("-b".to_owned());
                    args.push(branch_name.to_owned());
                    args.push(target_arg);
                    if let Some(base) = base_ref.as_deref() {
                        args.push(base.to_owned());
                    }
                }
            } else {
                args.push("--detach".to_owned());
                args.push(target_arg);
                if let Some(base) = base_ref.as_deref() {
                    args.push(base.to_owned());
                }
            }

            run_git_bytes(&ctx.main_repo_root, &args, &[])?;

            let canonical_target = std::fs::canonicalize(&target_path).map_err(|err| {
                CodeToolError::io(format!("canonicalizing worktree '{name}'"), err)
            })?;
            let listed = list_worktrees(&ctx)?;
            let created = listed
                .into_iter()
                .find(|wt| Path::new(&wt.abs_path) == canonical_target)
                .unwrap_or_else(|| WorktreeInfo {
                    name: Some(name.clone()),
                    rel_path: Some(format!("{WORKTREES_DIR_NAME}/{name}")),
                    abs_path: canonical_target.display().to_string(),
                    head_sha: None,
                    branch: branch.clone(),
                    is_main: false,
                    detached: branch.is_none(),
                });

            Ok(GitWorktreeResult::Created { worktree: created })
        }
        GitWorktreeRequest::Remove { name, force } => {
            validate_worktree_name(name)?;
            let target_path = ctx.main_repo_root.join(WORKTREES_DIR_NAME).join(name);
            let target_meta = match std::fs::symlink_metadata(&target_path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(CodeToolError::NotFound {
                        path: format!("{WORKTREES_DIR_NAME}/{name}"),
                    });
                }
                Err(err) => {
                    return Err(CodeToolError::io(
                        format!("inspecting worktree '{name}'"),
                        err,
                    ));
                }
            };
            if target_meta.file_type().is_symlink() {
                return Err(CodeToolError::PathEscape {
                    path: format!("{WORKTREES_DIR_NAME}/{name}"),
                    reason: "refusing to remove symlinked worktree path".to_owned(),
                });
            }
            let canonical_target = std::fs::canonicalize(&target_path).map_err(|err| {
                CodeToolError::io(format!("canonicalizing worktree '{name}'"), err)
            })?;
            if canonical_target == ctx.main_repo_root {
                return Err(CodeToolError::PathEscape {
                    path: format!("{WORKTREES_DIR_NAME}/{name}"),
                    reason: "refusing to remove main repository checkout".to_owned(),
                });
            }
            let expected_rel = Path::new(WORKTREES_DIR_NAME).join(name);
            let actual_rel = canonical_target
                .strip_prefix(&ctx.main_repo_root)
                .map_err(|_| CodeToolError::PathEscape {
                    path: format!("{WORKTREES_DIR_NAME}/{name}"),
                    reason: "worktree resolves outside repository root".to_owned(),
                })?;
            if actual_rel != expected_rel {
                return Err(CodeToolError::PathEscape {
                    path: format!("{WORKTREES_DIR_NAME}/{name}"),
                    reason: "worktree does not match .worktrees/<name>".to_owned(),
                });
            }

            let listed = list_worktrees(&ctx)?;
            let matched = listed
                .iter()
                .find(|wt| Path::new(&wt.abs_path) == canonical_target);
            match matched {
                Some(wt) if wt.is_main => {
                    return Err(CodeToolError::PathEscape {
                        path: format!("{WORKTREES_DIR_NAME}/{name}"),
                        reason: "refusing to remove main repository checkout".to_owned(),
                    });
                }
                None => {
                    return Err(CodeToolError::NotFound {
                        path: format!("{WORKTREES_DIR_NAME}/{name}"),
                    });
                }
                Some(_) => {}
            }

            let target_arg = strip_windows_verbatim_prefix(&canonical_target)
                .to_string_lossy()
                .into_owned();
            let mut args = vec!["worktree".to_owned(), "remove".to_owned()];
            if *force {
                args.push("--force".to_owned());
            }
            args.push("--".to_owned());
            args.push(target_arg);
            run_git_bytes(&ctx.main_repo_root, &args, &[])?;

            Ok(GitWorktreeResult::Removed {
                name: name.clone(),
                rel_path: format!("{WORKTREES_DIR_NAME}/{name}"),
            })
        }
    }
}

/// Creates an anonymous-tree checkpoint without creating dirty commits or touching `HEAD`
/// or the user's real `.git/index`. Falls back to content-addressed snapshots in
/// `.warpin-checkpoints/` for non-Git workspaces.
pub fn checkpoint_create(
    jail: &WorkspaceJail,
    label: &str,
) -> Result<CheckpointRecord, CodeToolError> {
    let trimmed_label = label.trim();
    if trimmed_label.is_empty() {
        return Err(CodeToolError::InvalidInput {
            message: "checkpoint label must not be empty".to_owned(),
        });
    }

    match resolve_git_context(jail) {
        Ok(ctx) => checkpoint_create_git(&ctx, trimmed_label),
        Err(CodeToolError::NotAGitRepository { .. }) => {
            checkpoint_create_nongit(jail, trimmed_label)
        }
        Err(err) => Err(err),
    }
}

/// Lists all recorded checkpoints newest-first.
pub fn checkpoint_list(jail: &WorkspaceJail) -> Result<Vec<CheckpointRecord>, CodeToolError> {
    let index = match resolve_git_context(jail) {
        Ok(ctx) => load_checkpoint_index(&git_checkpoint_index_path(&ctx))?,
        Err(CodeToolError::NotAGitRepository { .. }) => {
            load_checkpoint_index(&nongit_checkpoint_index_path(jail))?
        }
        Err(err) => return Err(err),
    };
    let mut records = index.checkpoints;
    records.reverse();
    Ok(records)
}

/// Restores the exact working tree from `checkpoint_id`:
/// 1. Creates an automatic safety checkpoint (`auto-before-restore-<checkpoint_id>`).
/// 2. Removes non-ignored files added after the target checkpoint (never touching `.git/`,
///    `.worktrees/`, or gitignored build caches such as `target/` or `node_modules/`).
/// 3. Checks out the exact target anonymous tree using an isolated temporary `GIT_INDEX_FILE`
///    (leaving user `HEAD` and real `.git/index` untouched).
pub fn checkpoint_restore(
    jail: &WorkspaceJail,
    checkpoint_id: &str,
) -> Result<CheckpointRestoreResult, CodeToolError> {
    let trimmed_id = checkpoint_id.trim();
    if trimmed_id.is_empty() {
        return Err(CodeToolError::InvalidInput {
            message: "checkpoint_id must not be empty".to_owned(),
        });
    }

    match resolve_git_context(jail) {
        Ok(ctx) => checkpoint_restore_git(jail, &ctx, trimmed_id),
        Err(CodeToolError::NotAGitRepository { .. }) => checkpoint_restore_nongit(jail, trimmed_id),
        Err(err) => Err(err),
    }
}

// ── Git checkpoint backend ──

fn git_checkpoint_index_path(ctx: &GitRepoContext) -> PathBuf {
    ctx.git_dir.join(CHECKPOINT_STORE_DIR_GIT).join("index.json")
}

fn checkpoint_create_git(
    ctx: &GitRepoContext,
    label: &str,
) -> Result<CheckpointRecord, CodeToolError> {
    let tmp_dir = TempDir::new()
        .map_err(|err| CodeToolError::io("creating temp dir for isolated git index", err))?;
    let tmp_index = tmp_dir.path().join("index");
    let env_vars = build_isolated_index_env(ctx, &tmp_index);

    run_git_bytes(&ctx.work_tree, &["read-tree", "--empty"], &env_vars)?;

    let mut add_args = vec!["add".to_owned(), "-A".to_owned()];
    if ctx.work_tree.join(WORKTREES_DIR_NAME).exists()
        && !git_path_is_ignored(&ctx.work_tree, WORKTREES_DIR_NAME)
    {
        add_args.push("--".to_owned());
        add_args.push(".".to_owned());
        add_args.push(format!(":(exclude){WORKTREES_DIR_NAME}"));
    }
    run_git_bytes(&ctx.work_tree, &add_args, &env_vars)?;
    let _ = run_git_bytes(
        &ctx.work_tree,
        &[
            "rm",
            "-r",
            "-q",
            "--cached",
            "--ignore-unmatch",
            "--",
            WORKTREES_DIR_NAME,
        ],
        &env_vars,
    );

    let tree_bytes = run_git_bytes(&ctx.work_tree, &["write-tree"], &env_vars)?;
    let tree_sha = String::from_utf8_lossy(&tree_bytes).trim().to_owned();

    let ls_bytes = run_git_bytes(
        &ctx.work_tree,
        &[
            "-c",
            "core.quotepath=false",
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            &tree_sha,
        ],
        &[],
    )?;
    let file_count = parse_nul_strings(&ls_bytes).len();

    let base_head = git_head_sha(&ctx.work_tree);
    let index_path = git_checkpoint_index_path(ctx);
    let mut index = load_checkpoint_index(&index_path)?;

    let compare_base = base_head
        .as_deref()
        .or_else(|| index.checkpoints.last().map(|cp| cp.tree_sha.as_str()))
        .unwrap_or(GIT_EMPTY_TREE_SHA);

    let diff_bytes = run_git_bytes(
        &ctx.work_tree,
        &[
            "-c",
            "core.quotepath=false",
            "diff-tree",
            "-r",
            "--no-commit-id",
            "--name-only",
            "-z",
            compare_base,
            &tree_sha,
        ],
        &[],
    )?;
    let mut changed_files = parse_nul_strings(&diff_bytes);
    changed_files.sort();
    changed_files.dedup();

    let now = Utc::now();
    let checkpoint_id = generate_checkpoint_id(now);
    let record = CheckpointRecord {
        checkpoint_id,
        label: label.to_owned(),
        tree_sha,
        created_at: now,
        base_head,
        file_count,
        changed_files,
    };

    index.version = 1;
    index.checkpoints.push(record.clone());
    save_checkpoint_index(&index_path, &index)?;

    Ok(record)
}

fn checkpoint_restore_git(
    jail: &WorkspaceJail,
    ctx: &GitRepoContext,
    checkpoint_id: &str,
) -> Result<CheckpointRestoreResult, CodeToolError> {
    let index_path = git_checkpoint_index_path(ctx);
    let index = load_checkpoint_index(&index_path)?;
    let target = index
        .checkpoints
        .iter()
        .find(|cp| cp.checkpoint_id == checkpoint_id)
        .cloned()
        .ok_or_else(|| CodeToolError::CheckpointNotFound {
            checkpoint_id: checkpoint_id.to_owned(),
        })?;

    validate_git_oid_hex(&target.tree_sha, "tree_sha")?;

    // Verify target anonymous tree object still exists in Git ODB.
    let obj_type = run_git_bytes(
        &ctx.work_tree,
        &["cat-file", "-t", &target.tree_sha],
        &[],
    )?;
    if String::from_utf8_lossy(&obj_type).trim() != "tree" {
        return Err(CodeToolError::CheckpointNotFound {
            checkpoint_id: checkpoint_id.to_owned(),
        });
    }

    let head_before = git_head_sha(&ctx.work_tree);

    // 1. Always create an automatic safety checkpoint capturing the current working tree.
    let safety_label = format!("auto-before-restore-{checkpoint_id}");
    let safety = checkpoint_create(jail, &safety_label)?;

    // 2. Compute non-ignored files added after `target` (present in `safety`, absent in `target`).
    let removed_bytes = run_git_bytes(
        &ctx.work_tree,
        &[
            "-c",
            "core.quotepath=false",
            "diff-tree",
            "-r",
            "--no-commit-id",
            "--diff-filter=D",
            "--name-only",
            "-z",
            &safety.tree_sha,
            &target.tree_sha,
        ],
        &[],
    )?;
    let mut removed_files = parse_nul_strings(&removed_bytes);
    removed_files.sort();
    removed_files.dedup();

    // Compute files added/modified when moving from `safety` to `target`.
    let restored_bytes = run_git_bytes(
        &ctx.work_tree,
        &[
            "-c",
            "core.quotepath=false",
            "diff-tree",
            "-r",
            "--no-commit-id",
            "--diff-filter=AMRT",
            "--name-only",
            "-z",
            &safety.tree_sha,
            &target.tree_sha,
        ],
        &[],
    )?;
    let mut restored_files = parse_nul_strings(&restored_bytes);
    restored_files.sort();
    restored_files.dedup();

    // Preflight-verify ALL paths to be removed or checked out have no symlinked ancestor dirs.
    let target_tree_bytes = run_git_bytes(
        &ctx.work_tree,
        &[
            "-c",
            "core.quotepath=false",
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            &target.tree_sha,
        ],
        &[],
    )?;
    for rel in &removed_files {
        if !is_protected_restore_rel(rel) {
            verify_no_symlink_ancestors(&ctx.work_tree, rel)?;
        }
    }
    for rel in &restored_files {
        if !is_protected_restore_rel(rel) {
            verify_no_symlink_ancestors(&ctx.work_tree, rel)?;
        }
    }
    for rel in parse_nul_strings(&target_tree_bytes) {
        if !is_protected_restore_rel(&rel) {
            verify_no_symlink_ancestors(&ctx.work_tree, &rel)?;
        }
    }

    // 3. Remove post-checkpoint non-ignored files safely (never `.git/` or `.worktrees/`).
    for rel in &removed_files {
        if is_protected_restore_rel(rel) {
            continue;
        }
        if let Some((canonical_parent, leaf)) = resolve_verified_existing_parent(&ctx.work_tree, rel)? {
            let abs = canonical_parent.join(&leaf);
            if let Ok(meta) = std::fs::symlink_metadata(&abs)
                && (meta.file_type().is_file() || meta.file_type().is_symlink())
            {
                std::fs::remove_file(&abs).map_err(|err| {
                    CodeToolError::io(format!("removing post-checkpoint file '{rel}'"), err)
                })?;
                prune_empty_ancestors(&ctx.work_tree, Some(&canonical_parent));
            }
        }
    }

    // Remove any empty directories blocking target file paths before checkout-index.
    for rel in &restored_files {
        if is_protected_restore_rel(rel) {
            continue;
        }
        if let Some((canonical_parent, leaf)) = resolve_verified_existing_parent(&ctx.work_tree, rel)? {
            let abs = canonical_parent.join(&leaf);
            if let Ok(meta) = std::fs::symlink_metadata(&abs)
                && meta.file_type().is_dir()
            {
                let _ = std::fs::remove_dir(&abs);
            }
        }
    }

    // 4. Restore exact target tree using isolated temporary GIT_INDEX_FILE.
    let tmp_dir = TempDir::new()
        .map_err(|err| CodeToolError::io("creating temp dir for restore git index", err))?;
    let tmp_index = tmp_dir.path().join("index");
    let env_vars = build_isolated_index_env(ctx, &tmp_index);

    run_git_bytes(&ctx.work_tree, &["read-tree", &target.tree_sha], &env_vars)?;
    if target.file_count > 0 {
        run_git_bytes(&ctx.work_tree, &["checkout-index", "-a", "-f"], &env_vars)?;
    }

    let head_after = git_head_sha(&ctx.work_tree);
    if head_before != head_after {
        return Err(CodeToolError::GitCommandFailed {
            args: "checkpoint_restore".to_owned(),
            stderr: format!("HEAD unexpectedly changed from {head_before:?} to {head_after:?}"),
        });
    }

    Ok(CheckpointRestoreResult {
        restored_checkpoint_id: target.checkpoint_id,
        restored_tree_sha: target.tree_sha,
        safety_checkpoint_id: safety.checkpoint_id,
        restored_files,
        removed_files,
        head_sha: head_after,
    })
}

// ── Non-Git fallback checkpoint backend ──

fn nongit_checkpoint_dir(jail: &WorkspaceJail) -> PathBuf {
    jail.root().join(CHECKPOINT_STORE_DIR_NONGIT)
}

fn nongit_checkpoint_index_path(jail: &WorkspaceJail) -> PathBuf {
    nongit_checkpoint_dir(jail).join("index.json")
}

fn ensure_nongit_checkpoint_store(jail: &WorkspaceJail) -> Result<PathBuf, CodeToolError> {
    let dir = nongit_checkpoint_dir(jail);
    verify_nongit_store_confined(jail, &dir)?;
    std::fs::create_dir_all(dir.join("blobs"))
        .map_err(|err| CodeToolError::io("creating non-git checkpoint blobs dir", err))?;
    std::fs::create_dir_all(dir.join("trees"))
        .map_err(|err| CodeToolError::io("creating non-git checkpoint trees dir", err))?;
    // Self-ignore inside `.warpin-checkpoints/` so a subsequent `git init` never tracks it.
    let ignore_file = dir.join(".gitignore");
    if !ignore_file.exists() {
        atomic_write_bytes(&ignore_file, b"*\n", false, None)?;
    }
    Ok(dir)
}

fn checkpoint_create_nongit(
    jail: &WorkspaceJail,
    label: &str,
) -> Result<CheckpointRecord, CodeToolError> {
    let store_dir = ensure_nongit_checkpoint_store(jail)?;
    let files = collect_workspace_files(jail, None, None, None, None, true)?;

    let mut entries = Vec::with_capacity(files.len());
    for (abs_path, rel_path) in files {
        if is_protected_restore_rel(&rel_path) {
            continue;
        }
        let bytes = std::fs::read(&abs_path)
            .map_err(|err| CodeToolError::io(format!("reading '{rel_path}' for checkpoint"), err))?;
        let blob_sha256 = sha256_hex(&bytes);
        let blob_path = store_dir.join("blobs").join(&blob_sha256);
        if !blob_path.exists() {
            atomic_write_bytes(&blob_path, &bytes, false, None)?;
        }
        #[cfg(unix)]
        let unix_mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&abs_path)
                .ok()
                .map(|m| m.permissions().mode())
        };
        #[cfg(not(unix))]
        let unix_mode = None;

        entries.push(NonGitTreeEntry {
            rel_path,
            blob_sha256,
            unix_mode,
        });
    }

    let manifest = NonGitTreeManifest { entries };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|err| {
        CodeToolError::InvalidInput {
            message: format!("failed serializing checkpoint manifest: {err}"),
        }
    })?;
    let tree_sha = sha256_hex(&manifest_bytes);
    let tree_path = store_dir.join("trees").join(format!("{tree_sha}.json"));
    if !tree_path.exists() {
        atomic_write_bytes(&tree_path, &manifest_bytes, false, None)?;
    }

    let index_path = nongit_checkpoint_index_path(jail);
    let mut index = load_checkpoint_index(&index_path)?;

    let prev_map: BTreeMap<String, String> = index
        .checkpoints
        .last()
        .and_then(|last| load_nongit_manifest(jail, &store_dir, &last.tree_sha).ok())
        .map(|m| {
            m.entries
                .into_iter()
                .map(|e| (e.rel_path, e.blob_sha256))
                .collect()
        })
        .unwrap_or_default();

    let curr_map: BTreeMap<String, String> = manifest
        .entries
        .iter()
        .map(|e| (e.rel_path.clone(), e.blob_sha256.clone()))
        .collect();

    let mut changed_files = Vec::new();
    for (k, v) in &curr_map {
        if prev_map.get(k) != Some(v) {
            changed_files.push(k.clone());
        }
    }
    for k in prev_map.keys() {
        if !curr_map.contains_key(k) {
            changed_files.push(k.clone());
        }
    }
    changed_files.sort();

    let now = Utc::now();
    let record = CheckpointRecord {
        checkpoint_id: generate_checkpoint_id(now),
        label: label.to_owned(),
        tree_sha,
        created_at: now,
        base_head: None,
        file_count: manifest.entries.len(),
        changed_files,
    };

    index.version = 1;
    index.checkpoints.push(record.clone());
    save_checkpoint_index(&index_path, &index)?;

    Ok(record)
}

fn checkpoint_restore_nongit(
    jail: &WorkspaceJail,
    checkpoint_id: &str,
) -> Result<CheckpointRestoreResult, CodeToolError> {
    let store_dir = nongit_checkpoint_dir(jail);
    verify_nongit_store_confined(jail, &store_dir)?;

    let index = load_checkpoint_index(&nongit_checkpoint_index_path(jail))?;
    let target = index
        .checkpoints
        .iter()
        .find(|cp| cp.checkpoint_id == checkpoint_id)
        .cloned()
        .ok_or_else(|| CodeToolError::CheckpointNotFound {
            checkpoint_id: checkpoint_id.to_owned(),
        })?;
    let target_manifest = load_nongit_manifest(jail, &store_dir, &target.tree_sha)?;

    // All-or-nothing preflight validation BEFORE creating safety snapshot or mutating disk:
    // verify every blob exists (non-symlink, matching SHA-256) and every restore target path
    // has zero symlink ancestors and zero symlink leaf.
    let mut verified_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in &target_manifest.entries {
        verify_nongit_restore_write_target(jail.root(), &entry.rel_path)?;
        if !verified_blobs.contains_key(&entry.blob_sha256) {
            let blob_bytes = read_verified_nongit_blob(&store_dir, &entry.blob_sha256)?;
            verified_blobs.insert(entry.blob_sha256.clone(), blob_bytes);
        }
    }

    let safety = checkpoint_create_nongit(jail, &format!("auto-before-restore-{checkpoint_id}"))?;
    let safety_manifest = load_nongit_manifest(jail, &store_dir, &safety.tree_sha)?;

    let target_map: BTreeMap<String, &NonGitTreeEntry> = target_manifest
        .entries
        .iter()
        .map(|e| (e.rel_path.clone(), e))
        .collect();
    let safety_map: BTreeMap<String, &NonGitTreeEntry> = safety_manifest
        .entries
        .iter()
        .map(|e| (e.rel_path.clone(), e))
        .collect();

    // Preflight-verify all post-checkpoint files to be removed have no symlink ancestors.
    for rel in safety_map.keys() {
        if !target_map.contains_key(rel) && !is_protected_restore_rel(rel) {
            verify_no_symlink_ancestors(jail.root(), rel)?;
        }
    }

    let mut removed_files = Vec::new();
    for rel in safety_map.keys() {
        if !target_map.contains_key(rel) && !is_protected_restore_rel(rel) {
            if let Some((canonical_parent, leaf)) =
                resolve_verified_existing_parent(jail.root(), rel)?
            {
                let abs = canonical_parent.join(&leaf);
                if let Ok(meta) = std::fs::symlink_metadata(&abs)
                    && (meta.file_type().is_file() || meta.file_type().is_symlink())
                {
                    std::fs::remove_file(&abs).map_err(|err| {
                        CodeToolError::io(format!("removing post-checkpoint file '{rel}'"), err)
                    })?;
                    prune_empty_ancestors(jail.root(), Some(&canonical_parent));
                }
            }
            removed_files.push(rel.clone());
        }
    }

    let mut restored_files = Vec::new();
    for entry in &target_manifest.entries {
        if is_protected_restore_rel(&entry.rel_path) {
            continue;
        }
        verify_nongit_restore_write_target(jail.root(), &entry.rel_path)?;
        let needs_restore = safety_map
            .get(&entry.rel_path)
            .is_none_or(|s| s.blob_sha256 != entry.blob_sha256);
        let blob_bytes = verified_blobs
            .get(&entry.blob_sha256)
            .ok_or_else(|| CodeToolError::InvalidInput {
                message: format!("missing verified checkpoint blob '{}'", entry.blob_sha256),
            })?;

        let components = parse_rel_components(&entry.rel_path, false)?;
        let (leaf, parent_comps) = components.split_last().ok_or_else(|| {
            CodeToolError::InvalidPath {
                path: entry.rel_path.clone(),
                reason: "empty checkpoint entry path".to_owned(),
            }
        })?;

        let mut parent_dir = jail.root().to_path_buf();
        for comp in parent_comps {
            parent_dir.push(comp);
            match std::fs::symlink_metadata(&parent_dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CodeToolError::PathEscape {
                            path: entry.rel_path.clone(),
                            reason: format!("ancestor '{comp}' is a symlink"),
                        });
                    }
                    if !meta.file_type().is_dir() {
                        return Err(CodeToolError::NotADirectory {
                            path: entry.rel_path.clone(),
                        });
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir(&parent_dir).map_err(|e| {
                        CodeToolError::io(
                            format!("creating restore parent dir for '{}'", entry.rel_path),
                            e,
                        )
                    })?;
                }
                Err(err) => {
                    return Err(CodeToolError::io(
                        format!("inspecting restore parent for '{}'", entry.rel_path),
                        err,
                    ));
                }
            }
        }

        let canonical_parent = std::fs::canonicalize(&parent_dir).map_err(|err| {
            CodeToolError::io(
                format!("canonicalizing restore parent for '{}'", entry.rel_path),
                err,
            )
        })?;
        if !canonical_parent.starts_with(jail.root()) {
            return Err(CodeToolError::PathEscape {
                path: entry.rel_path.clone(),
                reason: "restore parent directory escapes workspace root".to_owned(),
            });
        }

        let dest = canonical_parent.join(leaf);
        if let Ok(meta) = std::fs::symlink_metadata(&dest) {
            if meta.file_type().is_symlink() {
                return Err(CodeToolError::PathEscape {
                    path: entry.rel_path.clone(),
                    reason: "refusing to overwrite symlink during checkpoint restore".to_owned(),
                });
            }
            if meta.file_type().is_dir() {
                std::fs::remove_dir(&dest).map_err(|err| {
                    CodeToolError::io(
                        format!(
                            "removing obstructing directory at '{}' during restore",
                            entry.rel_path
                        ),
                        err,
                    )
                })?;
            }
        }

        #[cfg(unix)]
        let perms = {
            use std::os::unix::fs::PermissionsExt;
            entry.unix_mode.map(std::fs::Permissions::from_mode)
        };
        #[cfg(not(unix))]
        let perms = None;
        atomic_write_bytes(&dest, blob_bytes, false, perms)?;
        if needs_restore {
            restored_files.push(entry.rel_path.clone());
        }
    }

    removed_files.sort();
    restored_files.sort();

    Ok(CheckpointRestoreResult {
        restored_checkpoint_id: target.checkpoint_id,
        restored_tree_sha: target.tree_sha,
        safety_checkpoint_id: safety.checkpoint_id,
        restored_files,
        removed_files,
        head_sha: None,
    })
}

fn load_nongit_manifest(
    jail: &WorkspaceJail,
    store_dir: &Path,
    tree_sha: &str,
) -> Result<NonGitTreeManifest, CodeToolError> {
    validate_sha256_hex(tree_sha, "tree_sha")?;
    let path = store_dir.join("trees").join(format!("{tree_sha}.json"));
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|err| CodeToolError::io(format!("inspecting tree manifest '{tree_sha}'"), err))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CodeToolError::PathEscape {
            path: path.display().to_string(),
            reason: "checkpoint tree manifest must be a regular file inside store".to_owned(),
        });
    }
    let raw = std::fs::read(&path)
        .map_err(|err| CodeToolError::io(format!("reading tree manifest '{tree_sha}'"), err))?;
    let manifest: NonGitTreeManifest =
        serde_json::from_slice(&raw).map_err(|err| CodeToolError::InvalidInput {
            message: format!("corrupt checkpoint tree manifest '{tree_sha}': {err}"),
        })?;
    for entry in &manifest.entries {
        validate_sha256_hex(&entry.blob_sha256, "blob_sha256")?;
        let normalized = jail.normalize_rel_path(&entry.rel_path)?;
        if normalized != entry.rel_path || is_protected_restore_rel(&normalized) {
            return Err(CodeToolError::PathEscape {
                path: entry.rel_path.clone(),
                reason: "checkpoint manifest contains unsafe or protected path".to_owned(),
            });
        }
    }
    Ok(manifest)
}

fn verify_nongit_store_confined(jail: &WorkspaceJail, store_dir: &Path) -> Result<(), CodeToolError> {
    if let Ok(meta) = std::fs::symlink_metadata(store_dir) {
        if meta.file_type().is_symlink() {
            return Err(CodeToolError::PathEscape {
                path: CHECKPOINTS_DIR_NAME.to_owned(),
                reason: "checkpoint store directory must not be a symlink".to_owned(),
            });
        }
        let canonical = std::fs::canonicalize(store_dir)
            .map_err(|err| CodeToolError::io("canonicalizing checkpoint store", err))?;
        if !canonical.starts_with(jail.root()) {
            return Err(CodeToolError::PathEscape {
                path: CHECKPOINTS_DIR_NAME.to_owned(),
                reason: "checkpoint store escapes workspace root".to_owned(),
            });
        }
    }
    Ok(())
}

fn read_verified_nongit_blob(
    store_dir: &Path,
    blob_sha256: &str,
) -> Result<Vec<u8>, CodeToolError> {
    validate_sha256_hex(blob_sha256, "blob_sha256")?;
    let blob_path = store_dir.join("blobs").join(blob_sha256);
    let meta = std::fs::symlink_metadata(&blob_path)
        .map_err(|err| CodeToolError::io(format!("inspecting checkpoint blob '{blob_sha256}'"), err))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CodeToolError::PathEscape {
            path: blob_path.display().to_string(),
            reason: "checkpoint blob must be a regular file inside store".to_owned(),
        });
    }
    let bytes = std::fs::read(&blob_path)
        .map_err(|err| CodeToolError::io(format!("reading checkpoint blob '{blob_sha256}'"), err))?;
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != blob_sha256 {
        return Err(CodeToolError::Sha256Conflict {
            expected: blob_sha256.to_owned(),
            actual: actual_sha,
        });
    }
    Ok(bytes)
}

// ── Shared helpers ──

fn resolve_git_context(jail: &WorkspaceJail) -> Result<GitRepoContext, CodeToolError> {
    let cwd = jail.git_working_dir();
    let output = Command::new("git")
        .args(["rev-parse", "--show-toplevel", "--git-dir", "--git-common-dir"])
        .current_dir(&cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .output()
        .map_err(|err| CodeToolError::io("spawning git rev-parse", err))?;

    if !output.status.success() {
        return Err(CodeToolError::NotAGitRepository {
            path: jail.root().display().to_string(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines();
    let raw_top = lines.next().unwrap_or("").trim();
    let raw_git_dir = lines.next().unwrap_or("").trim();
    let raw_common_dir = lines.next().unwrap_or("").trim();
    if raw_top.is_empty() || raw_git_dir.is_empty() || raw_common_dir.is_empty() {
        return Err(CodeToolError::NotAGitRepository {
            path: jail.root().display().to_string(),
        });
    }

    let work_tree = canonicalize_git_path(&cwd, raw_top)?;
    // Strictly confine Git operations to `jail.root()`: never walk up into a parent Git repo!
    if work_tree != jail.root() {
        return Err(CodeToolError::NotAGitRepository {
            path: jail.root().display().to_string(),
        });
    }
    let git_dir = canonicalize_git_path(&cwd, raw_git_dir)?;
    let git_common_dir = canonicalize_git_path(&cwd, raw_common_dir)?;

    let main_repo_root = if git_dir == git_common_dir {
        work_tree.clone()
    } else if let Some(parent) = git_common_dir.parent() {
        std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf())
    } else {
        work_tree.clone()
    };

    Ok(GitRepoContext {
        work_tree,
        git_dir,
        git_common_dir,
        main_repo_root,
    })
}

fn canonicalize_git_path(base: &Path, raw: &str) -> Result<PathBuf, CodeToolError> {
    let p = Path::new(raw);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    };
    std::fs::canonicalize(&joined)
        .map_err(|err| CodeToolError::io(format!("canonicalizing git path '{}'", joined.display()), err))
}

fn run_git_bytes<S: AsRef<OsStr>>(
    cwd: &Path,
    args: &[S],
    extra_env: &[(&str, String)],
) -> Result<Vec<u8>, CodeToolError> {
    let clean_cwd = strip_windows_verbatim_prefix(cwd);
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(&clean_cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .map_err(|err| CodeToolError::io("spawning git", err))?;

    if !output.status.success() {
        let joined_args = args
            .iter()
            .map(|a| a.as_ref().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(CodeToolError::GitCommandFailed {
            args: joined_args,
            stderr,
        });
    }

    Ok(output.stdout)
}

fn build_isolated_index_env(ctx: &GitRepoContext, tmp_index: &Path) -> Vec<(&'static str, String)> {
    vec![
        (
            "GIT_INDEX_FILE",
            strip_windows_verbatim_prefix(tmp_index)
                .to_string_lossy()
                .into_owned(),
        ),
        (
            "GIT_DIR",
            strip_windows_verbatim_prefix(&ctx.git_dir)
                .to_string_lossy()
                .into_owned(),
        ),
        (
            "GIT_WORK_TREE",
            strip_windows_verbatim_prefix(&ctx.work_tree)
                .to_string_lossy()
                .into_owned(),
        ),
    ]
}

fn git_head_sha(work_tree: &Path) -> Option<String> {
    let out = run_git_bytes(work_tree, &["rev-parse", "--verify", "--quiet", "HEAD"], &[]).ok()?;
    let sha = String::from_utf8_lossy(&out).trim().to_owned();
    if sha.is_empty() { None } else { Some(sha) }
}

fn git_local_branch_exists(repo_root: &Path, branch: &str) -> bool {
    let ref_name = format!("refs/heads/{branch}");
    run_git_bytes(repo_root, &["show-ref", "--verify", "--quiet", &ref_name], &[]).is_ok()
}

fn git_path_is_ignored(work_tree: &Path, rel_path: &str) -> bool {
    run_git_bytes(work_tree, &["check-ignore", "-q", "--", rel_path], &[]).is_ok()
}

fn list_worktrees(ctx: &GitRepoContext) -> Result<Vec<WorktreeInfo>, CodeToolError> {
    let stdout = run_git_bytes(
        &ctx.main_repo_root,
        &["worktree", "list", "--porcelain"],
        &[],
    )?;
    let text = String::from_utf8_lossy(&stdout);
    let mut result = Vec::new();
    let mut cur_path: Option<PathBuf> = None;
    let mut cur_head: Option<String> = None;
    let mut cur_branch: Option<String> = None;
    let mut cur_detached = false;

    let flush = |result: &mut Vec<WorktreeInfo>,
                 cur_path: &mut Option<PathBuf>,
                 cur_head: &mut Option<String>,
                 cur_branch: &mut Option<String>,
                 cur_detached: &mut bool| {
        if let Some(raw_path) = cur_path.take() {
            let canonical = std::fs::canonicalize(&raw_path).unwrap_or(raw_path);
            let is_main = canonical == ctx.main_repo_root;
            let (name, rel_path) = canonical
                .strip_prefix(&ctx.main_repo_root)
                .ok()
                .and_then(|rel| {
                    let comps: Vec<String> = rel
                        .components()
                        .filter_map(|c| match c {
                            std::path::Component::Normal(s) => {
                                Some(s.to_string_lossy().into_owned())
                            }
                            _ => None,
                        })
                        .collect();
                    if comps.len() == 2 && comps[0] == WORKTREES_DIR_NAME {
                        Some((Some(comps[1].clone()), Some(format!("{WORKTREES_DIR_NAME}/{}", comps[1]))))
                    } else {
                        None
                    }
                })
                .unwrap_or((None, None));
            result.push(WorktreeInfo {
                name,
                rel_path,
                abs_path: canonical.display().to_string(),
                head_sha: cur_head.take(),
                branch: cur_branch.take(),
                is_main,
                detached: *cur_detached,
            });
            *cur_detached = false;
        }
    };

    for line in text.lines() {
        if line.trim().is_empty() {
            flush(
                &mut result,
                &mut cur_path,
                &mut cur_head,
                &mut cur_branch,
                &mut cur_detached,
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix("worktree ") {
            flush(
                &mut result,
                &mut cur_path,
                &mut cur_head,
                &mut cur_branch,
                &mut cur_detached,
            );
            cur_path = Some(PathBuf::from(rest.trim()));
        } else if let Some(rest) = line.strip_prefix("HEAD ") {
            cur_head = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("branch ") {
            let b = rest.trim();
            cur_branch = Some(b.strip_prefix("refs/heads/").unwrap_or(b).to_owned());
        } else if line.trim() == "detached" {
            cur_detached = true;
        }
    }
    flush(
        &mut result,
        &mut cur_path,
        &mut cur_head,
        &mut cur_branch,
        &mut cur_detached,
    );

    Ok(result)
}

fn ensure_worktrees_excluded(git_common_dir: &Path) -> Result<(), CodeToolError> {
    let info_dir = git_common_dir.join("info");
    std::fs::create_dir_all(&info_dir)
        .map_err(|err| CodeToolError::io(format!("creating '{}'", info_dir.display()), err))?;
    let exclude_path = info_dir.join("exclude");
    let existing = match std::fs::read_to_string(&exclude_path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => {
            return Err(CodeToolError::io(
                format!("reading '{}'", exclude_path.display()),
                err,
            ));
        }
    };

    let already_present = existing.lines().any(|line| {
        let t = line.trim();
        matches!(
            t,
            ".worktrees" | ".worktrees/" | "/.worktrees" | "/.worktrees/"
        )
    });
    if already_present {
        return Ok(());
    }

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(".worktrees/\n");
    atomic_write_bytes(&exclude_path, updated.as_bytes(), false, None)
}

fn load_checkpoint_index(path: &Path) -> Result<CheckpointIndex, CodeToolError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CodeToolError::PathEscape {
                    path: path.display().to_string(),
                    reason: "checkpoint index must be a regular file".to_owned(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CheckpointIndex {
                version: 1,
                checkpoints: Vec::new(),
            });
        }
        Err(err) => {
            return Err(CodeToolError::io(
                format!("inspecting checkpoint index '{}'", path.display()),
                err,
            ));
        }
    }
    match std::fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw).map_err(|err| CodeToolError::InvalidInput {
            message: format!("corrupt checkpoint index '{}': {err}", path.display()),
        }),
        Err(err) => Err(CodeToolError::io(
            format!("reading checkpoint index '{}'", path.display()),
            err,
        )),
    }
}

fn save_checkpoint_index(path: &Path, index: &CheckpointIndex) -> Result<(), CodeToolError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| CodeToolError::io(format!("creating '{}'", parent.display()), err))?;
    }
    let bytes = serde_json::to_vec_pretty(index).map_err(|err| CodeToolError::InvalidInput {
        message: format!("failed serializing checkpoint index: {err}"),
    })?;
    atomic_write_bytes(path, &bytes, false, None)
}

fn generate_checkpoint_id(now: DateTime<Utc>) -> String {
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    format!("cp-{}-{suffix}", now.format("%Y%m%d%H%M%S%3f"))
}

fn validate_git_ref_token(value: &str, field: &str) -> Result<(), CodeToolError> {
    if value.is_empty() {
        return Err(CodeToolError::InvalidInput {
            message: format!("{field} must not be empty"),
        });
    }
    if value != value.trim() {
        return Err(CodeToolError::InvalidInput {
            message: format!("{field} must not contain leading or trailing whitespace"),
        });
    }
    if value.starts_with('-') {
        return Err(CodeToolError::InvalidInput {
            message: format!("{field} must not start with '-'"),
        });
    }
    if value
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(CodeToolError::InvalidInput {
            message: format!("{field} contains whitespace or control characters"),
        });
    }
    Ok(())
}

fn validate_sha256_hex(val: &str, field: &str) -> Result<(), CodeToolError> {
    let bytes = val.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CodeToolError::InvalidInput {
            message: format!("{field} must be a 64-character lowercase hex SHA-256 digest"),
        });
    }
    Ok(())
}

fn validate_git_oid_hex(val: &str, field: &str) -> Result<(), CodeToolError> {
    let bytes = val.as_bytes();
    if !(bytes.len() == 40 || bytes.len() == 64)
        || !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CodeToolError::InvalidInput {
            message: format!("{field} must be a 40- or 64-character lowercase hex Git object ID"),
        });
    }
    Ok(())
}

/// Walks every existing intermediate ancestor directory of `rel` under `root`, rejecting
/// any symlink ancestor or canonical path escaping `root`.
fn verify_no_symlink_ancestors(root: &Path, rel: &str) -> Result<(), CodeToolError> {
    let components = parse_rel_components(rel, false)?;
    if components.len() <= 1 {
        return Ok(());
    }
    let mut current = root.to_path_buf();
    for comp in &components[..components.len() - 1] {
        current.push(comp);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CodeToolError::PathEscape {
                        path: rel.to_owned(),
                        reason: format!("ancestor directory '{comp}' is a symlink"),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Err(CodeToolError::NotADirectory {
                        path: rel.to_owned(),
                    });
                }
                let canonical = std::fs::canonicalize(&current).map_err(|err| {
                    CodeToolError::io(format!("canonicalizing ancestor of '{rel}'"), err)
                })?;
                if !canonical.starts_with(root) {
                    return Err(CodeToolError::PathEscape {
                        path: rel.to_owned(),
                        reason: "ancestor directory escapes workspace root".to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(CodeToolError::io(
                    format!("inspecting ancestor '{comp}' of '{rel}'"),
                    err,
                ));
            }
        }
    }
    Ok(())
}

/// Verifies no symlink ancestors AND rejects a symlink at the leaf path before writing
/// a restored file in non-Git checkpoint restore.
fn verify_nongit_restore_write_target(root: &Path, rel: &str) -> Result<(), CodeToolError> {
    verify_no_symlink_ancestors(root, rel)?;
    let components = parse_rel_components(rel, false)?;
    let mut current = root.to_path_buf();
    for comp in &components {
        current.push(comp);
    }
    match std::fs::symlink_metadata(&current) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CodeToolError::PathEscape {
                    path: rel.to_owned(),
                    reason: "refusing to overwrite symlink during checkpoint restore".to_owned(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CodeToolError::io(
                format!("inspecting restore destination '{rel}'"),
                err,
            ));
        }
    }
    Ok(())
}

/// Resolves the existing parent directory of `rel` under `root`, verifying component-wise
/// that no intermediate ancestor is a symlink and that the canonical parent starts with `root`.
/// Returns `Ok(None)` if an intermediate ancestor does not exist on disk.
fn resolve_verified_existing_parent(
    root: &Path,
    rel: &str,
) -> Result<Option<(PathBuf, String)>, CodeToolError> {
    let components = parse_rel_components(rel, false)?;
    let (leaf, parent_comps) = components.split_last().ok_or_else(|| {
        CodeToolError::InvalidPath {
            path: rel.to_owned(),
            reason: "empty relative path".to_owned(),
        }
    })?;

    let mut current = root.to_path_buf();
    for comp in parent_comps {
        current.push(comp);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CodeToolError::PathEscape {
                        path: rel.to_owned(),
                        reason: format!("ancestor directory '{comp}' is a symlink"),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Err(CodeToolError::NotADirectory {
                        path: rel.to_owned(),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(err) => {
                return Err(CodeToolError::io(
                    format!("inspecting ancestor '{comp}' of '{rel}'"),
                    err,
                ));
            }
        }
    }

    let canonical_parent = std::fs::canonicalize(&current).map_err(|err| {
        CodeToolError::io(format!("canonicalizing parent of '{rel}'"), err)
    })?;
    if !canonical_parent.starts_with(root) {
        return Err(CodeToolError::PathEscape {
            path: rel.to_owned(),
            reason: "parent directory escapes workspace root".to_owned(),
        });
    }
    Ok(Some((canonical_parent, leaf.clone())))
}

fn parse_nul_strings(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn parse_name_status_z(bytes: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let parts = parse_nul_strings(bytes);
    let mut i = 0;
    while i < parts.len() {
        let status = &parts[i];
        if (status.starts_with('R') || status.starts_with('C')) && i + 2 < parts.len() {
            let new_path = parts[i + 2].clone();
            map.insert(new_path, status[..1].to_owned());
            i += 3;
        } else if i + 1 < parts.len() {
            let path = parts[i + 1].clone();
            let code = status.chars().next().map(|c| c.to_string()).unwrap_or_else(|| "M".to_owned());
            map.insert(path, code);
            i += 2;
        } else {
            break;
        }
    }
    map
}

fn parse_numstat_z(bytes: &[u8]) -> BTreeMap<String, (usize, usize)> {
    let mut map = BTreeMap::new();
    let records: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut i = 0;
    while i < records.len() {
        let rec = records[i];
        i += 1;
        if rec.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(rec);
        let cols: Vec<&str> = line.splitn(3, '\t').collect();
        if cols.len() != 3 {
            continue;
        }
        let added = cols[0].parse::<usize>().unwrap_or(0);
        let removed = cols[1].parse::<usize>().unwrap_or(0);
        if cols[2].is_empty() {
            // Rename format in `diff --numstat -z`: `<add>\t<del>\t\0<old>\0<new>\0`
            if i + 1 < records.len() {
                let new_path = String::from_utf8_lossy(records[i + 1]).into_owned();
                map.insert(new_path, (added, removed));
                i += 2;
            }
        } else {
            map.insert(cols[2].to_owned(), (added, removed));
        }
    }
    map
}

fn is_protected_restore_rel(rel: &str) -> bool {
    rel.split('/').any(|seg| {
        seg.eq_ignore_ascii_case(".git")
            || seg == WORKTREES_DIR_NAME
            || seg == CHECKPOINT_STORE_DIR_NONGIT
    })
}

fn prune_empty_ancestors(root: &Path, mut dir: Option<&Path>) {
    while let Some(current) = dir {
        if current == root || !current.starts_with(root) {
            break;
        }
        if let Some(name) = current.file_name().and_then(|n| n.to_str())
            && (name.eq_ignore_ascii_case(".git")
                || name == WORKTREES_DIR_NAME
                || name == CHECKPOINT_STORE_DIR_NONGIT)
        {
            break;
        }
        if std::fs::remove_dir(current).is_err() {
            break;
        }
        dir = current.parent();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_git_rename_and_binary_numstat_records() {
        let ns = b"R100\0old/file.rs\0new/file.rs\0M\0src/lib.rs\0";
        let statuses = parse_name_status_z(ns);
        assert_eq!(statuses.get("new/file.rs").map(String::as_str), Some("R"));
        assert_eq!(statuses.get("src/lib.rs").map(String::as_str), Some("M"));

        let num = b"10\t2\t\x00old/file.rs\x00new/file.rs\x00-\t-\tbin.dat\x005\t1\tsrc/lib.rs\x00";
        let stats = parse_numstat_z(num);
        assert_eq!(stats.get("new/file.rs"), Some(&(10, 2)));
        assert_eq!(stats.get("bin.dat"), Some(&(0, 0)));
        assert_eq!(stats.get("src/lib.rs"), Some(&(5, 1)));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_verified_existing_parent_rejects_symlink_ancestor() {
        use std::os::unix::fs::symlink;

        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("victim.txt"), "keep").unwrap();
        let root = TempDir::new().unwrap();
        let canonical_root = std::fs::canonicalize(root.path()).unwrap();
        symlink(outside.path(), canonical_root.join("sub")).unwrap();

        assert!(matches!(
            verify_no_symlink_ancestors(&canonical_root, "sub/victim.txt"),
            Err(CodeToolError::PathEscape { .. })
        ));
        assert!(matches!(
            resolve_verified_existing_parent(&canonical_root, "sub/victim.txt"),
            Err(CodeToolError::PathEscape { .. })
        ));
    }
}
