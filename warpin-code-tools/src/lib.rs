//! Business-blind, cross-platform, zero-shell coding primitives for the Warpin Harness SDK.
//!
//! Modules:
//! - [`jail`]: canonicalized `WorkspaceJail` with `.worktrees/<name>` confinement, symlink-escape
//!   rejection, and `.git` internal write protection.
//! - [`search`]: `.gitignore`-aware `find_files` and ripgrep-powered `search_text`.
//! - [`read`]: streaming SHA-256 `read_file_window` and multi-language zero-LSP `code_outline`.
//! - [`edit`]: optimistic-lock all-or-nothing atomic `edit_file`, `write_file`, and `delete_file`.
//! - [`git`]: zero-shell `git_status`, `git_diff`, `git_worktree`, and anonymous-tree checkpoints.
//! - [`harness_tool`]: pluggable `HarnessTool` adapters registered under module `"code"`.

pub mod edit;
pub mod error;
pub mod git;
pub mod harness_tool;
pub mod jail;
pub mod read;
pub mod search;

pub use edit::{
    DEFAULT_MAX_WRITE_BYTES, DeleteFileRequest, DeleteFileResult, DeletedKind, EditFileRequest,
    EditFileResult, MAX_EDIT_FILE_BYTES, TextEdit, WriteFileRequest, WriteFileResult, delete_file,
    edit_file, write_file,
};
pub use error::CodeToolError;
pub use git::{
    CheckpointRecord, CheckpointRestoreResult, DEFAULT_GIT_DIFF_MAX_BYTES, DiffFileStat,
    GitDiffMode, GitDiffRequest, GitDiffResult, GitStatusResult, GitWorktreeRequest,
    GitWorktreeResult, HARD_GIT_DIFF_MAX_BYTES, WorktreeInfo, checkpoint_create, checkpoint_list,
    checkpoint_restore, git_diff, git_status, git_worktree,
};
pub use harness_tool::{
    CheckpointCreateTool, CheckpointListTool, CheckpointRestoreTool, CodeOutlineTool,
    DeleteFileTool, EditFileTool, FindFilesTool, GitDiffTool, GitStatusTool, GitWorktreeTool,
    ReadFileWindowTool, SearchTextTool, WriteFileTool, register_code_tools,
};
pub use jail::{
    CHECKPOINTS_DIR_NAME, ResolvedPath, WORKTREES_DIR_NAME, WorkspaceJail, validate_worktree_name,
};
pub use read::{
    CodeOutlineRequest, CodeOutlineResult, DEFAULT_OUTLINE_MAX_SYMBOLS, DEFAULT_READ_MAX_BYTES,
    DEFAULT_READ_MAX_LINES, HARD_OUTLINE_MAX_SYMBOLS, HARD_READ_MAX_BYTES, HARD_READ_MAX_LINES,
    MAX_OUTLINE_FILE_BYTES, MAX_OUTLINE_SIGNATURE_CHARS, OutlineSymbol, ReadFileWindowRequest,
    ReadFileWindowResult, code_outline, read_file_window,
};
pub use search::{
    ContextLine, DEFAULT_EXCLUDED_DIRS, DEFAULT_FIND_MAX_RESULTS, DEFAULT_SEARCH_MAX_LINE_CHARS,
    DEFAULT_SEARCH_MAX_MATCHES, FindFilesRequest, FindFilesResult, FoundFile,
    HARD_FIND_MAX_RESULTS, HARD_SEARCH_CONTEXT_LINES, HARD_SEARCH_MAX_LINE_CHARS,
    HARD_SEARCH_MAX_MATCHES, SearchTextRequest, SearchTextResult, TextMatch, find_files,
    search_text,
};
