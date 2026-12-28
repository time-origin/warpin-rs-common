use thiserror::Error;
use warpin_harness_core::HarnessError;

/// Unified error type for all `warpin-code-tools` operations.
#[derive(Debug, Error)]
pub enum CodeToolError {
    #[error("invalid workspace root '{path}': {reason}")]
    InvalidRoot { path: String, reason: String },

    #[error("invalid worktree name '{name}': {reason}")]
    InvalidWorktreeName { name: String, reason: String },

    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("path escapes workspace jail '{path}': {reason}")]
    PathEscape { path: String, reason: String },

    #[error("direct mutation of .git internals is forbidden: '{path}'")]
    GitInternalMutationForbidden { path: String },

    #[error("direct mutation of .warpin-checkpoints store is forbidden: '{path}'")]
    CheckpointStoreMutationForbidden { path: String },

    #[error("path not found: '{path}'")]
    NotFound { path: String },

    #[error("path already exists: '{path}'")]
    AlreadyExists { path: String },

    #[error("not a regular file: '{path}'")]
    NotAFile { path: String },

    #[error("not a directory: '{path}'")]
    NotADirectory { path: String },

    #[error("file is binary or not valid UTF-8: '{path}'")]
    BinaryOrInvalidUtf8 { path: String },

    #[error("sha256 conflict: expected {expected}, actual {actual}")]
    Sha256Conflict { expected: String, actual: String },

    #[error("invalid edit for '{path}': {reason}")]
    InvalidEdit { path: String, reason: String },

    #[error("edit target not found in '{path}' (edit index {edit_index}): {hint}")]
    EditTargetNotFound {
        path: String,
        edit_index: usize,
        hint: String,
    },

    #[error(
        "ambiguous edit target in '{path}' (edit index {edit_index}): matched {matches} occurrences (set replace_all = true or provide more surrounding context)"
    )]
    AmbiguousEditTarget {
        path: String,
        edit_index: usize,
        matches: usize,
    },

    #[error(
        "overlapping edits in '{path}': edit {first_index} [{first_start}..{first_end}) overlaps edit {second_index} [{second_start}..{second_end})"
    )]
    OverlappingEdits {
        path: String,
        first_index: usize,
        first_start: usize,
        first_end: usize,
        second_index: usize,
        second_start: usize,
        second_end: usize,
    },

    #[error("invalid input: {message}")]
    InvalidInput { message: String },

    #[error("size limit exceeded: {actual} bytes exceeds cap of {limit} bytes")]
    SizeLimitExceeded { actual: usize, limit: usize },

    #[error("invalid pattern '{pattern}': {reason}")]
    InvalidPattern { pattern: String, reason: String },

    #[error("not a git repository: '{path}'")]
    NotAGitRepository { path: String },

    #[error("git command failed ({args}): {stderr}")]
    GitCommandFailed { args: String, stderr: String },

    #[error("checkpoint not found: '{checkpoint_id}'")]
    CheckpointNotFound { checkpoint_id: String },

    #[error("io error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

impl CodeToolError {
    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

impl From<CodeToolError> for HarnessError {
    fn from(err: CodeToolError) -> Self {
        match err {
            CodeToolError::PathEscape { .. } => HarnessError::PolicyDenied {
                code: "PATH_ESCAPE".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::GitInternalMutationForbidden { .. } => HarnessError::PolicyDenied {
                code: "GIT_INTERNAL_MUTATION_FORBIDDEN".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::CheckpointStoreMutationForbidden { .. } => {
                HarnessError::PolicyDenied {
                    code: "CHECKPOINT_STORE_MUTATION_FORBIDDEN".to_owned(),
                    message: err.to_string(),
                }
            }
            CodeToolError::InvalidRoot { .. }
            | CodeToolError::InvalidWorktreeName { .. }
            | CodeToolError::InvalidPath { .. }
            | CodeToolError::InvalidEdit { .. }
            | CodeToolError::InvalidInput { .. }
            | CodeToolError::InvalidPattern { .. } => HarnessError::InvalidInput {
                message: err.to_string(),
            },
            CodeToolError::SizeLimitExceeded { .. } => HarnessError::BudgetExceeded {
                message: err.to_string(),
            },
            CodeToolError::Sha256Conflict { .. } => HarnessError::ExecutionFailed {
                code: "SHA256_CONFLICT".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::EditTargetNotFound { .. } => HarnessError::ExecutionFailed {
                code: "EDIT_TARGET_NOT_FOUND".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::AmbiguousEditTarget { .. } => HarnessError::ExecutionFailed {
                code: "AMBIGUOUS_EDIT_TARGET".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::OverlappingEdits { .. } => HarnessError::ExecutionFailed {
                code: "OVERLAPPING_EDITS".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::NotFound { .. } => HarnessError::ExecutionFailed {
                code: "NOT_FOUND".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::AlreadyExists { .. } => HarnessError::ExecutionFailed {
                code: "ALREADY_EXISTS".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::NotAFile { .. } => HarnessError::ExecutionFailed {
                code: "NOT_A_FILE".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::NotADirectory { .. } => HarnessError::ExecutionFailed {
                code: "NOT_A_DIRECTORY".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::BinaryOrInvalidUtf8 { .. } => HarnessError::ExecutionFailed {
                code: "BINARY_OR_INVALID_UTF8".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::NotAGitRepository { .. } => HarnessError::ExecutionFailed {
                code: "NOT_A_GIT_REPOSITORY".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::GitCommandFailed { .. } => HarnessError::ExecutionFailed {
                code: "GIT_COMMAND_FAILED".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::CheckpointNotFound { .. } => HarnessError::ExecutionFailed {
                code: "CHECKPOINT_NOT_FOUND".to_owned(),
                message: err.to_string(),
            },
            CodeToolError::Io { .. } => HarnessError::ExecutionFailed {
                code: "IO_ERROR".to_owned(),
                message: err.to_string(),
            },
        }
    }
}
