use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use warpin_harness_core::{
    HarnessError, HarnessRegistry, HarnessTool, ToolContext, ToolDefinition, ToolOutput,
    TrustBoundary,
};

use crate::{
    CodeOutlineRequest, DeleteFileRequest, EditFileRequest, FindFilesRequest, GitDiffRequest,
    GitWorktreeRequest, ReadFileWindowRequest, SearchTextRequest, WorkspaceJail, WriteFileRequest,
    checkpoint_create, checkpoint_list, checkpoint_restore, code_outline, delete_file, edit_file,
    find_files, git_diff, git_status, git_worktree, read_file_window, search_text, write_file,
};

const CODE_MODULE: &str = "code";

#[derive(Debug, Deserialize)]
struct CheckpointCreateInput {
    label: String,
}

#[derive(Debug, Deserialize)]
struct CheckpointRestoreInput {
    checkpoint_id: String,
}

/// Registers all built-in `"code"` module tools into a `HarnessRegistry` bound to `jail`.
/// Returns the number of tools activated (respecting any `--enable` filter on `registry`).
pub fn register_code_tools(
    registry: &mut HarnessRegistry,
    jail: Arc<WorkspaceJail>,
) -> Result<usize, HarnessError> {
    let tools: Vec<Arc<dyn HarnessTool>> = vec![
        Arc::new(FindFilesTool::new(Arc::clone(&jail))),
        Arc::new(SearchTextTool::new(Arc::clone(&jail))),
        Arc::new(ReadFileWindowTool::new(Arc::clone(&jail))),
        Arc::new(CodeOutlineTool::new(Arc::clone(&jail))),
        Arc::new(EditFileTool::new(Arc::clone(&jail))),
        Arc::new(WriteFileTool::new(Arc::clone(&jail))),
        Arc::new(DeleteFileTool::new(Arc::clone(&jail))),
        Arc::new(GitStatusTool::new(Arc::clone(&jail))),
        Arc::new(GitDiffTool::new(Arc::clone(&jail))),
        Arc::new(GitWorktreeTool::new(Arc::clone(&jail))),
        Arc::new(CheckpointCreateTool::new(Arc::clone(&jail))),
        Arc::new(CheckpointListTool::new(Arc::clone(&jail))),
        Arc::new(CheckpointRestoreTool::new(jail)),
    ];

    let mut activated = 0usize;
    for tool in tools {
        if registry.register(tool)? {
            activated += 1;
        }
    }
    Ok(activated)
}

fn parse_input<T: for<'de> Deserialize<'de>>(name: &str, input: Value) -> Result<T, HarnessError> {
    serde_json::from_value(input).map_err(|err| HarnessError::InvalidInput {
        message: format!("invalid {name} input: {err}"),
    })
}

fn serialize_data<T: serde::Serialize>(val: &T) -> Result<Value, HarnessError> {
    serde_json::to_value(val).map_err(|err| HarnessError::ExecutionFailed {
        code: "SERIALIZE_ERROR".to_owned(),
        message: err.to_string(),
    })
}

macro_rules! define_code_tool {
    ($struct_name:ident, $tool_name:literal, $desc:literal, $schema:expr, $exec:expr) => {
        pub struct $struct_name {
            jail: Arc<WorkspaceJail>,
        }

        impl $struct_name {
            pub fn new(jail: Arc<WorkspaceJail>) -> Self {
                Self { jail }
            }
        }

        #[async_trait]
        impl HarnessTool for $struct_name {
            fn definition(&self) -> ToolDefinition {
                ToolDefinition {
                    name: $tool_name.to_owned(),
                    module: CODE_MODULE.to_owned(),
                    description: $desc.to_owned(),
                    input_schema: $schema,
                }
            }

            async fn execute(
                &self,
                ctx: &ToolContext,
                input: Value,
            ) -> Result<ToolOutput, HarnessError> {
                if ctx.cancel.is_cancelled() {
                    return Err(HarnessError::Cancelled);
                }
                let exec_fn: fn(&WorkspaceJail, Value) -> Result<ToolOutput, HarnessError> = $exec;
                exec_fn(&self.jail, input)
            }
        }
    };
}

define_code_tool!(
    FindFilesTool,
    "code.find_files",
    "Discover workspace files respecting .gitignore and .git/info/exclude with cursor pagination",
    json!({
        "type": "object",
        "properties": {
            "subpath": { "type": "string" },
            "glob": { "type": "string" },
            "extension": { "type": "string" },
            "max_results": { "type": "integer", "minimum": 1, "maximum": 1000 },
            "cursor": { "type": "integer", "minimum": 0 },
            "exclude_dirs": { "type": "array", "items": { "type": "string" } },
            "respect_gitignore": { "type": "boolean" }
        }
    }),
    |jail, input| {
        let req: FindFilesRequest = if input.is_null() {
            FindFilesRequest::default()
        } else {
            parse_input("code.find_files", input)?
        };
        let res = find_files(jail, &req).map_err(HarnessError::from)?;
        let mut out = ToolOutput::ok(
            format!("Found {} of {} files", res.files.len(), res.total_matched),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        );
        out.truncated = res.truncated;
        out.next_cursor = res.next_cursor.map(|c| c.to_string());
        Ok(out)
    }
);

define_code_tool!(
    SearchTextTool,
    "code.search_text",
    "Ripgrep-powered literal or regex text search inside workspace jail",
    json!({
        "type": "object",
        "required": ["query"],
        "properties": {
            "query": { "type": "string" },
            "is_regex": { "type": "boolean" },
            "case_sensitive": { "type": "boolean" },
            "file_glob": { "type": "string" },
            "subpath": { "type": "string" },
            "context_lines": { "type": "integer", "minimum": 0, "maximum": 5 },
            "max_matches": { "type": "integer", "minimum": 1, "maximum": 500 },
            "max_line_chars": { "type": "integer", "minimum": 1 }
        }
    }),
    |jail, input| {
        let req: SearchTextRequest = parse_input("code.search_text", input)?;
        let res = search_text(jail, &req).map_err(HarnessError::from)?;
        let mut out = ToolOutput::ok(
            format!(
                "Found {} matches across {} files",
                res.matches.len(),
                res.files_searched
            ),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        );
        out.truncated = res.truncated;
        Ok(out)
    }
);

define_code_tool!(
    ReadFileWindowTool,
    "code.read_file_window",
    "Read a 1-based line window from a workspace file with full-file SHA-256 digest",
    json!({
        "type": "object",
        "required": ["rel_path"],
        "properties": {
            "rel_path": { "type": "string" },
            "start_line": { "type": "integer", "minimum": 1 },
            "end_line": { "type": "integer", "minimum": 1 },
            "max_lines": { "type": "integer", "minimum": 1, "maximum": 800 },
            "max_bytes": { "type": "integer", "minimum": 1, "maximum": 49152 }
        }
    }),
    |jail, input| {
        let req: ReadFileWindowRequest = parse_input("code.read_file_window", input)?;
        let res = read_file_window(jail, &req).map_err(HarnessError::from)?;
        let mut out = ToolOutput::ok(
            format!(
                "Read {} lines {}-{} of {}",
                res.rel_path, res.start_line, res.end_line, res.total_lines
            ),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        );
        out.truncated = res.truncated;
        out.next_cursor = res.next_start_line.map(|n| n.to_string());
        Ok(out)
    }
);

define_code_tool!(
    CodeOutlineTool,
    "code.code_outline",
    "Extract structural code symbols (Rust, TS/JS, Python, Go, Java, Markdown) without an LSP",
    json!({
        "type": "object",
        "required": ["rel_path"],
        "properties": {
            "rel_path": { "type": "string" },
            "language": { "type": "string" },
            "max_symbols": { "type": "integer", "minimum": 1, "maximum": 1000 }
        }
    }),
    |jail, input| {
        let req: CodeOutlineRequest = parse_input("code.code_outline", input)?;
        let res = code_outline(jail, &req).map_err(HarnessError::from)?;
        let mut out = ToolOutput::ok(
            format!(
                "Extracted {} {} symbols from {}",
                res.symbols.len(),
                res.language,
                res.rel_path
            ),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        );
        out.truncated = res.truncated;
        Ok(out)
    }
);

define_code_tool!(
    EditFileTool,
    "code.edit_file",
    "Optimistic-lock atomic multi-hunk file editing with unified diff output",
    json!({
        "type": "object",
        "required": ["rel_path", "edits"],
        "properties": {
            "rel_path": { "type": "string" },
            "expected_sha256": { "type": "string" },
            "edits": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["target", "replacement"],
                    "properties": {
                        "target": { "type": "string" },
                        "replacement": { "type": "string" },
                        "replace_all": { "type": "boolean" }
                    }
                }
            }
        }
    }),
    |jail, input| {
        let req: EditFileRequest = parse_input("code.edit_file", input)?;
        let res = edit_file(jail, &req).map_err(HarnessError::from)?;
        Ok(ToolOutput::ok(
            format!(
                "Edited {} ({} hunks, +{} -{})",
                res.rel_path, res.hunks_applied, res.added_lines, res.removed_lines
            ),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        ))
    }
);

define_code_tool!(
    WriteFileTool,
    "code.write_file",
    "Bounded atomic file create/overwrite inside workspace jail",
    json!({
        "type": "object",
        "required": ["rel_path", "content"],
        "properties": {
            "rel_path": { "type": "string" },
            "content": { "type": "string" },
            "create_only": { "type": "boolean" },
            "expected_sha256": { "type": "string" },
            "max_bytes": { "type": "integer", "minimum": 1 }
        }
    }),
    |jail, input| {
        let req: WriteFileRequest = parse_input("code.write_file", input)?;
        let res = write_file(jail, &req).map_err(HarnessError::from)?;
        Ok(ToolOutput::ok(
            format!(
                "{} {} ({} bytes)",
                if res.created { "Created" } else { "Wrote" },
                res.rel_path,
                res.bytes_written
            ),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        ))
    }
);

define_code_tool!(
    DeleteFileTool,
    "code.delete_file",
    "Safe regular-file or empty-directory deletion inside workspace jail",
    json!({
        "type": "object",
        "required": ["rel_path"],
        "properties": {
            "rel_path": { "type": "string" },
            "expected_sha256": { "type": "string" }
        }
    }),
    |jail, input| {
        let req: DeleteFileRequest = parse_input("code.delete_file", input)?;
        let res = delete_file(jail, &req).map_err(HarnessError::from)?;
        Ok(ToolOutput::ok(
            format!("Deleted {}", res.rel_path),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        ))
    }
);

define_code_tool!(
    GitStatusTool,
    "code.git_status",
    "Read Git branch, HEAD SHA, and staged/unstaged/untracked paths",
    json!({ "type": "object", "properties": {} }),
    |jail, _input| {
        let res = git_status(jail).map_err(HarnessError::from)?;
        Ok(ToolOutput::ok(
            format!(
                "Git status (branch={:?}, clean={})",
                res.branch, res.clean
            ),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        ))
    }
);

define_code_tool!(
    GitDiffTool,
    "code.git_diff",
    "Read bounded Git unified diff (capped at 128 KiB) and per-file stats",
    json!({
        "type": "object",
        "properties": {
            "mode": { "type": "string", "enum": ["unstaged", "staged", "base_ref"] },
            "base_ref": { "type": "string" },
            "paths": { "type": "array", "items": { "type": "string" } },
            "max_bytes": { "type": "integer", "minimum": 1, "maximum": 131072 }
        }
    }),
    |jail, input| {
        let req: GitDiffRequest = if input.is_null() {
            GitDiffRequest::default()
        } else {
            parse_input("code.git_diff", input)?
        };
        let res = git_diff(jail, &req).map_err(HarnessError::from)?;
        let mut out = ToolOutput::ok(
            format!("Git diff across {} files", res.files.len()),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        );
        out.truncated = res.truncated;
        Ok(out)
    }
);

define_code_tool!(
    GitWorktreeTool,
    "code.git_worktree",
    "List, create, or remove linked Git worktrees strictly inside .worktrees/<name>",
    json!({
        "type": "object",
        "required": ["action"],
        "properties": {
            "action": { "type": "string", "enum": ["list", "create", "remove"] },
            "name": { "type": "string" },
            "branch": { "type": "string" },
            "base_ref": { "type": "string" },
            "force": { "type": "boolean" }
        }
    }),
    |jail, input| {
        let req: GitWorktreeRequest = parse_input("code.git_worktree", input)?;
        let res = git_worktree(jail, &req).map_err(HarnessError::from)?;
        Ok(ToolOutput::ok(
            "Git worktree operation completed".to_owned(),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        ))
    }
);

define_code_tool!(
    CheckpointCreateTool,
    "code.checkpoint_create",
    "Create an anonymous-tree checkpoint without dirty commits or touching HEAD/index",
    json!({
        "type": "object",
        "required": ["label"],
        "properties": { "label": { "type": "string" } }
    }),
    |jail, input| {
        let req: CheckpointCreateInput = parse_input("code.checkpoint_create", input)?;
        let res = checkpoint_create(jail, &req.label).map_err(HarnessError::from)?;
        Ok(ToolOutput::ok(
            format!(
                "Created checkpoint {} ({} files)",
                res.checkpoint_id, res.file_count
            ),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        ))
    }
);

define_code_tool!(
    CheckpointListTool,
    "code.checkpoint_list",
    "List workspace checkpoints newest-first",
    json!({ "type": "object", "properties": {} }),
    |jail, _input| {
        let res = checkpoint_list(jail).map_err(HarnessError::from)?;
        Ok(ToolOutput::ok(
            format!("Listed {} checkpoints", res.len()),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        ))
    }
);

define_code_tool!(
    CheckpointRestoreTool,
    "code.checkpoint_restore",
    "Restore working tree from a checkpoint after creating an automatic safety checkpoint",
    json!({
        "type": "object",
        "required": ["checkpoint_id"],
        "properties": { "checkpoint_id": { "type": "string" } }
    }),
    |jail, input| {
        let req: CheckpointRestoreInput = parse_input("code.checkpoint_restore", input)?;
        let res = checkpoint_restore(jail, &req.checkpoint_id).map_err(HarnessError::from)?;
        Ok(ToolOutput::ok(
            format!(
                "Restored checkpoint {} (safety checkpoint: {})",
                res.restored_checkpoint_id, res.safety_checkpoint_id
            ),
            serialize_data(&res)?,
            TrustBoundary::TrustedLocal,
        ))
    }
);
