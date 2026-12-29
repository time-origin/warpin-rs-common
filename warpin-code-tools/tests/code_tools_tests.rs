use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use serde_json::json;
use tempfile::TempDir;
use warpin_code_tools::{
    CodeOutlineRequest, CodeToolError, DEFAULT_GIT_LOG_LIMIT, DEFAULT_GIT_SUMMARY_MAX_FILES,
    DeleteFileRequest, DeletedKind, EditFileRequest, FindFilesRequest, GitCheckoutRequest,
    GitCommitRequest, GitDiffMode, GitDiffRequest, GitDiscardRequest, GitFetchRequest,
    GitLogRequest, GitPullRequest, GitPushRequest, GitStageRequest, GitStashRequest,
    GitUnstageRequest, GitWorktreeRequest, GitWorktreeResult, HARD_GIT_LOG_LIMIT,
    ReadFileWindowRequest, SearchTextRequest, TextEdit, WorkspaceJail, WriteFileRequest,
    checkpoint_create, checkpoint_list, checkpoint_restore, code_outline, delete_file, edit_file,
    find_files, git_branches, git_checkout, git_commit, git_diff, git_discard, git_fetch, git_init,
    git_log, git_pull, git_push, git_stage, git_stash, git_status, git_summary, git_unstage,
    git_worktree, read_file_window, register_code_tools, search_text, validate_worktree_name,
    write_file,
};
use warpin_harness_core::{HarnessRegistry, ToolContext, ToolStatus};

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Warpin Test")
        .env("GIT_AUTHOR_EMAIL", "test@warpin.io")
        .env("GIT_COMMITTER_NAME", "Warpin Test")
        .env("GIT_COMMITTER_EMAIL", "test@warpin.io")
        .output()
        .expect("git command should spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_git_repo() -> TempDir {
    let dir = TempDir::new().expect("create tempdir");
    run_git(dir.path(), &["init", "-b", "main"]);
    run_git(dir.path(), &["config", "user.name", "Warpin Test"]);
    run_git(dir.path(), &["config", "user.email", "test@warpin.io"]);
    // Disable gpg signing in case host environment has global commit.gpgsign = true.
    run_git(dir.path(), &["config", "commit.gpgsign", "false"]);
    dir
}

// ── 1. WorkspaceJail security tests ──

#[test]
fn jail_rejects_traversal_absolute_nul_and_git_writes() {
    let repo = init_git_repo();
    fs::write(repo.path().join("hello.txt"), "hello\n").unwrap();
    let jail = WorkspaceJail::new(repo.path()).unwrap();

    // Traversal & absolute & Windows drive paths
    for bad in [
        "../outside.txt",
        "sub/../../outside.txt",
        "sub\\..\\..\\outside.txt",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:/Windows/win.ini",
        "C:\\Windows\\win.ini",
    ] {
        let err = jail.resolve_read(bad).unwrap_err();
        assert!(
            matches!(err, CodeToolError::PathEscape { .. }),
            "expected PathEscape for {bad:?}, got {err:?}"
        );
    }

    // NUL bytes, control chars, backslashes, empty/root
    for bad in ["foo\0bar.txt", "foo\nbar.txt", "a\\b.txt", "", ".", "./"] {
        let err = jail.resolve_write(bad).unwrap_err();
        assert!(
            matches!(err, CodeToolError::InvalidPath { .. }),
            "expected InvalidPath for {bad:?}, got {err:?}"
        );
    }

    // Direct .git internal mutation is forbidden across write/edit/delete
    for git_target in [
        ".git/config",
        ".git/HEAD",
        ".GIT/config",
        ".git/hooks/pre-commit",
        "nested/.git/config",
    ] {
        let w_err = write_file(
            &jail,
            &WriteFileRequest {
                rel_path: git_target.to_owned(),
                content: "pwned".to_owned(),
                create_only: false,
                expected_sha256: None,
                max_bytes: None,
            },
        )
        .unwrap_err();
        assert!(
            matches!(w_err, CodeToolError::GitInternalMutationForbidden { .. }),
            "expected GitInternalMutationForbidden writing {git_target:?}, got {w_err:?}"
        );

        let d_err = delete_file(
            &jail,
            &DeleteFileRequest {
                rel_path: git_target.to_owned(),
                expected_sha256: None,
            },
        )
        .unwrap_err();
        assert!(
            matches!(d_err, CodeToolError::GitInternalMutationForbidden { .. }),
            "expected GitInternalMutationForbidden deleting {git_target:?}, got {d_err:?}"
        );
    }

    // Normal dotfiles like .gitignore and .github/workflows/ci.yml remain writable
    write_file(
        &jail,
        &WriteFileRequest {
            rel_path: ".gitignore".to_owned(),
            content: "target/\n".to_owned(),
            create_only: false,
            expected_sha256: None,
            max_bytes: None,
        },
    )
    .unwrap();
    write_file(
        &jail,
        &WriteFileRequest {
            rel_path: ".github/workflows/ci.yml".to_owned(),
            content: "name: CI\n".to_owned(),
            create_only: true,
            expected_sha256: None,
            max_bytes: None,
        },
    )
    .unwrap();
}

#[cfg(unix)]
#[test]
fn jail_rejects_symlink_escapes_for_existing_and_new_files() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    let secret_file = outside.path().join("secret.txt");
    fs::write(&secret_file, "top-secret\n").unwrap();

    let repo = init_git_repo();
    let jail = WorkspaceJail::new(repo.path()).unwrap();

    // Symlink to outside file
    symlink(&secret_file, repo.path().join("escape_file.txt")).unwrap();
    // Symlink to outside dir
    symlink(outside.path(), repo.path().join("escape_dir")).unwrap();
    // Dangling symlink pointing outside root
    symlink(
        outside.path().join("does_not_exist.txt"),
        repo.path().join("dangling_escape.txt"),
    )
    .unwrap();
    // Symlink pointing to .git/config inside root
    symlink(
        repo.path().join(".git/config"),
        repo.path().join("sneaky_git_config"),
    )
    .unwrap();

    // Reading outside symlink -> PathEscape
    assert!(matches!(
        read_file_window(
            &jail,
            &ReadFileWindowRequest {
                rel_path: "escape_file.txt".to_owned(),
                ..Default::default()
            }
        ),
        Err(CodeToolError::PathEscape { .. })
    ));

    // Creating a NEW file through a symlinked ancestor escaping root -> PathEscape
    assert!(matches!(
        write_file(
            &jail,
            &WriteFileRequest {
                rel_path: "escape_dir/sub/pwned.txt".to_owned(),
                content: "evil".to_owned(),
                create_only: false,
                expected_sha256: None,
                max_bytes: None,
            }
        ),
        Err(CodeToolError::PathEscape { .. })
    ));
    assert!(!outside.path().join("sub/pwned.txt").exists());

    // Writing through dangling outside symlink -> PathEscape
    assert!(matches!(
        write_file(
            &jail,
            &WriteFileRequest {
                rel_path: "dangling_escape.txt".to_owned(),
                content: "evil".to_owned(),
                create_only: false,
                expected_sha256: None,
                max_bytes: None,
            }
        ),
        Err(CodeToolError::PathEscape { .. })
    ));
    assert!(!outside.path().join("does_not_exist.txt").exists());

    // Editing through symlink pointing to .git/config -> GitInternalMutationForbidden
    assert!(matches!(
        edit_file(
            &jail,
            &EditFileRequest {
                rel_path: "sneaky_git_config".to_owned(),
                expected_sha256: None,
                edits: vec![TextEdit {
                    target: "core".to_owned(),
                    replacement: "evil".to_owned(),
                    replace_all: false,
                }],
            }
        ),
        Err(CodeToolError::GitInternalMutationForbidden { .. })
    ));

    // Deleting outside symlink -> PathEscape (and outside file untouched!)
    assert!(matches!(
        delete_file(
            &jail,
            &DeleteFileRequest {
                rel_path: "escape_file.txt".to_owned(),
                expected_sha256: None,
            }
        ),
        Err(CodeToolError::PathEscape { .. })
    ));
    assert!(secret_file.exists());
}

// ── 2. find_files & search_text tests ──

#[test]
fn find_files_respects_gitignore_exclude_sort_and_pagination() {
    let repo = init_git_repo();
    fs::write(repo.path().join(".gitignore"), "*.log\nignored_dir/\n").unwrap();
    fs::create_dir_all(repo.path().join(".git/info")).unwrap();
    fs::write(repo.path().join(".git/info/exclude"), "excluded_local.txt\n").unwrap();

    fs::create_dir_all(repo.path().join("src/nested")).unwrap();
    fs::create_dir_all(repo.path().join("ignored_dir")).unwrap();
    fs::create_dir_all(repo.path().join("target/debug")).unwrap();
    fs::create_dir_all(repo.path().join("node_modules/pkg")).unwrap();

    fs::write(repo.path().join("src/b.rs"), "fn b() {}\n").unwrap();
    fs::write(repo.path().join("src/a.rs"), "fn a() {}\n").unwrap();
    fs::write(repo.path().join("src/nested/c.rs"), "fn c() {}\n").unwrap();
    fs::write(repo.path().join("src/debug.log"), "should be ignored\n").unwrap();
    fs::write(repo.path().join("ignored_dir/x.rs"), "ignored\n").unwrap();
    fs::write(repo.path().join("excluded_local.txt"), "excluded\n").unwrap();
    fs::write(repo.path().join("target/debug/out.rs"), "build artifact\n").unwrap();
    fs::write(repo.path().join("node_modules/pkg/index.js"), "dep\n").unwrap();
    fs::write(repo.path().join("README.md"), "# Demo\n").unwrap();

    let jail = WorkspaceJail::new(repo.path()).unwrap();

    // Default find_files skips .git/, target/, node_modules/, .gitignore, .git/info/exclude
    let all = find_files(&jail, &FindFilesRequest::default()).unwrap();
    let paths: Vec<&str> = all.files.iter().map(|f| f.rel_path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            ".gitignore",
            "README.md",
            "src/a.rs",
            "src/b.rs",
            "src/nested/c.rs"
        ]
    );
    assert!(!all.truncated);
    assert_eq!(all.next_cursor, None);

    // Extension + pagination + cursor
    let page1 = find_files(
        &jail,
        &FindFilesRequest {
            extension: Some(".rs".to_owned()),
            max_results: Some(2),
            cursor: 0,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(page1.total_matched, 3);
    assert!(page1.truncated);
    assert_eq!(page1.next_cursor, Some(2));
    assert_eq!(
        page1
            .files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["src/a.rs", "src/b.rs"]
    );

    let page2 = find_files(
        &jail,
        &FindFilesRequest {
            extension: Some("rs".to_owned()),
            max_results: Some(2),
            cursor: page1.next_cursor.unwrap(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!page2.truncated);
    assert_eq!(page2.next_cursor, None);
    assert_eq!(
        page2
            .files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect::<Vec<_>>(),
        vec!["src/nested/c.rs"]
    );

    // Subpath still respects root `.gitignore` (`src/debug.log` excluded)
    let sub = find_files(
        &jail,
        &FindFilesRequest {
            subpath: Some("src".to_owned()),
            glob: Some("*.rs".to_owned()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(sub.total_matched, 3);

    // Custom exclude_dirs allows inspecting `target/` when explicitly opted in
    let with_target = find_files(
        &jail,
        &FindFilesRequest {
            exclude_dirs: Some(vec![".git".to_owned(), "node_modules".to_owned()]),
            glob: Some("target/**/*.rs".to_owned()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(with_target.files.len(), 1);
    assert_eq!(with_target.files[0].rel_path, "target/debug/out.rs");
}

#[test]
fn search_text_supports_literal_regex_context_bounds_and_skips_binary() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/code.rs"),
        "line1\nline2\nlet val = foo.bar[0](x);\nline4\nline5\nfn ALPHA_beta() {}\n",
    )
    .unwrap();
    // Binary file containing a matching prefix followed by NUL byte
    fs::write(
        dir.path().join("src/blob.bin"),
        b"foo.bar[0](x)\n\x00\x01\x02binary payload",
    )
    .unwrap();
    // Very long line to verify max_line_chars truncation
    fs::write(
        dir.path().join("src/long.txt"),
        format!("needle_{}\n", "x".repeat(500)),
    )
    .unwrap();

    let jail = WorkspaceJail::new(dir.path()).unwrap();

    // Literal search with regex metacharacters + context_lines + binary skip
    let mut lit_req = SearchTextRequest::literal("foo.bar[0](x)");
    lit_req.context_lines = 2;
    let lit = search_text(&jail, &lit_req).unwrap();
    assert_eq!(lit.matches.len(), 1);
    assert_eq!(lit.binary_files_skipped, 1);
    assert!(!lit.truncated);
    let m = &lit.matches[0];
    assert_eq!(m.rel_path, "src/code.rs");
    assert_eq!(m.line_number, 3);
    assert_eq!(m.column, 11);
    assert_eq!(m.before_context.len(), 2);
    assert_eq!(m.before_context[0].line_number, 1);
    assert_eq!(m.before_context[1].line_number, 2);
    assert_eq!(m.after_context.len(), 2);
    assert_eq!(m.after_context[0].line_number, 4);
    assert_eq!(m.after_context[1].line_number, 5);

    // Case-insensitive regex search with file_glob
    let mut rx_req = SearchTextRequest::regex(r"fn\s+alpha_\w+\(\)");
    rx_req.case_sensitive = false;
    rx_req.file_glob = Some("*.rs".to_owned());
    let rx = search_text(&jail, &rx_req).unwrap();
    assert_eq!(rx.matches.len(), 1);
    assert_eq!(rx.matches[0].line_number, 6);

    // Long line truncation
    let mut trunc_req = SearchTextRequest::literal("needle_");
    trunc_req.max_line_chars = Some(40);
    let trunc = search_text(&jail, &trunc_req).unwrap();
    assert_eq!(trunc.matches.len(), 1);
    assert!(trunc.matches[0].line_truncated);
    assert!(trunc.matches[0].line.ends_with("..."));
    assert_eq!(trunc.matches[0].line.chars().count(), 43);

    // max_matches truncation
    let mut cap_req = SearchTextRequest::regex(r"line\d");
    cap_req.max_matches = Some(2);
    let cap = search_text(&jail, &cap_req).unwrap();
    assert_eq!(cap.matches.len(), 2);
    assert!(cap.truncated);
}

// ── 3. read_file_window & code_outline tests ──

#[test]
fn read_file_window_pagination_sha256_and_byte_caps() {
    let dir = TempDir::new().unwrap();
    let lines: Vec<String> = (1..=950).map(|i| format!("line-{i:04}")).collect();
    let full_text = format!("{}\n", lines.join("\n"));
    fs::write(dir.path().join("big.txt"), &full_text).unwrap();
    fs::write(dir.path().join("empty.txt"), "").unwrap();
    fs::write(dir.path().join("bin.dat"), b"\x89PNG\r\n\x1a\n\x00\x00").unwrap();

    let jail = WorkspaceJail::new(dir.path()).unwrap();

    // First window hits hard 800-line cap
    let w1 = read_file_window(
        &jail,
        &ReadFileWindowRequest {
            rel_path: "big.txt".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(w1.start_line, 1);
    assert_eq!(w1.end_line, 800);
    assert_eq!(w1.total_lines, 950);
    assert_eq!(w1.byte_size, full_text.len() as u64);
    assert!(w1.truncated);
    assert_eq!(w1.next_start_line, Some(801));

    // Second window reads remainder and returns the IDENTICAL full-file SHA-256
    let w2 = read_file_window(
        &jail,
        &ReadFileWindowRequest {
            rel_path: "big.txt".to_owned(),
            start_line: w1.next_start_line,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(w2.start_line, 801);
    assert_eq!(w2.end_line, 950);
    assert!(!w2.truncated);
    assert_eq!(w2.next_start_line, None);
    assert_eq!(w1.file_sha256, w2.file_sha256);

    // Byte cap stops cleanly and returns next_start_line
    let wb = read_file_window(
        &jail,
        &ReadFileWindowRequest {
            rel_path: "big.txt".to_owned(),
            start_line: Some(1),
            end_line: Some(100),
            max_bytes: Some(35),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(wb.truncated);
    assert_eq!(wb.end_line, 3); // 3 * 10 bytes = 30 <= 35, 4th line would be 40 > 35
    assert_eq!(wb.next_start_line, Some(4));

    // Empty file
    let empty = read_file_window(
        &jail,
        &ReadFileWindowRequest {
            rel_path: "empty.txt".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(empty.total_lines, 0);
    assert_eq!(empty.end_line, 0);
    assert!(!empty.truncated);
    assert_eq!(
        empty.file_sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // Binary rejection
    assert!(matches!(
        read_file_window(
            &jail,
            &ReadFileWindowRequest {
                rel_path: "bin.dat".to_owned(),
                ..Default::default()
            }
        ),
        Err(CodeToolError::BinaryOrInvalidUtf8 { .. })
    ));
}

#[test]
fn code_outline_extracts_symbols_across_six_languages() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("lib.rs"),
        r#"// fn commented_out() {}
/* nested /* fn also_ignored() {} */ */
pub mod inner;
pub const MAX_ITEMS: usize = 64;
pub type Alias = Vec<String>;
pub struct Widget { id: u64 }
pub enum State { Ready, Busy }
pub trait Runner {
    fn run(&self);
}
impl Runner for Widget {
    pub const fn version() -> u32 { 1 }
    pub async fn execute(&self) {}
}
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("app.ts"),
        r#"// export function ignored() {}
export interface Config {
    port: number;
}
export type Mode = "fast" | "safe";
export const DEFAULT_PORT = 8080;
export class Server {
    start() {
        const localOnly = 1;
    }
}
export async function boot(cfg: Config) {}
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("worker.py"),
        r#""""
def inside_docstring():
    pass
"""
class JobRunner:
    def __init__(self):
        pass

    async def run_job(self, job_id: str):
        return job_id

def helper():
    return 42
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("main.go"),
        r#"package main

type Service struct {
    Name string
}

type Handler interface {
    Serve()
}

func (s *Service) Start() error {
    return nil
}

func main() {}
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("Model.java"),
        r#"package io.warpin;

public sealed interface Node {}
public record Point(int x, int y) implements Node {}
public enum Color { RED, BLUE }
public final class Canvas {}
"#,
    )
    .unwrap();

    fs::write(
        dir.path().join("GUIDE.md"),
        r#"# Overview

```bash
# Not a heading inside fence
```

## Architecture
### Workspace Jail
"#,
    )
    .unwrap();

    let jail = WorkspaceJail::new(dir.path()).unwrap();

    let rs = code_outline(
        &jail,
        &CodeOutlineRequest {
            rel_path: "lib.rs".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rs.language, "rust");
    let rs_pairs: Vec<(&str, &str)> = rs
        .symbols
        .iter()
        .map(|s| (s.kind.as_str(), s.name.as_str()))
        .collect();
    assert_eq!(
        rs_pairs,
        vec![
            ("mod", "inner"),
            ("const", "MAX_ITEMS"),
            ("type", "Alias"),
            ("struct", "Widget"),
            ("enum", "State"),
            ("trait", "Runner"),
            ("fn", "run"),
            ("impl", "Runner for Widget"),
            ("fn", "version"),
            ("fn", "execute"),
        ]
    );

    let ts = code_outline(
        &jail,
        &CodeOutlineRequest {
            rel_path: "app.ts".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
    let ts_pairs: Vec<(&str, &str)> = ts
        .symbols
        .iter()
        .map(|s| (s.kind.as_str(), s.name.as_str()))
        .collect();
    assert_eq!(
        ts_pairs,
        vec![
            ("interface", "Config"),
            ("type", "Mode"),
            ("const", "DEFAULT_PORT"),
            ("class", "Server"),
            ("function", "boot"),
        ]
    );

    let py = code_outline(
        &jail,
        &CodeOutlineRequest {
            rel_path: "worker.py".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
    let py_pairs: Vec<(&str, &str)> = py
        .symbols
        .iter()
        .map(|s| (s.kind.as_str(), s.name.as_str()))
        .collect();
    assert_eq!(
        py_pairs,
        vec![
            ("class", "JobRunner"),
            ("def", "__init__"),
            ("def", "run_job"),
            ("def", "helper"),
        ]
    );

    let go = code_outline(
        &jail,
        &CodeOutlineRequest {
            rel_path: "main.go".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
    let go_pairs: Vec<(&str, &str)> = go
        .symbols
        .iter()
        .map(|s| (s.kind.as_str(), s.name.as_str()))
        .collect();
    assert_eq!(
        go_pairs,
        vec![
            ("type", "Service"),
            ("type", "Handler"),
            ("func", "Start"),
            ("func", "main"),
        ]
    );

    let java = code_outline(
        &jail,
        &CodeOutlineRequest {
            rel_path: "Model.java".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
    let java_pairs: Vec<(&str, &str)> = java
        .symbols
        .iter()
        .map(|s| (s.kind.as_str(), s.name.as_str()))
        .collect();
    assert_eq!(
        java_pairs,
        vec![
            ("interface", "Node"),
            ("record", "Point"),
            ("enum", "Color"),
            ("class", "Canvas"),
        ]
    );

    let md = code_outline(
        &jail,
        &CodeOutlineRequest {
            rel_path: "GUIDE.md".to_owned(),
            max_symbols: Some(2),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(md.truncated);
    assert_eq!(md.symbols.len(), 2);
    assert_eq!(md.symbols[0].kind, "h1");
    assert_eq!(md.symbols[0].name, "Overview");
    assert_eq!(md.symbols[1].kind, "h2");
    assert_eq!(md.symbols[1].name, "Architecture");
}

// ── 4. edit_file, write_file, delete_file tests ──

#[test]
fn edit_file_atomic_multihunk_optimistic_lock_and_all_or_nothing_validation() {
    let dir = TempDir::new().unwrap();
    let original = "alpha beta gamma\nfoo = 1\nfoo = 1\nomega\n";
    let file_path = dir.path().join("sample.rs");
    fs::write(&file_path, original).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let jail = WorkspaceJail::new(dir.path()).unwrap();
    let read = read_file_window(
        &jail,
        &ReadFileWindowRequest {
            rel_path: "sample.rs".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. SHA-256 conflict -> ZERO disk write
    let conflict = edit_file(
        &jail,
        &EditFileRequest {
            rel_path: "sample.rs".to_owned(),
            expected_sha256: Some("0".repeat(64)),
            edits: vec![TextEdit {
                target: "omega".to_owned(),
                replacement: "OMEGA".to_owned(),
                replace_all: false,
            }],
        },
    )
    .unwrap_err();
    assert!(matches!(
        conflict,
        CodeToolError::Sha256Conflict { ref actual, .. } if actual == &read.file_sha256
    ));
    assert_eq!(fs::read_to_string(&file_path).unwrap(), original);

    // 2. Ambiguous target when replace_all == false -> ZERO disk write
    let ambig = edit_file(
        &jail,
        &EditFileRequest {
            rel_path: "sample.rs".to_owned(),
            expected_sha256: Some(read.file_sha256.clone()),
            edits: vec![
                TextEdit {
                    target: "omega".to_owned(),
                    replacement: "OMEGA".to_owned(),
                    replace_all: false,
                },
                TextEdit {
                    target: "foo = 1".to_owned(),
                    replacement: "foo = 2".to_owned(),
                    replace_all: false,
                },
            ],
        },
    )
    .unwrap_err();
    assert!(matches!(
        ambig,
        CodeToolError::AmbiguousEditTarget {
            edit_index: 1,
            matches: 2,
            ..
        }
    ));
    assert_eq!(fs::read_to_string(&file_path).unwrap(), original);

    // 3. Overlapping byte spans across edits -> ZERO disk write
    let overlap = edit_file(
        &jail,
        &EditFileRequest {
            rel_path: "sample.rs".to_owned(),
            expected_sha256: Some(read.file_sha256.clone()),
            edits: vec![
                TextEdit {
                    target: "alpha beta".to_owned(),
                    replacement: "A B".to_owned(),
                    replace_all: false,
                },
                TextEdit {
                    target: "beta gamma".to_owned(),
                    replacement: "B G".to_owned(),
                    replace_all: false,
                },
            ],
        },
    )
    .unwrap_err();
    assert!(matches!(overlap, CodeToolError::OverlappingEdits { .. }));
    assert_eq!(fs::read_to_string(&file_path).unwrap(), original);

    // 4. Missing target -> ZERO disk write
    let missing = edit_file(
        &jail,
        &EditFileRequest {
            rel_path: "sample.rs".to_owned(),
            expected_sha256: Some(read.file_sha256.clone()),
            edits: vec![TextEdit {
                target: "nonexistent".to_owned(),
                replacement: "x".to_owned(),
                replace_all: false,
            }],
        },
    )
    .unwrap_err();
    assert!(matches!(missing, CodeToolError::EditTargetNotFound { .. }));
    assert_eq!(fs::read_to_string(&file_path).unwrap(), original);

    // 5. Valid atomic multi-hunk edit with replace_all = true
    let ok = edit_file(
        &jail,
        &EditFileRequest {
            rel_path: "sample.rs".to_owned(),
            expected_sha256: Some(read.file_sha256.clone()),
            edits: vec![
                TextEdit {
                    target: "foo = 1".to_owned(),
                    replacement: "foo = 2".to_owned(),
                    replace_all: true,
                },
                TextEdit {
                    target: "omega".to_owned(),
                    replacement: "omega_1\nomega_2".to_owned(),
                    replace_all: false,
                },
            ],
        },
    )
    .unwrap();
    assert_eq!(ok.before_sha256, read.file_sha256);
    assert_ne!(ok.before_sha256, ok.after_sha256);
    assert_eq!(ok.hunks_applied, 3);
    assert_eq!(ok.removed_lines, 3);
    assert_eq!(ok.added_lines, 4);
    assert!(ok.unified_diff.contains("--- a/sample.rs"));
    assert!(ok.unified_diff.contains("+++ b/sample.rs"));
    assert!(ok.unified_diff.contains("+omega_2"));
    assert_eq!(
        fs::read_to_string(&file_path).unwrap(),
        "alpha beta gamma\nfoo = 2\nfoo = 2\nomega_1\nomega_2\n"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "atomic rename must preserve Unix mode");
    }
}

#[test]
fn write_file_and_delete_file_enforces_caps_create_only_and_sha256() {
    let dir = TempDir::new().unwrap();
    let jail = WorkspaceJail::new(dir.path()).unwrap();

    // Size cap enforcement
    assert!(matches!(
        write_file(
            &jail,
            &WriteFileRequest {
                rel_path: "huge.txt".to_owned(),
                content: "abcdef".to_owned(),
                create_only: false,
                expected_sha256: None,
                max_bytes: Some(3),
            }
        ),
        Err(CodeToolError::SizeLimitExceeded {
            actual: 6,
            limit: 3
        })
    ));

    // Create nested file
    let created = write_file(
        &jail,
        &WriteFileRequest {
            rel_path: "nested/dir/file.txt".to_owned(),
            content: "hello\n".to_owned(),
            create_only: true,
            expected_sha256: None,
            max_bytes: None,
        },
    )
    .unwrap();
    assert!(created.created);
    assert_eq!(created.bytes_written, 6);
    assert!(created.unified_diff.contains("+hello"));

    // create_only rejects overwrite
    assert!(matches!(
        write_file(
            &jail,
            &WriteFileRequest {
                rel_path: "nested/dir/file.txt".to_owned(),
                content: "overwrite\n".to_owned(),
                create_only: true,
                expected_sha256: None,
                max_bytes: None,
            }
        ),
        Err(CodeToolError::AlreadyExists { .. })
    ));

    // delete_file refuses non-empty directory
    assert!(matches!(
        delete_file(
            &jail,
            &DeleteFileRequest {
                rel_path: "nested/dir".to_owned(),
                expected_sha256: None,
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));

    // delete_file rejects wrong sha256 without deleting
    assert!(matches!(
        delete_file(
            &jail,
            &DeleteFileRequest {
                rel_path: "nested/dir/file.txt".to_owned(),
                expected_sha256: Some("f".repeat(64)),
            }
        ),
        Err(CodeToolError::Sha256Conflict { .. })
    ));
    assert!(dir.path().join("nested/dir/file.txt").exists());

    // delete_file succeeds with exact sha256, then deletes empty directory
    let del_file = delete_file(
        &jail,
        &DeleteFileRequest {
            rel_path: "nested/dir/file.txt".to_owned(),
            expected_sha256: Some(created.after_sha256),
        },
    )
    .unwrap();
    assert_eq!(del_file.deleted_kind, DeletedKind::File);

    let del_dir = delete_file(
        &jail,
        &DeleteFileRequest {
            rel_path: "nested/dir".to_owned(),
            expected_sha256: None,
        },
    )
    .unwrap();
    assert_eq!(del_dir.deleted_kind, DeletedKind::EmptyDirectory);
}

// ── 5. git_status, git_diff, git_worktree, and anonymous-tree checkpoint tests ──

#[test]
fn git_status_and_git_diff_report_stats_and_cap_diff_bytes() {
    let repo = init_git_repo();
    fs::write(repo.path().join("a.txt"), "one\ntwo\nthree\n").unwrap();
    fs::write(repo.path().join("b.txt"), "alpha\nbeta\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);

    // Modify unstaged, stage another, add untracked
    fs::write(repo.path().join("a.txt"), "one\ntwo-edited\nthree\nfour\n").unwrap();
    fs::write(repo.path().join("b.txt"), "alpha\nbeta-staged\n").unwrap();
    run_git(repo.path(), &["add", "b.txt"]);
    fs::write(repo.path().join("untracked.txt"), "hi\n").unwrap();

    let jail = WorkspaceJail::new(repo.path()).unwrap();
    let status = git_status(&jail).unwrap();
    assert_eq!(status.branch.as_deref(), Some("main"));
    assert!(status.head_sha.is_some());
    assert!(!status.clean);
    assert_eq!(status.staged, vec!["b.txt"]);
    assert_eq!(status.unstaged, vec!["a.txt"]);
    assert_eq!(status.untracked, vec!["untracked.txt"]);

    let unstaged_diff = git_diff(&jail, &GitDiffRequest::default()).unwrap();
    assert!(!unstaged_diff.truncated);
    assert_eq!(unstaged_diff.files.len(), 1);
    assert_eq!(unstaged_diff.files[0].path, "a.txt");
    assert_eq!(unstaged_diff.files[0].status, "M");
    assert_eq!(unstaged_diff.files[0].added, 2);
    assert_eq!(unstaged_diff.files[0].removed, 1);

    let staged_diff = git_diff(
        &jail,
        &GitDiffRequest {
            mode: GitDiffMode::Staged,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(staged_diff.files.len(), 1);
    assert_eq!(staged_diff.files[0].path, "b.txt");

    // Diff truncation cap + option-injection guard
    let capped = git_diff(
        &jail,
        &GitDiffRequest {
            mode: GitDiffMode::BaseRef,
            base_ref: Some("HEAD".to_owned()),
            max_bytes: Some(40),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(capped.truncated);
    assert!(capped.unified_diff.len() <= 40);
    assert_eq!(capped.files.len(), 2);

    assert!(matches!(
        git_diff(
            &jail,
            &GitDiffRequest {
                mode: GitDiffMode::BaseRef,
                base_ref: Some("--output=/tmp/evil".to_owned()),
                ..Default::default()
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));
}

#[test]
fn git_worktree_enforces_strict_dot_worktrees_and_info_exclude() {
    let repo = init_git_repo();
    fs::write(repo.path().join("README.md"), "hello\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);

    let jail = WorkspaceJail::new(repo.path()).unwrap();

    // Invalid worktree names rejected
    for bad in ["", "../escape", ".hidden", "-dash", "a/b", &"a".repeat(65)] {
        assert!(
            matches!(
                validate_worktree_name(bad),
                Err(CodeToolError::InvalidWorktreeName { .. })
            ),
            "expected InvalidWorktreeName for {bad:?}"
        );
    }

    // Create linked worktree strictly under `.worktrees/wt-1`
    let created = git_worktree(
        &jail,
        &GitWorktreeRequest::Create {
            name: "wt-1".to_owned(),
            branch: Some("feat/wt-1".to_owned()),
            base_ref: None,
        },
    )
    .unwrap();
    match created {
        GitWorktreeResult::Created { worktree } => {
            assert_eq!(worktree.name.as_deref(), Some("wt-1"));
            assert_eq!(worktree.rel_path.as_deref(), Some(".worktrees/wt-1"));
            assert_eq!(worktree.branch.as_deref(), Some("feat/wt-1"));
            assert!(!worktree.is_main);
        }
        other => panic!("expected Created, got {other:?}"),
    }

    // `.git/info/exclude` contains `.worktrees/`
    let exclude_content = fs::read_to_string(repo.path().join(".git/info/exclude")).unwrap();
    assert!(
        exclude_content
            .lines()
            .any(|l| l.trim() == ".worktrees/"),
        ".git/info/exclude must contain .worktrees/"
    );

    // WorkspaceJail::with_worktree confines strictly to `.worktrees/wt-1`
    let wt_jail = WorkspaceJail::with_worktree(repo.path(), ".worktrees/wt-1").unwrap();
    assert!(wt_jail.repo_root().is_some());
    assert!(matches!(
        WorkspaceJail::with_worktree(repo.path(), "other/wt-1"),
        Err(CodeToolError::PathEscape { .. })
    ));

    // List shows both main and linked worktree
    let listed = git_worktree(&jail, &GitWorktreeRequest::List).unwrap();
    match listed {
        GitWorktreeResult::Listed { worktrees } => {
            assert_eq!(worktrees.len(), 2);
            assert!(worktrees.iter().any(|w| w.is_main));
            assert!(
                worktrees
                    .iter()
                    .any(|w| !w.is_main && w.name.as_deref() == Some("wt-1"))
            );
        }
        other => panic!("expected Listed, got {other:?}"),
    }

    // Remove linked worktree cleanly
    let removed = git_worktree(
        &jail,
        &GitWorktreeRequest::Remove {
            name: "wt-1".to_owned(),
            force: false,
        },
    )
    .unwrap();
    assert!(matches!(
        removed,
        GitWorktreeResult::Removed { ref name, ref rel_path }
            if name == "wt-1" && rel_path == ".worktrees/wt-1"
    ));
    assert!(!repo.path().join(".worktrees/wt-1").exists());
}

#[test]
fn anonymous_tree_checkpoint_create_and_restore_preserves_head_index_ignored_and_worktrees() {
    let repo = init_git_repo();
    fs::write(repo.path().join(".gitignore"), "target/\nnode_modules/\n").unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(repo.path().join("src/lib.rs"), "pub fn v1() -> i32 { 1 }\n").unwrap();
    fs::write(repo.path().join("README.md"), "# Initial\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial commit"]);

    // Add a linked worktree and gitignored build cache files
    let jail = WorkspaceJail::new(repo.path()).unwrap();
    git_worktree(
        &jail,
        &GitWorktreeRequest::Create {
            name: "wt-keep".to_owned(),
            branch: None,
            base_ref: None,
        },
    )
    .unwrap();
    fs::write(repo.path().join(".worktrees/wt-keep/keep.txt"), "keep-me\n").unwrap();
    fs::create_dir_all(repo.path().join("target/debug")).unwrap();
    fs::write(repo.path().join("target/debug/cache.bin"), b"build-cache-v1").unwrap();

    // Also stage a deliberate change in user's real `.git/index` and snapshot its raw bytes
    fs::write(repo.path().join("staged_only.txt"), "staged-v1\n").unwrap();
    run_git(repo.path(), &["add", "staged_only.txt"]);
    let real_index_before = fs::read(repo.path().join(".git/index")).unwrap();
    let head_before = run_git(repo.path(), &["rev-parse", "HEAD"]);
    let commit_count_before = run_git(repo.path(), &["rev-list", "--count", "HEAD"]);
    assert_eq!(commit_count_before, "1");

    // 1. Create checkpoint
    let cp1 = checkpoint_create(&jail, "before-refactor").unwrap();
    assert_eq!(cp1.label, "before-refactor");
    assert_eq!(cp1.base_head.as_deref(), Some(head_before.as_str()));
    assert_eq!(cp1.file_count, 4); // .gitignore, README.md, src/lib.rs, staged_only.txt
    assert!(cp1.changed_files.contains(&"staged_only.txt".to_owned()));
    // Real index and HEAD untouched!
    assert_eq!(fs::read(repo.path().join(".git/index")).unwrap(), real_index_before);
    assert_eq!(run_git(repo.path(), &["rev-parse", "HEAD"]), head_before);
    assert_eq!(run_git(repo.path(), &["rev-list", "--count", "HEAD"]), "1");

    // 2. Heavily mutate working tree: edit tracked file, delete tracked file, add new files,
    //    and add a new gitignored build artifact!
    fs::write(repo.path().join("src/lib.rs"), "pub fn v2_broken() {}\n").unwrap();
    fs::remove_file(repo.path().join("README.md")).unwrap();
    fs::write(repo.path().join("src/extra.rs"), "pub fn extra() {}\n").unwrap();
    fs::create_dir_all(repo.path().join("new_dir/sub")).unwrap();
    fs::write(repo.path().join("new_dir/sub/temp.rs"), "// temp\n").unwrap();
    fs::write(repo.path().join("target/debug/new_artifact.bin"), b"keep-ignored").unwrap();

    // 3. Restore cp1
    let restored = checkpoint_restore(&jail, &cp1.checkpoint_id).unwrap();
    assert_eq!(restored.restored_checkpoint_id, cp1.checkpoint_id);
    assert_eq!(restored.restored_tree_sha, cp1.tree_sha);
    assert_eq!(restored.head_sha.as_deref(), Some(head_before.as_str()));
    assert!(restored.removed_files.contains(&"src/extra.rs".to_owned()));
    assert!(restored.removed_files.contains(&"new_dir/sub/temp.rs".to_owned()));
    assert!(restored.restored_files.contains(&"src/lib.rs".to_owned()));
    assert!(restored.restored_files.contains(&"README.md".to_owned()));

    // Exact tree restoration verified!
    assert_eq!(
        fs::read_to_string(repo.path().join("src/lib.rs")).unwrap(),
        "pub fn v1() -> i32 { 1 }\n"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join("README.md")).unwrap(),
        "# Initial\n"
    );
    assert!(!repo.path().join("src/extra.rs").exists());
    assert!(!repo.path().join("new_dir/sub/temp.rs").exists());
    assert!(!repo.path().join("new_dir").exists());

    // Protected / gitignored paths 100% preserved!
    assert_eq!(
        fs::read(repo.path().join("target/debug/cache.bin")).unwrap(),
        b"build-cache-v1"
    );
    assert_eq!(
        fs::read(repo.path().join("target/debug/new_artifact.bin")).unwrap(),
        b"keep-ignored"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join(".worktrees/wt-keep/keep.txt")).unwrap(),
        "keep-me\n"
    );

    // HEAD commit hash, commit count, and real `.git/index` are 100% UNCHANGED!
    assert_eq!(run_git(repo.path(), &["rev-parse", "HEAD"]), head_before);
    assert_eq!(run_git(repo.path(), &["rev-list", "--count", "HEAD"]), "1");
    assert_eq!(fs::read(repo.path().join(".git/index")).unwrap(), real_index_before);

    // checkpoint_list returns newest-first: automatic safety checkpoint is first, cp1 is second!
    let list = checkpoint_list(&jail).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].checkpoint_id, restored.safety_checkpoint_id);
    assert_eq!(
        list[0].label,
        format!("auto-before-restore-{}", cp1.checkpoint_id)
    );
    assert_eq!(list[1].checkpoint_id, cp1.checkpoint_id);

    // Restoring the safety checkpoint brings back the pre-restore edits!
    checkpoint_restore(&jail, &restored.safety_checkpoint_id).unwrap();
    assert_eq!(
        fs::read_to_string(repo.path().join("src/lib.rs")).unwrap(),
        "pub fn v2_broken() {}\n"
    );
    assert!(repo.path().join("src/extra.rs").exists());
    assert!(!repo.path().join("README.md").exists());
    assert_eq!(run_git(repo.path(), &["rev-list", "--count", "HEAD"]), "1");
}

#[test]
fn non_git_checkpoint_fallback_roundtrips_and_self_ignores() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("main.txt"), "v1\n").unwrap();
    let jail = WorkspaceJail::new(dir.path()).unwrap();

    let cp = checkpoint_create(&jail, "plain-v1").unwrap();
    assert!(cp.base_head.is_none());
    assert_eq!(cp.file_count, 1);
    assert_eq!(
        fs::read_to_string(dir.path().join(".warpin-checkpoints/.gitignore")).unwrap(),
        "*\n"
    );

    // find_files excludes .warpin-checkpoints/
    let found = find_files(&jail, &FindFilesRequest::default()).unwrap();
    assert_eq!(found.files.len(), 1);
    assert_eq!(found.files[0].rel_path, "main.txt");

    fs::write(dir.path().join("main.txt"), "v2\n").unwrap();
    fs::write(dir.path().join("added.txt"), "new\n").unwrap();

    let restored = checkpoint_restore(&jail, &cp.checkpoint_id).unwrap();
    assert_eq!(fs::read_to_string(dir.path().join("main.txt")).unwrap(), "v1\n");
    assert!(!dir.path().join("added.txt").exists());
    assert_eq!(restored.removed_files, vec!["added.txt"]);
    assert_eq!(restored.restored_files, vec!["main.txt"]);

    let list = checkpoint_list(&jail).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].checkpoint_id, restored.safety_checkpoint_id);
}

#[tokio::test]
async fn harness_registry_registers_and_executes_code_module_tools() {
    let dir = TempDir::new().unwrap();
    let jail = Arc::new(WorkspaceJail::new(dir.path()).unwrap());

    // Module filtering: disabled when only "web" is enabled
    let mut web_only = HarnessRegistry::from_enable_flag("web");
    assert_eq!(register_code_tools(&mut web_only, Arc::clone(&jail)).unwrap(), 0);

    // Enabled under "code"
    let mut registry = HarnessRegistry::from_enable_flag("code");
    let count = register_code_tools(&mut registry, jail).unwrap();
    assert_eq!(count, 13);

    let ctx = ToolContext::default();
    let w = registry
        .execute(
            "code.write_file",
            &ctx,
            json!({ "rel_path": "src/demo.rs", "content": "pub fn hi() -> i32 { 1 }\n" }),
        )
        .await
        .unwrap();
    assert_eq!(w.status, ToolStatus::Ok);
    let sha = w.data["after_sha256"].as_str().unwrap().to_owned();

    let e = registry
        .execute(
            "code.edit_file",
            &ctx,
            json!({
                "rel_path": "src/demo.rs",
                "expected_sha256": sha,
                "edits": [{ "target": "{ 1 }", "replacement": "{ 42 }" }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(e.status, ToolStatus::Ok);

    let outline = registry
        .execute(
            "code.code_outline",
            &ctx,
            json!({ "rel_path": "src/demo.rs" }),
        )
        .await
        .unwrap();
    assert_eq!(outline.data["symbols"][0]["name"], "hi");
}

#[test]
fn read_window_utf8_single_line_cut_and_edit_crlf_hint() {
    let dir = TempDir::new().unwrap();
    // Single line with multi-byte UTF-8 characters exceeding max_bytes
    fs::write(dir.path().join("utf8.txt"), "你好世界Rust编程测试\n").unwrap();
    // CRLF file for missing-target hint test
    fs::write(dir.path().join("crlf.txt"), "line1\r\nline2\r\n").unwrap();

    let jail = WorkspaceJail::new(dir.path()).unwrap();

    let cut = read_file_window(
        &jail,
        &ReadFileWindowRequest {
            rel_path: "utf8.txt".to_owned(),
            max_bytes: Some(7), // lands mid-char inside 3-byte UTF-8; must floor cleanly to 6 bytes ("你好")
            ..Default::default()
        },
    )
    .unwrap();
    assert!(cut.truncated);
    assert_eq!(cut.content, "你好");
    assert_eq!(cut.end_line, 1);

    let err = edit_file(
        &jail,
        &EditFileRequest {
            rel_path: "crlf.txt".to_owned(),
            expected_sha256: None,
            edits: vec![TextEdit {
                target: "line1\nline2".to_owned(),
                replacement: "replaced".to_owned(),
                replace_all: false,
            }],
        },
    )
    .unwrap_err();
    match err {
        CodeToolError::EditTargetNotFound { hint, .. } => {
            assert!(
                hint.contains("CRLF"),
                "expected CRLF hint, got: {hint}"
            );
        }
        other => panic!("expected EditTargetNotFound, got {other:?}"),
    }

    // Empty edits list and empty target rejected with ZERO write
    assert!(matches!(
        edit_file(
            &jail,
            &EditFileRequest {
                rel_path: "crlf.txt".to_owned(),
                expected_sha256: None,
                edits: vec![],
            }
        ),
        Err(CodeToolError::InvalidEdit { .. })
    ));
    assert!(matches!(
        edit_file(
            &jail,
            &EditFileRequest {
                rel_path: "crlf.txt".to_owned(),
                expected_sha256: None,
                edits: vec![TextEdit {
                    target: String::new(),
                    replacement: "x".to_owned(),
                    replace_all: false,
                }],
            }
        ),
        Err(CodeToolError::InvalidEdit { .. })
    ));
}

#[test]
fn unborn_git_repo_status_and_checkpoint_roundtrip() {
    let repo = init_git_repo();
    fs::write(repo.path().join("init.rs"), "fn start() {}\n").unwrap();
    // Unignored `.worktrees/` dir should still be excluded by checkpoints cleanly
    fs::create_dir_all(repo.path().join(".worktrees/scratch")).unwrap();
    fs::write(repo.path().join(".worktrees/scratch/note.txt"), "stay\n").unwrap();

    let jail = WorkspaceJail::new(repo.path()).unwrap();
    let status = git_status(&jail).unwrap();
    assert_eq!(status.branch.as_deref(), Some("main"));
    assert!(status.head_sha.is_none());
    assert!(status.untracked.contains(&"init.rs".to_owned()));

    let cp = checkpoint_create(&jail, "unborn-initial").unwrap();
    assert!(cp.base_head.is_none());
    assert_eq!(cp.file_count, 1);

    fs::write(repo.path().join("init.rs"), "fn mutated() {}\n").unwrap();
    fs::write(repo.path().join("added.rs"), "fn added() {}\n").unwrap();

    let restored = checkpoint_restore(&jail, &cp.checkpoint_id).unwrap();
    assert!(restored.head_sha.is_none());
    assert_eq!(
        fs::read_to_string(repo.path().join("init.rs")).unwrap(),
        "fn start() {}\n"
    );
    assert!(!repo.path().join("added.rs").exists());
    // Unignored `.worktrees/scratch/note.txt` was NOT touched!
    assert_eq!(
        fs::read_to_string(repo.path().join(".worktrees/scratch/note.txt")).unwrap(),
        "stay\n"
    );
}

// ── 6. Wave 2 security audit regression tests (P0 #1, P0 #2, P1 #5, P2) ──

#[test]
fn p0_subdir_jail_never_escapes_to_parent_git_repo() {
    let repo = init_git_repo();
    fs::write(repo.path().join("root_secret.txt"), "root-v1\n").unwrap();
    fs::create_dir_all(repo.path().join("pkg_a/src")).unwrap();
    fs::write(repo.path().join("pkg_a/src/app.rs"), "pub fn v1() {}\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial monorepo"]);

    // Root the jail strictly at the subdirectory `<repo>/pkg_a`
    let sub_jail = WorkspaceJail::new(repo.path().join("pkg_a")).unwrap();

    // Git tools must NOT walk up into the ancestor Git repository
    assert!(matches!(
        git_status(&sub_jail),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_diff(&sub_jail, &GitDiffRequest::default()),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_worktree(&sub_jail, &GitWorktreeRequest::List),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_worktree(
            &sub_jail,
            &GitWorktreeRequest::Create {
                name: "escape-wt".to_owned(),
                branch: None,
                base_ref: None,
            }
        ),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(!repo.path().join(".worktrees").exists());

    // Checkpoints safely fall back to jail-confined `<repo>/pkg_a/.warpin-checkpoints/`
    let cp = checkpoint_create(&sub_jail, "pkg-a-v1").unwrap();
    assert!(cp.base_head.is_none());
    assert_eq!(cp.file_count, 1);
    assert!(!repo.path().join(".git/warpin-checkpoints").exists());

    // Mutate BOTH parent repo files and subdirectory files
    fs::write(repo.path().join("root_secret.txt"), "root-v2\n").unwrap();
    fs::write(repo.path().join("parent_added.txt"), "must-stay\n").unwrap();
    fs::write(repo.path().join("pkg_a/src/app.rs"), "pub fn v2() {}\n").unwrap();
    fs::write(repo.path().join("pkg_a/inside_added.txt"), "remove-me\n").unwrap();

    // Restore operates strictly inside `<repo>/pkg_a` — parent repo is 100% untouched!
    checkpoint_restore(&sub_jail, &cp.checkpoint_id).unwrap();
    assert_eq!(
        fs::read_to_string(repo.path().join("pkg_a/src/app.rs")).unwrap(),
        "pub fn v1() {}\n"
    );
    assert!(!repo.path().join("pkg_a/inside_added.txt").exists());
    assert_eq!(
        fs::read_to_string(repo.path().join("root_secret.txt")).unwrap(),
        "root-v2\n"
    );
    assert!(repo.path().join("parent_added.txt").exists());

    // Direct `WorkspaceJail::new` on a linked worktree (without `repo_root` authorization)
    // must NOT be allowed to mutate the parent repo via `git_worktree`
    let root_jail = WorkspaceJail::new(repo.path()).unwrap();
    git_worktree(
        &root_jail,
        &GitWorktreeRequest::Create {
            name: "wt-sub".to_owned(),
            branch: None,
            base_ref: None,
        },
    )
    .unwrap();
    let isolated_wt_jail = WorkspaceJail::new(repo.path().join(".worktrees/wt-sub")).unwrap();
    assert!(matches!(
        git_worktree(&isolated_wt_jail, &GitWorktreeRequest::List),
        Err(CodeToolError::PathEscape { .. })
    ));
    // Whereas an explicitly authorized `WorkspaceJail::with_worktree` succeeds
    let auth_wt_jail = WorkspaceJail::with_worktree(repo.path(), ".worktrees/wt-sub").unwrap();
    assert!(git_worktree(&auth_wt_jail, &GitWorktreeRequest::List).is_ok());
}

#[test]
fn p0_nongit_checkpoint_protects_store_and_rejects_tampered_manifests() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("app.txt"), "v1\n").unwrap();
    let jail = WorkspaceJail::new(dir.path()).unwrap();

    let cp = checkpoint_create(&jail, "v1").unwrap();

    // WorkspaceJail blocks direct mutation of `.warpin-checkpoints`
    for target in [
        ".warpin-checkpoints/index.json",
        ".WARPIN-CHECKPOINTS/index.json",
        ".warpin-checkpoints/trees/evil.json",
    ] {
        assert!(
            matches!(
                write_file(
                    &jail,
                    &WriteFileRequest {
                        rel_path: target.to_owned(),
                        content: "tampered".to_owned(),
                        create_only: false,
                        expected_sha256: None,
                        max_bytes: None,
                    }
                ),
                Err(CodeToolError::CheckpointStoreMutationForbidden { .. })
            ),
            "expected CheckpointStoreMutationForbidden for write {target:?}"
        );
        assert!(
            matches!(
                delete_file(
                    &jail,
                    &DeleteFileRequest {
                        rel_path: target.to_owned(),
                        expected_sha256: None,
                    }
                ),
                Err(CodeToolError::CheckpointStoreMutationForbidden { .. })
            ),
            "expected CheckpointStoreMutationForbidden for delete {target:?}"
        );
    }

    let store = dir.path().join(".warpin-checkpoints");
    let orig_index = fs::read_to_string(store.join("index.json")).unwrap();
    let tree_path = store.join("trees").join(format!("{}.json", cp.tree_sha));
    let orig_tree = fs::read_to_string(&tree_path).unwrap();

    // 1. Tampered traversal `tree_sha` in `index.json` -> rejected before path join
    let bad_index = orig_index.replace(&cp.tree_sha, "../../outside");
    fs::write(store.join("index.json"), &bad_index).unwrap();
    assert!(matches!(
        checkpoint_restore(&jail, &cp.checkpoint_id),
        Err(CodeToolError::InvalidInput { .. })
    ));
    fs::write(store.join("index.json"), &orig_index).unwrap();

    // 2. Tampered traversal `rel_path` in tree manifest -> PathEscape
    let bad_rel_tree = orig_tree.replace("\"app.txt\"", "\"../../escaped.txt\"");
    fs::write(&tree_path, &bad_rel_tree).unwrap();
    assert!(matches!(
        checkpoint_restore(&jail, &cp.checkpoint_id),
        Err(CodeToolError::PathEscape { .. })
    ));

    // 3. Tampered traversal `blob_sha256` in tree manifest -> InvalidInput
    let tree_json: serde_json::Value = serde_json::from_str(&orig_tree).unwrap();
    let real_blob_sha = tree_json["entries"][0]["blob_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let bad_blob_tree = orig_tree.replace(&real_blob_sha, "../outside_blob");
    fs::write(&tree_path, &bad_blob_tree).unwrap();
    assert!(matches!(
        checkpoint_restore(&jail, &cp.checkpoint_id),
        Err(CodeToolError::InvalidInput { .. })
    ));

    // 4. Tampered blob bytes failing SHA-256 verification -> Sha256Conflict
    fs::write(&tree_path, &orig_tree).unwrap();
    let blob_path = store.join("blobs").join(&real_blob_sha);
    fs::write(&blob_path, b"corrupted payload").unwrap();
    assert!(matches!(
        checkpoint_restore(&jail, &cp.checkpoint_id),
        Err(CodeToolError::Sha256Conflict { .. })
    ));
}

#[cfg(unix)]
#[test]
fn p0_nongit_checkpoint_restore_blocks_symlink_dir_and_leaf_escapes() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    let victim = outside.path().join("victim.txt");
    fs::write(&victim, "outside-secret\n").unwrap();

    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub/file.txt"), "checkpoint-data\n").unwrap();
    let jail = WorkspaceJail::new(dir.path()).unwrap();

    let cp = checkpoint_create(&jail, "before-symlink-attack").unwrap();

    // Attack 1: replace `sub/` directory with symlink pointing outside jail
    fs::remove_dir_all(dir.path().join("sub")).unwrap();
    symlink(outside.path(), dir.path().join("sub")).unwrap();

    assert!(matches!(
        checkpoint_restore(&jail, &cp.checkpoint_id),
        Err(CodeToolError::PathEscape { .. })
    ));
    assert!(!outside.path().join("file.txt").exists());
    assert_eq!(fs::read_to_string(&victim).unwrap(), "outside-secret\n");

    // Attack 2: restore real `sub/` directory, but replace `sub/file.txt` with symlink to `victim`
    fs::remove_file(dir.path().join("sub")).unwrap();
    fs::create_dir_all(dir.path().join("sub")).unwrap();
    symlink(&victim, dir.path().join("sub/file.txt")).unwrap();

    assert!(matches!(
        checkpoint_restore(&jail, &cp.checkpoint_id),
        Err(CodeToolError::PathEscape { .. })
    ));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "outside-secret\n");
}

#[cfg(unix)]
#[test]
fn p1_git_checkpoint_restore_blocks_symlink_ancestor_escape() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    let outside_file = outside.path().join("data.txt");
    fs::write(&outside_file, "outside-untouched\n").unwrap();

    let repo = init_git_repo();
    fs::create_dir_all(repo.path().join("sub")).unwrap();
    fs::write(repo.path().join("sub/data.txt"), "repo-v1\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);

    let jail = WorkspaceJail::new(repo.path()).unwrap();
    let cp = checkpoint_create(&jail, "v1").unwrap();

    // Replace `sub/` with a symlink pointing outside the repository
    fs::remove_dir_all(repo.path().join("sub")).unwrap();
    symlink(outside.path(), repo.path().join("sub")).unwrap();

    assert!(matches!(
        checkpoint_restore(&jail, &cp.checkpoint_id),
        Err(CodeToolError::PathEscape { .. })
    ));
    assert_eq!(
        fs::read_to_string(&outside_file).unwrap(),
        "outside-untouched\n"
    );
}

#[test]
fn p2_git_ref_whitespace_and_dangling_worktree_guards() {
    let repo = init_git_repo();
    fs::write(repo.path().join("a.txt"), "hello\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);

    let jail = WorkspaceJail::new(repo.path()).unwrap();

    // Leading/trailing whitespace in git refs must be rejected explicitly
    for bad_ref in [" HEAD", "HEAD ", "\tHEAD", "HEAD\n"] {
        assert!(matches!(
            git_diff(
                &jail,
                &GitDiffRequest {
                    mode: GitDiffMode::BaseRef,
                    base_ref: Some(bad_ref.to_owned()),
                    ..Default::default()
                }
            ),
            Err(CodeToolError::InvalidInput { .. })
        ));
    }

    assert!(matches!(
        git_worktree(
            &jail,
            &GitWorktreeRequest::Create {
                name: "wt-ws".to_owned(),
                branch: Some(" feat/ws".to_owned()),
                base_ref: None,
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::create_dir_all(repo.path().join(".worktrees")).unwrap();
        symlink(
            repo.path().join("nonexistent_target"),
            repo.path().join(".worktrees/dangling-wt"),
        )
        .unwrap();
        assert!(matches!(
            git_worktree(
                &jail,
                &GitWorktreeRequest::Create {
                    name: "dangling-wt".to_owned(),
                    branch: None,
                    base_ref: None,
                }
            ),
            Err(CodeToolError::AlreadyExists { .. })
        ));
        assert!(matches!(
            git_worktree(
                &jail,
                &GitWorktreeRequest::Remove {
                    name: "dangling-wt".to_owned(),
                    force: true,
                }
            ),
            Err(CodeToolError::PathEscape { .. })
        ));
    }
}

// ── 7. Full Local Git Workbench v0.2.0 Lifecycle & Security Tests ──

fn configure_test_git_identity(dir: &Path) {
    run_git(dir, &["config", "user.name", "Warpin Test"]);
    run_git(dir, &["config", "user.email", "test@warpin.io"]);
    run_git(dir, &["config", "commit.gpgsign", "false"]);
}

#[test]
fn git_workbench_full_bare_remote_lifecycle() {
    // 1. Bare remote repository
    let bare = TempDir::new().unwrap();
    run_git(bare.path(), &["init", "--bare", "-b", "main"]);
    let bare_url = bare.path().to_string_lossy().into_owned();

    // 2. Non-git directory -> git_summary returns cleanly with is_git_repo == false
    let repo_a = TempDir::new().unwrap();
    let jail_a = WorkspaceJail::new(repo_a.path()).unwrap();
    let non_git = git_summary(&jail_a).unwrap();
    assert!(!non_git.is_git_repo);
    assert!(non_git.clean);
    assert!(non_git.branch.is_none());
    assert!(non_git.changed_files.is_empty());

    // 3. git_init strictly initializes jail_a and refuses re-initialization
    let init_res = git_init(&jail_a).unwrap();
    assert!(init_res.initialized);
    assert!(!init_res.branch.is_empty());
    assert!(matches!(
        git_init(&jail_a),
        Err(CodeToolError::AlreadyExists { .. })
    ));

    // Standardize default branch to `main` and identity for deterministic assertions
    run_git(repo_a.path(), &["symbolic-ref", "HEAD", "refs/heads/main"]);
    configure_test_git_identity(repo_a.path());

    // 4. Unborn repo: git_summary, git_log, git_branches, git_stage & git_unstage all work cleanly
    let unborn_sum = git_summary(&jail_a).unwrap();
    assert!(unborn_sum.is_git_repo);
    assert_eq!(unborn_sum.branch.as_deref(), Some("main"));
    assert!(!unborn_sum.detached_head);
    assert!(unborn_sum.head_sha.is_none());
    assert!(unborn_sum.short_sha.is_none());
    assert!(unborn_sum.clean);

    let unborn_log = git_log(&jail_a, &GitLogRequest::default()).unwrap();
    assert!(unborn_log.commits.is_empty());

    let unborn_branches = git_branches(&jail_a).unwrap();
    assert_eq!(unborn_branches.current.as_deref(), Some("main"));
    assert!(unborn_branches.local.is_empty());

    // Stage and unstage files on unborn HEAD without deleting them from disk
    fs::write(repo_a.path().join("README.md"), "# Demo\n").unwrap();
    fs::create_dir_all(repo_a.path().join("src")).unwrap();
    fs::write(repo_a.path().join("src/lib.rs"), "pub fn v1() -> i32 { 1 }\n").unwrap();

    let stg = git_stage(
        &jail_a,
        &GitStageRequest {
            paths: vec!["README.md".to_owned()],
            all: false,
        },
    )
    .unwrap();
    assert_eq!(stg.staged_count, 1);

    let dirty_unborn = git_summary(&jail_a).unwrap();
    assert_eq!(dirty_unborn.staged_count, 1);
    assert_eq!(dirty_unborn.untracked_count, 1);
    assert!(!dirty_unborn.clean);

    let unstg_one = git_unstage(
        &jail_a,
        &GitUnstageRequest {
            paths: vec!["README.md".to_owned()],
            all: false,
        },
    )
    .unwrap();
    assert_eq!(unstg_one.staged_count, 0);
    assert!(repo_a.path().join("README.md").exists());

    // Stage all & unstage all on unborn HEAD
    let stg_all = git_stage(
        &jail_a,
        &GitStageRequest {
            paths: vec![],
            all: true,
        },
    )
    .unwrap();
    assert_eq!(stg_all.staged_count, 2);
    let unstg_all = git_unstage(
        &jail_a,
        &GitUnstageRequest {
            paths: vec![],
            all: true,
        },
    )
    .unwrap();
    assert_eq!(unstg_all.staged_count, 0);
    assert!(repo_a.path().join("src/lib.rs").exists());

    // 5. git_commit rejects empty / whitespace-only messages, succeeds with stage_all + UTF-8 + leading dash
    for bad_msg in ["", "   ", "\n\t  ", "bad\0msg"] {
        assert!(matches!(
            git_commit(
                &jail_a,
                &GitCommitRequest {
                    message: bad_msg.to_owned(),
                    stage_all: true,
                }
            ),
            Err(CodeToolError::InvalidInput { .. })
        ));
    }

    let c1 = git_commit(
        &jail_a,
        &GitCommitRequest {
            message: "- feat: 初始化核心模块".to_owned(),
            stage_all: true,
        },
    )
    .unwrap();
    assert_eq!(c1.branch.as_deref(), Some("main"));
    assert_eq!(c1.short_sha.len(), 7);
    assert!(c1.commit_sha.starts_with(&c1.short_sha));

    // 6. Add bare remote and push with set_upstream: true
    run_git(repo_a.path(), &["remote", "add", "origin", &bare_url]);
    let push1 = git_push(
        &jail_a,
        &GitPushRequest {
            remote: Some("origin".to_owned()),
            branch: Some("main".to_owned()),
            set_upstream: true,
        },
    )
    .unwrap();
    assert!(push1.ok);

    let sum_a_after_push = git_summary(&jail_a).unwrap();
    assert_eq!(sum_a_after_push.upstream.as_deref(), Some("origin/main"));
    assert_eq!(sum_a_after_push.ahead, 0);
    assert_eq!(sum_a_after_push.behind, 0);
    assert_eq!(sum_a_after_push.remotes, vec!["origin"]);
    assert!(sum_a_after_push.clean);

    // 7. Clone into repo_b from bare remote
    let repo_b_parent = TempDir::new().unwrap();
    let repo_b_dir = repo_b_parent.path().join("clone_b");
    run_git(
        repo_b_parent.path(),
        &["clone", &bare_url, repo_b_dir.to_str().unwrap()],
    );
    configure_test_git_identity(&repo_b_dir);
    let jail_b = WorkspaceJail::new(&repo_b_dir).unwrap();

    let log_b_initial = git_log(&jail_b, &GitLogRequest::default()).unwrap();
    assert_eq!(log_b_initial.commits.len(), 1);
    assert_eq!(log_b_initial.commits[0].sha, c1.commit_sha);
    assert_eq!(log_b_initial.commits[0].subject, "- feat: 初始化核心模块");

    // 8. Push 2 more commits on main from repo_a, plus a new feature branch (testing auto-upstream!)
    fs::write(repo_a.path().join("src/lib.rs"), "pub fn v2() -> i32 { 2 }\n").unwrap();
    git_commit(
        &jail_a,
        &GitCommitRequest {
            message: "feat: commit two".to_owned(),
            stage_all: true,
        },
    )
    .unwrap();
    fs::write(repo_a.path().join("src/lib.rs"), "pub fn v3() -> i32 { 3 }\n").unwrap();
    let c3 = git_commit(
        &jail_a,
        &GitCommitRequest {
            message: "feat: commit three".to_owned(),
            stage_all: true,
        },
    )
    .unwrap();

    // Before pushing: ahead == 2, behind == 0
    let sum_a_ahead = git_summary(&jail_a).unwrap();
    assert_eq!(sum_a_ahead.ahead, 2);
    assert_eq!(sum_a_ahead.behind, 0);

    let push_main = git_push(&jail_a, &GitPushRequest::default()).unwrap();
    assert!(push_main.ok);

    // Create feature branch from HEAD~1 and push with set_upstream: false -> auto-upstream sets origin/feat/alpha!
    let co_feat = git_checkout(
        &jail_a,
        &GitCheckoutRequest {
            branch: "feat/alpha".to_owned(),
            create: true,
            start_point: Some("HEAD~1".to_owned()),
        },
    )
    .unwrap();
    assert!(co_feat.created);
    assert_eq!(co_feat.branch, "feat/alpha");
    fs::write(repo_a.path().join("feature.txt"), "alpha\n").unwrap();
    git_commit(
        &jail_a,
        &GitCommitRequest {
            message: "feat: alpha branch".to_owned(),
            stage_all: true,
        },
    )
    .unwrap();
    let push_feat = git_push(&jail_a, &GitPushRequest::default()).unwrap();
    assert!(push_feat.ok);
    let sum_feat = git_summary(&jail_a).unwrap();
    assert_eq!(sum_feat.upstream.as_deref(), Some("origin/feat/alpha"));

    // Switch repo_a back to main
    let co_back = git_checkout(
        &jail_a,
        &GitCheckoutRequest {
            branch: "main".to_owned(),
            create: false,
            start_point: None,
        },
    )
    .unwrap();
    assert!(!co_back.created);
    assert_eq!(co_back.branch, "main");
    assert_eq!(co_back.head_sha.as_deref(), Some(c3.commit_sha.as_str()));

    // 9. repo_b: git_fetch(prune: true) updates ahead/behind and remote branches!
    let fetch_b = git_fetch(
        &jail_b,
        &GitFetchRequest {
            remote: Some("origin".to_owned()),
            prune: true,
        },
    )
    .unwrap();
    assert!(fetch_b.ok);

    let sum_b_behind = git_summary(&jail_b).unwrap();
    assert_eq!(sum_b_behind.ahead, 0);
    assert_eq!(sum_b_behind.behind, 2);

    let branches_b = git_branches(&jail_b).unwrap();
    assert_eq!(branches_b.current.as_deref(), Some("main"));
    let main_b = branches_b.local.iter().find(|b| b.name == "main").unwrap();
    assert!(main_b.is_current);
    assert_eq!(main_b.upstream.as_deref(), Some("origin/main"));
    assert_eq!(main_b.ahead, 0);
    assert_eq!(main_b.behind, 2);
    assert_eq!(main_b.subject, "- feat: 初始化核心模块");
    assert!(branches_b.remote.contains(&"origin/main".to_owned()));
    assert!(branches_b.remote.contains(&"origin/feat/alpha".to_owned()));

    // Pull with ff_only: true brings repo_b up to date cleanly
    let pull_b = git_pull(
        &jail_b,
        &GitPullRequest {
            remote: Some("origin".to_owned()),
            branch: Some("main".to_owned()),
            rebase: false,
            ff_only: true,
        },
    )
    .unwrap();
    assert!(pull_b.ok);
    let sum_b_synced = git_summary(&jail_b).unwrap();
    assert_eq!(sum_b_synced.behind, 0);
    assert_eq!(sum_b_synced.head_sha.as_deref(), Some(c3.commit_sha.as_str()));

    // 10. Diverge repo_a and repo_b: verify non-ff git_push is REJECTED (never --force!), then pull --rebase succeeds
    fs::write(repo_b_dir.join("from_b.txt"), "from b\n").unwrap();
    git_commit(
        &jail_b,
        &GitCommitRequest {
            message: "chore: add from_b".to_owned(),
            stage_all: true,
        },
    )
    .unwrap();
    git_push(&jail_b, &GitPushRequest::default()).unwrap();

    fs::write(repo_a.path().join("from_a.txt"), "from a\n").unwrap();
    git_commit(
        &jail_a,
        &GitCommitRequest {
            message: "chore: add from_a".to_owned(),
            stage_all: true,
        },
    )
    .unwrap();
    // Non-fast-forward push MUST fail because git_push never uses --force!
    assert!(matches!(
        git_push(&jail_a, &GitPushRequest::default()),
        Err(CodeToolError::GitCommandFailed { .. })
    ));

    // Fetch + verify both ahead=1 and behind=1
    git_fetch(
        &jail_a,
        &GitFetchRequest {
            remote: None,
            prune: true,
        },
    )
    .unwrap();
    let diverged = git_summary(&jail_a).unwrap();
    assert_eq!(diverged.ahead, 1);
    assert_eq!(diverged.behind, 1);

    // Pull with rebase=true replays repo_a commit cleanly on top of origin/main
    let pull_rebase = git_pull(
        &jail_a,
        &GitPullRequest {
            remote: None,
            branch: None,
            rebase: true,
            ff_only: false,
        },
    )
    .unwrap();
    assert!(pull_rebase.ok);
    assert!(repo_a.path().join("from_a.txt").exists());
    assert!(repo_a.path().join("from_b.txt").exists());
    let post_rebase = git_summary(&jail_a).unwrap();
    assert_eq!(post_rebase.ahead, 1);
    assert_eq!(post_rebase.behind, 0);

    // 11. git_checkout refuses to overwrite a file whose name is not an existing branch
    fs::write(repo_a.path().join("README.md"), "# Uncommitted edit\n").unwrap();
    assert!(matches!(
        git_checkout(
            &jail_a,
            &GitCheckoutRequest {
                branch: "README.md".to_owned(),
                create: false,
                start_point: None,
            }
        ),
        Err(CodeToolError::GitCommandFailed { .. })
    ));
    assert_eq!(
        fs::read_to_string(repo_a.path().join("README.md")).unwrap(),
        "# Uncommitted edit\n"
    );

    // git_checkout refuses to clobber conflicting uncommitted edits on branch switch (never --force!)
    fs::write(repo_a.path().join("src/lib.rs"), "dirty conflict\n").unwrap();
    assert!(matches!(
        git_checkout(
            &jail_a,
            &GitCheckoutRequest {
                branch: "feat/alpha".to_owned(),
                create: false,
                start_point: None,
            }
        ),
        Err(CodeToolError::GitCommandFailed { .. })
    ));
    assert_eq!(
        fs::read_to_string(repo_a.path().join("src/lib.rs")).unwrap(),
        "dirty conflict\n"
    );

    // 12. Stage & unstage on born HEAD (tracked + new file)
    git_discard(
        &jail_a,
        &GitDiscardRequest {
            paths: vec!["README.md".to_owned(), "src/lib.rs".to_owned()],
            include_untracked: false,
        },
    )
    .unwrap();
    fs::write(repo_a.path().join("README.md"), "# Staged edit\n").unwrap();
    fs::write(repo_a.path().join("brand_new.txt"), "new\n").unwrap();
    git_stage(
        &jail_a,
        &GitStageRequest {
            paths: vec!["README.md".to_owned(), "brand_new.txt".to_owned()],
            all: false,
        },
    )
    .unwrap();
    assert_eq!(git_summary(&jail_a).unwrap().staged_count, 2);

    git_unstage(
        &jail_a,
        &GitUnstageRequest {
            paths: vec!["brand_new.txt".to_owned()],
            all: false,
        },
    )
    .unwrap();
    let mid = git_summary(&jail_a).unwrap();
    assert_eq!(mid.staged_count, 1);
    assert_eq!(mid.untracked_count, 1);

    git_unstage(
        &jail_a,
        &GitUnstageRequest {
            paths: vec![],
            all: true,
        },
    )
    .unwrap();
    assert_eq!(git_summary(&jail_a).unwrap().staged_count, 0);
}

#[test]
fn git_stash_log_and_summary_edge_cases() {
    let repo = init_git_repo();
    fs::write(repo.path().join("base.txt"), "v1\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);

    let jail = WorkspaceJail::new(repo.path()).unwrap();

    // 1. Stash lifecycle: List -> Push (with untracked & leading-dash msg) -> Push #2 -> Pop -> Drop
    let empty_list = git_stash(&jail, &GitStashRequest::List).unwrap();
    assert!(empty_list.stashes.is_empty());

    fs::write(repo.path().join("base.txt"), "v1-modified\n").unwrap();
    fs::write(repo.path().join("extra_untracked.txt"), "scratch\n").unwrap();
    let push1 = git_stash(
        &jail,
        &GitStashRequest::Push {
            message: Some("- first wip".to_owned()),
            include_untracked: true,
        },
    )
    .unwrap();
    assert_eq!(push1.action, "push");
    assert_eq!(push1.stashes.len(), 1);
    assert_eq!(push1.stashes[0].index, 0);
    assert_eq!(push1.stashes[0].reference, "stash@{0}");
    assert!(push1.stashes[0].message.contains("- first wip"));
    assert!(!push1.stashes[0].created_at.is_empty());
    assert!(!repo.path().join("extra_untracked.txt").exists());
    assert_eq!(git_summary(&jail).unwrap().stash_count, 1);

    fs::write(repo.path().join("base.txt"), "v2-wip\n").unwrap();
    let push2 = git_stash(
        &jail,
        &GitStashRequest::Push {
            message: Some("second wip".to_owned()),
            include_untracked: false,
        },
    )
    .unwrap();
    assert_eq!(push2.stashes.len(), 2);
    assert_eq!(git_summary(&jail).unwrap().stash_count, 2);

    let pop = git_stash(&jail, &GitStashRequest::Pop { index: Some(0) }).unwrap();
    assert_eq!(pop.action, "pop");
    assert_eq!(pop.stashes.len(), 1);
    assert_eq!(fs::read_to_string(repo.path().join("base.txt")).unwrap(), "v2-wip\n");

    let dropped = git_stash(&jail, &GitStashRequest::Drop { index: 0 }).unwrap();
    assert_eq!(dropped.action, "drop");
    assert!(dropped.stashes.is_empty());
    assert_eq!(git_summary(&jail).unwrap().stash_count, 0);

    // Restore base.txt before log tests
    git_discard(
        &jail,
        &GitDiscardRequest {
            paths: vec!["base.txt".to_owned()],
            include_untracked: false,
        },
    )
    .unwrap();

    // 2. git_log defaults (15), hard cap (50), and zero rejection
    assert!(matches!(
        git_log(&jail, &GitLogRequest { limit: Some(0) }),
        Err(CodeToolError::InvalidInput { .. })
    ));

    // Create 55 fast commits using plumbing commit-tree so test stays sub-second
    let tree_sha = run_git(repo.path(), &["rev-parse", "HEAD^{tree}"]);
    let mut parent = run_git(repo.path(), &["rev-parse", "HEAD"]);
    for n in 2..=56 {
        let msg = format!("commit #{n}");
        parent = run_git(
            repo.path(),
            &["commit-tree", &tree_sha, "-p", &parent, "-m", &msg],
        );
    }
    run_git(repo.path(), &["update-ref", "refs/heads/main", &parent]);

    let default_log = git_log(&jail, &GitLogRequest::default()).unwrap();
    assert_eq!(default_log.commits.len(), DEFAULT_GIT_LOG_LIMIT);
    assert_eq!(default_log.commits[0].subject, "commit #56");
    assert_eq!(default_log.commits[0].author_name, "Warpin Test");
    assert_eq!(default_log.commits[0].short_sha.len(), 7);
    assert!(!default_log.commits[0].committed_at.is_empty());

    let capped_log = git_log(&jail, &GitLogRequest { limit: Some(999) }).unwrap();
    assert_eq!(capped_log.commits.len(), HARD_GIT_LOG_LIMIT);

    // 3. git_summary detached HEAD + >200 changed files truncation
    run_git(repo.path(), &["checkout", "--detach", "HEAD"]);
    let detached = git_summary(&jail).unwrap();
    assert!(detached.detached_head);
    assert!(detached.branch.is_none());
    assert!(detached.head_sha.is_some());
    assert!(detached.short_sha.is_some());

    fs::create_dir_all(repo.path().join("many")).unwrap();
    for idx in 0..(DEFAULT_GIT_SUMMARY_MAX_FILES + 5) {
        fs::write(repo.path().join(format!("many/f_{idx:03}.txt")), "x\n").unwrap();
    }
    let truncated_sum = git_summary(&jail).unwrap();
    assert!(truncated_sum.truncated);
    assert_eq!(truncated_sum.changed_files.len(), DEFAULT_GIT_SUMMARY_MAX_FILES);
    assert_eq!(
        truncated_sum.untracked_count as usize,
        DEFAULT_GIT_SUMMARY_MAX_FILES + 5
    );
    assert!(!truncated_sum.clean);
}

#[test]
fn git_discard_restores_tracked_and_guards_untracked() {
    let repo = init_git_repo();
    fs::write(repo.path().join("tracked.txt"), "original\n").unwrap();
    fs::write(repo.path().join("deleted.txt"), "keep-me\n").unwrap();
    fs::write(repo.path().join("staged_del.txt"), "keep-head\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);

    let jail = WorkspaceJail::new(repo.path()).unwrap();

    // 1. Empty paths MUST be rejected so whole repo is never wiped accidentally
    fs::write(repo.path().join("tracked.txt"), "modified\n").unwrap();
    assert!(matches!(
        git_discard(
            &jail,
            &GitDiscardRequest {
                paths: vec![],
                include_untracked: false,
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));
    assert_eq!(
        fs::read_to_string(repo.path().join("tracked.txt")).unwrap(),
        "modified\n"
    );

    // 2. Untracked file rejected when include_untracked == false (all-or-nothing preflight!)
    fs::create_dir_all(repo.path().join("tmp_dir")).unwrap();
    fs::write(repo.path().join("tmp_dir/untracked.txt"), "scratch\n").unwrap();
    assert!(matches!(
        git_discard(
            &jail,
            &GitDiscardRequest {
                paths: vec!["tracked.txt".to_owned(), "tmp_dir/untracked.txt".to_owned()],
                include_untracked: false,
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));
    // Preflight failure left tracked.txt AND untracked.txt untouched
    assert_eq!(
        fs::read_to_string(repo.path().join("tracked.txt")).unwrap(),
        "modified\n"
    );
    assert!(repo.path().join("tmp_dir/untracked.txt").exists());

    // 3. Restore modified tracked, worktree-deleted tracked, staged-deleted tracked, and delete untracked with opt-in
    fs::remove_file(repo.path().join("deleted.txt")).unwrap();
    run_git(repo.path(), &["rm", "staged_del.txt"]);

    let res = git_discard(
        &jail,
        &GitDiscardRequest {
            paths: vec![
                "tracked.txt".to_owned(),
                "deleted.txt".to_owned(),
                "staged_del.txt".to_owned(),
                "tmp_dir/untracked.txt".to_owned(),
            ],
            include_untracked: true,
        },
    )
    .unwrap();
    assert_eq!(
        res.restored_paths,
        vec!["deleted.txt", "staged_del.txt", "tracked.txt"]
    );
    assert_eq!(res.deleted_untracked_paths, vec!["tmp_dir/untracked.txt"]);
    assert_eq!(
        fs::read_to_string(repo.path().join("tracked.txt")).unwrap(),
        "original\n"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join("deleted.txt")).unwrap(),
        "keep-me\n"
    );
    assert_eq!(
        fs::read_to_string(repo.path().join("staged_del.txt")).unwrap(),
        "keep-head\n"
    );
    assert!(!repo.path().join("tmp_dir/untracked.txt").exists());
    assert!(!repo.path().join("tmp_dir").exists());

    // 4. Non-empty untracked directory refused even with include_untracked == true
    fs::create_dir_all(repo.path().join("nonempty_dir")).unwrap();
    fs::write(repo.path().join("nonempty_dir/file.txt"), "stay\n").unwrap();
    assert!(matches!(
        git_discard(
            &jail,
            &GitDiscardRequest {
                paths: vec!["nonempty_dir".to_owned()],
                include_untracked: true,
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));
    assert!(repo.path().join("nonempty_dir/file.txt").exists());
}

#[test]
fn git_workbench_security_injection_and_jail_confinement() {
    let repo = init_git_repo();
    fs::write(repo.path().join("a.txt"), "v1\n").unwrap();
    fs::create_dir_all(repo.path().join("nested_pkg")).unwrap();
    fs::write(repo.path().join("nested_pkg/app.rs"), "fn main() {}\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);

    let jail = WorkspaceJail::new(repo.path()).unwrap();

    // 1. Remote & ref option injection defense across fetch / pull / push / checkout
    let bad_remotes = [
        "-c",
        "--upload-pack=sh",
        "--receive-pack=sh",
        "-u",
        "../outside",
        "a..b",
        "origin extra",
        "origin\n",
        "ext::sh -c id",
        "file:///etc/passwd",
    ];
    for bad in bad_remotes {
        assert!(
            matches!(
                git_fetch(
                    &jail,
                    &GitFetchRequest {
                        remote: Some(bad.to_owned()),
                        prune: false,
                    }
                ),
                Err(CodeToolError::InvalidInput { .. })
            ),
            "git_fetch must reject remote {bad:?}"
        );
        assert!(
            matches!(
                git_pull(
                    &jail,
                    &GitPullRequest {
                        remote: Some(bad.to_owned()),
                        ..Default::default()
                    }
                ),
                Err(CodeToolError::InvalidInput { .. })
            ),
            "git_pull must reject remote {bad:?}"
        );
        assert!(
            matches!(
                git_push(
                    &jail,
                    &GitPushRequest {
                        remote: Some(bad.to_owned()),
                        ..Default::default()
                    }
                ),
                Err(CodeToolError::InvalidInput { .. })
            ),
            "git_push must reject remote {bad:?}"
        );
    }

    // Unconfigured remote (including local path disguised as remote) is rejected!
    assert!(matches!(
        git_fetch(
            &jail,
            &GitFetchRequest {
                remote: Some("nested_pkg".to_owned()),
                prune: false,
            }
        ),
        Err(CodeToolError::GitCommandFailed { .. })
    ));

    let bad_branches = [
        "-c",
        "--force",
        "-f",
        "+main",
        ":main",
        "main:other",
        "a..b",
        "feat@{0}",
        "feat space",
        "feat\nline",
        ".hidden",
        "feat.lock",
    ];
    for bad in bad_branches {
        assert!(
            matches!(
                git_checkout(
                    &jail,
                    &GitCheckoutRequest {
                        branch: bad.to_owned(),
                        create: true,
                        start_point: None,
                    }
                ),
                Err(CodeToolError::InvalidInput { .. })
            ),
            "git_checkout must reject branch {bad:?}"
        );
        assert!(
            matches!(
                git_push(
                    &jail,
                    &GitPushRequest {
                        remote: None,
                        branch: Some(bad.to_owned()),
                        set_upstream: false,
                    }
                ),
                Err(CodeToolError::InvalidInput { .. })
            ),
            "git_push must reject branch {bad:?}"
        );
        assert!(
            matches!(
                git_pull(
                    &jail,
                    &GitPullRequest {
                        remote: None,
                        branch: Some(bad.to_owned()),
                        ..Default::default()
                    }
                ),
                Err(CodeToolError::InvalidInput { .. })
            ),
            "git_pull must reject branch {bad:?}"
        );
    }

    // Bad start_point & conflicting flags rejected
    assert!(matches!(
        git_checkout(
            &jail,
            &GitCheckoutRequest {
                branch: "valid-branch".to_owned(),
                create: true,
                start_point: Some("--track".to_owned()),
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));
    assert!(matches!(
        git_checkout(
            &jail,
            &GitCheckoutRequest {
                branch: "main".to_owned(),
                create: false,
                start_point: Some("HEAD".to_owned()),
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));
    assert!(matches!(
        git_pull(
            &jail,
            &GitPullRequest {
                rebase: true,
                ff_only: true,
                ..Default::default()
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));

    // 2. Path validation blocks .git, .warpin-checkpoints, .worktrees (case-insensitive!), and .. across stage/unstage/discard
    for bad_path in [
        "../outside.txt",
        "/etc/passwd",
        ".git/config",
        ".GIT/HEAD",
        ".warpin-checkpoints/index.json",
        ".WARPIN-CHECKPOINTS/index.json",
        ".worktrees/wt-1/file.txt",
        ".WORKTREES/wt-1/file.txt",
    ] {
        assert!(
            git_stage(
                &jail,
                &GitStageRequest {
                    paths: vec![bad_path.to_owned()],
                    all: false,
                }
            )
            .is_err(),
            "git_stage must reject {bad_path:?}"
        );
        assert!(
            git_unstage(
                &jail,
                &GitUnstageRequest {
                    paths: vec![bad_path.to_owned()],
                    all: false,
                }
            )
            .is_err(),
            "git_unstage must reject {bad_path:?}"
        );
        assert!(
            git_discard(
                &jail,
                &GitDiscardRequest {
                    paths: vec![bad_path.to_owned()],
                    include_untracked: true,
                }
            )
            .is_err(),
            "git_discard must reject {bad_path:?}"
        );
    }

    // Empty paths with all == false rejected for stage & unstage
    assert!(matches!(
        git_stage(&jail, &GitStageRequest::default()),
        Err(CodeToolError::InvalidInput { .. })
    ));
    assert!(matches!(
        git_unstage(&jail, &GitUnstageRequest::default()),
        Err(CodeToolError::InvalidInput { .. })
    ));

    // 3. Parent-repo jail confinement across ALL new workbench APIs!
    let sub_jail = WorkspaceJail::new(repo.path().join("nested_pkg")).unwrap();
    let sub_summary = git_summary(&sub_jail).unwrap();
    assert!(
        !sub_summary.is_git_repo,
        "subdirectory inside parent git repo must NOT leak parent repo summary"
    );
    assert!(matches!(
        git_branches(&sub_jail),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_checkout(
            &sub_jail,
            &GitCheckoutRequest {
                branch: "escape".to_owned(),
                create: true,
                start_point: None,
            }
        ),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_stage(
            &sub_jail,
            &GitStageRequest {
                paths: vec![],
                all: true,
            }
        ),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_unstage(
            &sub_jail,
            &GitUnstageRequest {
                paths: vec![],
                all: true,
            }
        ),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_commit(
            &sub_jail,
            &GitCommitRequest {
                message: "nope".to_owned(),
                stage_all: true,
            }
        ),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_fetch(&sub_jail, &GitFetchRequest::default()),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_pull(&sub_jail, &GitPullRequest::default()),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_push(&sub_jail, &GitPushRequest::default()),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_stash(&sub_jail, &GitStashRequest::List),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_log(&sub_jail, &GitLogRequest::default()),
        Err(CodeToolError::NotAGitRepository { .. })
    ));
    assert!(matches!(
        git_discard(
            &sub_jail,
            &GitDiscardRequest {
                paths: vec!["app.rs".to_owned()],
                include_untracked: false,
            }
        ),
        Err(CodeToolError::NotAGitRepository { .. })
    ));

    // Symlink escape guard on git_discard untracked deletion
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = TempDir::new().unwrap();
        let victim = outside.path().join("victim.txt");
        fs::write(&victim, "keep-outside\n").unwrap();
        symlink(&victim, repo.path().join("evil_link.txt")).unwrap();
        assert!(matches!(
            git_discard(
                &jail,
                &GitDiscardRequest {
                    paths: vec!["evil_link.txt".to_owned()],
                    include_untracked: true,
                }
            ),
            Err(CodeToolError::PathEscape { .. })
        ));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-outside\n");
    }

    // 4. Malicious `-`-prefixed remote in `.git/config` MUST be rejected by `git_pull` & `git_push`
    //    when resolving the default remote, and slash-containing remotes (`team/origin`) work cleanly!
    let malicious_repo = init_git_repo();
    fs::write(malicious_repo.path().join("x.txt"), "hello\n").unwrap();
    run_git(malicious_repo.path(), &["add", "."]);
    run_git(malicious_repo.path(), &["commit", "-m", "init"]);
    run_git(
        malicious_repo.path(),
        &["config", "remote.--upload-pack=evil.url", "https://example.invalid/repo.git"],
    );
    run_git(
        malicious_repo.path(),
        &["config", "branch.main.remote", "--upload-pack=evil"],
    );
    let malicious_jail = WorkspaceJail::new(malicious_repo.path()).unwrap();
    assert!(matches!(
        git_pull(
            &malicious_jail,
            &GitPullRequest {
                remote: None,
                branch: Some("main".to_owned()),
                rebase: false,
                ff_only: false,
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));
    assert!(matches!(
        git_push(
            &malicious_jail,
            &GitPushRequest {
                remote: None,
                branch: Some("main".to_owned()),
                set_upstream: true,
            }
        ),
        Err(CodeToolError::InvalidInput { .. })
    ));

    // Legitimate slash-containing remote (`team/origin`) resolves cleanly in default remote lookup!
    let slash_bare = TempDir::new().unwrap();
    run_git(slash_bare.path(), &["init", "--bare", "-b", "main"]);
    let slash_bare_url = slash_bare.path().to_string_lossy().into_owned();
    let slash_repo = init_git_repo();
    fs::write(slash_repo.path().join("s.txt"), "v1\n").unwrap();
    run_git(slash_repo.path(), &["add", "."]);
    run_git(slash_repo.path(), &["commit", "-m", "init"]);
    run_git(slash_repo.path(), &["remote", "add", "team/origin", &slash_bare_url]);
    let slash_jail = WorkspaceJail::new(slash_repo.path()).unwrap();
    assert!(
        git_push(
            &slash_jail,
            &GitPushRequest {
                remote: Some("team/origin".to_owned()),
                branch: Some("main".to_owned()),
                set_upstream: true,
            }
        )
        .unwrap()
        .ok
    );
    assert!(
        git_pull(
            &slash_jail,
            &GitPullRequest {
                remote: None,
                branch: Some("main".to_owned()),
                rebase: false,
                ff_only: true,
            }
        )
        .unwrap()
        .ok
    );
}

#[test]
fn git_summary_handles_conflicts_renames_both_staged_and_unstaged_and_prune() {
    let bare = TempDir::new().unwrap();
    run_git(bare.path(), &["init", "--bare", "-b", "main"]);
    let bare_url = bare.path().to_string_lossy().into_owned();

    let repo = init_git_repo();
    fs::write(repo.path().join("shared.txt"), "line1\n").unwrap();
    fs::write(repo.path().join("old_name.txt"), "rename-me\n").unwrap();
    run_git(repo.path(), &["add", "."]);
    run_git(repo.path(), &["commit", "-m", "initial"]);
    run_git(repo.path(), &["remote", "add", "origin", &bare_url]);

    let jail = WorkspaceJail::new(repo.path()).unwrap();
    git_push(
        &jail,
        &GitPushRequest {
            remote: Some("origin".to_owned()),
            branch: Some("main".to_owned()),
            set_upstream: true,
        },
    )
    .unwrap();

    // Create & push temporary branch, then delete it on bare remote and verify fetch --prune removes it
    git_checkout(
        &jail,
        &GitCheckoutRequest {
            branch: "temp/to-prune".to_owned(),
            create: true,
            start_point: None,
        },
    )
    .unwrap();
    git_push(&jail, &GitPushRequest::default()).unwrap();
    git_checkout(
        &jail,
        &GitCheckoutRequest {
            branch: "main".to_owned(),
            create: false,
            start_point: None,
        },
    )
    .unwrap();
    assert!(
        git_branches(&jail)
            .unwrap()
            .remote
            .contains(&"origin/temp/to-prune".to_owned())
    );
    run_git(bare.path(), &["branch", "-D", "temp/to-prune"]);
    git_fetch(
        &jail,
        &GitFetchRequest {
            remote: Some("origin".to_owned()),
            prune: true,
        },
    )
    .unwrap();
    assert!(
        !git_branches(&jail)
            .unwrap()
            .remote
            .contains(&"origin/temp/to-prune".to_owned())
    );

    // Test staged rename + both staged-and-unstaged (MM) in git_summary
    run_git(repo.path(), &["mv", "old_name.txt", "new_name.txt"]);
    fs::write(repo.path().join("shared.txt"), "staged-v2\n").unwrap();
    git_stage(
        &jail,
        &GitStageRequest {
            paths: vec!["shared.txt".to_owned()],
            all: false,
        },
    )
    .unwrap();
    fs::write(repo.path().join("shared.txt"), "unstaged-v3\n").unwrap();

    let sum = git_summary(&jail).unwrap();
    assert_eq!(sum.staged_count, 2);
    assert_eq!(sum.unstaged_count, 1);
    let renamed = sum.changed_files.iter().find(|f| f.path == "new_name.txt").unwrap();
    assert_eq!(renamed.index_status, "R");
    assert!(renamed.staged);
    assert!(!renamed.unstaged);
    let mm = sum.changed_files.iter().find(|f| f.path == "shared.txt").unwrap();
    assert_eq!(mm.index_status, "M");
    assert_eq!(mm.worktree_status, "M");
    assert!(mm.staged && mm.unstaged);

    // Reset before creating a real merge conflict
    run_git(repo.path(), &["reset", "--hard", "HEAD"]);

    git_checkout(
        &jail,
        &GitCheckoutRequest {
            branch: "conflict-branch".to_owned(),
            create: true,
            start_point: None,
        },
    )
    .unwrap();
    fs::write(repo.path().join("shared.txt"), "branch-side\n").unwrap();
    git_commit(
        &jail,
        &GitCommitRequest {
            message: "branch edit".to_owned(),
            stage_all: true,
        },
    )
    .unwrap();

    git_checkout(
        &jail,
        &GitCheckoutRequest {
            branch: "main".to_owned(),
            create: false,
            start_point: None,
        },
    )
    .unwrap();
    fs::write(repo.path().join("shared.txt"), "main-side\n").unwrap();
    git_commit(
        &jail,
        &GitCommitRequest {
            message: "main edit".to_owned(),
            stage_all: true,
        },
    )
    .unwrap();

    let merge_out = Command::new("git")
        .args(["merge", "conflict-branch"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    assert!(!merge_out.status.success(), "expected merge conflict");

    let conflict_sum = git_summary(&jail).unwrap();
    assert_eq!(conflict_sum.conflicted_count, 1);
    assert!(!conflict_sum.clean);
    let cf = conflict_sum
        .changed_files
        .iter()
        .find(|f| f.path == "shared.txt")
        .unwrap();
    assert!(cf.conflicted);
    assert_eq!(cf.index_status, "U");
    assert_eq!(cf.worktree_status, "U");
}


