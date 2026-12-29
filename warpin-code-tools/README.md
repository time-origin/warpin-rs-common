# warpin-code-tools

Business-blind, cross-platform (macOS / Linux / Windows), zero-shell coding primitives for the Warpin Harness SDK:

- **`WorkspaceJail`** (`jail`): canonicalized workspace root and `.worktrees/<name>` confinement, traversal/NUL/symlink-escape rejection (including non-existent ancestor walks), and `.git` internal write protection.
- **Search** (`search`):
  - `find_files`: `.gitignore` & `.git/info/exclude`-aware deterministic file discovery powered by `ignore::WalkBuilder`, bounded cursor pagination.
  - `search_text`: ripgrep-powered (`grep-searcher` + `grep-regex`) literal/regex search with context lines, binary skipping, and line/match budgets.
- **Read & Outline** (`read`):
  - `read_file_window`: 1-based line-window reader (hard cap 800 lines / 48 KiB) with streaming full-file SHA-256 digest for optimistic-lock edits.
  - `code_outline`: fast zero-LSP symbol extractor for Rust, TypeScript/JavaScript, Python, Go, Java, and Markdown.
- **Atomic Editing** (`edit`):
  - `edit_file`: optimistic-lock (`expected_sha256`), all-or-nothing multi-hunk validation (empty/missing/ambiguous/overlapping rejection), unified diffs via `similar`, atomic same-directory temp-file rename with Unix mode preservation.
  - `write_file` & `delete_file`: bounded atomic file creation/overwrite (`create_only`, `expected_sha256`) and safe regular-file / empty-directory deletion.
- **Git Workbench & Anonymous-Tree Checkpoints** (`git`):
  - Read & inspect: `git_summary` (single-call UI snapshot with clean non-git handling, ahead/behind, remotes, stashes, and bounded changed files), `git_status`, `git_diff` (capped at 128 KiB + per-file stats), `git_branches`, `git_log` (bounded commit history, unborn-safe).
  - Local mutations & sync: `git_init`, `git_checkout` (never passes `--force`), `git_stage`, `git_unstage` (unborn-safe), `git_commit`, `git_fetch` (60s timeout), `git_pull` (90s timeout), `git_push` (90s timeout, never exposes `--force`), `git_stash` (`list`/`push`/`pop`/`drop`), `git_discard` (requires explicit paths; untracked deletion opt-in via `WorkspaceJail::resolve_delete`), and `git_worktree` (strictly confined to `<repo_root>/.worktrees/<name>` with automatic `.git/info/exclude` management).
  - `checkpoint_create`, `checkpoint_list`, `checkpoint_restore`: zero-dirty-commit anonymous Git tree snapshots using isolated temporary `GIT_INDEX_FILE` (never touches `HEAD` or real `.git/index`), with automatic pre-restore safety checkpoints and non-Git workspace fallback.
- **Harness Registry Adapters** (`harness_tool`): pluggable `HarnessTool` wrappers under module `"code"` (`register_code_tools`).
