use std::collections::HashSet;
use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobMatcher};
use grep_matcher::Matcher;
use grep_regex::RegexMatcherBuilder;
use grep_searcher::{
    BinaryDetection, SearcherBuilder, Sink, SinkContext, SinkContextKind, SinkFinish, SinkMatch,
};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};

use crate::{CodeToolError, WorkspaceJail};

pub const DEFAULT_FIND_MAX_RESULTS: usize = 200;
pub const HARD_FIND_MAX_RESULTS: usize = 1_000;

pub const DEFAULT_SEARCH_MAX_MATCHES: usize = 100;
pub const HARD_SEARCH_MAX_MATCHES: usize = 500;
pub const DEFAULT_SEARCH_MAX_LINE_CHARS: usize = 400;
pub const HARD_SEARCH_MAX_LINE_CHARS: usize = 2_000;
pub const HARD_SEARCH_CONTEXT_LINES: usize = 5;

pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".warpin-checkpoints",
];

fn default_true() -> bool {
    true
}

/// Request parameters for deterministic workspace file discovery (`find_files`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindFilesRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_results: Option<usize>,
    #[serde(default)]
    pub cursor: usize,
    /// Optional custom directory names to exclude. When `None`, defaults to
    /// `[".git", "target", "node_modules", ".warpin-checkpoints"]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_dirs: Option<Vec<String>>,
    /// Respect `.gitignore` and `.git/info/exclude` (defaults to `true`).
    #[serde(default = "default_true")]
    pub respect_gitignore: bool,
}

impl Default for FindFilesRequest {
    fn default() -> Self {
        Self {
            subpath: None,
            glob: None,
            extension: None,
            max_results: None,
            cursor: 0,
            exclude_dirs: None,
            respect_gitignore: true,
        }
    }
}

/// Single file entry returned by `find_files`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundFile {
    pub rel_path: String,
    pub byte_size: u64,
}

/// Paginated deterministic result returned by `find_files`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindFilesResult {
    pub files: Vec<FoundFile>,
    pub total_matched: usize,
    pub cursor: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<usize>,
    pub truncated: bool,
}

/// Request parameters for ripgrep-powered text search (`search_text`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchTextRequest {
    pub query: String,
    #[serde(default)]
    pub is_regex: bool,
    #[serde(default = "default_true")]
    pub case_sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_glob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(default)]
    pub context_lines: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_matches: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_line_chars: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_dirs: Option<Vec<String>>,
    #[serde(default = "default_true")]
    pub respect_gitignore: bool,
}

impl SearchTextRequest {
    pub fn literal(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            is_regex: false,
            case_sensitive: true,
            file_glob: None,
            subpath: None,
            context_lines: 0,
            max_matches: None,
            max_line_chars: None,
            exclude_dirs: None,
            respect_gitignore: true,
        }
    }

    pub fn regex(pattern: impl Into<String>) -> Self {
        Self {
            is_regex: true,
            ..Self::literal(pattern)
        }
    }
}

/// Single surrounding context line attached to a text search match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextLine {
    pub line_number: u64,
    pub text: String,
}

/// Single text match returned by `search_text`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextMatch {
    pub rel_path: String,
    pub line_number: u64,
    /// 1-based byte column of the first match on this line.
    pub column: usize,
    pub line: String,
    pub line_truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before_context: Vec<ContextLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after_context: Vec<ContextLine>,
}

/// Bounded result returned by `search_text`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchTextResult {
    pub matches: Vec<TextMatch>,
    pub files_searched: usize,
    pub binary_files_skipped: usize,
    pub truncated: bool,
}

/// Discovers regular files inside `jail` respecting `.gitignore` and `.git/info/exclude`,
/// sorted deterministically in lexicographical order with cursor pagination.
pub fn find_files(
    jail: &WorkspaceJail,
    req: &FindFilesRequest,
) -> Result<FindFilesResult, CodeToolError> {
    let max_results = match req.max_results {
        Some(0) => {
            return Err(CodeToolError::InvalidInput {
                message: "max_results must be >= 1".to_owned(),
            });
        }
        Some(n) => n.min(HARD_FIND_MAX_RESULTS),
        None => DEFAULT_FIND_MAX_RESULTS,
    };

    let matched = collect_workspace_files(
        jail,
        req.subpath.as_deref(),
        req.glob.as_deref(),
        req.extension.as_deref(),
        req.exclude_dirs.as_deref(),
        req.respect_gitignore,
    )?;

    let total_matched = matched.len();
    let start = req.cursor.min(total_matched);
    let end = start.saturating_add(max_results).min(total_matched);
    let truncated = end < total_matched;
    let next_cursor = if truncated { Some(end) } else { None };

    let mut files = Vec::with_capacity(end.saturating_sub(start));
    for (abs_path, rel_path) in &matched[start..end] {
        let byte_size = std::fs::metadata(abs_path)
            .map(|m| m.len())
            .unwrap_or(0);
        files.push(FoundFile {
            rel_path: rel_path.clone(),
            byte_size,
        });
    }

    Ok(FindFilesResult {
        files,
        total_matched,
        cursor: req.cursor,
        next_cursor,
        truncated,
    })
}

/// Searches workspace files using ripgrep's `grep-searcher` + `grep-regex` + `ignore` engine.
pub fn search_text(
    jail: &WorkspaceJail,
    req: &SearchTextRequest,
) -> Result<SearchTextResult, CodeToolError> {
    if req.query.is_empty() {
        return Err(CodeToolError::InvalidInput {
            message: "search query must not be empty".to_owned(),
        });
    }

    let max_matches = match req.max_matches {
        Some(0) => {
            return Err(CodeToolError::InvalidInput {
                message: "max_matches must be >= 1".to_owned(),
            });
        }
        Some(n) => n.min(HARD_SEARCH_MAX_MATCHES),
        None => DEFAULT_SEARCH_MAX_MATCHES,
    };

    let max_line_chars = match req.max_line_chars {
        Some(0) => {
            return Err(CodeToolError::InvalidInput {
                message: "max_line_chars must be >= 1".to_owned(),
            });
        }
        Some(n) => n.min(HARD_SEARCH_MAX_LINE_CHARS),
        None => DEFAULT_SEARCH_MAX_LINE_CHARS,
    };

    let context_lines = req.context_lines.min(HARD_SEARCH_CONTEXT_LINES);

    let matcher = RegexMatcherBuilder::new()
        .fixed_strings(!req.is_regex)
        .case_insensitive(!req.case_sensitive)
        .build(&req.query)
        .map_err(|err| CodeToolError::InvalidPattern {
            pattern: req.query.clone(),
            reason: err.to_string(),
        })?;

    let files = collect_workspace_files(
        jail,
        req.subpath.as_deref(),
        req.file_glob.as_deref(),
        None,
        req.exclude_dirs.as_deref(),
        req.respect_gitignore,
    )?;

    let mut searcher = SearcherBuilder::new()
        .binary_detection(BinaryDetection::quit(b'\x00'))
        .line_number(true)
        .before_context(context_lines)
        .after_context(context_lines)
        .build();

    let mut all_matches = Vec::new();
    let mut files_searched = 0usize;
    let mut binary_files_skipped = 0usize;
    let mut truncated = false;

    for (abs_path, rel_path) in files {
        if truncated {
            break;
        }
        files_searched += 1;

        let remaining = max_matches.saturating_sub(all_matches.len());
        let mut sink = MatchCollector {
            matcher: &matcher,
            rel_path: &rel_path,
            max_line_chars,
            remaining_capacity: remaining,
            pending_before: Vec::new(),
            matches: Vec::new(),
            hit_limit: false,
            was_binary: false,
        };

        let search_res = searcher.search_path(&matcher, &abs_path, &mut sink);
        if search_res.is_err() {
            // Skip unreadable transient files without aborting the entire workspace search.
            continue;
        }

        if sink.was_binary {
            binary_files_skipped += 1;
            continue;
        }

        all_matches.extend(sink.matches);
        if sink.hit_limit {
            truncated = true;
            break;
        }
    }

    Ok(SearchTextResult {
        matches: all_matches,
        files_searched,
        binary_files_skipped,
        truncated,
    })
}

struct MatchCollector<'a, M> {
    matcher: &'a M,
    rel_path: &'a str,
    max_line_chars: usize,
    remaining_capacity: usize,
    pending_before: Vec<ContextLine>,
    matches: Vec<TextMatch>,
    hit_limit: bool,
    was_binary: bool,
}

impl<M: Matcher> Sink for MatchCollector<'_, M> {
    type Error = std::io::Error;

    fn matched(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        mat: &SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        if self.matches.len() >= self.remaining_capacity {
            self.hit_limit = true;
            return Ok(false);
        }

        let raw_line = trim_line_endings(mat.bytes());
        let column = self
            .matcher
            .find(raw_line)
            .ok()
            .flatten()
            .map(|m| m.start() + 1)
            .unwrap_or(1);

        let (line, line_truncated) = decode_and_truncate_line(raw_line, self.max_line_chars);
        let before_context = std::mem::take(&mut self.pending_before);

        self.matches.push(TextMatch {
            rel_path: self.rel_path.to_owned(),
            line_number: mat.line_number().unwrap_or(0),
            column,
            line,
            line_truncated,
            before_context,
            after_context: Vec::new(),
        });

        Ok(true)
    }

    fn context(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        ctx: &SinkContext<'_>,
    ) -> Result<bool, Self::Error> {
        let raw_line = trim_line_endings(ctx.bytes());
        let (text, _) = decode_and_truncate_line(raw_line, self.max_line_chars);
        let entry = ContextLine {
            line_number: ctx.line_number().unwrap_or(0),
            text,
        };
        match ctx.kind() {
            SinkContextKind::Before => {
                self.pending_before.push(entry);
            }
            SinkContextKind::After => {
                if let Some(last) = self.matches.last_mut() {
                    last.after_context.push(entry);
                }
            }
            SinkContextKind::Other => {}
        }
        Ok(true)
    }

    fn context_break(&mut self, _searcher: &grep_searcher::Searcher) -> Result<bool, Self::Error> {
        self.pending_before.clear();
        Ok(true)
    }

    fn finish(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        finish: &SinkFinish,
    ) -> Result<(), Self::Error> {
        if finish.binary_byte_offset().is_some() {
            self.was_binary = true;
            self.matches.clear();
            self.hit_limit = false;
        }
        Ok(())
    }
}

pub(crate) fn collect_workspace_files(
    jail: &WorkspaceJail,
    subpath: Option<&str>,
    glob: Option<&str>,
    extension: Option<&str>,
    exclude_dirs: Option<&[String]>,
    respect_gitignore: bool,
) -> Result<Vec<(PathBuf, String)>, CodeToolError> {
    let start_dir = jail.resolve_existing_dir(subpath)?;
    let subpath_prefix = start_dir.rel_path;

    let compiled_glob = match glob {
        Some(raw_glob) if !raw_glob.trim().is_empty() => {
            let trimmed = raw_glob.trim();
            let matcher = GlobBuilder::new(trimmed)
                .literal_separator(false)
                .build()
                .map_err(|err| CodeToolError::InvalidPattern {
                    pattern: trimmed.to_owned(),
                    reason: err.to_string(),
                })?
                .compile_matcher();
            Some((matcher, trimmed.contains('/')))
        }
        _ => None,
    };

    let normalized_ext = extension
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty());

    let excluded_set: HashSet<String> = match exclude_dirs {
        Some(custom) => custom
            .iter()
            .map(|d| d.trim().trim_matches('/').to_owned())
            .filter(|d| !d.is_empty())
            .collect(),
        None => DEFAULT_EXCLUDED_DIRS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    };

    let jail_root = jail.root().to_path_buf();
    let filter_root = jail_root.clone();
    let filter_subpath = subpath_prefix.clone();

    let mut builder = WalkBuilder::new(&jail_root);
    builder
        .hidden(false)
        .follow_links(false)
        .parents(false)
        .git_global(false)
        .ignore(false)
        .require_git(false)
        .git_ignore(respect_gitignore)
        .git_exclude(respect_gitignore)
        .filter_entry(move |entry| {
            let path = entry.path();
            if path == filter_root {
                return true;
            }
            let Ok(rel) = path.strip_prefix(&filter_root) else {
                return false;
            };
            let rel_posix = path_to_posix(rel);

            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());

            if !filter_subpath.is_empty() {
                if is_dir {
                    let is_ancestor = is_path_prefix(&rel_posix, &filter_subpath);
                    let is_descendant = is_path_prefix(&filter_subpath, &rel_posix);
                    if !is_ancestor && !is_descendant {
                        return false;
                    }
                    // Allow traversing an explicit ancestor on the way to `subpath`,
                    // otherwise apply directory exclusions.
                    if is_ancestor && rel_posix != filter_subpath {
                        return true;
                    }
                } else if !is_path_prefix(&filter_subpath, &rel_posix) {
                    return false;
                }
            }

            if is_dir
                && let Some(name) = entry.file_name().to_str()
                && excluded_set.contains(name)
            {
                return false;
            }

            true
        });

    let mut results = Vec::new();
    for entry_res in builder.build() {
        let Ok(entry) = entry_res else {
            continue;
        };
        // Only regular files (excludes directories and symlinks because follow_links(false)).
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let abs_path = entry.into_path();
        let Ok(rel_path) = jail.to_rel_posix(&abs_path) else {
            continue;
        };
        if !subpath_prefix.is_empty() && !is_path_prefix(&subpath_prefix, &rel_path) {
            continue;
        }
        if let Some(ref ext) = normalized_ext {
            let file_ext = abs_path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            if file_ext.as_deref() != Some(ext.as_str()) {
                continue;
            }
        }
        if let Some((ref glob_matcher, has_slash)) = compiled_glob
            && !matches_glob(glob_matcher, has_slash, &rel_path)
        {
            continue;
        }
        results.push((abs_path, rel_path));
    }

    results.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(results)
}

fn matches_glob(matcher: &GlobMatcher, has_slash: bool, rel_path: &str) -> bool {
    if matcher.is_match(rel_path) {
        return true;
    }
    if !has_slash
        && let Some(file_name) = rel_path.rsplit('/').next()
    {
        return matcher.is_match(file_name);
    }
    false
}

fn is_path_prefix(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if path == prefix {
        return true;
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn path_to_posix(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn trim_line_endings(mut bytes: &[u8]) -> &[u8] {
    if let Some(stripped) = bytes.strip_suffix(b"\n") {
        bytes = stripped;
    }
    if let Some(stripped) = bytes.strip_suffix(b"\r") {
        bytes = stripped;
    }
    bytes
}

fn decode_and_truncate_line(bytes: &[u8], max_chars: usize) -> (String, bool) {
    let text = String::from_utf8_lossy(bytes);
    let mut chars = text.chars();
    let mut out = String::new();
    for _ in 0..max_chars {
        match chars.next() {
            Some(ch) => out.push(ch),
            None => return (out, false),
        }
    }
    if chars.next().is_some() {
        out.push_str("...");
        (out, true)
    } else {
        (out, false)
    }
}
