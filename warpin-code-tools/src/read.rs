use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{CodeToolError, WorkspaceJail};

pub const DEFAULT_READ_MAX_LINES: usize = 800;
pub const HARD_READ_MAX_LINES: usize = 800;
pub const DEFAULT_READ_MAX_BYTES: usize = 49_152; // 48 KiB
pub const HARD_READ_MAX_BYTES: usize = 49_152; // 48 KiB

pub const DEFAULT_OUTLINE_MAX_SYMBOLS: usize = 200;
pub const HARD_OUTLINE_MAX_SYMBOLS: usize = 1_000;
pub const MAX_OUTLINE_SIGNATURE_CHARS: usize = 200;
pub const MAX_OUTLINE_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB

const BINARY_PROBE_BYTES: usize = 8_192;

/// Request parameters for 1-based windowed file reads (`read_file_window`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileWindowRequest {
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lines: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

/// Windowed file content paired with full-file SHA-256 for optimistic-lock editing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileWindowResult {
    pub rel_path: String,
    pub content: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub byte_size: u64,
    pub file_sha256: String,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_start_line: Option<usize>,
}

/// Request parameters for fast zero-LSP structural symbol extraction (`code_outline`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeOutlineRequest {
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_symbols: Option<usize>,
}

/// Single structural symbol extracted by `code_outline`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlineSymbol {
    pub name: String,
    pub kind: String,
    pub line: usize,
    pub signature: String,
}

/// Bounded outline result returned by `code_outline`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeOutlineResult {
    pub rel_path: String,
    pub language: String,
    pub file_sha256: String,
    pub total_lines: usize,
    pub symbols: Vec<OutlineSymbol>,
    pub truncated: bool,
}

/// Reads a bounded 1-based line window from a UTF-8 workspace file while streaming
/// the full file to compute its authoritative `file_sha256` and `total_lines`.
pub fn read_file_window(
    jail: &WorkspaceJail,
    req: &ReadFileWindowRequest,
) -> Result<ReadFileWindowResult, CodeToolError> {
    if req.start_line == Some(0) || req.end_line == Some(0) {
        return Err(CodeToolError::InvalidInput {
            message: "line numbers are 1-based and must be >= 1".to_owned(),
        });
    }
    let start = req.start_line.unwrap_or(1);
    if let Some(end) = req.end_line
        && end < start
    {
        return Err(CodeToolError::InvalidInput {
            message: format!("end_line ({end}) must be >= start_line ({start})"),
        });
    }
    let max_lines = match req.max_lines {
        Some(0) => {
            return Err(CodeToolError::InvalidInput {
                message: "max_lines must be >= 1".to_owned(),
            });
        }
        Some(n) => n.min(HARD_READ_MAX_LINES),
        None => DEFAULT_READ_MAX_LINES,
    };
    let max_bytes = match req.max_bytes {
        Some(0) => {
            return Err(CodeToolError::InvalidInput {
                message: "max_bytes must be >= 1".to_owned(),
            });
        }
        Some(n) => n.min(HARD_READ_MAX_BYTES),
        None => DEFAULT_READ_MAX_BYTES,
    };

    let resolved = jail.resolve_read(&req.rel_path)?;
    let file = File::open(&resolved.abs_path)
        .map_err(|err| CodeToolError::io(format!("opening '{}'", resolved.rel_path), err))?;
    let byte_size = file
        .metadata()
        .map_err(|err| CodeToolError::io(format!("stat '{}'", resolved.rel_path), err))?
        .len();

    let requested_end = req.end_line.unwrap_or(usize::MAX);
    let effective_end = requested_end.min(start.saturating_add(max_lines - 1));

    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut line_buf = Vec::new();
    let mut content = String::new();
    let mut total_lines = 0usize;
    let mut actual_end_line = 0usize;
    let mut byte_capped = false;
    let mut probed_bytes = 0usize;

    loop {
        line_buf.clear();
        let read_n = reader
            .read_until(b'\n', &mut line_buf)
            .map_err(|err| CodeToolError::io(format!("reading '{}'", resolved.rel_path), err))?;
        if read_n == 0 {
            break;
        }

        hasher.update(&line_buf);

        if probed_bytes < BINARY_PROBE_BYTES {
            let check_len = (BINARY_PROBE_BYTES - probed_bytes).min(line_buf.len());
            if line_buf[..check_len].contains(&0) {
                return Err(CodeToolError::BinaryOrInvalidUtf8 {
                    path: resolved.rel_path,
                });
            }
            probed_bytes += check_len;
        }

        total_lines += 1;

        if total_lines >= start && total_lines <= effective_end && !byte_capped {
            let line_str = std::str::from_utf8(&line_buf).map_err(|_| {
                CodeToolError::BinaryOrInvalidUtf8 {
                    path: resolved.rel_path.clone(),
                }
            })?;

            if content.len() + line_str.len() <= max_bytes {
                content.push_str(line_str);
                actual_end_line = total_lines;
            } else if content.is_empty() {
                let cut = floor_char_boundary(line_str, max_bytes);
                content.push_str(&line_str[..cut]);
                actual_end_line = total_lines;
                byte_capped = true;
            } else {
                byte_capped = true;
            }
        }
    }

    let file_sha256 = hex::encode(hasher.finalize());

    if total_lines == 0 || start > total_lines {
        return Ok(ReadFileWindowResult {
            rel_path: resolved.rel_path,
            content: String::new(),
            start_line: start,
            end_line: 0,
            total_lines,
            byte_size,
            file_sha256,
            truncated: false,
            next_start_line: None,
        });
    }

    let target_end = requested_end.min(total_lines);
    let truncated = byte_capped || actual_end_line < target_end;
    let next_start_line = if actual_end_line < total_lines {
        Some(actual_end_line + 1)
    } else {
        None
    };

    Ok(ReadFileWindowResult {
        rel_path: resolved.rel_path,
        content,
        start_line: start,
        end_line: actual_end_line,
        total_lines,
        byte_size,
        file_sha256,
        truncated,
        next_start_line,
    })
}

/// Fast zero-LSP structural symbol extractor supporting Rust, TypeScript/JavaScript,
/// Python, Go, Java, and Markdown.
pub fn code_outline(
    jail: &WorkspaceJail,
    req: &CodeOutlineRequest,
) -> Result<CodeOutlineResult, CodeToolError> {
    let max_symbols = match req.max_symbols {
        Some(0) => {
            return Err(CodeToolError::InvalidInput {
                message: "max_symbols must be >= 1".to_owned(),
            });
        }
        Some(n) => n.min(HARD_OUTLINE_MAX_SYMBOLS),
        None => DEFAULT_OUTLINE_MAX_SYMBOLS,
    };

    let resolved = jail.resolve_read(&req.rel_path)?;
    let meta = std::fs::metadata(&resolved.abs_path)
        .map_err(|err| CodeToolError::io(format!("stat '{}'", resolved.rel_path), err))?;
    if meta.len() > MAX_OUTLINE_FILE_BYTES {
        return Err(CodeToolError::SizeLimitExceeded {
            actual: meta.len() as usize,
            limit: MAX_OUTLINE_FILE_BYTES as usize,
        });
    }

    let bytes = std::fs::read(&resolved.abs_path)
        .map_err(|err| CodeToolError::io(format!("reading '{}'", resolved.rel_path), err))?;
    if bytes.iter().take(BINARY_PROBE_BYTES).any(|&b| b == 0) {
        return Err(CodeToolError::BinaryOrInvalidUtf8 {
            path: resolved.rel_path,
        });
    }
    let text = String::from_utf8(bytes).map_err(|_| CodeToolError::BinaryOrInvalidUtf8 {
        path: resolved.rel_path.clone(),
    })?;
    let file_sha256 = hex::encode(Sha256::digest(text.as_bytes()));
    let total_lines = text.lines().count();

    let language = detect_language(&resolved.abs_path, req.language.as_deref());
    let mut symbols = match language.as_str() {
        "rust" => outline_rust(&text),
        "typescript" | "javascript" => outline_ts_js(&text),
        "python" => outline_python(&text),
        "go" => outline_go(&text),
        "java" => outline_java(&text),
        "markdown" => outline_markdown(&text),
        _ => Vec::new(),
    };

    let truncated = symbols.len() > max_symbols;
    if truncated {
        symbols.truncate(max_symbols);
    }

    Ok(CodeOutlineResult {
        rel_path: resolved.rel_path,
        language,
        file_sha256,
        total_lines,
        symbols,
        truncated,
    })
}

fn detect_language(path: &Path, explicit: Option<&str>) -> String {
    if let Some(lang) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_lang_name(lang);
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "rs" => "rust".to_owned(),
        "ts" | "tsx" | "mts" | "cts" => "typescript".to_owned(),
        "js" | "jsx" | "mjs" | "cjs" => "javascript".to_owned(),
        "py" | "pyi" => "python".to_owned(),
        "go" => "go".to_owned(),
        "java" => "java".to_owned(),
        "md" | "markdown" | "mdx" => "markdown".to_owned(),
        _ => "unknown".to_owned(),
    }
}

fn normalize_lang_name(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "rs" | "rust" => "rust".to_owned(),
        "ts" | "tsx" | "typescript" => "typescript".to_owned(),
        "js" | "jsx" | "javascript" => "javascript".to_owned(),
        "py" | "python" => "python".to_owned(),
        "go" | "golang" => "go".to_owned(),
        "java" => "java".to_owned(),
        "md" | "markdown" => "markdown".to_owned(),
        other => other.to_owned(),
    }
}

fn outline_rust(src: &str) -> Vec<OutlineSymbol> {
    let mut symbols = Vec::new();
    let mut block_comment_depth: usize = 0;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let code = strip_c_comments(raw_line, &mut block_comment_depth, true);
        let trimmed = code.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("use ")
            || trimmed.starts_with("extern crate ")
        {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("macro_rules!") {
            if let Some(name) = extract_ident(rest.trim_start()) {
                symbols.push(make_symbol(name, "macro", line_no, trimmed));
            }
            continue;
        }

        let mut rest = strip_rust_visibility(trimmed);
        loop {
            if let Some(after) = strip_keyword(rest, "default") {
                rest = after;
            } else if let Some(after) = strip_keyword(rest, "async") {
                rest = after;
            } else if let Some(after) = strip_keyword(rest, "unsafe") {
                rest = after;
            } else if let Some(after) = strip_rust_extern(rest) {
                rest = after;
            } else if let Some(after) = strip_keyword(rest, "const") {
                // `const fn` / `const unsafe fn` is a function; `const NAME:` is a const item.
                if starts_with_keyword(after, "fn")
                    || starts_with_keyword(after, "unsafe")
                    || starts_with_keyword(after, "extern")
                {
                    rest = after;
                } else {
                    if let Some(name) = extract_ident(after) {
                        symbols.push(make_symbol(name, "const", line_no, trimmed));
                    }
                    rest = "";
                    break;
                }
            } else {
                break;
            }
        }

        if rest.is_empty() {
            continue;
        }

        if let Some(after) = strip_keyword(rest, "fn") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "fn", line_no, trimmed));
            }
        } else if let Some(after) = strip_keyword(rest, "struct") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "struct", line_no, trimmed));
            }
        } else if let Some(after) = strip_keyword(rest, "enum") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "enum", line_no, trimmed));
            }
        } else if let Some(after) = strip_keyword(rest, "trait") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "trait", line_no, trimmed));
            }
        } else if let Some(after) = strip_keyword(rest, "mod") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "mod", line_no, trimmed));
            }
        } else if let Some(after) = strip_keyword(rest, "type") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "type", line_no, trimmed));
            }
        } else if let Some(after) = strip_keyword(rest, "impl") {
            let impl_name = extract_rust_impl_target(after);
            if !impl_name.is_empty() {
                symbols.push(make_symbol(impl_name, "impl", line_no, trimmed));
            }
        }
    }

    symbols
}

fn strip_rust_visibility(s: &str) -> &str {
    let Some(after_pub) = strip_keyword(s, "pub") else {
        return s;
    };
    if let Some(after_paren) = after_pub.strip_prefix('(')
        && let Some(close_idx) = after_paren.find(')')
    {
        return after_paren[close_idx + 1..].trim_start();
    }
    after_pub
}

fn strip_rust_extern(s: &str) -> Option<&str> {
    let after = strip_keyword(s, "extern")?;
    if let Some(after_quote) = after.strip_prefix('"')
        && let Some(end_quote) = after_quote.find('"')
    {
        return Some(after_quote[end_quote + 1..].trim_start());
    }
    Some(after)
}

fn extract_rust_impl_target(after_impl: &str) -> String {
    let mut s = after_impl.trim();
    if s.starts_with('<') {
        // Skip generic parameter list `<T: Foo, U>`.
        let mut depth = 0usize;
        let mut end_idx = None;
        for (i, ch) in s.char_indices() {
            match ch {
                '<' => depth += 1,
                '>' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end_idx = Some(i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(i) = end_idx {
            s = s[i..].trim_start();
        }
    }
    let header = s
        .split('{')
        .next()
        .unwrap_or(s)
        .split(" where ")
        .next()
        .unwrap_or(s)
        .trim();
    header.to_owned()
}

fn outline_ts_js(src: &str) -> Vec<OutlineSymbol> {
    let mut symbols = Vec::new();
    let mut block_comment_depth: usize = 0;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let indent = raw_line.len() - raw_line.trim_start().len();
        let code = strip_c_comments(raw_line, &mut block_comment_depth, false);
        let trimmed = code.trim();
        if trimmed.is_empty() || trimmed.starts_with("import ") {
            continue;
        }

        let mut exported = false;
        let mut rest = trimmed;
        if let Some(after) = strip_keyword(rest, "export") {
            exported = true;
            rest = after;
        }
        if let Some(after) = strip_keyword(rest, "default") {
            rest = after;
        }
        if let Some(after) = strip_keyword(rest, "declare") {
            rest = after;
        }
        if let Some(after) = strip_keyword(rest, "abstract") {
            rest = after;
        }
        if let Some(after) = strip_keyword(rest, "async") {
            rest = after;
        }

        if let Some(after) = strip_keyword(rest, "function") {
            let after_star = after.strip_prefix('*').map(str::trim_start).unwrap_or(after);
            let name = extract_ident(after_star).unwrap_or_else(|| "default".to_owned());
            symbols.push(make_symbol(name, "function", line_no, trimmed));
        } else if let Some(after) = strip_keyword(rest, "class") {
            let name = extract_ident(after).unwrap_or_else(|| "default".to_owned());
            symbols.push(make_symbol(name, "class", line_no, trimmed));
        } else if let Some(after) = strip_keyword(rest, "interface") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "interface", line_no, trimmed));
            }
        } else if let Some(after) = strip_keyword(rest, "type") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "type", line_no, trimmed));
            }
        } else if let Some(after) = strip_keyword(rest, "enum") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "enum", line_no, trimmed));
            }
        } else if let Some(after) = strip_keyword(rest, "const") {
            if (exported || indent == 0)
                && let Some(name) = extract_ident(after)
            {
                symbols.push(make_symbol(name, "const", line_no, trimmed));
            }
        } else if exported
            && let Some(name) = extract_ts_export_name(rest)
        {
            symbols.push(make_symbol(name, "export", line_no, trimmed));
        }
    }

    symbols
}

fn extract_ts_export_name(rest: &str) -> Option<String> {
    if let Some(inner) = rest.strip_prefix('{') {
        let inside = inner.split('}').next().unwrap_or("").trim();
        if !inside.is_empty() {
            return Some(inside.to_owned());
        }
        return None;
    }
    extract_ident(rest)
}

fn outline_python(src: &str) -> Vec<OutlineSymbol> {
    let mut symbols = Vec::new();
    let mut triple_quote: Option<&'static str> = None;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();

        if let Some(delim) = triple_quote {
            if let Some(pos) = trimmed.find(delim) {
                let after = &trimmed[pos + 3..];
                if after.matches(delim).count().is_multiple_of(2) {
                    triple_quote = None;
                }
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Check for opening triple-quoted string that does not close on the same line.
        for delim in ["\"\"\"", "'''"] {
            if trimmed.starts_with(delim) || trimmed.starts_with(&format!("r{delim}")) {
                let count = trimmed.matches(delim).count();
                if count % 2 == 1 {
                    triple_quote = Some(delim);
                }
                break;
            }
        }
        if triple_quote.is_some() {
            continue;
        }

        let code = trimmed.split('#').next().unwrap_or(trimmed).trim();
        let rest = strip_keyword(code, "async").unwrap_or(code);
        if let Some(after) = strip_keyword(rest, "def") {
            if let Some(name) = extract_ident(after) {
                symbols.push(make_symbol(name, "def", line_no, code));
            }
        } else if let Some(after) = strip_keyword(code, "class")
            && let Some(name) = extract_ident(after)
        {
            symbols.push(make_symbol(name, "class", line_no, code));
        }
    }

    symbols
}

fn outline_go(src: &str) -> Vec<OutlineSymbol> {
    let mut symbols = Vec::new();
    let mut block_comment_depth: usize = 0;
    let mut in_type_block = false;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let code = strip_c_comments(raw_line, &mut block_comment_depth, false);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }

        if in_type_block {
            if trimmed.starts_with(')') {
                in_type_block = false;
                continue;
            }
            if let Some(name) = extract_ident(trimmed) {
                symbols.push(make_symbol(name, "type", line_no, trimmed));
            }
            continue;
        }

        if let Some(after_func) = strip_keyword(trimmed, "func") {
            let name = if let Some(after_recv_open) = after_func.strip_prefix('(') {
                after_recv_open
                    .find(')')
                    .and_then(|close_idx| extract_ident(after_recv_open[close_idx + 1..].trim_start()))
            } else {
                extract_ident(after_func)
            };
            if let Some(name) = name {
                symbols.push(make_symbol(name, "func", line_no, trimmed));
            }
        } else if let Some(after_type) = strip_keyword(trimmed, "type") {
            if after_type.starts_with('(') {
                in_type_block = true;
            } else if let Some(name) = extract_ident(after_type) {
                symbols.push(make_symbol(name, "type", line_no, trimmed));
            }
        }
    }

    symbols
}

fn outline_java(src: &str) -> Vec<OutlineSymbol> {
    let mut symbols = Vec::new();
    let mut block_comment_depth: usize = 0;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let code = strip_c_comments(raw_line, &mut block_comment_depth, false);
        let trimmed = code.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("package ")
            || trimmed.starts_with("import ")
        {
            continue;
        }

        let mut rest = trimmed;
        // Skip inline leading annotations like `@SuppressWarnings("all") public class Foo`.
        while rest.starts_with('@') && !rest.starts_with("@interface") {
            let Some(ws_idx) = rest.find(char::is_whitespace) else {
                rest = "";
                break;
            };
            rest = rest[ws_idx..].trim_start();
        }

        loop {
            let mut stripped = false;
            for kw in [
                "public",
                "protected",
                "private",
                "static",
                "final",
                "abstract",
                "sealed",
                "non-sealed",
                "strictfp",
            ] {
                if let Some(after) = strip_keyword(rest, kw) {
                    rest = after;
                    stripped = true;
                    break;
                }
            }
            if !stripped {
                break;
            }
        }

        for kind in ["class", "interface", "record", "enum"] {
            if let Some(after) = strip_keyword(rest, kind)
                && let Some(name) = extract_ident(after)
            {
                symbols.push(make_symbol(name, kind, line_no, trimmed));
                break;
            }
        }
    }

    symbols
}

fn outline_markdown(src: &str) -> Vec<OutlineSymbol> {
    let mut symbols = Vec::new();
    let mut fence: Option<(char, usize)> = None;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();

        if let Some((fence_ch, fence_len)) = fence {
            let run = trimmed.chars().take_while(|&c| c == fence_ch).count();
            if run >= fence_len && trimmed[run..].trim().is_empty() {
                fence = None;
            }
            continue;
        }

        if let Some(first) = trimmed.chars().next()
            && matches!(first, '`' | '~')
        {
            let run = trimmed.chars().take_while(|&c| c == first).count();
            if run >= 3 {
                fence = Some((first, run));
                continue;
            }
        }

        if trimmed.starts_with('#') {
            let level = trimmed.chars().take_while(|&c| c == '#').count();
            if (1..=6).contains(&level) {
                let rest = &trimmed[level..];
                if rest.starts_with(' ') || rest.starts_with('\t') {
                    let heading = rest.trim().trim_end_matches('#').trim();
                    if !heading.is_empty() {
                        symbols.push(make_symbol(
                            heading.to_owned(),
                            &format!("h{level}"),
                            line_no,
                            trimmed,
                        ));
                    }
                }
            }
        }
    }

    symbols
}

fn strip_c_comments(line: &str, block_depth: &mut usize, nested: bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut in_string = false;
    let mut string_quote = b'"';

    while i < bytes.len() {
        if *block_depth > 0 {
            if nested && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                *block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *block_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if in_string {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                let next_ch = line[i + 1..].chars().next().unwrap();
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if bytes[i] == string_quote {
                in_string = false;
            }
            i += ch.len_utf8();
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *block_depth += 1;
            i += 2;
            continue;
        }

        if bytes[i] == b'"' {
            in_string = true;
            string_quote = b'"';
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn starts_with_keyword(s: &str, kw: &str) -> bool {
    strip_keyword(s, kw).is_some()
}

fn strip_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    let first = rest.chars().next();
    match first {
        None => Some(""),
        Some(ch) if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' => None,
        Some(_) => Some(rest.trim_start()),
    }
}

fn extract_ident(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return None;
    }
    let mut ident = String::new();
    ident.push(first);
    for ch in chars {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            ident.push(ch);
        } else {
            break;
        }
    }
    Some(ident)
}

fn make_symbol(name: String, kind: &str, line: usize, raw_signature: &str) -> OutlineSymbol {
    let sig_trimmed = raw_signature
        .trim_end_matches('{')
        .trim_end()
        .replace('\t', " ");
    let signature = truncate_chars(&sig_trimmed, MAX_OUTLINE_SIGNATURE_CHARS);
    OutlineSymbol {
        name,
        kind: kind.to_owned(),
        line,
        signature,
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let mut out = String::new();
    for _ in 0..max_chars {
        match chars.next() {
            Some(c) => out.push(c),
            None => return out,
        }
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

pub(crate) fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}
