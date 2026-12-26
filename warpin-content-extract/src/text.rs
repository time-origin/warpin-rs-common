use serde_json::json;
use warpin_harness_core::{
    AttachmentKind, DEFAULT_TEXT_MAX_BYTES, DEFAULT_TEXT_MAX_LINES, HARD_TEXT_MAX_BYTES,
    HARD_TEXT_MAX_LINES, ProbeMetadata, ReadWindowOptions, TextWindowOptions,
};

use crate::{ExtractError, ExtractInput, ExtractResult, ExtractStatus, FileExtractor, SniffResult};

#[derive(Clone, Copy, Debug, Default)]
pub struct TextExtractor;

impl TextExtractor {
    pub const fn new() -> Self {
        Self
    }
}

pub(crate) fn decode_text_bytes(bytes: &[u8]) -> (String, &'static str) {
    if let Some(stripped) = bytes.strip_prefix(b"\xEF\xBB\xBF")
        && let Ok(s) = std::str::from_utf8(stripped)
    {
        return (s.to_owned(), "utf-8");
    }
    if bytes.starts_with(b"\xFF\xFE") {
        let (decoded, _, _) = encoding_rs::UTF_16LE.decode(&bytes[2..]);
        return (decoded.into_owned(), "utf-16le");
    }
    if bytes.starts_with(b"\xFE\xFF") {
        let (decoded, _, _) = encoding_rs::UTF_16BE.decode(&bytes[2..]);
        return (decoded.into_owned(), "utf-16be");
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return (s.to_owned(), "utf-8");
    }
    let (decoded, _, _) = encoding_rs::GB18030.decode(bytes);
    (decoded.into_owned(), "gbk")
}

fn floor_char_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while index > 0 && !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_char_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while index < s.len() && !s.is_char_boundary(index) {
        index += 1;
    }
    index
}

impl FileExtractor for TextExtractor {
    fn name(&self) -> &'static str {
        "text"
    }

    fn supports(&self, sniff: &SniffResult) -> bool {
        matches!(
            sniff.attachment_kind,
            AttachmentKind::Text | AttachmentKind::WebPage
        )
    }

    fn probe(&self, sniff: &SniffResult, bytes: &[u8]) -> Result<ProbeMetadata, ExtractError> {
        let (decoded, encoding) = decode_text_bytes(bytes);
        let mut probe =
            ProbeMetadata::new(sniff.attachment_kind, &sniff.media_type, bytes.len() as u64);
        probe.line_count = Some(decoded.lines().count() as u64);
        probe.encoding = Some(encoding.to_owned());
        Ok(probe)
    }

    fn extract(
        &self,
        sniff: &SniffResult,
        input: &ExtractInput<'_>,
    ) -> Result<ExtractResult, ExtractError> {
        let opts = match &input.window {
            Some(ReadWindowOptions::Text(t)) => t.clone(),
            Some(_) => {
                return Err(ExtractError::InvalidWindow(
                    "expected text ReadWindowOptions for text extractor".into(),
                ));
            }
            None => TextWindowOptions::default(),
        };

        let (decoded, encoding) = decode_text_bytes(input.bytes);
        let total_lines = decoded.lines().count();
        let max_lines = opts
            .max_lines
            .unwrap_or(DEFAULT_TEXT_MAX_LINES)
            .min(HARD_TEXT_MAX_LINES);
        let max_bytes = opts
            .max_bytes
            .unwrap_or(DEFAULT_TEXT_MAX_BYTES)
            .min(HARD_TEXT_MAX_BYTES);

        let mut probe = ProbeMetadata::new(
            sniff.attachment_kind,
            &sniff.media_type,
            input.bytes.len() as u64,
        );
        probe.line_count = Some(total_lines as u64);
        probe.encoding = Some(encoding.to_owned());

        // Byte-cursor pagination mode when byte_offset is explicitly supplied without start_line/end_line
        if let Some(raw_offset) = opts.byte_offset
            && opts.start_line.is_none()
            && opts.end_line.is_none()
        {
            let start = ceil_char_boundary(&decoded, raw_offset);
            let slice = &decoded[start..];
            let byte_limit_end = floor_char_boundary(slice, max_bytes);
            let mut candidate = &slice[..byte_limit_end];

            // Enforce line limit inside the byte slice as well
            let mut line_count = 0usize;
            let mut line_cut_idx = candidate.len();
            for (idx, ch) in candidate.char_indices() {
                if ch == '\n' {
                    line_count += 1;
                    if line_count >= max_lines {
                        line_cut_idx = idx + 1;
                        break;
                    }
                }
            }
            candidate = &candidate[..line_cut_idx];

            let next_byte = start + candidate.len();
            let truncated = next_byte < decoded.len();
            let next_cursor = truncated.then(|| format!("byte:{next_byte}"));

            return Ok(ExtractResult {
                status: if truncated {
                    ExtractStatus::Truncated
                } else {
                    ExtractStatus::Ok
                },
                probe,
                content_text: Some(candidate.to_owned()),
                structured: json!({
                    "encoding": encoding,
                    "byte_start": start,
                    "byte_end": next_byte,
                    "total_decoded_bytes": decoded.len(),
                    "total_lines": total_lines,
                }),
                multimodal_parts: Vec::new(),
                truncated,
                next_cursor,
            });
        }

        // Line-based pagination mode (1-indexed inclusive)
        let lines: Vec<&str> = decoded.lines().collect();
        let start_line = opts.start_line.unwrap_or(1);
        let start_idx = start_line.saturating_sub(1).min(lines.len());
        let requested_end_idx = opts
            .end_line
            .map(|e| e.min(lines.len()))
            .unwrap_or(lines.len());
        let capped_end_idx = requested_end_idx.min(start_idx.saturating_add(max_lines));

        let mut output = String::new();
        let mut emitted_lines = 0usize;
        let mut truncated_by_bytes = false;

        for (i, line) in lines[start_idx..capped_end_idx].iter().enumerate() {
            let sep_len = usize::from(i > 0);
            if output.len() + sep_len + line.len() > max_bytes {
                // If even the first line exceeds max_bytes, slice safely at UTF-8 char boundary
                if i == 0 {
                    let allowed = floor_char_boundary(line, max_bytes);
                    output.push_str(&line[..allowed]);
                    emitted_lines = 1;
                }
                truncated_by_bytes = true;
                break;
            }
            if i > 0 {
                output.push('\n');
            }
            output.push_str(line);
            emitted_lines += 1;
        }

        let end_line_emitted = start_idx + emitted_lines;
        let truncated_by_lines = end_line_emitted < lines.len();
        let truncated = truncated_by_bytes || truncated_by_lines;
        let next_cursor = if truncated_by_bytes && emitted_lines <= 1 {
            Some(format!("byte:{}", output.len()))
        } else if truncated {
            Some(format!("line:{}", end_line_emitted + 1))
        } else {
            None
        };

        Ok(ExtractResult {
            status: if truncated {
                ExtractStatus::Truncated
            } else {
                ExtractStatus::Ok
            },
            probe,
            content_text: Some(output),
            structured: json!({
                "encoding": encoding,
                "start_line": start_line,
                "end_line": end_line_emitted,
                "total_lines": total_lines,
                "emitted_lines": emitted_lines,
            }),
            multimodal_parts: Vec::new(),
            truncated,
            next_cursor,
        })
    }
}
