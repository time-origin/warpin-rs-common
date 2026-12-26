use std::io::Cursor;

use serde::{Deserialize, Serialize};
use warpin_harness_core::AttachmentKind;

use crate::ExtractError;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SniffResult {
    pub media_type: String,
    pub attachment_kind: AttachmentKind,
    pub detected_by_magic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

const MIME_DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const MIME_XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const MIME_PPTX: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";
const MIME_ODS: &str = "application/vnd.oasis.opendocument.spreadsheet";
const MIME_ODT: &str = "application/vnd.oasis.opendocument.text";
const MIME_ODP: &str = "application/vnd.oasis.opendocument.presentation";

/// Sniffs media type using magic bytes first, then extension fallback, rejecting spoofed extensions.
pub fn sniff_media_type(
    file_name: Option<&str>,
    declared_mime: Option<&str>,
    head_bytes: &[u8],
) -> Result<SniffResult, ExtractError> {
    let ext = file_name.and_then(extract_extension);
    let display_name = file_name.unwrap_or("<unnamed>");

    if let Some((magic_mime, magic_kind)) = detect_magic(head_bytes, ext.as_deref()) {
        // Verify strict binary extension consistency (prevents e.g. PNG bytes disguised as .pdf)
        if let Some(ext_str) = ext.as_deref()
            && !extension_matches_magic(ext_str, magic_mime)
        {
            return Err(ExtractError::SpoofedExtension {
                file_name: display_name.to_owned(),
                extension: ext_str.to_owned(),
                detected_media_type: magic_mime.to_owned(),
            });
        }
        return Ok(SniffResult {
            media_type: magic_mime.to_owned(),
            attachment_kind: magic_kind,
            detected_by_magic: true,
            extension: ext,
            encoding: None,
        });
    }

    // No binary magic matched. First detect if content looks like text (UTF-8 / UTF-16 / GBK) or binary.
    let (text_encoding, looks_html) = detect_text_encoding(head_bytes);
    let content_detected_mime = if looks_html {
        "text/html"
    } else if text_encoding.is_some() {
        "text/plain"
    } else {
        "application/octet-stream"
    };

    // If the file extension claims a magic-bearing binary format (image, PDF, Office, archive, audio/video),
    // but magic did NOT match and bytes are non-empty, reject as spoofed extension!
    if !head_bytes.is_empty()
        && let Some(ext_str) = ext.as_deref()
        && is_strict_magic_extension(ext_str)
    {
        return Err(ExtractError::SpoofedExtension {
            file_name: display_name.to_owned(),
            extension: ext_str.to_owned(),
            detected_media_type: content_detected_mime.to_owned(),
        });
    }

    // Extension-based classification for text / structured formats (e.g. .md/.csv declared as octet-stream)
    if let Some(ext_str) = ext.as_deref()
        && let Some((ext_mime, ext_kind)) = mime_from_text_extension(ext_str)
    {
        return Ok(SniffResult {
            media_type: ext_mime.to_owned(),
            attachment_kind: ext_kind,
            detected_by_magic: false,
            extension: ext,
            encoding: text_encoding.map(str::to_owned),
        });
    }

    if looks_html {
        return Ok(SniffResult {
            media_type: "text/html".to_owned(),
            attachment_kind: AttachmentKind::WebPage,
            detected_by_magic: false,
            extension: ext,
            encoding: text_encoding.map(str::to_owned),
        });
    }

    if let Some(enc) = text_encoding {
        let normalized_declared = declared_mime
            .map(|m| {
                m.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|m| !m.is_empty() && m != "application/octet-stream");
        let (mime, kind) = match normalized_declared.as_deref() {
            Some("text/csv") => ("text/csv".to_owned(), AttachmentKind::Spreadsheet),
            Some("text/html") => ("text/html".to_owned(), AttachmentKind::WebPage),
            Some(m)
                if m.starts_with("text/") || m == "application/json" || m == "application/xml" =>
            {
                (m.to_owned(), AttachmentKind::Text)
            }
            _ => ("text/plain".to_owned(), AttachmentKind::Text),
        };
        return Ok(SniffResult {
            media_type: mime,
            attachment_kind: kind,
            detected_by_magic: false,
            extension: ext,
            encoding: Some(enc.to_owned()),
        });
    }

    Ok(SniffResult {
        media_type: "application/octet-stream".to_owned(),
        attachment_kind: AttachmentKind::Binary,
        detected_by_magic: false,
        extension: ext,
        encoding: None,
    })
}

fn extract_extension(file_name: &str) -> Option<String> {
    let base = file_name.rsplit(['/', '\\']).next()?;
    let (_, ext) = base.rsplit_once('.')?;
    let trimmed = ext.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn detect_magic(head: &[u8], ext: Option<&str>) -> Option<(&'static str, AttachmentKind)> {
    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if head.len() >= 8 && &head[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some(("image/png", AttachmentKind::Image));
    }
    // JPEG: FF D8 FF
    if head.len() >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF {
        return Some(("image/jpeg", AttachmentKind::Image));
    }
    // GIF: GIF87a / GIF89a
    if head.len() >= 6 && (&head[..6] == b"GIF87a" || &head[..6] == b"GIF89a") {
        return Some(("image/gif", AttachmentKind::Image));
    }
    // RIFF container: WebP or WAV
    if head.len() >= 12 && &head[..4] == b"RIFF" {
        if &head[8..12] == b"WEBP" {
            return Some(("image/webp", AttachmentKind::Image));
        }
        if &head[8..12] == b"WAVE" {
            return Some(("audio/wav", AttachmentKind::Audio));
        }
    }
    // PDF: %PDF-
    if head.len() >= 5 && &head[..5] == b"%PDF-" {
        return Some(("application/pdf", AttachmentKind::Document));
    }
    // ZIP / OOXML / ODF: PK\x03\x04 | PK\x05\x06 | PK\x07\x08
    if head.len() >= 4
        && head[0] == b'P'
        && head[1] == b'K'
        && matches!((head[2], head[3]), (3, 4) | (5, 6) | (7, 8))
    {
        return Some(classify_zip_container(head, ext));
    }
    // OLE2 Compound Document (.xls / .doc / .ppt)
    if head.len() >= 8 && &head[..8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" {
        return match ext {
            Some("xls") => Some(("application/vnd.ms-excel", AttachmentKind::Spreadsheet)),
            Some("doc") => Some(("application/msword", AttachmentKind::Document)),
            Some("ppt") => Some(("application/vnd.ms-powerpoint", AttachmentKind::Document)),
            _ => Some(("application/x-ole-storage", AttachmentKind::Binary)),
        };
    }
    // GZIP
    if head.len() >= 2 && head[0] == 0x1F && head[1] == 0x8B {
        return Some(("application/gzip", AttachmentKind::Archive));
    }
    // OGG
    if head.len() >= 4 && &head[..4] == b"OggS" {
        return Some(("audio/ogg", AttachmentKind::Audio));
    }
    // FLAC
    if head.len() >= 4 && &head[..4] == b"fLaC" {
        return Some(("audio/flac", AttachmentKind::Audio));
    }
    // MP3 (ID3 tag or MPEG frame sync)
    if (head.len() >= 3 && &head[..3] == b"ID3")
        || (head.len() >= 2 && head[0] == 0xFF && matches!(head[1], 0xFB | 0xF3 | 0xF2))
    {
        return Some(("audio/mpeg", AttachmentKind::Audio));
    }
    // ISO Base Media (MP4 / MOV / M4A): ....ftyp
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        if matches!(ext, Some("m4a")) || &head[8..12] == b"M4A " {
            return Some(("audio/mp4", AttachmentKind::Audio));
        }
        return Some(("video/mp4", AttachmentKind::Video));
    }
    // EBML (WebM / MKV)
    if head.len() >= 4 && &head[..4] == b"\x1A\x45\xDF\xA3" {
        return Some(("video/webm", AttachmentKind::Video));
    }
    None
}

fn classify_zip_container(head: &[u8], ext: Option<&str>) -> (&'static str, AttachmentKind) {
    // Try inspecting ZIP entry directory if the slice contains a full archive
    if let Ok(archive) = zip::ZipArchive::new(Cursor::new(head)) {
        let mut has_word = false;
        let mut has_xl = false;
        let mut has_ppt = false;
        let mut has_mimetype = false;
        for name in archive.file_names().flatten() {
            if name.starts_with("word/") {
                has_word = true;
            } else if name.starts_with("xl/") {
                has_xl = true;
            } else if name.starts_with("ppt/") {
                has_ppt = true;
            } else if name == "mimetype" {
                has_mimetype = true;
            }
        }
        if has_word {
            return (MIME_DOCX, AttachmentKind::Document);
        }
        if has_xl {
            return (MIME_XLSX, AttachmentKind::Spreadsheet);
        }
        if has_ppt {
            return (MIME_PPTX, AttachmentKind::Document);
        }
        if has_mimetype {
            if contains_subslice(head, b"application/vnd.oasis.opendocument.spreadsheet") {
                return (MIME_ODS, AttachmentKind::Spreadsheet);
            }
            if contains_subslice(head, b"application/vnd.oasis.opendocument.text") {
                return (MIME_ODT, AttachmentKind::Document);
            }
            if contains_subslice(head, b"application/vnd.oasis.opendocument.presentation") {
                return (MIME_ODP, AttachmentKind::Document);
            }
        }
    }

    // Also inspect raw local headers (works even when caller only supplied a prefix buffer)
    if contains_subslice(head, b"word/document.xml") || contains_subslice(head, b"word/") {
        return (MIME_DOCX, AttachmentKind::Document);
    }
    if contains_subslice(head, b"xl/workbook.xml") || contains_subslice(head, b"xl/") {
        return (MIME_XLSX, AttachmentKind::Spreadsheet);
    }
    if contains_subslice(head, b"ppt/presentation.xml") || contains_subslice(head, b"ppt/") {
        return (MIME_PPTX, AttachmentKind::Document);
    }
    if contains_subslice(head, b"application/vnd.oasis.opendocument.spreadsheet") {
        return (MIME_ODS, AttachmentKind::Spreadsheet);
    }
    if contains_subslice(head, b"application/vnd.oasis.opendocument.text") {
        return (MIME_ODT, AttachmentKind::Document);
    }

    match ext {
        Some("docx") => (MIME_DOCX, AttachmentKind::Document),
        Some("xlsx") => (MIME_XLSX, AttachmentKind::Spreadsheet),
        Some("pptx") => (MIME_PPTX, AttachmentKind::Document),
        Some("ods") => (MIME_ODS, AttachmentKind::Spreadsheet),
        Some("odt") => (MIME_ODT, AttachmentKind::Document),
        Some("odp") => (MIME_ODP, AttachmentKind::Document),
        _ => ("application/zip", AttachmentKind::Archive),
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_strict_magic_extension(ext: &str) -> bool {
    matches!(
        ext,
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "pdf"
            | "docx"
            | "xlsx"
            | "pptx"
            | "ods"
            | "odt"
            | "odp"
            | "xls"
            | "doc"
            | "zip"
            | "gz"
            | "mp3"
            | "wav"
            | "ogg"
            | "flac"
            | "mp4"
            | "mov"
            | "webm"
            | "mkv"
    )
}

fn extension_matches_magic(ext: &str, magic_mime: &str) -> bool {
    match ext {
        "png" => magic_mime == "image/png",
        "jpg" | "jpeg" => magic_mime == "image/jpeg",
        "gif" => magic_mime == "image/gif",
        "webp" => magic_mime == "image/webp",
        "pdf" => magic_mime == "application/pdf",
        "docx" => magic_mime == MIME_DOCX || magic_mime == "application/zip",
        "xlsx" => magic_mime == MIME_XLSX || magic_mime == "application/zip",
        "pptx" => magic_mime == MIME_PPTX || magic_mime == "application/zip",
        "ods" => magic_mime == MIME_ODS || magic_mime == "application/zip",
        "odt" => magic_mime == MIME_ODT || magic_mime == "application/zip",
        "odp" => magic_mime == MIME_ODP || magic_mime == "application/zip",
        "zip" => matches!(
            magic_mime,
            "application/zip" | MIME_DOCX | MIME_XLSX | MIME_PPTX | MIME_ODS | MIME_ODT | MIME_ODP
        ),
        "xls" => magic_mime == "application/vnd.ms-excel",
        "doc" => magic_mime == "application/msword",
        "gz" => magic_mime == "application/gzip",
        "mp3" => magic_mime == "audio/mpeg",
        "wav" => magic_mime == "audio/wav",
        "ogg" | "opus" => magic_mime == "audio/ogg",
        "flac" => magic_mime == "audio/flac",
        "m4a" => magic_mime == "audio/mp4" || magic_mime == "video/mp4",
        "mp4" | "mov" => magic_mime == "video/mp4",
        "webm" | "mkv" => magic_mime == "video/webm",
        // Non-magic extensions (e.g., .txt/.md/.json) receiving binary magic -> treat as mismatch if image/pdf
        "txt" | "md" | "markdown" | "csv" | "json" | "yaml" | "yml" | "toml" | "html" | "htm"
        | "xml" | "rs" | "ts" | "js" | "py" => false,
        _ => true,
    }
}

fn mime_from_text_extension(ext: &str) -> Option<(&'static str, AttachmentKind)> {
    match ext {
        "md" | "markdown" => Some(("text/markdown", AttachmentKind::Text)),
        "csv" => Some(("text/csv", AttachmentKind::Spreadsheet)),
        "tsv" => Some(("text/tab-separated-values", AttachmentKind::Text)),
        "json" => Some(("application/json", AttachmentKind::Text)),
        "yaml" | "yml" => Some(("application/yaml", AttachmentKind::Text)),
        "toml" => Some(("application/toml", AttachmentKind::Text)),
        "xml" => Some(("application/xml", AttachmentKind::Text)),
        "html" | "htm" => Some(("text/html", AttachmentKind::WebPage)),
        "txt" | "log" | "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "go" | "java" | "c" | "cc"
        | "cpp" | "h" | "hpp" | "sh" | "bash" | "zsh" | "sql" | "css" | "scss" | "ini" | "cfg"
        | "env" => Some(("text/plain", AttachmentKind::Text)),
        _ => None,
    }
}

fn detect_text_encoding(bytes: &[u8]) -> (Option<&'static str>, bool) {
    if bytes.is_empty() {
        return (Some("utf-8"), false);
    }
    let sample = &bytes[..bytes.len().min(8192)];

    // UTF-16 BOMs
    if sample.starts_with(b"\xFF\xFE") {
        return (Some("utf-16le"), false);
    }
    if sample.starts_with(b"\xFE\xFF") {
        return (Some("utf-16be"), false);
    }

    // NUL byte indicates binary payload
    if sample.contains(&0) {
        return (None, false);
    }

    // UTF-8 (with or without BOM)
    let stripped = sample.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(sample);
    if let Ok(text) = std::str::from_utf8(stripped) {
        if looks_printable(text) {
            return (Some("utf-8"), looks_like_html(text));
        }
        return (None, false);
    }

    // Check if prefix ends mid-UTF-8 char (when caller passed truncated head_bytes)
    if let Err(err) = std::str::from_utf8(stripped)
        && err.error_len().is_none()
        && err.valid_up_to() > 0
        && let Ok(text) = std::str::from_utf8(&stripped[..err.valid_up_to()])
        && looks_printable(text)
    {
        return (Some("utf-8"), looks_like_html(text));
    }

    // Try GBK / GB18030
    let (decoded, _, had_errors) = encoding_rs::GB18030.decode(sample);
    if !had_errors && looks_printable(&decoded) {
        return (Some("gbk"), looks_like_html(&decoded));
    }

    (None, false)
}

fn looks_printable(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    let mut total = 0usize;
    let mut control = 0usize;
    for ch in text.chars() {
        total += 1;
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t' | '\x0c') {
            control += 1;
        }
    }
    control * 20 <= total
}

fn looks_like_html(text: &str) -> bool {
    let lower = text.trim_start().to_ascii_lowercase();
    lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
        || (lower.contains("<html") && lower.contains("</html>"))
        || (lower.contains("<script") && lower.contains("</script>"))
}
