use std::io::{Cursor, Read};

use lopdf::{Document as PdfDocument, Object as PdfObject, content::Content as PdfContent};
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event as XmlEvent;
use serde_json::json;
use warpin_harness_core::{
    AttachmentKind, DEFAULT_DOCUMENT_WINDOW_PAGES, DocumentWindowOptions, HARD_DOCUMENT_MAX_PAGES,
    ProbeMetadata, ReadWindowOptions,
};

use crate::{ExtractError, ExtractInput, ExtractResult, ExtractStatus, FileExtractor, SniffResult};

pub const MAX_ZIP_COMPRESSION_RATIO: f64 = 100.0;
pub const MAX_ZIP_ENTRY_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
pub const MAX_ZIP_TOTAL_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const MAX_ZIP_ENTRIES: usize = 1_024;
const RATIO_CHECK_MIN_BYTES: u64 = 16 * 1024;

const MIME_DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

#[derive(Clone, Copy, Debug, Default)]
pub struct DocumentExtractor;

impl DocumentExtractor {
    pub const fn new() -> Self {
        Self
    }
}

fn check_zip_entry_bounds(
    name: &str,
    compressed: u64,
    uncompressed: u64,
) -> Result<(), ExtractError> {
    if uncompressed > MAX_ZIP_ENTRY_BYTES {
        return Err(ExtractError::ZipBombDetected {
            reason: format!(
                "zip entry '{name}' uncompressed size ({uncompressed} bytes) exceeds limit ({MAX_ZIP_ENTRY_BYTES} bytes)"
            ),
        });
    }
    if uncompressed > RATIO_CHECK_MIN_BYTES {
        let ratio = uncompressed as f64 / compressed.max(1) as f64;
        if ratio > MAX_ZIP_COMPRESSION_RATIO {
            return Err(ExtractError::ZipBombDetected {
                reason: format!(
                    "zip entry '{name}' compression ratio ({ratio:.1}x) exceeds limit ({MAX_ZIP_COMPRESSION_RATIO:.0}x)"
                ),
            });
        }
    }
    Ok(())
}

fn read_docx_xml_guarded(bytes: &[u8]) -> Result<Vec<u8>, ExtractError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| ExtractError::MalformedContent(format!("invalid DOCX zip archive: {e}")))?;

    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(ExtractError::ZipBombDetected {
            reason: format!(
                "zip archive contains {} entries (limit {MAX_ZIP_ENTRIES})",
                archive.len()
            ),
        });
    }

    // Pre-scan ALL entries in the central directory against entry/total/ratio limits
    let mut total_declared: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| ExtractError::MalformedContent(format!("zip header error: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| ExtractError::MalformedContent(format!("zip entry name error: {e}")))?
            .into_owned();
        let compressed = entry.compressed_size();
        let declared_uncompressed = entry.size();
        check_zip_entry_bounds(&name, compressed, declared_uncompressed)?;
        total_declared = total_declared.saturating_add(declared_uncompressed);
        if total_declared > MAX_ZIP_TOTAL_BYTES {
            return Err(ExtractError::ZipBombDetected {
                reason: format!(
                    "zip archive total uncompressed size ({total_declared} bytes) exceeds limit ({MAX_ZIP_TOTAL_BYTES} bytes)"
                ),
            });
        }
    }

    let entry = archive
        .by_name("word/document.xml")
        .map_err(|_| ExtractError::MalformedContent("DOCX missing word/document.xml".into()))?;
    let compressed_size = entry.compressed_size();

    // Stream-decompress with hard byte cap (never trust header size alone!)
    let mut limited = entry.take(MAX_ZIP_ENTRY_BYTES + 1);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| ExtractError::MalformedContent(format!("DOCX decompress failed: {e}")))?;

    check_zip_entry_bounds("word/document.xml", compressed_size, out.len() as u64)?;
    Ok(out)
}

fn parse_docx_markdown(xml: &[u8]) -> Result<(String, usize, usize), ExtractError> {
    let mut reader = XmlReader::from_reader(xml);
    reader.config_mut().trim_text(false);

    let mut buf = Vec::new();
    let mut blocks: Vec<String> = Vec::new();
    let mut paragraph_count = 0usize;
    let mut table_count = 0usize;

    let mut in_table = false;
    let mut current_table: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut in_cell = false;
    let mut cell_paragraphs: Vec<String> = Vec::new();

    let mut in_para = false;
    let mut current_para = String::new();
    let mut heading_level: Option<usize> = None;
    let mut in_text = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(XmlEvent::Start(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                match local {
                    b"tbl" => {
                        in_table = true;
                        current_table.clear();
                    }
                    b"tr" if in_table => {
                        current_row.clear();
                    }
                    b"tc" if in_table => {
                        in_cell = true;
                        cell_paragraphs.clear();
                    }
                    b"p" => {
                        in_para = true;
                        current_para.clear();
                        heading_level = None;
                    }
                    b"pStyle" if in_para => {
                        heading_level = extract_heading_level(&e);
                    }
                    b"t" if in_para => {
                        in_text = true;
                    }
                    _ => {}
                }
            }
            Ok(XmlEvent::Empty(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                match local {
                    b"pStyle" if in_para => {
                        heading_level = extract_heading_level(&e);
                    }
                    b"tab" if in_para => current_para.push('\t'),
                    b"br" | b"cr" if in_para => current_para.push('\n'),
                    _ => {}
                }
            }
            Ok(XmlEvent::Text(t)) if in_text => {
                if let Ok(decoded) = t.decode() {
                    current_para.push_str(&decoded);
                }
            }
            Ok(XmlEvent::End(e)) => {
                let qname = e.name();
                let local = local_name(qname.as_ref());
                match local {
                    b"t" => in_text = false,
                    b"p" if in_para => {
                        in_para = false;
                        let text = current_para.trim().to_owned();
                        if in_cell {
                            if !text.is_empty() {
                                cell_paragraphs.push(text);
                            }
                        } else if !text.is_empty() {
                            paragraph_count += 1;
                            if let Some(level) = heading_level {
                                let hashes = "#".repeat(level.clamp(1, 6));
                                blocks.push(format!("{hashes} {text}"));
                            } else {
                                blocks.push(text);
                            }
                        }
                    }
                    b"tc" if in_cell => {
                        in_cell = false;
                        current_row.push(cell_paragraphs.join(" "));
                    }
                    b"tr" if in_table => {
                        if !current_row.is_empty() {
                            current_table.push(std::mem::take(&mut current_row));
                        }
                    }
                    b"tbl" if in_table => {
                        in_table = false;
                        if !current_table.is_empty() {
                            table_count += 1;
                            blocks.push(render_markdown_table(&current_table));
                            current_table.clear();
                        }
                    }
                    _ => {}
                }
            }
            Ok(XmlEvent::Eof) => break,
            Err(err) => {
                return Err(ExtractError::MalformedContent(format!(
                    "DOCX XML parse error: {err}"
                )));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok((blocks.join("\n\n"), paragraph_count, table_count))
}

fn local_name(full: &[u8]) -> &[u8] {
    match full.iter().rposition(|&b| b == b':') {
        Some(pos) => &full[pos + 1..],
        None => full,
    }
}

fn extract_heading_level(e: &quick_xml::events::BytesStart<'_>) -> Option<usize> {
    for attr in e.attributes().flatten() {
        if local_name(attr.key.as_ref()) == b"val" {
            let val = String::from_utf8_lossy(&attr.value);
            let lower = val.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("heading") {
                return rest.trim().parse::<usize>().ok().or(Some(1));
            }
            if lower == "title" {
                return Some(1);
            }
        }
    }
    None
}

fn render_markdown_table(rows: &[Vec<String>]) -> String {
    let col_count = rows.iter().map(Vec::len).max().unwrap_or(0);
    if col_count == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (idx, row) in rows.iter().enumerate() {
        out.push('|');
        for c in 0..col_count {
            let cell = row
                .get(c)
                .map(|s| s.replace('|', "\\|").replace('\n', " "))
                .unwrap_or_default();
            out.push(' ');
            out.push_str(&cell);
            out.push_str(" |");
        }
        out.push('\n');
        if idx == 0 {
            out.push('|');
            for _ in 0..col_count {
                out.push_str(" --- |");
            }
            out.push('\n');
        }
    }
    out.trim_end().to_owned()
}

fn extract_pdf_page_text(doc: &PdfDocument, page_num: u32) -> String {
    if let Ok(text) = doc.extract_text(&[page_num]) {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }

    // Fallback: inspect content stream Tj / TJ operators directly for simple fonts
    let Some(&page_id) = doc.get_pages().get(&page_num) else {
        return String::new();
    };
    let raw_content = doc.get_page_content(page_id);
    if raw_content.is_empty() {
        return String::new();
    }
    let Ok(content) = PdfContent::decode(&raw_content) else {
        return String::new();
    };

    let mut chunks = Vec::new();
    for op in content.operations {
        match op.operator.as_str() {
            "Tj" | "'" | "\"" => {
                for operand in &op.operands {
                    if let PdfObject::String(bytes, _) = operand {
                        chunks.push(String::from_utf8_lossy(bytes).into_owned());
                    }
                }
            }
            "TJ" => {
                for operand in &op.operands {
                    if let PdfObject::Array(items) = operand {
                        let mut line = String::new();
                        for item in items {
                            if let PdfObject::String(bytes, _) = item {
                                line.push_str(&String::from_utf8_lossy(bytes));
                            }
                        }
                        if !line.is_empty() {
                            chunks.push(line);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    chunks.join("\n").trim().to_owned()
}

fn extract_docx(sniff: &SniffResult, bytes: &[u8]) -> Result<ExtractResult, ExtractError> {
    let xml = read_docx_xml_guarded(bytes)?;
    let (markdown, paragraph_count, table_count) = parse_docx_markdown(&xml)?;

    let mut probe = ProbeMetadata::new(
        AttachmentKind::Document,
        &sniff.media_type,
        bytes.len() as u64,
    );
    probe.has_text_layer = Some(!markdown.trim().is_empty());

    Ok(ExtractResult {
        status: ExtractStatus::Ok,
        probe,
        content_text: Some(markdown),
        structured: json!({
            "format": "docx",
            "paragraph_count": paragraph_count,
            "table_count": table_count,
        }),
        multimodal_parts: Vec::new(),
        truncated: false,
        next_cursor: None,
    })
}

fn extract_pdf(
    sniff: &SniffResult,
    bytes: &[u8],
    opts: &DocumentWindowOptions,
) -> Result<ExtractResult, ExtractError> {
    let doc = PdfDocument::load_mem(bytes)
        .map_err(|e| ExtractError::MalformedContent(format!("invalid PDF document: {e}")))?;
    let pages_map = doc.get_pages();
    let total_pages = pages_map.len() as u32;

    let mut probe = ProbeMetadata::new(
        AttachmentKind::Document,
        &sniff.media_type,
        bytes.len() as u64,
    );
    probe.page_count = Some(total_pages);

    if total_pages == 0 {
        probe.has_text_layer = Some(false);
        return Ok(ExtractResult {
            status: ExtractStatus::Ok,
            probe,
            content_text: Some(String::new()),
            structured: json!({
                "format": "pdf",
                "page_count": 0,
                "pages": [],
            }),
            multimodal_parts: Vec::new(),
            truncated: false,
            next_cursor: None,
        });
    }

    let start_page = opts.start_page.unwrap_or(1).min(total_pages);
    let default_end = start_page
        .saturating_add(DEFAULT_DOCUMENT_WINDOW_PAGES - 1)
        .min(total_pages);
    let end_page = opts
        .end_page
        .unwrap_or(default_end)
        .min(total_pages)
        .min(start_page.saturating_add(HARD_DOCUMENT_MAX_PAGES - 1));

    let mut page_entries = Vec::new();
    let mut rendered_pages = Vec::new();
    let mut any_text = false;

    for page_num in start_page..=end_page {
        let text = extract_pdf_page_text(&doc, page_num);
        if !text.is_empty() {
            any_text = true;
        }
        rendered_pages.push(format!("--- Page {page_num} ---\n{text}"));
        page_entries.push(json!({
            "page": page_num,
            "text": text,
        }));
    }

    // If requested slice had no text, check up to first 10 pages to see if PDF has ANY text layer
    if !any_text {
        for page_num in 1..=total_pages.min(10) {
            if !extract_pdf_page_text(&doc, page_num).is_empty() {
                any_text = true;
                break;
            }
        }
    }

    probe.has_text_layer = Some(any_text);

    if !any_text {
        return Ok(ExtractResult {
            status: ExtractStatus::ScanPdfRequiresVision,
            probe,
            content_text: None,
            structured: json!({
                "format": "pdf",
                "page_count": total_pages,
                "has_text_layer": false,
                "reason": "PDF contains no extractable text layer; visual page rendering is required",
            }),
            multimodal_parts: Vec::new(),
            truncated: false,
            next_cursor: None,
        });
    }

    let truncated = end_page < total_pages;
    let next_cursor = truncated.then(|| format!("page:{}", end_page + 1));

    Ok(ExtractResult {
        status: if truncated {
            ExtractStatus::Truncated
        } else {
            ExtractStatus::Ok
        },
        probe,
        content_text: Some(rendered_pages.join("\n\n")),
        structured: json!({
            "format": "pdf",
            "page_count": total_pages,
            "start_page": start_page,
            "end_page": end_page,
            "has_text_layer": true,
            "pages": page_entries,
        }),
        multimodal_parts: Vec::new(),
        truncated,
        next_cursor,
    })
}

impl FileExtractor for DocumentExtractor {
    fn name(&self) -> &'static str {
        "document"
    }

    fn supports(&self, sniff: &SniffResult) -> bool {
        sniff.attachment_kind == AttachmentKind::Document
            && matches!(sniff.media_type.as_str(), "application/pdf" | MIME_DOCX)
    }

    fn probe(&self, sniff: &SniffResult, bytes: &[u8]) -> Result<ProbeMetadata, ExtractError> {
        match sniff.media_type.as_str() {
            "application/pdf" => {
                let doc = PdfDocument::load_mem(bytes).map_err(|e| {
                    ExtractError::MalformedContent(format!("invalid PDF document: {e}"))
                })?;
                let total_pages = doc.get_pages().len() as u32;
                let mut has_text = false;
                for p in 1..=total_pages.min(5) {
                    if !extract_pdf_page_text(&doc, p).is_empty() {
                        has_text = true;
                        break;
                    }
                }
                let mut probe = ProbeMetadata::new(
                    AttachmentKind::Document,
                    &sniff.media_type,
                    bytes.len() as u64,
                );
                probe.page_count = Some(total_pages);
                probe.has_text_layer = Some(has_text);
                Ok(probe)
            }
            MIME_DOCX => {
                let _ = read_docx_xml_guarded(bytes)?;
                let mut probe = ProbeMetadata::new(
                    AttachmentKind::Document,
                    &sniff.media_type,
                    bytes.len() as u64,
                );
                probe.has_text_layer = Some(true);
                Ok(probe)
            }
            other => Err(ExtractError::UnsupportedMediaType {
                media_type: other.to_owned(),
            }),
        }
    }

    fn extract(
        &self,
        sniff: &SniffResult,
        input: &ExtractInput<'_>,
    ) -> Result<ExtractResult, ExtractError> {
        let opts = match &input.window {
            Some(ReadWindowOptions::Document(d)) => d.clone(),
            Some(_) => {
                return Err(ExtractError::InvalidWindow(
                    "expected document ReadWindowOptions for document extractor".into(),
                ));
            }
            None => DocumentWindowOptions::default(),
        };

        match sniff.media_type.as_str() {
            MIME_DOCX => extract_docx(sniff, input.bytes),
            "application/pdf" => extract_pdf(sniff, input.bytes, &opts),
            other => Err(ExtractError::UnsupportedMediaType {
                media_type: other.to_owned(),
            }),
        }
    }
}
