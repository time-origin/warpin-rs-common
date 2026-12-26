use std::io::{Cursor, Write};
use std::sync::Arc;

use base64::Engine as _;
use image::{ImageBuffer, Rgba};
use lopdf::{Document, Object, Stream, content::Content, content::Operation, dictionary};
use serde_json::json;
use warpin_content_extract::{
    ContentExtractTool, ExtractError, ExtractInput, ExtractStatus, ExtractorRegistry,
    IMAGE_MAX_EDGE_HIGH, IMAGE_MAX_EDGE_LOW, IMAGE_MAX_EDGE_MEDIUM, parse_a1_range,
    sniff_media_type,
};
use warpin_harness_core::{
    AttachmentKind, DocumentLayer, DocumentWindowOptions, HarnessRegistry, ImageWindowOptions,
    MediaResolution, MultimodalPart, ReadWindowOptions, SpreadsheetLayer, SpreadsheetWindowOptions,
    TextWindowOptions, ToolContext, ToolStatus, TrustBoundary,
};
use zip::write::SimpleFileOptions;

fn make_png(width: u32, height: u32) -> Vec<u8> {
    let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_fn(width, height, |x, y| {
        Rgba([(x % 256) as u8, (y % 256) as u8, 128, 255])
    });
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Png)
        .expect("encode png");
    out.into_inner()
}

fn make_minimal_docx(paragraphs: &[(&str, bool)], table_rows: &[&[&str]]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        zw.start_file("[Content_Types].xml", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#,
        )
        .unwrap();

        let mut body = String::new();
        for (text, is_heading) in paragraphs {
            if *is_heading {
                body.push_str(&format!(
                    r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>"#
                ));
            } else {
                body.push_str(&format!(r#"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"#));
            }
        }
        if !table_rows.is_empty() {
            body.push_str("<w:tbl>");
            for row in table_rows {
                body.push_str("<w:tr>");
                for cell in *row {
                    body.push_str(&format!(
                        r#"<w:tc><w:p><w:r><w:t>{cell}</w:t></w:r></w:p></w:tc>"#
                    ));
                }
                body.push_str("</w:tr>");
            }
            body.push_str("</w:tbl>");
        }

        let doc_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>{body}</w:body>
</w:document>"#
        );
        zw.start_file("word/document.xml", opts).unwrap();
        zw.write_all(doc_xml.as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    buf.into_inner()
}

fn make_zip_bomb_docx(uncompressed_size: usize) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("[Content_Types].xml", opts).unwrap();
        zw.write_all(br#"<Types/>"#).unwrap();
        zw.start_file("word/document.xml", opts).unwrap();
        // Highly compressible zeroes achieve >1000x ratio
        let chunk = vec![b'0'; 64 * 1024];
        let mut remaining = uncompressed_size;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            zw.write_all(&chunk[..n]).unwrap();
            remaining -= n;
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

fn make_minimal_xlsx() -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        zw.start_file("[Content_Types].xml", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
        )
        .unwrap();

        zw.start_file("_rels/.rels", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
        )
        .unwrap();

        zw.start_file("xl/workbook.xml", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Summary" sheetId="1" r:id="rId1"/>
    <sheet name="Metrics" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>"#,
        )
        .unwrap();

        zw.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#,
        )
        .unwrap();

        zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>Item</t></is></c>
      <c r="B1" t="inlineStr"><is><t>Value</t></is></c>
    </row>
    <row r="2">
      <c r="A2" t="inlineStr"><is><t>Alpha</t></is></c>
      <c r="B2"><v>10</v></c>
    </row>
    <row r="3">
      <c r="A3" t="inlineStr"><is><t>Beta</t></is></c>
      <c r="B3"><v>25</v></c>
    </row>
    <row r="4">
      <c r="A4" t="inlineStr"><is><t>Total</t></is></c>
      <c r="B4"><f>SUM(B2:B3)</f><v>35</v></c>
    </row>
  </sheetData>
</worksheet>"#,
        )
        .unwrap();

        zw.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>Quarter</t></is></c>
      <c r="B1" t="inlineStr"><is><t>Revenue</t></is></c>
    </row>
    <row r="2">
      <c r="A2" t="inlineStr"><is><t>Q1</t></is></c>
      <c r="B2"><v>420</v></c>
    </row>
  </sheetData>
</worksheet>"#,
        )
        .unwrap();

        zw.finish().unwrap();
    }
    buf.into_inner()
}

fn make_text_pdf(pages: &[&str]) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_id,
        },
    });

    let mut kids = Vec::new();
    for text in pages {
        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec!["F1".into(), 12.into()]),
                Operation::new("Td", vec![72.into(), 720.into()]),
                Operation::new("Tj", vec![Object::string_literal(*text)]),
                Operation::new("ET", vec![]),
            ],
        };
        let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            "Resources" => resources_id,
            "Contents" => content_id,
        });
        kids.push(page_id.into());
    }

    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => kids,
            "Count" => pages.len() as i64,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);

    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

fn make_scan_only_pdf() -> Vec<u8> {
    // Valid PDF page containing only an empty graphics/image stream and zero text operators
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let content_id = doc.add_object(Stream::new(
        dictionary! {},
        b"q 100 0 0 100 0 0 cm Q".to_vec(),
    ));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

#[test]
fn sniff_media_type_detects_magic_fallbacks_and_rejects_spoofed_extensions() {
    // 1. PNG magic
    let png = make_png(8, 8);
    let r = sniff_media_type(Some("pic.png"), Some("application/octet-stream"), &png).unwrap();
    assert_eq!(r.media_type, "image/png");
    assert_eq!(r.attachment_kind, AttachmentKind::Image);
    assert!(r.detected_by_magic);

    // 2. JPEG magic
    let jpeg_head = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'];
    let r = sniff_media_type(Some("photo.jpg"), None, &jpeg_head).unwrap();
    assert_eq!(r.media_type, "image/jpeg");
    assert_eq!(r.attachment_kind, AttachmentKind::Image);

    // 3. GIF magic
    let r = sniff_media_type(Some("anim.gif"), None, b"GIF89a\x01\x00\x01\x00").unwrap();
    assert_eq!(r.media_type, "image/gif");

    // 4. WebP magic
    let r = sniff_media_type(Some("hero.webp"), None, b"RIFF\x10\x00\x00\x00WEBPVP8 ").unwrap();
    assert_eq!(r.media_type, "image/webp");

    // 5. PDF magic
    let pdf = make_text_pdf(&["Hello"]);
    let r = sniff_media_type(Some("report.pdf"), None, &pdf).unwrap();
    assert_eq!(r.media_type, "application/pdf");
    assert_eq!(r.attachment_kind, AttachmentKind::Document);

    // 6. DOCX magic (OOXML zip)
    let docx = make_minimal_docx(&[("Title", true)], &[]);
    let r = sniff_media_type(Some("spec.docx"), Some("application/octet-stream"), &docx).unwrap();
    assert_eq!(
        r.media_type,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    );
    assert_eq!(r.attachment_kind, AttachmentKind::Document);

    // 7. XLSX magic (OOXML zip)
    let xlsx = make_minimal_xlsx();
    let r = sniff_media_type(Some("data.xlsx"), Some("application/octet-stream"), &xlsx).unwrap();
    assert_eq!(
        r.media_type,
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    );
    assert_eq!(r.attachment_kind, AttachmentKind::Spreadsheet);

    // 8. Markdown extension fallback when declared application/octet-stream
    let r = sniff_media_type(
        Some("notes.md"),
        Some("application/octet-stream"),
        b"# Heading\nhello world\n",
    )
    .unwrap();
    assert_eq!(r.media_type, "text/markdown");
    assert_eq!(r.attachment_kind, AttachmentKind::Text);

    // 9. GBK text detection
    let (gbk_bytes, _, _) = encoding_rs::GBK.encode("你好世界，这是GBK测试文本。");
    let r = sniff_media_type(Some("legacy.txt"), None, &gbk_bytes).unwrap();
    assert_eq!(r.media_type, "text/plain");
    assert_eq!(r.attachment_kind, AttachmentKind::Text);
    assert_eq!(r.encoding.as_deref(), Some("gbk"));

    // 10. CSV fallback
    let r = sniff_media_type(Some("metrics.csv"), None, b"a,b\n1,2\n").unwrap();
    assert_eq!(r.media_type, "text/csv");
    assert_eq!(r.attachment_kind, AttachmentKind::Spreadsheet);

    // 11. Spoofed .png containing HTML MUST be rejected
    let spoofed_png = sniff_media_type(
        Some("avatar.png"),
        Some("image/png"),
        b"<html><body><script>alert(1)</script></body></html>",
    );
    assert!(matches!(
        spoofed_png,
        Err(ExtractError::SpoofedExtension { .. })
    ));

    // 12. Spoofed .pdf containing PNG magic MUST be rejected
    let spoofed_pdf = sniff_media_type(Some("invoice.pdf"), Some("application/pdf"), &png);
    assert!(matches!(
        spoofed_pdf,
        Err(ExtractError::SpoofedExtension { .. })
    ));
}

#[test]
fn text_extractor_supports_utf8_gbk_and_multibyte_safe_cursor() {
    let registry = ExtractorRegistry::default_registry();

    // GBK file decoding
    let (gbk_bytes, _, _) = encoding_rs::GBK.encode("第一行：文档\n第二行：表格\n第三行：完成\n");
    let res = registry
        .extract(&ExtractInput {
            file_name: Some("gbk.txt"),
            declared_mime: None,
            bytes: &gbk_bytes,
            window: None,
        })
        .expect("extract gbk");
    assert_eq!(res.status, ExtractStatus::Ok);
    assert!(
        res.content_text
            .as_deref()
            .unwrap()
            .contains("第一行：文档")
    );
    assert_eq!(res.probe.encoding.as_deref(), Some("gbk"));

    // Multi-byte UTF-8 safe byte-cursor pagination (never panics or splits a 3-byte Chinese char)
    let repeated_zh = "中文测试字符数据".repeat(50); // 1200 bytes
    let first = registry
        .extract(&ExtractInput {
            file_name: Some("zh.txt"),
            declared_mime: Some("text/plain"),
            bytes: repeated_zh.as_bytes(),
            window: Some(ReadWindowOptions::Text(TextWindowOptions {
                start_line: None,
                end_line: None,
                max_lines: None,
                byte_offset: Some(0),
                max_bytes: Some(100), // 100 is not a multiple of 3!
            })),
        })
        .expect("page 1");
    assert!(first.truncated);
    let chunk1 = first.content_text.expect("chunk1");
    assert!(chunk1.len() <= 100);
    assert!(chunk1.len() >= 96);
    assert!(first.next_cursor.is_some());

    let next_offset: usize = first
        .next_cursor
        .as_deref()
        .unwrap()
        .strip_prefix("byte:")
        .expect("byte cursor")
        .parse()
        .expect("parse offset");
    let second = registry
        .extract(&ExtractInput {
            file_name: Some("zh.txt"),
            declared_mime: Some("text/plain"),
            bytes: repeated_zh.as_bytes(),
            window: Some(ReadWindowOptions::Text(TextWindowOptions {
                start_line: None,
                end_line: None,
                max_lines: None,
                byte_offset: Some(next_offset),
                max_bytes: Some(100),
            })),
        })
        .expect("page 2");
    let chunk2 = second.content_text.expect("chunk2");
    assert!(repeated_zh.starts_with(&format!("{chunk1}{chunk2}")));

    // Line-cap enforcement (>800 lines truncates at 800)
    let many_lines = (1..=1000)
        .map(|i| format!("line-{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let line_res = registry
        .extract(&ExtractInput {
            file_name: Some("big.log"),
            declared_mime: None,
            bytes: many_lines.as_bytes(),
            window: None,
        })
        .expect("extract big log");
    assert!(line_res.truncated);
    assert_eq!(line_res.content_text.unwrap().lines().count(), 800);
}

#[test]
fn image_normalizer_scales_by_resolution_tier_and_verifies_magic() {
    let registry = ExtractorRegistry::default_registry();
    let big_png = make_png(3000, 1500);

    for (res_tier, expected_max) in [
        (MediaResolution::Low, IMAGE_MAX_EDGE_LOW),
        (MediaResolution::Medium, IMAGE_MAX_EDGE_MEDIUM),
        (MediaResolution::High, IMAGE_MAX_EDGE_HIGH),
    ] {
        let out = registry
            .extract(&ExtractInput {
                file_name: Some("wide.png"),
                declared_mime: Some("image/png"),
                bytes: &big_png,
                window: Some(ReadWindowOptions::Image(ImageWindowOptions {
                    media_resolution: res_tier,
                })),
            })
            .expect("normalize image");
        assert_eq!(out.status, ExtractStatus::Ok);
        assert_eq!(out.probe.width, Some(3000));
        assert_eq!(out.probe.height, Some(1500));
        assert_eq!(out.multimodal_parts.len(), 1);
        match &out.multimodal_parts[0] {
            MultimodalPart::ImageBase64 {
                media_type,
                data_base64,
                width,
                height,
            } => {
                assert_eq!(media_type, "image/png");
                assert_eq!(*width, Some(expected_max));
                assert_eq!(*height, Some(expected_max / 2));
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(data_base64)
                    .expect("valid base64");
                assert!(decoded.starts_with(b"\x89PNG\r\n\x1a\n"));
            }
            other => panic!("unexpected part: {other:?}"),
        }
    }

    // Small images are never upscaled
    let small_png = make_png(320, 200);
    let small_out = registry
        .extract(&ExtractInput {
            file_name: Some("thumb.png"),
            declared_mime: Some("image/png"),
            bytes: &small_png,
            window: Some(ReadWindowOptions::Image(ImageWindowOptions {
                media_resolution: MediaResolution::High,
            })),
        })
        .expect("small image");
    match &small_out.multimodal_parts[0] {
        MultimodalPart::ImageBase64 { width, height, .. } => {
            assert_eq!((*width, *height), (Some(320), Some(200)));
        }
        other => panic!("unexpected part: {other:?}"),
    }
}

#[test]
fn spreadsheet_extractor_handles_xlsx_formulas_a1_and_streaming_csv_cap() {
    let r = parse_a1_range("B2:D10").expect("parse A1");
    assert_eq!(
        (r.start_row, r.start_col, r.end_row, r.end_col),
        (1, 1, 9, 3)
    );
    let wide = parse_a1_range("AA1:AB2").expect("parse AA1");
    assert_eq!((wide.start_col, wide.end_col), (26, 27));
    assert!(parse_a1_range("Z5:A1").is_err());

    let registry = ExtractorRegistry::default_registry();
    let xlsx = make_minimal_xlsx();
    let res = registry
        .extract(&ExtractInput {
            file_name: Some("report.xlsx"),
            declared_mime: None,
            bytes: &xlsx,
            window: Some(ReadWindowOptions::Spreadsheet(SpreadsheetWindowOptions {
                sheet_index: Some(1),
                sheet_name: None,
                visible_cells: Some("A1:B4".into()),
                layers: vec![SpreadsheetLayer::Data, SpreadsheetLayer::Formulas],
                max_cells: Some(2000),
                media_resolution: MediaResolution::Medium,
            })),
        })
        .expect("extract xlsx");
    assert_eq!(res.status, ExtractStatus::Ok);
    assert_eq!(res.probe.sheet_names, vec!["Summary", "Metrics"]);
    let text = res.content_text.as_deref().unwrap();
    assert!(text.contains("Alpha"));
    assert!(text.contains("35"));
    assert!(text.contains("SUM(B2:B3)"));

    // Select second sheet by name
    let sheet2 = registry
        .extract(&ExtractInput {
            file_name: Some("report.xlsx"),
            declared_mime: None,
            bytes: &xlsx,
            window: Some(ReadWindowOptions::Spreadsheet(SpreadsheetWindowOptions {
                sheet_index: None,
                sheet_name: Some("Metrics".into()),
                visible_cells: Some("A1:B2".into()),
                layers: vec![SpreadsheetLayer::Data],
                max_cells: Some(2000),
                media_resolution: MediaResolution::Low,
            })),
        })
        .expect("extract sheet 2");
    assert!(sheet2.content_text.as_deref().unwrap().contains("420"));

    // Streaming CSV cell cap truncation
    let mut csv_data = String::from("c1,c2,c3,c4,c5\n");
    for i in 0..600 {
        csv_data.push_str(&format!("{i},a,b,c,d\n"));
    }
    let csv_res = registry
        .extract(&ExtractInput {
            file_name: Some("large.csv"),
            declared_mime: Some("text/csv"),
            bytes: csv_data.as_bytes(),
            window: Some(ReadWindowOptions::Spreadsheet(SpreadsheetWindowOptions {
                sheet_index: Some(1),
                sheet_name: None,
                visible_cells: None,
                layers: vec![SpreadsheetLayer::Data],
                max_cells: Some(100),
                media_resolution: MediaResolution::Low,
            })),
        })
        .expect("extract csv");
    assert!(csv_res.truncated);
    assert!(csv_res.next_cursor.is_some());
}

#[test]
fn document_extractor_extracts_docx_blocks_zip_bomb_and_handles_pdf_text_vs_scan() {
    let registry = ExtractorRegistry::default_registry();

    // DOCX headings, paragraphs, and tables
    let docx = make_minimal_docx(
        &[
            ("Architecture Overview", true),
            ("Pure Rust extraction.", false),
        ],
        &[&["Crate", "Status"], &["warpin-content-extract", "Ready"]],
    );
    let res = registry
        .extract(&ExtractInput {
            file_name: Some("design.docx"),
            declared_mime: None,
            bytes: &docx,
            window: None,
        })
        .expect("extract docx");
    assert_eq!(res.status, ExtractStatus::Ok);
    let txt = res.content_text.as_deref().unwrap();
    assert!(txt.contains("Architecture Overview"));
    assert!(txt.contains("Pure Rust extraction."));
    assert!(txt.contains("warpin-content-extract"));

    // Zip-Bomb DOCX (>100x compression ratio) MUST be rejected before blowing memory
    let bomb = make_zip_bomb_docx(5 * 1024 * 1024); // 5 MiB zeroes compresses to ~5 KiB (~1000x ratio)
    let bomb_res = registry.extract(&ExtractInput {
        file_name: Some("bomb.docx"),
        declared_mime: None,
        bytes: &bomb,
        window: None,
    });
    assert!(
        matches!(bomb_res, Err(ExtractError::ZipBombDetected { .. })),
        "expected ZipBombDetected, got {bomb_res:?}"
    );

    // Multi-page PDF page-range text extraction
    let pdf = make_text_pdf(&[
        "Page One Introduction",
        "Page Two Findings",
        "Page Three Conclusion",
    ]);
    let pdf_res = registry
        .extract(&ExtractInput {
            file_name: Some("paper.pdf"),
            declared_mime: Some("application/pdf"),
            bytes: &pdf,
            window: Some(ReadWindowOptions::Document(DocumentWindowOptions {
                start_page: Some(2),
                end_page: Some(3),
                layers: vec![DocumentLayer::PageText],
                media_resolution: MediaResolution::Medium,
            })),
        })
        .expect("extract pdf");
    assert_eq!(pdf_res.status, ExtractStatus::Ok);
    assert_eq!(pdf_res.probe.page_count, Some(3));
    assert_eq!(pdf_res.probe.has_text_layer, Some(true));
    let pdf_txt = pdf_res.content_text.as_deref().unwrap();
    assert!(!pdf_txt.contains("Page One"));
    assert!(pdf_txt.contains("Page Two Findings"));
    assert!(pdf_txt.contains("Page Three Conclusion"));

    // Pure-image scanned PDF without text layer returns explicit scan_pdf_requires_vision
    let scan_pdf = make_scan_only_pdf();
    let scan_res = registry
        .extract(&ExtractInput {
            file_name: Some("scan.pdf"),
            declared_mime: Some("application/pdf"),
            bytes: &scan_pdf,
            window: None,
        })
        .expect("extract scan pdf");
    assert_eq!(scan_res.status, ExtractStatus::ScanPdfRequiresVision);
    assert_eq!(scan_res.probe.has_text_layer, Some(false));
    assert_eq!(
        serde_json::to_string(&scan_res.status).unwrap(),
        "\"scan_pdf_requires_vision\""
    );
}

#[tokio::test]
async fn content_extract_tool_registers_and_executes_in_harness_registry() {
    let mut harness = HarnessRegistry::from_enable_flag("content");
    let tool = Arc::new(ContentExtractTool::new(Arc::new(
        ExtractorRegistry::default_registry(),
    )));
    assert!(harness.register(tool).expect("register tool"));

    let b64 = base64::engine::general_purpose::STANDARD.encode(b"# Hello\nWorld\n");
    let out = harness
        .execute(
            "content.extract",
            &ToolContext::default(),
            json!({
                "file_name": "readme.md",
                "declared_mime": "application/octet-stream",
                "content_base64": b64
            }),
        )
        .await
        .expect("execute tool");
    assert_eq!(out.status, ToolStatus::Ok);
    assert_eq!(out.trust_boundary, TrustBoundary::TrustedLocal);
    assert!(out.data["content_text"].as_str().unwrap().contains("Hello"));
}

fn make_zip_bomb_xlsx(uncompressed_size: usize) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("[Content_Types].xml", opts).unwrap();
        zw.write_all(br#"<Types/>"#).unwrap();
        zw.start_file("xl/workbook.xml", opts).unwrap();
        zw.write_all(br#"<workbook/>"#).unwrap();
        zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
        let chunk = vec![b'0'; 64 * 1024];
        let mut remaining = uncompressed_size;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            zw.write_all(&chunk[..n]).unwrap();
            remaining -= n;
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

/// Patches the ZIP central directory & local file header uncompressed/compressed size fields
/// for a target filename to simulate a malicious header-spoofed zip bomb.
fn spoof_zip_entry_sizes(
    mut archive_bytes: Vec<u8>,
    entry_name: &[u8],
    spoof_compressed: Option<u32>,
    spoof_uncompressed: Option<u32>,
) -> Vec<u8> {
    // Patch Central Directory File Header (PK\x01\x02):
    // compressed_size at +20..+24, uncompressed_size at +24..+28, name starts at +46
    let mut i = 0;
    while i + 46 + entry_name.len() <= archive_bytes.len() {
        if &archive_bytes[i..i + 4] == b"PK\x01\x02" {
            let name_len =
                u16::from_le_bytes([archive_bytes[i + 28], archive_bytes[i + 29]]) as usize;
            if i + 46 + name_len <= archive_bytes.len()
                && &archive_bytes[i + 46..i + 46 + name_len] == entry_name
            {
                if let Some(c) = spoof_compressed {
                    archive_bytes[i + 20..i + 24].copy_from_slice(&c.to_le_bytes());
                }
                if let Some(u) = spoof_uncompressed {
                    archive_bytes[i + 24..i + 28].copy_from_slice(&u.to_le_bytes());
                }
            }
        }
        if &archive_bytes[i..i + 4] == b"PK\x03\x04" {
            let name_len =
                u16::from_le_bytes([archive_bytes[i + 26], archive_bytes[i + 27]]) as usize;
            if i + 30 + name_len <= archive_bytes.len()
                && &archive_bytes[i + 30..i + 30 + name_len] == entry_name
            {
                if let Some(c) = spoof_compressed {
                    archive_bytes[i + 18..i + 22].copy_from_slice(&c.to_le_bytes());
                }
                if let Some(u) = spoof_uncompressed {
                    archive_bytes[i + 22..i + 26].copy_from_slice(&u.to_le_bytes());
                }
            }
        }
        i += 1;
    }
    archive_bytes
}

#[test]
fn zip_bomb_guards_block_xlsx_and_spoofed_header_docx_and_oversized_images() {
    let registry = ExtractorRegistry::default_registry();

    // 1. XLSX Zip-Bomb MUST be rejected by BOTH probe() and extract() BEFORE calamine allocates
    let xlsx_bomb = make_zip_bomb_xlsx(5 * 1024 * 1024);
    assert!(
        matches!(
            registry.probe(Some("bomb.xlsx"), None, &xlsx_bomb),
            Err(ExtractError::ZipBombDetected { .. })
        ),
        "probe() must reject XLSX zip bomb"
    );
    assert!(
        matches!(
            registry.extract(&ExtractInput {
                file_name: Some("bomb.xlsx"),
                declared_mime: None,
                bytes: &xlsx_bomb,
                window: None,
            }),
            Err(ExtractError::ZipBombDetected { .. })
        ),
        "extract() must reject XLSX zip bomb"
    );

    // 2. Spoofed-header DOCX zip bomb: central directory claims tiny uncompressed_size=100 while stream expands to 5 MiB
    let base_bomb = make_zip_bomb_docx(5 * 1024 * 1024);
    let spoofed_uncompressed =
        spoof_zip_entry_sizes(base_bomb.clone(), b"word/document.xml", None, Some(100));
    let res1 = registry.extract(&ExtractInput {
        file_name: Some("spoofed_uncompressed.docx"),
        declared_mime: None,
        bytes: &spoofed_uncompressed,
        window: None,
    });
    assert!(
        matches!(res1, Err(ExtractError::ZipBombDetected { .. })),
        "spoofed uncompressed_size zip bomb must be rejected via streaming cap, got {res1:?}"
    );

    // 3. Spoofed-header DOCX zip bomb: central directory forges compressed_size > archive_len (e.g. 500 KiB on ~5 KiB file)
    let spoofed_compressed = spoof_zip_entry_sizes(
        base_bomb,
        b"word/document.xml",
        Some(500_000),
        Some(1_000_000),
    );
    let res2 = registry.extract(&ExtractInput {
        file_name: Some("spoofed_compressed.docx"),
        declared_mime: None,
        bytes: &spoofed_compressed,
        window: None,
    });
    assert!(
        matches!(res2, Err(ExtractError::ZipBombDetected { .. })),
        "forged compressed_size > archive.len() must be rejected, got {res2:?}"
    );

    // 4. Oversized PNG IHDR claiming 20_000 x 20_000 dimensions MUST fail decode limits without allocating
    let mut forged_png = make_png(8, 8);
    // PNG IHDR starts at byte 8: 4-byte length + "IHDR" + 4-byte width (bytes 16..20) + 4-byte height (bytes 20..24)
    forged_png[16..20].copy_from_slice(&20_000u32.to_be_bytes());
    forged_png[20..24].copy_from_slice(&20_000u32.to_be_bytes());
    let img_res = registry.extract(&ExtractInput {
        file_name: Some("giant.png"),
        declared_mime: Some("image/png"),
        bytes: &forged_png,
        window: None,
    });
    assert!(
        matches!(img_res, Err(ExtractError::MalformedContent(_))),
        "oversized PNG dimensions must fail bounded image::Limits, got {img_res:?}"
    );
}
