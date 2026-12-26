# warpin-content-extract

Pure-Rust, zero external binary dependency content sniffing and windowed extraction for the Warpin Harness SDK:

- `sniff_media_type`: magic-byte-first detection with extension fallback and spoofed extension rejection
- `TextExtractor`: UTF-8/GBK decoding via `encoding_rs` with multi-byte-safe line/byte cursors (`<= 800` lines / `<= 45 KiB`)
- `ImageNormalizer`: magic-verified image resizing (`low: 768px`, `medium: 1280px`, `high: 2048px`) with EXIF orientation normalization
- `SpreadsheetExtractor`: `calamine` (XLSX/XLS/ODS) + streaming CSV with workbook summaries, A1 ranges, values/formulas, and 2k..20k cell caps
- `DocumentExtractor`: Zip-Bomb guarded DOCX XML extraction (`<= 100x` ratio, `<= 32 MiB`/entry) and pure-Rust PDF page-range text extraction with explicit `scan_pdf_requires_vision` status
- `ContentExtractTool`: ready-to-register `HarnessTool` adapter
