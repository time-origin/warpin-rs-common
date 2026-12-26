//! Pure-Rust media sniffing and windowed content extraction for the Warpin Harness SDK.

mod document;
mod error;
mod extractor;
mod harness_tool;
mod image_norm;
mod sniff;
mod spreadsheet;
mod text;
mod zip_guard;

pub use document::DocumentExtractor;
pub use error::ExtractError;
pub use extractor::{ExtractInput, ExtractResult, ExtractStatus, ExtractorRegistry, FileExtractor};
pub use harness_tool::ContentExtractTool;
pub use image_norm::{
    IMAGE_MAX_DECODE_ALLOC_BYTES, IMAGE_MAX_DECODE_DIMENSION, IMAGE_MAX_EDGE_HIGH,
    IMAGE_MAX_EDGE_LOW, IMAGE_MAX_EDGE_MEDIUM, ImageNormalizer,
};
pub use sniff::{SniffResult, sniff_media_type};
pub use spreadsheet::{A1Range, SpreadsheetExtractor, parse_a1_range};
pub use text::TextExtractor;
pub use zip_guard::{
    MAX_ZIP_COMPRESSION_RATIO, MAX_ZIP_ENTRIES, MAX_ZIP_ENTRY_BYTES, MAX_ZIP_TOTAL_BYTES,
};
