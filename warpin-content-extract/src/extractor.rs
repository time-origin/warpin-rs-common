use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use warpin_harness_core::{MultimodalPart, ProbeMetadata, ReadWindowOptions};

use crate::{
    DocumentExtractor, ExtractError, ImageNormalizer, SniffResult, SpreadsheetExtractor,
    TextExtractor, sniff_media_type,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractStatus {
    Ok,
    Truncated,
    ScanPdfRequiresVision,
    Unsupported,
}

#[derive(Clone, Debug)]
pub struct ExtractInput<'a> {
    pub file_name: Option<&'a str>,
    pub declared_mime: Option<&'a str>,
    pub bytes: &'a [u8],
    pub window: Option<ReadWindowOptions>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtractResult {
    pub status: ExtractStatus,
    pub probe: ProbeMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_text: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub structured: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multimodal_parts: Vec<MultimodalPart>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

pub trait FileExtractor: Send + Sync {
    fn name(&self) -> &'static str;
    fn supports(&self, sniff: &SniffResult) -> bool;
    fn probe(&self, sniff: &SniffResult, bytes: &[u8]) -> Result<ProbeMetadata, ExtractError>;
    fn extract(
        &self,
        sniff: &SniffResult,
        input: &ExtractInput<'_>,
    ) -> Result<ExtractResult, ExtractError>;
}

#[derive(Default)]
pub struct ExtractorRegistry {
    extractors: Vec<Arc<dyn FileExtractor>>,
}

impl ExtractorRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn default_registry() -> Self {
        let mut reg = Self::new();
        reg.register(Arc::new(ImageNormalizer::new()));
        reg.register(Arc::new(SpreadsheetExtractor::new()));
        reg.register(Arc::new(DocumentExtractor::new()));
        reg.register(Arc::new(TextExtractor::new()));
        reg
    }

    pub fn register(&mut self, extractor: Arc<dyn FileExtractor>) {
        self.extractors.push(extractor);
    }

    pub fn probe(
        &self,
        file_name: Option<&str>,
        declared_mime: Option<&str>,
        bytes: &[u8],
    ) -> Result<ProbeMetadata, ExtractError> {
        let sniff = sniff_media_type(file_name, declared_mime, bytes)?;
        let mut probe = if let Some(ext) = self.extractors.iter().find(|e| e.supports(&sniff)) {
            ext.probe(&sniff, bytes)?
        } else {
            ProbeMetadata::new(sniff.attachment_kind, &sniff.media_type, bytes.len() as u64)
        };
        enrich_probe(&mut probe, file_name, declared_mime, &sniff, bytes);
        Ok(probe)
    }

    pub fn extract(&self, input: &ExtractInput<'_>) -> Result<ExtractResult, ExtractError> {
        if let Some(window) = &input.window {
            window.validate()?;
        }
        let sniff = sniff_media_type(input.file_name, input.declared_mime, input.bytes)?;
        let extractor = self
            .extractors
            .iter()
            .find(|e| e.supports(&sniff))
            .ok_or_else(|| ExtractError::UnsupportedMediaType {
                media_type: sniff.media_type.clone(),
            })?;
        let mut res = extractor.extract(&sniff, input)?;
        enrich_probe(
            &mut res.probe,
            input.file_name,
            input.declared_mime,
            &sniff,
            input.bytes,
        );
        Ok(res)
    }
}

fn enrich_probe(
    probe: &mut ProbeMetadata,
    file_name: Option<&str>,
    declared_mime: Option<&str>,
    sniff: &SniffResult,
    bytes: &[u8],
) {
    if probe.file_name.is_none() {
        probe.file_name = file_name.map(str::to_owned);
    }
    if probe.declared_media_type.is_none() {
        probe.declared_media_type = declared_mime.map(str::to_owned);
    }
    if probe.encoding.is_none() {
        probe.encoding = sniff.encoding.clone();
    }
    if probe.sha256.is_none() {
        let digest = Sha256::digest(bytes);
        probe.sha256 = Some(hex::encode(digest));
    }
    probe.size_bytes = bytes.len() as u64;
}
