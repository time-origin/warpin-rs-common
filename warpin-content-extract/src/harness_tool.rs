use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use warpin_harness_core::{
    HarnessError, HarnessTool, ReadWindowOptions, ToolContext, ToolDefinition, ToolOutput,
    ToolStatus, TrustBoundary,
};

use crate::{ExtractError, ExtractInput, ExtractStatus, ExtractorRegistry};

#[derive(Debug, Deserialize)]
struct ExtractToolPayload {
    #[serde(default)]
    file_name: Option<String>,
    #[serde(default)]
    declared_mime: Option<String>,
    #[serde(default)]
    content_base64: Option<String>,
    #[serde(default)]
    content_utf8: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    window: Option<ReadWindowOptions>,
}

/// `HarnessTool` adapter exposing `ExtractorRegistry` as a pluggable tool (`content.extract`).
pub struct ContentExtractTool {
    name: String,
    module: String,
    registry: Arc<ExtractorRegistry>,
}

impl ContentExtractTool {
    pub fn new(registry: Arc<ExtractorRegistry>) -> Self {
        Self {
            name: "content.extract".to_owned(),
            module: "content".to_owned(),
            registry,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn registry(&self) -> &ExtractorRegistry {
        &self.registry
    }
}

fn map_extract_err(err: ExtractError) -> HarnessError {
    match err {
        ExtractError::Harness(h) => h,
        ExtractError::InvalidWindow(msg) => HarnessError::InvalidWindow { message: msg },
        ExtractError::SpoofedExtension { .. } => HarnessError::PolicyDenied {
            code: "SPOOFED_EXTENSION".to_owned(),
            message: err.to_string(),
        },
        ExtractError::ZipBombDetected { .. } => HarnessError::PolicyDenied {
            code: "ZIP_BOMB_DETECTED".to_owned(),
            message: err.to_string(),
        },
        ExtractError::UnsupportedMediaType { .. } => HarnessError::ExecutionFailed {
            code: "UNSUPPORTED_MEDIA_TYPE".to_owned(),
            message: err.to_string(),
        },
        ExtractError::MalformedContent(_) => HarnessError::ExecutionFailed {
            code: "MALFORMED_CONTENT".to_owned(),
            message: err.to_string(),
        },
    }
}

#[async_trait]
impl HarnessTool for ContentExtractTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: self.name.clone(),
            module: self.module.clone(),
            description: "Pure-Rust media sniffing and windowed content extraction (text, image, spreadsheet, DOCX, PDF)".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "file_name": { "type": "string" },
                    "declared_mime": { "type": "string" },
                    "content_base64": { "type": "string" },
                    "content_utf8": { "type": "string" },
                    "mode": { "type": "string", "enum": ["extract", "probe"] },
                    "window": { "type": "object" }
                }
            }),
        }
    }

    async fn execute(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutput, HarnessError> {
        if ctx.cancel.is_cancelled() {
            return Err(HarnessError::Cancelled);
        }
        let payload: ExtractToolPayload =
            serde_json::from_value(input).map_err(|e| HarnessError::InvalidInput {
                message: format!("invalid content.extract input: {e}"),
            })?;

        let bytes = match (payload.content_base64, payload.content_utf8) {
            (Some(b64), None) => base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| HarnessError::InvalidInput {
                    message: format!("invalid content_base64: {e}"),
                })?,
            (None, Some(txt)) => txt.into_bytes(),
            (Some(_), Some(_)) => {
                return Err(HarnessError::InvalidInput {
                    message: "provide either content_base64 or content_utf8, not both".into(),
                });
            }
            (None, None) => {
                return Err(HarnessError::InvalidInput {
                    message: "either content_base64 or content_utf8 is required".into(),
                });
            }
        };

        if matches!(payload.mode.as_deref(), Some("probe")) {
            let probe = self
                .registry
                .probe(
                    payload.file_name.as_deref(),
                    payload.declared_mime.as_deref(),
                    &bytes,
                )
                .map_err(map_extract_err)?;
            return Ok(ToolOutput::ok(
                format!("Probed {} ({} bytes)", probe.media_type, probe.size_bytes),
                json!({ "probe": probe }),
                TrustBoundary::TrustedLocal,
            ));
        }

        let res = self
            .registry
            .extract(&ExtractInput {
                file_name: payload.file_name.as_deref(),
                declared_mime: payload.declared_mime.as_deref(),
                bytes: &bytes,
                window: payload.window,
            })
            .map_err(map_extract_err)?;

        let status = match res.status {
            ExtractStatus::Ok => ToolStatus::Ok,
            ExtractStatus::Truncated => ToolStatus::Partial,
            ExtractStatus::ScanPdfRequiresVision | ExtractStatus::Unsupported => {
                ToolStatus::Unsupported
            }
        };
        let error_code = match res.status {
            ExtractStatus::ScanPdfRequiresVision => Some("scan_pdf_requires_vision".to_owned()),
            ExtractStatus::Unsupported => Some("unsupported_media_type".to_owned()),
            _ => None,
        };

        Ok(ToolOutput {
            status,
            error_code,
            summary: format!(
                "Extracted {} ({} bytes)",
                res.probe.media_type, res.probe.size_bytes
            ),
            data: json!({
                "status": res.status,
                "probe": res.probe,
                "content_text": res.content_text,
                "structured": res.structured,
            }),
            truncated: res.truncated,
            next_cursor: res.next_cursor,
            trust_boundary: TrustBoundary::TrustedLocal,
            multimodal_parts: res.multimodal_parts,
        })
    }
}
