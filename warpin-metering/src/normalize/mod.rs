pub mod anthropic;
pub mod deepseek;
pub mod gemini;
pub mod openai;
pub mod tools;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::envelope::{ResourceKind, UsageFactEnvelope, UsageStatus};
use crate::error::MeteringError;

/// Canonical mutually-exclusive metric keys produced by normalization adapters.
pub mod metrics {
    pub const LLM_UNCACHED_INPUT_TOKENS: &str = "llm.uncached_input_tokens";
    pub const LLM_CACHED_INPUT_TOKENS: &str = "llm.cached_input_tokens";
    pub const LLM_CACHE_WRITE_TOKENS: &str = "llm.cache_write_tokens";
    pub const LLM_OUTPUT_TOKENS: &str = "llm.output_tokens";
    pub const LLM_REASONING_TOKENS: &str = "llm.reasoning_tokens";

    pub const IMAGE_GENERATED_COUNT: &str = "image.generated_count";
    pub const MODEL3D_GENERATED_COUNT: &str = "model3d.generated_count";
    pub const WEB_SEARCH_QUERIES: &str = "web.search_queries";
}

/// A single mutually-exclusive normalized usage metric line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedMetric {
    pub metric_key: String,
    pub quantity: i64,
}

impl NormalizedMetric {
    pub fn new(metric_key: impl Into<String>, quantity: i64) -> Self {
        Self {
            metric_key: metric_key.into(),
            quantity,
        }
    }
}

/// Normalization controls derived from pricing policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizationOptions {
    /// When `true`, reasoning/thinking tokens are emitted under `llm.reasoning_tokens`
    /// and excluded from `llm.output_tokens`. When `false`, reasoning tokens remain inside
    /// `llm.output_tokens` and no separate `llm.reasoning_tokens` line is emitted.
    pub reasoning_billed_separately: bool,
}

/// Normalized usage output returned by provider/tool adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedUsage {
    pub adapter_version: String,
    pub metrics: Vec<NormalizedMetric>,
    pub usage_status: UsageStatus,
}

impl NormalizedUsage {
    /// Returns the total quantity for `metric_key` (or `0` if absent).
    pub fn quantity_of(&self, metric_key: &str) -> i64 {
        self.metrics
            .iter()
            .filter(|m| m.metric_key == metric_key)
            .map(|m| m.quantity)
            .sum()
    }
}

/// Routes a raw usage payload to the appropriate mutually-exclusive provider or tool adapter.
pub fn normalize_usage(
    resource_kind: &str,
    provider: &str,
    raw_usage: &Value,
    options: NormalizationOptions,
) -> Result<NormalizedUsage, MeteringError> {
    match ResourceKind::from(resource_kind) {
        ResourceKind::LlmChat | ResourceKind::LlmDistill => {
            let normalized_provider = provider.trim().to_ascii_lowercase();
            match normalized_provider.as_str() {
                "openai" | "openai_compatible" | "openai-compatible" | "azure_openai"
                | "azure-openai" => openai::normalize(raw_usage, options),
                "deepseek" => deepseek::normalize(raw_usage, options),
                "anthropic" | "claude" => anthropic::normalize(raw_usage, options),
                "gemini" | "google" | "google_gemini" | "google-gemini" | "vertex_gemini"
                | "vertex-gemini" => gemini::normalize(raw_usage, options),
                other => Err(MeteringError::InvalidUsagePayload(format!(
                    "unsupported LLM provider '{other}'"
                ))),
            }
        }
        ResourceKind::ImageGeneration
        | ResourceKind::Model3dGeneration
        | ResourceKind::WebSearch
        | ResourceKind::Custom(_) => tools::normalize(resource_kind, raw_usage),
    }
}

/// Normalizes a [`UsageFactEnvelope`] while preserving conservative `usage_status` semantics
/// (`Uncertain > Estimated > Exact`).
pub fn normalize_envelope(
    envelope: &UsageFactEnvelope,
    options: NormalizationOptions,
) -> Result<NormalizedUsage, MeteringError> {
    let mut normalized = normalize_usage(
        &envelope.resource_kind,
        &envelope.provider,
        &envelope.raw_usage,
        options,
    )?;
    normalized.usage_status = envelope
        .usage_status
        .merge_conservative(normalized.usage_status);
    if normalized.usage_status == UsageStatus::Uncertain {
        normalized.metrics.clear();
    }
    Ok(normalized)
}

pub(crate) fn uncertain_usage(adapter_version: &'static str) -> NormalizedUsage {
    NormalizedUsage {
        adapter_version: adapter_version.to_string(),
        metrics: Vec::new(),
        usage_status: UsageStatus::Uncertain,
    }
}

pub(crate) fn as_non_empty_usage_object(
    raw_usage: &Value,
) -> Result<Option<&Map<String, Value>>, MeteringError> {
    match raw_usage {
        Value::Null => Ok(None),
        Value::Object(map) => {
            if map.is_empty() {
                Ok(None)
            } else {
                Ok(Some(map))
            }
        }
        other => Err(MeteringError::InvalidUsagePayload(format!(
            "raw_usage must be a JSON object or null, got {other}"
        ))),
    }
}

pub(crate) fn extract_opt_non_neg_i64(
    map: &Map<String, Value>,
    field: &str,
) -> Result<Option<i64>, MeteringError> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(num)) => {
            if let Some(u) = num.as_u64() {
                let v = i64::try_from(u).map_err(|_| {
                    MeteringError::Overflow(format!("usage field '{field}' ({u}) exceeds i64::MAX"))
                })?;
                Ok(Some(v))
            } else if let Some(i) = num.as_i64() {
                if i < 0 {
                    return Err(MeteringError::InvalidUsagePayload(format!(
                        "usage field '{field}' must be non-negative, got {i}"
                    )));
                }
                Ok(Some(i))
            } else {
                Err(MeteringError::InvalidUsagePayload(format!(
                    "usage field '{field}' must be a non-negative integer, got {num}"
                )))
            }
        }
        Some(other) => Err(MeteringError::InvalidUsagePayload(format!(
            "usage field '{field}' must be a non-negative integer, got {other}"
        ))),
    }
}

pub(crate) fn extract_nested_non_neg_i64(
    map: &Map<String, Value>,
    parent: &str,
    field: &str,
) -> Result<Option<i64>, MeteringError> {
    match map.get(parent) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(nested)) => extract_opt_non_neg_i64(nested, field),
        Some(other) => Err(MeteringError::InvalidUsagePayload(format!(
            "usage field '{parent}' must be an object or null, got {other}"
        ))),
    }
}

pub(crate) fn push_positive_metric(
    metrics: &mut Vec<NormalizedMetric>,
    metric_key: &str,
    quantity: i64,
) {
    if quantity > 0 {
        metrics.push(NormalizedMetric::new(metric_key, quantity));
    }
}
