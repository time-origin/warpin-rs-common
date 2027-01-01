use serde_json::Value;

use crate::envelope::UsageStatus;
use crate::error::MeteringError;

use super::{
    NormalizationOptions, NormalizedUsage, as_non_empty_usage_object, extract_opt_non_neg_i64,
    metrics, push_positive_metric, uncertain_usage,
};

pub const ADAPTER_VERSION: &str = "anthropic.v1";

/// Normalizes an Anthropic Messages API usage JSON object into mutually-exclusive billing metrics.
///
/// Rules:
/// - Anthropic's `input_tokens` ALREADY excludes cache read and cache creation tokens:
///   - `llm.uncached_input_tokens = input_tokens`
///   - `llm.cached_input_tokens = cache_read_input_tokens`
///   - `llm.cache_write_tokens = cache_creation_input_tokens`
///   - `llm.output_tokens = output_tokens` (or minus explicit `thinking_tokens` if
///     `reasoning_billed_separately == true` and `thinking_tokens` is reported).
pub fn normalize(
    raw_usage: &Value,
    options: NormalizationOptions,
) -> Result<NormalizedUsage, MeteringError> {
    let Some(map) = as_non_empty_usage_object(raw_usage)? else {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    };

    let input_tokens = extract_opt_non_neg_i64(map, "input_tokens")?;
    let output_tokens = extract_opt_non_neg_i64(map, "output_tokens")?;

    let (Some(input_tokens), Some(output_tokens)) = (input_tokens, output_tokens) else {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    };

    let cache_read = extract_opt_non_neg_i64(map, "cache_read_input_tokens")?.unwrap_or(0);
    let cache_write = extract_opt_non_neg_i64(map, "cache_creation_input_tokens")?.unwrap_or(0);
    let thinking_raw = extract_opt_non_neg_i64(map, "thinking_tokens")?.unwrap_or(0);

    let (output, reasoning) = if options.reasoning_billed_separately && thinking_raw > 0 {
        (
            output_tokens.saturating_sub(thinking_raw).max(0),
            thinking_raw,
        )
    } else {
        (output_tokens, 0)
    };

    let mut out = Vec::with_capacity(5);
    push_positive_metric(&mut out, metrics::LLM_UNCACHED_INPUT_TOKENS, input_tokens);
    push_positive_metric(&mut out, metrics::LLM_CACHED_INPUT_TOKENS, cache_read);
    push_positive_metric(&mut out, metrics::LLM_CACHE_WRITE_TOKENS, cache_write);
    push_positive_metric(&mut out, metrics::LLM_OUTPUT_TOKENS, output);
    if options.reasoning_billed_separately {
        push_positive_metric(&mut out, metrics::LLM_REASONING_TOKENS, reasoning);
    }

    Ok(NormalizedUsage {
        adapter_version: ADAPTER_VERSION.to_string(),
        metrics: out,
        usage_status: UsageStatus::Exact,
    })
}
