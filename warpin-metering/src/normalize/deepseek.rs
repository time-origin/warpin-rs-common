use serde_json::Value;

use crate::envelope::UsageStatus;
use crate::error::MeteringError;

use super::{
    NormalizationOptions, NormalizedUsage, as_non_empty_usage_object, extract_nested_non_neg_i64,
    extract_opt_non_neg_i64, metrics, push_positive_metric, uncertain_usage,
};

pub const ADAPTER_VERSION: &str = "deepseek.v1";

/// Normalizes a DeepSeek (`deepseek-chat` / `deepseek-reasoner`) usage JSON object into
/// mutually-exclusive billing metrics.
///
/// Rules:
/// - Supports BOTH `prompt_cache_hit_tokens` / `prompt_cache_miss_tokens` AND
///   `prompt_tokens_details.cached_tokens` mutually exclusively:
///   - When explicit `prompt_cache_hit_tokens` / `prompt_cache_miss_tokens` are present, prefers
///     them and verifies consistency against `prompt_tokens` and `prompt_tokens_details.cached_tokens`.
///   - Otherwise falls back to `uncached = max(0, prompt_tokens - cached_tokens)`, `cached = cached_tokens`.
/// - `completion_tokens_details.reasoning_tokens` is split out from `completion_tokens` ONLY when
///   `reasoning_billed_separately == true`; otherwise `output = completion_tokens` with no separate reasoning line.
pub fn normalize(
    raw_usage: &Value,
    options: NormalizationOptions,
) -> Result<NormalizedUsage, MeteringError> {
    let Some(map) = as_non_empty_usage_object(raw_usage)? else {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    };

    let prompt_tokens = extract_opt_non_neg_i64(map, "prompt_tokens")?;
    let completion_tokens = extract_opt_non_neg_i64(map, "completion_tokens")?;
    let cache_hit = extract_opt_non_neg_i64(map, "prompt_cache_hit_tokens")?;
    let cache_miss = extract_opt_non_neg_i64(map, "prompt_cache_miss_tokens")?;
    let details_cached = extract_nested_non_neg_i64(map, "prompt_tokens_details", "cached_tokens")?;
    let reasoning_raw =
        extract_nested_non_neg_i64(map, "completion_tokens_details", "reasoning_tokens")?
            .unwrap_or(0);

    let Some(completion_tokens) = completion_tokens else {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    };

    let (uncached, cached) = match (cache_hit, cache_miss, prompt_tokens) {
        (Some(hit), Some(miss), maybe_prompt) => {
            let sum = hit.checked_add(miss).ok_or_else(|| {
                MeteringError::Overflow(format!(
                    "deepseek prompt_cache_hit_tokens ({hit}) + prompt_cache_miss_tokens ({miss})"
                ))
            })?;
            if let Some(prompt) = maybe_prompt
                && sum != prompt
            {
                return Err(MeteringError::InvalidUsagePayload(format!(
                    "inconsistent deepseek cache tokens: hit ({hit}) + miss ({miss}) = {sum} != prompt_tokens ({prompt})"
                )));
            }
            if let Some(dc) = details_cached
                && dc != hit
            {
                return Err(MeteringError::InvalidUsagePayload(format!(
                    "inconsistent deepseek cached tokens: prompt_tokens_details.cached_tokens ({dc}) != prompt_cache_hit_tokens ({hit})"
                )));
            }
            (miss, hit)
        }
        (Some(hit), None, Some(prompt)) => {
            if let Some(dc) = details_cached
                && dc != hit
            {
                return Err(MeteringError::InvalidUsagePayload(format!(
                    "inconsistent deepseek cached tokens: prompt_tokens_details.cached_tokens ({dc}) != prompt_cache_hit_tokens ({hit})"
                )));
            }
            (prompt.saturating_sub(hit).max(0), hit)
        }
        (None, Some(miss), Some(prompt)) => {
            let inferred_cached = prompt.saturating_sub(miss).max(0);
            if let Some(dc) = details_cached
                && dc != inferred_cached
            {
                return Err(MeteringError::InvalidUsagePayload(format!(
                    "inconsistent deepseek cached tokens: prompt_tokens_details.cached_tokens ({dc}) != prompt_tokens - prompt_cache_miss_tokens ({inferred_cached})"
                )));
            }
            (miss, inferred_cached)
        }
        (None, None, Some(prompt)) => {
            let cached = details_cached.unwrap_or(0);
            (prompt.saturating_sub(cached).max(0), cached)
        }
        // Missing prompt_tokens and not both explicit hit+miss -> uncertain usage.
        (_, _, None) => {
            return Ok(uncertain_usage(ADAPTER_VERSION));
        }
    };

    let (output, reasoning) = if options.reasoning_billed_separately {
        (
            completion_tokens.saturating_sub(reasoning_raw).max(0),
            reasoning_raw,
        )
    } else {
        (completion_tokens, 0)
    };

    let mut out = Vec::with_capacity(4);
    push_positive_metric(&mut out, metrics::LLM_UNCACHED_INPUT_TOKENS, uncached);
    push_positive_metric(&mut out, metrics::LLM_CACHED_INPUT_TOKENS, cached);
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
