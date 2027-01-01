use serde_json::{Map, Value};

use crate::envelope::UsageStatus;
use crate::error::MeteringError;

use super::{
    NormalizationOptions, NormalizedUsage, as_non_empty_usage_object, extract_opt_non_neg_i64,
    metrics, push_positive_metric, uncertain_usage,
};

pub const ADAPTER_VERSION: &str = "gemini.v1";

fn extract_dual_key(
    map: &Map<String, Value>,
    camel: &str,
    snake: &str,
) -> Result<Option<i64>, MeteringError> {
    let a = extract_opt_non_neg_i64(map, camel)?;
    let b = extract_opt_non_neg_i64(map, snake)?;
    match (a, b) {
        (Some(va), Some(vb)) if va != vb => Err(MeteringError::InvalidUsagePayload(format!(
            "conflicting gemini usage fields '{camel}' ({va}) and '{snake}' ({vb})"
        ))),
        (Some(va), _) => Ok(Some(va)),
        (None, Some(vb)) => Ok(Some(vb)),
        (None, None) => Ok(None),
    }
}

/// Normalizes a Google Gemini `usageMetadata` JSON object (camelCase or snake_case) into
/// mutually-exclusive billing metrics.
///
/// Rules:
/// - `uncached = max(0, prompt_token_count - cached_content_token_count)`
/// - `cached = cached_content_token_count`
/// - Output vs thoughts mutual exclusivity:
///   - In official Gemini API, `thoughtsTokenCount` is reported separately from `candidatesTokenCount`
///     (`totalTokenCount = promptTokenCount + candidatesTokenCount + thoughtsTokenCount`).
///     - When `reasoning_billed_separately == true`: `output = candidates`, `reasoning = thoughts`.
///     - When `reasoning_billed_separately == false`: `output = candidates + thoughts`, no separate reasoning line.
///   - If `totalTokenCount` indicates `candidatesTokenCount` already includes `thoughtsTokenCount`
///     (`prompt + candidates == total` and `0 < thoughts <= candidates`), `thoughts` is split out
///     from `candidates` when `reasoning_billed_separately == true` and never double-counted.
pub fn normalize(
    raw_usage: &Value,
    options: NormalizationOptions,
) -> Result<NormalizedUsage, MeteringError> {
    let Some(map) = as_non_empty_usage_object(raw_usage)? else {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    };

    let prompt_tokens = extract_dual_key(map, "promptTokenCount", "prompt_token_count")?;
    let cached_tokens =
        extract_dual_key(map, "cachedContentTokenCount", "cached_content_token_count")?
            .unwrap_or(0);
    let candidates_opt = extract_dual_key(map, "candidatesTokenCount", "candidates_token_count")?;
    let thoughts_opt = extract_dual_key(map, "thoughtsTokenCount", "thoughts_token_count")?;
    let total_opt = extract_dual_key(map, "totalTokenCount", "total_token_count")?;

    let Some(prompt_tokens) = prompt_tokens else {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    };
    if candidates_opt.is_none() && thoughts_opt.is_none() {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    }

    let candidates = candidates_opt.unwrap_or(0);
    let thoughts = thoughts_opt.unwrap_or(0);
    let uncached = prompt_tokens.saturating_sub(cached_tokens).max(0);

    let thoughts_included_in_candidates = match total_opt {
        Some(total) if thoughts > 0 && thoughts <= candidates => {
            prompt_tokens.checked_add(candidates) == Some(total)
        }
        _ => false,
    };

    let (output, reasoning) = if thoughts_included_in_candidates {
        if options.reasoning_billed_separately {
            (candidates.saturating_sub(thoughts).max(0), thoughts)
        } else {
            (candidates, 0)
        }
    } else if options.reasoning_billed_separately {
        (candidates, thoughts)
    } else {
        let combined = candidates.checked_add(thoughts).ok_or_else(|| {
            MeteringError::Overflow(format!(
                "gemini candidatesTokenCount ({candidates}) + thoughtsTokenCount ({thoughts})"
            ))
        })?;
        (combined, 0)
    };

    let mut out = Vec::with_capacity(4);
    push_positive_metric(&mut out, metrics::LLM_UNCACHED_INPUT_TOKENS, uncached);
    push_positive_metric(&mut out, metrics::LLM_CACHED_INPUT_TOKENS, cached_tokens);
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
