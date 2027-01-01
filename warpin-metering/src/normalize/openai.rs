use serde_json::Value;

use crate::envelope::UsageStatus;
use crate::error::MeteringError;

use super::{
    NormalizationOptions, NormalizedUsage, as_non_empty_usage_object, extract_nested_non_neg_i64,
    extract_opt_non_neg_i64, metrics, push_positive_metric, uncertain_usage,
};

pub const ADAPTER_VERSION: &str = "openai.v1";

/// Normalizes an OpenAI Chat Completions (or Responses API) usage JSON object into
/// mutually-exclusive billing metrics.
///
/// Rules:
/// - `uncached = max(0, prompt_tokens - cached_tokens)`
/// - `cached = prompt_tokens_details.cached_tokens`
/// - When `reasoning_billed_separately == true`:
///   `output = max(0, completion_tokens - reasoning_tokens)`, `reasoning = reasoning_tokens`
/// - When `reasoning_billed_separately == false`:
///   `output = completion_tokens`, no separate reasoning metric line.
pub fn normalize(
    raw_usage: &Value,
    options: NormalizationOptions,
) -> Result<NormalizedUsage, MeteringError> {
    let Some(map) = as_non_empty_usage_object(raw_usage)? else {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    };

    // Primary: Chat Completions schema (`prompt_tokens` / `completion_tokens`).
    // Secondary: Responses API schema (`input_tokens` / `output_tokens`).
    let (prompt_tokens, completion_tokens, cached_tokens, reasoning_tokens) =
        if map.contains_key("prompt_tokens") || map.contains_key("completion_tokens") {
            let prompt = extract_opt_non_neg_i64(map, "prompt_tokens")?;
            let completion = extract_opt_non_neg_i64(map, "completion_tokens")?;
            let cached = extract_nested_non_neg_i64(map, "prompt_tokens_details", "cached_tokens")?;
            let reasoning =
                extract_nested_non_neg_i64(map, "completion_tokens_details", "reasoning_tokens")?;
            (prompt, completion, cached, reasoning)
        } else {
            let prompt = extract_opt_non_neg_i64(map, "input_tokens")?;
            let completion = extract_opt_non_neg_i64(map, "output_tokens")?;
            let cached = extract_nested_non_neg_i64(map, "input_tokens_details", "cached_tokens")?;
            let reasoning =
                extract_nested_non_neg_i64(map, "output_tokens_details", "reasoning_tokens")?;
            (prompt, completion, cached, reasoning)
        };

    let (Some(prompt_tokens), Some(completion_tokens)) = (prompt_tokens, completion_tokens) else {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    };

    let cached = cached_tokens.unwrap_or(0);
    let uncached = prompt_tokens.saturating_sub(cached).max(0);

    let reasoning_raw = reasoning_tokens.unwrap_or(0);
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
