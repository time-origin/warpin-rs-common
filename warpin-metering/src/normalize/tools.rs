use serde_json::{Map, Value};

use crate::envelope::{ResourceKind, UsageStatus};
use crate::error::MeteringError;

use super::{
    NormalizedUsage, as_non_empty_usage_object, extract_opt_non_neg_i64, metrics,
    push_positive_metric, uncertain_usage,
};

pub const ADAPTER_VERSION: &str = "tools.v1";

fn extract_first_present(
    map: &Map<String, Value>,
    keys: &[&str],
) -> Result<Option<i64>, MeteringError> {
    let mut found: Option<(&str, i64)> = None;
    for &key in keys {
        if let Some(val) = extract_opt_non_neg_i64(map, key)? {
            if let Some((prev_key, prev_val)) = found
                && prev_val != val
            {
                return Err(MeteringError::InvalidUsagePayload(format!(
                    "conflicting tool usage fields '{prev_key}' ({prev_val}) and '{key}' ({val})"
                )));
            }
            found = Some((key, val));
        }
    }
    Ok(found.map(|(_, v)| v))
}

/// Normalizes non-LLM tool usage (`image_generation`, `model_3d_generation`, `web_search`,
/// or extensible custom resource kinds).
pub fn normalize(resource_kind: &str, raw_usage: &Value) -> Result<NormalizedUsage, MeteringError> {
    let Some(map) = as_non_empty_usage_object(raw_usage)? else {
        return Ok(uncertain_usage(ADAPTER_VERSION));
    };

    let mut out = Vec::new();
    match ResourceKind::from(resource_kind) {
        ResourceKind::ImageGeneration => {
            let Some(count) = extract_first_present(
                map,
                &[
                    metrics::IMAGE_GENERATED_COUNT,
                    "generated_count",
                    "image_count",
                ],
            )?
            else {
                return Ok(uncertain_usage(ADAPTER_VERSION));
            };
            push_positive_metric(&mut out, metrics::IMAGE_GENERATED_COUNT, count);
        }
        ResourceKind::Model3dGeneration => {
            let Some(count) = extract_first_present(
                map,
                &[
                    metrics::MODEL3D_GENERATED_COUNT,
                    "generated_count",
                    "model3d_count",
                ],
            )?
            else {
                return Ok(uncertain_usage(ADAPTER_VERSION));
            };
            push_positive_metric(&mut out, metrics::MODEL3D_GENERATED_COUNT, count);
        }
        ResourceKind::WebSearch => {
            let Some(count) = extract_first_present(
                map,
                &[metrics::WEB_SEARCH_QUERIES, "search_queries", "query_count"],
            )?
            else {
                return Ok(uncertain_usage(ADAPTER_VERSION));
            };
            push_positive_metric(&mut out, metrics::WEB_SEARCH_QUERIES, count);
        }
        ResourceKind::Custom(_) => {
            let metric_map = match map.get("metrics") {
                Some(Value::Object(nested)) if !nested.is_empty() => nested,
                Some(Value::Object(_)) => return Ok(uncertain_usage(ADAPTER_VERSION)),
                Some(other) => {
                    return Err(MeteringError::InvalidUsagePayload(format!(
                        "custom resource 'metrics' field must be an object, got {other}"
                    )));
                }
                None => return Ok(uncertain_usage(ADAPTER_VERSION)),
            };
            let mut keys: Vec<&String> = metric_map.keys().collect();
            keys.sort();
            for key in keys {
                if let Some(qty) = extract_opt_non_neg_i64(metric_map, key)? {
                    push_positive_metric(&mut out, key, qty);
                }
            }
        }
        ResourceKind::LlmChat | ResourceKind::LlmDistill => {
            return Err(MeteringError::InvalidUsagePayload(format!(
                "LLM resource_kind '{resource_kind}' must be routed through an LLM provider adapter"
            )));
        }
    }

    Ok(NormalizedUsage {
        adapter_version: ADAPTER_VERSION.to_string(),
        metrics: out,
        usage_status: UsageStatus::Exact,
    })
}
