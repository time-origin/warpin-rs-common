//! Pure-computation usage metering, mutually-exclusive LLM/tool normalization,
//! immutable versioned dual-track rational pricing, and historical FX conversion kernel.
//!
//! This crate intentionally has zero database or async runtime dependencies.

pub mod envelope;
pub mod error;
pub mod fx;
pub mod money;
pub mod normalize;
pub mod pricing;

pub use envelope::{ResourceKind, UsageFactEnvelope, UsageStatus, compute_jcs_sha256_hex};
pub use error::{MeteringError, MissingPriceDetail, PriceOverlapDetail};
pub use fx::{
    FxRateSnapshot, ReportingConversion, convert_to_reporting_currency,
    convert_to_reporting_currency_with_rounding, find_active_fx_rate,
};
pub use money::{
    CurrencyCode, FIAT_MICROS_PER_UNIT, FiatMicros, MICRO_CREDITS_PER_CREDIT, MicroCredits,
    RationalRate, RoundingMode, checked_mul_div_i128, decimal_string_i64,
    option_decimal_string_i64, parse_decimal_i64,
};
pub use normalize::{
    NormalizationOptions, NormalizedMetric, NormalizedUsage, metrics, normalize_envelope,
    normalize_usage,
};
pub use pricing::{
    CostBasis, DualTrackValuation, MissingRuleSpec, PriceQuery, PriceRule, PriceRuleStatus,
    PriceTrack, PricedMetricLine, PricingContext, TrackValuation, ValuationStatus,
    evaluate_dual_track, match_price_rule, normalize_and_evaluate_dual_track, require_price_rule,
    resolve_reasoning_billed_separately, validate_no_overlap,
};
