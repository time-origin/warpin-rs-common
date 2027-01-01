//! Overflow, rational rounding granularity, CurrencyCode, and strict decimal-string JSON serde
//! tests covering risk review T25 (R11/R12).

use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use warpin_metering::{
    CurrencyCode, FiatMicros, MICRO_CREDITS_PER_CREDIT, MeteringError, MicroCredits,
    NormalizedMetric, PriceRule, PriceRuleStatus, PriceTrack, PricingContext, RationalRate,
    ResourceKind, RoundingMode, UsageStatus, ValuationStatus, checked_mul_div_i128,
    decimal_string_i64, evaluate_dual_track, metrics, option_decimal_string_i64,
};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WirePayload {
    #[serde(with = "decimal_string_i64")]
    amount: i64,
    #[serde(default, with = "option_decimal_string_i64")]
    optional_limit: Option<i64>,
    credits: MicroCredits,
    fiat: FiatMicros,
    rate: RationalRate,
    currency: CurrencyCode,
}

#[test]
fn t25_decimal_string_serde_preserves_beyond_js_max_safe_integer() {
    // 9_007_199_254_740_993_123 > 2^53 - 1 (9_007_199_254_740_991)
    let large: i64 = 9_007_199_254_740_993_123;
    let payload = WirePayload {
        amount: large,
        optional_limit: Some(i64::MAX),
        credits: MicroCredits::new(large),
        fiat: FiatMicros::new(-9_007_199_254_740_993_123),
        rate: RationalRate::new(i64::MAX, 1_000_000).unwrap(),
        currency: CurrencyCode::credits(),
    };

    let json_text = serde_json::to_string(&payload).expect("serialize");
    assert!(json_text.contains("\"9007199254740993123\""));
    assert!(json_text.contains("\"9223372036854775807\""));
    assert!(json_text.contains("\"-9007199254740993123\""));

    let decoded: WirePayload = serde_json::from_str(&json_text).expect("deserialize");
    assert_eq!(decoded, payload);

    // Optional None round-trips cleanly.
    let none_json = r#"{
        "amount": "0",
        "optional_limit": null,
        "credits": "0",
        "fiat": "0",
        "rate": { "numerator": "0", "denominator": "1" },
        "currency": "CNY"
    }"#;
    let decoded_none: WirePayload = serde_json::from_str(none_json).expect("deserialize none");
    assert_eq!(decoded_none.optional_limit, None);
    assert_eq!(decoded_none.credits, MicroCredits::ZERO);
    assert_eq!(decoded_none.currency, CurrencyCode::cny());
}

#[test]
fn t25_decimal_string_serde_strictly_rejects_floats_sci_whitespace_and_overflow() {
    let invalid_micros = [
        "123",                      // JSON number (not string!)
        "123.45",                   // JSON float
        "\"123.45\"",               // decimal string with fraction
        "\"1e5\"",                  // scientific notation lowercase
        "\"1E5\"",                  // scientific notation uppercase
        "\" 100\"",                 // leading whitespace
        "\"100 \"",                 // trailing whitespace
        "\"+100\"",                 // leading plus sign
        "\"007\"",                  // leading zero
        "\"-0\"",                   // negative zero
        "\"1_000\"",                // underscore separator
        "\"\"",                     // empty string
        "\"-\"",                    // lone minus
        "\"9223372036854775808\"",  // i64::MAX + 1
        "\"-9223372036854775809\"", // i64::MIN - 1
    ];

    for bad in invalid_micros {
        let mc_res: Result<MicroCredits, _> = serde_json::from_str(bad);
        assert!(mc_res.is_err(), "MicroCredits must reject {bad}");

        let fm_res: Result<FiatMicros, _> = serde_json::from_str(bad);
        assert!(fm_res.is_err(), "FiatMicros must reject {bad}");
    }

    // Valid extreme boundaries: i64::MAX and i64::MIN.
    assert_eq!(
        serde_json::from_str::<MicroCredits>("\"9223372036854775807\"").unwrap(),
        MicroCredits::new(i64::MAX)
    );
    assert_eq!(
        serde_json::from_str::<MicroCredits>("\"-9223372036854775808\"").unwrap(),
        MicroCredits::new(i64::MIN)
    );

    // Invalid RationalRate deserialization rejected.
    assert!(
        serde_json::from_str::<RationalRate>(r#"{"numerator":"1","denominator":"0"}"#).is_err()
    );
    assert!(
        serde_json::from_str::<RationalRate>(r#"{"numerator":"-1","denominator":"1"}"#).is_err()
    );
    assert!(
        serde_json::from_str::<RationalRate>(r#"{"numerator":"1","denominator":"-1"}"#).is_err()
    );
}

#[test]
fn t25_currency_code_validation() {
    assert!(CurrencyCode::new("CREDITS").unwrap().is_credits());
    assert_eq!(CurrencyCode::new("CNY").unwrap().as_str(), "CNY");
    assert_eq!(CurrencyCode::new("USD").unwrap().as_str(), "USD");
    assert_eq!(CurrencyCode::new("JPY").unwrap().as_str(), "JPY");

    for bad in ["usd", "Cny", "US", "USDD", "123", " USD", "", "credits"] {
        assert!(
            matches!(
                CurrencyCode::new(bad),
                Err(MeteringError::InvalidCurrencyCode(_))
            ),
            "CurrencyCode must reject '{bad}'"
        );
    }
}

#[test]
fn t25_checked_mul_div_i128_extreme_overflow_and_rounding_modes() {
    // 1. Intermediate product exceeds i64::MAX, final quotient fits in i64::MAX (no false overflow!).
    let identity_large = checked_mul_div_i128(
        i64::MAX,
        RationalRate::new(i64::MAX, i64::MAX).unwrap(),
        RoundingMode::RejectInexact,
    )
    .expect("i128 intermediate prevents false overflow");
    assert_eq!(identity_large, i64::MAX);

    let scaled_safe = checked_mul_div_i128(
        i64::MAX,
        RationalRate::new(1_000_000, 1_000_000).unwrap(),
        RoundingMode::Ceiling,
    )
    .unwrap();
    assert_eq!(scaled_safe, i64::MAX);

    // 2. Final result exceeding i64::MAX or i64::MIN MUST error with Overflow (never silently wrap!).
    assert!(matches!(
        checked_mul_div_i128(
            i64::MAX,
            RationalRate::new(2, 1).unwrap(),
            RoundingMode::Floor
        ),
        Err(MeteringError::Overflow(_))
    ));
    assert!(matches!(
        checked_mul_div_i128(
            i64::MAX,
            RationalRate::new(i64::MAX, i64::MAX - 1).unwrap(),
            RoundingMode::Floor
        ),
        Err(MeteringError::Overflow(_))
    ));
    assert!(matches!(
        checked_mul_div_i128(
            i64::MIN,
            RationalRate::new(2, 1).unwrap(),
            RoundingMode::Floor
        ),
        Err(MeteringError::Overflow(_))
    ));

    // 3. Micro token rate (1 / 1_000_000) with quantity = 1 across all 4 rounding modes.
    let tiny_rate = RationalRate::new(1, MICRO_CREDITS_PER_CREDIT).unwrap();
    assert_eq!(
        checked_mul_div_i128(1, tiny_rate, RoundingMode::Ceiling).unwrap(),
        1
    );
    assert_eq!(
        checked_mul_div_i128(1, tiny_rate, RoundingMode::Floor).unwrap(),
        0
    );
    assert_eq!(
        checked_mul_div_i128(1, tiny_rate, RoundingMode::HalfUp).unwrap(),
        0
    );
    assert_eq!(
        checked_mul_div_i128(1, tiny_rate, RoundingMode::RejectInexact),
        Err(MeteringError::InexactRounding)
    );

    // 4. HalfUp exact tie behavior (0.5 rounds away from zero for both + and -).
    let half = RationalRate::new(1, 2).unwrap();
    assert_eq!(
        checked_mul_div_i128(1, half, RoundingMode::HalfUp).unwrap(),
        1
    );
    assert_eq!(
        checked_mul_div_i128(3, half, RoundingMode::HalfUp).unwrap(),
        2
    );
    assert_eq!(
        checked_mul_div_i128(-1, half, RoundingMode::HalfUp).unwrap(),
        -1
    );
    assert_eq!(
        checked_mul_div_i128(-3, half, RoundingMode::HalfUp).unwrap(),
        -2
    );

    // 5. Invalid direct struct construction (denominator == 0 or negative) is still caught.
    assert_eq!(
        checked_mul_div_i128(
            10,
            RationalRate {
                numerator: 1,
                denominator: 0,
            },
            RoundingMode::Ceiling
        ),
        Err(MeteringError::DivisionByZero)
    );
    assert!(matches!(
        checked_mul_div_i128(
            10,
            RationalRate {
                numerator: -1,
                denominator: 2,
            },
            RoundingMode::Ceiling
        ),
        Err(MeteringError::InvalidRate(_))
    ));
}

#[test]
fn t25_per_metric_line_rounding_granularity_split_vs_merged() {
    // Rounding is frozen per single NormalizedMetric line of a single UsageFact.
    // Rate: 1 micro_credit per 3 tokens (Ceiling).
    let t = Utc.with_ymd_and_hms(2027, 1, 10, 0, 0, 0).unwrap();
    let rules = vec![
        PriceRule {
            price_id: Uuid::from_u128(1),
            tenant_id: "*".to_string(),
            resource_kind: ResourceKind::LLM_CHAT.to_string(),
            provider: "deepseek".to_string(),
            model_key: "deepseek-chat".to_string(),
            metric_key: metrics::LLM_UNCACHED_INPUT_TOKENS.to_string(),
            track: PriceTrack::TenantCharge,
            currency: CurrencyCode::credits(),
            rate: RationalRate::new(1, 3).unwrap(),
            rounding: RoundingMode::Ceiling,
            reasoning_billed_separately: false,
            effective_from: Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
            effective_until: None,
            status: PriceRuleStatus::Active,
        },
        PriceRule {
            price_id: Uuid::from_u128(2),
            tenant_id: "*".to_string(),
            resource_kind: ResourceKind::LLM_CHAT.to_string(),
            provider: "deepseek".to_string(),
            model_key: "deepseek-chat".to_string(),
            metric_key: metrics::LLM_OUTPUT_TOKENS.to_string(),
            track: PriceTrack::TenantCharge,
            currency: CurrencyCode::credits(),
            rate: RationalRate::new(1, 3).unwrap(),
            rounding: RoundingMode::Ceiling,
            reasoning_billed_separately: false,
            effective_from: Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
            effective_until: None,
            status: PriceRuleStatus::Active,
        },
        PriceRule {
            price_id: Uuid::from_u128(3),
            tenant_id: "*".to_string(),
            resource_kind: ResourceKind::LLM_CHAT.to_string(),
            provider: "deepseek".to_string(),
            model_key: "deepseek-chat".to_string(),
            metric_key: metrics::LLM_UNCACHED_INPUT_TOKENS.to_string(),
            track: PriceTrack::ProviderCost,
            currency: CurrencyCode::cny(),
            rate: RationalRate::new(1, 3).unwrap(),
            rounding: RoundingMode::Floor,
            reasoning_billed_separately: false,
            effective_from: Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
            effective_until: None,
            status: PriceRuleStatus::Active,
        },
        PriceRule {
            price_id: Uuid::from_u128(4),
            tenant_id: "*".to_string(),
            resource_kind: ResourceKind::LLM_CHAT.to_string(),
            provider: "deepseek".to_string(),
            model_key: "deepseek-chat".to_string(),
            metric_key: metrics::LLM_OUTPUT_TOKENS.to_string(),
            track: PriceTrack::ProviderCost,
            currency: CurrencyCode::cny(),
            rate: RationalRate::new(1, 3).unwrap(),
            rounding: RoundingMode::Floor,
            reasoning_billed_separately: false,
            effective_from: Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
            effective_until: None,
            status: PriceRuleStatus::Active,
        },
    ];

    let ctx = PricingContext {
        tenant_id: "tenant-1",
        resource_kind: ResourceKind::LLM_CHAT,
        provider: "deepseek",
        model_key: "deepseek-chat",
        tenant_billable: true,
        usage_status: UsageStatus::Exact,
        occurred_at: t,
    };

    // Single fact with 1 input token + 1 output token:
    // Each metric line rounds independently with Ceiling: ceil(1/3) + ceil(1/3) = 1 + 1 = 2
    // (NOT ceil((1+1)/3) = 1!).
    let combined = evaluate_dual_track(
        &ctx,
        &[
            NormalizedMetric::new(metrics::LLM_UNCACHED_INPUT_TOKENS, 1),
            NormalizedMetric::new(metrics::LLM_OUTPUT_TOKENS, 1),
        ],
        &rules,
    )
    .unwrap();
    assert_eq!(combined.status, ValuationStatus::Valued);
    assert_eq!(combined.tenant_charge_micro_credits, MicroCredits::new(2));
    assert_eq!(combined.provider_cost_micros, FiatMicros::ZERO); // floor(1/3) + floor(1/3) = 0

    // Two split single-token events of same metric each round per fact-line: ceil(1/3) + ceil(1/3) = 2,
    // whereas one merged 2-token metric line rounds once: ceil(2/3) = 1 (bounded <= 1 micro_credit/line).
    let split_a = evaluate_dual_track(
        &ctx,
        &[NormalizedMetric::new(metrics::LLM_UNCACHED_INPUT_TOKENS, 1)],
        &rules,
    )
    .unwrap();
    let split_b = evaluate_dual_track(
        &ctx,
        &[NormalizedMetric::new(metrics::LLM_UNCACHED_INPUT_TOKENS, 1)],
        &rules,
    )
    .unwrap();
    let merged = evaluate_dual_track(
        &ctx,
        &[NormalizedMetric::new(metrics::LLM_UNCACHED_INPUT_TOKENS, 2)],
        &rules,
    )
    .unwrap();
    assert_eq!(
        split_a
            .tenant_charge_micro_credits
            .checked_add(split_b.tenant_charge_micro_credits)
            .unwrap(),
        MicroCredits::new(2)
    );
    assert_eq!(merged.tenant_charge_micro_credits, MicroCredits::new(1));
}
