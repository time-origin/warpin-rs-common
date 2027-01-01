//! Dual-track pricing, immutability/versioning, retry/subsidy, and FX conversion tests
//! covering risk review T13 (R05/R11) and T24 (R05/R11).

use std::collections::BTreeMap;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use uuid::Uuid;
use warpin_metering::{
    CostBasis, CurrencyCode, FiatMicros, FxRateSnapshot, MeteringError, MicroCredits,
    NormalizedMetric, PriceQuery, PriceRule, PriceRuleStatus, PriceTrack, PricingContext,
    RationalRate, ResourceKind, RoundingMode, UsageFactEnvelope, UsageStatus, ValuationStatus,
    convert_to_reporting_currency, evaluate_dual_track, match_price_rule, metrics,
    normalize_and_evaluate_dual_track, require_price_rule, validate_no_overlap,
};

fn ts(year: i32, month: u32, day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, 0, 0, 0).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn make_rule(
    id: u128,
    tenant_id: &str,
    resource_kind: &str,
    provider: &str,
    model_key: &str,
    metric_key: &str,
    track: PriceTrack,
    currency: CurrencyCode,
    rate: RationalRate,
    effective_from: DateTime<Utc>,
    effective_until: Option<DateTime<Utc>>,
) -> PriceRule {
    PriceRule {
        price_id: Uuid::from_u128(id),
        tenant_id: tenant_id.to_string(),
        resource_kind: resource_kind.to_string(),
        provider: provider.to_string(),
        model_key: model_key.to_string(),
        metric_key: metric_key.to_string(),
        track,
        currency,
        rate,
        rounding: RoundingMode::Ceiling,
        reasoning_billed_separately: false,
        effective_from,
        effective_until,
        status: PriceRuleStatus::Active,
    }
}

#[test]
fn t24_validate_no_overlap_allows_adjacent_and_rejects_overlapping() {
    let r1 = make_rule(
        1,
        "*",
        ResourceKind::LLM_CHAT,
        "deepseek",
        "deepseek-chat",
        metrics::LLM_UNCACHED_INPUT_TOKENS,
        PriceTrack::TenantCharge,
        CurrencyCode::credits(),
        RationalRate::new(2_000, 1_000).unwrap(),
        ts(2027, 1, 1),
        Some(ts(2027, 2, 1)),
    );
    let r2_adjacent = make_rule(
        2,
        "*",
        ResourceKind::LLM_CHAT,
        "deepseek",
        "deepseek-chat",
        metrics::LLM_UNCACHED_INPUT_TOKENS,
        PriceTrack::TenantCharge,
        CurrencyCode::credits(),
        RationalRate::new(3_000, 1_000).unwrap(),
        ts(2027, 2, 1),
        None,
    );
    assert!(validate_no_overlap(&[r1.clone(), r2_adjacent]).is_ok());

    let r2_overlap = make_rule(
        3,
        "*",
        ResourceKind::LLM_CHAT,
        "deepseek",
        "deepseek-chat",
        metrics::LLM_UNCACHED_INPUT_TOKENS,
        PriceTrack::TenantCharge,
        CurrencyCode::credits(),
        RationalRate::new(3_000, 1_000).unwrap(),
        ts(2027, 1, 15),
        None,
    );
    let err = validate_no_overlap(&[r1.clone(), r2_overlap]).expect_err("must detect overlap");
    assert!(matches!(
        err,
        MeteringError::PriceIntervalOverlap(detail)
            if detail.existing_price_id == Uuid::from_u128(1)
                && detail.conflicting_price_id == Uuid::from_u128(3)
    ));

    // Retired rule with overlapping window is ignored.
    let mut r2_retired = make_rule(
        4,
        "*",
        ResourceKind::LLM_CHAT,
        "deepseek",
        "deepseek-chat",
        metrics::LLM_UNCACHED_INPUT_TOKENS,
        PriceTrack::TenantCharge,
        CurrencyCode::credits(),
        RationalRate::new(9_000, 1_000).unwrap(),
        ts(2027, 1, 10),
        None,
    );
    r2_retired.status = PriceRuleStatus::Retired;
    assert!(validate_no_overlap(&[r1, r2_retired]).is_ok());
}

#[test]
fn priority_matcher_prefers_exact_tenant_then_provider_then_model() {
    let at = ts(2027, 1, 10);
    let rules = vec![
        make_rule(
            1,
            "*",
            ResourceKind::LLM_CHAT,
            "*",
            "*",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(10, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            2,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "*",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(20, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            3,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-chat",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(30, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            4,
            "tenant-vip",
            ResourceKind::LLM_CHAT,
            "*",
            "*",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(40, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            5,
            "tenant-vip",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-chat",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(50, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
    ];

    // Exact tenant + exact provider + exact model wins (50).
    let m1 = match_price_rule(
        &rules,
        &PriceQuery {
            tenant_id: "tenant-vip",
            resource_kind: ResourceKind::LLM_CHAT,
            provider: "deepseek",
            model_key: "deepseek-chat",
            metric_key: metrics::LLM_OUTPUT_TOKENS,
            track: PriceTrack::TenantCharge,
            occurred_at: at,
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(m1.price_id, Uuid::from_u128(5));

    // Exact tenant + wildcard provider beats wildcard tenant + exact provider/model (40 > 30).
    let m2 = match_price_rule(
        &rules,
        &PriceQuery {
            tenant_id: "tenant-vip",
            resource_kind: ResourceKind::LLM_CHAT,
            provider: "openai",
            model_key: "gpt-4.1",
            metric_key: metrics::LLM_OUTPUT_TOKENS,
            track: PriceTrack::TenantCharge,
            occurred_at: at,
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(m2.price_id, Uuid::from_u128(4));

    // Non-VIP tenant gets wildcard tenant + exact provider + exact model (30).
    let m3 = match_price_rule(
        &rules,
        &PriceQuery {
            tenant_id: "tenant-regular",
            resource_kind: ResourceKind::LLM_CHAT,
            provider: "deepseek",
            model_key: "deepseek-chat",
            metric_key: metrics::LLM_OUTPUT_TOKENS,
            track: PriceTrack::TenantCharge,
            occurred_at: at,
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(m3.price_id, Uuid::from_u128(3));

    // Non-VIP tenant with unknown model falls back to provider wildcard (20).
    let m4 = require_price_rule(
        &rules,
        &PriceQuery {
            tenant_id: "tenant-regular",
            resource_kind: ResourceKind::LLM_CHAT,
            provider: "deepseek",
            model_key: "deepseek-v4",
            metric_key: metrics::LLM_OUTPUT_TOKENS,
            track: PriceTrack::TenantCharge,
            occurred_at: at,
        },
    )
    .unwrap();
    assert_eq!(m4.price_id, Uuid::from_u128(2));

    // Missing metric returns MissingPriceRule on require_price_rule.
    let missing = require_price_rule(
        &rules,
        &PriceQuery {
            tenant_id: "tenant-regular",
            resource_kind: ResourceKind::LLM_CHAT,
            provider: "deepseek",
            model_key: "deepseek-chat",
            metric_key: metrics::LLM_CACHE_WRITE_TOKENS,
            track: PriceTrack::TenantCharge,
            occurred_at: at,
        },
    );
    assert!(matches!(missing, Err(MeteringError::MissingPriceRule(_))));
}

#[test]
fn t13_non_billable_retry_and_zero_rate_distill_subsidy() {
    let at = ts(2027, 1, 10);
    let rules = vec![
        // llm_distill: TenantCharge explicitly subsidized to 0 Credits!
        make_rule(
            10,
            "*",
            ResourceKind::LLM_DISTILL,
            "deepseek",
            "deepseek-chat",
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::zero(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            11,
            "*",
            ResourceKind::LLM_DISTILL,
            "deepseek",
            "deepseek-chat",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::zero(),
            ts(2027, 1, 1),
            None,
        ),
        // llm_distill: ProviderCost records real upstream CNY cost (2 CNY/1M input, 8 CNY/1M output).
        make_rule(
            12,
            "*",
            ResourceKind::LLM_DISTILL,
            "deepseek",
            "deepseek-chat",
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::cny(),
            RationalRate::new(2, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            13,
            "*",
            ResourceKind::LLM_DISTILL,
            "deepseek",
            "deepseek-chat",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::cny(),
            RationalRate::new(8, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        // llm_chat: ProviderCost rules (no TenantCharge needed when tenant_billable=false).
        make_rule(
            14,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-chat",
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::usd(),
            RationalRate::new(27, 100).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            15,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-chat",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::usd(),
            RationalRate::new(110, 100).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
    ];

    // 1. llm_distill subsidized to 0 Credits for tenant, positive ProviderCost recorded.
    let distill_ctx = PricingContext {
        tenant_id: "tenant-1",
        resource_kind: ResourceKind::LLM_DISTILL,
        provider: "deepseek",
        model_key: "deepseek-chat",
        tenant_billable: true,
        usage_status: UsageStatus::Exact,
        occurred_at: at,
    };
    let metrics_vec = vec![
        NormalizedMetric::new(metrics::LLM_UNCACHED_INPUT_TOKENS, 1000),
        NormalizedMetric::new(metrics::LLM_OUTPUT_TOKENS, 500),
    ];
    let distill_val = evaluate_dual_track(&distill_ctx, &metrics_vec, &rules).unwrap();
    assert_eq!(distill_val.status, ValuationStatus::Valued);
    assert_eq!(distill_val.cost_basis, CostBasis::Estimated);
    assert!(!distill_val.tenant_charge.non_billable);
    assert_eq!(distill_val.tenant_charge_micro_credits, MicroCredits::ZERO);
    assert_eq!(distill_val.tenant_charge.lines.len(), 2);
    assert_eq!(distill_val.provider_cost_micros, FiatMicros::new(6_000));
    assert_eq!(
        distill_val.provider_cost_currency,
        Some(CurrencyCode::cny())
    );

    // 2. Internal retry attempt (tenant_billable = false): TenantCharge = 0 (non_billable),
    //    ProviderCost still evaluates real upstream cost!
    let retry_ctx = PricingContext {
        tenant_id: "tenant-1",
        resource_kind: ResourceKind::LLM_CHAT,
        provider: "deepseek",
        model_key: "deepseek-chat",
        tenant_billable: false,
        usage_status: UsageStatus::Exact,
        occurred_at: at,
    };
    let retry_val = evaluate_dual_track(&retry_ctx, &metrics_vec, &rules).unwrap();
    assert_eq!(retry_val.status, ValuationStatus::Valued);
    assert!(retry_val.tenant_charge.non_billable);
    assert_eq!(retry_val.tenant_charge_micro_credits, MicroCredits::ZERO);
    assert_eq!(retry_val.provider_cost_micros, FiatMicros::new(270 + 550));
    assert_eq!(retry_val.provider_cost_currency, Some(CurrencyCode::usd()));
}

#[test]
fn missing_price_rule_returns_pending_pricing_never_silent_zero() {
    let ctx = PricingContext {
        tenant_id: "tenant-1",
        resource_kind: ResourceKind::LLM_CHAT,
        provider: "openai",
        model_key: "gpt-new-unpriced",
        tenant_billable: true,
        usage_status: UsageStatus::Exact,
        occurred_at: ts(2027, 1, 10),
    };
    let metrics_vec = vec![
        NormalizedMetric::new(metrics::LLM_UNCACHED_INPUT_TOKENS, 500),
        NormalizedMetric::new(metrics::LLM_OUTPUT_TOKENS, 100),
    ];

    let val = evaluate_dual_track(&ctx, &metrics_vec, &[]).unwrap();
    assert_eq!(val.status, ValuationStatus::PendingPricing);
    assert_eq!(val.missing_rules.len(), 4);
    assert_eq!(val.tenant_charge.missing_metrics.len(), 2);
    assert_eq!(val.provider_cost.missing_metrics.len(), 2);
}

#[test]
fn uncertain_usage_and_separate_reasoning_pricing_end_to_end() {
    let at = ts(2027, 1, 10);
    let mut rules = vec![
        make_rule(
            301,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-reasoner",
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(4, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            302,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-reasoner",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(16, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            303,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-reasoner",
            metrics::LLM_REASONING_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(20, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            304,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-reasoner",
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::cny(),
            RationalRate::new(2, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            305,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-reasoner",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::cny(),
            RationalRate::new(8, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
        make_rule(
            306,
            "*",
            ResourceKind::LLM_CHAT,
            "deepseek",
            "deepseek-reasoner",
            metrics::LLM_REASONING_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::cny(),
            RationalRate::new(10, 1).unwrap(),
            ts(2027, 1, 1),
            None,
        ),
    ];
    for rule in &mut rules {
        rule.reasoning_billed_separately = true;
    }

    let envelope = UsageFactEnvelope {
        event_id: Uuid::from_u128(5001),
        operation_id: Uuid::from_u128(5002),
        attempt_id: Uuid::from_u128(5003),
        reservation_id: None,
        tenant_id: "tenant-1".to_string(),
        space_id: "space-1".to_string(),
        user_id: Some("user-1".to_string()),
        app_id: None,
        resource_kind: ResourceKind::LLM_CHAT.to_string(),
        provider: "deepseek".to_string(),
        model_key: "deepseek-reasoner".to_string(),
        adapter_version: "deepseek.v1".to_string(),
        provider_request_id: Some("req-r1".to_string()),
        tenant_billable: true,
        usage_status: UsageStatus::Exact,
        raw_usage: json!({
            "prompt_tokens": 100,
            "completion_tokens": 500,
            "completion_tokens_details": { "reasoning_tokens": 400 }
        }),
        occurred_at: at,
        attribution: BTreeMap::new(),
    };

    let (norm, val) = normalize_and_evaluate_dual_track(&envelope, &rules).unwrap();
    assert_eq!(norm.quantity_of(metrics::LLM_OUTPUT_TOKENS), 100);
    assert_eq!(norm.quantity_of(metrics::LLM_REASONING_TOKENS), 400);
    assert_eq!(val.status, ValuationStatus::Valued);
    // TenantCharge: 100*4 + 100*16 + 400*20 = 400 + 1600 + 8000 = 10_000 (no double counting!)
    assert_eq!(val.tenant_charge_micro_credits, MicroCredits::new(10_000));
    // ProviderCost: 100*2 + 100*8 + 400*10 = 200 + 800 + 4000 = 5_000 CNY micros
    assert_eq!(val.provider_cost_micros, FiatMicros::new(5_000));

    // Null raw_usage turns valuation into UncertainUsage with zero blind charge.
    let mut missing_usage = envelope;
    missing_usage.raw_usage = serde_json::Value::Null;
    let (norm_unc, val_unc) = normalize_and_evaluate_dual_track(&missing_usage, &rules).unwrap();
    assert_eq!(norm_unc.usage_status, UsageStatus::Uncertain);
    assert_eq!(val_unc.status, ValuationStatus::UncertainUsage);
    assert_eq!(val_unc.tenant_charge_micro_credits, MicroCredits::ZERO);
    assert_eq!(val_unc.provider_cost_micros, FiatMicros::ZERO);
}

#[test]
fn t24_historical_replay_after_price_version_and_fx_rollover() {
    let t_v1 = ts(2027, 1, 1);
    let t_event_old = ts(2027, 1, 15);
    let t_v2 = ts(2027, 2, 1);
    let t_event_new = ts(2027, 2, 15);

    // Price v1 closed at t_v2, price v2 effective from t_v2 onward.
    let rules = vec![
        make_rule(
            101,
            "*",
            ResourceKind::LLM_CHAT,
            "openai",
            "gpt-4.1",
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(10, 1).unwrap(),
            t_v1,
            Some(t_v2),
        ),
        make_rule(
            102,
            "*",
            ResourceKind::LLM_CHAT,
            "openai",
            "gpt-4.1",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(30, 1).unwrap(),
            t_v1,
            Some(t_v2),
        ),
        make_rule(
            103,
            "*",
            ResourceKind::LLM_CHAT,
            "openai",
            "gpt-4.1",
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::usd(),
            RationalRate::new(2, 1).unwrap(),
            t_v1,
            Some(t_v2),
        ),
        make_rule(
            104,
            "*",
            ResourceKind::LLM_CHAT,
            "openai",
            "gpt-4.1",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::usd(),
            RationalRate::new(8, 1).unwrap(),
            t_v1,
            Some(t_v2),
        ),
        // v2 rates (doubled)
        make_rule(
            201,
            "*",
            ResourceKind::LLM_CHAT,
            "openai",
            "gpt-4.1",
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(20, 1).unwrap(),
            t_v2,
            None,
        ),
        make_rule(
            202,
            "*",
            ResourceKind::LLM_CHAT,
            "openai",
            "gpt-4.1",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            RationalRate::new(60, 1).unwrap(),
            t_v2,
            None,
        ),
        make_rule(
            203,
            "*",
            ResourceKind::LLM_CHAT,
            "openai",
            "gpt-4.1",
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::usd(),
            RationalRate::new(4, 1).unwrap(),
            t_v2,
            None,
        ),
        make_rule(
            204,
            "*",
            ResourceKind::LLM_CHAT,
            "openai",
            "gpt-4.1",
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::usd(),
            RationalRate::new(16, 1).unwrap(),
            t_v2,
            None,
        ),
    ];
    validate_no_overlap(&rules).expect("version rollover has no overlap");

    let fx_v1_id = Uuid::from_u128(9001);
    let fx_v2_id = Uuid::from_u128(9002);
    let fx_cny_id = Uuid::from_u128(9003);
    let fx_snapshots = vec![
        FxRateSnapshot {
            fx_id: fx_v1_id,
            base_currency: CurrencyCode::usd(),
            quote_currency: CurrencyCode::cny(),
            rate: RationalRate::new(720, 100).unwrap(),
            effective_from: t_v1,
            effective_until: Some(t_v2),
            source: "pboc-daily".to_string(),
        },
        FxRateSnapshot {
            fx_id: fx_v2_id,
            base_currency: CurrencyCode::usd(),
            quote_currency: CurrencyCode::cny(),
            rate: RationalRate::new(735, 100).unwrap(),
            effective_from: t_v2,
            effective_until: None,
            source: "pboc-daily".to_string(),
        },
        FxRateSnapshot {
            fx_id: fx_cny_id,
            base_currency: CurrencyCode::cny(),
            quote_currency: CurrencyCode::cny(),
            rate: RationalRate::one(),
            effective_from: t_v1,
            effective_until: None,
            source: "identity".to_string(),
        },
    ];

    let old_envelope = UsageFactEnvelope {
        event_id: Uuid::from_u128(1000),
        operation_id: Uuid::from_u128(1001),
        attempt_id: Uuid::from_u128(1002),
        reservation_id: None,
        tenant_id: "tenant-1".to_string(),
        space_id: "space-1".to_string(),
        user_id: Some("user-1".to_string()),
        app_id: None,
        resource_kind: ResourceKind::LLM_CHAT.to_string(),
        provider: "openai".to_string(),
        model_key: "gpt-4.1".to_string(),
        adapter_version: "openai.v1".to_string(),
        provider_request_id: Some("req-old".to_string()),
        tenant_billable: true,
        usage_status: UsageStatus::Exact,
        raw_usage: json!({ "prompt_tokens": 100, "completion_tokens": 50 }),
        occurred_at: t_event_old,
        attribution: BTreeMap::new(),
    };

    // Replaying old event AFTER v2 rules and v2 FX snapshots exist reproduces exact v1 figures!
    let (_norm_old, val_old) = normalize_and_evaluate_dual_track(&old_envelope, &rules).unwrap();
    assert_eq!(val_old.status, ValuationStatus::Valued);
    assert_eq!(
        val_old.tenant_charge_micro_credits,
        MicroCredits::new(100 * 10 + 50 * 30)
    );
    assert_eq!(
        val_old.provider_cost_micros,
        FiatMicros::new(100 * 2 + 50 * 8)
    ); // 600 USD micros
    let fx_old = convert_to_reporting_currency(
        val_old.provider_cost_micros,
        &CurrencyCode::usd(),
        &CurrencyCode::cny(),
        t_event_old,
        &fx_snapshots,
    )
    .unwrap();
    assert_eq!(fx_old.fx_rate_id, Some(fx_v1_id));
    assert_eq!(fx_old.reporting_amount_micros, FiatMicros::new(4_320)); // 600 * 7.20 = 4320 CNY micros

    // New event after t_v2 uses v2 prices and v2 FX snapshot.
    let mut new_envelope = old_envelope;
    new_envelope.occurred_at = t_event_new;
    let (_norm_new, val_new) = normalize_and_evaluate_dual_track(&new_envelope, &rules).unwrap();
    assert_eq!(
        val_new.tenant_charge_micro_credits,
        MicroCredits::new(100 * 20 + 50 * 60)
    );
    assert_eq!(
        val_new.provider_cost_micros,
        FiatMicros::new(100 * 4 + 50 * 16)
    ); // 1200 USD micros
    let fx_new = convert_to_reporting_currency(
        val_new.provider_cost_micros,
        &CurrencyCode::usd(),
        &CurrencyCode::cny(),
        t_event_new,
        &fx_snapshots,
    )
    .unwrap();
    assert_eq!(fx_new.fx_rate_id, Some(fx_v2_id));
    assert_eq!(fx_new.reporting_amount_micros, FiatMicros::new(8_820)); // 1200 * 7.35 = 8820 CNY micros

    // 1:1 identity conversion preserves snapshot ID if present, or None when snapshots empty.
    let identity_seeded = convert_to_reporting_currency(
        FiatMicros::new(5000),
        &CurrencyCode::cny(),
        &CurrencyCode::cny(),
        t_event_new,
        &fx_snapshots,
    )
    .unwrap();
    assert_eq!(
        identity_seeded.reporting_amount_micros,
        FiatMicros::new(5000)
    );
    assert_eq!(identity_seeded.fx_rate_id, Some(fx_cny_id));

    let identity_unseeded = convert_to_reporting_currency(
        FiatMicros::new(5000),
        &CurrencyCode::cny(),
        &CurrencyCode::cny(),
        t_event_new,
        &[],
    )
    .unwrap();
    assert_eq!(
        identity_unseeded.reporting_amount_micros,
        FiatMicros::new(5000)
    );
    assert_eq!(identity_unseeded.fx_rate_id, None);

    let missing_fx = convert_to_reporting_currency(
        FiatMicros::new(5000),
        &CurrencyCode::new("EUR").unwrap(),
        &CurrencyCode::cny(),
        t_event_new,
        &fx_snapshots,
    );
    assert!(matches!(
        missing_fx,
        Err(MeteringError::MissingFxRate { .. })
    ));
}
