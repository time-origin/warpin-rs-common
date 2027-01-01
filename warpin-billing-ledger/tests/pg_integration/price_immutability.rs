use chrono::{Duration, Utc};
use uuid::Uuid;
use warpin_billing_ledger::pricing_repo::{
    insert_price_rule, publish_price_rule_version, retire_price_rule,
};
use warpin_billing_ledger::reservation::{
    SettleUsageFactRequest, ingest_usage_fact_step1, settle_usage_fact_step2,
};
use warpin_billing_ledger::LedgerError;
use warpin_metering::{
    CurrencyCode, FiatMicros, MICRO_CREDITS_PER_CREDIT, PriceRule, PriceRuleStatus, PriceTrack,
    RationalRate, RoundingMode, metrics,
};

use super::common::{
    assert_reconciled, insert_usd_to_cny_fx, make_llm_usage_envelope, mc,
    setup_tenant_with_credits, test_pool,
};

/// T24: Price rule immutability trigger, GiST non-overlap exclusion constraint, atomic version
/// rollover (`publish_price_rule_version`), and deterministic historical replay with original FX snapshot.
#[tokio::test]
async fn t24_price_immutability_overlap_rejection_and_historical_replay() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let t0 = Utc::now() - Duration::hours(2);
    let t_rollover = t0 + Duration::hours(1);

    let wallet = setup_tenant_with_credits(&pool, "t24-price", 10_000, t0).await;

    // Historical FX: [t0, t_rollover) 1 USD = 7.00 CNY; [t_rollover, inf) 1 USD = 8.00 CNY
    let fx_old = insert_usd_to_cny_fx(&pool, 7, 1, t0, Some(t_rollover)).await;
    let fx_new = insert_usd_to_cny_fx(&pool, 8, 1, t_rollover, None).await;

    // Publish v1 prices at t0:
    // TenantCharge: 1 Credit/token; ProviderCost: 100_000 USD micros/token
    let v1_in_tenant = Uuid::new_v4();
    let v1_out_tenant = Uuid::new_v4();
    let mut tx = pool.begin().await.unwrap();
    for (pid, metric_key, track, cur, num) in [
        (
            v1_in_tenant,
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            MICRO_CREDITS_PER_CREDIT,
        ),
        (
            v1_out_tenant,
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::TenantCharge,
            CurrencyCode::credits(),
            MICRO_CREDITS_PER_CREDIT,
        ),
        (
            Uuid::new_v4(),
            metrics::LLM_UNCACHED_INPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::usd(),
            100_000_i64,
        ),
        (
            Uuid::new_v4(),
            metrics::LLM_OUTPUT_TOKENS,
            PriceTrack::ProviderCost,
            CurrencyCode::usd(),
            100_000_i64,
        ),
    ] {
        insert_price_rule(
            &mut tx,
            &PriceRule {
                price_id: pid,
                tenant_id: wallet.tenant_id.clone(),
                resource_kind: "llm_chat".to_string(),
                provider: "openai".to_string(),
                model_key: "gpt-t24".to_string(),
                metric_key: metric_key.to_string(),
                track,
                currency: cur,
                rate: RationalRate::new(num, 1).unwrap(),
                rounding: RoundingMode::Ceiling,
                reasoning_billed_separately: false,
                effective_from: t0,
                effective_until: None,
                status: PriceRuleStatus::Active,
            },
            "admin",
            t0,
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    // 1. Trigger blocks direct UPDATE to rate_numerator on billing_price_rules
    let upd_err = sqlx::query(
        "UPDATE billing_price_rules SET rate_numerator = 9999999 WHERE price_id = $1",
    )
    .bind(v1_in_tenant)
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        upd_err.to_string().contains("BILLING_PRICE_RULE_IMMUTABLE"),
        "expected BILLING_PRICE_RULE_IMMUTABLE on rate UPDATE, got: {upd_err}"
    );

    // 2. Trigger blocks DELETE on billing_price_rules
    let del_err = sqlx::query("DELETE FROM billing_price_rules WHERE price_id = $1")
        .bind(v1_in_tenant)
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(
        del_err.to_string().contains("BILLING_PRICE_RULE_IMMUTABLE"),
        "expected BILLING_PRICE_RULE_IMMUTABLE on DELETE, got: {del_err}"
    );

    // 3. Direct INSERT of overlapping active window MUST be rejected by GiST exclusion constraint
    let mut tx = pool.begin().await.unwrap();
    let overlap_err = insert_price_rule(
        &mut tx,
        &PriceRule {
            price_id: Uuid::new_v4(),
            tenant_id: wallet.tenant_id.clone(),
            resource_kind: "llm_chat".to_string(),
            provider: "openai".to_string(),
            model_key: "gpt-t24".to_string(),
            metric_key: metrics::LLM_UNCACHED_INPUT_TOKENS.to_string(),
            track: PriceTrack::TenantCharge,
            currency: CurrencyCode::credits(),
            rate: RationalRate::new(2 * MICRO_CREDITS_PER_CREDIT, 1).unwrap(),
            rounding: RoundingMode::Ceiling,
            reasoning_billed_separately: false,
            effective_from: t_rollover,
            effective_until: None,
            status: PriceRuleStatus::Active,
        },
        "admin",
        t_rollover,
    )
    .await
    .unwrap_err();
    assert!(matches!(overlap_err, LedgerError::PriceIntervalOverlap(_)));
    assert_eq!(overlap_err.http_status_code(), 409);
    tx.rollback().await.unwrap();

    // 4. Atomic version rollover closes old window [t0, t_rollover) and opens [t_rollover, inf) at 3 Credits/token!
    let mut tx = pool.begin().await.unwrap();
    let (closed_in, _) = publish_price_rule_version(
        &mut tx,
        &PriceRule {
            price_id: Uuid::new_v4(),
            tenant_id: wallet.tenant_id.clone(),
            resource_kind: "llm_chat".to_string(),
            provider: "openai".to_string(),
            model_key: "gpt-t24".to_string(),
            metric_key: metrics::LLM_UNCACHED_INPUT_TOKENS.to_string(),
            track: PriceTrack::TenantCharge,
            currency: CurrencyCode::credits(),
            rate: RationalRate::new(3 * MICRO_CREDITS_PER_CREDIT, 1).unwrap(),
            rounding: RoundingMode::Ceiling,
            reasoning_billed_separately: false,
            effective_from: t_rollover,
            effective_until: None,
            status: PriceRuleStatus::Active,
        },
        "admin",
        t_rollover,
    )
    .await
    .unwrap();
    assert_eq!(closed_in, vec![v1_in_tenant]);

    let (closed_out, new_out) = publish_price_rule_version(
        &mut tx,
        &PriceRule {
            price_id: Uuid::new_v4(),
            tenant_id: wallet.tenant_id.clone(),
            resource_kind: "llm_chat".to_string(),
            provider: "openai".to_string(),
            model_key: "gpt-t24".to_string(),
            metric_key: metrics::LLM_OUTPUT_TOKENS.to_string(),
            track: PriceTrack::TenantCharge,
            currency: CurrencyCode::credits(),
            rate: RationalRate::new(3 * MICRO_CREDITS_PER_CREDIT, 1).unwrap(),
            rounding: RoundingMode::Ceiling,
            reasoning_billed_separately: false,
            effective_from: t_rollover,
            effective_until: None,
            status: PriceRuleStatus::Active,
        },
        "admin",
        t_rollover,
    )
    .await
    .unwrap();
    assert_eq!(closed_out, vec![v1_out_tenant]);

    // 5. Settle a historical event (occurred BEFORE t_rollover) -> uses OLD rate (1 Credit/token)
    //    AND OLD FX rate (1 USD = 7 CNY)!
    let old_ev = make_llm_usage_envelope(
        Uuid::new_v4(),
        None,
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "gpt-t24",
        10,
        10,
        t0 + Duration::minutes(10),
    );
    ingest_usage_fact_step1(&mut tx, &old_ev, t_rollover + Duration::minutes(5))
        .await
        .unwrap();
    let old_settled = settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: old_ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now: t_rollover + Duration::minutes(5),
        },
    )
    .await
    .unwrap();
    assert_eq!(old_settled.fact.charged_micro_credits, mc(20)); // 20 tokens * 1 Credit
    assert_eq!(old_settled.fact.cost_fx_rate_id, Some(fx_old));
    assert_eq!(
        old_settled.fact.reporting_cost_micros,
        FiatMicros::new(20 * 100_000 * 7) // 2.00 USD * 7 = 14.00 CNY
    );

    // 6. Settle a new event (occurred AFTER t_rollover) -> uses NEW rate (3 Credits/token)
    //    AND NEW FX rate (1 USD = 8 CNY)!
    let new_ev = make_llm_usage_envelope(
        Uuid::new_v4(),
        None,
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "gpt-t24",
        10,
        10,
        t_rollover + Duration::minutes(1),
    );
    ingest_usage_fact_step1(&mut tx, &new_ev, t_rollover + Duration::minutes(6))
        .await
        .unwrap();
    let new_settled = settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: new_ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now: t_rollover + Duration::minutes(6),
        },
    )
    .await
    .unwrap();
    assert_eq!(new_settled.fact.charged_micro_credits, mc(60)); // 20 tokens * 3 Credits
    assert_eq!(new_settled.fact.cost_fx_rate_id, Some(fx_new));
    assert_eq!(
        new_settled.fact.reporting_cost_micros,
        FiatMicros::new(20 * 100_000 * 8) // 2.00 USD * 8 = 16.00 CNY
    );

    // Retiring a rule is permitted by the immutability trigger
    let retired = retire_price_rule(&mut tx, new_out.price_id, t_rollover + Duration::minutes(10))
        .await
        .unwrap();
    assert_eq!(retired.status, PriceRuleStatus::Retired);
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
