use chrono::{Duration, Utc};
use uuid::Uuid;
use warpin_billing_ledger::deficit::list_deficit_records;
use warpin_billing_ledger::reservation::{
    CreateReservationRequest, SettleUsageFactRequest, create_reservation, ingest_usage_fact_step1,
    settle_usage_fact_step2,
};
use warpin_billing_ledger::wallet::get_wallet;
use warpin_billing_ledger::{
    DeficitSourceType, DeficitStatus, FactSettledStatus, ReservationPurpose, WalletStatus,
};
use warpin_metering::CurrencyCode;

use super::common::{
    assert_reconciled, insert_unit_token_prices, make_llm_usage_envelope, mc,
    setup_tenant_with_credits, test_pool,
};

/// T10: Decoupled usage ingest & settlement:
/// 1. Missing price rule -> Step 1 persists (`ACCEPTED`), Step 2 marks `PENDING_PRICING`
///    (never silently free, never dropped); after price rules are added, re-running Step 2 settles!
/// 2. Actual overrun exceeding reserved balance when wallet available == 0 -> Step 1 persists,
///    Step 2 settles reserved portion and records excess in `debt_micro_credits` +
///    `billing_deficit_records` (`LATE_USAGE_OVERRUN`) + freezes wallet!
#[tokio::test]
async fn t10_missing_price_pending_then_repriced_and_overrun_deficit() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t10-ingest", 500, now).await;

    // Part A: Unpriced model -> Step 1 persists, Step 2 sets PENDING_PRICING
    let unpriced_ev = make_llm_usage_envelope(
        Uuid::new_v4(),
        None,
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "brand-new-unpriced-model",
        100,
        50,
        now,
    );

    let mut tx = pool.begin().await.unwrap();
    let s1 = ingest_usage_fact_step1(&mut tx, &unpriced_ev, now)
        .await
        .unwrap();
    assert_eq!(s1.fact.settled_status, FactSettledStatus::Accepted);

    let s2_pending = settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: unpriced_ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now,
        },
    )
    .await
    .unwrap();
    assert_eq!(s2_pending.fact.settled_status, FactSettledStatus::PendingPricing);
    assert!(!s2_pending.missing_rules.is_empty());
    assert_eq!(s2_pending.fact.charged_micro_credits, mc(0));
    tx.commit().await.unwrap();

    // Now publish prices for brand-new-model and re-run Step 2 -> settles cleanly for 150 Credits!
    insert_unit_token_prices(
        &pool,
        &wallet.tenant_id,
        "openai",
        "brand-new-unpriced-model",
        now - Duration::hours(1),
    )
    .await;

    let mut tx = pool.begin().await.unwrap();
    let s2_repriced = settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: unpriced_ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now: now + Duration::seconds(5),
        },
    )
    .await
    .unwrap();
    assert_eq!(s2_repriced.fact.settled_status, FactSettledStatus::Settled);
    assert_eq!(s2_repriced.fact.charged_micro_credits, mc(150));
    assert_eq!(s2_repriced.settled_from_available, mc(150));
    tx.commit().await.unwrap();

    // Part B: Wallet now has 350 Credits available. Reserve all 350 -> available becomes 0.
    // Actual usage arrives for 500 Credits -> 350 from reservation + 150 deficit + FROZEN!
    let mut tx = pool.begin().await.unwrap();
    let res = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t10-overrun-res".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "u-1".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(350),
            lease_duration: Duration::minutes(5),
            actor_id: Some("u-1".to_string()),
            now: now + Duration::seconds(10),
        },
    )
    .await
    .unwrap()
    .reservation;

    let overrun_ev = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(res.reservation_id),
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "brand-new-unpriced-model",
        300,
        200,
        now + Duration::seconds(11),
    );
    ingest_usage_fact_step1(&mut tx, &overrun_ev, now + Duration::seconds(12))
        .await
        .unwrap();
    let s2_over = settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: overrun_ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now: now + Duration::seconds(12),
        },
    )
    .await
    .unwrap();
    assert_eq!(s2_over.fact.settled_status, FactSettledStatus::Settled);
    assert_eq!(s2_over.settled_from_reservation, mc(350));
    assert_eq!(s2_over.settled_from_available, mc(0));
    assert_eq!(s2_over.recorded_deficit, mc(150));

    let w_after = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    assert_eq!(w_after.available_micro_credits, mc(0));
    assert_eq!(w_after.frozen_micro_credits, mc(0));
    assert_eq!(w_after.debt_micro_credits, mc(150));
    assert_eq!(w_after.credit_limit_micro_credits, mc(0));
    assert_eq!(w_after.status, WalletStatus::Frozen);

    let deficits = list_deficit_records(&mut tx, &wallet.tenant_id, true)
        .await
        .unwrap();
    assert_eq!(deficits.len(), 1);
    assert_eq!(deficits[0].source_type, DeficitSourceType::LateUsageOverrun);
    assert_eq!(deficits[0].status, DeficitStatus::Open);
    assert_eq!(deficits[0].remaining_micro_credits, mc(150));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
