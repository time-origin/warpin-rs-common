use chrono::{Duration, Utc};
use uuid::Uuid;
use warpin_billing_ledger::bucket::expire_overdue_buckets;
use warpin_billing_ledger::order::{AdminGrantRequest, admin_grant};
use warpin_billing_ledger::reservation::{
    CreateReservationRequest, FinalizeReservationRequest, SettleUsageFactRequest,
    create_reservation, finalize_reservation, ingest_usage_fact_step1, settle_usage_fact_step2,
};
use warpin_billing_ledger::wallet::{get_wallet, list_ledger_entries, list_wallet_buckets, ListLedgerEntriesFilter};
use warpin_billing_ledger::{BucketStatus, LedgerEntryType, LedgerError, ReservationPurpose};
use warpin_metering::CurrencyCode;

use super::common::{
    assert_reconciled, insert_unit_token_prices, make_llm_usage_envelope, mc,
    setup_tenant_with_credits, test_pool,
};

/// T05: Expiring bonus bucket reserved BEFORE expiry, then settled & finalized AFTER expiry
/// (before the periodic expiry sweeper runs):
/// 1. New Turn after `expires_at` is rejected in REAL TIME (`InsufficientTenantCredits`)
/// 2. Already-authorized Turn settles its 200 Credits consumption cleanly
/// 3. Finalize posts an `EXPIRE` entry for the unconsumed 300 Credits and NEVER resurrects
///    them into `available_micro_credits`
/// 4. Running `expire_overdue_buckets` sweeps the remaining unreserved 300 Credits to `EXPIRED`
/// 5. Three-way reconciliation passes both before and after the sweep
#[tokio::test]
async fn t05_expiring_bucket_realtime_exclusion_and_non_resurrection_on_finalize() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let t0 = Utc::now();
    let expires_at = t0 + Duration::seconds(10);
    let after_expiry = t0 + Duration::seconds(20);

    let wallet = setup_tenant_with_credits(&pool, "t05-expiry", 0, t0).await;
    insert_unit_token_prices(&pool, &wallet.tenant_id, "openai", "gpt-unit", t0 - Duration::hours(1)).await;

    // Grant 800 Credits expiring at t0 + 10s
    let mut tx = pool.begin().await.unwrap();
    let grant = admin_grant(
        &mut tx,
        AdminGrantRequest {
            tenant_id: wallet.tenant_id.clone(),
            idempotency_key: "grant-exp-800".to_string(),
            amount_micro_credits: mc(800),
            expires_at: Some(expires_at),
            reason: "T05 expiring bonus".to_string(),
            actor_id: "admin".to_string(),
            repay_open_debt: true,
            now: t0,
        },
    )
    .await
    .unwrap();
    let bucket_id = grant.bucket_id.unwrap();

    // At t0 (before expiry): Turn 1 reserves 500 Credits (leaving 300 unreserved in expiring bucket)
    let res1 = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "turn-before-expiry".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "u-1".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(500),
            lease_duration: Duration::minutes(5),
            actor_id: Some("u-1".to_string()),
            now: t0,
        },
    )
    .await
    .unwrap()
    .reservation;
    tx.commit().await.unwrap();

    // At t0 + 20s (bucket expired, expiry sweeper has NOT run yet!):
    // (1) New Turn 2 attempts to reserve 100 Credits -> MUST be rejected in REAL TIME!
    let mut tx = pool.begin().await.unwrap();
    let new_turn_err = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "turn-after-expiry".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "u-2".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(100),
            lease_duration: Duration::minutes(5),
            actor_id: Some("u-2".to_string()),
            now: after_expiry,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(new_turn_err, LedgerError::InsufficientTenantCredits { available, .. } if available == mc(0)),
        "expected InsufficientTenantCredits with 0 live available, got {new_turn_err:?}"
    );
    tx.rollback().await.unwrap();

    // (2) Original Turn 1 settles 200 Credits and finalizes (300 Credits unconsumed)
    let ev = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(res1.reservation_id),
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "gpt-unit",
        150,
        50,
        t0 + Duration::seconds(5),
    );
    let mut tx = pool.begin().await.unwrap();
    ingest_usage_fact_step1(&mut tx, &ev, after_expiry).await.unwrap();
    let settled = settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now: after_expiry,
        },
    )
    .await
    .unwrap();
    assert_eq!(settled.settled_from_reservation, mc(200));

    let fin = finalize_reservation(
        &mut tx,
        FinalizeReservationRequest {
            tenant_id: wallet.tenant_id.clone(),
            reservation_id: res1.reservation_id,
            actor_id: Some("runtime".to_string()),
            now: after_expiry,
        },
    )
    .await
    .unwrap();

    // Released 300 MUST NOT resurrect into available_micro_credits; it MUST expire directly!
    assert_eq!(fin.released_to_available_micro_credits, mc(0));
    assert_eq!(fin.expired_on_finalize_micro_credits, mc(300));
    assert!(fin.release_entry_id.is_none());
    assert!(fin.expire_entry_id.is_some());

    let w_before_sweep = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    // Available stays at 300 (the unreserved unswept part); NEVER grew to 600!
    assert_eq!(w_before_sweep.available_micro_credits, mc(300));
    assert_eq!(w_before_sweep.frozen_micro_credits, mc(0));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;

    // (3) Now periodic expiry sweeper runs and expires the remaining unreserved 300 Credits
    let mut tx = pool.begin().await.unwrap();
    let sweep = expire_overdue_buckets(&mut tx, after_expiry, 100)
        .await
        .unwrap();
    assert!(sweep.expired_bucket_count >= 1);

    let w_after_sweep = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    assert_eq!(w_after_sweep.available_micro_credits, mc(0));
    assert_eq!(w_after_sweep.frozen_micro_credits, mc(0));

    let buckets = list_wallet_buckets(&mut tx, &wallet.tenant_id, true)
        .await
        .unwrap();
    let b = buckets.iter().find(|x| x.bucket_id == bucket_id).unwrap();
    assert_eq!(b.remaining_micro_credits, mc(0));
    assert_eq!(b.reserved_micro_credits, mc(0));
    assert_eq!(b.status, BucketStatus::Expired);

    let expire_entries = list_ledger_entries(
        &mut tx,
        &wallet.tenant_id,
        ListLedgerEntriesFilter {
            entry_type: Some(LedgerEntryType::Expire),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(expire_entries.len(), 2); // 1 from finalize + 1 from sweeper
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
