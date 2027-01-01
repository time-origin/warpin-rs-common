use chrono::{Duration, Utc};
use uuid::Uuid;
use warpin_billing_ledger::reservation::{
    CreateReservationRequest, ExtendReservationRequest, FinalizeReservationRequest,
    SettleUsageFactRequest, create_reservation, extend_reservation, finalize_reservation,
    get_reservation, ingest_usage_fact_step1, mark_stale_reservations_for_review,
    settle_usage_fact_step2,
};
use warpin_billing_ledger::wallet::get_wallet;
use warpin_billing_ledger::{LedgerError, ReservationPurpose, ReservationStatus};
use warpin_metering::CurrencyCode;

use super::common::{
    assert_reconciled, insert_unit_token_prices, make_llm_usage_envelope, mc,
    setup_tenant_with_credits, test_pool,
};

/// T03: Multi-event partial settlement + duplicate event idempotency + explicit finalize release.
/// - Reserve 1,000 Credits
/// - Settle 3 batches: 200, 150, 100 Credits
/// - After batch 2: status == ACTIVE, released == 0, settled == 350
/// - Duplicate replay of batch 2 does not double-charge
/// - After finalize: released == 550, status == SETTLED, wallet available restored cleanly
#[tokio::test]
async fn t03_multi_event_partial_settlement_and_explicit_finalize() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t03-res", 2_000, now).await;
    insert_unit_token_prices(&pool, &wallet.tenant_id, "openai", "gpt-unit", now - Duration::hours(1)).await;

    let mut tx = pool.begin().await.unwrap();
    let res_out = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "turn-t03".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "u-1".to_string(),
            app_id: String::new(),
            session_id: Some(Uuid::new_v4()),
            turn_id: Some(Uuid::new_v4()),
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(1_000),
            lease_duration: Duration::minutes(10),
            actor_id: Some("u-1".to_string()),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let res_id = res_out.reservation.reservation_id;

    let ev1 = Uuid::new_v4();
    let ev2 = Uuid::new_v4();
    let ev3 = Uuid::new_v4();
    let env1 = make_llm_usage_envelope(
        ev1,
        Some(res_id),
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "gpt-unit",
        120,
        80,
        now + Duration::seconds(1),
    );
    let env2 = make_llm_usage_envelope(
        ev2,
        Some(res_id),
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "gpt-unit",
        100,
        50,
        now + Duration::seconds(2),
    );
    let env3 = make_llm_usage_envelope(
        ev3,
        Some(res_id),
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "gpt-unit",
        60,
        40,
        now + Duration::seconds(3),
    );

    // Settle batch 1 (200) and batch 2 (150)
    for env in [&env1, &env2] {
        let mut tx = pool.begin().await.unwrap();
        let s1 = ingest_usage_fact_step1(&mut tx, env, now + Duration::seconds(4))
            .await
            .unwrap();
        assert!(!s1.deduplicated);
        let s2 = settle_usage_fact_step2(
            &mut tx,
            SettleUsageFactRequest {
                event_id: env.event_id,
                reporting_currency: CurrencyCode::cny(),
                now: now + Duration::seconds(4),
            },
        )
        .await
        .unwrap();
        assert!(!s2.already_settled);
        tx.commit().await.unwrap();
    }

    // Verify ACTIVE, released == 0, settled == 350
    let mut tx = pool.begin().await.unwrap();
    let mid_res = get_reservation(&mut tx, &wallet.tenant_id, res_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mid_res.status, ReservationStatus::Active);
    assert_eq!(mid_res.settled_micro_credits, mc(350));
    assert_eq!(mid_res.released_micro_credits, mc(0));

    // Duplicate replay of event 2 MUST be idempotent and NOT double-charge
    let dup1 = ingest_usage_fact_step1(&mut tx, &env2, now + Duration::seconds(5))
        .await
        .unwrap();
    assert!(dup1.deduplicated);
    let dup2 = settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: ev2,
            reporting_currency: CurrencyCode::cny(),
            now: now + Duration::seconds(5),
        },
    )
    .await
    .unwrap();
    assert!(dup2.already_settled);
    tx.commit().await.unwrap();

    // Settle batch 3 (100) then finalize
    let mut tx = pool.begin().await.unwrap();
    ingest_usage_fact_step1(&mut tx, &env3, now + Duration::seconds(6))
        .await
        .unwrap();
    settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: ev3,
            reporting_currency: CurrencyCode::cny(),
            now: now + Duration::seconds(6),
        },
    )
    .await
    .unwrap();
    let fin = finalize_reservation(
        &mut tx,
        FinalizeReservationRequest {
            tenant_id: wallet.tenant_id.clone(),
            reservation_id: res_id,
            actor_id: Some("runtime".to_string()),
            now: now + Duration::seconds(7),
        },
    )
    .await
    .unwrap();
    assert!(!fin.already_finalized);
    assert_eq!(fin.reservation.status, ReservationStatus::Settled);
    assert_eq!(fin.reservation.settled_micro_credits, mc(450));
    assert_eq!(fin.reservation.released_micro_credits, mc(550));
    assert_eq!(fin.released_to_available_micro_credits, mc(550));
    assert_eq!(fin.expired_on_finalize_micro_credits, mc(0));

    // Second finalize call is idempotent
    let fin2 = finalize_reservation(
        &mut tx,
        FinalizeReservationRequest {
            tenant_id: wallet.tenant_id.clone(),
            reservation_id: res_id,
            actor_id: Some("runtime".to_string()),
            now: now + Duration::seconds(8),
        },
    )
    .await
    .unwrap();
    assert!(fin2.already_finalized);

    let final_wallet = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    assert_eq!(final_wallet.available_micro_credits, mc(1_550));
    assert_eq!(final_wallet.frozen_micro_credits, mc(0));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}

/// T04: Stale reservation lease expiry transitions to `EXPIRED_REVIEW` WITHOUT blindly releasing
/// held funds; old worker attempting to extend is rejected, while late settlement still reconciles.
#[tokio::test]
async fn t04_stale_reservation_moves_to_expired_review_without_blind_release() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t04-stale", 1_000, now).await;
    insert_unit_token_prices(&pool, &wallet.tenant_id, "openai", "gpt-unit", now - Duration::hours(1)).await;

    let mut tx = pool.begin().await.unwrap();
    let res = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "turn-stale".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "u-1".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(600),
            lease_duration: Duration::seconds(10),
            actor_id: Some("u-1".to_string()),
            now,
        },
    )
    .await
    .unwrap()
    .reservation;
    tx.commit().await.unwrap();

    // Advance clock past lease_expires_at and sweep stale reservations
    let after_lease = now + Duration::seconds(30);
    let mut tx = pool.begin().await.unwrap();
    let marked = mark_stale_reservations_for_review(&mut tx, after_lease, 100)
        .await
        .unwrap();
    assert!(marked.iter().any(|r| r.reservation_id == res.reservation_id));

    let stale = get_reservation(&mut tx, &wallet.tenant_id, res.reservation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stale.status, ReservationStatus::ExpiredReview);
    assert_eq!(stale.released_micro_credits, mc(0));

    // Wallet funds MUST still be frozen (NOT blindly released!)
    let w_mid = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    assert_eq!(w_mid.available_micro_credits, mc(400));
    assert_eq!(w_mid.frozen_micro_credits, mc(600));

    // Old worker trying to extend EXPIRED_REVIEW reservation MUST be rejected
    let ext_err = extend_reservation(
        &mut tx,
        ExtendReservationRequest {
            tenant_id: wallet.tenant_id.clone(),
            reservation_id: res.reservation_id,
            idempotency_key: "late-extend".to_string(),
            expected_lease_epoch: Some(1),
            additional_micro_credits: mc(100),
            new_lease_expires_at: after_lease + Duration::minutes(5),
            actor_id: Some("stale-worker".to_string()),
            now: after_lease,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(ext_err, LedgerError::ReservationNotActive { .. }));
    tx.commit().await.unwrap();

    // Late usage fact from the in-flight call settles cleanly against the held EXPIRED_REVIEW funds
    let late_ev = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(res.reservation_id),
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "gpt-unit",
        200,
        50,
        now + Duration::seconds(5),
    );
    let mut tx = pool.begin().await.unwrap();
    ingest_usage_fact_step1(&mut tx, &late_ev, after_lease + Duration::seconds(5))
        .await
        .unwrap();
    let settled = settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: late_ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now: after_lease + Duration::seconds(5),
        },
    )
    .await
    .unwrap();
    assert_eq!(settled.settled_from_reservation, mc(250));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
