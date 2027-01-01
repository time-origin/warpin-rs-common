use chrono::{Duration, Utc};
use uuid::Uuid;
use warpin_billing_ledger::quota::{
    UpsertQuotaPolicyRequest, list_quota_usage_windows, set_quota_policy_status,
    upsert_quota_policy,
};
use warpin_billing_ledger::reservation::{
    CreateReservationRequest, FinalizeReservationRequest, SettleUsageFactRequest,
    create_reservation, finalize_reservation, ingest_usage_fact_step1, settle_usage_fact_step2,
};
use warpin_billing_ledger::{
    LedgerError, QuotaEnforcementStatus, QuotaPeriodType, QuotaScopeType, QuotaSubjectScopeType,
    ReservationPurpose,
};
use warpin_metering::CurrencyCode;

use super::common::{
    assert_reconciled, insert_unit_token_prices, make_llm_usage_envelope, mc,
    setup_tenant_with_credits, test_pool,
};

/// T06: `DEFAULT_MEMBER` policy provides strictly isolated per-user usage windows (no shared counter).
#[tokio::test]
async fn t06_default_member_quota_is_isolated_per_subject() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t06-quota", 10_000, now).await;

    let mut tx = pool.begin().await.unwrap();
    upsert_quota_policy(
        &mut tx,
        UpsertQuotaPolicyRequest {
            tenant_id: wallet.tenant_id.clone(),
            scope_type: QuotaScopeType::DefaultMember,
            space_id: String::new(),
            subject_id: String::new(),
            period_type: QuotaPeriodType::Monthly,
            timezone: "Asia/Shanghai".to_string(),
            hard_limit_micro_credits: mc(1_000),
            soft_alert_ratio_bps: 7500,
            max_single_turn_micro_credits: None,
            enforcement_status: QuotaEnforcementStatus::Active,
            updated_by: "owner".to_string(),
            now,
        },
    )
    .await
    .unwrap();

    // User A reserves 800 Credits -> succeeds + triggers 75% soft alert!
    let res_a = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t06-a1".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "user-a".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(800),
            lease_duration: Duration::minutes(5),
            actor_id: Some("user-a".to_string()),
            now,
        },
    )
    .await
    .unwrap();
    assert_eq!(res_a.soft_alerts.len(), 1);

    // User B ALSO reserves 800 Credits -> MUST succeed independently!
    let res_b = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t06-b1".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "user-b".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(800),
            lease_duration: Duration::minutes(5),
            actor_id: Some("user-b".to_string()),
            now,
        },
    )
    .await
    .unwrap();
    assert_eq!(res_b.reservation.reserved_micro_credits, mc(800));

    // User A requests 300 more (800 + 300 > 1,000) -> rejected with 402 USER_QUOTA_EXCEEDED
    let err_a = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t06-a2".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "user-a".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(300),
            lease_duration: Duration::minutes(5),
            actor_id: Some("user-a".to_string()),
            now,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_a, LedgerError::UserQuotaExceeded { .. }));
    assert_eq!(err_a.http_status_code(), 402);

    // Verify 2 distinct subject rows in billing_quota_usage_windows keyed by real user IDs
    let windows = list_quota_usage_windows(
        &mut tx,
        &wallet.tenant_id,
        Some(QuotaSubjectScopeType::User),
        None,
    )
    .await
    .unwrap();
    assert_eq!(windows.len(), 2);
    assert!(windows.iter().any(|w| w.subject_id == "user-a" && w.reserved_micro_credits == mc(800)));
    assert!(windows.iter().any(|w| w.subject_id == "user-b" && w.reserved_micro_credits == mc(800)));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}

/// T07: Adding explicit `USER` monthly + daily policies preserves current-period used amount
/// from `DEFAULT_MEMBER`, stacks daily + monthly limits cleanly, and supports block/unblock.
#[tokio::test]
async fn t07_specific_user_policy_preserves_usage_and_stacks_daily_and_monthly() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t07-quota", 10_000, now).await;
    insert_unit_token_prices(&pool, &wallet.tenant_id, "openai", "gpt-unit", now - Duration::hours(1)).await;

    // Start with DEFAULT_MEMBER Monthly = 1,000 Credits
    let mut tx = pool.begin().await.unwrap();
    upsert_quota_policy(
        &mut tx,
        UpsertQuotaPolicyRequest {
            tenant_id: wallet.tenant_id.clone(),
            scope_type: QuotaScopeType::DefaultMember,
            space_id: String::new(),
            subject_id: String::new(),
            period_type: QuotaPeriodType::Monthly,
            timezone: "Asia/Shanghai".to_string(),
            hard_limit_micro_credits: mc(1_000),
            soft_alert_ratio_bps: 8000,
            max_single_turn_micro_credits: None,
            enforcement_status: QuotaEnforcementStatus::Active,
            updated_by: "owner".to_string(),
            now,
        },
    )
    .await
    .unwrap();

    // User A reserves 600, settles 600, finalizes -> used = 600 in Monthly window
    let r1 = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t07-r1".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "user-a".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(600),
            lease_duration: Duration::minutes(5),
            actor_id: Some("user-a".to_string()),
            now,
        },
    )
    .await
    .unwrap()
    .reservation;
    let ev1 = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(r1.reservation_id),
        &wallet.tenant_id,
        "sp-1",
        Some("user-a"),
        "openai",
        "gpt-unit",
        400,
        200,
        now,
    );
    ingest_usage_fact_step1(&mut tx, &ev1, now).await.unwrap();
    settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: ev1.event_id,
            reporting_currency: CurrencyCode::cny(),
            now,
        },
    )
    .await
    .unwrap();
    finalize_reservation(
        &mut tx,
        FinalizeReservationRequest {
            tenant_id: wallet.tenant_id.clone(),
            reservation_id: r1.reservation_id,
            actor_id: Some("runtime".to_string()),
            now,
        },
    )
    .await
    .unwrap();

    // Owner adds explicit USER Monthly = 1,500 AND explicit USER Daily = 500 (with single-turn limit 450)
    let p_month = upsert_quota_policy(
        &mut tx,
        UpsertQuotaPolicyRequest {
            tenant_id: wallet.tenant_id.clone(),
            scope_type: QuotaScopeType::User,
            space_id: String::new(),
            subject_id: "user-a".to_string(),
            period_type: QuotaPeriodType::Monthly,
            timezone: "Asia/Shanghai".to_string(),
            hard_limit_micro_credits: mc(1_500),
            soft_alert_ratio_bps: 8000,
            max_single_turn_micro_credits: None,
            enforcement_status: QuotaEnforcementStatus::Active,
            updated_by: "owner".to_string(),
            now,
        },
    )
    .await
    .unwrap();
    let p_day = upsert_quota_policy(
        &mut tx,
        UpsertQuotaPolicyRequest {
            tenant_id: wallet.tenant_id.clone(),
            scope_type: QuotaScopeType::User,
            space_id: String::new(),
            subject_id: "user-a".to_string(),
            period_type: QuotaPeriodType::Daily,
            timezone: "Asia/Shanghai".to_string(),
            hard_limit_micro_credits: mc(500),
            soft_alert_ratio_bps: 8000,
            max_single_turn_micro_credits: Some(mc(450)),
            enforcement_status: QuotaEnforcementStatus::Active,
            updated_by: "owner".to_string(),
            now,
        },
    )
    .await
    .unwrap();
    assert_eq!(p_month.policy_version, 1);

    // Check single-turn limit enforcement (460 > 450)
    let err_turn = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t07-over-turn".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "user-a".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(460),
            lease_duration: Duration::minutes(5),
            actor_id: Some("user-a".to_string()),
            now,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_turn, LedgerError::SingleTurnLimitExceeded { .. }));

    // Reserve 400 -> fits daily (400 <= 500) AND monthly (600 preserved + 400 = 1,000 <= 1,500)
    let r2 = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t07-r2".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "user-a".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(400),
            lease_duration: Duration::minutes(5),
            actor_id: Some("user-a".to_string()),
            now,
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.quota_allocations.len(), 2); // BOTH Daily & Monthly stacked!

    // Request 150 more -> blocked by DAILY limit (400 + 150 > 500) even though Monthly has 500 left!
    let err_daily = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t07-r3-daily".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "user-a".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(150),
            lease_duration: Duration::minutes(5),
            actor_id: Some("user-a".to_string()),
            now,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_daily,
        LedgerError::UserQuotaExceeded { ref period_type, .. } if period_type == "DAILY"
    ));

    // Verify Monthly window preserved prior 600 used + 400 reserved
    let windows = list_quota_usage_windows(
        &mut tx,
        &wallet.tenant_id,
        Some(QuotaSubjectScopeType::User),
        Some("user-a"),
    )
    .await
    .unwrap();
    let m_win = windows
        .iter()
        .find(|w| w.period_type == QuotaPeriodType::Monthly)
        .unwrap();
    assert_eq!(m_win.used_micro_credits, mc(600));
    assert_eq!(m_win.reserved_micro_credits, mc(400));

    // Block member -> immediate MEMBER_BLOCKED (402), then unblock -> succeeds!
    let blocked = set_quota_policy_status(
        &mut tx,
        &wallet.tenant_id,
        p_day.policy_id,
        QuotaEnforcementStatus::Blocked,
        "owner",
        now,
    )
    .await
    .unwrap();
    assert_eq!(blocked.policy_version, 2);

    let err_blk = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t07-blocked".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "user-a".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(50),
            lease_duration: Duration::minutes(5),
            actor_id: Some("user-a".to_string()),
            now,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_blk, LedgerError::MemberBlocked { .. }));
    assert_eq!(err_blk.http_status_code(), 402);

    set_quota_policy_status(
        &mut tx,
        &wallet.tenant_id,
        p_day.policy_id,
        QuotaEnforcementStatus::Active,
        "owner",
        now,
    )
    .await
    .unwrap();

    // Now 50 fits Daily (400 + 50 <= 500) and Monthly (600 + 450 <= 1,500)
    create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t07-unblocked".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "user-a".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(50),
            lease_duration: Duration::minutes(5),
            actor_id: Some("user-a".to_string()),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
