use chrono::{Duration, TimeZone, Utc};
use uuid::Uuid;
use warpin_billing_ledger::quota::{
    UpsertQuotaPolicyRequest, list_quota_usage_windows, upsert_quota_policy,
};
use warpin_billing_ledger::reservation::{
    CreateReservationRequest, ExtendReservationRequest, FinalizeReservationRequest,
    SettleUsageFactRequest, create_reservation, extend_reservation, finalize_reservation,
    ingest_usage_fact_step1, settle_usage_fact_step2,
};
use warpin_billing_ledger::{
    QuotaEnforcementStatus, QuotaPeriodType, QuotaScopeType, QuotaSubjectScopeType,
    ReservationPurpose,
};
use warpin_metering::CurrencyCode;

use super::common::{
    assert_reconciled, insert_unit_token_prices, make_llm_usage_envelope, mc,
    setup_tenant_with_credits, test_pool,
};

/// T08: `Asia/Shanghai` month-boundary reservation at `2027-01-31 23:59 +08:00`
/// (`2027-01-31T15:59:00Z`), tenant changes policy timezone to `UTC`, and late usage event
/// arrives at `2027-02-01 00:05 +08:00` (`2027-01-31T16:05:00Z`).
/// - Settlement & release MUST attribute strictly to the original window
///   `2026-12-31T16:00:00Z` without touching next month's or UTC's window!
#[tokio::test]
async fn t08_month_boundary_timezone_change_settles_to_original_window() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let jan31_2359_shanghai = Utc.with_ymd_and_hms(2027, 1, 31, 15, 59, 0).unwrap();
    let feb01_0005_shanghai = Utc.with_ymd_and_hms(2027, 1, 31, 16, 5, 0).unwrap();
    let expected_orig_start = Utc.with_ymd_and_hms(2026, 12, 31, 16, 0, 0).unwrap();

    let wallet = setup_tenant_with_credits(&pool, "t08-tz", 5_000, jan31_2359_shanghai).await;
    insert_unit_token_prices(
        &pool,
        &wallet.tenant_id,
        "openai",
        "gpt-unit",
        jan31_2359_shanghai - Duration::days(30),
    )
    .await;

    // Policy in Asia/Shanghai
    let mut tx = pool.begin().await.unwrap();
    upsert_quota_policy(
        &mut tx,
        UpsertQuotaPolicyRequest {
            tenant_id: wallet.tenant_id.clone(),
            scope_type: QuotaScopeType::User,
            space_id: String::new(),
            subject_id: "u-tz".to_string(),
            period_type: QuotaPeriodType::Monthly,
            timezone: "Asia/Shanghai".to_string(),
            hard_limit_micro_credits: mc(1_000),
            soft_alert_ratio_bps: 8000,
            max_single_turn_micro_credits: None,
            enforcement_status: QuotaEnforcementStatus::Active,
            updated_by: "owner".to_string(),
            now: jan31_2359_shanghai,
        },
    )
    .await
    .unwrap();

    let res = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t08-boundary".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "u-tz".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(500),
            lease_duration: Duration::minutes(15),
            actor_id: Some("u-tz".to_string()),
            now: jan31_2359_shanghai,
        },
    )
    .await
    .unwrap();
    assert_eq!(res.quota_allocations[0].window_start_utc, expected_orig_start);

    // Owner changes timezone to UTC after month boundary crossed in Shanghai
    upsert_quota_policy(
        &mut tx,
        UpsertQuotaPolicyRequest {
            tenant_id: wallet.tenant_id.clone(),
            scope_type: QuotaScopeType::User,
            space_id: String::new(),
            subject_id: "u-tz".to_string(),
            period_type: QuotaPeriodType::Monthly,
            timezone: "UTC".to_string(),
            hard_limit_micro_credits: mc(1_000),
            soft_alert_ratio_bps: 8000,
            max_single_turn_micro_credits: None,
            enforcement_status: QuotaEnforcementStatus::Active,
            updated_by: "owner".to_string(),
            now: feb01_0005_shanghai,
        },
    )
    .await
    .unwrap();

    // Late usage fact (300 Credits) arrives at 00:05 +08:00 and settles + finalizes
    let ev = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(res.reservation.reservation_id),
        &wallet.tenant_id,
        "sp-1",
        Some("u-tz"),
        "openai",
        "gpt-unit",
        200,
        100,
        jan31_2359_shanghai + Duration::seconds(30),
    );
    ingest_usage_fact_step1(&mut tx, &ev, feb01_0005_shanghai)
        .await
        .unwrap();
    settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now: feb01_0005_shanghai,
        },
    )
    .await
    .unwrap();
    finalize_reservation(
        &mut tx,
        FinalizeReservationRequest {
            tenant_id: wallet.tenant_id.clone(),
            reservation_id: res.reservation.reservation_id,
            actor_id: Some("runtime".to_string()),
            now: feb01_0005_shanghai,
        },
    )
    .await
    .unwrap();

    let windows = list_quota_usage_windows(
        &mut tx,
        &wallet.tenant_id,
        Some(QuotaSubjectScopeType::User),
        Some("u-tz"),
    )
    .await
    .unwrap();
    // ONLY the original Asia/Shanghai window exists, with used=300 and reserved=0!
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].window_start_utc, expected_orig_start);
    assert_eq!(windows[0].timezone_snapshot, "Asia/Shanghai");
    assert_eq!(windows[0].used_micro_credits, mc(300));
    assert_eq!(windows[0].reserved_micro_credits, mc(0));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}

/// T08b (Finding #1): Extending a reservation across BOTH a daily/monthly period boundary AND a
/// policy timezone change (plus a newly added policy) must anchor existing allocations to the
/// original `window_start_utc` and newly added policies to `reservation.created_at`.
/// Also verifies defensive grouping in `settle_reservation_quotas` prevents double-counting or
/// `reserved` corruption even if multi-window rows exist for one `(scope, space, subject, period)`.
#[tokio::test]
async fn t08b_extend_reservation_across_period_and_timezone_boundary_single_counts() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let jan31_2359_shanghai = Utc.with_ymd_and_hms(2027, 1, 31, 15, 59, 0).unwrap();
    let feb01_0005_shanghai = Utc.with_ymd_and_hms(2027, 1, 31, 16, 5, 0).unwrap();
    let expected_jan_month_start = Utc.with_ymd_and_hms(2026, 12, 31, 16, 0, 0).unwrap();
    let expected_jan31_day_start = Utc.with_ymd_and_hms(2027, 1, 30, 16, 0, 0).unwrap();
    let feb_month_start = Utc.with_ymd_and_hms(2027, 1, 31, 16, 0, 0).unwrap();
    let mar_month_start = Utc.with_ymd_and_hms(2027, 2, 28, 16, 0, 0).unwrap();

    let wallet = setup_tenant_with_credits(&pool, "t08b-ext", 10_000, jan31_2359_shanghai).await;
    insert_unit_token_prices(
        &pool,
        &wallet.tenant_id,
        "openai",
        "gpt-unit",
        jan31_2359_shanghai - Duration::days(30),
    )
    .await;

    // 1. Configure USER Monthly and USER Daily policies in Asia/Shanghai
    let mut tx = pool.begin().await.unwrap();
    for period in [QuotaPeriodType::Monthly, QuotaPeriodType::Daily] {
        upsert_quota_policy(
            &mut tx,
            UpsertQuotaPolicyRequest {
                tenant_id: wallet.tenant_id.clone(),
                scope_type: QuotaScopeType::User,
                space_id: String::new(),
                subject_id: "u-ext".to_string(),
                period_type: period,
                timezone: "Asia/Shanghai".to_string(),
                hard_limit_micro_credits: mc(1_000),
                soft_alert_ratio_bps: 8000,
                max_single_turn_micro_credits: None,
                enforcement_status: QuotaEnforcementStatus::Active,
                updated_by: "owner".to_string(),
                now: jan31_2359_shanghai,
            },
        )
        .await
        .unwrap();
    }

    // Reserve 400 Credits at 2027-01-31 23:59 +08:00 (before midnight + month-end)
    let created = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t08b-res-1".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-ext".to_string(),
            user_id: "u-ext".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(400),
            lease_duration: Duration::minutes(15),
            actor_id: Some("u-ext".to_string()),
            now: jan31_2359_shanghai,
        },
    )
    .await
    .unwrap();
    assert_eq!(created.quota_allocations.len(), 2);

    // Cross midnight + month-end: change USER Monthly timezone to UTC AND add a brand-new SPACE Monthly policy
    upsert_quota_policy(
        &mut tx,
        UpsertQuotaPolicyRequest {
            tenant_id: wallet.tenant_id.clone(),
            scope_type: QuotaScopeType::User,
            space_id: String::new(),
            subject_id: "u-ext".to_string(),
            period_type: QuotaPeriodType::Monthly,
            timezone: "UTC".to_string(),
            hard_limit_micro_credits: mc(1_000),
            soft_alert_ratio_bps: 8000,
            max_single_turn_micro_credits: None,
            enforcement_status: QuotaEnforcementStatus::Active,
            updated_by: "owner".to_string(),
            now: feb01_0005_shanghai,
        },
    )
    .await
    .unwrap();
    upsert_quota_policy(
        &mut tx,
        UpsertQuotaPolicyRequest {
            tenant_id: wallet.tenant_id.clone(),
            scope_type: QuotaScopeType::Space,
            space_id: "sp-ext".to_string(),
            subject_id: String::new(),
            period_type: QuotaPeriodType::Monthly,
            timezone: "Asia/Shanghai".to_string(),
            hard_limit_micro_credits: mc(2_000),
            soft_alert_ratio_bps: 8000,
            max_single_turn_micro_credits: None,
            enforcement_status: QuotaEnforcementStatus::Active,
            updated_by: "owner".to_string(),
            now: feb01_0005_shanghai,
        },
    )
    .await
    .unwrap();

    // Extend reservation by +300 Credits (total 700) AFTER boundary + timezone change
    let extended = extend_reservation(
        &mut tx,
        ExtendReservationRequest {
            tenant_id: wallet.tenant_id.clone(),
            reservation_id: created.reservation.reservation_id,
            idempotency_key: "t08b-ext-1".to_string(),
            expected_lease_epoch: Some(1),
            additional_micro_credits: mc(300),
            new_lease_expires_at: feb01_0005_shanghai + Duration::minutes(15),
            actor_id: Some("runtime".to_string()),
            now: feb01_0005_shanghai,
        },
    )
    .await
    .unwrap();

    // Still exactly 3 allocations total (1 USER Monthly, 1 USER Daily, 1 newly added SPACE Monthly),
    // ALL anchored to the original January / Jan-31 Shanghai windows!
    assert_eq!(extended.quota_allocations.len(), 3);
    let user_monthly_alloc = extended
        .quota_allocations
        .iter()
        .find(|a| {
            a.subject_scope_type == QuotaSubjectScopeType::User
                && a.period_type == QuotaPeriodType::Monthly
        })
        .unwrap();
    assert_eq!(user_monthly_alloc.window_start_utc, expected_jan_month_start);
    assert_eq!(user_monthly_alloc.allocated_micro_credits, mc(700));

    let user_daily_alloc = extended
        .quota_allocations
        .iter()
        .find(|a| {
            a.subject_scope_type == QuotaSubjectScopeType::User
                && a.period_type == QuotaPeriodType::Daily
        })
        .unwrap();
    assert_eq!(user_daily_alloc.window_start_utc, expected_jan31_day_start);
    assert_eq!(user_daily_alloc.allocated_micro_credits, mc(700));

    let space_monthly_alloc = extended
        .quota_allocations
        .iter()
        .find(|a| {
            a.subject_scope_type == QuotaSubjectScopeType::Space
                && a.period_type == QuotaPeriodType::Monthly
        })
        .unwrap();
    assert_eq!(space_monthly_alloc.window_start_utc, expected_jan_month_start);
    assert_eq!(space_monthly_alloc.allocated_micro_credits, mc(300));

    // Settle two usage facts: 500 + 250 = 750 Credits (700 from reservation + 50 overrun), then finalize
    let ev1 = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(created.reservation.reservation_id),
        &wallet.tenant_id,
        "sp-ext",
        Some("u-ext"),
        "openai",
        "gpt-unit",
        300,
        200,
        feb01_0005_shanghai,
    );
    let ev2 = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(created.reservation.reservation_id),
        &wallet.tenant_id,
        "sp-ext",
        Some("u-ext"),
        "openai",
        "gpt-unit",
        150,
        100,
        feb01_0005_shanghai + Duration::seconds(10),
    );
    for ev in [&ev1, &ev2] {
        ingest_usage_fact_step1(&mut tx, ev, feb01_0005_shanghai + Duration::seconds(15))
            .await
            .unwrap();
        settle_usage_fact_step2(
            &mut tx,
            SettleUsageFactRequest {
                event_id: ev.event_id,
                reporting_currency: CurrencyCode::cny(),
                now: feb01_0005_shanghai + Duration::seconds(15),
            },
        )
        .await
        .unwrap();
    }
    finalize_reservation(
        &mut tx,
        FinalizeReservationRequest {
            tenant_id: wallet.tenant_id.clone(),
            reservation_id: created.reservation.reservation_id,
            actor_id: Some("runtime".to_string()),
            now: feb01_0005_shanghai + Duration::seconds(20),
        },
    )
    .await
    .unwrap();

    // Verify exact single-counting (750) and zero `reserved` corruption across all 3 windows!
    let user_windows = list_quota_usage_windows(
        &mut tx,
        &wallet.tenant_id,
        Some(QuotaSubjectScopeType::User),
        Some("u-ext"),
    )
    .await
    .unwrap();
    assert_eq!(user_windows.len(), 2, "must not create Feb or UTC windows");
    for w in &user_windows {
        assert_eq!(w.timezone_snapshot, "Asia/Shanghai");
        assert_eq!(w.used_micro_credits, mc(750));
        assert_eq!(w.reserved_micro_credits, mc(0));
    }

    let space_windows = list_quota_usage_windows(
        &mut tx,
        &wallet.tenant_id,
        Some(QuotaSubjectScopeType::Space),
        None,
    )
    .await
    .unwrap();
    assert_eq!(space_windows.len(), 1);
    assert_eq!(space_windows[0].window_start_utc, expected_jan_month_start);
    assert_eq!(space_windows[0].used_micro_credits, mc(750));
    assert_eq!(space_windows[0].reserved_micro_credits, mc(0));

    // 2. Defensive grouping check: simulate a legacy reservation with TWO quota allocation rows
    // for the SAME `(User, Monthly)` across Jan (400) + Feb (300) windows, then settle 600 + 150
    // (total 750 = 700 from reservation + 50 overrun) and verify single-counting + zero reserved!
    upsert_quota_policy(
        &mut tx,
        UpsertQuotaPolicyRequest {
            tenant_id: wallet.tenant_id.clone(),
            scope_type: QuotaScopeType::User,
            space_id: String::new(),
            subject_id: "u-def".to_string(),
            period_type: QuotaPeriodType::Monthly,
            timezone: "Asia/Shanghai".to_string(),
            hard_limit_micro_credits: mc(2_000),
            soft_alert_ratio_bps: 8000,
            max_single_turn_micro_credits: None,
            enforcement_status: QuotaEnforcementStatus::Active,
            updated_by: "owner".to_string(),
            now: jan31_2359_shanghai,
        },
    )
    .await
    .unwrap();

    let res_def = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "t08b-def-res".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-def".to_string(),
            user_id: "u-def".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(700),
            lease_duration: Duration::minutes(15),
            actor_id: Some("u-def".to_string()),
            now: jan31_2359_shanghai,
        },
    )
    .await
    .unwrap()
    .reservation;

    // Split the 700-Credit quota allocation across Jan (400) + Feb (300) windows for u-def
    sqlx::query(
        r#"
        UPDATE billing_quota_usage_windows
           SET reserved_micro_credits = $2
         WHERE tenant_id = $1
           AND subject_scope_type = 'USER'
           AND space_id = ''
           AND subject_id = 'u-def'
           AND period_type = 'MONTHLY'
           AND window_start_utc = $3
        "#,
    )
    .bind(&wallet.tenant_id)
    .bind(mc(400).as_i64())
    .bind(expected_jan_month_start)
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO billing_quota_usage_windows (
            tenant_id, subject_scope_type, space_id, subject_id, period_type,
            window_start_utc, window_end_utc, timezone_snapshot,
            used_micro_credits, reserved_micro_credits, updated_at
        )
        VALUES ($1, 'USER', '', 'u-def', 'MONTHLY', $2, $3, 'Asia/Shanghai', 0, $4, $5)
        "#,
    )
    .bind(&wallet.tenant_id)
    .bind(feb_month_start)
    .bind(mar_month_start)
    .bind(mc(300).as_i64())
    .bind(feb01_0005_shanghai)
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        r#"
        UPDATE billing_reservation_quota_allocations
           SET allocated_micro_credits = $2
         WHERE reservation_id = $1
           AND subject_scope_type = 'USER'
           AND space_id = ''
           AND subject_id = 'u-def'
           AND period_type = 'MONTHLY'
           AND window_start_utc = $3
        "#,
    )
    .bind(res_def.reservation_id)
    .bind(mc(400).as_i64())
    .bind(expected_jan_month_start)
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO billing_reservation_quota_allocations (
            reservation_id, tenant_id, subject_scope_type, space_id, subject_id,
            period_type, window_start_utc, allocated_micro_credits,
            settled_micro_credits, released_micro_credits
        )
        VALUES ($1, $2, 'USER', '', 'u-def', 'MONTHLY', $3, $4, 0, 0)
        "#,
    )
    .bind(res_def.reservation_id)
    .bind(&wallet.tenant_id)
    .bind(feb_month_start)
    .bind(mc(300).as_i64())
    .execute(&mut *tx)
    .await
    .unwrap();

    let def_ev1 = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(res_def.reservation_id),
        &wallet.tenant_id,
        "sp-def",
        Some("u-def"),
        "openai",
        "gpt-unit",
        400,
        200,
        feb01_0005_shanghai,
    );
    let def_ev2 = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(res_def.reservation_id),
        &wallet.tenant_id,
        "sp-def",
        Some("u-def"),
        "openai",
        "gpt-unit",
        100,
        50,
        feb01_0005_shanghai + Duration::seconds(5),
    );
    for ev in [&def_ev1, &def_ev2] {
        ingest_usage_fact_step1(&mut tx, ev, feb01_0005_shanghai + Duration::seconds(10))
            .await
            .unwrap();
        settle_usage_fact_step2(
            &mut tx,
            SettleUsageFactRequest {
                event_id: ev.event_id,
                reporting_currency: CurrencyCode::cny(),
                now: feb01_0005_shanghai + Duration::seconds(10),
            },
        )
        .await
        .unwrap();
    }
    finalize_reservation(
        &mut tx,
        FinalizeReservationRequest {
            tenant_id: wallet.tenant_id.clone(),
            reservation_id: res_def.reservation_id,
            actor_id: Some("runtime".to_string()),
            now: feb01_0005_shanghai + Duration::seconds(15),
        },
    )
    .await
    .unwrap();

    let def_windows = list_quota_usage_windows(
        &mut tx,
        &wallet.tenant_id,
        Some(QuotaSubjectScopeType::User),
        Some("u-def"),
    )
    .await
    .unwrap();
    assert_eq!(def_windows.len(), 2);
    // Window 1 (Jan): 400 from reservation + 50 overrun = 450; reserved = 0
    assert_eq!(def_windows[0].window_start_utc, expected_jan_month_start);
    assert_eq!(def_windows[0].used_micro_credits, mc(450));
    assert_eq!(def_windows[0].reserved_micro_credits, mc(0));
    // Window 2 (Feb): 300 from reservation; reserved = 0
    assert_eq!(def_windows[1].window_start_utc, feb_month_start);
    assert_eq!(def_windows[1].used_micro_credits, mc(300));
    assert_eq!(def_windows[1].reserved_micro_credits, mc(0));
    // Sum across both windows == 750 (exact single-counting, NOT 1,500!)
    assert_eq!(
        def_windows[0].used_micro_credits.as_i64() + def_windows[1].used_micro_credits.as_i64(),
        mc(750).as_i64()
    );
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
