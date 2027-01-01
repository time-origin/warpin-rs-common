use chrono::{Duration, Utc};
use uuid::Uuid;
use warpin_billing_ledger::order::{
    AdminTopupRequest, RecordWebhookEventRequest, UpsertTopupSkuRequest,
    admin_topup_with_optional_sku_bonus, record_webhook_event_idempotent, upsert_topup_sku,
};
use warpin_billing_ledger::pricing_repo::upsert_signup_bonus_config;
use warpin_billing_ledger::reconcile::reconcile_all;
use warpin_billing_ledger::reports_repo::{
    query_cashflow_report, query_credits_fulfillment_report, query_risk_variance_report,
    query_service_contribution_report,
};
use warpin_billing_ledger::reservation::{
    SettleUsageFactRequest, ingest_usage_fact_step1, settle_usage_fact_step2,
};
use warpin_billing_ledger::wallet::{BootstrapWalletRequest, bootstrap_wallet_with_signup_bonus};
use warpin_billing_ledger::{
    BillingRegion, CreditStatus, DisputeStatus, LedgerError, PaymentStatus, RefundStatus,
    ReportTimeRange,
};
use warpin_metering::{CurrencyCode, FiatMicros, MicroCredits};

use super::common::{
    assert_reconciled, insert_unit_token_prices, make_llm_usage_envelope, mc, test_pool,
    unique_tenant,
};

/// Verifies:
/// 1. Regional `SIGNUP_BONUS` idempotent bootstrap (`signup_bonus:{tenant_id}`)
/// 2. SKU-backed `admin_topup_with_optional_sku_bonus` with 4 orthogonal statuses & V1 refund policy snapshot
/// 3. 4-tuple webhook deduplication + payload tamper conflict
/// 4. All 4 separate management reports (`cashflow`, `credits-fulfillment`, `service-contribution`, `risk-variance`)
/// 5. `reconcile_all` passes with 0 failed tenants
#[tokio::test]
async fn signup_bonus_sku_topup_webhook_dedup_and_four_management_reports() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let tenant_id = unique_tenant("reports-e2e");

    // 1. Configure GLOBAL signup bonus (500 Credits, 30 days) and bootstrap twice (idempotent!)
    let mut tx = pool.begin().await.unwrap();
    upsert_signup_bonus_config(
        &mut tx,
        BillingRegion::Global,
        true,
        mc(500),
        Some(30),
        "admin",
        now,
    )
    .await
    .unwrap();

    let boot1 = bootstrap_wallet_with_signup_bonus(
        &mut tx,
        BootstrapWalletRequest {
            tenant_id: tenant_id.clone(),
            billing_region: BillingRegion::Global,
            country_code: "US".to_string(),
            preferred_currency: CurrencyCode::usd(),
            default_timezone: "UTC".to_string(),
            actor_id: Some("signup".to_string()),
            now,
        },
    )
    .await
    .unwrap();
    assert!(boot1.created);
    assert!(boot1.signup_bonus_applied);
    assert_eq!(boot1.wallet.available_micro_credits, mc(500));

    let boot2 = bootstrap_wallet_with_signup_bonus(
        &mut tx,
        BootstrapWalletRequest {
            tenant_id: tenant_id.clone(),
            billing_region: BillingRegion::Global,
            country_code: "US".to_string(),
            preferred_currency: CurrencyCode::usd(),
            default_timezone: "UTC".to_string(),
            actor_id: Some("signup".to_string()),
            now,
        },
    )
    .await
    .unwrap();
    assert!(!boot2.created);
    assert!(!boot2.signup_bonus_applied);
    assert_eq!(boot2.wallet.available_micro_credits, mc(500));

    // Disable GLOBAL signup bonus afterwards so other tests are unaffected
    upsert_signup_bonus_config(
        &mut tx,
        BillingRegion::Global,
        false,
        MicroCredits::ZERO,
        None,
        "admin",
        now,
    )
    .await
    .unwrap();

    // 2. Create SKU with paid + bonus credits and topup
    let sku = upsert_topup_sku(
        &mut tx,
        UpsertTopupSkuRequest {
            sku_code: format!("SKU-{}", Uuid::new_v4().simple()),
            billing_region: BillingRegion::Global,
            name: "Pro Pack".to_string(),
            currency: CurrencyCode::cny(),
            price_fiat_micros: FiatMicros::from_major_units(100).unwrap(),
            tax_inclusive: true,
            base_micro_credits: mc(10_000),
            bonus_micro_credits: mc(2_000),
            bonus_valid_days: Some(60),
            status: "ACTIVE".to_string(),
            sort_order: 1,
            now,
        },
    )
    .await
    .unwrap();

    let topup = admin_topup_with_optional_sku_bonus(
        &mut tx,
        AdminTopupRequest {
            tenant_id: tenant_id.clone(),
            idempotency_key: format!("sku-topup-{tenant_id}"),
            order_no: None,
            sku_id: Some(sku.sku_id),
            channel: "ADMIN_MANUAL".to_string(),
            currency: CurrencyCode::cny(),
            reporting_currency: CurrencyCode::cny(),
            gross_amount_fiat_micros: FiatMicros::ZERO, // derived from SKU
            tax_amount_fiat_micros: FiatMicros::from_major_units(6).unwrap(),
            channel_fee_fiat_micros: FiatMicros::from_major_units(1).unwrap(),
            paid_micro_credits: MicroCredits::ZERO, // derived from SKU
            bonus_micro_credits: MicroCredits::ZERO, // derived from SKU
            bonus_valid_days: None,
            created_by: "admin".to_string(),
            note: "SKU topup test".to_string(),
            now,
        },
    )
    .await
    .unwrap();

    assert_eq!(topup.order.payment_status, PaymentStatus::Paid);
    assert_eq!(topup.order.credit_status, CreditStatus::Credited);
    assert_eq!(topup.order.refund_status, RefundStatus::None);
    assert_eq!(topup.order.dispute_status, DisputeStatus::None);
    assert_eq!(
        topup.order.refund_policy_snapshot,
        serde_json::json!({"mode": "V1_MANUAL_NEGOTIATION_ONLY"})
    );
    assert_eq!(topup.wallet.available_micro_credits, mc(12_500)); // 500 + 10,000 + 2,000

    // 3. 4-tuple webhook deduplication + conflict
    let wh_req = RecordWebhookEventRequest {
        provider: "stripe".to_string(),
        merchant_account: "acct_global".to_string(),
        environment: "test".to_string(),
        event_type: "checkout.session.completed".to_string(),
        provider_event_id: format!("evt_{}", Uuid::new_v4().simple()),
        order_no: Some(topup.order.order_no.clone()),
        provider_trade_no: Some("pi_12345".to_string()),
        raw_payload: serde_json::json!({"id": "evt", "amount": 10000}),
        now,
    };
    let wh1 = record_webhook_event_idempotent(&mut tx, wh_req.clone())
        .await
        .unwrap();
    assert!(!wh1.deduplicated);
    let wh2 = record_webhook_event_idempotent(&mut tx, wh_req.clone())
        .await
        .unwrap();
    assert!(wh2.deduplicated);

    let mut tampered_wh = wh_req;
    tampered_wh.raw_payload = serde_json::json!({"id": "evt", "amount": 99999});
    let wh_conflict = record_webhook_event_idempotent(&mut tx, tampered_wh)
        .await
        .unwrap_err();
    assert!(matches!(wh_conflict, LedgerError::IdempotencyConflict { .. }));
    tx.commit().await.unwrap();

    // 4. Settle one usage fact and query all 4 management reports
    insert_unit_token_prices(&pool, &tenant_id, "deepseek", "deepseek-chat", now - Duration::hours(1)).await;
    let ev = make_llm_usage_envelope(
        Uuid::new_v4(),
        None,
        &tenant_id,
        "sp-1",
        Some("u-1"),
        "deepseek",
        "deepseek-chat",
        100,
        50,
        now,
    );
    let mut tx = pool.begin().await.unwrap();
    ingest_usage_fact_step1(&mut tx, &ev, now).await.unwrap();
    settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now,
        },
    )
    .await
    .unwrap();

    let range = ReportTimeRange {
        from: now - Duration::minutes(5),
        until: now + Duration::minutes(5),
    };
    let cashflow = query_cashflow_report(&mut tx, range).await.unwrap();
    assert!(!cashflow.rows.is_empty());

    let fulfillment = query_credits_fulfillment_report(&mut tx, range).await.unwrap();
    assert!(fulfillment.issued_paid_micro_credits.as_i64() >= mc(10_000).as_i64());
    assert!(fulfillment.issued_signup_bonus_micro_credits.as_i64() >= mc(500).as_i64());
    assert!(fulfillment.consumed_micro_credits.as_i64() >= mc(150).as_i64());

    let contrib = query_service_contribution_report(&mut tx, range)
        .await
        .unwrap();
    assert!(contrib
        .rows
        .iter()
        .any(|r| r.provider == "deepseek" && r.model_key == "deepseek-chat"));

    let risk = query_risk_variance_report(&mut tx, range).await.unwrap();
    assert_eq!(risk.accounting_basis, "RISK_DEFICIT_AND_SUBSIDY_VARIANCE");

    tx.commit().await.unwrap();

    // Run reconcile_all in a snapshot-consistent REPEATABLE READ transaction so concurrent
    // tests cannot cause cross-query read skew.
    let mut rec_tx = pool.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *rec_tx)
        .await
        .unwrap();
    let global_rec = reconcile_all(&mut rec_tx).await.unwrap();
    rec_tx.commit().await.unwrap();
    assert!(global_rec.ok, "reconcile_all failed: {global_rec:#?}");

    assert_reconciled(&pool, &tenant_id).await;
}
