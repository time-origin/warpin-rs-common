use chrono::{Duration, Utc};
use uuid::Uuid;
use warpin_billing_ledger::deficit::{
    RecordDeficitRequest, list_deficit_records, record_deficit_and_freeze,
};
use warpin_billing_ledger::order::{AdminTopupRequest, admin_topup_with_optional_sku_bonus};
use warpin_billing_ledger::reservation::{
    CreateReservationRequest, SettleUsageFactRequest, create_reservation, ingest_usage_fact_step1,
    settle_usage_fact_step2,
};
use warpin_billing_ledger::wallet::{ListLedgerEntriesFilter, get_wallet, list_ledger_entries};
use warpin_billing_ledger::{
    DeficitSourceType, DeficitStatus, LedgerEntryType, LedgerError, ReservationPurpose,
    WalletStatus,
};
use warpin_metering::{CurrencyCode, FiatMicros, MicroCredits};

use super::common::{
    assert_reconciled, insert_unit_token_prices, make_llm_usage_envelope, mc,
    setup_tenant_with_credits, test_pool,
};

/// T17: Deficit clawback & automatic debt repayment on subsequent topup:
/// 1. Initial topup 1,000 Credits, fully consumed to `available = 0` (`credit_limit = 0`).
/// 2. Clawback 1,000 Credits -> records `debt_micro_credits = 1,000`, `billing_deficit_records (OPEN)`,
///    freezes wallet (`status = FROZEN`), NEVER alters `credit_limit_micro_credits` (stays 0).
/// 3. New reservation rejected with 402 `WALLET_FROZEN`.
/// 4. Subsequent topup of 1,500 Credits automatically repays 1,000 debt via `DEBT_REPAY` ledger entry,
///    marks deficit `RECOVERED`, leaves 500 available, and unfreezes wallet to `ACTIVE`.
#[tokio::test]
async fn t17_deficit_clawback_freezes_wallet_and_subsequent_topup_repays_debt_first() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t17-debt", 1_000, now).await;
    insert_unit_token_prices(&pool, &wallet.tenant_id, "openai", "gpt-unit", now - Duration::hours(1)).await;

    // Consume all 1,000 Credits -> available = 0
    let ev = make_llm_usage_envelope(
        Uuid::new_v4(),
        None,
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "gpt-unit",
        600,
        400,
        now + Duration::seconds(1),
    );
    let mut tx = pool.begin().await.unwrap();
    ingest_usage_fact_step1(&mut tx, &ev, now + Duration::seconds(2))
        .await
        .unwrap();
    settle_usage_fact_step2(
        &mut tx,
        SettleUsageFactRequest {
            event_id: ev.event_id,
            reporting_currency: CurrencyCode::cny(),
            now: now + Duration::seconds(2),
        },
    )
    .await
    .unwrap();

    // Clawback 1,000 Credits with 0 available balance
    let claw = record_deficit_and_freeze(
        &mut tx,
        RecordDeficitRequest {
            tenant_id: wallet.tenant_id.clone(),
            idempotency_key: "chargeback-ord-1".to_string(),
            entry_type: LedgerEntryType::Clawback,
            source_type: DeficitSourceType::ChargebackClawback,
            source_ref: "ORD-CB-1".to_string(),
            amount_micro_credits: mc(1_000),
            actor_id: Some("payment-webhook".to_string()),
            metadata: serde_json::json!({ "reason": "chargeback_lost" }),
            now: now + Duration::seconds(5),
        },
    )
    .await
    .unwrap();

    assert_eq!(claw.drained_available_micro_credits, mc(0));
    assert_eq!(claw.recorded_debt_micro_credits, mc(1_000));
    assert_eq!(claw.wallet.available_micro_credits, mc(0));
    assert_eq!(claw.wallet.debt_micro_credits, mc(1_000));
    assert_eq!(claw.wallet.credit_limit_micro_credits, mc(0)); // NEVER touched!
    assert_eq!(claw.wallet.status, WalletStatus::Frozen);
    assert!(claw.deficit_record.is_some());

    // While frozen, new Turn reservation MUST be blocked with 402 WALLET_FROZEN
    let frozen_err = create_reservation(
        &mut tx,
        CreateReservationRequest {
            idempotency_key: "blocked-while-frozen".to_string(),
            tenant_id: wallet.tenant_id.clone(),
            space_id: "sp-1".to_string(),
            user_id: "u-1".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(10),
            lease_duration: Duration::minutes(5),
            actor_id: Some("u-1".to_string()),
            now: now + Duration::seconds(6),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(frozen_err, LedgerError::WalletFrozen { .. }));
    assert_eq!(frozen_err.http_status_code(), 402);
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;

    // Subsequent topup of 1,500 Credits -> automatically repays 1,000 debt via DEBT_REPAY,
    // leaves 500 available, recovers deficit, and unfreezes wallet!
    let mut tx = pool.begin().await.unwrap();
    let topup = admin_topup_with_optional_sku_bonus(
        &mut tx,
        AdminTopupRequest {
            tenant_id: wallet.tenant_id.clone(),
            idempotency_key: "topup-repay-1500".to_string(),
            order_no: None,
            sku_id: None,
            channel: "ADMIN_MANUAL".to_string(),
            currency: CurrencyCode::cny(),
            reporting_currency: CurrencyCode::cny(),
            gross_amount_fiat_micros: FiatMicros::from_major_units(150).unwrap(),
            tax_amount_fiat_micros: FiatMicros::ZERO,
            channel_fee_fiat_micros: FiatMicros::ZERO,
            paid_micro_credits: mc(1_500),
            bonus_micro_credits: MicroCredits::ZERO,
            bonus_valid_days: None,
            created_by: "admin".to_string(),
            note: "debt repayment topup".to_string(),
            now: now + Duration::seconds(10),
        },
    )
    .await
    .unwrap();

    assert_eq!(topup.debt_repaid_micro_credits, mc(1_000));
    assert!(topup.wallet_unfrozen);
    assert_eq!(topup.wallet.available_micro_credits, mc(500));
    assert_eq!(topup.wallet.debt_micro_credits, mc(0));
    assert_eq!(topup.wallet.credit_limit_micro_credits, mc(0));
    assert_eq!(topup.wallet.status, WalletStatus::Active);

    let deficits = list_deficit_records(&mut tx, &wallet.tenant_id, false)
        .await
        .unwrap();
    assert_eq!(deficits.len(), 1);
    assert_eq!(deficits[0].status, DeficitStatus::Recovered);
    assert_eq!(deficits[0].remaining_micro_credits, mc(0));

    let repay_entries = list_ledger_entries(
        &mut tx,
        &wallet.tenant_id,
        ListLedgerEntriesFilter {
            entry_type: Some(LedgerEntryType::DebtRepay),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(repay_entries.len(), 1);

    let w_final = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    assert_eq!(w_final.available_micro_credits, mc(500));
    assert_eq!(w_final.debt_micro_credits, mc(0));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
