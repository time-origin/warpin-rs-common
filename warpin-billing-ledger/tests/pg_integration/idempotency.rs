use chrono::{Duration, Utc};
use futures::future::join_all;
use uuid::Uuid;
use warpin_billing_ledger::reservation::{
    SettleUsageFactRequest, ingest_usage_fact_step1, settle_usage_fact_step2,
};
use warpin_billing_ledger::wallet::{ListLedgerEntriesFilter, get_wallet, list_ledger_entries};
use warpin_billing_ledger::{LedgerEntryType, LedgerError, run_retryable_tx};
use warpin_metering::CurrencyCode;

use super::common::{
    assert_reconciled, insert_unit_token_prices, make_llm_usage_envelope, mc,
    setup_tenant_with_credits, test_pool,
};

/// T11: 100 concurrent identical `event_id` replays result in EXACTLY 1 charge & 1 ledger entry;
/// replaying the same `event_id` with a modified `raw_usage` payload returns `409 IDEMPOTENCY_CONFLICT`.
#[tokio::test]
async fn t11_100_concurrent_event_replays_charge_once_and_reject_tampered_payload() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t11-idem", 5_000, now).await;
    insert_unit_token_prices(&pool, &wallet.tenant_id, "openai", "gpt-unit", now - Duration::hours(1)).await;

    let shared_event_id = Uuid::new_v4();
    let envelope = make_llm_usage_envelope(
        shared_event_id,
        None,
        &wallet.tenant_id,
        "sp-1",
        Some("u-1"),
        "openai",
        "gpt-unit",
        120,
        80,
        now,
    );

    let tasks = (0..100).map(|_| {
        let pool = pool.clone();
        let env = envelope.clone();
        async move {
            run_retryable_tx(&pool, move |tx| {
                let env = env.clone();
                Box::pin(async move {
                    ingest_usage_fact_step1(tx, &env, now).await?;
                    settle_usage_fact_step2(
                        tx,
                        SettleUsageFactRequest {
                            event_id: env.event_id,
                            reporting_currency: CurrencyCode::cny(),
                            now,
                        },
                    )
                    .await
                })
            })
            .await
        }
    });

    let results = join_all(tasks).await;
    let mut newly_settled = 0usize;
    let mut already_settled = 0usize;
    for res in results {
        let out = res.expect("all 100 identical replays must succeed cleanly");
        if out.already_settled {
            already_settled += 1;
        } else {
            newly_settled += 1;
        }
    }
    assert_eq!(newly_settled, 1, "exactly 1 worker should perform initial settlement");
    assert_eq!(already_settled, 99, "remaining 99 replays should observe already_settled=true");

    // Verify wallet charged exactly once (200 Credits) and exactly 1 SETTLE ledger entry
    let mut tx = pool.begin().await.unwrap();
    let w = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    assert_eq!(w.available_micro_credits, mc(4_800));

    let settle_entries = list_ledger_entries(
        &mut tx,
        &wallet.tenant_id,
        ListLedgerEntriesFilter {
            entry_type: Some(LedgerEntryType::Settle),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(settle_entries.len(), 1);

    // Same event_id with tampered token count MUST return 409 IDEMPOTENCY_CONFLICT!
    let mut tampered = envelope.clone();
    tampered.raw_usage = serde_json::json!({
        "prompt_tokens": 999,
        "completion_tokens": 80,
        "total_tokens": 1079
    });
    let conflict_err = ingest_usage_fact_step1(&mut tx, &tampered, now)
        .await
        .unwrap_err();
    assert!(matches!(conflict_err, LedgerError::IdempotencyConflict { .. }));
    assert_eq!(conflict_err.http_status_code(), 409);
    assert_eq!(conflict_err.error_code(), "IDEMPOTENCY_CONFLICT");
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
