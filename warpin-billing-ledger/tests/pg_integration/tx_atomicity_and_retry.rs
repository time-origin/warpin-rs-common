use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::{Duration, Utc};
use futures::future::join_all;
use warpin_billing_ledger::order::{AdminGrantRequest, admin_grant};
use warpin_billing_ledger::reservation::{CreateReservationRequest, create_reservation};
use warpin_billing_ledger::wallet::{ListLedgerEntriesFilter, get_wallet, list_ledger_entries};
use warpin_billing_ledger::{
    LedgerError, ReservationPurpose, TxIsolationLevel, run_retryable_tx,
    run_retryable_tx_with_isolation,
};

use super::common::{assert_reconciled, mc, setup_tenant_with_credits, test_pool};

async fn raise_pg_error(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    sql: &'static str,
) -> Result<(), LedgerError> {
    sqlx::query(sql).execute(&mut **tx).await?;
    Ok(())
}

/// T15:
/// 1. Mid-transaction error rolls back wallet, buckets, reservation, and ledger atomically (zero partial state).
/// 2. `run_retryable_tx` transparently retries PostgreSQL `40001` / `40P01` errors and commits cleanly.
/// 3. Concurrent `SERIALIZABLE` operations succeed via `run_retryable_tx_with_isolation` without double-charging.
#[tokio::test]
async fn t15_mid_tx_rollback_atomicity_and_retryable_tx_wrapper() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t15-tx", 1_000, now).await;

    // 1. Mid-tx failure after reservation MUST roll back everything atomically
    let tid = wallet.tenant_id.clone();
    let err = run_retryable_tx(&pool, move |tx| {
        let tid = tid.clone();
        Box::pin(async move {
            create_reservation(
                tx,
                CreateReservationRequest {
                    idempotency_key: "t15-rollback".to_string(),
                    tenant_id: tid,
                    space_id: "sp-1".to_string(),
                    user_id: "u-1".to_string(),
                    app_id: String::new(),
                    session_id: None,
                    turn_id: None,
                    purpose: ReservationPurpose::Execution,
                    requested_micro_credits: mc(400),
                    lease_duration: Duration::minutes(5),
                    actor_id: Some("u-1".to_string()),
                    now,
                },
            )
            .await?;
            // Inject downstream failure in the same caller-owned transaction!
            Err::<(), LedgerError>(LedgerError::Internal("simulated mid-tx failure".to_string()))
        })
    })
    .await
    .unwrap_err();
    assert!(matches!(err, LedgerError::Internal(_)));

    // Verify zero partial state persisted
    let mut tx = pool.begin().await.unwrap();
    let w_after_rb = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    assert_eq!(w_after_rb.available_micro_credits, mc(1_000));
    assert_eq!(w_after_rb.frozen_micro_credits, mc(0));
    let entries = list_ledger_entries(&mut tx, &wallet.tenant_id, ListLedgerEntriesFilter::default())
        .await
        .unwrap();
    assert_eq!(entries.len(), 1); // Only initial topup
    tx.commit().await.unwrap();

    // 2. Retry wrapper handles real Postgres SQLSTATE 40001 / 40P01 raised inside tx
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_cl = attempts.clone();
    let tid = wallet.tenant_id.clone();
    let granted = run_retryable_tx(&pool, move |tx| {
        let attempts = attempts_cl.clone();
        let tid = tid.clone();
        Box::pin(async move {
            let n = attempts.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // Raise genuine PostgreSQL SQLSTATE 40001 (serialization_failure)
                raise_pg_error(
                    tx,
                    "DO $$ BEGIN RAISE EXCEPTION 'synthetic serialization conflict' USING ERRCODE = '40001'; END $$;",
                )
                .await?;
            } else if n == 1 {
                // Raise genuine PostgreSQL SQLSTATE 40P01 (deadlock_detected)
                raise_pg_error(
                    tx,
                    "DO $$ BEGIN RAISE EXCEPTION 'synthetic deadlock' USING ERRCODE = '40P01'; END $$;",
                )
                .await?;
            }
            admin_grant(
                tx,
                AdminGrantRequest {
                    tenant_id: tid,
                    idempotency_key: "t15-after-retry".to_string(),
                    amount_micro_credits: mc(250),
                    expires_at: None,
                    reason: "retry succeeded".to_string(),
                    actor_id: "admin".to_string(),
                    repay_open_debt: true,
                    now,
                },
            )
            .await
        })
    })
    .await
    .unwrap();

    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert_eq!(granted.wallet.available_micro_credits, mc(1_250));

    // 3. Concurrent SERIALIZABLE reservations succeed via automatic 40001 retry
    let serial_tasks = (0..6).map(|i| {
        let pool = pool.clone();
        let tid = wallet.tenant_id.clone();
        async move {
            let idem = format!("t15-ser-{i}");
            run_retryable_tx_with_isolation(&pool, TxIsolationLevel::Serializable, 8, move |tx| {
                let tid = tid.clone();
                let idem = idem.clone();
                Box::pin(async move {
                    create_reservation(
                        tx,
                        CreateReservationRequest {
                            idempotency_key: idem,
                            tenant_id: tid,
                            space_id: "sp-1".to_string(),
                            user_id: "u-1".to_string(),
                            app_id: String::new(),
                            session_id: None,
                            turn_id: None,
                            purpose: ReservationPurpose::Execution,
                            requested_micro_credits: mc(100),
                            lease_duration: Duration::minutes(5),
                            actor_id: Some("u-1".to_string()),
                            now,
                        },
                    )
                    .await
                })
            })
            .await
        }
    });
    for res in join_all(serial_tasks).await {
        res.expect("serializable reservation should succeed after retries");
    }

    let mut tx = pool.begin().await.unwrap();
    let w_final = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    assert_eq!(w_final.available_micro_credits, mc(650));
    assert_eq!(w_final.frozen_micro_credits, mc(600));
    tx.commit().await.unwrap();

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
