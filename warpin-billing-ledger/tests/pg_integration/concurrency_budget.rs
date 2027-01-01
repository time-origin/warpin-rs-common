use chrono::{Duration, Utc};
use futures::future::join_all;
use uuid::Uuid;
use warpin_billing_ledger::reservation::{CreateReservationRequest, create_reservation};
use warpin_billing_ledger::wallet::get_wallet;
use warpin_billing_ledger::{LedgerError, ReservationPurpose, run_retryable_tx};

use super::common::{assert_reconciled, mc, setup_tenant_with_credits, test_pool};

/// T01: 20 concurrent Turn reservations (400 Credits each) against a 6,000 Credits balance.
/// - At most 15 succeed (actually exactly 15 since 15 * 400 = 6,000)
/// - At least 5 fail with `LedgerError::InsufficientTenantCredits` (HTTP 402)
/// - Wallet `available_micro_credits >= 0` and total reserved <= 6,000
/// - Three-way conservation reconciliation passes with 0 discrepancies
#[tokio::test]
async fn t01_concurrent_turn_reservations_never_overspend() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t01-budget", 6_000, now).await;

    let tasks = (0..20).map(|i| {
        let pool = pool.clone();
        let tenant_id = wallet.tenant_id.clone();
        async move {
            let idem = format!("turn-req-{i}");
            let turn_id = Uuid::new_v4();
            run_retryable_tx(&pool, move |tx| {
                let tenant_id = tenant_id.clone();
                let idem = idem.clone();
                Box::pin(async move {
                    create_reservation(
                        tx,
                        CreateReservationRequest {
                            idempotency_key: idem,
                            tenant_id,
                            space_id: "space-1".to_string(),
                            user_id: format!("user-{i}"),
                            app_id: String::new(),
                            session_id: Some(Uuid::new_v4()),
                            turn_id: Some(turn_id),
                            purpose: ReservationPurpose::Execution,
                            requested_micro_credits: mc(400),
                            lease_duration: Duration::minutes(5),
                            actor_id: Some(format!("user-{i}")),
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
    let mut succeeded = 0usize;
    let mut insufficient = 0usize;
    for res in results {
        match res {
            Ok(_) => succeeded += 1,
            Err(err @ LedgerError::InsufficientTenantCredits { .. }) => {
                assert_eq!(err.http_status_code(), 402);
                assert_eq!(err.error_code(), "INSUFFICIENT_TENANT_CREDITS");
                insufficient += 1;
            }
            Err(other) => panic!("unexpected error in T01: {other:?}"),
        }
    }

    assert!(succeeded <= 15, "succeeded={succeeded} must be <= 15");
    assert!(insufficient >= 5, "insufficient={insufficient} must be >= 5");
    assert_eq!(succeeded, 15);
    assert_eq!(insufficient, 5);

    let mut tx = pool.begin().await.unwrap();
    let final_wallet = get_wallet(&mut tx, &wallet.tenant_id).await.unwrap().unwrap();
    tx.commit().await.unwrap();

    assert_eq!(final_wallet.available_micro_credits, mc(0));
    assert_eq!(final_wallet.frozen_micro_credits, mc(6_000));
    assert_eq!(final_wallet.debt_micro_credits, mc(0));

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
