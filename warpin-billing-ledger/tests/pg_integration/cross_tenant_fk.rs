use chrono::{Duration, Utc};
use uuid::Uuid;
use warpin_billing_ledger::reservation::{
    CreateReservationRequest, SettleUsageFactRequest, create_reservation, ingest_usage_fact_step1,
    settle_usage_fact_step2,
};
use warpin_billing_ledger::wallet::list_wallet_buckets;
use warpin_billing_ledger::{LedgerError, ReservationPurpose};
use warpin_metering::CurrencyCode;

use super::common::{
    assert_reconciled, insert_unit_token_prices, make_llm_usage_envelope, mc,
    setup_tenant_with_credits, test_pool,
};

/// T16: Composite foreign keys (`(wallet_id, tenant_id)`, `(bucket_id, wallet_id, tenant_id)`,
/// `(reservation_id, tenant_id)`, `(bucket_id, tenant_id)`) block cross-tenant bucket, wallet,
/// and reservation linkages at the PostgreSQL database layer, and `settle_usage_fact_step2`
/// enforces reservation tenant ownership at the application layer on `charge == 0` as well.
#[tokio::test]
async fn t16_composite_foreign_keys_block_cross_tenant_bucket_and_wallet_postings() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet_a = setup_tenant_with_credits(&pool, "t16-tenant-a", 1_000, now).await;
    let wallet_b = setup_tenant_with_credits(&pool, "t16-tenant-b", 1_000, now).await;

    let mut tx = pool.begin().await.unwrap();
    let buckets_b = list_wallet_buckets(&mut tx, &wallet_b.tenant_id, false)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let bucket_b_id = buckets_b[0].bucket_id;

    // 1. Attempt to insert a posting under Tenant A's entry referencing Tenant B's bucket_id
    let mut tx1 = pool.begin().await.unwrap();
    let entry_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO billing_ledger_entries (
            entry_id, idempotency_key, request_digest, wallet_id, tenant_id, entry_type,
            delta_available_micro_credits, delta_frozen_micro_credits, delta_debt_micro_credits,
            balance_after_micro_credits, frozen_after_micro_credits, debt_after_micro_credits,
            ref_type, ref_id
        )
        VALUES ($1, $2, 'd', $3, $4, 'ADJUSTMENT', 100, 0, 0, 1100, 0, 0, 'TEST', 'cross-bucket')
        "#,
    )
    .bind(entry_id)
    .bind(format!("cross-bucket-{entry_id}"))
    .bind(wallet_a.wallet_id)
    .bind(&wallet_a.tenant_id)
    .execute(&mut *tx1)
    .await
    .unwrap();

    let fk_err = sqlx::query(
        r#"
        INSERT INTO billing_ledger_postings (
            entry_id, wallet_id, tenant_id, account_code, bucket_id, amount_micro_credits
        )
        VALUES ($1, $2, $3, 'wallet:available', $4, 100)
        "#,
    )
    .bind(entry_id)
    .bind(wallet_a.wallet_id)
    .bind(&wallet_a.tenant_id)
    .bind(bucket_b_id) // Tenant B's bucket!
    .execute(&mut *tx1)
    .await
    .unwrap_err();

    assert!(
        matches!(fk_err, sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23503")),
        "expected PostgreSQL FK violation 23503 for cross-tenant bucket_id, got: {fk_err:?}"
    );
    tx1.rollback().await.unwrap();

    // 2. Attempt to insert a ledger entry pairing Tenant A's wallet_id with Tenant B's tenant_id
    let mut tx2 = pool.begin().await.unwrap();
    let entry_id_2 = Uuid::new_v4();
    let wallet_fk_err = sqlx::query(
        r#"
        INSERT INTO billing_ledger_entries (
            entry_id, idempotency_key, request_digest, wallet_id, tenant_id, entry_type,
            delta_available_micro_credits, delta_frozen_micro_credits, delta_debt_micro_credits,
            balance_after_micro_credits, frozen_after_micro_credits, debt_after_micro_credits,
            ref_type, ref_id
        )
        VALUES ($1, $2, 'd', $3, $4, 'ADJUSTMENT', 100, 0, 0, 1100, 0, 0, 'TEST', 'cross-wallet')
        "#,
    )
    .bind(entry_id_2)
    .bind(format!("cross-wallet-{entry_id_2}"))
    .bind(wallet_a.wallet_id) // Tenant A's wallet
    .bind(&wallet_b.tenant_id) // Tenant B's tenant_id!
    .execute(&mut *tx2)
    .await
    .unwrap_err();

    assert!(
        matches!(wallet_fk_err, sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23503")),
        "expected PostgreSQL FK violation 23503 for cross-tenant wallet_id, got: {wallet_fk_err:?}"
    );
    tx2.rollback().await.unwrap();

    // Create legitimate reservations for Tenant A and Tenant B
    let mut tx_res = pool.begin().await.unwrap();
    let res_a = create_reservation(
        &mut tx_res,
        CreateReservationRequest {
            idempotency_key: "t16-res-a".to_string(),
            tenant_id: wallet_a.tenant_id.clone(),
            space_id: "sp-a".to_string(),
            user_id: "u-a".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(200),
            lease_duration: Duration::minutes(10),
            actor_id: Some("u-a".to_string()),
            now,
        },
    )
    .await
    .unwrap()
    .reservation;
    let res_b = create_reservation(
        &mut tx_res,
        CreateReservationRequest {
            idempotency_key: "t16-res-b".to_string(),
            tenant_id: wallet_b.tenant_id.clone(),
            space_id: "sp-b".to_string(),
            user_id: "u-b".to_string(),
            app_id: String::new(),
            session_id: None,
            turn_id: None,
            purpose: ReservationPurpose::Execution,
            requested_micro_credits: mc(200),
            lease_duration: Duration::minutes(10),
            actor_id: Some("u-b".to_string()),
            now,
        },
    )
    .await
    .unwrap()
    .reservation;
    tx_res.commit().await.unwrap();

    // 3. DB rejection of cross-tenant reservation linkage in `billing_usage_facts`
    let mut tx3 = pool.begin().await.unwrap();
    let cross_fact_env = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(res_b.reservation_id), // Tenant B's reservation!
        &wallet_a.tenant_id,        // Tenant A's usage fact!
        "sp-a",
        Some("u-a"),
        "openai",
        "gpt-unit",
        10,
        10,
        now,
    );
    let fact_fk_err = ingest_usage_fact_step1(&mut tx3, &cross_fact_env, now)
        .await
        .unwrap_err();
    assert!(
        matches!(
            fact_fk_err,
            LedgerError::Database(sqlx::Error::Database(ref db))
                if db.code().as_deref() == Some("23503")
        ),
        "expected PostgreSQL FK violation 23503 for cross-tenant billing_usage_facts.reservation_id, got: {fact_fk_err:?}"
    );
    tx3.rollback().await.unwrap();

    // 4a. DB rejection of cross-tenant bucket linkage in `billing_reservation_bucket_allocations`
    // (Tenant A's reservation + Tenant B's bucket under tenant_id = Tenant A)
    let mut tx4a = pool.begin().await.unwrap();
    let alloc_bucket_fk_err = sqlx::query(
        r#"
        INSERT INTO billing_reservation_bucket_allocations (
            reservation_id, bucket_id, tenant_id, allocated_micro_credits,
            settled_micro_credits, released_micro_credits, fefo_order
        )
        VALUES ($1, $2, $3, 100, 0, 0, 99)
        "#,
    )
    .bind(res_a.reservation_id)
    .bind(bucket_b_id) // Tenant B's bucket!
    .bind(&wallet_a.tenant_id)
    .execute(&mut *tx4a)
    .await
    .unwrap_err();
    assert!(
        matches!(alloc_bucket_fk_err, sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23503")),
        "expected PostgreSQL FK violation 23503 for cross-tenant bucket_id in billing_reservation_bucket_allocations, got: {alloc_bucket_fk_err:?}"
    );
    tx4a.rollback().await.unwrap();

    // 4b. DB rejection of cross-tenant reservation linkage in `billing_reservation_bucket_allocations`
    // (Tenant A's reservation + Tenant B's bucket under tenant_id = Tenant B)
    let mut tx4b = pool.begin().await.unwrap();
    let alloc_res_fk_err = sqlx::query(
        r#"
        INSERT INTO billing_reservation_bucket_allocations (
            reservation_id, bucket_id, tenant_id, allocated_micro_credits,
            settled_micro_credits, released_micro_credits, fefo_order
        )
        VALUES ($1, $2, $3, 100, 0, 0, 99)
        "#,
    )
    .bind(res_a.reservation_id) // Tenant A's reservation!
    .bind(bucket_b_id)
    .bind(&wallet_b.tenant_id)
    .execute(&mut *tx4b)
    .await
    .unwrap_err();
    assert!(
        matches!(alloc_res_fk_err, sqlx::Error::Database(ref db) if db.code().as_deref() == Some("23503")),
        "expected PostgreSQL FK violation 23503 for cross-tenant reservation_id in billing_reservation_bucket_allocations, got: {alloc_res_fk_err:?}"
    );
    tx4b.rollback().await.unwrap();

    // 5. App-level defense-in-depth rejection of cross-tenant `charge == 0` settlement in
    // `settle_usage_fact_step2` (e.g. `tenant_billable = false` referencing another tenant's reservation)
    insert_unit_token_prices(
        &pool,
        &wallet_a.tenant_id,
        "openai",
        "gpt-unit",
        now - Duration::hours(1),
    )
    .await;

    let mut zero_cross_env = make_llm_usage_envelope(
        Uuid::new_v4(),
        Some(res_b.reservation_id), // Tenant B's reservation!
        &wallet_a.tenant_id,        // Tenant A's fact!
        "sp-a",
        Some("u-a"),
        "openai",
        "gpt-unit",
        50,
        50,
        now,
    );
    zero_cross_env.tenant_billable = false; // Forces charge == 0 branch!

    let mut tx5 = pool.begin().await.unwrap();
    // Temporarily bypass FK triggers ONLY to plant a pre-FK legacy/corrupted row inside this
    // rolled-back transaction, then immediately restore `origin` before invoking app settlement.
    sqlx::query("SET LOCAL session_replication_role = 'replica'")
        .execute(&mut *tx5)
        .await
        .unwrap();
    ingest_usage_fact_step1(&mut tx5, &zero_cross_env, now)
        .await
        .unwrap();
    sqlx::query("SET LOCAL session_replication_role = 'origin'")
        .execute(&mut *tx5)
        .await
        .unwrap();

    let settle_err = settle_usage_fact_step2(
        &mut tx5,
        SettleUsageFactRequest {
            event_id: zero_cross_env.event_id,
            reporting_currency: CurrencyCode::cny(),
            now,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            settle_err,
            LedgerError::ReservationNotFound { reservation_id }
                if reservation_id == res_b.reservation_id
        ),
        "expected app-level ReservationNotFound for cross-tenant charge==0 settlement, got: {settle_err:?}"
    );

    let linked_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM billing_reservation_settlements WHERE reservation_id = $1 AND event_id = $2",
    )
    .bind(res_b.reservation_id)
    .bind(zero_cross_env.event_id)
    .fetch_one(&mut *tx5)
    .await
    .unwrap();
    assert_eq!(linked_count, 0);
    tx5.rollback().await.unwrap();

    assert_reconciled(&pool, &wallet_a.tenant_id).await;
    assert_reconciled(&pool, &wallet_b.tenant_id).await;
}
