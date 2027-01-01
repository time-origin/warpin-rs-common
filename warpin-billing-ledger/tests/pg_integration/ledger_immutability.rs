use chrono::Utc;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;
use warpin_billing_ledger::wallet::{ListLedgerEntriesFilter, list_ledger_entries};

use super::common::{assert_reconciled, setup_tenant_with_credits, test_database_url, test_pool};

/// T14: Database-level ledger immutability, least-privilege runtime role `anc_billing_app`,
/// commit-time double-entry balance trigger, and same-transaction posting seal trigger:
/// 1. Least-privilege role `anc_billing_app` has `REVOKE UPDATE, DELETE, TRUNCATE` on ledger tables
///    and is rejected on UPDATE/DELETE.
/// 2. Even superuser is blocked by `trg_billing_ledger_entries_immutable` (`UPDATE`/`DELETE`)
///    and `trg_billing_ledger_postings_immutable` (`UPDATE`/`DELETE`).
/// 3. Committing an entry with `SUM(postings) != 0`, only 1 posting, or 0 postings is rejected
///    by `trg_billing_ledger_postings_balanced` / `trg_billing_ledger_entries_has_balanced_postings`.
/// 4. Appending even a balanced pair (+100, -100) to an already-committed `entry_id` in a later
///    transaction is immediately rejected by `trg_billing_ledger_postings_same_tx` (`BILLING_LEDGER_SEALED`).
#[tokio::test]
async fn t14_least_privilege_role_and_all_four_ledger_triggers_enforce_immutability() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let now = Utc::now();
    let wallet = setup_tenant_with_credits(&pool, "t14-immut", 1_000, now).await;

    // Fetch the committed TOPUP entry_id
    let mut tx = pool.begin().await.unwrap();
    let entries = list_ledger_entries(&mut tx, &wallet.tenant_id, ListLedgerEntriesFilter::default())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(entries.len(), 1);
    let committed_entry_id = entries[0].entry_id;

    // Setup least-privilege runtime role `anc_billing_app` with REVOKE UPDATE, DELETE, TRUNCATE
    sqlx::raw_sql(
        r#"
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anc_billing_app') THEN
                CREATE ROLE anc_billing_app LOGIN PASSWORD 'anc_app_test_pass';
            END IF;
        END $$;
        GRANT USAGE ON SCHEMA public TO anc_billing_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO anc_billing_app;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO anc_billing_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON billing_ledger_entries FROM anc_billing_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON billing_ledger_postings FROM anc_billing_app;
        GRANT SELECT, INSERT ON billing_ledger_entries TO anc_billing_app;
        GRANT SELECT, INSERT ON billing_ledger_postings TO anc_billing_app;
        "#,
    )
    .execute(&pool)
    .await
    .unwrap();

    // Connect as `anc_billing_app`
    let base_url = test_database_url();
    let app_url = base_url.replace("postgres:test@", "anc_billing_app:anc_app_test_pass@");
    let app_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&app_url)
        .await
        .expect("connect as anc_billing_app");

    // 1a. Least-privilege role cannot UPDATE billing_ledger_entries
    let role_upd = sqlx::query(
        "UPDATE billing_ledger_entries SET ref_id = 'hacked' WHERE entry_id = $1",
    )
    .bind(committed_entry_id)
    .execute(&app_pool)
    .await
    .unwrap_err();
    assert!(
        role_upd.to_string().to_lowercase().contains("permission denied"),
        "expected permission denied for anc_billing_app UPDATE, got: {role_upd}"
    );

    // 1b. Least-privilege role cannot DELETE billing_ledger_postings
    let role_del = sqlx::query("DELETE FROM billing_ledger_postings WHERE entry_id = $1")
        .bind(committed_entry_id)
        .execute(&app_pool)
        .await
        .unwrap_err();
    assert!(
        role_del.to_string().to_lowercase().contains("permission denied"),
        "expected permission denied for anc_billing_app DELETE, got: {role_del}"
    );

    // 2a. Even superuser UPDATE on billing_ledger_entries blocked by trg_billing_ledger_entries_immutable
    let sup_upd = sqlx::query(
        "UPDATE billing_ledger_entries SET ref_id = 'tampered' WHERE entry_id = $1",
    )
    .bind(committed_entry_id)
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        sup_upd.to_string().contains("BILLING_LEDGER_IMMUTABLE"),
        "expected BILLING_LEDGER_IMMUTABLE on entry UPDATE, got: {sup_upd}"
    );

    // 2b. Even superuser DELETE on billing_ledger_postings blocked by trg_billing_ledger_postings_immutable
    let sup_del = sqlx::query("DELETE FROM billing_ledger_postings WHERE entry_id = $1")
        .bind(committed_entry_id)
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(
        sup_del.to_string().contains("BILLING_LEDGER_IMMUTABLE"),
        "expected BILLING_LEDGER_IMMUTABLE on posting DELETE, got: {sup_del}"
    );

    // 3a. Unbalanced postings (SUM != 0) rejected at COMMIT by DEFERRABLE CONSTRAINT TRIGGER
    let mut bad_tx = app_pool.begin().await.unwrap();
    let bad_entry_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO billing_ledger_entries (
            entry_id, idempotency_key, request_digest, wallet_id, tenant_id, entry_type,
            delta_available_micro_credits, delta_frozen_micro_credits, delta_debt_micro_credits,
            balance_after_micro_credits, frozen_after_micro_credits, debt_after_micro_credits,
            ref_type, ref_id
        )
        VALUES ($1, $2, 'd', $3, $4, 'ADJUSTMENT', 100, 0, 0, 100, 0, 0, 'TEST', 'unbalanced')
        "#,
    )
    .bind(bad_entry_id)
    .bind(format!("unbalanced-{bad_entry_id}"))
    .bind(wallet.wallet_id)
    .bind(&wallet.tenant_id)
    .execute(&mut *bad_tx)
    .await
    .unwrap();
    sqlx::query(
        r#"
        INSERT INTO billing_ledger_postings (entry_id, wallet_id, tenant_id, account_code, amount_micro_credits)
        VALUES ($1, $2, $3, 'wallet:available', 100),
               ($1, $2, $3, 'system:adjustment', -50)
        "#,
    )
    .bind(bad_entry_id)
    .bind(wallet.wallet_id)
    .bind(&wallet.tenant_id)
    .execute(&mut *bad_tx)
    .await
    .unwrap();
    let commit_err = bad_tx.commit().await.unwrap_err();
    assert!(
        commit_err.to_string().contains("BILLING_LEDGER_UNBALANCED"),
        "expected BILLING_LEDGER_UNBALANCED on SUM!=0 commit, got: {commit_err}"
    );

    // 3b. Entry with 0 postings rejected at COMMIT by trg_billing_ledger_entries_has_balanced_postings
    let mut empty_tx = app_pool.begin().await.unwrap();
    let empty_entry_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO billing_ledger_entries (
            entry_id, idempotency_key, request_digest, wallet_id, tenant_id, entry_type,
            delta_available_micro_credits, delta_frozen_micro_credits, delta_debt_micro_credits,
            balance_after_micro_credits, frozen_after_micro_credits, debt_after_micro_credits,
            ref_type, ref_id
        )
        VALUES ($1, $2, 'd', $3, $4, 'ADJUSTMENT', 0, 0, 0, 0, 0, 0, 'TEST', 'empty')
        "#,
    )
    .bind(empty_entry_id)
    .bind(format!("empty-{empty_entry_id}"))
    .bind(wallet.wallet_id)
    .bind(&wallet.tenant_id)
    .execute(&mut *empty_tx)
    .await
    .unwrap();
    let empty_commit_err = empty_tx.commit().await.unwrap_err();
    assert!(
        empty_commit_err.to_string().contains("BILLING_LEDGER_UNBALANCED"),
        "expected BILLING_LEDGER_UNBALANCED on 0-posting entry commit, got: {empty_commit_err}"
    );

    // 4. Appending a balanced pair to an already-committed entry in a LATER transaction is blocked
    //    immediately by trg_billing_ledger_postings_same_tx (`BILLING_LEDGER_SEALED`)!
    let mut append_tx = app_pool.begin().await.unwrap();
    let append_err = sqlx::query(
        r#"
        INSERT INTO billing_ledger_postings (entry_id, wallet_id, tenant_id, account_code, amount_micro_credits)
        VALUES ($1, $2, $3, 'wallet:available', 100),
               ($1, $2, $3, 'system:adjustment', -100)
        "#,
    )
    .bind(committed_entry_id)
    .bind(wallet.wallet_id)
    .bind(&wallet.tenant_id)
    .execute(&mut *append_tx)
    .await
    .unwrap_err();
    assert!(
        append_err.to_string().contains("BILLING_LEDGER_SEALED"),
        "expected BILLING_LEDGER_SEALED when appending to committed entry, got: {append_err}"
    );
    let _ = append_tx.rollback().await;

    assert_reconciled(&pool, &wallet.tenant_id).await;
}
