//! Three-way financial conservation verifier (`reconcile_tenant` & `reconcile_all`).
//!
//! Verifies all conservation invariants for a tenant wallet:
//! - **(a) Double-entry integrity**: every ledger entry has `>= 2` postings AND `SUM(amount_micro_credits) == 0`.
//! - **(b) Wallet == Ledger postings**:
//!   - `wallet.available_micro_credits == SUM(postings WHERE account_code = 'wallet:available')`
//!   - `wallet.frozen_micro_credits == SUM(postings WHERE account_code = 'wallet:frozen')`
//!   - `wallet.debt_micro_credits == -SUM(postings WHERE account_code = 'wallet:debt')`
//! - **(c) Wallet == Credit buckets**:
//!   - `wallet.available_micro_credits + wallet.frozen_micro_credits == SUM(buckets.remaining_micro_credits)`
//!   - `wallet.frozen_micro_credits == SUM(buckets.reserved_micro_credits)`
//! - **(d) Reservations & Open Deficits**:
//!   - `wallet.frozen_micro_credits == SUM(reserved - settled - released)` across `ACTIVE | FINALIZING | EXPIRED_REVIEW` reservations
//!   - Every reservation's `(reserved, settled, released)` equals `SUM(bucket_allocations.(allocated, settled, released))`
//!   - Every reservation's `settled_micro_credits == SUM(billing_reservation_settlements.settled_micro_credits)`
//!   - `wallet.debt_micro_credits == SUM(billing_deficit_records.remaining_micro_credits WHERE status = 'OPEN')`

use serde::{Deserialize, Serialize};
#[cfg(feature = "postgres")]
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;
use warpin_metering::MicroCredits;

#[cfg(feature = "postgres")]
use crate::error::LedgerError;
#[cfg(feature = "postgres")]
use crate::wallet::get_wallet;

/// Single detected conservation invariant violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileDiscrepancy {
    pub check_name: String,
    pub detail: String,
    pub expected_micro_credits: MicroCredits,
    pub actual_micro_credits: MicroCredits,
}

/// Complete three-way reconciliation report for one tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantReconcileReport {
    pub tenant_id: String,
    pub wallet_id: Uuid,
    pub ok: bool,
    pub wallet_available: MicroCredits,
    pub wallet_frozen: MicroCredits,
    pub wallet_debt: MicroCredits,
    pub ledger_available: MicroCredits,
    pub ledger_frozen: MicroCredits,
    pub ledger_debt: MicroCredits,
    pub buckets_remaining: MicroCredits,
    pub buckets_reserved: MicroCredits,
    pub active_reservations_held: MicroCredits,
    pub open_deficits_remaining: MicroCredits,
    pub discrepancies: Vec<ReconcileDiscrepancy>,
}

/// Aggregate reconciliation report across all wallets in the database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalReconcileReport {
    pub ok: bool,
    pub checked_tenant_count: usize,
    pub failed_tenant_count: usize,
    pub tenants: Vec<TenantReconcileReport>,
}

/// Executes all three-way conservation checks for `tenant_id`.
#[cfg(feature = "postgres")]
pub async fn reconcile_tenant(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
) -> Result<TenantReconcileReport, LedgerError> {
    let wallet = get_wallet(tx, tenant_id)
        .await?
        .ok_or_else(|| LedgerError::WalletNotFound {
            tenant_id: tenant_id.to_string(),
        })?;

    let mut discrepancies = Vec::new();

    // (a) Every ledger entry for this tenant has >= 2 postings and SUM == 0.
    let bad_entries = sqlx::query(
        r#"
        SELECT e.entry_id,
               COUNT(p.posting_id)::BIGINT AS cnt,
               COALESCE(SUM(p.amount_micro_credits), 0)::BIGINT AS total
          FROM billing_ledger_entries e
          LEFT JOIN billing_ledger_postings p ON p.entry_id = e.entry_id
         WHERE e.tenant_id = $1
         GROUP BY e.entry_id
        HAVING COUNT(p.posting_id) < 2 OR COALESCE(SUM(p.amount_micro_credits), 0) <> 0
        "#,
    )
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;

    for row in bad_entries {
        let entry_id: Uuid = row.try_get("entry_id")?;
        let cnt: i64 = row.try_get("cnt")?;
        let total: i64 = row.try_get("total")?;
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "ledger_entry_balanced".to_string(),
            detail: format!("entry {entry_id} has posting_count={cnt}, sum={total}"),
            expected_micro_credits: MicroCredits::ZERO,
            actual_micro_credits: MicroCredits::new(total),
        });
    }

    // (b) Wallet balance == Ledger postings sum
    let ledger_row = sqlx::query(
        r#"
        SELECT COALESCE(SUM(amount_micro_credits) FILTER (WHERE account_code = 'wallet:available'), 0)::BIGINT AS avail,
               COALESCE(SUM(amount_micro_credits) FILTER (WHERE account_code = 'wallet:frozen'), 0)::BIGINT AS frozen,
               COALESCE(-SUM(amount_micro_credits) FILTER (WHERE account_code = 'wallet:debt'), 0)::BIGINT AS debt
          FROM billing_ledger_postings
         WHERE wallet_id = $1 AND tenant_id = $2
        "#,
    )
    .bind(wallet.wallet_id)
    .bind(tenant_id)
    .fetch_one(&mut **tx)
    .await?;

    let ledger_available = MicroCredits::new(ledger_row.try_get("avail")?);
    let ledger_frozen = MicroCredits::new(ledger_row.try_get("frozen")?);
    let ledger_debt = MicroCredits::new(ledger_row.try_get("debt")?);

    if wallet.available_micro_credits != ledger_available {
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "wallet_available_vs_ledger".to_string(),
            detail: "wallet.available_micro_credits != SUM(wallet:available postings)".to_string(),
            expected_micro_credits: ledger_available,
            actual_micro_credits: wallet.available_micro_credits,
        });
    }
    if wallet.frozen_micro_credits != ledger_frozen {
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "wallet_frozen_vs_ledger".to_string(),
            detail: "wallet.frozen_micro_credits != SUM(wallet:frozen postings)".to_string(),
            expected_micro_credits: ledger_frozen,
            actual_micro_credits: wallet.frozen_micro_credits,
        });
    }
    if wallet.debt_micro_credits != ledger_debt {
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "wallet_debt_vs_ledger".to_string(),
            detail: "wallet.debt_micro_credits != -SUM(wallet:debt postings)".to_string(),
            expected_micro_credits: ledger_debt,
            actual_micro_credits: wallet.debt_micro_credits,
        });
    }

    // (c) Wallet == Credit buckets
    let bucket_row = sqlx::query(
        r#"
        SELECT COALESCE(SUM(remaining_micro_credits), 0)::BIGINT AS rem,
               COALESCE(SUM(reserved_micro_credits), 0)::BIGINT AS res
          FROM billing_credit_buckets
         WHERE wallet_id = $1 AND tenant_id = $2
        "#,
    )
    .bind(wallet.wallet_id)
    .bind(tenant_id)
    .fetch_one(&mut **tx)
    .await?;

    let buckets_remaining = MicroCredits::new(bucket_row.try_get("rem")?);
    let buckets_reserved = MicroCredits::new(bucket_row.try_get("res")?);
    let wallet_total_holdings = wallet
        .available_micro_credits
        .checked_add(wallet.frozen_micro_credits)?;

    if wallet_total_holdings != buckets_remaining {
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "wallet_total_vs_buckets_remaining".to_string(),
            detail: "wallet.available + wallet.frozen != SUM(buckets.remaining)".to_string(),
            expected_micro_credits: buckets_remaining,
            actual_micro_credits: wallet_total_holdings,
        });
    }
    if wallet.frozen_micro_credits != buckets_reserved {
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "wallet_frozen_vs_buckets_reserved".to_string(),
            detail: "wallet.frozen != SUM(buckets.reserved)".to_string(),
            expected_micro_credits: buckets_reserved,
            actual_micro_credits: wallet.frozen_micro_credits,
        });
    }

    // (d) Reservations conservation
    let active_reservations_held_i64: i64 = sqlx::query_scalar(
        r#"
        SELECT COALESCE(SUM(reserved_micro_credits - settled_micro_credits - released_micro_credits), 0)::BIGINT
          FROM billing_reservations
         WHERE wallet_id = $1 AND tenant_id = $2
           AND status IN ('ACTIVE', 'FINALIZING', 'EXPIRED_REVIEW')
        "#,
    )
    .bind(wallet.wallet_id)
    .bind(tenant_id)
    .fetch_one(&mut **tx)
    .await?;
    let active_reservations_held = MicroCredits::new(active_reservations_held_i64);

    if wallet.frozen_micro_credits != active_reservations_held {
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "wallet_frozen_vs_active_reservations".to_string(),
            detail: "wallet.frozen != SUM(active/review reservations unconsumed)".to_string(),
            expected_micro_credits: active_reservations_held,
            actual_micro_credits: wallet.frozen_micro_credits,
        });
    }

    let bad_res_allocs = sqlx::query(
        r#"
        SELECT r.reservation_id,
               r.reserved_micro_credits,
               r.settled_micro_credits,
               r.released_micro_credits,
               COALESCE(SUM(a.allocated_micro_credits), 0)::BIGINT AS sum_alloc,
               COALESCE(SUM(a.settled_micro_credits), 0)::BIGINT AS sum_settled,
               COALESCE(SUM(a.released_micro_credits), 0)::BIGINT AS sum_released
          FROM billing_reservations r
          LEFT JOIN billing_reservation_bucket_allocations a
                 ON a.reservation_id = r.reservation_id AND a.tenant_id = r.tenant_id
         WHERE r.tenant_id = $1
         GROUP BY r.reservation_id
        HAVING r.reserved_micro_credits <> COALESCE(SUM(a.allocated_micro_credits), 0)
            OR r.settled_micro_credits <> COALESCE(SUM(a.settled_micro_credits), 0)
            OR r.released_micro_credits <> COALESCE(SUM(a.released_micro_credits), 0)
        "#,
    )
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;

    for row in bad_res_allocs {
        let rid: Uuid = row.try_get("reservation_id")?;
        let reserved: i64 = row.try_get("reserved_micro_credits")?;
        let sum_alloc: i64 = row.try_get("sum_alloc")?;
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "reservation_vs_bucket_allocations".to_string(),
            detail: format!("reservation {rid} totals do not match bucket allocations"),
            expected_micro_credits: MicroCredits::new(sum_alloc),
            actual_micro_credits: MicroCredits::new(reserved),
        });
    }

    let bad_res_settlements = sqlx::query(
        r#"
        SELECT r.reservation_id,
               r.settled_micro_credits,
               COALESCE(SUM(s.settled_micro_credits), 0)::BIGINT AS sum_events
          FROM billing_reservations r
          LEFT JOIN billing_reservation_settlements s ON s.reservation_id = r.reservation_id
         WHERE r.tenant_id = $1
         GROUP BY r.reservation_id
        HAVING r.settled_micro_credits <> COALESCE(SUM(s.settled_micro_credits), 0)
        "#,
    )
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;

    for row in bad_res_settlements {
        let rid: Uuid = row.try_get("reservation_id")?;
        let settled: i64 = row.try_get("settled_micro_credits")?;
        let sum_events: i64 = row.try_get("sum_events")?;
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "reservation_settled_vs_settlement_events".to_string(),
            detail: format!("reservation {rid} settled_micro_credits != SUM(settlement events)"),
            expected_micro_credits: MicroCredits::new(sum_events),
            actual_micro_credits: MicroCredits::new(settled),
        });
    }

    // (e) Open deficits conservation
    let open_deficits_i64: i64 = sqlx::query_scalar(
        r#"
        SELECT COALESCE(SUM(remaining_micro_credits), 0)::BIGINT
          FROM billing_deficit_records
         WHERE wallet_id = $1 AND tenant_id = $2 AND status = 'OPEN'
        "#,
    )
    .bind(wallet.wallet_id)
    .bind(tenant_id)
    .fetch_one(&mut **tx)
    .await?;
    let open_deficits_remaining = MicroCredits::new(open_deficits_i64);

    if wallet.debt_micro_credits != open_deficits_remaining {
        discrepancies.push(ReconcileDiscrepancy {
            check_name: "wallet_debt_vs_open_deficits".to_string(),
            detail: "wallet.debt_micro_credits != SUM(open deficit records remaining)".to_string(),
            expected_micro_credits: open_deficits_remaining,
            actual_micro_credits: wallet.debt_micro_credits,
        });
    }

    Ok(TenantReconcileReport {
        tenant_id: wallet.tenant_id,
        wallet_id: wallet.wallet_id,
        ok: discrepancies.is_empty(),
        wallet_available: wallet.available_micro_credits,
        wallet_frozen: wallet.frozen_micro_credits,
        wallet_debt: wallet.debt_micro_credits,
        ledger_available,
        ledger_frozen,
        ledger_debt,
        buckets_remaining,
        buckets_reserved,
        active_reservations_held,
        open_deficits_remaining,
        discrepancies,
    })
}

/// Runs three-way reconciliation across every tenant wallet in the database.
#[cfg(feature = "postgres")]
pub async fn reconcile_all(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<GlobalReconcileReport, LedgerError> {
    let tenant_ids: Vec<(String,)> =
        sqlx::query_as("SELECT tenant_id FROM billing_wallets ORDER BY tenant_id ASC")
            .fetch_all(&mut **tx)
            .await?;

    let mut tenants = Vec::with_capacity(tenant_ids.len());
    let mut failed = 0usize;
    for (tid,) in tenant_ids {
        let rep = reconcile_tenant(tx, &tid).await?;
        if !rep.ok {
            failed += 1;
        }
        tenants.push(rep);
    }

    Ok(GlobalReconcileReport {
        ok: failed == 0,
        checked_tenant_count: tenants.len(),
        failed_tenant_count: failed,
        tenants,
    })
}
