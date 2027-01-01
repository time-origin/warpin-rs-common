//! FEFO credit bucket issuance, real-time expiry-filtered allocation & deduction,
//! and batch expiration accounting.

#[cfg(feature = "postgres")]
use chrono::{DateTime, Utc};
#[cfg(feature = "postgres")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "postgres")]
use sqlx::{Postgres, Row, Transaction};
#[cfg(feature = "postgres")]
use uuid::Uuid;
#[cfg(feature = "postgres")]
use warpin_metering::{MicroCredits, compute_jcs_sha256_hex};

#[cfg(feature = "postgres")]
use crate::error::LedgerError;
#[cfg(feature = "postgres")]
use crate::ledger::{PostBalancedEntryRequest, post_balanced_entry};
#[cfg(feature = "postgres")]
use crate::models::{
    BucketSourceType, BucketStatus, BucketType, CreditBucket, LedgerEntryType, PostingSpec,
};
#[cfg(feature = "postgres")]
use crate::wallet::{lock_wallet_for_update, update_wallet_balances};

/// Request to insert a new FEFO credit bucket.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct CreateBucketRequest {
    pub wallet_id: Uuid,
    pub tenant_id: String,
    pub bucket_type: BucketType,
    pub source_type: BucketSourceType,
    pub source_ref: String,
    pub initial_micro_credits: MicroCredits,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Amount allocated or deducted from a specific credit bucket in FEFO order.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketSlice {
    pub bucket_id: Uuid,
    pub amount_micro_credits: MicroCredits,
    pub fefo_order: i32,
}

/// Summary of an overdue bucket expiration sweep.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpireOverdueBucketsOutcome {
    pub expired_bucket_count: usize,
    pub total_expired_micro_credits: MicroCredits,
    pub ledger_entry_ids: Vec<Uuid>,
}

/// Inserts a new active credit bucket (caller holds wallet lock).
#[cfg(feature = "postgres")]
pub async fn create_credit_bucket(
    tx: &mut Transaction<'_, Postgres>,
    req: CreateBucketRequest,
) -> Result<CreditBucket, LedgerError> {
    if req.initial_micro_credits.as_i64() <= 0 {
        return Err(LedgerError::InvalidInput(
            "initial_micro_credits must be positive".to_string(),
        ));
    }
    if (req.bucket_type == BucketType::ExpiringBonus) != req.expires_at.is_some() {
        return Err(LedgerError::InvalidInput(
            "EXPIRING_BONUS requires expires_at; non-expiring buckets must have expires_at = None"
                .to_string(),
        ));
    }

    let bucket_id = Uuid::new_v4();
    let row = sqlx::query(
        r#"
        INSERT INTO billing_credit_buckets (
            bucket_id, wallet_id, tenant_id, bucket_type, source_type, source_ref,
            initial_micro_credits, remaining_micro_credits, reserved_micro_credits,
            expires_at, status, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $7, 0, $8, 'ACTIVE', $9, $9)
        RETURNING bucket_id, wallet_id, tenant_id, bucket_type, source_type, source_ref,
                  initial_micro_credits, remaining_micro_credits, reserved_micro_credits,
                  expires_at, status, created_at, updated_at
        "#,
    )
    .bind(bucket_id)
    .bind(req.wallet_id)
    .bind(&req.tenant_id)
    .bind(req.bucket_type.as_str())
    .bind(req.source_type.as_str())
    .bind(&req.source_ref)
    .bind(req.initial_micro_credits.as_i64())
    .bind(req.expires_at)
    .bind(req.created_at)
    .fetch_one(&mut **tx)
    .await?;

    row_to_bucket(row)
}

/// Locks all live, non-expired, unreserved-positive buckets for `wallet_id` in strict FEFO order:
/// `EXPIRING_BONUS (earliest expires_at)` -> `PERMANENT_BONUS` -> `PAID`.
///
/// Enforces real-time `AND (expires_at IS NULL OR expires_at > $now)` so expired buckets are
/// excluded immediately even before the periodic expiry sweep runs (`T05`).
#[cfg(feature = "postgres")]
pub async fn lock_live_fefo_buckets(
    tx: &mut Transaction<'_, Postgres>,
    wallet_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Vec<CreditBucket>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT bucket_id, wallet_id, tenant_id, bucket_type, source_type, source_ref,
               initial_micro_credits, remaining_micro_credits, reserved_micro_credits,
               expires_at, status, created_at, updated_at
          FROM billing_credit_buckets
         WHERE wallet_id = $1
           AND status = 'ACTIVE'
           AND (expires_at IS NULL OR expires_at > $2)
           AND (remaining_micro_credits - reserved_micro_credits) > 0
         ORDER BY
               CASE bucket_type
                 WHEN 'EXPIRING_BONUS' THEN 1
                 WHEN 'PERMANENT_BONUS' THEN 2
                 ELSE 3
               END ASC,
               expires_at ASC NULLS LAST,
               created_at ASC,
               bucket_id ASC
           FOR UPDATE
        "#,
    )
    .bind(wallet_id)
    .bind(now)
    .fetch_all(&mut **tx)
    .await?;

    let mut buckets = Vec::with_capacity(rows.len());
    for row in rows {
        buckets.push(row_to_bucket(row)?);
    }
    Ok(buckets)
}

/// Planned FEFO bucket reservation computed after locking live buckets and verifying
/// sufficient balance, before any `UPDATE` is written.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub(crate) struct PlannedBucketSlice {
    pub slice: BucketSlice,
    pub new_reserved_micro_credits: i64,
}

/// Locks live non-expired buckets in FEFO order and computes the exact reservation plan
/// WITHOUT mutating any rows. Fails cleanly with [`LedgerError::InsufficientTenantCredits`]
/// if live non-expired balance is insufficient.
#[cfg(feature = "postgres")]
pub(crate) async fn plan_fefo_bucket_reservation(
    tx: &mut Transaction<'_, Postgres>,
    wallet_id: Uuid,
    amount: MicroCredits,
    now: DateTime<Utc>,
) -> Result<Vec<PlannedBucketSlice>, LedgerError> {
    if amount.as_i64() <= 0 {
        return Err(LedgerError::InvalidInput(
            "reservation amount must be positive".to_string(),
        ));
    }

    let buckets = lock_live_fefo_buckets(tx, wallet_id, now).await?;
    let mut live_available: i64 = 0;
    for b in &buckets {
        let free = b.remaining_micro_credits.as_i64() - b.reserved_micro_credits.as_i64();
        live_available = live_available.checked_add(free).ok_or_else(|| {
            LedgerError::Internal("live bucket sum overflowed i64".to_string())
        })?;
    }

    if live_available < amount.as_i64() {
        return Err(LedgerError::InsufficientTenantCredits {
            available: MicroCredits::new(live_available),
            requested: amount,
        });
    }

    let mut remaining_needed = amount.as_i64();
    let mut planned = Vec::new();
    for (idx, b) in buckets.iter().enumerate() {
        if remaining_needed == 0 {
            break;
        }
        let free = b.remaining_micro_credits.as_i64() - b.reserved_micro_credits.as_i64();
        let take = remaining_needed.min(free);
        if take <= 0 {
            continue;
        }

        planned.push(PlannedBucketSlice {
            slice: BucketSlice {
                bucket_id: b.bucket_id,
                amount_micro_credits: MicroCredits::new(take),
                fefo_order: idx as i32,
            },
            new_reserved_micro_credits: b.reserved_micro_credits.as_i64() + take,
        });
        remaining_needed -= take;
    }

    Ok(planned)
}

/// Applies a validated [`plan_fefo_bucket_reservation`] plan by updating `reserved_micro_credits`.
#[cfg(feature = "postgres")]
pub(crate) async fn apply_fefo_bucket_reservation(
    tx: &mut Transaction<'_, Postgres>,
    planned: Vec<PlannedBucketSlice>,
    now: DateTime<Utc>,
) -> Result<Vec<BucketSlice>, LedgerError> {
    let mut slices = Vec::with_capacity(planned.len());
    for p in planned {
        sqlx::query(
            r#"
            UPDATE billing_credit_buckets
               SET reserved_micro_credits = $2,
                   updated_at = $3
             WHERE bucket_id = $1
            "#,
        )
        .bind(p.slice.bucket_id)
        .bind(p.new_reserved_micro_credits)
        .bind(now)
        .execute(&mut **tx)
        .await?;
        slices.push(p.slice);
    }
    Ok(slices)
}

/// Reserves `amount` micro-credits across live non-expired buckets in strict FEFO order,
/// incrementing `reserved_micro_credits` on each selected bucket.
///
/// Returns [`LedgerError::InsufficientTenantCredits`] if live non-expired unreserved balance
/// is less than `amount`.
#[cfg(feature = "postgres")]
pub async fn reserve_fefo_buckets(
    tx: &mut Transaction<'_, Postgres>,
    wallet_id: Uuid,
    amount: MicroCredits,
    now: DateTime<Utc>,
) -> Result<Vec<BucketSlice>, LedgerError> {
    let planned = plan_fefo_bucket_reservation(tx, wallet_id, amount, now).await?;
    apply_fefo_bucket_reservation(tx, planned, now).await
}

/// Drains up to `max_amount` directly from live non-expired unreserved buckets in FEFO order
/// (used for overrun settlements, clawbacks, and admin debits).
///
/// Decrements `remaining_micro_credits` and transitions exhausted buckets to `'DEPLETED'`.
/// Returns `(slices_deducted, total_deducted)`.
#[cfg(feature = "postgres")]
pub async fn deduct_live_available_buckets_up_to(
    tx: &mut Transaction<'_, Postgres>,
    wallet_id: Uuid,
    max_amount: MicroCredits,
    now: DateTime<Utc>,
) -> Result<(Vec<BucketSlice>, MicroCredits), LedgerError> {
    if max_amount.as_i64() <= 0 {
        return Ok((Vec::new(), MicroCredits::ZERO));
    }

    let buckets = lock_live_fefo_buckets(tx, wallet_id, now).await?;
    let mut remaining_needed = max_amount.as_i64();
    let mut total_deducted: i64 = 0;
    let mut slices = Vec::new();

    for (idx, b) in buckets.iter().enumerate() {
        if remaining_needed == 0 {
            break;
        }
        let free = b.remaining_micro_credits.as_i64() - b.reserved_micro_credits.as_i64();
        let take = remaining_needed.min(free);
        if take <= 0 {
            continue;
        }

        let new_remaining = b.remaining_micro_credits.as_i64() - take;
        let new_status = if new_remaining == 0 {
            BucketStatus::Depleted
        } else {
            BucketStatus::Active
        };

        sqlx::query(
            r#"
            UPDATE billing_credit_buckets
               SET remaining_micro_credits = $2,
                   status = $3,
                   updated_at = $4
             WHERE bucket_id = $1
            "#,
        )
        .bind(b.bucket_id)
        .bind(new_remaining)
        .bind(new_status.as_str())
        .bind(now)
        .execute(&mut **tx)
        .await?;

        slices.push(BucketSlice {
            bucket_id: b.bucket_id,
            amount_micro_credits: MicroCredits::new(take),
            fefo_order: idx as i32,
        });
        total_deducted += take;
        remaining_needed -= take;
    }

    Ok((slices, MicroCredits::new(total_deducted)))
}

/// Sweeps overdue `ACTIVE` buckets with `expires_at <= now` and unreserved balance > 0,
/// posting balanced `EXPIRE` double-entry ledger entries (`wallet:available -amt / system:expiry_forfeiture +amt`).
///
/// Reserved portions of an overdue bucket remain held for their already-authorized active Turn
/// and are expired in place upon `finalize_reservation` if unconsumed (`T05`).
///
/// Acquires locks in global lock order (`billing_wallets` ordered by `tenant_id ASC` -> buckets).
#[cfg(feature = "postgres")]
pub async fn expire_overdue_buckets(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
    tenant_limit: i64,
) -> Result<ExpireOverdueBucketsOutcome, LedgerError> {
    let limit = if tenant_limit <= 0 { 100 } else { tenant_limit };
    let candidate_tenants: Vec<(String,)> = sqlx::query_as(
        r#"
        SELECT DISTINCT tenant_id
          FROM billing_credit_buckets
         WHERE status = 'ACTIVE'
           AND expires_at IS NOT NULL
           AND expires_at <= $1
           AND (remaining_micro_credits - reserved_micro_credits) > 0
         ORDER BY tenant_id ASC
         LIMIT $2
        "#,
    )
    .bind(now)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await?;

    let mut outcome = ExpireOverdueBucketsOutcome::default();

    for (tenant_id,) in candidate_tenants {
        let wallet = lock_wallet_for_update(tx, &tenant_id).await?;

        let rows = sqlx::query(
            r#"
            SELECT bucket_id, wallet_id, tenant_id, bucket_type, source_type, source_ref,
                   initial_micro_credits, remaining_micro_credits, reserved_micro_credits,
                   expires_at, status, created_at, updated_at
              FROM billing_credit_buckets
             WHERE wallet_id = $1
               AND status = 'ACTIVE'
               AND expires_at IS NOT NULL
               AND expires_at <= $2
               AND (remaining_micro_credits - reserved_micro_credits) > 0
             ORDER BY expires_at ASC, bucket_id ASC
               FOR UPDATE
            "#,
        )
        .bind(wallet.wallet_id)
        .bind(now)
        .fetch_all(&mut **tx)
        .await?;

        if rows.is_empty() {
            continue;
        }

        let mut total_for_tenant: i64 = 0;
        let mut postings = Vec::new();
        let mut expired_bucket_ids = Vec::new();

        for row in rows {
            let b = row_to_bucket(row)?;
            let unreserved = b.remaining_micro_credits.as_i64() - b.reserved_micro_credits.as_i64();
            if unreserved <= 0 {
                continue;
            }
            let new_remaining = b.remaining_micro_credits.as_i64() - unreserved;
            let new_status = if new_remaining == 0 {
                BucketStatus::Expired
            } else {
                BucketStatus::Active
            };

            sqlx::query(
                r#"
                UPDATE billing_credit_buckets
                   SET remaining_micro_credits = $2,
                       status = $3,
                       updated_at = $4
                 WHERE bucket_id = $1
                "#,
            )
            .bind(b.bucket_id)
            .bind(new_remaining)
            .bind(new_status.as_str())
            .bind(now)
            .execute(&mut **tx)
            .await?;

            total_for_tenant += unreserved;
            expired_bucket_ids.push(b.bucket_id);
            postings.push(PostingSpec::new(
                PostingSpec::WALLET_AVAILABLE,
                Some(b.bucket_id),
                MicroCredits::new(-unreserved),
            ));
        }

        if total_for_tenant == 0 {
            continue;
        }

        let expire_mc = MicroCredits::new(total_for_tenant);
        let new_available = wallet.available_micro_credits.checked_sub(expire_mc)?;
        let updated_wallet = update_wallet_balances(
            tx,
            wallet.wallet_id,
            new_available,
            wallet.frozen_micro_credits,
            wallet.debt_micro_credits,
            wallet.status,
            now,
        )
        .await?;

        postings.push(PostingSpec::new("system:expiry_forfeiture", None, expire_mc));

        let batch_ref = Uuid::new_v4();
        let idem_key = format!("expire_sweep:{}:{batch_ref}", wallet.tenant_id);
        let digest = compute_jcs_sha256_hex(&serde_json::json!({
            "kind": "expire_sweep",
            "tenant_id": wallet.tenant_id,
            "buckets": expired_bucket_ids,
            "total_expired": expire_mc,
        }))?;

        let entry_out = post_balanced_entry(
            tx,
            PostBalancedEntryRequest {
                entry_id: None,
                idempotency_key: idem_key,
                request_digest: Some(digest),
                wallet_id: updated_wallet.wallet_id,
                tenant_id: updated_wallet.tenant_id.clone(),
                entry_type: LedgerEntryType::Expire,
                delta_available_micro_credits: MicroCredits::new(-total_for_tenant),
                delta_frozen_micro_credits: MicroCredits::ZERO,
                delta_debt_micro_credits: MicroCredits::ZERO,
                balance_after_micro_credits: updated_wallet.available_micro_credits,
                frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
                debt_after_micro_credits: updated_wallet.debt_micro_credits,
                ref_type: "BUCKET_EXPIRY_SWEEP".to_string(),
                ref_id: batch_ref.to_string(),
                actor_id: Some("system:expiry_sweeper".to_string()),
                space_id: None,
                user_id: None,
                session_id: None,
                metadata: serde_json::json!({ "expired_bucket_ids": expired_bucket_ids }),
                postings,
                created_at: now,
            },
        )
        .await?;

        outcome.expired_bucket_count += expired_bucket_ids.len();
        outcome.total_expired_micro_credits =
            outcome.total_expired_micro_credits.checked_add(expire_mc)?;
        outcome.ledger_entry_ids.push(entry_out.entry.entry_id);
    }

    Ok(outcome)
}

#[cfg(feature = "postgres")]
pub(crate) fn row_to_bucket(row: sqlx::postgres::PgRow) -> Result<CreditBucket, LedgerError> {
    let bucket_type_str: String = row.try_get("bucket_type")?;
    let source_type_str: String = row.try_get("source_type")?;
    let status_str: String = row.try_get("status")?;
    Ok(CreditBucket {
        bucket_id: row.try_get("bucket_id")?,
        wallet_id: row.try_get("wallet_id")?,
        tenant_id: row.try_get("tenant_id")?,
        bucket_type: bucket_type_str.parse()?,
        source_type: source_type_str.parse()?,
        source_ref: row.try_get("source_ref")?,
        initial_micro_credits: MicroCredits::new(row.try_get("initial_micro_credits")?),
        remaining_micro_credits: MicroCredits::new(row.try_get("remaining_micro_credits")?),
        reserved_micro_credits: MicroCredits::new(row.try_get("reserved_micro_credits")?),
        expires_at: row.try_get("expires_at")?,
        status: status_str.parse()?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}
