//! Independent deficit & debt accounting (`R07 / T17`).
//!
//! Keeps `billing_wallets.available_micro_credits >= 0` and `credit_limit_micro_credits`
//! untouched while recording clawback / late-overrun / adjustment shortfalls into
//! `debt_micro_credits` + `billing_deficit_records` and freezing the wallet until repaid.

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
use crate::bucket::deduct_live_available_buckets_up_to;
#[cfg(feature = "postgres")]
use crate::error::LedgerError;
#[cfg(feature = "postgres")]
use crate::ledger::{
    PostBalancedEntryRequest, get_ledger_entry_by_idempotency_key, post_balanced_entry,
};
#[cfg(feature = "postgres")]
use crate::models::{
    BillingWallet, BucketStatus, DeficitRecord, DeficitSourceType, DeficitStatus, LedgerEntryType,
    PostingSpec, WalletStatus,
};
#[cfg(feature = "postgres")]
use crate::wallet::{lock_wallet_for_update, update_wallet_balances};

/// Request to claw back or debit funds, draining available balance first and recording
/// any uncovered shortfall as open debt + wallet freeze.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct RecordDeficitRequest {
    pub tenant_id: String,
    pub idempotency_key: String,
    pub entry_type: LedgerEntryType,
    pub source_type: DeficitSourceType,
    pub source_ref: String,
    pub amount_micro_credits: MicroCredits,
    pub actor_id: Option<String>,
    pub metadata: serde_json::Value,
    pub now: DateTime<Utc>,
}

/// Outcome of [`record_deficit_and_freeze`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordDeficitOutcome {
    pub wallet: BillingWallet,
    pub drained_available_micro_credits: MicroCredits,
    pub recorded_debt_micro_credits: MicroCredits,
    pub deficit_record: Option<DeficitRecord>,
    pub ledger_entry_id: Uuid,
    pub idempotent_replay: bool,
}

/// Outcome of [`repay_debt_on_credit`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepayDebtOutcome {
    pub wallet: BillingWallet,
    pub repaid_micro_credits: MicroCredits,
    pub debt_repay_entry_id: Uuid,
    pub wallet_unfrozen: bool,
}

/// Drains available non-expired buckets up to `req.amount_micro_credits`, records any uncovered
/// remainder into `billing_wallets.debt_micro_credits` + `billing_deficit_records`, and sets
/// `billing_wallets.status = 'FROZEN'` without ever altering `credit_limit_micro_credits`.
#[cfg(feature = "postgres")]
pub async fn record_deficit_and_freeze(
    tx: &mut Transaction<'_, Postgres>,
    req: RecordDeficitRequest,
) -> Result<RecordDeficitOutcome, LedgerError> {
    if req.amount_micro_credits.as_i64() <= 0 {
        return Err(LedgerError::InvalidInput(
            "deficit/clawback amount must be positive".to_string(),
        ));
    }

    let wallet = lock_wallet_for_update(tx, &req.tenant_id).await?;
    let digest = compute_jcs_sha256_hex(&serde_json::json!({
        "kind": "record_deficit",
        "tenant_id": req.tenant_id,
        "entry_type": req.entry_type,
        "source_type": req.source_type,
        "source_ref": req.source_ref,
        "amount_micro_credits": req.amount_micro_credits,
    }))?;

    if let Some(existing) =
        get_ledger_entry_by_idempotency_key(tx, &req.tenant_id, &req.idempotency_key).await?
    {
        if existing.request_digest != digest {
            return Err(LedgerError::IdempotencyConflict {
                idempotency_key: req.idempotency_key,
            });
        }
        let existing_deficit = get_deficit_by_ledger_entry(tx, existing.entry_id).await?;
        return Ok(RecordDeficitOutcome {
            wallet,
            drained_available_micro_credits: MicroCredits::new(
                -existing.delta_available_micro_credits.as_i64(),
            ),
            recorded_debt_micro_credits: existing.delta_debt_micro_credits,
            deficit_record: existing_deficit,
            ledger_entry_id: existing.entry_id,
            idempotent_replay: true,
        });
    }

    let (slices, drained_mc) =
        deduct_live_available_buckets_up_to(tx, wallet.wallet_id, req.amount_micro_credits, req.now)
            .await?;

    let deficit_amount = req.amount_micro_credits.checked_sub(drained_mc)?;
    let new_available = wallet.available_micro_credits.checked_sub(drained_mc)?;
    let new_debt = wallet.debt_micro_credits.checked_add(deficit_amount)?;
    let new_status = if deficit_amount.as_i64() > 0 {
        WalletStatus::Frozen
    } else {
        wallet.status
    };

    let updated_wallet = update_wallet_balances(
        tx,
        wallet.wallet_id,
        new_available,
        wallet.frozen_micro_credits,
        new_debt,
        new_status,
        req.now,
    )
    .await?;

    let mut postings = Vec::with_capacity(slices.len() + 2);
    for s in &slices {
        postings.push(PostingSpec::new(
            PostingSpec::WALLET_AVAILABLE,
            Some(s.bucket_id),
            MicroCredits::new(-s.amount_micro_credits.as_i64()),
        ));
    }
    if deficit_amount.as_i64() > 0 {
        // Double-entry sign convention: wallet:debt is negative when tenant owes debt,
        // so `-SUM(wallet:debt) == wallet.debt_micro_credits`.
        postings.push(PostingSpec::new(
            PostingSpec::WALLET_DEBT,
            None,
            MicroCredits::new(-deficit_amount.as_i64()),
        ));
    }
    let counter_account = match req.source_type {
        DeficitSourceType::ChargebackClawback => "system:clawback",
        DeficitSourceType::LateUsageOverrun => "system:usage_consumption",
        DeficitSourceType::AdminAdjustment => "system:adjustment",
    };
    postings.push(PostingSpec::new(
        counter_account,
        None,
        req.amount_micro_credits,
    ));

    let entry_out = post_balanced_entry(
        tx,
        PostBalancedEntryRequest {
            entry_id: None,
            idempotency_key: req.idempotency_key,
            request_digest: Some(digest),
            wallet_id: updated_wallet.wallet_id,
            tenant_id: updated_wallet.tenant_id.clone(),
            entry_type: req.entry_type,
            delta_available_micro_credits: MicroCredits::new(-drained_mc.as_i64()),
            delta_frozen_micro_credits: MicroCredits::ZERO,
            delta_debt_micro_credits: deficit_amount,
            balance_after_micro_credits: updated_wallet.available_micro_credits,
            frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
            debt_after_micro_credits: updated_wallet.debt_micro_credits,
            ref_type: req.source_type.as_str().to_string(),
            ref_id: req.source_ref.clone(),
            actor_id: req.actor_id,
            space_id: None,
            user_id: None,
            session_id: None,
            metadata: req.metadata,
            postings,
            created_at: req.now,
        },
    )
    .await?;

    let deficit_record = if deficit_amount.as_i64() > 0 {
        Some(
            insert_deficit_record(
                tx,
                updated_wallet.wallet_id,
                &updated_wallet.tenant_id,
                req.source_type,
                &req.source_ref,
                deficit_amount,
                entry_out.entry.entry_id,
                req.now,
            )
            .await?,
        )
    } else {
        None
    };

    Ok(RecordDeficitOutcome {
        wallet: updated_wallet,
        drained_available_micro_credits: drained_mc,
        recorded_debt_micro_credits: deficit_amount,
        deficit_record,
        ledger_entry_id: entry_out.entry.entry_id,
        idempotent_replay: false,
    })
}

/// Inserts an open `billing_deficit_records` row (used by both [`record_deficit_and_freeze`]
/// and overrun usage settlement in `reservation.rs`).
#[cfg(feature = "postgres")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_deficit_record(
    tx: &mut Transaction<'_, Postgres>,
    wallet_id: Uuid,
    tenant_id: &str,
    source_type: DeficitSourceType,
    source_ref: &str,
    amount_micro_credits: MicroCredits,
    ledger_entry_id: Uuid,
    now: DateTime<Utc>,
) -> Result<DeficitRecord, LedgerError> {
    let deficit_id = Uuid::new_v4();
    let row = sqlx::query(
        r#"
        INSERT INTO billing_deficit_records (
            deficit_id, wallet_id, tenant_id, source_type, source_ref,
            amount_micro_credits, remaining_micro_credits, status, ledger_entry_id,
            created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $6, 'OPEN', $7, $8, $8)
        RETURNING deficit_id, wallet_id, tenant_id, source_type, source_ref,
                  amount_micro_credits, remaining_micro_credits, status, ledger_entry_id,
                  created_at, updated_at
        "#,
    )
    .bind(deficit_id)
    .bind(wallet_id)
    .bind(tenant_id)
    .bind(source_type.as_str())
    .bind(source_ref)
    .bind(amount_micro_credits.as_i64())
    .bind(ledger_entry_id)
    .bind(now)
    .fetch_one(&mut **tx)
    .await?;

    row_to_deficit_record(row)
}

/// Automatically repays open debt from newly credited bucket(s) before leaving residual funds
/// in `available_micro_credits`, posting a balanced `DEBT_REPAY` ledger entry (`wallet:available -R / wallet:debt +R`).
///
/// Caller MUST already hold the wallet row lock (`FOR UPDATE`).
/// When debt reaches `0` and `auto_unfreeze_when_cleared` is `true`, transitions `FROZEN -> ACTIVE`.
#[cfg(feature = "postgres")]
#[allow(clippy::too_many_arguments)]
pub async fn repay_debt_on_credit(
    tx: &mut Transaction<'_, Postgres>,
    wallet: &BillingWallet,
    source_buckets: &[(Uuid, MicroCredits)],
    parent_idempotency_key: &str,
    ref_type: &str,
    ref_id: &str,
    actor_id: Option<String>,
    auto_unfreeze_when_cleared: bool,
    now: DateTime<Utc>,
) -> Result<Option<RepayDebtOutcome>, LedgerError> {
    if wallet.debt_micro_credits.as_i64() <= 0 || source_buckets.is_empty() {
        return Ok(None);
    }

    let mut remaining_debt_to_repay = wallet.debt_micro_credits.as_i64();
    let mut bucket_repayments: Vec<(Uuid, i64)> = Vec::new();
    let mut total_repaid: i64 = 0;

    for &(bucket_id, bucket_available) in source_buckets {
        if remaining_debt_to_repay == 0 {
            break;
        }
        let take = remaining_debt_to_repay.min(bucket_available.as_i64());
        if take <= 0 {
            continue;
        }

        let row = sqlx::query(
            r#"
            SELECT remaining_micro_credits, reserved_micro_credits
              FROM billing_credit_buckets
             WHERE bucket_id = $1
               FOR UPDATE
            "#,
        )
        .bind(bucket_id)
        .fetch_one(&mut **tx)
        .await?;

        let b_rem: i64 = row.try_get("remaining_micro_credits")?;
        let b_res: i64 = row.try_get("reserved_micro_credits")?;
        let actual_take = take.min(b_rem - b_res);
        if actual_take <= 0 {
            continue;
        }

        let new_b_rem = b_rem - actual_take;
        let new_status = if new_b_rem == 0 {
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
        .bind(bucket_id)
        .bind(new_b_rem)
        .bind(new_status.as_str())
        .bind(now)
        .execute(&mut **tx)
        .await?;

        bucket_repayments.push((bucket_id, actual_take));
        total_repaid += actual_take;
        remaining_debt_to_repay -= actual_take;
    }

    if total_repaid == 0 {
        return Ok(None);
    }

    // Lock open deficit records in FIFO order (Lock Order Step 8) and mark recovered amounts.
    let deficit_rows = sqlx::query(
        r#"
        SELECT deficit_id, remaining_micro_credits
          FROM billing_deficit_records
         WHERE wallet_id = $1 AND status = 'OPEN'
         ORDER BY created_at ASC, deficit_id ASC
           FOR UPDATE
        "#,
    )
    .bind(wallet.wallet_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut alloc_left = total_repaid;
    for d_row in deficit_rows {
        if alloc_left == 0 {
            break;
        }
        let deficit_id: Uuid = d_row.try_get("deficit_id")?;
        let d_rem: i64 = d_row.try_get("remaining_micro_credits")?;
        let applied = alloc_left.min(d_rem);
        let new_d_rem = d_rem - applied;
        let new_d_status = if new_d_rem == 0 {
            DeficitStatus::Recovered
        } else {
            DeficitStatus::Open
        };
        sqlx::query(
            r#"
            UPDATE billing_deficit_records
               SET remaining_micro_credits = $2,
                   status = $3,
                   updated_at = $4
             WHERE deficit_id = $1
            "#,
        )
        .bind(deficit_id)
        .bind(new_d_rem)
        .bind(new_d_status.as_str())
        .bind(now)
        .execute(&mut **tx)
        .await?;
        alloc_left -= applied;
    }

    let repaid_mc = MicroCredits::new(total_repaid);
    let new_available = wallet.available_micro_credits.checked_sub(repaid_mc)?;
    let new_debt = wallet.debt_micro_credits.checked_sub(repaid_mc)?;
    let wallet_unfrozen =
        auto_unfreeze_when_cleared && new_debt.as_i64() == 0 && wallet.status == WalletStatus::Frozen;
    let new_status = if wallet_unfrozen {
        WalletStatus::Active
    } else {
        wallet.status
    };

    let updated_wallet = update_wallet_balances(
        tx,
        wallet.wallet_id,
        new_available,
        wallet.frozen_micro_credits,
        new_debt,
        new_status,
        now,
    )
    .await?;

    let mut postings = Vec::with_capacity(bucket_repayments.len() + 1);
    for (bucket_id, amt) in &bucket_repayments {
        postings.push(PostingSpec::new(
            PostingSpec::WALLET_AVAILABLE,
            Some(*bucket_id),
            MicroCredits::new(-*amt),
        ));
    }
    postings.push(PostingSpec::new(PostingSpec::WALLET_DEBT, None, repaid_mc));

    let repay_idem = format!("debt_repay:{parent_idempotency_key}");
    let digest = compute_jcs_sha256_hex(&serde_json::json!({
        "kind": "debt_repay",
        "tenant_id": updated_wallet.tenant_id,
        "parent_idempotency_key": parent_idempotency_key,
        "repaid_micro_credits": repaid_mc,
    }))?;

    let entry_out = post_balanced_entry(
        tx,
        PostBalancedEntryRequest {
            entry_id: None,
            idempotency_key: repay_idem,
            request_digest: Some(digest),
            wallet_id: updated_wallet.wallet_id,
            tenant_id: updated_wallet.tenant_id.clone(),
            entry_type: LedgerEntryType::DebtRepay,
            delta_available_micro_credits: MicroCredits::new(-total_repaid),
            delta_frozen_micro_credits: MicroCredits::ZERO,
            delta_debt_micro_credits: MicroCredits::new(-total_repaid),
            balance_after_micro_credits: updated_wallet.available_micro_credits,
            frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
            debt_after_micro_credits: updated_wallet.debt_micro_credits,
            ref_type: ref_type.to_string(),
            ref_id: ref_id.to_string(),
            actor_id,
            space_id: None,
            user_id: None,
            session_id: None,
            metadata: serde_json::json!({
                "auto_unfrozen": wallet_unfrozen,
                "parent_idempotency_key": parent_idempotency_key,
            }),
            postings,
            created_at: now,
        },
    )
    .await?;

    Ok(Some(RepayDebtOutcome {
        wallet: updated_wallet,
        repaid_micro_credits: repaid_mc,
        debt_repay_entry_id: entry_out.entry.entry_id,
        wallet_unfrozen,
    }))
}

/// Lists deficit records for a tenant.
#[cfg(feature = "postgres")]
pub async fn list_deficit_records(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    only_open: bool,
) -> Result<Vec<DeficitRecord>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT deficit_id, wallet_id, tenant_id, source_type, source_ref,
               amount_micro_credits, remaining_micro_credits, status, ledger_entry_id,
               created_at, updated_at
          FROM billing_deficit_records
         WHERE tenant_id = $1
           AND (NOT $2::BOOLEAN OR status = 'OPEN')
         ORDER BY created_at DESC, deficit_id DESC
        "#,
    )
    .bind(tenant_id)
    .bind(only_open)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_deficit_record(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
async fn get_deficit_by_ledger_entry(
    tx: &mut Transaction<'_, Postgres>,
    ledger_entry_id: Uuid,
) -> Result<Option<DeficitRecord>, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT deficit_id, wallet_id, tenant_id, source_type, source_ref,
               amount_micro_credits, remaining_micro_credits, status, ledger_entry_id,
               created_at, updated_at
          FROM billing_deficit_records
         WHERE ledger_entry_id = $1
        "#,
    )
    .bind(ledger_entry_id)
    .fetch_optional(&mut **tx)
    .await?;

    row.map(row_to_deficit_record).transpose()
}

#[cfg(feature = "postgres")]
fn row_to_deficit_record(row: sqlx::postgres::PgRow) -> Result<DeficitRecord, LedgerError> {
    let source_type_str: String = row.try_get("source_type")?;
    let status_str: String = row.try_get("status")?;
    Ok(DeficitRecord {
        deficit_id: row.try_get("deficit_id")?,
        wallet_id: row.try_get("wallet_id")?,
        tenant_id: row.try_get("tenant_id")?,
        source_type: source_type_str.parse()?,
        source_ref: row.try_get("source_ref")?,
        amount_micro_credits: MicroCredits::new(row.try_get("amount_micro_credits")?),
        remaining_micro_credits: MicroCredits::new(row.try_get("remaining_micro_credits")?),
        status: status_str.parse()?,
        ledger_entry_id: row.try_get("ledger_entry_id")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}
