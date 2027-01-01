//! Immutable double-entry ledger write & query primitives.
//!
//! All mutating operations require caller-owned `&mut sqlx::Transaction<'_, sqlx::Postgres>`
//! and never commit internally.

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
use crate::models::{LedgerEntry, LedgerEntryType, LedgerPosting, PostingSpec};

/// Request to record a balanced double-entry ledger transaction.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct PostBalancedEntryRequest {
    pub entry_id: Option<Uuid>,
    pub idempotency_key: String,
    /// Optional explicit request digest; if `None`, computed deterministically via RFC 8785 JCS SHA-256
    /// over the entry semantics and postings.
    pub request_digest: Option<String>,
    pub wallet_id: Uuid,
    pub tenant_id: String,
    pub entry_type: LedgerEntryType,
    pub delta_available_micro_credits: MicroCredits,
    pub delta_frozen_micro_credits: MicroCredits,
    pub delta_debt_micro_credits: MicroCredits,
    pub balance_after_micro_credits: MicroCredits,
    pub frozen_after_micro_credits: MicroCredits,
    pub debt_after_micro_credits: MicroCredits,
    pub ref_type: String,
    pub ref_id: String,
    pub actor_id: Option<String>,
    pub space_id: Option<String>,
    pub user_id: Option<String>,
    pub session_id: Option<Uuid>,
    pub metadata: serde_json::Value,
    pub postings: Vec<PostingSpec>,
    pub created_at: DateTime<Utc>,
}

/// Outcome of [`post_balanced_entry`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostBalancedEntryOutcome {
    pub entry: LedgerEntry,
    pub postings: Vec<LedgerPosting>,
    pub idempotent_replay: bool,
}

/// Validates posting invariants in application space (in addition to DB commit-time triggers):
/// - At least 2 postings
/// - No 0-amount postings
/// - Exact `i128` sum == 0
/// - Account code conforms to `wallet:{available|frozen|debt}` or `system:*`
#[cfg(feature = "postgres")]
pub fn validate_postings(postings: &[PostingSpec]) -> Result<(), LedgerError> {
    if postings.len() < 2 {
        return Err(LedgerError::UnbalancedLedgerEntry(format!(
            "at least 2 postings required, got {}",
            postings.len()
        )));
    }
    let mut sum: i128 = 0;
    for p in postings {
        if p.amount_micro_credits.as_i64() == 0 {
            return Err(LedgerError::UnbalancedLedgerEntry(format!(
                "zero-amount posting is forbidden on account '{}'",
                p.account_code
            )));
        }
        let valid_account = matches!(
            p.account_code.as_str(),
            PostingSpec::WALLET_AVAILABLE | PostingSpec::WALLET_FROZEN | PostingSpec::WALLET_DEBT
        ) || p.account_code.starts_with("system:");
        if !valid_account {
            return Err(LedgerError::InvalidInput(format!(
                "invalid ledger account_code '{}'",
                p.account_code
            )));
        }
        sum = sum
            .checked_add(i128::from(p.amount_micro_credits.as_i64()))
            .ok_or_else(|| {
                LedgerError::UnbalancedLedgerEntry("posting sum overflowed i128".to_string())
            })?;
    }
    if sum != 0 {
        return Err(LedgerError::UnbalancedLedgerEntry(format!(
            "postings sum must be 0, got {sum}"
        )));
    }
    Ok(())
}

/// Looks up a ledger entry by `(tenant_id, idempotency_key)` within the active transaction.
#[cfg(feature = "postgres")]
pub async fn get_ledger_entry_by_idempotency_key(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    idempotency_key: &str,
) -> Result<Option<LedgerEntry>, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT entry_id, idempotency_key, request_digest, wallet_id, tenant_id, entry_type,
               delta_available_micro_credits, delta_frozen_micro_credits, delta_debt_micro_credits,
               balance_after_micro_credits, frozen_after_micro_credits, debt_after_micro_credits,
               ref_type, ref_id, actor_id, space_id, user_id, session_id, metadata, created_at
          FROM billing_ledger_entries
         WHERE tenant_id = $1 AND idempotency_key = $2
        "#,
    )
    .bind(tenant_id)
    .bind(idempotency_key)
    .fetch_optional(&mut **tx)
    .await?;

    row.map(row_to_ledger_entry).transpose()
}

/// Lists all posting lines belonging to a ledger entry.
#[cfg(feature = "postgres")]
pub async fn list_postings_for_entry(
    tx: &mut Transaction<'_, Postgres>,
    entry_id: Uuid,
) -> Result<Vec<LedgerPosting>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT posting_id, entry_id, wallet_id, tenant_id, asset_unit,
               account_code, bucket_id, amount_micro_credits, created_at
          FROM billing_ledger_postings
         WHERE entry_id = $1
         ORDER BY posting_id ASC
        "#,
    )
    .bind(entry_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut postings = Vec::with_capacity(rows.len());
    for row in rows {
        postings.push(LedgerPosting {
            posting_id: row.try_get("posting_id")?,
            entry_id: row.try_get("entry_id")?,
            wallet_id: row.try_get("wallet_id")?,
            tenant_id: row.try_get("tenant_id")?,
            asset_unit: row.try_get("asset_unit")?,
            account_code: row.try_get("account_code")?,
            bucket_id: row.try_get("bucket_id")?,
            amount_micro_credits: MicroCredits::new(row.try_get("amount_micro_credits")?),
            created_at: row.try_get("created_at")?,
        });
    }
    Ok(postings)
}

/// Records an immutable balanced double-entry ledger transaction with idempotency protection.
///
/// - If `(tenant_id, idempotency_key)` already exists with the same `request_digest`, returns
///   the existing entry & postings with `idempotent_replay = true`.
/// - If `(tenant_id, idempotency_key)` already exists with a different `request_digest`,
///   returns [`LedgerError::IdempotencyConflict`].
/// - Caller MUST hold the wallet row lock and commit/rollback `tx`.
#[cfg(feature = "postgres")]
pub async fn post_balanced_entry(
    tx: &mut Transaction<'_, Postgres>,
    req: PostBalancedEntryRequest,
) -> Result<PostBalancedEntryOutcome, LedgerError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "idempotency_key must not be empty".to_string(),
        ));
    }
    validate_postings(&req.postings)?;

    let request_digest = match req.request_digest {
        Some(digest) if !digest.trim().is_empty() => digest,
        _ => compute_jcs_sha256_hex(&serde_json::json!({
            "wallet_id": req.wallet_id,
            "tenant_id": req.tenant_id,
            "entry_type": req.entry_type,
            "delta_available_micro_credits": req.delta_available_micro_credits,
            "delta_frozen_micro_credits": req.delta_frozen_micro_credits,
            "delta_debt_micro_credits": req.delta_debt_micro_credits,
            "ref_type": req.ref_type,
            "ref_id": req.ref_id,
            "postings": req.postings,
        }))?,
    };

    if let Some(existing) =
        get_ledger_entry_by_idempotency_key(tx, &req.tenant_id, &req.idempotency_key).await?
    {
        if existing.request_digest == request_digest {
            let postings = list_postings_for_entry(tx, existing.entry_id).await?;
            return Ok(PostBalancedEntryOutcome {
                entry: existing,
                postings,
                idempotent_replay: true,
            });
        }
        return Err(LedgerError::IdempotencyConflict {
            idempotency_key: req.idempotency_key,
        });
    }

    let entry_id = req.entry_id.unwrap_or_else(Uuid::new_v4);
    let inserted = sqlx::query(
        r#"
        INSERT INTO billing_ledger_entries (
            entry_id, idempotency_key, request_digest, wallet_id, tenant_id, entry_type,
            delta_available_micro_credits, delta_frozen_micro_credits, delta_debt_micro_credits,
            balance_after_micro_credits, frozen_after_micro_credits, debt_after_micro_credits,
            ref_type, ref_id, actor_id, space_id, user_id, session_id, metadata, sealed, created_at
        )
        VALUES (
            $1, $2, $3, $4, $5, $6,
            $7, $8, $9,
            $10, $11, $12,
            $13, $14, $15, $16, $17, $18, $19, TRUE, $20
        )
        RETURNING entry_id, idempotency_key, request_digest, wallet_id, tenant_id, entry_type,
                  delta_available_micro_credits, delta_frozen_micro_credits, delta_debt_micro_credits,
                  balance_after_micro_credits, frozen_after_micro_credits, debt_after_micro_credits,
                  ref_type, ref_id, actor_id, space_id, user_id, session_id, metadata, created_at
        "#,
    )
    .bind(entry_id)
    .bind(&req.idempotency_key)
    .bind(&request_digest)
    .bind(req.wallet_id)
    .bind(&req.tenant_id)
    .bind(req.entry_type.as_str())
    .bind(req.delta_available_micro_credits.as_i64())
    .bind(req.delta_frozen_micro_credits.as_i64())
    .bind(req.delta_debt_micro_credits.as_i64())
    .bind(req.balance_after_micro_credits.as_i64())
    .bind(req.frozen_after_micro_credits.as_i64())
    .bind(req.debt_after_micro_credits.as_i64())
    .bind(&req.ref_type)
    .bind(&req.ref_id)
    .bind(&req.actor_id)
    .bind(&req.space_id)
    .bind(&req.user_id)
    .bind(req.session_id)
    .bind(&req.metadata)
    .bind(req.created_at)
    .fetch_one(&mut **tx)
    .await?;

    let entry = row_to_ledger_entry(inserted)?;

    let mut postings = Vec::with_capacity(req.postings.len());
    for spec in &req.postings {
        let p_row = sqlx::query(
            r#"
            INSERT INTO billing_ledger_postings (
                entry_id, wallet_id, tenant_id, asset_unit, account_code,
                bucket_id, amount_micro_credits, created_at
            )
            VALUES ($1, $2, $3, 'MICRO_CREDITS', $4, $5, $6, $7)
            RETURNING posting_id, entry_id, wallet_id, tenant_id, asset_unit,
                      account_code, bucket_id, amount_micro_credits, created_at
            "#,
        )
        .bind(entry.entry_id)
        .bind(req.wallet_id)
        .bind(&req.tenant_id)
        .bind(&spec.account_code)
        .bind(spec.bucket_id)
        .bind(spec.amount_micro_credits.as_i64())
        .bind(req.created_at)
        .fetch_one(&mut **tx)
        .await?;

        postings.push(LedgerPosting {
            posting_id: p_row.try_get("posting_id")?,
            entry_id: p_row.try_get("entry_id")?,
            wallet_id: p_row.try_get("wallet_id")?,
            tenant_id: p_row.try_get("tenant_id")?,
            asset_unit: p_row.try_get("asset_unit")?,
            account_code: p_row.try_get("account_code")?,
            bucket_id: p_row.try_get("bucket_id")?,
            amount_micro_credits: MicroCredits::new(p_row.try_get("amount_micro_credits")?),
            created_at: p_row.try_get("created_at")?,
        });
    }

    Ok(PostBalancedEntryOutcome {
        entry,
        postings,
        idempotent_replay: false,
    })
}

#[cfg(feature = "postgres")]
pub(crate) fn row_to_ledger_entry(row: sqlx::postgres::PgRow) -> Result<LedgerEntry, LedgerError> {
    let entry_type_str: String = row.try_get("entry_type")?;
    Ok(LedgerEntry {
        entry_id: row.try_get("entry_id")?,
        idempotency_key: row.try_get("idempotency_key")?,
        request_digest: row.try_get("request_digest")?,
        wallet_id: row.try_get("wallet_id")?,
        tenant_id: row.try_get("tenant_id")?,
        entry_type: entry_type_str.parse()?,
        delta_available_micro_credits: MicroCredits::new(
            row.try_get("delta_available_micro_credits")?,
        ),
        delta_frozen_micro_credits: MicroCredits::new(row.try_get("delta_frozen_micro_credits")?),
        delta_debt_micro_credits: MicroCredits::new(row.try_get("delta_debt_micro_credits")?),
        balance_after_micro_credits: MicroCredits::new(
            row.try_get("balance_after_micro_credits")?,
        ),
        frozen_after_micro_credits: MicroCredits::new(row.try_get("frozen_after_micro_credits")?),
        debt_after_micro_credits: MicroCredits::new(row.try_get("debt_after_micro_credits")?),
        ref_type: row.try_get("ref_type")?,
        ref_id: row.try_get("ref_id")?,
        actor_id: row.try_get("actor_id")?,
        space_id: row.try_get("space_id")?,
        user_id: row.try_get("user_id")?,
        session_id: row.try_get("session_id")?,
        metadata: row.try_get("metadata")?,
        created_at: row.try_get("created_at")?,
    })
}
