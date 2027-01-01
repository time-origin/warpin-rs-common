//! Dual-admin manual financial adjustment workflow (`R12 / T26`).
//!
//! Purely a back-office financial reconciliation tool (never sits in the task execution chain).
//! Enforces `approved_by != requested_by` at BOTH application and PostgreSQL `CHECK` constraint
//! levels, plus exact `payload_digest` verification before atomic execution.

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
use crate::bucket::{CreateBucketRequest, create_credit_bucket};
#[cfg(feature = "postgres")]
use crate::deficit::{RecordDeficitRequest, record_deficit_and_freeze, repay_debt_on_credit};
#[cfg(feature = "postgres")]
use crate::error::LedgerError;
#[cfg(feature = "postgres")]
use crate::ledger::{PostBalancedEntryRequest, post_balanced_entry};
#[cfg(feature = "postgres")]
use crate::models::{
    AdjustmentDirection, AdjustmentRequestRecord, AdjustmentStatus, BillingWallet,
    BucketSourceType, BucketType, DeficitSourceType, LedgerEntryType, PostingSpec, WalletStatus,
};
#[cfg(feature = "postgres")]
use crate::wallet::{lock_wallet_for_update, update_wallet_balances};

/// Request to submit a new manual adjustment awaiting second-admin approval.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct CreateAdjustmentRequest {
    pub idempotency_key: String,
    pub tenant_id: String,
    pub direction: AdjustmentDirection,
    pub bucket_type: BucketType,
    pub amount_micro_credits: MicroCredits,
    pub expires_at: Option<DateTime<Utc>>,
    pub related_event_id: Option<Uuid>,
    pub reason: String,
    pub requested_by: String,
    pub now: DateTime<Utc>,
}

/// Request by a second administrator to approve and execute a pending adjustment atomically.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct ApproveAdjustmentRequest {
    pub request_id: Uuid,
    pub approved_by: String,
    /// Caller MUST echo the exact `payload_digest` reviewed during approval to prevent TOCTOU tampering.
    pub expected_payload_digest: String,
    pub decision_note: Option<String>,
    pub now: DateTime<Utc>,
}

/// Outcome of [`approve_and_execute_adjustment`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveAdjustmentOutcome {
    pub request: AdjustmentRequestRecord,
    pub wallet: BillingWallet,
    pub ledger_entry_id: Uuid,
    pub debt_repaid_micro_credits: MicroCredits,
    pub recorded_deficit_micro_credits: MicroCredits,
}

/// Computes the canonical immutable payload digest for an adjustment request.
#[cfg(feature = "postgres")]
pub fn compute_adjustment_payload_digest(
    tenant_id: &str,
    direction: AdjustmentDirection,
    bucket_type: BucketType,
    amount_micro_credits: MicroCredits,
    expires_at: Option<DateTime<Utc>>,
    related_event_id: Option<Uuid>,
    reason: &str,
) -> Result<String, LedgerError> {
    Ok(compute_jcs_sha256_hex(&serde_json::json!({
        "tenant_id": tenant_id,
        "direction": direction,
        "bucket_type": bucket_type,
        "amount_micro_credits": amount_micro_credits,
        "expires_at": expires_at,
        "related_event_id": related_event_id,
        "reason": reason,
    }))?)
}

/// Creates a `PENDING_APPROVAL` adjustment request (idempotent by `idempotency_key` + `payload_digest`).
#[cfg(feature = "postgres")]
pub async fn create_adjustment_request(
    tx: &mut Transaction<'_, Postgres>,
    req: CreateAdjustmentRequest,
) -> Result<AdjustmentRequestRecord, LedgerError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "idempotency_key must not be empty".to_string(),
        ));
    }
    if req.amount_micro_credits.as_i64() <= 0 {
        return Err(LedgerError::InvalidInput(
            "amount_micro_credits must be positive".to_string(),
        ));
    }
    if req.reason.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "adjustment reason must not be empty".to_string(),
        ));
    }
    if req.requested_by.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "requested_by must not be empty".to_string(),
        ));
    }
    if req.direction == AdjustmentDirection::Credit
        && (req.bucket_type == BucketType::ExpiringBonus) != req.expires_at.is_some()
    {
        return Err(LedgerError::InvalidInput(
            "CREDIT EXPIRING_BONUS requires expires_at; non-expiring CREDIT must omit expires_at"
                .to_string(),
        ));
    }

    let payload_digest = compute_adjustment_payload_digest(
        &req.tenant_id,
        req.direction,
        req.bucket_type,
        req.amount_micro_credits,
        req.expires_at,
        req.related_event_id,
        &req.reason,
    )?;

    if let Some(existing_row) = sqlx::query(
        r#"
        SELECT request_id, idempotency_key, tenant_id, direction, bucket_type,
               amount_micro_credits, expires_at, related_event_id, reason, payload_digest,
               requested_by, approved_by, status, decision_note, ledger_entry_id,
               created_at, decided_at
          FROM billing_adjustment_requests
         WHERE idempotency_key = $1
        "#,
    )
    .bind(&req.idempotency_key)
    .fetch_optional(&mut **tx)
    .await?
    {
        let existing = row_to_adjustment_request(existing_row)?;
        if existing.payload_digest == payload_digest {
            return Ok(existing);
        }
        return Err(LedgerError::IdempotencyConflict {
            idempotency_key: req.idempotency_key,
        });
    }

    let request_id = Uuid::new_v4();
    let row = sqlx::query(
        r#"
        INSERT INTO billing_adjustment_requests (
            request_id, idempotency_key, tenant_id, direction, bucket_type,
            amount_micro_credits, expires_at, related_event_id, reason, payload_digest,
            requested_by, status, created_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'PENDING_APPROVAL', $12)
        RETURNING request_id, idempotency_key, tenant_id, direction, bucket_type,
                  amount_micro_credits, expires_at, related_event_id, reason, payload_digest,
                  requested_by, approved_by, status, decision_note, ledger_entry_id,
                  created_at, decided_at
        "#,
    )
    .bind(request_id)
    .bind(&req.idempotency_key)
    .bind(&req.tenant_id)
    .bind(req.direction.as_str())
    .bind(req.bucket_type.as_str())
    .bind(req.amount_micro_credits.as_i64())
    .bind(req.expires_at)
    .bind(req.related_event_id)
    .bind(&req.reason)
    .bind(&payload_digest)
    .bind(&req.requested_by)
    .bind(req.now)
    .fetch_one(&mut **tx)
    .await?;

    row_to_adjustment_request(row)
}

/// Approves and executes a `PENDING_APPROVAL` adjustment in one atomic transaction (`T26`).
///
/// Enforces:
/// 1. `req.approved_by != stored.requested_by` (and DB `CHECK (approved_by IS NULL OR approved_by <> requested_by)`).
/// 2. `req.expected_payload_digest == stored.payload_digest` AND matches recomputed canonical digest.
/// 3. Executes `CREDIT` (creating bucket + posting `ADJUSTMENT` + auto-repaying open debt)
///    or `DEBIT` (draining available FEFO + recording deficit/freeze if needed).
#[cfg(feature = "postgres")]
pub async fn approve_and_execute_adjustment(
    tx: &mut Transaction<'_, Postgres>,
    req: ApproveAdjustmentRequest,
) -> Result<ApproveAdjustmentOutcome, LedgerError> {
    if req.approved_by.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "approved_by must not be empty".to_string(),
        ));
    }

    // Non-locking peek for tenant_id to enforce Global Lock Order (Step 1 wallet -> Step 9 adjustment).
    let meta: Option<(String,)> =
        sqlx::query_as("SELECT tenant_id FROM billing_adjustment_requests WHERE request_id = $1")
            .bind(req.request_id)
            .fetch_optional(&mut **tx)
            .await?;

    let (tenant_id,) = meta.ok_or(LedgerError::AdjustmentRequestNotFound {
        request_id: req.request_id,
    })?;

    // Lock Order Step 1: wallet row lock
    let wallet = lock_wallet_for_update(tx, &tenant_id).await?;

    // Lock Order Step 9: adjustment request row lock
    let adj_row = sqlx::query(
        r#"
        SELECT request_id, idempotency_key, tenant_id, direction, bucket_type,
               amount_micro_credits, expires_at, related_event_id, reason, payload_digest,
               requested_by, approved_by, status, decision_note, ledger_entry_id,
               created_at, decided_at
          FROM billing_adjustment_requests
         WHERE request_id = $1
           FOR UPDATE
        "#,
    )
    .bind(req.request_id)
    .fetch_one(&mut **tx)
    .await?;

    let adj = row_to_adjustment_request(adj_row)?;

    if adj.status != AdjustmentStatus::PendingApproval {
        return Err(LedgerError::AdjustmentNotPending {
            request_id: adj.request_id,
            status: adj.status.as_str().to_string(),
        });
    }

    if adj.requested_by == req.approved_by {
        return Err(LedgerError::SelfApprovalForbidden {
            request_id: adj.request_id,
            actor_id: req.approved_by,
        });
    }

    let recomputed = compute_adjustment_payload_digest(
        &adj.tenant_id,
        adj.direction,
        adj.bucket_type,
        adj.amount_micro_credits,
        adj.expires_at,
        adj.related_event_id,
        &adj.reason,
    )?;
    if adj.payload_digest != recomputed || adj.payload_digest != req.expected_payload_digest {
        return Err(LedgerError::AdjustmentPayloadMismatch {
            request_id: adj.request_id,
        });
    }

    let entry_idem = format!("adjustment:{}", adj.request_id);
    let (final_wallet, ledger_entry_id, debt_repaid, recorded_deficit) = match adj.direction {
        AdjustmentDirection::Credit => {
            if wallet.status == WalletStatus::Closed {
                return Err(LedgerError::WalletFrozen {
                    tenant_id: wallet.tenant_id,
                    status: wallet.status.as_str().to_string(),
                });
            }
            let bucket = create_credit_bucket(
                tx,
                CreateBucketRequest {
                    wallet_id: wallet.wallet_id,
                    tenant_id: wallet.tenant_id.clone(),
                    bucket_type: adj.bucket_type,
                    source_type: BucketSourceType::Adjustment,
                    source_ref: adj.request_id.to_string(),
                    initial_micro_credits: adj.amount_micro_credits,
                    expires_at: adj.expires_at,
                    created_at: req.now,
                },
            )
            .await?;

            let new_avail = wallet
                .available_micro_credits
                .checked_add(adj.amount_micro_credits)?;
            let mut updated_wallet = update_wallet_balances(
                tx,
                wallet.wallet_id,
                new_avail,
                wallet.frozen_micro_credits,
                wallet.debt_micro_credits,
                wallet.status,
                req.now,
            )
            .await?;

            let entry_out = post_balanced_entry(
                tx,
                PostBalancedEntryRequest {
                    entry_id: None,
                    idempotency_key: entry_idem.clone(),
                    request_digest: Some(adj.payload_digest.clone()),
                    wallet_id: updated_wallet.wallet_id,
                    tenant_id: updated_wallet.tenant_id.clone(),
                    entry_type: LedgerEntryType::Adjustment,
                    delta_available_micro_credits: adj.amount_micro_credits,
                    delta_frozen_micro_credits: MicroCredits::ZERO,
                    delta_debt_micro_credits: MicroCredits::ZERO,
                    balance_after_micro_credits: updated_wallet.available_micro_credits,
                    frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
                    debt_after_micro_credits: updated_wallet.debt_micro_credits,
                    ref_type: "ADMIN_ADJUSTMENT".to_string(),
                    ref_id: adj.request_id.to_string(),
                    actor_id: Some(req.approved_by.clone()),
                    space_id: None,
                    user_id: None,
                    session_id: None,
                    metadata: serde_json::json!({
                        "requested_by": adj.requested_by,
                        "approved_by": req.approved_by,
                        "reason": adj.reason,
                        "related_event_id": adj.related_event_id,
                        "bucket_id": bucket.bucket_id,
                    }),
                    postings: vec![
                        PostingSpec::new(
                            PostingSpec::WALLET_AVAILABLE,
                            Some(bucket.bucket_id),
                            adj.amount_micro_credits,
                        ),
                        PostingSpec::new(
                            "system:adjustment",
                            None,
                            MicroCredits::new(-adj.amount_micro_credits.as_i64()),
                        ),
                    ],
                    created_at: req.now,
                },
            )
            .await?;

            let mut repaid = MicroCredits::ZERO;
            if let Some(repay) = repay_debt_on_credit(
                tx,
                &updated_wallet,
                &[(bucket.bucket_id, adj.amount_micro_credits)],
                &entry_idem,
                "ADMIN_ADJUSTMENT",
                &adj.request_id.to_string(),
                Some(req.approved_by.clone()),
                true,
                req.now,
            )
            .await?
            {
                updated_wallet = repay.wallet;
                repaid = repay.repaid_micro_credits;
            }

            (updated_wallet, entry_out.entry.entry_id, repaid, MicroCredits::ZERO)
        }
        AdjustmentDirection::Debit => {
            let def_out = record_deficit_and_freeze(
                tx,
                RecordDeficitRequest {
                    tenant_id: adj.tenant_id.clone(),
                    idempotency_key: entry_idem,
                    entry_type: LedgerEntryType::Adjustment,
                    source_type: DeficitSourceType::AdminAdjustment,
                    source_ref: adj.request_id.to_string(),
                    amount_micro_credits: adj.amount_micro_credits,
                    actor_id: Some(req.approved_by.clone()),
                    metadata: serde_json::json!({
                        "requested_by": adj.requested_by,
                        "approved_by": req.approved_by,
                        "reason": adj.reason,
                        "related_event_id": adj.related_event_id,
                    }),
                    now: req.now,
                },
            )
            .await?;
            (
                def_out.wallet,
                def_out.ledger_entry_id,
                MicroCredits::ZERO,
                def_out.recorded_debt_micro_credits,
            )
        }
    };

    let updated_adj_row = sqlx::query(
        r#"
        UPDATE billing_adjustment_requests
           SET approved_by = $2,
               status = 'APPROVED_EXECUTED',
               decision_note = $3,
               ledger_entry_id = $4,
               decided_at = $5
         WHERE request_id = $1
        RETURNING request_id, idempotency_key, tenant_id, direction, bucket_type,
                  amount_micro_credits, expires_at, related_event_id, reason, payload_digest,
                  requested_by, approved_by, status, decision_note, ledger_entry_id,
                  created_at, decided_at
        "#,
    )
    .bind(adj.request_id)
    .bind(&req.approved_by)
    .bind(&req.decision_note)
    .bind(ledger_entry_id)
    .bind(req.now)
    .fetch_one(&mut **tx)
    .await?;

    Ok(ApproveAdjustmentOutcome {
        request: row_to_adjustment_request(updated_adj_row)?,
        wallet: final_wallet,
        ledger_entry_id,
        debt_repaid_micro_credits: debt_repaid,
        recorded_deficit_micro_credits: recorded_deficit,
    })
}

/// Rejects a `PENDING_APPROVAL` adjustment request without touching any balances.
#[cfg(feature = "postgres")]
pub async fn reject_adjustment_request(
    tx: &mut Transaction<'_, Postgres>,
    request_id: Uuid,
    rejected_by: &str,
    decision_note: Option<String>,
    now: DateTime<Utc>,
) -> Result<AdjustmentRequestRecord, LedgerError> {
    if rejected_by.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "rejected_by must not be empty".to_string(),
        ));
    }

    let existing_row = sqlx::query(
        r#"
        SELECT request_id, idempotency_key, tenant_id, direction, bucket_type,
               amount_micro_credits, expires_at, related_event_id, reason, payload_digest,
               requested_by, approved_by, status, decision_note, ledger_entry_id,
               created_at, decided_at
          FROM billing_adjustment_requests
         WHERE request_id = $1
           FOR UPDATE
        "#,
    )
    .bind(request_id)
    .fetch_optional(&mut **tx)
    .await?;

    let adj = match existing_row {
        Some(r) => row_to_adjustment_request(r)?,
        None => return Err(LedgerError::AdjustmentRequestNotFound { request_id }),
    };

    if adj.status != AdjustmentStatus::PendingApproval {
        return Err(LedgerError::AdjustmentNotPending {
            request_id,
            status: adj.status.as_str().to_string(),
        });
    }

    let note = match decision_note {
        Some(n) if !n.trim().is_empty() => format!("rejected by {rejected_by}: {n}"),
        _ => format!("rejected by {rejected_by}"),
    };

    let row = sqlx::query(
        r#"
        UPDATE billing_adjustment_requests
           SET status = 'REJECTED',
               decision_note = $2,
               decided_at = $3
         WHERE request_id = $1
        RETURNING request_id, idempotency_key, tenant_id, direction, bucket_type,
                  amount_micro_credits, expires_at, related_event_id, reason, payload_digest,
                  requested_by, approved_by, status, decision_note, ledger_entry_id,
                  created_at, decided_at
        "#,
    )
    .bind(request_id)
    .bind(note)
    .bind(now)
    .fetch_one(&mut **tx)
    .await?;

    row_to_adjustment_request(row)
}

/// Lists adjustment requests optionally filtered by tenant and status.
#[cfg(feature = "postgres")]
pub async fn list_adjustment_requests(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Option<&str>,
    status: Option<AdjustmentStatus>,
    limit: i64,
    offset: i64,
) -> Result<Vec<AdjustmentRequestRecord>, LedgerError> {
    let lim = if limit <= 0 { 50 } else { limit.min(200) };
    let off = offset.max(0);
    let status_str = status.map(|s| s.as_str().to_string());

    let rows = sqlx::query(
        r#"
        SELECT request_id, idempotency_key, tenant_id, direction, bucket_type,
               amount_micro_credits, expires_at, related_event_id, reason, payload_digest,
               requested_by, approved_by, status, decision_note, ledger_entry_id,
               created_at, decided_at
          FROM billing_adjustment_requests
         WHERE ($1::TEXT IS NULL OR tenant_id = $1)
           AND ($2::TEXT IS NULL OR status = $2)
         ORDER BY created_at DESC
         LIMIT $3 OFFSET $4
        "#,
    )
    .bind(tenant_id)
    .bind(status_str)
    .bind(lim)
    .bind(off)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_adjustment_request(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
fn row_to_adjustment_request(
    row: sqlx::postgres::PgRow,
) -> Result<AdjustmentRequestRecord, LedgerError> {
    let dir_str: String = row.try_get("direction")?;
    let bucket_str: String = row.try_get("bucket_type")?;
    let status_str: String = row.try_get("status")?;
    Ok(AdjustmentRequestRecord {
        request_id: row.try_get("request_id")?,
        idempotency_key: row.try_get("idempotency_key")?,
        tenant_id: row.try_get("tenant_id")?,
        direction: dir_str.parse()?,
        bucket_type: bucket_str.parse()?,
        amount_micro_credits: MicroCredits::new(row.try_get("amount_micro_credits")?),
        expires_at: row.try_get("expires_at")?,
        related_event_id: row.try_get("related_event_id")?,
        reason: row.try_get("reason")?,
        payload_digest: row.try_get("payload_digest")?,
        requested_by: row.try_get("requested_by")?,
        approved_by: row.try_get("approved_by")?,
        status: status_str.parse()?,
        decision_note: row.try_get("decision_note")?,
        ledger_entry_id: row.try_get("ledger_entry_id")?,
        created_at: row.try_get("created_at")?,
        decided_at: row.try_get("decided_at")?,
    })
}
