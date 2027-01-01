//! Turn-level budget reservations, decoupled two-step usage ingestion & settlement,
//! explicit finalization (with non-resurrecting expiry), and stale lease review (`T01, T03–T05, T10–T11`).

#[cfg(feature = "postgres")]
use std::collections::BTreeMap;

#[cfg(feature = "postgres")]
use chrono::{DateTime, Duration, Utc};
#[cfg(feature = "postgres")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "postgres")]
use sqlx::{Postgres, Row, Transaction};
#[cfg(feature = "postgres")]
use uuid::Uuid;
#[cfg(feature = "postgres")]
use warpin_metering::{
    CurrencyCode, FiatMicros, MicroCredits, MissingRuleSpec, PriceTrack, UsageFactEnvelope,
    UsageStatus, ValuationStatus, compute_jcs_sha256_hex, convert_to_reporting_currency,
    normalize_and_evaluate_dual_track,
};

#[cfg(feature = "postgres")]
use crate::bucket::{
    apply_fefo_bucket_reservation, deduct_live_available_buckets_up_to,
    plan_fefo_bucket_reservation,
};
#[cfg(feature = "postgres")]
use crate::deficit::insert_deficit_record;
#[cfg(feature = "postgres")]
use crate::error::LedgerError;
#[cfg(feature = "postgres")]
use crate::fx_repo::load_active_fx_rates;
#[cfg(feature = "postgres")]
use crate::ledger::{
    PostBalancedEntryRequest, get_ledger_entry_by_idempotency_key, post_balanced_entry,
};
#[cfg(feature = "postgres")]
use crate::models::{
    BillingReservation, BucketStatus, DeficitSourceType, FactSettledStatus, LedgerEntryType,
    PostingSpec, QuotaSoftAlert, ReservationBucketAllocation, ReservationPurpose,
    ReservationQuotaAllocation, ReservationStatus, UsageFactRecord, WalletStatus,
};
#[cfg(feature = "postgres")]
use crate::pricing_repo::{load_candidate_price_rules, price_track_to_str, rounding_mode_to_str};
#[cfg(feature = "postgres")]
use crate::quota::{
    QuotaSubjectContext, apply_quota_reservations, plan_quota_reservations,
    record_unreserved_quota_usage, release_reservation_quotas, settle_reservation_quotas,
};
#[cfg(feature = "postgres")]
use crate::wallet::{lock_wallet_for_update, update_wallet_balances};

/// Request to create an atomic Turn budget reservation.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct CreateReservationRequest {
    pub idempotency_key: String,
    pub tenant_id: String,
    pub space_id: String,
    pub user_id: String,
    pub app_id: String,
    pub session_id: Option<Uuid>,
    pub turn_id: Option<Uuid>,
    pub purpose: ReservationPurpose,
    pub requested_micro_credits: MicroCredits,
    pub lease_duration: Duration,
    pub actor_id: Option<String>,
    pub now: DateTime<Utc>,
}

/// Outcome of [`create_reservation`] or [`extend_reservation`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationOutcome {
    pub reservation: BillingReservation,
    pub bucket_allocations: Vec<ReservationBucketAllocation>,
    pub quota_allocations: Vec<ReservationQuotaAllocation>,
    pub soft_alerts: Vec<QuotaSoftAlert>,
    pub ledger_entry_id: Option<Uuid>,
    pub idempotent_replay: bool,
}

/// Request to extend an active reservation's budget and/or lease expiry.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct ExtendReservationRequest {
    pub tenant_id: String,
    pub reservation_id: Uuid,
    pub idempotency_key: String,
    pub expected_lease_epoch: Option<i32>,
    pub additional_micro_credits: MicroCredits,
    pub new_lease_expires_at: DateTime<Utc>,
    pub actor_id: Option<String>,
    pub now: DateTime<Utc>,
}

/// Outcome of Step 1 usage fact persistence ([`ingest_usage_fact_step1`]).
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestStep1Outcome {
    pub fact: UsageFactRecord,
    pub deduplicated: bool,
}

/// Request to run Step 2 valuation & ledger settlement on a persisted usage fact.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct SettleUsageFactRequest {
    pub event_id: Uuid,
    pub reporting_currency: CurrencyCode,
    pub now: DateTime<Utc>,
}

/// Outcome of Step 2 settlement ([`settle_usage_fact_step2`]).
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleUsageFactOutcome {
    pub fact: UsageFactRecord,
    pub already_settled: bool,
    pub settled_from_reservation: MicroCredits,
    pub settled_from_available: MicroCredits,
    pub recorded_deficit: MicroCredits,
    pub missing_rules: Vec<MissingRuleSpec>,
}

/// Request to finalize a reservation and release any unconsumed funds/quotas.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct FinalizeReservationRequest {
    pub tenant_id: String,
    pub reservation_id: Uuid,
    pub actor_id: Option<String>,
    pub now: DateTime<Utc>,
}

/// Outcome of [`finalize_reservation`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizeReservationOutcome {
    pub reservation: BillingReservation,
    pub released_to_available_micro_credits: MicroCredits,
    pub expired_on_finalize_micro_credits: MicroCredits,
    pub release_entry_id: Option<Uuid>,
    pub expire_entry_id: Option<Uuid>,
    pub already_finalized: bool,
}

/// Atomically reserves FEFO non-expired credit buckets and all effective subject quota windows
/// for a Turn (`T01`, `T03`, `T05`, `T06`, `T07`, `T08`).
#[cfg(feature = "postgres")]
pub async fn create_reservation(
    tx: &mut Transaction<'_, Postgres>,
    req: CreateReservationRequest,
) -> Result<ReservationOutcome, LedgerError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "idempotency_key must not be empty".to_string(),
        ));
    }
    if req.requested_micro_credits.as_i64() <= 0 {
        return Err(LedgerError::InvalidInput(
            "requested_micro_credits must be positive".to_string(),
        ));
    }
    if req.lease_duration <= Duration::zero() {
        return Err(LedgerError::InvalidInput(
            "lease_duration must be positive".to_string(),
        ));
    }

    let request_digest = compute_jcs_sha256_hex(&serde_json::json!({
        "tenant_id": req.tenant_id,
        "space_id": req.space_id,
        "user_id": req.user_id,
        "app_id": req.app_id,
        "session_id": req.session_id,
        "turn_id": req.turn_id,
        "purpose": req.purpose,
        "requested_micro_credits": req.requested_micro_credits,
    }))?;

    // Lock Order Step 1: wallet row lock
    let wallet = lock_wallet_for_update(tx, &req.tenant_id).await?;

    // Idempotency check on (tenant_id, idempotency_key)
    if let Some(existing) =
        get_reservation_by_idempotency_key(tx, &req.tenant_id, &req.idempotency_key).await?
    {
        if existing.request_digest != request_digest {
            return Err(LedgerError::IdempotencyConflict {
                idempotency_key: req.idempotency_key,
            });
        }
        let bucket_allocations =
            list_reservation_bucket_allocations(tx, &req.tenant_id, existing.reservation_id)
                .await?;
        let quota_allocations =
            crate::quota::lock_reservation_quota_allocations(tx, existing.reservation_id).await?;
        let hold_key = format!("hold:{}", existing.reservation_id);
        let hold_entry = get_ledger_entry_by_idempotency_key(tx, &req.tenant_id, &hold_key).await?;
        return Ok(ReservationOutcome {
            reservation: existing,
            bucket_allocations,
            quota_allocations,
            soft_alerts: Vec::new(),
            ledger_entry_id: hold_entry.map(|e| e.entry_id),
            idempotent_replay: true,
        });
    }

    if wallet.status != WalletStatus::Active {
        return Err(LedgerError::WalletFrozen {
            tenant_id: wallet.tenant_id,
            status: wallet.status.as_str().to_string(),
        });
    }

    // Phase 1 (Validate & Lock — zero balance/reservation mutations before all checks pass):
    // Lock Order Step 6: FEFO live non-expired buckets plan
    let planned_buckets =
        plan_fefo_bucket_reservation(tx, wallet.wallet_id, req.requested_micro_credits, req.now)
            .await?;

    // Lock Order Step 7: Quota policy & window validation plan
    let quota_ctx = QuotaSubjectContext {
        tenant_id: &req.tenant_id,
        space_id: &req.space_id,
        user_id: &req.user_id,
        app_id: &req.app_id,
    };
    let planned_quotas = plan_quota_reservations(
        tx,
        &quota_ctx,
        req.requested_micro_credits,
        req.requested_micro_credits,
        req.now,
        None,
        req.now,
    )
    .await?;

    // Phase 2 (Apply mutations atomically after 100% of business guards passed):
    let slices = apply_fefo_bucket_reservation(tx, planned_buckets, req.now).await?;

    let reservation_id = Uuid::new_v4();
    let lease_expires_at = req.now + req.lease_duration;

    let res_row = sqlx::query(
        r#"
        INSERT INTO billing_reservations (
            reservation_id, idempotency_key, request_digest, wallet_id, tenant_id,
            space_id, user_id, app_id, session_id, turn_id, purpose, lease_epoch,
            reserved_micro_credits, settled_micro_credits, released_micro_credits,
            status, lease_expires_at, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 1, $12, 0, 0, 'ACTIVE', $13, $14, $14)
        RETURNING reservation_id, idempotency_key, request_digest, wallet_id, tenant_id,
                  space_id, user_id, app_id, session_id, turn_id, purpose, lease_epoch,
                  reserved_micro_credits, settled_micro_credits, released_micro_credits,
                  status, lease_expires_at, created_at, updated_at
        "#,
    )
    .bind(reservation_id)
    .bind(&req.idempotency_key)
    .bind(&request_digest)
    .bind(wallet.wallet_id)
    .bind(&req.tenant_id)
    .bind(&req.space_id)
    .bind(&req.user_id)
    .bind(&req.app_id)
    .bind(req.session_id)
    .bind(req.turn_id)
    .bind(req.purpose.as_str())
    .bind(req.requested_micro_credits.as_i64())
    .bind(lease_expires_at)
    .bind(req.now)
    .fetch_one(&mut **tx)
    .await?;

    let reservation = row_to_reservation(res_row)?;

    // Record bucket allocations
    let mut bucket_allocations = Vec::with_capacity(slices.len());
    let mut postings = Vec::with_capacity(slices.len() * 2);
    for s in &slices {
        let a_row = sqlx::query(
            r#"
            INSERT INTO billing_reservation_bucket_allocations (
                reservation_id, bucket_id, tenant_id, allocated_micro_credits,
                settled_micro_credits, released_micro_credits, fefo_order
            )
            VALUES ($1, $2, $3, $4, 0, 0, $5)
            RETURNING reservation_id, bucket_id, tenant_id, allocated_micro_credits,
                      settled_micro_credits, released_micro_credits, fefo_order
            "#,
        )
        .bind(reservation_id)
        .bind(s.bucket_id)
        .bind(&wallet.tenant_id)
        .bind(s.amount_micro_credits.as_i64())
        .bind(s.fefo_order)
        .fetch_one(&mut **tx)
        .await?;

        bucket_allocations.push(row_to_bucket_allocation(a_row)?);
        postings.push(PostingSpec::new(
            PostingSpec::WALLET_AVAILABLE,
            Some(s.bucket_id),
            MicroCredits::new(-s.amount_micro_credits.as_i64()),
        ));
        postings.push(PostingSpec::new(
            PostingSpec::WALLET_FROZEN,
            Some(s.bucket_id),
            s.amount_micro_credits,
        ));
    }

    let (quota_allocations, soft_alerts) = apply_quota_reservations(
        tx,
        reservation_id,
        planned_quotas,
        req.requested_micro_credits,
        req.now,
    )
    .await?;

    // Update wallet balances: available -= R, frozen += R
    let new_available = wallet
        .available_micro_credits
        .checked_sub(req.requested_micro_credits)?;
    let new_frozen = wallet
        .frozen_micro_credits
        .checked_add(req.requested_micro_credits)?;
    let updated_wallet = update_wallet_balances(
        tx,
        wallet.wallet_id,
        new_available,
        new_frozen,
        wallet.debt_micro_credits,
        wallet.status,
        req.now,
    )
    .await?;

    // Post balanced HOLD entry
    let hold_out = post_balanced_entry(
        tx,
        PostBalancedEntryRequest {
            entry_id: None,
            idempotency_key: format!("hold:{reservation_id}"),
            request_digest: Some(request_digest),
            wallet_id: updated_wallet.wallet_id,
            tenant_id: updated_wallet.tenant_id.clone(),
            entry_type: LedgerEntryType::Hold,
            delta_available_micro_credits: MicroCredits::new(-req.requested_micro_credits.as_i64()),
            delta_frozen_micro_credits: req.requested_micro_credits,
            delta_debt_micro_credits: MicroCredits::ZERO,
            balance_after_micro_credits: updated_wallet.available_micro_credits,
            frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
            debt_after_micro_credits: updated_wallet.debt_micro_credits,
            ref_type: "RESERVATION".to_string(),
            ref_id: reservation_id.to_string(),
            actor_id: req.actor_id,
            space_id: if req.space_id.is_empty() {
                None
            } else {
                Some(req.space_id)
            },
            user_id: if req.user_id.is_empty() {
                None
            } else {
                Some(req.user_id)
            },
            session_id: req.session_id,
            metadata: serde_json::json!({
                "turn_id": req.turn_id,
                "purpose": req.purpose,
                "lease_epoch": 1,
            }),
            postings,
            created_at: req.now,
        },
    )
    .await?;

    Ok(ReservationOutcome {
        reservation,
        bucket_allocations,
        quota_allocations,
        soft_alerts,
        ledger_entry_id: Some(hold_out.entry.entry_id),
        idempotent_replay: false,
    })
}

/// Extends an `ACTIVE` reservation's lease expiry and optionally increases its reserved credits.
#[cfg(feature = "postgres")]
pub async fn extend_reservation(
    tx: &mut Transaction<'_, Postgres>,
    req: ExtendReservationRequest,
) -> Result<ReservationOutcome, LedgerError> {
    if req.additional_micro_credits.as_i64() < 0 {
        return Err(LedgerError::InvalidInput(
            "additional_micro_credits must be non-negative".to_string(),
        ));
    }

    // Lock Order Step 1: wallet row
    let wallet = lock_wallet_for_update(tx, &req.tenant_id).await?;
    // Lock Order Step 5: reservation row
    let reservation = lock_reservation_for_update(tx, &req.tenant_id, req.reservation_id).await?;

    if reservation.status != ReservationStatus::Active {
        return Err(LedgerError::ReservationNotActive {
            reservation_id: reservation.reservation_id,
            status: reservation.status.as_str().to_string(),
        });
    }
    if let Some(expected_epoch) = req.expected_lease_epoch
        && reservation.lease_epoch != expected_epoch
    {
        return Err(LedgerError::StaleLeaseEpoch {
            reservation_id: reservation.reservation_id,
            expected: expected_epoch,
            actual: reservation.lease_epoch,
        });
    }

    let mut soft_alerts = Vec::new();
    let mut ledger_entry_id = None;
    let mut new_reserved = reservation.reserved_micro_credits;

    if req.additional_micro_credits.as_i64() > 0 {
        let extend_idem = format!("extend_hold:{}:{}", reservation.reservation_id, req.idempotency_key);
        let extend_digest = compute_jcs_sha256_hex(&serde_json::json!({
            "kind": "extend_hold",
            "reservation_id": reservation.reservation_id,
            "additional_micro_credits": req.additional_micro_credits,
        }))?;

        if let Some(existing_entry) =
            get_ledger_entry_by_idempotency_key(tx, &req.tenant_id, &extend_idem).await?
        {
            if existing_entry.request_digest != extend_digest {
                return Err(LedgerError::IdempotencyConflict {
                    idempotency_key: req.idempotency_key,
                });
            }
            let bucket_allocations =
                list_reservation_bucket_allocations(tx, &reservation.tenant_id, reservation.reservation_id).await?;
            let quota_allocations =
                crate::quota::lock_reservation_quota_allocations(tx, reservation.reservation_id)
                    .await?;
            return Ok(ReservationOutcome {
                reservation,
                bucket_allocations,
                quota_allocations,
                soft_alerts: Vec::new(),
                ledger_entry_id: Some(existing_entry.entry_id),
                idempotent_replay: true,
            });
        }

        if wallet.status != WalletStatus::Active {
            return Err(LedgerError::WalletFrozen {
                tenant_id: wallet.tenant_id,
                status: wallet.status.as_str().to_string(),
            });
        }

        new_reserved = reservation
            .reserved_micro_credits
            .checked_add(req.additional_micro_credits)?;

        // Phase 1: Validate & lock FEFO buckets + quotas BEFORE any mutations
        let planned_buckets = plan_fefo_bucket_reservation(
            tx,
            wallet.wallet_id,
            req.additional_micro_credits,
            req.now,
        )
        .await?;
        let quota_ctx = QuotaSubjectContext {
            tenant_id: &reservation.tenant_id,
            space_id: &reservation.space_id,
            user_id: &reservation.user_id,
            app_id: &reservation.app_id,
        };
        let planned_quotas = plan_quota_reservations(
            tx,
            &quota_ctx,
            req.additional_micro_credits,
            new_reserved,
            reservation.created_at,
            Some(reservation.reservation_id),
            req.now,
        )
        .await?;

        // Phase 2: Apply mutations
        let slices = apply_fefo_bucket_reservation(tx, planned_buckets, req.now).await?;

        let existing_max_order: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(fefo_order), -1) FROM billing_reservation_bucket_allocations WHERE reservation_id = $1 AND tenant_id = $2",
        )
        .bind(reservation.reservation_id)
        .bind(&reservation.tenant_id)
        .fetch_one(&mut **tx)
        .await?;

        let mut postings = Vec::with_capacity(slices.len() * 2);
        for (i, s) in slices.iter().enumerate() {
            let next_order = existing_max_order + 1 + i as i32;
            sqlx::query(
                r#"
                INSERT INTO billing_reservation_bucket_allocations (
                    reservation_id, bucket_id, tenant_id, allocated_micro_credits,
                    settled_micro_credits, released_micro_credits, fefo_order
                )
                VALUES ($1, $2, $3, $4, 0, 0, $5)
                ON CONFLICT (reservation_id, bucket_id) DO UPDATE SET
                    allocated_micro_credits = billing_reservation_bucket_allocations.allocated_micro_credits + EXCLUDED.allocated_micro_credits
                "#,
            )
            .bind(reservation.reservation_id)
            .bind(s.bucket_id)
            .bind(&reservation.tenant_id)
            .bind(s.amount_micro_credits.as_i64())
            .bind(next_order)
            .execute(&mut **tx)
            .await?;

            postings.push(PostingSpec::new(
                PostingSpec::WALLET_AVAILABLE,
                Some(s.bucket_id),
                MicroCredits::new(-s.amount_micro_credits.as_i64()),
            ));
            postings.push(PostingSpec::new(
                PostingSpec::WALLET_FROZEN,
                Some(s.bucket_id),
                s.amount_micro_credits,
            ));
        }

        let (_q_allocs, alerts) = apply_quota_reservations(
            tx,
            reservation.reservation_id,
            planned_quotas,
            req.additional_micro_credits,
            req.now,
        )
        .await?;
        soft_alerts = alerts;

        let new_available = wallet
            .available_micro_credits
            .checked_sub(req.additional_micro_credits)?;
        let new_frozen = wallet
            .frozen_micro_credits
            .checked_add(req.additional_micro_credits)?;
        let updated_wallet = update_wallet_balances(
            tx,
            wallet.wallet_id,
            new_available,
            new_frozen,
            wallet.debt_micro_credits,
            wallet.status,
            req.now,
        )
        .await?;

        let entry_out = post_balanced_entry(
            tx,
            PostBalancedEntryRequest {
                entry_id: None,
                idempotency_key: extend_idem,
                request_digest: Some(extend_digest),
                wallet_id: updated_wallet.wallet_id,
                tenant_id: updated_wallet.tenant_id.clone(),
                entry_type: LedgerEntryType::Hold,
                delta_available_micro_credits: MicroCredits::new(
                    -req.additional_micro_credits.as_i64(),
                ),
                delta_frozen_micro_credits: req.additional_micro_credits,
                delta_debt_micro_credits: MicroCredits::ZERO,
                balance_after_micro_credits: updated_wallet.available_micro_credits,
                frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
                debt_after_micro_credits: updated_wallet.debt_micro_credits,
                ref_type: "RESERVATION_EXTEND".to_string(),
                ref_id: reservation.reservation_id.to_string(),
                actor_id: req.actor_id,
                space_id: if reservation.space_id.is_empty() {
                    None
                } else {
                    Some(reservation.space_id.clone())
                },
                user_id: if reservation.user_id.is_empty() {
                    None
                } else {
                    Some(reservation.user_id.clone())
                },
                session_id: reservation.session_id,
                metadata: serde_json::json!({
                    "previous_lease_epoch": reservation.lease_epoch,
                    "new_lease_epoch": reservation.lease_epoch + 1,
                }),
                postings,
                created_at: req.now,
            },
        )
        .await?;
        ledger_entry_id = Some(entry_out.entry.entry_id);
    }

    let next_lease = if req.new_lease_expires_at > reservation.lease_expires_at {
        req.new_lease_expires_at
    } else {
        reservation.lease_expires_at
    };

    let updated_res_row = sqlx::query(
        r#"
        UPDATE billing_reservations
           SET reserved_micro_credits = $2,
               lease_expires_at = $3,
               lease_epoch = lease_epoch + 1,
               updated_at = $4
         WHERE reservation_id = $1
        RETURNING reservation_id, idempotency_key, request_digest, wallet_id, tenant_id,
                  space_id, user_id, app_id, session_id, turn_id, purpose, lease_epoch,
                  reserved_micro_credits, settled_micro_credits, released_micro_credits,
                  status, lease_expires_at, created_at, updated_at
        "#,
    )
    .bind(reservation.reservation_id)
    .bind(new_reserved.as_i64())
    .bind(next_lease)
    .bind(req.now)
    .fetch_one(&mut **tx)
    .await?;

    let updated_res = row_to_reservation(updated_res_row)?;
    let bucket_allocations =
        list_reservation_bucket_allocations(tx, &updated_res.tenant_id, updated_res.reservation_id)
            .await?;
    let quota_allocations =
        crate::quota::lock_reservation_quota_allocations(tx, updated_res.reservation_id).await?;

    Ok(ReservationOutcome {
        reservation: updated_res,
        bucket_allocations,
        quota_allocations,
        soft_alerts,
        ledger_entry_id,
        idempotent_replay: false,
    })
}

/// Step 1 of decoupled usage ingestion (`R04 / T10 / T11`):
/// Purely persists the raw usage fact and checks `payload_digest` integrity on duplicate `event_id`.
///
/// NEVER drops facts due to missing prices or insufficient wallet balance.
#[cfg(feature = "postgres")]
pub async fn ingest_usage_fact_step1(
    tx: &mut Transaction<'_, Postgres>,
    envelope: &UsageFactEnvelope,
    now: DateTime<Utc>,
) -> Result<IngestStep1Outcome, LedgerError> {
    let payload_digest = envelope.compute_payload_digest()?;

    let project_id = envelope
        .attribution
        .get("project_id")
        .and_then(|s| Uuid::parse_str(s).ok());
    let session_id = envelope
        .attribution
        .get("session_id")
        .and_then(|s| Uuid::parse_str(s).ok());
    let turn_id = envelope
        .attribution
        .get("turn_id")
        .and_then(|s| Uuid::parse_str(s).ok());
    let swarm_agent_id = envelope
        .attribution
        .get("swarm_agent_id")
        .and_then(|s| Uuid::parse_str(s).ok());
    let agent_role = envelope.attribution.get("agent_role").cloned();
    let usage_status_str = usage_status_to_str(envelope.usage_status);
    let attribution_json = serde_json::to_value(&envelope.attribution)
        .map_err(|e| LedgerError::InvalidInput(format!("attribution serialize failed: {e}")))?;

    let inserted = sqlx::query(
        r#"
        INSERT INTO billing_usage_facts (
            event_id, operation_id, attempt_id, reservation_id, payload_digest,
            tenant_id, space_id, user_id, app_id, project_id, session_id, turn_id,
            swarm_agent_id, agent_role, resource_kind, provider, model_key, adapter_version,
            provider_request_id, tenant_billable, usage_status, raw_usage, normalized_metrics,
            attribution, occurred_at, settled_status, recorded_at
        )
        VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8, $9, $10, $11, $12,
            $13, $14, $15, $16, $17, $18,
            $19, $20, $21, $22, '[]'::jsonb,
            $23, $24, 'ACCEPTED', $25
        )
        ON CONFLICT (event_id) DO NOTHING
        RETURNING event_id, operation_id, attempt_id, reservation_id, payload_digest,
                  tenant_id, space_id, user_id, app_id, project_id, session_id, turn_id,
                  swarm_agent_id, agent_role, resource_kind, provider, model_key, adapter_version,
                  provider_request_id, tenant_billable, usage_status, raw_usage, normalized_metrics,
                  attribution, occurred_at, settled_status, charged_micro_credits,
                  provider_cost_micros, provider_cost_currency, cost_basis, cost_fx_rate_id,
                  reporting_currency, reporting_cost_micros, ledger_entry_id, recorded_at, settled_at
        "#,
    )
    .bind(envelope.event_id)
    .bind(envelope.operation_id)
    .bind(envelope.attempt_id)
    .bind(envelope.reservation_id)
    .bind(&payload_digest)
    .bind(&envelope.tenant_id)
    .bind(&envelope.space_id)
    .bind(&envelope.user_id)
    .bind(&envelope.app_id)
    .bind(project_id)
    .bind(session_id)
    .bind(turn_id)
    .bind(swarm_agent_id)
    .bind(&agent_role)
    .bind(&envelope.resource_kind)
    .bind(&envelope.provider)
    .bind(&envelope.model_key)
    .bind(&envelope.adapter_version)
    .bind(&envelope.provider_request_id)
    .bind(envelope.tenant_billable)
    .bind(usage_status_str)
    .bind(&envelope.raw_usage)
    .bind(&attribution_json)
    .bind(envelope.occurred_at)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some(row) = inserted {
        return Ok(IngestStep1Outcome {
            fact: row_to_usage_fact(row)?,
            deduplicated: false,
        });
    }

    // Event already existed: enforce payload_digest & tenant_id match (`T11`).
    let existing = get_usage_fact_by_id(tx, envelope.event_id)
        .await?
        .ok_or(LedgerError::UsageFactNotFound {
            event_id: envelope.event_id,
        })?;

    if existing.tenant_id != envelope.tenant_id || existing.payload_digest != payload_digest {
        return Err(LedgerError::IdempotencyConflict {
            idempotency_key: envelope.event_id.to_string(),
        });
    }

    Ok(IngestStep1Outcome {
        fact: existing,
        deduplicated: true,
    })
}

/// Step 2 of decoupled usage settlement (`T03`, `T05`, `T08`, `T10`, `T11`):
/// - Normalizes & evaluates dual-track pricing via `warpin-metering`.
/// - Marks `PENDING_PRICING` if any positive metric lacks an active rule (never silently free).
/// - Marks `NEEDS_REVIEW` if `usage_status == UNCERTAIN`.
/// - Settles against attached reservation's FEFO buckets & original quota windows without
///   prematurely releasing remaining reserved budget (`T03`).
/// - Overflows any excess beyond reserved + available balance cleanly into `debt_micro_credits`
///   + `billing_deficit_records` + `FROZEN` wallet (`T10`).
/// - Fully idempotent per `event_id` (`T11`).
#[cfg(feature = "postgres")]
pub async fn settle_usage_fact_step2(
    tx: &mut Transaction<'_, Postgres>,
    req: SettleUsageFactRequest,
) -> Result<SettleUsageFactOutcome, LedgerError> {
    // First fetch tenant_id so we can acquire locks in strict Global Lock Order:
    // wallet (Step 1) -> reservation (Step 5) -> buckets (Step 6) -> quota windows (Step 7) -> usage_fact.
    let fact_meta: Option<(String,)> =
        sqlx::query_as("SELECT tenant_id FROM billing_usage_facts WHERE event_id = $1")
            .bind(req.event_id)
            .fetch_optional(&mut **tx)
            .await?;

    let (tenant_id,) = fact_meta.ok_or(LedgerError::UsageFactNotFound {
        event_id: req.event_id,
    })?;

    // Lock Order Step 1: wallet row lock (serializes all financial operations for this tenant,
    // including 100 concurrent replays of the same event_id in T11!).
    let wallet = lock_wallet_for_update(tx, &tenant_id).await?;

    let fact_row = sqlx::query(
        r#"
        SELECT event_id, operation_id, attempt_id, reservation_id, payload_digest,
               tenant_id, space_id, user_id, app_id, project_id, session_id, turn_id,
               swarm_agent_id, agent_role, resource_kind, provider, model_key, adapter_version,
               provider_request_id, tenant_billable, usage_status, raw_usage, normalized_metrics,
               attribution, occurred_at, settled_status, charged_micro_credits,
               provider_cost_micros, provider_cost_currency, cost_basis, cost_fx_rate_id,
               reporting_currency, reporting_cost_micros, ledger_entry_id, recorded_at, settled_at
          FROM billing_usage_facts
         WHERE event_id = $1
           FOR UPDATE
        "#,
    )
    .bind(req.event_id)
    .fetch_one(&mut **tx)
    .await?;

    let fact = row_to_usage_fact(fact_row)?;

    if matches!(
        fact.settled_status,
        FactSettledStatus::Settled | FactSettledStatus::ZeroCharge
    ) {
        return Ok(SettleUsageFactOutcome {
            fact,
            already_settled: true,
            settled_from_reservation: MicroCredits::ZERO,
            settled_from_available: MicroCredits::ZERO,
            recorded_deficit: MicroCredits::ZERO,
            missing_rules: Vec::new(),
        });
    }

    let envelope = fact_to_envelope(&fact)?;
    let rules = load_candidate_price_rules(
        tx,
        &fact.tenant_id,
        &fact.resource_kind,
        &fact.provider,
        &fact.model_key,
        fact.occurred_at,
    )
    .await?;

    let (normalized, valuation) = normalize_and_evaluate_dual_track(&envelope, &rules)?;
    let normalized_json = serde_json::to_value(&normalized.metrics)
        .map_err(|e| LedgerError::Internal(format!("serialize normalized_metrics: {e}")))?;

    match valuation.status {
        ValuationStatus::UncertainUsage => {
            let updated = update_fact_non_settled_status(
                tx,
                fact.event_id,
                FactSettledStatus::NeedsReview,
                "UNCERTAIN",
                &normalized_json,
            )
            .await?;
            return Ok(SettleUsageFactOutcome {
                fact: updated,
                already_settled: false,
                settled_from_reservation: MicroCredits::ZERO,
                settled_from_available: MicroCredits::ZERO,
                recorded_deficit: MicroCredits::ZERO,
                missing_rules: Vec::new(),
            });
        }
        ValuationStatus::PendingPricing => {
            let updated = update_fact_non_settled_status(
                tx,
                fact.event_id,
                FactSettledStatus::PendingPricing,
                usage_status_to_str(normalized.usage_status),
                &normalized_json,
            )
            .await?;
            return Ok(SettleUsageFactOutcome {
                fact: updated,
                already_settled: false,
                settled_from_reservation: MicroCredits::ZERO,
                settled_from_available: MicroCredits::ZERO,
                recorded_deficit: MicroCredits::ZERO,
                missing_rules: valuation.missing_rules,
            });
        }
        ValuationStatus::Valued => {}
    }

    // FX conversion for provider cost
    let provider_currency = valuation
        .provider_cost_currency
        .clone()
        .unwrap_or_else(|| req.reporting_currency.clone());
    let fx_snapshots = load_active_fx_rates(tx, fact.occurred_at).await?;
    let (cost_fx_rate_id, reporting_cost_micros) = if valuation.provider_cost_micros.as_i64() > 0 {
        let conv = convert_to_reporting_currency(
            valuation.provider_cost_micros,
            &provider_currency,
            &req.reporting_currency,
            fact.occurred_at,
            &fx_snapshots,
        )?;
        (conv.fx_rate_id, conv.reporting_amount_micros)
    } else {
        (None, FiatMicros::ZERO)
    };

    // Persist per-metric cost lines idempotently
    for line in valuation
        .tenant_charge
        .lines
        .iter()
        .map(|l| (PriceTrack::TenantCharge, l))
        .chain(
            valuation
                .provider_cost
                .lines
                .iter()
                .map(|l| (PriceTrack::ProviderCost, l)),
        )
    {
        let (track, l) = line;
        sqlx::query(
            r#"
            INSERT INTO billing_usage_cost_lines (
                line_id, event_id, tenant_id, track, metric_key, quantity, price_id,
                rate_numerator, rate_denominator, rounding, currency, amount_micros, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            ON CONFLICT (event_id, track, metric_key) DO NOTHING
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(fact.event_id)
        .bind(&fact.tenant_id)
        .bind(price_track_to_str(track))
        .bind(&l.metric_key)
        .bind(l.quantity)
        .bind(l.price_id)
        .bind(l.rate.numerator)
        .bind(l.rate.denominator)
        .bind(rounding_mode_to_str(l.rounding))
        .bind(l.currency.as_str())
        .bind(l.amount_micros)
        .bind(req.now)
        .execute(&mut **tx)
        .await?;
    }

    let charge = valuation.tenant_charge_micro_credits;
    if charge.as_i64() == 0 {
        if let Some(res_id) = fact.reservation_id {
            // Lock Order Step 5: enforce reservation tenant ownership even on zero-charge settlements.
            let _res = lock_reservation_for_update(tx, &fact.tenant_id, res_id).await?;
            sqlx::query(
                r#"
                INSERT INTO billing_reservation_settlements (reservation_id, event_id, settled_micro_credits, created_at)
                VALUES ($1, $2, 0, $3)
                ON CONFLICT (reservation_id, event_id) DO NOTHING
                "#,
            )
            .bind(res_id)
            .bind(fact.event_id)
            .bind(req.now)
            .execute(&mut **tx)
            .await?;
        }

        let updated = update_fact_settled(
            tx,
            fact.event_id,
            FactSettledStatus::ZeroCharge,
            usage_status_to_str(normalized.usage_status),
            &normalized_json,
            MicroCredits::ZERO,
            valuation.provider_cost_micros,
            provider_currency.as_str(),
            cost_fx_rate_id,
            req.reporting_currency.as_str(),
            reporting_cost_micros,
            None,
            req.now,
        )
        .await?;

        return Ok(SettleUsageFactOutcome {
            fact: updated,
            already_settled: false,
            settled_from_reservation: MicroCredits::ZERO,
            settled_from_available: MicroCredits::ZERO,
            recorded_deficit: MicroCredits::ZERO,
            missing_rules: Vec::new(),
        });
    }

    // Charge > 0: settle against reservation (if attached & has remaining frozen funds), then
    // available FEFO buckets, then overflow into debt_micro_credits + FROZEN wallet.
    let mut from_reservation: i64 = 0;
    let mut postings: Vec<PostingSpec> = Vec::new();
    let mut settled_reservation_id: Option<Uuid> = None;

    if let Some(res_id) = fact.reservation_id {
        // Lock Order Step 5: reservation row lock
        let res = lock_reservation_for_update(tx, &fact.tenant_id, res_id).await?;

        // Check reservation_settlements idempotency
        let existing_settle: Option<(i64,)> = sqlx::query_as(
            "SELECT settled_micro_credits FROM billing_reservation_settlements WHERE reservation_id = $1 AND event_id = $2",
        )
        .bind(res_id)
        .bind(fact.event_id)
        .fetch_optional(&mut **tx)
        .await?;

        if existing_settle.is_some() {
            return Ok(SettleUsageFactOutcome {
                fact,
                already_settled: true,
                settled_from_reservation: MicroCredits::ZERO,
                settled_from_available: MicroCredits::ZERO,
                recorded_deficit: MicroCredits::ZERO,
                missing_rules: Vec::new(),
            });
        }

        let res_remaining = res.reserved_micro_credits.as_i64()
            - res.settled_micro_credits.as_i64()
            - res.released_micro_credits.as_i64();

        let target_from_res = charge.as_i64().min(res_remaining.max(0));
        if target_from_res > 0 {
            let allocs = lock_reservation_bucket_allocations(tx, &fact.tenant_id, res_id).await?;
            let mut need = target_from_res;
            for alloc in allocs {
                if need == 0 {
                    break;
                }
                let rem_alloc = alloc.allocated_micro_credits.as_i64()
                    - alloc.settled_micro_credits.as_i64()
                    - alloc.released_micro_credits.as_i64();
                let take = need.min(rem_alloc);
                if take <= 0 {
                    continue;
                }

                // Lock bucket row (even if expires_at <= now, authorized Turn settles per D02/T05!)
                let b_row = sqlx::query(
                    r#"
                    SELECT remaining_micro_credits, reserved_micro_credits
                      FROM billing_credit_buckets
                     WHERE bucket_id = $1
                       FOR UPDATE
                    "#,
                )
                .bind(alloc.bucket_id)
                .fetch_one(&mut **tx)
                .await?;
                let b_rem: i64 = b_row.try_get("remaining_micro_credits")?;
                let b_res: i64 = b_row.try_get("reserved_micro_credits")?;
                let new_b_rem = b_rem - take;
                let new_b_res = b_res - take;
                let new_b_status = if new_b_rem == 0 {
                    BucketStatus::Depleted
                } else {
                    BucketStatus::Active
                };

                sqlx::query(
                    r#"
                    UPDATE billing_credit_buckets
                       SET remaining_micro_credits = $2,
                           reserved_micro_credits = $3,
                           status = $4,
                           updated_at = $5
                     WHERE bucket_id = $1
                    "#,
                )
                .bind(alloc.bucket_id)
                .bind(new_b_rem)
                .bind(new_b_res)
                .bind(new_b_status.as_str())
                .bind(req.now)
                .execute(&mut **tx)
                .await?;

                sqlx::query(
                    r#"
                    UPDATE billing_reservation_bucket_allocations
                       SET settled_micro_credits = settled_micro_credits + $4
                     WHERE reservation_id = $1 AND bucket_id = $2 AND tenant_id = $3
                    "#,
                )
                .bind(res_id)
                .bind(alloc.bucket_id)
                .bind(&fact.tenant_id)
                .bind(take)
                .execute(&mut **tx)
                .await?;

                postings.push(PostingSpec::new(
                    PostingSpec::WALLET_FROZEN,
                    Some(alloc.bucket_id),
                    MicroCredits::new(-take),
                ));

                from_reservation += take;
                need -= take;
            }

            sqlx::query(
                r#"
                UPDATE billing_reservations
                   SET settled_micro_credits = settled_micro_credits + $2,
                       updated_at = $3
                 WHERE reservation_id = $1
                "#,
            )
            .bind(res_id)
            .bind(from_reservation)
            .bind(req.now)
            .execute(&mut **tx)
            .await?;
        }

        sqlx::query(
            r#"
            INSERT INTO billing_reservation_settlements (reservation_id, event_id, settled_micro_credits, created_at)
            VALUES ($1, $2, $3, $4)
            "#,
        )
        .bind(res_id)
        .bind(fact.event_id)
        .bind(from_reservation)
        .bind(req.now)
        .execute(&mut **tx)
        .await?;

        settled_reservation_id = Some(res_id);
    }

    let overrun = charge.as_i64() - from_reservation;
    let mut from_available: i64 = 0;
    let mut deficit: i64 = 0;

    if overrun > 0 {
        let (avail_slices, drained_mc) =
            deduct_live_available_buckets_up_to(tx, wallet.wallet_id, MicroCredits::new(overrun), req.now)
                .await?;
        from_available = drained_mc.as_i64();
        for s in avail_slices {
            postings.push(PostingSpec::new(
                PostingSpec::WALLET_AVAILABLE,
                Some(s.bucket_id),
                MicroCredits::new(-s.amount_micro_credits.as_i64()),
            ));
        }
        deficit = overrun - from_available;
        if deficit > 0 {
            postings.push(PostingSpec::new(
                PostingSpec::WALLET_DEBT,
                None,
                MicroCredits::new(-deficit),
            ));
        }
    }

    postings.push(PostingSpec::new("system:usage_consumption", None, charge));

    // Lock Order Step 7: Quota window settlement
    if let Some(res_id) = settled_reservation_id {
        settle_reservation_quotas(
            tx,
            res_id,
            MicroCredits::new(from_reservation),
            MicroCredits::new(overrun),
            req.now,
        )
        .await?;
    } else {
        let quota_ctx = QuotaSubjectContext {
            tenant_id: &fact.tenant_id,
            space_id: &fact.space_id,
            user_id: fact.user_id.as_deref().unwrap_or(""),
            app_id: fact.app_id.as_deref().unwrap_or(""),
        };
        record_unreserved_quota_usage(tx, &quota_ctx, charge, fact.occurred_at, req.now).await?;
    }

    // Update wallet balances
    let new_available = wallet
        .available_micro_credits
        .checked_sub(MicroCredits::new(from_available))?;
    let new_frozen = wallet
        .frozen_micro_credits
        .checked_sub(MicroCredits::new(from_reservation))?;
    let new_debt = wallet
        .debt_micro_credits
        .checked_add(MicroCredits::new(deficit))?;
    let new_status = if deficit > 0 {
        WalletStatus::Frozen
    } else {
        wallet.status
    };

    let updated_wallet = update_wallet_balances(
        tx,
        wallet.wallet_id,
        new_available,
        new_frozen,
        new_debt,
        new_status,
        req.now,
    )
    .await?;

    // Post balanced SETTLE ledger entry
    let settle_idem = format!("settle:{}", fact.event_id);
    let settle_digest = compute_jcs_sha256_hex(&serde_json::json!({
        "kind": "settle_usage_fact",
        "event_id": fact.event_id,
        "charge": charge,
        "from_reservation": from_reservation,
        "from_available": from_available,
        "deficit": deficit,
    }))?;

    let entry_out = post_balanced_entry(
        tx,
        PostBalancedEntryRequest {
            entry_id: None,
            idempotency_key: settle_idem,
            request_digest: Some(settle_digest),
            wallet_id: updated_wallet.wallet_id,
            tenant_id: updated_wallet.tenant_id.clone(),
            entry_type: LedgerEntryType::Settle,
            delta_available_micro_credits: MicroCredits::new(-from_available),
            delta_frozen_micro_credits: MicroCredits::new(-from_reservation),
            delta_debt_micro_credits: MicroCredits::new(deficit),
            balance_after_micro_credits: updated_wallet.available_micro_credits,
            frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
            debt_after_micro_credits: updated_wallet.debt_micro_credits,
            ref_type: "USAGE_FACT".to_string(),
            ref_id: fact.event_id.to_string(),
            actor_id: None,
            space_id: Some(fact.space_id.clone()),
            user_id: fact.user_id.clone(),
            session_id: fact.session_id,
            metadata: serde_json::json!({
                "reservation_id": fact.reservation_id,
                "resource_kind": fact.resource_kind,
                "provider": fact.provider,
                "model_key": fact.model_key,
            }),
            postings,
            created_at: req.now,
        },
    )
    .await?;

    if deficit > 0 {
        insert_deficit_record(
            tx,
            updated_wallet.wallet_id,
            &updated_wallet.tenant_id,
            DeficitSourceType::LateUsageOverrun,
            &fact.event_id.to_string(),
            MicroCredits::new(deficit),
            entry_out.entry.entry_id,
            req.now,
        )
        .await?;
    }

    let updated_fact = update_fact_settled(
        tx,
        fact.event_id,
        FactSettledStatus::Settled,
        usage_status_to_str(normalized.usage_status),
        &normalized_json,
        charge,
        valuation.provider_cost_micros,
        provider_currency.as_str(),
        cost_fx_rate_id,
        req.reporting_currency.as_str(),
        reporting_cost_micros,
        Some(entry_out.entry.entry_id),
        req.now,
    )
    .await?;

    Ok(SettleUsageFactOutcome {
        fact: updated_fact,
        already_settled: false,
        settled_from_reservation: MicroCredits::new(from_reservation),
        settled_from_available: MicroCredits::new(from_available),
        recorded_deficit: MicroCredits::new(deficit),
        missing_rules: Vec::new(),
    })
}

/// Explicitly finalizes a reservation, releasing all unconsumed bucket & quota allocations.
///
/// **Non-Resurrection Rule (`D02 / T05`)**: If any allocated bucket has `expires_at <= now` at
/// finalization time, its unconsumed portion is NEVER restored to `available_micro_credits`;
/// instead it is immediately written off via an `EXPIRE` double-entry (`wallet:frozen -amt /
/// system:expiry_forfeiture +amt`) and deducted from `bucket.remaining_micro_credits`.
#[cfg(feature = "postgres")]
pub async fn finalize_reservation(
    tx: &mut Transaction<'_, Postgres>,
    req: FinalizeReservationRequest,
) -> Result<FinalizeReservationOutcome, LedgerError> {
    // Lock Order Step 1: wallet row
    let mut wallet = lock_wallet_for_update(tx, &req.tenant_id).await?;
    // Lock Order Step 5: reservation row
    let reservation = lock_reservation_for_update(tx, &req.tenant_id, req.reservation_id).await?;

    if matches!(
        reservation.status,
        ReservationStatus::Settled | ReservationStatus::Released
    ) {
        return Ok(FinalizeReservationOutcome {
            reservation,
            released_to_available_micro_credits: MicroCredits::ZERO,
            expired_on_finalize_micro_credits: MicroCredits::ZERO,
            release_entry_id: None,
            expire_entry_id: None,
            already_finalized: true,
        });
    }

    // Lock Order Step 6: bucket allocations & buckets
    let allocs =
        lock_reservation_bucket_allocations(tx, &reservation.tenant_id, reservation.reservation_id)
            .await?;
    let mut total_release_live: i64 = 0;
    let mut total_expire_overdue: i64 = 0;
    let mut release_postings: Vec<PostingSpec> = Vec::new();
    let mut expire_postings: Vec<PostingSpec> = Vec::new();

    for alloc in allocs {
        let rem_alloc = alloc.allocated_micro_credits.as_i64()
            - alloc.settled_micro_credits.as_i64()
            - alloc.released_micro_credits.as_i64();
        if rem_alloc <= 0 {
            continue;
        }

        let b_row = sqlx::query(
            r#"
            SELECT remaining_micro_credits, reserved_micro_credits, expires_at
              FROM billing_credit_buckets
             WHERE bucket_id = $1
               FOR UPDATE
            "#,
        )
        .bind(alloc.bucket_id)
        .fetch_one(&mut **tx)
        .await?;

        let b_rem: i64 = b_row.try_get("remaining_micro_credits")?;
        let b_res: i64 = b_row.try_get("reserved_micro_credits")?;
        let b_exp: Option<DateTime<Utc>> = b_row.try_get("expires_at")?;

        let is_expired = b_exp.is_some_and(|exp| exp <= req.now);
        if is_expired {
            // T05: Expired bucket MUST NOT resurrect into available_micro_credits!
            let new_b_rem = b_rem - rem_alloc;
            let new_b_res = b_res - rem_alloc;
            let new_b_status = if new_b_rem == 0 {
                BucketStatus::Expired
            } else {
                BucketStatus::Active
            };
            sqlx::query(
                r#"
                UPDATE billing_credit_buckets
                   SET remaining_micro_credits = $2,
                       reserved_micro_credits = $3,
                       status = $4,
                       updated_at = $5
                 WHERE bucket_id = $1
                "#,
            )
            .bind(alloc.bucket_id)
            .bind(new_b_rem)
            .bind(new_b_res)
            .bind(new_b_status.as_str())
            .bind(req.now)
            .execute(&mut **tx)
            .await?;

            total_expire_overdue += rem_alloc;
            expire_postings.push(PostingSpec::new(
                PostingSpec::WALLET_FROZEN,
                Some(alloc.bucket_id),
                MicroCredits::new(-rem_alloc),
            ));
        } else {
            let new_b_res = b_res - rem_alloc;
            sqlx::query(
                r#"
                UPDATE billing_credit_buckets
                   SET reserved_micro_credits = $2,
                       updated_at = $3
                 WHERE bucket_id = $1
                "#,
            )
            .bind(alloc.bucket_id)
            .bind(new_b_res)
            .bind(req.now)
            .execute(&mut **tx)
            .await?;

            total_release_live += rem_alloc;
            release_postings.push(PostingSpec::new(
                PostingSpec::WALLET_FROZEN,
                Some(alloc.bucket_id),
                MicroCredits::new(-rem_alloc),
            ));
            release_postings.push(PostingSpec::new(
                PostingSpec::WALLET_AVAILABLE,
                Some(alloc.bucket_id),
                MicroCredits::new(rem_alloc),
            ));
        }

        sqlx::query(
            r#"
            UPDATE billing_reservation_bucket_allocations
               SET released_micro_credits = released_micro_credits + $4
             WHERE reservation_id = $1 AND bucket_id = $2 AND tenant_id = $3
            "#,
        )
        .bind(reservation.reservation_id)
        .bind(alloc.bucket_id)
        .bind(&reservation.tenant_id)
        .bind(rem_alloc)
        .execute(&mut **tx)
        .await?;
    }

    // Lock Order Step 7: Release unconsumed quota allocations on their original windows
    release_reservation_quotas(tx, reservation.reservation_id, req.now).await?;

    let mut release_entry_id = None;
    let mut expire_entry_id = None;

    if total_release_live > 0 {
        let rel_mc = MicroCredits::new(total_release_live);
        let new_avail = wallet.available_micro_credits.checked_add(rel_mc)?;
        let new_frozen = wallet.frozen_micro_credits.checked_sub(rel_mc)?;
        wallet = update_wallet_balances(
            tx,
            wallet.wallet_id,
            new_avail,
            new_frozen,
            wallet.debt_micro_credits,
            wallet.status,
            req.now,
        )
        .await?;

        let rel_idem = format!("release:{}", reservation.reservation_id);
        let rel_digest = compute_jcs_sha256_hex(&serde_json::json!({
            "kind": "release_reservation",
            "reservation_id": reservation.reservation_id,
            "amount": rel_mc,
        }))?;

        let out = post_balanced_entry(
            tx,
            PostBalancedEntryRequest {
                entry_id: None,
                idempotency_key: rel_idem,
                request_digest: Some(rel_digest),
                wallet_id: wallet.wallet_id,
                tenant_id: wallet.tenant_id.clone(),
                entry_type: LedgerEntryType::Release,
                delta_available_micro_credits: rel_mc,
                delta_frozen_micro_credits: MicroCredits::new(-total_release_live),
                delta_debt_micro_credits: MicroCredits::ZERO,
                balance_after_micro_credits: wallet.available_micro_credits,
                frozen_after_micro_credits: wallet.frozen_micro_credits,
                debt_after_micro_credits: wallet.debt_micro_credits,
                ref_type: "RESERVATION_RELEASE".to_string(),
                ref_id: reservation.reservation_id.to_string(),
                actor_id: req.actor_id.clone(),
                space_id: if reservation.space_id.is_empty() {
                    None
                } else {
                    Some(reservation.space_id.clone())
                },
                user_id: if reservation.user_id.is_empty() {
                    None
                } else {
                    Some(reservation.user_id.clone())
                },
                session_id: reservation.session_id,
                metadata: serde_json::json!({}),
                postings: release_postings,
                created_at: req.now,
            },
        )
        .await?;
        release_entry_id = Some(out.entry.entry_id);
    }

    if total_expire_overdue > 0 {
        let exp_mc = MicroCredits::new(total_expire_overdue);
        let new_frozen = wallet.frozen_micro_credits.checked_sub(exp_mc)?;
        // Notice: wallet.available_micro_credits is intentionally UNCHANGED!
        wallet = update_wallet_balances(
            tx,
            wallet.wallet_id,
            wallet.available_micro_credits,
            new_frozen,
            wallet.debt_micro_credits,
            wallet.status,
            req.now,
        )
        .await?;

        expire_postings.push(PostingSpec::new("system:expiry_forfeiture", None, exp_mc));
        let exp_idem = format!("expire_on_finalize:{}", reservation.reservation_id);
        let exp_digest = compute_jcs_sha256_hex(&serde_json::json!({
            "kind": "expire_on_finalize",
            "reservation_id": reservation.reservation_id,
            "amount": exp_mc,
        }))?;

        let out = post_balanced_entry(
            tx,
            PostBalancedEntryRequest {
                entry_id: None,
                idempotency_key: exp_idem,
                request_digest: Some(exp_digest),
                wallet_id: wallet.wallet_id,
                tenant_id: wallet.tenant_id.clone(),
                entry_type: LedgerEntryType::Expire,
                delta_available_micro_credits: MicroCredits::ZERO,
                delta_frozen_micro_credits: MicroCredits::new(-total_expire_overdue),
                delta_debt_micro_credits: MicroCredits::ZERO,
                balance_after_micro_credits: wallet.available_micro_credits,
                frozen_after_micro_credits: wallet.frozen_micro_credits,
                debt_after_micro_credits: wallet.debt_micro_credits,
                ref_type: "RESERVATION_EXPIRE_ON_FINALIZE".to_string(),
                ref_id: reservation.reservation_id.to_string(),
                actor_id: req.actor_id,
                space_id: if reservation.space_id.is_empty() {
                    None
                } else {
                    Some(reservation.space_id.clone())
                },
                user_id: if reservation.user_id.is_empty() {
                    None
                } else {
                    Some(reservation.user_id.clone())
                },
                session_id: reservation.session_id,
                metadata: serde_json::json!({ "expired_during_reservation": true }),
                postings: expire_postings,
                created_at: req.now,
            },
        )
        .await?;
        expire_entry_id = Some(out.entry.entry_id);
    }

    let total_unconsumed = total_release_live + total_expire_overdue;
    let final_status = if reservation.settled_micro_credits.as_i64() > 0 {
        ReservationStatus::Settled
    } else {
        ReservationStatus::Released
    };

    let updated_row = sqlx::query(
        r#"
        UPDATE billing_reservations
           SET released_micro_credits = released_micro_credits + $2,
               status = $3,
               updated_at = $4
         WHERE reservation_id = $1
        RETURNING reservation_id, idempotency_key, request_digest, wallet_id, tenant_id,
                  space_id, user_id, app_id, session_id, turn_id, purpose, lease_epoch,
                  reserved_micro_credits, settled_micro_credits, released_micro_credits,
                  status, lease_expires_at, created_at, updated_at
        "#,
    )
    .bind(reservation.reservation_id)
    .bind(total_unconsumed)
    .bind(final_status.as_str())
    .bind(req.now)
    .fetch_one(&mut **tx)
    .await?;

    Ok(FinalizeReservationOutcome {
        reservation: row_to_reservation(updated_row)?,
        released_to_available_micro_credits: MicroCredits::new(total_release_live),
        expired_on_finalize_micro_credits: MicroCredits::new(total_expire_overdue),
        release_entry_id,
        expire_entry_id,
        already_finalized: false,
    })
}

/// Transitions overdue `ACTIVE` reservations (`lease_expires_at <= now`) to `EXPIRED_REVIEW`
/// WITHOUT blindly releasing held funds (`T04`).
#[cfg(feature = "postgres")]
pub async fn mark_stale_reservations_for_review(
    tx: &mut Transaction<'_, Postgres>,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<BillingReservation>, LedgerError> {
    let lim = if limit <= 0 { 100 } else { limit };
    let rows = sqlx::query(
        r#"
        UPDATE billing_reservations
           SET status = 'EXPIRED_REVIEW',
               updated_at = $1
         WHERE reservation_id IN (
             SELECT reservation_id
               FROM billing_reservations
              WHERE status = 'ACTIVE'
                AND lease_expires_at <= $1
              ORDER BY lease_expires_at ASC
              LIMIT $2
                FOR UPDATE SKIP LOCKED
         )
        RETURNING reservation_id, idempotency_key, request_digest, wallet_id, tenant_id,
                  space_id, user_id, app_id, session_id, turn_id, purpose, lease_epoch,
                  reserved_micro_credits, settled_micro_credits, released_micro_credits,
                  status, lease_expires_at, created_at, updated_at
        "#,
    )
    .bind(now)
    .bind(lim)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_reservation(row)?);
    }
    Ok(out)
}

/// Fetches a reservation by `(tenant_id, reservation_id)`.
#[cfg(feature = "postgres")]
pub async fn get_reservation(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    reservation_id: Uuid,
) -> Result<Option<BillingReservation>, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT reservation_id, idempotency_key, request_digest, wallet_id, tenant_id,
               space_id, user_id, app_id, session_id, turn_id, purpose, lease_epoch,
               reserved_micro_credits, settled_micro_credits, released_micro_credits,
               status, lease_expires_at, created_at, updated_at
          FROM billing_reservations
         WHERE tenant_id = $1 AND reservation_id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(reservation_id)
    .fetch_optional(&mut **tx)
    .await?;

    row.map(row_to_reservation).transpose()
}

/// Fetches a usage fact by `event_id`.
#[cfg(feature = "postgres")]
pub async fn get_usage_fact_by_id(
    tx: &mut Transaction<'_, Postgres>,
    event_id: Uuid,
) -> Result<Option<UsageFactRecord>, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT event_id, operation_id, attempt_id, reservation_id, payload_digest,
               tenant_id, space_id, user_id, app_id, project_id, session_id, turn_id,
               swarm_agent_id, agent_role, resource_kind, provider, model_key, adapter_version,
               provider_request_id, tenant_billable, usage_status, raw_usage, normalized_metrics,
               attribution, occurred_at, settled_status, charged_micro_credits,
               provider_cost_micros, provider_cost_currency, cost_basis, cost_fx_rate_id,
               reporting_currency, reporting_cost_micros, ledger_entry_id, recorded_at, settled_at
          FROM billing_usage_facts
         WHERE event_id = $1
        "#,
    )
    .bind(event_id)
    .fetch_optional(&mut **tx)
    .await?;

    row.map(row_to_usage_fact).transpose()
}

#[cfg(feature = "postgres")]
async fn get_reservation_by_idempotency_key(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    idempotency_key: &str,
) -> Result<Option<BillingReservation>, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT reservation_id, idempotency_key, request_digest, wallet_id, tenant_id,
               space_id, user_id, app_id, session_id, turn_id, purpose, lease_epoch,
               reserved_micro_credits, settled_micro_credits, released_micro_credits,
               status, lease_expires_at, created_at, updated_at
          FROM billing_reservations
         WHERE tenant_id = $1 AND idempotency_key = $2
        "#,
    )
    .bind(tenant_id)
    .bind(idempotency_key)
    .fetch_optional(&mut **tx)
    .await?;

    row.map(row_to_reservation).transpose()
}

#[cfg(feature = "postgres")]
async fn lock_reservation_for_update(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    reservation_id: Uuid,
) -> Result<BillingReservation, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT reservation_id, idempotency_key, request_digest, wallet_id, tenant_id,
               space_id, user_id, app_id, session_id, turn_id, purpose, lease_epoch,
               reserved_micro_credits, settled_micro_credits, released_micro_credits,
               status, lease_expires_at, created_at, updated_at
          FROM billing_reservations
         WHERE tenant_id = $1 AND reservation_id = $2
           FOR UPDATE
        "#,
    )
    .bind(tenant_id)
    .bind(reservation_id)
    .fetch_optional(&mut **tx)
    .await?;

    match row {
        Some(r) => row_to_reservation(r),
        None => Err(LedgerError::ReservationNotFound { reservation_id }),
    }
}

#[cfg(feature = "postgres")]
async fn lock_reservation_bucket_allocations(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    reservation_id: Uuid,
) -> Result<Vec<ReservationBucketAllocation>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT reservation_id, bucket_id, tenant_id, allocated_micro_credits,
               settled_micro_credits, released_micro_credits, fefo_order
          FROM billing_reservation_bucket_allocations
         WHERE reservation_id = $1 AND tenant_id = $2
         ORDER BY fefo_order ASC, bucket_id ASC
           FOR UPDATE
        "#,
    )
    .bind(reservation_id)
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_bucket_allocation(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
async fn list_reservation_bucket_allocations(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    reservation_id: Uuid,
) -> Result<Vec<ReservationBucketAllocation>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT reservation_id, bucket_id, tenant_id, allocated_micro_credits,
               settled_micro_credits, released_micro_credits, fefo_order
          FROM billing_reservation_bucket_allocations
         WHERE reservation_id = $1 AND tenant_id = $2
         ORDER BY fefo_order ASC, bucket_id ASC
        "#,
    )
    .bind(reservation_id)
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_bucket_allocation(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
async fn update_fact_non_settled_status(
    tx: &mut Transaction<'_, Postgres>,
    event_id: Uuid,
    settled_status: FactSettledStatus,
    usage_status: &str,
    normalized_metrics: &serde_json::Value,
) -> Result<UsageFactRecord, LedgerError> {
    let row = sqlx::query(
        r#"
        UPDATE billing_usage_facts
           SET settled_status = $2,
               usage_status = $3,
               normalized_metrics = $4
         WHERE event_id = $1
        RETURNING event_id, operation_id, attempt_id, reservation_id, payload_digest,
                  tenant_id, space_id, user_id, app_id, project_id, session_id, turn_id,
                  swarm_agent_id, agent_role, resource_kind, provider, model_key, adapter_version,
                  provider_request_id, tenant_billable, usage_status, raw_usage, normalized_metrics,
                  attribution, occurred_at, settled_status, charged_micro_credits,
                  provider_cost_micros, provider_cost_currency, cost_basis, cost_fx_rate_id,
                  reporting_currency, reporting_cost_micros, ledger_entry_id, recorded_at, settled_at
        "#,
    )
    .bind(event_id)
    .bind(settled_status.as_str())
    .bind(usage_status)
    .bind(normalized_metrics)
    .fetch_one(&mut **tx)
    .await?;

    row_to_usage_fact(row)
}

#[cfg(feature = "postgres")]
#[allow(clippy::too_many_arguments)]
async fn update_fact_settled(
    tx: &mut Transaction<'_, Postgres>,
    event_id: Uuid,
    settled_status: FactSettledStatus,
    usage_status: &str,
    normalized_metrics: &serde_json::Value,
    charged_micro_credits: MicroCredits,
    provider_cost_micros: FiatMicros,
    provider_cost_currency: &str,
    cost_fx_rate_id: Option<Uuid>,
    reporting_currency: &str,
    reporting_cost_micros: FiatMicros,
    ledger_entry_id: Option<Uuid>,
    settled_at: DateTime<Utc>,
) -> Result<UsageFactRecord, LedgerError> {
    let row = sqlx::query(
        r#"
        UPDATE billing_usage_facts
           SET settled_status = $2,
               usage_status = $3,
               normalized_metrics = $4,
               charged_micro_credits = $5,
               provider_cost_micros = $6,
               provider_cost_currency = $7,
               cost_fx_rate_id = $8,
               reporting_currency = $9,
               reporting_cost_micros = $10,
               ledger_entry_id = $11,
               settled_at = $12
         WHERE event_id = $1
        RETURNING event_id, operation_id, attempt_id, reservation_id, payload_digest,
                  tenant_id, space_id, user_id, app_id, project_id, session_id, turn_id,
                  swarm_agent_id, agent_role, resource_kind, provider, model_key, adapter_version,
                  provider_request_id, tenant_billable, usage_status, raw_usage, normalized_metrics,
                  attribution, occurred_at, settled_status, charged_micro_credits,
                  provider_cost_micros, provider_cost_currency, cost_basis, cost_fx_rate_id,
                  reporting_currency, reporting_cost_micros, ledger_entry_id, recorded_at, settled_at
        "#,
    )
    .bind(event_id)
    .bind(settled_status.as_str())
    .bind(usage_status)
    .bind(normalized_metrics)
    .bind(charged_micro_credits.as_i64())
    .bind(provider_cost_micros.as_i64())
    .bind(provider_cost_currency)
    .bind(cost_fx_rate_id)
    .bind(reporting_currency)
    .bind(reporting_cost_micros.as_i64())
    .bind(ledger_entry_id)
    .bind(settled_at)
    .fetch_one(&mut **tx)
    .await?;

    row_to_usage_fact(row)
}

#[cfg(feature = "postgres")]
fn usage_status_to_str(status: UsageStatus) -> &'static str {
    match status {
        UsageStatus::Exact => "EXACT",
        UsageStatus::Estimated => "ESTIMATED",
        UsageStatus::Uncertain => "UNCERTAIN",
    }
}

#[cfg(feature = "postgres")]
fn fact_to_envelope(fact: &UsageFactRecord) -> Result<UsageFactEnvelope, LedgerError> {
    let usage_status = match fact.usage_status.as_str() {
        "EXACT" | "CONFIRMED" => UsageStatus::Exact,
        "ESTIMATED" | "ESTIMATED_FALLBACK" => UsageStatus::Estimated,
        "UNCERTAIN" => UsageStatus::Uncertain,
        other => {
            return Err(LedgerError::InvalidInput(format!(
                "unknown usage_status '{other}'"
            )));
        }
    };
    let attribution: BTreeMap<String, String> =
        serde_json::from_value(fact.attribution.clone()).unwrap_or_default();

    Ok(UsageFactEnvelope {
        event_id: fact.event_id,
        operation_id: fact.operation_id,
        attempt_id: fact.attempt_id,
        reservation_id: fact.reservation_id,
        tenant_id: fact.tenant_id.clone(),
        space_id: fact.space_id.clone(),
        user_id: fact.user_id.clone(),
        app_id: fact.app_id.clone(),
        resource_kind: fact.resource_kind.clone(),
        provider: fact.provider.clone(),
        model_key: fact.model_key.clone(),
        adapter_version: fact.adapter_version.clone(),
        provider_request_id: fact.provider_request_id.clone(),
        tenant_billable: fact.tenant_billable,
        usage_status,
        raw_usage: fact.raw_usage.clone(),
        occurred_at: fact.occurred_at,
        attribution,
    })
}

#[cfg(feature = "postgres")]
fn row_to_reservation(row: sqlx::postgres::PgRow) -> Result<BillingReservation, LedgerError> {
    let purpose_str: String = row.try_get("purpose")?;
    let status_str: String = row.try_get("status")?;
    Ok(BillingReservation {
        reservation_id: row.try_get("reservation_id")?,
        idempotency_key: row.try_get("idempotency_key")?,
        request_digest: row.try_get("request_digest")?,
        wallet_id: row.try_get("wallet_id")?,
        tenant_id: row.try_get("tenant_id")?,
        space_id: row.try_get("space_id")?,
        user_id: row.try_get("user_id")?,
        app_id: row.try_get("app_id")?,
        session_id: row.try_get("session_id")?,
        turn_id: row.try_get("turn_id")?,
        purpose: purpose_str.parse()?,
        lease_epoch: row.try_get("lease_epoch")?,
        reserved_micro_credits: MicroCredits::new(row.try_get("reserved_micro_credits")?),
        settled_micro_credits: MicroCredits::new(row.try_get("settled_micro_credits")?),
        released_micro_credits: MicroCredits::new(row.try_get("released_micro_credits")?),
        status: status_str.parse()?,
        lease_expires_at: row.try_get("lease_expires_at")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

#[cfg(feature = "postgres")]
fn row_to_bucket_allocation(
    row: sqlx::postgres::PgRow,
) -> Result<ReservationBucketAllocation, LedgerError> {
    Ok(ReservationBucketAllocation {
        reservation_id: row.try_get("reservation_id")?,
        bucket_id: row.try_get("bucket_id")?,
        tenant_id: row.try_get("tenant_id")?,
        allocated_micro_credits: MicroCredits::new(row.try_get("allocated_micro_credits")?),
        settled_micro_credits: MicroCredits::new(row.try_get("settled_micro_credits")?),
        released_micro_credits: MicroCredits::new(row.try_get("released_micro_credits")?),
        fefo_order: row.try_get("fefo_order")?,
    })
}

#[cfg(feature = "postgres")]
fn row_to_usage_fact(row: sqlx::postgres::PgRow) -> Result<UsageFactRecord, LedgerError> {
    let settled_str: String = row.try_get("settled_status")?;
    let prov_cur: String = row.try_get("provider_cost_currency")?;
    let rep_cur: String = row.try_get("reporting_currency")?;
    Ok(UsageFactRecord {
        event_id: row.try_get("event_id")?,
        operation_id: row.try_get("operation_id")?,
        attempt_id: row.try_get("attempt_id")?,
        reservation_id: row.try_get("reservation_id")?,
        payload_digest: row.try_get("payload_digest")?,
        tenant_id: row.try_get("tenant_id")?,
        space_id: row.try_get("space_id")?,
        user_id: row.try_get("user_id")?,
        app_id: row.try_get("app_id")?,
        project_id: row.try_get("project_id")?,
        session_id: row.try_get("session_id")?,
        turn_id: row.try_get("turn_id")?,
        swarm_agent_id: row.try_get("swarm_agent_id")?,
        agent_role: row.try_get("agent_role")?,
        resource_kind: row.try_get("resource_kind")?,
        provider: row.try_get("provider")?,
        model_key: row.try_get("model_key")?,
        adapter_version: row.try_get("adapter_version")?,
        provider_request_id: row.try_get("provider_request_id")?,
        tenant_billable: row.try_get("tenant_billable")?,
        usage_status: row.try_get("usage_status")?,
        raw_usage: row.try_get("raw_usage")?,
        normalized_metrics: row.try_get("normalized_metrics")?,
        attribution: row.try_get("attribution")?,
        occurred_at: row.try_get("occurred_at")?,
        settled_status: settled_str.parse()?,
        charged_micro_credits: MicroCredits::new(row.try_get("charged_micro_credits")?),
        provider_cost_micros: FiatMicros::new(row.try_get("provider_cost_micros")?),
        provider_cost_currency: CurrencyCode::new(prov_cur)?,
        cost_basis: row.try_get("cost_basis")?,
        cost_fx_rate_id: row.try_get("cost_fx_rate_id")?,
        reporting_currency: CurrencyCode::new(rep_cur)?,
        reporting_cost_micros: FiatMicros::new(row.try_get("reporting_cost_micros")?),
        ledger_entry_id: row.try_get("ledger_entry_id")?,
        recorded_at: row.try_get("recorded_at")?,
        settled_at: row.try_get("settled_at")?,
    })
}
