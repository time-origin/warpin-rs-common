//! 4-status orthogonal recharge orders, SKU catalog, admin topup (with optional SKU bonus),
//! admin grant, and 4-tuple payment webhook deduplication (`D2 / R09 / R10`).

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
    CurrencyCode, FiatMicros, MicroCredits, compute_jcs_sha256_hex, convert_to_reporting_currency,
};

#[cfg(feature = "postgres")]
use crate::bucket::{CreateBucketRequest, create_credit_bucket};
#[cfg(feature = "postgres")]
use crate::deficit::repay_debt_on_credit;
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
    BillingRegion, BillingWallet, BucketSourceType, BucketType, LedgerEntryType,
    PaymentWebhookEventRecord, PostingSpec, RechargeOrder, TopupSku, WalletStatus,
};
#[cfg(feature = "postgres")]
use crate::wallet::{lock_wallet_for_update, update_wallet_balances};

/// Request to create or update a topup SKU.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct UpsertTopupSkuRequest {
    pub sku_code: String,
    pub billing_region: BillingRegion,
    pub name: String,
    pub currency: CurrencyCode,
    pub price_fiat_micros: FiatMicros,
    pub tax_inclusive: bool,
    pub base_micro_credits: MicroCredits,
    pub bonus_micro_credits: MicroCredits,
    pub bonus_valid_days: Option<i32>,
    pub status: String,
    pub sort_order: i32,
    pub now: DateTime<Utc>,
}

/// Request for V1 back-office admin topup (supports optional SKU binding and bonus credits).
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct AdminTopupRequest {
    pub tenant_id: String,
    pub idempotency_key: String,
    pub order_no: Option<String>,
    pub sku_id: Option<Uuid>,
    pub channel: String,
    pub currency: CurrencyCode,
    pub reporting_currency: CurrencyCode,
    pub gross_amount_fiat_micros: FiatMicros,
    pub tax_amount_fiat_micros: FiatMicros,
    pub channel_fee_fiat_micros: FiatMicros,
    pub paid_micro_credits: MicroCredits,
    pub bonus_micro_credits: MicroCredits,
    pub bonus_valid_days: Option<i32>,
    pub created_by: String,
    pub note: String,
    pub now: DateTime<Utc>,
}

/// Outcome of [`admin_topup_with_optional_sku_bonus`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminTopupOutcome {
    pub order: RechargeOrder,
    pub wallet: BillingWallet,
    pub paid_bucket_id: Option<Uuid>,
    pub bonus_bucket_id: Option<Uuid>,
    pub ledger_entry_id: Uuid,
    pub debt_repaid_micro_credits: MicroCredits,
    pub wallet_unfrozen: bool,
    pub idempotent_replay: bool,
}

/// Request for V1 administrator targeted bonus grant (`ADMIN_GRANT`).
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct AdminGrantRequest {
    pub tenant_id: String,
    pub idempotency_key: String,
    pub amount_micro_credits: MicroCredits,
    pub expires_at: Option<DateTime<Utc>>,
    pub reason: String,
    pub actor_id: String,
    pub repay_open_debt: bool,
    pub now: DateTime<Utc>,
}

/// Outcome of [`admin_grant`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGrantOutcome {
    pub wallet: BillingWallet,
    pub bucket_id: Option<Uuid>,
    pub ledger_entry_id: Uuid,
    pub granted_micro_credits: MicroCredits,
    pub debt_repaid_micro_credits: MicroCredits,
    pub wallet_unfrozen: bool,
    pub idempotent_replay: bool,
}

/// Request to record an incoming payment webhook event under 4-tuple deduplication.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct RecordWebhookEventRequest {
    pub provider: String,
    pub merchant_account: String,
    pub environment: String,
    pub event_type: String,
    pub provider_event_id: String,
    pub order_no: Option<String>,
    pub provider_trade_no: Option<String>,
    pub raw_payload: serde_json::Value,
    pub now: DateTime<Utc>,
}

/// Outcome of [`record_webhook_event_idempotent`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookRecordOutcome {
    pub record: PaymentWebhookEventRecord,
    pub deduplicated: bool,
}

/// Creates or updates a topup SKU.
#[cfg(feature = "postgres")]
pub async fn upsert_topup_sku(
    tx: &mut Transaction<'_, Postgres>,
    req: UpsertTopupSkuRequest,
) -> Result<TopupSku, LedgerError> {
    if req.sku_code.trim().is_empty() || req.name.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "sku_code and name must not be empty".to_string(),
        ));
    }
    if req.price_fiat_micros.as_i64() <= 0 || req.base_micro_credits.as_i64() <= 0 {
        return Err(LedgerError::InvalidInput(
            "SKU price_fiat_micros and base_micro_credits must be positive".to_string(),
        ));
    }
    if req.bonus_micro_credits.as_i64() < 0 {
        return Err(LedgerError::InvalidInput(
            "SKU bonus_micro_credits must be non-negative".to_string(),
        ));
    }

    let sku_id = Uuid::new_v4();
    let row = sqlx::query(
        r#"
        INSERT INTO billing_topup_skus (
            sku_id, sku_code, billing_region, name, currency, price_fiat_micros,
            tax_inclusive, base_micro_credits, bonus_micro_credits, bonus_valid_days,
            status, sort_order, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)
        ON CONFLICT (sku_code) DO UPDATE SET
            billing_region = EXCLUDED.billing_region,
            name = EXCLUDED.name,
            currency = EXCLUDED.currency,
            price_fiat_micros = EXCLUDED.price_fiat_micros,
            tax_inclusive = EXCLUDED.tax_inclusive,
            base_micro_credits = EXCLUDED.base_micro_credits,
            bonus_micro_credits = EXCLUDED.bonus_micro_credits,
            bonus_valid_days = EXCLUDED.bonus_valid_days,
            status = EXCLUDED.status,
            sort_order = EXCLUDED.sort_order,
            updated_at = EXCLUDED.updated_at
        RETURNING sku_id, sku_code, billing_region, name, currency, price_fiat_micros,
                  tax_inclusive, base_micro_credits, bonus_micro_credits, bonus_valid_days,
                  status, sort_order, created_at, updated_at
        "#,
    )
    .bind(sku_id)
    .bind(&req.sku_code)
    .bind(req.billing_region.as_str())
    .bind(&req.name)
    .bind(req.currency.as_str())
    .bind(req.price_fiat_micros.as_i64())
    .bind(req.tax_inclusive)
    .bind(req.base_micro_credits.as_i64())
    .bind(req.bonus_micro_credits.as_i64())
    .bind(req.bonus_valid_days)
    .bind(&req.status)
    .bind(req.sort_order)
    .bind(req.now)
    .fetch_one(&mut **tx)
    .await?;

    row_to_topup_sku(row)
}

/// Lists topup SKUs optionally filtered by `billing_region` and active status.
#[cfg(feature = "postgres")]
pub async fn list_topup_skus(
    tx: &mut Transaction<'_, Postgres>,
    billing_region: Option<BillingRegion>,
    active_only: bool,
) -> Result<Vec<TopupSku>, LedgerError> {
    let region_str = billing_region.map(|r| r.as_str().to_string());
    let rows = sqlx::query(
        r#"
        SELECT sku_id, sku_code, billing_region, name, currency, price_fiat_micros,
               tax_inclusive, base_micro_credits, bonus_micro_credits, bonus_valid_days,
               status, sort_order, created_at, updated_at
          FROM billing_topup_skus
         WHERE ($1::TEXT IS NULL OR billing_region = $1)
           AND (NOT $2::BOOLEAN OR status = 'ACTIVE')
         ORDER BY sort_order ASC, sku_code ASC
        "#,
    )
    .bind(region_str)
    .bind(active_only)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_topup_sku(row)?);
    }
    Ok(out)
}

/// Executes an idempotent V1 back-office recharge order (`ADMIN_TOPUP`), optionally deriving
/// base + bonus credits from a `billing_topup_skus` record, converting fiat to reporting currency
/// via historical `billing_fx_rates`, crediting `PAID` (+ optional `TOPUP_BONUS`) buckets,
/// posting a balanced `TOPUP` ledger entry, and auto-repaying any open wallet debt first (`T17`).
#[cfg(feature = "postgres")]
pub async fn admin_topup_with_optional_sku_bonus(
    tx: &mut Transaction<'_, Postgres>,
    req: AdminTopupRequest,
) -> Result<AdminTopupOutcome, LedgerError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "idempotency_key must not be empty".to_string(),
        ));
    }

    // Lock Order Step 1: wallet row lock
    let wallet = lock_wallet_for_update(tx, &req.tenant_id).await?;
    if wallet.status == WalletStatus::Closed {
        return Err(LedgerError::WalletFrozen {
            tenant_id: wallet.tenant_id,
            status: wallet.status.as_str().to_string(),
        });
    }

    let (currency, gross_fiat, paid_credits, bonus_credits, bonus_valid_days) =
        if let Some(sku_id) = req.sku_id {
            let sku_row = sqlx::query(
                r#"
                SELECT sku_id, sku_code, billing_region, name, currency, price_fiat_micros,
                       tax_inclusive, base_micro_credits, bonus_micro_credits, bonus_valid_days,
                       status, sort_order, created_at, updated_at
                  FROM billing_topup_skus
                 WHERE sku_id = $1
                "#,
            )
            .bind(sku_id)
            .fetch_optional(&mut **tx)
            .await?;

            let sku = match sku_row {
                Some(r) => row_to_topup_sku(r)?,
                None => return Err(LedgerError::TopupSkuNotFound { sku_id }),
            };
            if sku.status != "ACTIVE" {
                return Err(LedgerError::InvalidInput(format!(
                    "topup SKU {} is not active",
                    sku.sku_code
                )));
            }
            let gross = if req.gross_amount_fiat_micros.as_i64() > 0 {
                req.gross_amount_fiat_micros
            } else {
                sku.price_fiat_micros
            };
            let paid = if req.paid_micro_credits.as_i64() > 0 {
                req.paid_micro_credits
            } else {
                sku.base_micro_credits
            };
            let bonus = if req.bonus_micro_credits.as_i64() > 0 {
                req.bonus_micro_credits
            } else {
                sku.bonus_micro_credits
            };
            let b_days = req.bonus_valid_days.or(sku.bonus_valid_days);
            (sku.currency, gross, paid, bonus, b_days)
        } else {
            (
                req.currency.clone(),
                req.gross_amount_fiat_micros,
                req.paid_micro_credits,
                req.bonus_micro_credits,
                req.bonus_valid_days,
            )
        };

    let total_credits = paid_credits.checked_add(bonus_credits)?;
    if total_credits.as_i64() <= 0 {
        return Err(LedgerError::InvalidInput(
            "topup total credits (paid + bonus) must be positive".to_string(),
        ));
    }

    let request_digest = compute_jcs_sha256_hex(&serde_json::json!({
        "kind": "admin_topup",
        "tenant_id": req.tenant_id,
        "sku_id": req.sku_id,
        "currency": currency,
        "gross_amount_fiat_micros": gross_fiat,
        "tax_amount_fiat_micros": req.tax_amount_fiat_micros,
        "channel_fee_fiat_micros": req.channel_fee_fiat_micros,
        "paid_micro_credits": paid_credits,
        "bonus_micro_credits": bonus_credits,
        "bonus_valid_days": bonus_valid_days,
    }))?;

    if let Some(existing_row) = sqlx::query(
        r#"
        SELECT order_id, order_no, idempotency_key, request_digest, wallet_id, tenant_id,
               sku_id, billing_region, channel, merchant_account, provider_env, provider_trade_no,
               currency, gross_amount_fiat_micros, tax_amount_fiat_micros, channel_fee_fiat_micros,
               net_amount_fiat_micros, fx_rate_id, reporting_currency, reporting_gross_micros,
               reporting_net_micros, paid_micro_credits, bonus_micro_credits, bonus_valid_days,
               payment_status, credit_status, refund_status, dispute_status, refund_policy_snapshot,
               ledger_entry_id, created_by, note, paid_at, credited_at, created_at, updated_at
          FROM billing_recharge_orders
         WHERE tenant_id = $1 AND idempotency_key = $2
        "#,
    )
    .bind(&req.tenant_id)
    .bind(&req.idempotency_key)
    .fetch_optional(&mut **tx)
    .await?
    {
        let existing = row_to_recharge_order(existing_row)?;
        if existing.request_digest != request_digest {
            return Err(LedgerError::IdempotencyConflict {
                idempotency_key: req.idempotency_key,
            });
        }
        return Ok(AdminTopupOutcome {
            ledger_entry_id: existing.ledger_entry_id.unwrap_or_default(),
            order: existing,
            wallet,
            paid_bucket_id: None,
            bonus_bucket_id: None,
            debt_repaid_micro_credits: MicroCredits::ZERO,
            wallet_unfrozen: false,
            idempotent_replay: true,
        });
    }

    let net_fiat = FiatMicros::new(
        (gross_fiat.as_i64()
            - req.tax_amount_fiat_micros.as_i64()
            - req.channel_fee_fiat_micros.as_i64())
        .max(0),
    );
    let fx_snapshots = load_active_fx_rates(tx, req.now).await?;
    let (fx_rate_id, reporting_gross, reporting_net) = if gross_fiat.as_i64() > 0 {
        let conv_gross = convert_to_reporting_currency(
            gross_fiat,
            &currency,
            &req.reporting_currency,
            req.now,
            &fx_snapshots,
        )?;
        let conv_net = convert_to_reporting_currency(
            net_fiat,
            &currency,
            &req.reporting_currency,
            req.now,
            &fx_snapshots,
        )?;
        (
            conv_gross.fx_rate_id,
            conv_gross.reporting_amount_micros,
            conv_net.reporting_amount_micros,
        )
    } else {
        (None, FiatMicros::ZERO, FiatMicros::ZERO)
    };

    let order_id = Uuid::new_v4();
    let order_no = req
        .order_no
        .unwrap_or_else(|| format!("ORD-{}", order_id.simple()));

    let mut paid_bucket_id = None;
    let mut bonus_bucket_id = None;
    let mut postings = Vec::new();
    let mut repay_sources = Vec::new();

    if paid_credits.as_i64() > 0 {
        let paid_bucket = create_credit_bucket(
            tx,
            CreateBucketRequest {
                wallet_id: wallet.wallet_id,
                tenant_id: wallet.tenant_id.clone(),
                bucket_type: BucketType::Paid,
                source_type: BucketSourceType::Topup,
                source_ref: order_no.clone(),
                initial_micro_credits: paid_credits,
                expires_at: None,
                created_at: req.now,
            },
        )
        .await?;
        paid_bucket_id = Some(paid_bucket.bucket_id);
        repay_sources.push((paid_bucket.bucket_id, paid_credits));
        postings.push(PostingSpec::new(
            PostingSpec::WALLET_AVAILABLE,
            Some(paid_bucket.bucket_id),
            paid_credits,
        ));
    }

    if bonus_credits.as_i64() > 0 {
        let (b_type, b_exp) = match bonus_valid_days {
            Some(days) => (
                BucketType::ExpiringBonus,
                Some(req.now + Duration::days(i64::from(days))),
            ),
            None => (BucketType::PermanentBonus, None),
        };
        let bonus_bucket = create_credit_bucket(
            tx,
            CreateBucketRequest {
                wallet_id: wallet.wallet_id,
                tenant_id: wallet.tenant_id.clone(),
                bucket_type: b_type,
                source_type: BucketSourceType::TopupBonus,
                source_ref: order_no.clone(),
                initial_micro_credits: bonus_credits,
                expires_at: b_exp,
                created_at: req.now,
            },
        )
        .await?;
        bonus_bucket_id = Some(bonus_bucket.bucket_id);
        repay_sources.push((bonus_bucket.bucket_id, bonus_credits));
        postings.push(PostingSpec::new(
            PostingSpec::WALLET_AVAILABLE,
            Some(bonus_bucket.bucket_id),
            bonus_credits,
        ));
    }

    postings.push(PostingSpec::new(
        "system:issuance:topup",
        None,
        MicroCredits::new(-total_credits.as_i64()),
    ));

    let new_available = wallet.available_micro_credits.checked_add(total_credits)?;
    let mut updated_wallet = update_wallet_balances(
        tx,
        wallet.wallet_id,
        new_available,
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
            idempotency_key: format!("topup:{}", req.idempotency_key),
            request_digest: Some(request_digest.clone()),
            wallet_id: updated_wallet.wallet_id,
            tenant_id: updated_wallet.tenant_id.clone(),
            entry_type: LedgerEntryType::Topup,
            delta_available_micro_credits: total_credits,
            delta_frozen_micro_credits: MicroCredits::ZERO,
            delta_debt_micro_credits: MicroCredits::ZERO,
            balance_after_micro_credits: updated_wallet.available_micro_credits,
            frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
            debt_after_micro_credits: updated_wallet.debt_micro_credits,
            ref_type: "RECHARGE_ORDER".to_string(),
            ref_id: order_no.clone(),
            actor_id: Some(req.created_by.clone()),
            space_id: None,
            user_id: None,
            session_id: None,
            metadata: serde_json::json!({
                "order_id": order_id,
                "sku_id": req.sku_id,
                "paid_micro_credits": paid_credits,
                "bonus_micro_credits": bonus_credits,
                "currency": currency,
                "gross_amount_fiat_micros": gross_fiat,
            }),
            postings,
            created_at: req.now,
        },
    )
    .await?;

    // Auto-repay open debt first on credit inflow (`T17`).
    let mut debt_repaid = MicroCredits::ZERO;
    let mut wallet_unfrozen = false;
    if let Some(repay) = repay_debt_on_credit(
        tx,
        &updated_wallet,
        &repay_sources,
        &format!("topup:{}", req.idempotency_key),
        "RECHARGE_ORDER",
        &order_no,
        Some(req.created_by.clone()),
        true,
        req.now,
    )
    .await?
    {
        updated_wallet = repay.wallet;
        debt_repaid = repay.repaid_micro_credits;
        wallet_unfrozen = repay.wallet_unfrozen;
    }

    let order_row = sqlx::query(
        r#"
        INSERT INTO billing_recharge_orders (
            order_id, order_no, idempotency_key, request_digest, wallet_id, tenant_id,
            sku_id, billing_region, channel, merchant_account, provider_env, provider_trade_no,
            currency, gross_amount_fiat_micros, tax_amount_fiat_micros, channel_fee_fiat_micros,
            net_amount_fiat_micros, fx_rate_id, reporting_currency, reporting_gross_micros,
            reporting_net_micros, paid_micro_credits, bonus_micro_credits, bonus_valid_days,
            payment_status, credit_status, refund_status, dispute_status,
            refund_policy_snapshot, ledger_entry_id, created_by, note, paid_at, credited_at,
            created_at, updated_at
        )
        VALUES (
            $1, $2, $3, $4, $5, $6,
            $7, $8, $9, 'default', 'prod', NULL,
            $10, $11, $12, $13,
            $14, $15, $16, $17,
            $18, $19, $20, $21,
            'PAID', 'CREDITED', 'NONE', 'NONE',
            '{"mode":"V1_MANUAL_NEGOTIATION_ONLY"}'::jsonb, $22, $23, $24, $25, $25,
            $25, $25
        )
        RETURNING order_id, order_no, idempotency_key, request_digest, wallet_id, tenant_id,
                  sku_id, billing_region, channel, merchant_account, provider_env, provider_trade_no,
                  currency, gross_amount_fiat_micros, tax_amount_fiat_micros, channel_fee_fiat_micros,
                  net_amount_fiat_micros, fx_rate_id, reporting_currency, reporting_gross_micros,
                  reporting_net_micros, paid_micro_credits, bonus_micro_credits, bonus_valid_days,
                  payment_status, credit_status, refund_status, dispute_status, refund_policy_snapshot,
                  ledger_entry_id, created_by, note, paid_at, credited_at, created_at, updated_at
        "#,
    )
    .bind(order_id)
    .bind(&order_no)
    .bind(&req.idempotency_key)
    .bind(&request_digest)
    .bind(updated_wallet.wallet_id)
    .bind(&updated_wallet.tenant_id)
    .bind(req.sku_id)
    .bind(updated_wallet.billing_region.as_str())
    .bind(&req.channel)
    .bind(currency.as_str())
    .bind(gross_fiat.as_i64())
    .bind(req.tax_amount_fiat_micros.as_i64())
    .bind(req.channel_fee_fiat_micros.as_i64())
    .bind(net_fiat.as_i64())
    .bind(fx_rate_id)
    .bind(req.reporting_currency.as_str())
    .bind(reporting_gross.as_i64())
    .bind(reporting_net.as_i64())
    .bind(paid_credits.as_i64())
    .bind(bonus_credits.as_i64())
    .bind(bonus_valid_days)
    .bind(entry_out.entry.entry_id)
    .bind(&req.created_by)
    .bind(&req.note)
    .bind(req.now)
    .fetch_one(&mut **tx)
    .await?;

    Ok(AdminTopupOutcome {
        order: row_to_recharge_order(order_row)?,
        wallet: updated_wallet,
        paid_bucket_id,
        bonus_bucket_id,
        ledger_entry_id: entry_out.entry.entry_id,
        debt_repaid_micro_credits: debt_repaid,
        wallet_unfrozen,
        idempotent_replay: false,
    })
}

/// Executes an idempotent administrator targeted bonus grant (`ADMIN_GRANT`).
#[cfg(feature = "postgres")]
pub async fn admin_grant(
    tx: &mut Transaction<'_, Postgres>,
    req: AdminGrantRequest,
) -> Result<AdminGrantOutcome, LedgerError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "idempotency_key must not be empty".to_string(),
        ));
    }
    if req.amount_micro_credits.as_i64() <= 0 {
        return Err(LedgerError::InvalidInput(
            "grant amount_micro_credits must be positive".to_string(),
        ));
    }

    let wallet = lock_wallet_for_update(tx, &req.tenant_id).await?;
    if wallet.status == WalletStatus::Closed {
        return Err(LedgerError::WalletFrozen {
            tenant_id: wallet.tenant_id,
            status: wallet.status.as_str().to_string(),
        });
    }

    let digest = compute_jcs_sha256_hex(&serde_json::json!({
        "kind": "admin_grant",
        "tenant_id": req.tenant_id,
        "amount_micro_credits": req.amount_micro_credits,
        "expires_at": req.expires_at,
        "reason": req.reason,
    }))?;

    let entry_idem = format!("grant:{}", req.idempotency_key);
    if let Some(existing) =
        get_ledger_entry_by_idempotency_key(tx, &req.tenant_id, &entry_idem).await?
    {
        if existing.request_digest != digest {
            return Err(LedgerError::IdempotencyConflict {
                idempotency_key: req.idempotency_key,
            });
        }
        return Ok(AdminGrantOutcome {
            wallet,
            bucket_id: None,
            ledger_entry_id: existing.entry_id,
            granted_micro_credits: existing.delta_available_micro_credits,
            debt_repaid_micro_credits: MicroCredits::ZERO,
            wallet_unfrozen: false,
            idempotent_replay: true,
        });
    }

    let bucket_type = if req.expires_at.is_some() {
        BucketType::ExpiringBonus
    } else {
        BucketType::PermanentBonus
    };

    let bucket = create_credit_bucket(
        tx,
        CreateBucketRequest {
            wallet_id: wallet.wallet_id,
            tenant_id: wallet.tenant_id.clone(),
            bucket_type,
            source_type: BucketSourceType::AdminGrant,
            source_ref: req.idempotency_key.clone(),
            initial_micro_credits: req.amount_micro_credits,
            expires_at: req.expires_at,
            created_at: req.now,
        },
    )
    .await?;

    let new_available = wallet
        .available_micro_credits
        .checked_add(req.amount_micro_credits)?;
    let mut updated_wallet = update_wallet_balances(
        tx,
        wallet.wallet_id,
        new_available,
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
            request_digest: Some(digest),
            wallet_id: updated_wallet.wallet_id,
            tenant_id: updated_wallet.tenant_id.clone(),
            entry_type: LedgerEntryType::Grant,
            delta_available_micro_credits: req.amount_micro_credits,
            delta_frozen_micro_credits: MicroCredits::ZERO,
            delta_debt_micro_credits: MicroCredits::ZERO,
            balance_after_micro_credits: updated_wallet.available_micro_credits,
            frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
            debt_after_micro_credits: updated_wallet.debt_micro_credits,
            ref_type: "ADMIN_GRANT".to_string(),
            ref_id: req.idempotency_key.clone(),
            actor_id: Some(req.actor_id.clone()),
            space_id: None,
            user_id: None,
            session_id: None,
            metadata: serde_json::json!({
                "reason": req.reason,
                "bucket_id": bucket.bucket_id,
                "expires_at": req.expires_at,
            }),
            postings: vec![
                PostingSpec::new(
                    PostingSpec::WALLET_AVAILABLE,
                    Some(bucket.bucket_id),
                    req.amount_micro_credits,
                ),
                PostingSpec::new(
                    "system:issuance:admin_grant",
                    None,
                    MicroCredits::new(-req.amount_micro_credits.as_i64()),
                ),
            ],
            created_at: req.now,
        },
    )
    .await?;

    let mut debt_repaid = MicroCredits::ZERO;
    let mut wallet_unfrozen = false;
    if req.repay_open_debt
        && let Some(repay) = repay_debt_on_credit(
            tx,
            &updated_wallet,
            &[(bucket.bucket_id, req.amount_micro_credits)],
            &entry_idem,
            "ADMIN_GRANT",
            &req.idempotency_key,
            Some(req.actor_id),
            true,
            req.now,
        )
        .await?
    {
        updated_wallet = repay.wallet;
        debt_repaid = repay.repaid_micro_credits;
        wallet_unfrozen = repay.wallet_unfrozen;
    }

    Ok(AdminGrantOutcome {
        wallet: updated_wallet,
        bucket_id: Some(bucket.bucket_id),
        ledger_entry_id: entry_out.entry.entry_id,
        granted_micro_credits: req.amount_micro_credits,
        debt_repaid_micro_credits: debt_repaid,
        wallet_unfrozen,
        idempotent_replay: false,
    })
}

/// Lists recharge orders for a tenant in reverse chronological order.
#[cfg(feature = "postgres")]
pub async fn list_recharge_orders(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<RechargeOrder>, LedgerError> {
    let lim = if limit <= 0 { 50 } else { limit.min(200) };
    let off = offset.max(0);
    let rows = sqlx::query(
        r#"
        SELECT order_id, order_no, idempotency_key, request_digest, wallet_id, tenant_id,
               sku_id, billing_region, channel, merchant_account, provider_env, provider_trade_no,
               currency, gross_amount_fiat_micros, tax_amount_fiat_micros, channel_fee_fiat_micros,
               net_amount_fiat_micros, fx_rate_id, reporting_currency, reporting_gross_micros,
               reporting_net_micros, paid_micro_credits, bonus_micro_credits, bonus_valid_days,
               payment_status, credit_status, refund_status, dispute_status, refund_policy_snapshot,
               ledger_entry_id, created_by, note, paid_at, credited_at, created_at, updated_at
          FROM billing_recharge_orders
         WHERE tenant_id = $1
         ORDER BY created_at DESC
         LIMIT $2 OFFSET $3
        "#,
    )
    .bind(tenant_id)
    .bind(lim)
    .bind(off)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_recharge_order(row)?);
    }
    Ok(out)
}

/// Deduplicates payment webhooks by 4-tuple `(provider, environment, event_type, provider_event_id)`.
///
/// Same 4-tuple + same payload digest -> `deduplicated = true`; same 4-tuple + tampered digest ->
/// `LedgerError::IdempotencyConflict`.
#[cfg(feature = "postgres")]
pub async fn record_webhook_event_idempotent(
    tx: &mut Transaction<'_, Postgres>,
    req: RecordWebhookEventRequest,
) -> Result<WebhookRecordOutcome, LedgerError> {
    let payload_digest = compute_jcs_sha256_hex(&req.raw_payload)?;
    let webhook_event_id = Uuid::new_v4();

    let inserted = sqlx::query(
        r#"
        INSERT INTO billing_payment_webhook_events (
            webhook_event_id, provider, merchant_account, environment, event_type,
            provider_event_id, order_no, provider_trade_no, payload_digest, raw_payload,
            process_status, received_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'RECEIVED', $11)
        ON CONFLICT (provider, environment, event_type, provider_event_id) DO NOTHING
        RETURNING webhook_event_id, provider, merchant_account, environment, event_type,
                  provider_event_id, order_no, provider_trade_no, payload_digest, raw_payload,
                  process_status, error_message, received_at, processed_at
        "#,
    )
    .bind(webhook_event_id)
    .bind(&req.provider)
    .bind(&req.merchant_account)
    .bind(&req.environment)
    .bind(&req.event_type)
    .bind(&req.provider_event_id)
    .bind(&req.order_no)
    .bind(&req.provider_trade_no)
    .bind(&payload_digest)
    .bind(&req.raw_payload)
    .bind(req.now)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some(row) = inserted {
        return Ok(WebhookRecordOutcome {
            record: row_to_webhook_event(row)?,
            deduplicated: false,
        });
    }

    let existing_row = sqlx::query(
        r#"
        SELECT webhook_event_id, provider, merchant_account, environment, event_type,
               provider_event_id, order_no, provider_trade_no, payload_digest, raw_payload,
               process_status, error_message, received_at, processed_at
          FROM billing_payment_webhook_events
         WHERE provider = $1
           AND environment = $2
           AND event_type = $3
           AND provider_event_id = $4
        "#,
    )
    .bind(&req.provider)
    .bind(&req.environment)
    .bind(&req.event_type)
    .bind(&req.provider_event_id)
    .fetch_one(&mut **tx)
    .await?;

    let existing = row_to_webhook_event(existing_row)?;
    if existing.payload_digest != payload_digest {
        return Err(LedgerError::IdempotencyConflict {
            idempotency_key: format!(
                "{}:{}:{}:{}",
                req.provider, req.environment, req.event_type, req.provider_event_id
            ),
        });
    }

    Ok(WebhookRecordOutcome {
        record: existing,
        deduplicated: true,
    })
}

/// Updates the processing outcome of a recorded webhook event.
#[cfg(feature = "postgres")]
pub async fn mark_webhook_event_status(
    tx: &mut Transaction<'_, Postgres>,
    webhook_event_id: Uuid,
    process_status: &str,
    error_message: Option<String>,
    now: DateTime<Utc>,
) -> Result<(), LedgerError> {
    sqlx::query(
        r#"
        UPDATE billing_payment_webhook_events
           SET process_status = $2,
               error_message = $3,
               processed_at = $4
         WHERE webhook_event_id = $1
        "#,
    )
    .bind(webhook_event_id)
    .bind(process_status)
    .bind(error_message)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn row_to_topup_sku(row: sqlx::postgres::PgRow) -> Result<TopupSku, LedgerError> {
    let region_str: String = row.try_get("billing_region")?;
    let cur_str: String = row.try_get("currency")?;
    Ok(TopupSku {
        sku_id: row.try_get("sku_id")?,
        sku_code: row.try_get("sku_code")?,
        billing_region: region_str.parse()?,
        name: row.try_get("name")?,
        currency: CurrencyCode::new(cur_str)?,
        price_fiat_micros: FiatMicros::new(row.try_get("price_fiat_micros")?),
        tax_inclusive: row.try_get("tax_inclusive")?,
        base_micro_credits: MicroCredits::new(row.try_get("base_micro_credits")?),
        bonus_micro_credits: MicroCredits::new(row.try_get("bonus_micro_credits")?),
        bonus_valid_days: row.try_get("bonus_valid_days")?,
        status: row.try_get("status")?,
        sort_order: row.try_get("sort_order")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

#[cfg(feature = "postgres")]
fn row_to_recharge_order(row: sqlx::postgres::PgRow) -> Result<RechargeOrder, LedgerError> {
    let region_str: String = row.try_get("billing_region")?;
    let cur_str: String = row.try_get("currency")?;
    let rep_cur_str: String = row.try_get("reporting_currency")?;
    let p_status: String = row.try_get("payment_status")?;
    let c_status: String = row.try_get("credit_status")?;
    let r_status: String = row.try_get("refund_status")?;
    let d_status: String = row.try_get("dispute_status")?;
    Ok(RechargeOrder {
        order_id: row.try_get("order_id")?,
        order_no: row.try_get("order_no")?,
        idempotency_key: row.try_get("idempotency_key")?,
        request_digest: row.try_get("request_digest")?,
        wallet_id: row.try_get("wallet_id")?,
        tenant_id: row.try_get("tenant_id")?,
        sku_id: row.try_get("sku_id")?,
        billing_region: region_str.parse()?,
        channel: row.try_get("channel")?,
        merchant_account: row.try_get("merchant_account")?,
        provider_env: row.try_get("provider_env")?,
        provider_trade_no: row.try_get("provider_trade_no")?,
        currency: CurrencyCode::new(cur_str)?,
        gross_amount_fiat_micros: FiatMicros::new(row.try_get("gross_amount_fiat_micros")?),
        tax_amount_fiat_micros: FiatMicros::new(row.try_get("tax_amount_fiat_micros")?),
        channel_fee_fiat_micros: FiatMicros::new(row.try_get("channel_fee_fiat_micros")?),
        net_amount_fiat_micros: FiatMicros::new(row.try_get("net_amount_fiat_micros")?),
        fx_rate_id: row.try_get("fx_rate_id")?,
        reporting_currency: CurrencyCode::new(rep_cur_str)?,
        reporting_gross_micros: FiatMicros::new(row.try_get("reporting_gross_micros")?),
        reporting_net_micros: FiatMicros::new(row.try_get("reporting_net_micros")?),
        paid_micro_credits: MicroCredits::new(row.try_get("paid_micro_credits")?),
        bonus_micro_credits: MicroCredits::new(row.try_get("bonus_micro_credits")?),
        bonus_valid_days: row.try_get("bonus_valid_days")?,
        payment_status: p_status.parse()?,
        credit_status: c_status.parse()?,
        refund_status: r_status.parse()?,
        dispute_status: d_status.parse()?,
        refund_policy_snapshot: row.try_get("refund_policy_snapshot")?,
        ledger_entry_id: row.try_get("ledger_entry_id")?,
        created_by: row.try_get("created_by")?,
        note: row.try_get("note")?,
        paid_at: row.try_get("paid_at")?,
        credited_at: row.try_get("credited_at")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

#[cfg(feature = "postgres")]
fn row_to_webhook_event(
    row: sqlx::postgres::PgRow,
) -> Result<PaymentWebhookEventRecord, LedgerError> {
    Ok(PaymentWebhookEventRecord {
        webhook_event_id: row.try_get("webhook_event_id")?,
        provider: row.try_get("provider")?,
        merchant_account: row.try_get("merchant_account")?,
        environment: row.try_get("environment")?,
        event_type: row.try_get("event_type")?,
        provider_event_id: row.try_get("provider_event_id")?,
        order_no: row.try_get("order_no")?,
        provider_trade_no: row.try_get("provider_trade_no")?,
        payload_digest: row.try_get("payload_digest")?,
        raw_payload: row.try_get("raw_payload")?,
        process_status: row.try_get("process_status")?,
        error_message: row.try_get("error_message")?,
        received_at: row.try_get("received_at")?,
        processed_at: row.try_get("processed_at")?,
    })
}
