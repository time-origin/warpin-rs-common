//! Tenant wallet lifecycle, idempotent signup-bonus bootstrap, freeze/unfreeze controls,
//! and ledger pagination queries.

#[cfg(feature = "postgres")]
use chrono::{DateTime, Duration, Utc};
#[cfg(feature = "postgres")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "postgres")]
use sqlx::{Postgres, Row, Transaction};
#[cfg(feature = "postgres")]
use uuid::Uuid;
#[cfg(feature = "postgres")]
use warpin_metering::{CurrencyCode, MicroCredits, compute_jcs_sha256_hex};

#[cfg(feature = "postgres")]
use crate::bucket::{CreateBucketRequest, create_credit_bucket};
#[cfg(feature = "postgres")]
use crate::error::LedgerError;
#[cfg(feature = "postgres")]
use crate::ledger::{
    PostBalancedEntryRequest, get_ledger_entry_by_idempotency_key, post_balanced_entry,
    row_to_ledger_entry,
};
#[cfg(feature = "postgres")]
use crate::models::{
    BillingRegion, BillingWallet, BucketSourceType, BucketType, CreditBucket, LedgerEntry,
    LedgerEntryType, PostingSpec, WalletStatus,
};

/// Request to idempotently bootstrap a tenant wallet and apply any enabled regional `SIGNUP_BONUS`.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct BootstrapWalletRequest {
    pub tenant_id: String,
    pub billing_region: BillingRegion,
    pub country_code: String,
    pub preferred_currency: CurrencyCode,
    pub default_timezone: String,
    pub actor_id: Option<String>,
    pub now: DateTime<Utc>,
}

/// Outcome of [`bootstrap_wallet_with_signup_bonus`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapWalletOutcome {
    pub wallet: BillingWallet,
    pub created: bool,
    pub signup_bonus_applied: bool,
    pub signup_bonus_micro_credits: MicroCredits,
    pub signup_bonus_entry_id: Option<Uuid>,
    pub signup_bonus_bucket_id: Option<Uuid>,
}

/// Filter parameters for paginating a tenant's immutable ledger entries.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, Default)]
pub struct ListLedgerEntriesFilter {
    pub entry_type: Option<LedgerEntryType>,
    pub from: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: i64,
    pub offset: i64,
}

/// Acquires the authoritative wallet row lock (`FOR UPDATE`) for `tenant_id` (Lock Order Step 1).
#[cfg(feature = "postgres")]
pub async fn lock_wallet_for_update(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
) -> Result<BillingWallet, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT wallet_id, tenant_id, billing_region, country_code, preferred_currency,
               default_timezone, status, available_micro_credits, frozen_micro_credits,
               debt_micro_credits, credit_limit_micro_credits, version, created_at, updated_at
          FROM billing_wallets
         WHERE tenant_id = $1
           FOR UPDATE
        "#,
    )
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?;

    match row {
        Some(r) => row_to_wallet(r),
        None => Err(LedgerError::WalletNotFound {
            tenant_id: tenant_id.to_string(),
        }),
    }
}

/// Reads a tenant's wallet without locking.
#[cfg(feature = "postgres")]
pub async fn get_wallet(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
) -> Result<Option<BillingWallet>, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT wallet_id, tenant_id, billing_region, country_code, preferred_currency,
               default_timezone, status, available_micro_credits, frozen_micro_credits,
               debt_micro_credits, credit_limit_micro_credits, version, created_at, updated_at
          FROM billing_wallets
         WHERE tenant_id = $1
        "#,
    )
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?;

    row.map(row_to_wallet).transpose()
}

/// Idempotently creates a tenant wallet and issues the configured regional `SIGNUP_BONUS`
/// (using idempotency key `signup_bonus:{tenant_id}` so each tenant receives it at most once).
#[cfg(feature = "postgres")]
pub async fn bootstrap_wallet_with_signup_bonus(
    tx: &mut Transaction<'_, Postgres>,
    req: BootstrapWalletRequest,
) -> Result<BootstrapWalletOutcome, LedgerError> {
    if req.tenant_id.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "tenant_id must not be empty".to_string(),
        ));
    }
    // Validate IANA timezone early so downstream quota calculations never fail unexpectedly.
    req.default_timezone
        .parse::<chrono_tz::Tz>()
        .map_err(|_| {
            LedgerError::InvalidInput(format!("invalid IANA timezone '{}'", req.default_timezone))
        })?;

    let new_wallet_id = Uuid::new_v4();
    let inserted = sqlx::query(
        r#"
        INSERT INTO billing_wallets (
            wallet_id, tenant_id, billing_region, country_code, preferred_currency,
            default_timezone, status, available_micro_credits, frozen_micro_credits,
            debt_micro_credits, credit_limit_micro_credits, version, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, 'ACTIVE', 0, 0, 0, 0, 1, $7, $7)
        ON CONFLICT (tenant_id) DO NOTHING
        RETURNING wallet_id
        "#,
    )
    .bind(new_wallet_id)
    .bind(&req.tenant_id)
    .bind(req.billing_region.as_str())
    .bind(&req.country_code)
    .bind(req.preferred_currency.as_str())
    .bind(&req.default_timezone)
    .bind(req.now)
    .fetch_optional(&mut **tx)
    .await?;

    let created = inserted.is_some();
    let mut wallet = lock_wallet_for_update(tx, &req.tenant_id).await?;

    let bonus_key = format!("signup_bonus:{}", req.tenant_id);
    if let Some(existing_entry) =
        get_ledger_entry_by_idempotency_key(tx, &req.tenant_id, &bonus_key).await?
    {
        return Ok(BootstrapWalletOutcome {
            wallet,
            created,
            signup_bonus_applied: false,
            signup_bonus_micro_credits: existing_entry.delta_available_micro_credits,
            signup_bonus_entry_id: Some(existing_entry.entry_id),
            signup_bonus_bucket_id: None,
        });
    }

    let cfg_row = sqlx::query(
        r#"
        SELECT enabled, bonus_micro_credits, valid_days
          FROM billing_signup_bonus_configs
         WHERE billing_region = $1
        "#,
    )
    .bind(wallet.billing_region.as_str())
    .fetch_optional(&mut **tx)
    .await?;

    let Some(cfg_row) = cfg_row else {
        return Ok(BootstrapWalletOutcome {
            wallet,
            created,
            signup_bonus_applied: false,
            signup_bonus_micro_credits: MicroCredits::ZERO,
            signup_bonus_entry_id: None,
            signup_bonus_bucket_id: None,
        });
    };

    let enabled: bool = cfg_row.try_get("enabled")?;
    let bonus_amount: i64 = cfg_row.try_get("bonus_micro_credits")?;
    let valid_days: Option<i32> = cfg_row.try_get("valid_days")?;

    if !enabled || bonus_amount <= 0 {
        return Ok(BootstrapWalletOutcome {
            wallet,
            created,
            signup_bonus_applied: false,
            signup_bonus_micro_credits: MicroCredits::ZERO,
            signup_bonus_entry_id: None,
            signup_bonus_bucket_id: None,
        });
    }

    let bonus = MicroCredits::new(bonus_amount);
    let (bucket_type, expires_at) = match valid_days {
        Some(days) => (
            BucketType::ExpiringBonus,
            Some(req.now + Duration::days(i64::from(days))),
        ),
        None => (BucketType::PermanentBonus, None),
    };

    let bucket = create_credit_bucket(
        tx,
        CreateBucketRequest {
            wallet_id: wallet.wallet_id,
            tenant_id: wallet.tenant_id.clone(),
            bucket_type,
            source_type: BucketSourceType::SignupBonus,
            source_ref: bonus_key.clone(),
            initial_micro_credits: bonus,
            expires_at,
            created_at: req.now,
        },
    )
    .await?;

    let new_available = wallet.available_micro_credits.checked_add(bonus)?;
    wallet = update_wallet_balances(
        tx,
        wallet.wallet_id,
        new_available,
        wallet.frozen_micro_credits,
        wallet.debt_micro_credits,
        wallet.status,
        req.now,
    )
    .await?;

    let digest = compute_jcs_sha256_hex(&serde_json::json!({
        "kind": "signup_bonus",
        "tenant_id": wallet.tenant_id,
        "billing_region": wallet.billing_region,
        "bonus_micro_credits": bonus,
        "valid_days": valid_days,
    }))?;

    let outcome = post_balanced_entry(
        tx,
        PostBalancedEntryRequest {
            entry_id: None,
            idempotency_key: bonus_key.clone(),
            request_digest: Some(digest),
            wallet_id: wallet.wallet_id,
            tenant_id: wallet.tenant_id.clone(),
            entry_type: LedgerEntryType::Grant,
            delta_available_micro_credits: bonus,
            delta_frozen_micro_credits: MicroCredits::ZERO,
            delta_debt_micro_credits: MicroCredits::ZERO,
            balance_after_micro_credits: wallet.available_micro_credits,
            frozen_after_micro_credits: wallet.frozen_micro_credits,
            debt_after_micro_credits: wallet.debt_micro_credits,
            ref_type: "SIGNUP_BONUS".to_string(),
            ref_id: bonus_key,
            actor_id: req.actor_id,
            space_id: None,
            user_id: None,
            session_id: None,
            metadata: serde_json::json!({
                "billing_region": wallet.billing_region,
                "bucket_id": bucket.bucket_id,
                "valid_days": valid_days,
            }),
            postings: vec![
                PostingSpec::new(PostingSpec::WALLET_AVAILABLE, Some(bucket.bucket_id), bonus),
                PostingSpec::new(
                    "system:issuance:signup_bonus",
                    None,
                    MicroCredits::new(-bonus.as_i64()),
                ),
            ],
            created_at: req.now,
        },
    )
    .await?;

    Ok(BootstrapWalletOutcome {
        wallet,
        created,
        signup_bonus_applied: true,
        signup_bonus_micro_credits: bonus,
        signup_bonus_entry_id: Some(outcome.entry.entry_id),
        signup_bonus_bucket_id: Some(bucket.bucket_id),
    })
}

/// Freezes a tenant wallet (`status = 'FROZEN'`).
#[cfg(feature = "postgres")]
pub async fn freeze_wallet(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    now: DateTime<Utc>,
) -> Result<BillingWallet, LedgerError> {
    let wallet = lock_wallet_for_update(tx, tenant_id).await?;
    if wallet.status == WalletStatus::Closed {
        return Err(LedgerError::WalletFrozen {
            tenant_id: tenant_id.to_string(),
            status: wallet.status.as_str().to_string(),
        });
    }
    update_wallet_balances(
        tx,
        wallet.wallet_id,
        wallet.available_micro_credits,
        wallet.frozen_micro_credits,
        wallet.debt_micro_credits,
        WalletStatus::Frozen,
        now,
    )
    .await
}

/// Unfreezes a tenant wallet (`status = 'ACTIVE'`).
///
/// Rejects unfreezing when `debt_micro_credits > 0` unless `allow_with_open_debt == true`.
#[cfg(feature = "postgres")]
pub async fn unfreeze_wallet(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    allow_with_open_debt: bool,
    now: DateTime<Utc>,
) -> Result<BillingWallet, LedgerError> {
    let wallet = lock_wallet_for_update(tx, tenant_id).await?;
    if wallet.status == WalletStatus::Closed {
        return Err(LedgerError::WalletFrozen {
            tenant_id: tenant_id.to_string(),
            status: wallet.status.as_str().to_string(),
        });
    }
    if !allow_with_open_debt && wallet.debt_micro_credits.as_i64() > 0 {
        return Err(LedgerError::WalletFrozen {
            tenant_id: tenant_id.to_string(),
            status: format!("FROZEN_WITH_OPEN_DEBT({})", wallet.debt_micro_credits),
        });
    }
    update_wallet_balances(
        tx,
        wallet.wallet_id,
        wallet.available_micro_credits,
        wallet.frozen_micro_credits,
        wallet.debt_micro_credits,
        WalletStatus::Active,
        now,
    )
    .await
}

/// Lists immutable ledger entries for a tenant in reverse chronological order.
#[cfg(feature = "postgres")]
pub async fn list_ledger_entries(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    filter: ListLedgerEntriesFilter,
) -> Result<Vec<LedgerEntry>, LedgerError> {
    let limit = if filter.limit <= 0 {
        50
    } else {
        filter.limit.min(500)
    };
    let offset = filter.offset.max(0);
    let entry_type_str = filter.entry_type.map(|t| t.as_str().to_string());

    let rows = sqlx::query(
        r#"
        SELECT entry_id, idempotency_key, request_digest, wallet_id, tenant_id, entry_type,
               delta_available_micro_credits, delta_frozen_micro_credits, delta_debt_micro_credits,
               balance_after_micro_credits, frozen_after_micro_credits, debt_after_micro_credits,
               ref_type, ref_id, actor_id, space_id, user_id, session_id, metadata, created_at
          FROM billing_ledger_entries
         WHERE tenant_id = $1
           AND ($2::TEXT IS NULL OR entry_type = $2)
           AND ($3::TIMESTAMPTZ IS NULL OR created_at >= $3)
           AND ($4::TIMESTAMPTZ IS NULL OR created_at <= $4)
         ORDER BY created_at DESC, entry_id DESC
         LIMIT $5 OFFSET $6
        "#,
    )
    .bind(tenant_id)
    .bind(entry_type_str)
    .bind(filter.from)
    .bind(filter.until)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_ledger_entry(row)?);
    }
    Ok(out)
}

/// Lists all credit buckets for a tenant ordered by FEFO priority.
#[cfg(feature = "postgres")]
pub async fn list_wallet_buckets(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    include_inactive: bool,
) -> Result<Vec<CreditBucket>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT bucket_id, wallet_id, tenant_id, bucket_type, source_type, source_ref,
               initial_micro_credits, remaining_micro_credits, reserved_micro_credits,
               expires_at, status, created_at, updated_at
          FROM billing_credit_buckets
         WHERE tenant_id = $1
           AND ($2::BOOLEAN OR status = 'ACTIVE')
         ORDER BY
               CASE bucket_type
                 WHEN 'EXPIRING_BONUS' THEN 1
                 WHEN 'PERMANENT_BONUS' THEN 2
                 ELSE 3
               END ASC,
               expires_at ASC NULLS LAST,
               created_at ASC,
               bucket_id ASC
        "#,
    )
    .bind(tenant_id)
    .bind(include_inactive)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(crate::bucket::row_to_bucket(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
pub(crate) async fn update_wallet_balances(
    tx: &mut Transaction<'_, Postgres>,
    wallet_id: Uuid,
    available: MicroCredits,
    frozen: MicroCredits,
    debt: MicroCredits,
    status: WalletStatus,
    now: DateTime<Utc>,
) -> Result<BillingWallet, LedgerError> {
    let row = sqlx::query(
        r#"
        UPDATE billing_wallets
           SET available_micro_credits = $2,
               frozen_micro_credits = $3,
               debt_micro_credits = $4,
               status = $5,
               version = version + 1,
               updated_at = $6
         WHERE wallet_id = $1
        RETURNING wallet_id, tenant_id, billing_region, country_code, preferred_currency,
                  default_timezone, status, available_micro_credits, frozen_micro_credits,
                  debt_micro_credits, credit_limit_micro_credits, version, created_at, updated_at
        "#,
    )
    .bind(wallet_id)
    .bind(available.as_i64())
    .bind(frozen.as_i64())
    .bind(debt.as_i64())
    .bind(status.as_str())
    .bind(now)
    .fetch_one(&mut **tx)
    .await?;

    row_to_wallet(row)
}

#[cfg(feature = "postgres")]
pub(crate) fn row_to_wallet(row: sqlx::postgres::PgRow) -> Result<BillingWallet, LedgerError> {
    let region_str: String = row.try_get("billing_region")?;
    let currency_str: String = row.try_get("preferred_currency")?;
    let status_str: String = row.try_get("status")?;
    Ok(BillingWallet {
        wallet_id: row.try_get("wallet_id")?,
        tenant_id: row.try_get("tenant_id")?,
        billing_region: region_str.parse()?,
        country_code: row.try_get("country_code")?,
        preferred_currency: CurrencyCode::new(currency_str)?,
        default_timezone: row.try_get("default_timezone")?,
        status: status_str.parse()?,
        available_micro_credits: MicroCredits::new(row.try_get("available_micro_credits")?),
        frozen_micro_credits: MicroCredits::new(row.try_get("frozen_micro_credits")?),
        debt_micro_credits: MicroCredits::new(row.try_get("debt_micro_credits")?),
        credit_limit_micro_credits: MicroCredits::new(row.try_get("credit_limit_micro_credits")?),
        version: row.try_get("version")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}
