//! High-entropy redemption code generation, HMAC-SHA256 hashing with `key_version` rotation,
//! and race-free concurrent redemption (`R08 / T11 / T18 / T19`).

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use rand::distributions::{Distribution, Uniform};
use rand::rngs::OsRng;
use sha2::Sha256;

#[cfg(feature = "postgres")]
use chrono::{DateTime, Duration, Utc};
#[cfg(feature = "postgres")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "postgres")]
use sqlx::{Postgres, Row, Transaction};
#[cfg(feature = "postgres")]
use uuid::Uuid;
#[cfg(feature = "postgres")]
use warpin_metering::{MicroCredits, compute_jcs_sha256_hex};

use crate::error::LedgerError;
#[cfg(feature = "postgres")]
use crate::bucket::{CreateBucketRequest, create_credit_bucket};
#[cfg(feature = "postgres")]
use crate::deficit::repay_debt_on_credit;
#[cfg(feature = "postgres")]
use crate::ledger::{
    PostBalancedEntryRequest, get_ledger_entry_by_idempotency_key, post_balanced_entry,
};
#[cfg(feature = "postgres")]
use crate::models::{
    BillingRegion, BillingWallet, BucketSourceType, BucketType, LedgerEntryType, PostingSpec,
    RedemptionBatch, WalletStatus,
};
#[cfg(feature = "postgres")]
use crate::wallet::{lock_wallet_for_update, update_wallet_balances};

type HmacSha256 = Hmac<Sha256>;

/// Ambiguity-free Crockford-style Base32 alphabet excluding `0`, `O`, `1`, `I`, `L`.
pub const REDEMPTION_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";

/// Number of random payload characters per redemption code (`ANC-XXXX-XXXX-XXXX-XXXX`).
pub const REDEMPTION_PAYLOAD_LEN: usize = 16;

/// Versioned HMAC-SHA256 key ring supporting online key rotation without invalidating older batches.
#[derive(Debug, Clone)]
pub struct HmacKeyRing {
    pub active_key_version: i32,
    pub keys: BTreeMap<i32, Vec<u8>>,
}

impl HmacKeyRing {
    /// Creates a key ring with a single active key version.
    pub fn single(key_version: i32, secret: impl Into<Vec<u8>>) -> Result<Self, LedgerError> {
        let secret_bytes = secret.into();
        if secret_bytes.len() < 16 {
            return Err(LedgerError::InvalidInput(
                "redemption HMAC secret must be at least 16 bytes".to_string(),
            ));
        }
        let mut keys = BTreeMap::new();
        keys.insert(key_version, secret_bytes);
        Ok(Self {
            active_key_version: key_version,
            keys,
        })
    }

    /// Returns the currently active `(key_version, secret_bytes)`.
    pub fn active_key(&self) -> Result<(i32, &[u8]), LedgerError> {
        let key = self.keys.get(&self.active_key_version).ok_or_else(|| {
            LedgerError::InvalidInput(format!(
                "active key_version {} missing from HmacKeyRing",
                self.active_key_version
            ))
        })?;
        Ok((self.active_key_version, key.as_slice()))
    }

    /// Computes HMAC-SHA256 hashes of `normalized_code` across all configured key versions
    /// (active key first) for seamless key-rotation lookup.
    pub fn candidate_hashes(&self, normalized_code: &str) -> Result<Vec<(i32, String)>, LedgerError> {
        let mut out = Vec::with_capacity(self.keys.len());
        let (active_ver, active_secret) = self.active_key()?;
        out.push((active_ver, hmac_sha256_hex(active_secret, normalized_code)?));
        for (&ver, secret) in &self.keys {
            if ver != active_ver {
                out.push((ver, hmac_sha256_hex(secret, normalized_code)?));
            }
        }
        Ok(out)
    }
}

/// Generates a single cryptographically random 16-char redemption code formatted as
/// `<PREFIX>-XXXX-XXXX-XXXX-XXXX` (default prefix `"ANC"`), strictly excluding `0/O/1/I/L`.
pub fn generate_redemption_code(prefix: &str) -> Result<String, LedgerError> {
    let clean_prefix = validate_prefix(prefix)?;
    let dist = Uniform::from(0..REDEMPTION_ALPHABET.len());
    let mut rng = OsRng;
    let mut chars = String::with_capacity(REDEMPTION_PAYLOAD_LEN);
    for _ in 0..REDEMPTION_PAYLOAD_LEN {
        let idx = dist.sample(&mut rng);
        chars.push(REDEMPTION_ALPHABET[idx] as char);
    }
    Ok(format_canonical_code(&clean_prefix, &chars))
}

/// Normalizes user-entered redemption code input (trim, uppercase, strip hyphens/spaces)
/// into canonical `<PREFIX>-XXXX-XXXX-XXXX-XXXX` form.
pub fn normalize_redemption_code(raw: &str, expected_prefix: &str) -> Result<String, LedgerError> {
    let clean_prefix = validate_prefix(expected_prefix)?;
    let stripped: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    let payload = stripped.strip_prefix(&clean_prefix).ok_or_else(|| {
        LedgerError::InvalidInput(format!(
            "redemption code must start with prefix '{clean_prefix}'"
        ))
    })?;

    if payload.len() != REDEMPTION_PAYLOAD_LEN {
        return Err(LedgerError::InvalidInput(format!(
            "redemption code payload must be {} characters, got {}",
            REDEMPTION_PAYLOAD_LEN,
            payload.len()
        )));
    }

    if !payload
        .as_bytes()
        .iter()
        .all(|b| REDEMPTION_ALPHABET.contains(b))
    {
        return Err(LedgerError::InvalidInput(
            "redemption code contains invalid or ambiguous character (0/O/1/I/L forbidden)"
                .to_string(),
        ));
    }

    Ok(format_canonical_code(&clean_prefix, payload))
}

/// Masks a canonical `<PREFIX>-XXXX-XXXX-XXXX-XXXX` code to `<PREFIX>-XXXX-****-****-XXXX`.
pub fn mask_redemption_code(canonical_code: &str) -> String {
    let parts: Vec<&str> = canonical_code.split('-').collect();
    if parts.len() == 5 {
        format!("{}-{}-****-****-{}", parts[0], parts[1], parts[4])
    } else {
        "***MASKED***".to_string()
    }
}

/// Computes lowercase hex HMAC-SHA256 of `normalized_code` under `secret`.
pub fn hmac_sha256_hex(secret: &[u8], normalized_code: &str) -> Result<String, LedgerError> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| LedgerError::Internal(format!("invalid HMAC key: {e}")))?;
    mac.update(normalized_code.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn validate_prefix(prefix: &str) -> Result<String, LedgerError> {
    let trimmed = prefix.trim().to_ascii_uppercase();
    if trimmed.is_empty() || trimmed.len() > 8 || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(LedgerError::InvalidInput(format!(
            "invalid redemption code prefix '{prefix}'"
        )));
    }
    Ok(trimmed)
}

fn format_canonical_code(prefix: &str, payload16: &str) -> String {
    format!(
        "{prefix}-{}-{}-{}-{}",
        &payload16[0..4],
        &payload16[4..8],
        &payload16[8..12],
        &payload16[12..16],
    )
}

/// Request to create a redemption batch and generate `total_codes` high-entropy codes.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct CreateRedemptionBatchRequest {
    pub name: String,
    pub code_prefix: String,
    pub bucket_type: BucketType,
    pub credit_amount_micro_credits: MicroCredits,
    pub credit_valid_days: Option<i32>,
    pub total_codes: i32,
    pub max_per_tenant: i32,
    pub allowed_regions: Vec<BillingRegion>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub now: DateTime<Utc>,
}

/// One-time exportable plaintext code returned ONLY at batch creation time.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedRedemptionCode {
    pub code_id: Uuid,
    pub plaintext_code: String,
    pub masked_code: String,
}

/// Outcome of [`create_batch_and_codes`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRedemptionBatchOutcome {
    pub batch: RedemptionBatch,
    /// Returned ONCE at generation; plaintext is never persisted in PostgreSQL.
    pub plaintext_codes: Vec<GeneratedRedemptionCode>,
}

/// Request to atomically redeem a code into a tenant wallet.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct RedeemCodeRequest {
    pub tenant_id: String,
    pub user_id: Option<String>,
    pub idempotency_key: String,
    pub raw_code: String,
    pub code_prefix: String,
    pub now: DateTime<Utc>,
}

/// Outcome of [`redeem_code`].
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemCodeOutcome {
    pub wallet: BillingWallet,
    pub batch_id: Uuid,
    pub code_id: Uuid,
    pub bucket_id: Uuid,
    pub ledger_entry_id: Uuid,
    pub credited_micro_credits: MicroCredits,
    pub debt_repaid_micro_credits: MicroCredits,
    pub idempotent_replay: bool,
}

/// Creates a redemption batch and inserts HMAC-SHA256 hashed codes, returning plaintext codes ONCE.
#[cfg(feature = "postgres")]
pub async fn create_batch_and_codes(
    tx: &mut Transaction<'_, Postgres>,
    key_ring: &HmacKeyRing,
    req: CreateRedemptionBatchRequest,
) -> Result<CreateRedemptionBatchOutcome, LedgerError> {
    if req.name.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "batch name must not be empty".to_string(),
        ));
    }
    if req.credit_amount_micro_credits.as_i64() <= 0 {
        return Err(LedgerError::InvalidInput(
            "credit_amount_micro_credits must be positive".to_string(),
        ));
    }
    if req.total_codes <= 0 || req.total_codes > 10_000 {
        return Err(LedgerError::InvalidInput(
            "total_codes must be in 1..=10000".to_string(),
        ));
    }
    if req.max_per_tenant <= 0 {
        return Err(LedgerError::InvalidInput(
            "max_per_tenant must be positive".to_string(),
        ));
    }
    if req.allowed_regions.is_empty() {
        return Err(LedgerError::InvalidInput(
            "allowed_regions must not be empty".to_string(),
        ));
    }
    if (req.bucket_type == BucketType::ExpiringBonus) != req.credit_valid_days.is_some() {
        return Err(LedgerError::InvalidInput(
            "EXPIRING_BONUS batch requires credit_valid_days; non-expiring batch must omit it"
                .to_string(),
        ));
    }

    let clean_prefix = validate_prefix(&req.code_prefix)?;
    let (active_key_version, active_secret) = key_ring.active_key()?;
    let batch_id = Uuid::new_v4();
    let region_strs: Vec<String> = req
        .allowed_regions
        .iter()
        .map(|r| r.as_str().to_string())
        .collect();

    let batch_row = sqlx::query(
        r#"
        INSERT INTO billing_redemption_batches (
            batch_id, name, code_prefix, bucket_type, credit_amount_micro_credits,
            credit_valid_days, total_codes, redeemed_codes, max_per_tenant,
            allowed_regions, expires_at, status, created_by, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, $9, $10, 'ACTIVE', $11, $12, $12)
        RETURNING batch_id, name, code_prefix, bucket_type, credit_amount_micro_credits,
                  credit_valid_days, total_codes, redeemed_codes, max_per_tenant,
                  allowed_regions, expires_at, status, created_by, created_at, updated_at
        "#,
    )
    .bind(batch_id)
    .bind(&req.name)
    .bind(&clean_prefix)
    .bind(req.bucket_type.as_str())
    .bind(req.credit_amount_micro_credits.as_i64())
    .bind(req.credit_valid_days)
    .bind(req.total_codes)
    .bind(req.max_per_tenant)
    .bind(&region_strs)
    .bind(req.expires_at)
    .bind(&req.created_by)
    .bind(req.now)
    .fetch_one(&mut **tx)
    .await?;

    let batch = row_to_redemption_batch(batch_row)?;

    let mut plaintext_codes = Vec::with_capacity(req.total_codes as usize);
    for _ in 0..req.total_codes {
        let code = generate_redemption_code(&clean_prefix)?;
        let hash = hmac_sha256_hex(active_secret, &code)?;
        let masked = mask_redemption_code(&code);
        let code_id = Uuid::new_v4();

        sqlx::query(
            r#"
            INSERT INTO billing_redemption_codes (
                code_id, batch_id, code_hash, key_version, masked_code, status, created_at
            )
            VALUES ($1, $2, $3, $4, $5, 'ACTIVE', $6)
            "#,
        )
        .bind(code_id)
        .bind(batch_id)
        .bind(&hash)
        .bind(active_key_version)
        .bind(&masked)
        .bind(req.now)
        .execute(&mut **tx)
        .await?;

        plaintext_codes.push(GeneratedRedemptionCode {
            code_id,
            plaintext_code: code,
            masked_code: masked,
        });
    }

    Ok(CreateRedemptionBatchOutcome {
        batch,
        plaintext_codes,
    })
}

/// Revokes a redemption batch and marks all remaining `ACTIVE` codes in it as `REVOKED`.
#[cfg(feature = "postgres")]
pub async fn revoke_batch(
    tx: &mut Transaction<'_, Postgres>,
    batch_id: Uuid,
    now: DateTime<Utc>,
) -> Result<RedemptionBatch, LedgerError> {
    let row = sqlx::query(
        r#"
        UPDATE billing_redemption_batches
           SET status = 'REVOKED',
               updated_at = $2
         WHERE batch_id = $1
        RETURNING batch_id, name, code_prefix, bucket_type, credit_amount_micro_credits,
                  credit_valid_days, total_codes, redeemed_codes, max_per_tenant,
                  allowed_regions, expires_at, status, created_by, created_at, updated_at
        "#,
    )
    .bind(batch_id)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;

    let batch = match row {
        Some(r) => row_to_redemption_batch(r)?,
        None => return Err(LedgerError::RedemptionBatchNotFound { batch_id }),
    };

    sqlx::query(
        r#"
        UPDATE billing_redemption_codes
           SET status = 'REVOKED'
         WHERE batch_id = $1 AND status = 'ACTIVE'
        "#,
    )
    .bind(batch_id)
    .execute(&mut **tx)
    .await?;

    Ok(batch)
}

/// Atomically redeems a redemption code under strict Global Lock Order (`T11`, `T18`, `T19`):
/// 1. Lock tenant wallet (`FOR UPDATE`) — serializes all concurrent redemptions for this tenant.
/// 2. Check `(tenant_id, idempotency_key)` + `request_digest` before mutating state:
///    - same key + same code -> idempotent return (`idempotent_replay = true`)
///    - same key + different code -> `LedgerError::IdempotencyConflict`
/// 3. Lookup batch_id by candidate HMAC-SHA256 hashes (supporting key rotation).
/// 4. Upsert & lock `billing_redemption_tenant_counts` (`FOR UPDATE`) and enforce `max_per_tenant`.
/// 5. Lock `billing_redemption_codes` row (`FOR UPDATE`) and `billing_redemption_batches` row (`FOR UPDATE`).
/// 6. Credit bucket, post balanced `REDEEM` entry, auto-repay open debt if any, update code & batch counters.
#[cfg(feature = "postgres")]
pub async fn redeem_code(
    tx: &mut Transaction<'_, Postgres>,
    key_ring: &HmacKeyRing,
    req: RedeemCodeRequest,
) -> Result<RedeemCodeOutcome, LedgerError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "idempotency_key must not be empty".to_string(),
        ));
    }

    let normalized = normalize_redemption_code(&req.raw_code, &req.code_prefix)?;
    let candidates = key_ring.candidate_hashes(&normalized)?;
    let candidate_hashes: Vec<String> = candidates.iter().map(|(_, h)| h.clone()).collect();

    // Lock Order Step 1: Lock tenant wallet FIRST!
    let wallet = lock_wallet_for_update(tx, &req.tenant_id).await?;
    if wallet.status == WalletStatus::Closed {
        return Err(LedgerError::WalletFrozen {
            tenant_id: wallet.tenant_id,
            status: wallet.status.as_str().to_string(),
        });
    }

    // Non-locking pre-lookup of the code's immutable `(code_id, code_hash, batch_id, max_per_tenant)`
    // across all candidate key versions so `request_digest` is bound to the code's immutable
    // identity rather than whichever HMAC key version happens to be active during a retry.
    let pre_row = sqlx::query(
        r#"
        SELECT c.code_id, c.batch_id, c.code_hash, b.max_per_tenant
          FROM billing_redemption_codes c
          JOIN billing_redemption_batches b ON b.batch_id = c.batch_id
         WHERE c.code_hash = ANY($1)
        "#,
    )
    .bind(&candidate_hashes)
    .fetch_optional(&mut **tx)
    .await?;

    let matched_pre = match pre_row {
        Some(row) => {
            let code_id: Uuid = row.try_get("code_id")?;
            let batch_id: Uuid = row.try_get("batch_id")?;
            let code_hash: String = row.try_get("code_hash")?;
            let max_per_tenant: i32 = row.try_get("max_per_tenant")?;
            // Digest binds the caller's tenant + matched code's immutable `(code_id, code_hash)`
            // (never stores plaintext in DB, and stays stable across HMAC key rotations).
            let digest = compute_jcs_sha256_hex(&serde_json::json!({
                "kind": "redeem_code",
                "tenant_id": req.tenant_id,
                "code_id": code_id,
                "code_hash": code_hash,
            }))?;
            Some((code_id, batch_id, max_per_tenant, digest))
        }
        None => None,
    };

    // Idempotency check BEFORE code status check (`T19`):
    if let Some(existing_entry) =
        get_ledger_entry_by_idempotency_key(tx, &req.tenant_id, &req.idempotency_key).await?
    {
        let digest_matches = matched_pre
            .as_ref()
            .is_some_and(|(_, _, _, digest)| existing_entry.request_digest == *digest);
        if !digest_matches {
            return Err(LedgerError::IdempotencyConflict {
                idempotency_key: req.idempotency_key,
            });
        }
        let code_row = sqlx::query(
            r#"
            SELECT code_id, batch_id, bucket_id
              FROM billing_redemption_codes
             WHERE ledger_entry_id = $1
            "#,
        )
        .bind(existing_entry.entry_id)
        .fetch_one(&mut **tx)
        .await?;

        return Ok(RedeemCodeOutcome {
            wallet,
            batch_id: code_row.try_get("batch_id")?,
            code_id: code_row.try_get("code_id")?,
            bucket_id: code_row.try_get("bucket_id")?,
            ledger_entry_id: existing_entry.entry_id,
            credited_micro_credits: existing_entry.delta_available_micro_credits,
            debt_repaid_micro_credits: MicroCredits::ZERO,
            idempotent_replay: true,
        });
    }

    let Some((code_id, batch_id, max_per_tenant, request_digest)) = matched_pre else {
        return Err(LedgerError::RedemptionCodeNotFound);
    };

    // Lock Order Step 2: Upsert & lock billing_redemption_tenant_counts + enforce max_per_tenant (`T18`).
    sqlx::query(
        r#"
        INSERT INTO billing_redemption_tenant_counts (batch_id, tenant_id, redeemed_count, updated_at)
        VALUES ($1, $2, 0, $3)
        ON CONFLICT (batch_id, tenant_id) DO NOTHING
        "#,
    )
    .bind(batch_id)
    .bind(&req.tenant_id)
    .bind(req.now)
    .execute(&mut **tx)
    .await?;

    let current_tenant_count: i32 = sqlx::query_scalar(
        r#"
        SELECT redeemed_count
          FROM billing_redemption_tenant_counts
         WHERE batch_id = $1 AND tenant_id = $2
           FOR UPDATE
        "#,
    )
    .bind(batch_id)
    .bind(&req.tenant_id)
    .fetch_one(&mut **tx)
    .await?;

    if current_tenant_count >= max_per_tenant {
        return Err(LedgerError::BatchTenantLimitReached {
            batch_id,
            tenant_id: req.tenant_id,
            max_per_tenant,
        });
    }

    // Lock Order Step 3: Lock code row
    let code_row = sqlx::query(
        r#"
        SELECT code_id, batch_id, status
          FROM billing_redemption_codes
         WHERE code_id = $1
           FOR UPDATE
        "#,
    )
    .bind(code_id)
    .fetch_one(&mut **tx)
    .await?;
    let code_status: String = code_row.try_get("status")?;

    // Lock Order Step 4: Lock batch row
    let batch_row = sqlx::query(
        r#"
        SELECT batch_id, name, code_prefix, bucket_type, credit_amount_micro_credits,
               credit_valid_days, total_codes, redeemed_codes, max_per_tenant,
               allowed_regions, expires_at, status, created_by, created_at, updated_at
          FROM billing_redemption_batches
         WHERE batch_id = $1
           FOR UPDATE
        "#,
    )
    .bind(batch_id)
    .fetch_one(&mut **tx)
    .await?;
    let batch = row_to_redemption_batch(batch_row)?;

    if code_status == "REDEEMED" {
        return Err(LedgerError::CodeAlreadyRedeemed);
    }
    if code_status == "REVOKED" || batch.status != "ACTIVE" {
        return Err(LedgerError::RedemptionBatchInactive {
            batch_id,
            status: batch.status,
        });
    }
    if code_status == "EXPIRED" || batch.expires_at.is_some_and(|exp| exp <= req.now) {
        return Err(LedgerError::RedemptionCodeExpired { batch_id });
    }
    if !batch.allowed_regions.contains(&wallet.billing_region) {
        return Err(LedgerError::RegionNotAllowed {
            batch_id,
            wallet_region: wallet.billing_region.as_str().to_string(),
        });
    }

    // Increment per-tenant batch redemption count
    sqlx::query(
        r#"
        UPDATE billing_redemption_tenant_counts
           SET redeemed_count = redeemed_count + 1,
               updated_at = $3
         WHERE batch_id = $1 AND tenant_id = $2
        "#,
    )
    .bind(batch_id)
    .bind(&req.tenant_id)
    .bind(req.now)
    .execute(&mut **tx)
    .await?;

    // Create credit bucket
    let expires_at = batch
        .credit_valid_days
        .map(|d| req.now + Duration::days(i64::from(d)));
    let bucket = create_credit_bucket(
        tx,
        CreateBucketRequest {
            wallet_id: wallet.wallet_id,
            tenant_id: wallet.tenant_id.clone(),
            bucket_type: batch.bucket_type,
            source_type: BucketSourceType::RedemptionCode,
            source_ref: code_id.to_string(),
            initial_micro_credits: batch.credit_amount_micro_credits,
            expires_at,
            created_at: req.now,
        },
    )
    .await?;

    // Update wallet available balance
    let credit_amount = batch.credit_amount_micro_credits;
    let new_available = wallet.available_micro_credits.checked_add(credit_amount)?;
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

    // Post balanced REDEEM entry
    let entry_out = post_balanced_entry(
        tx,
        PostBalancedEntryRequest {
            entry_id: None,
            idempotency_key: req.idempotency_key.clone(),
            request_digest: Some(request_digest.clone()),
            wallet_id: updated_wallet.wallet_id,
            tenant_id: updated_wallet.tenant_id.clone(),
            entry_type: LedgerEntryType::Redeem,
            delta_available_micro_credits: credit_amount,
            delta_frozen_micro_credits: MicroCredits::ZERO,
            delta_debt_micro_credits: MicroCredits::ZERO,
            balance_after_micro_credits: updated_wallet.available_micro_credits,
            frozen_after_micro_credits: updated_wallet.frozen_micro_credits,
            debt_after_micro_credits: updated_wallet.debt_micro_credits,
            ref_type: "REDEMPTION_CODE".to_string(),
            ref_id: code_id.to_string(),
            actor_id: req.user_id.clone(),
            space_id: None,
            user_id: req.user_id.clone(),
            session_id: None,
            metadata: serde_json::json!({
                "batch_id": batch_id,
                "bucket_id": bucket.bucket_id,
            }),
            postings: vec![
                PostingSpec::new(
                    PostingSpec::WALLET_AVAILABLE,
                    Some(bucket.bucket_id),
                    credit_amount,
                ),
                PostingSpec::new(
                    "system:issuance:redemption_code",
                    None,
                    MicroCredits::new(-credit_amount.as_i64()),
                ),
            ],
            created_at: req.now,
        },
    )
    .await?;

    // Auto-repay open debt if wallet was in deficit
    let mut debt_repaid = MicroCredits::ZERO;
    if let Some(repay) = repay_debt_on_credit(
        tx,
        &updated_wallet,
        &[(bucket.bucket_id, credit_amount)],
        &req.idempotency_key,
        "REDEMPTION_CODE",
        &code_id.to_string(),
        req.user_id.clone(),
        true,
        req.now,
    )
    .await?
    {
        updated_wallet = repay.wallet;
        debt_repaid = repay.repaid_micro_credits;
    }

    // Mark code REDEEMED and update batch counters
    sqlx::query(
        r#"
        UPDATE billing_redemption_codes
           SET status = 'REDEEMED',
               redeemed_by_tenant_id = $2,
               redeemed_by_user_id = $3,
               redeem_idempotency_key = $4,
               redeem_request_digest = $5,
               ledger_entry_id = $6,
               bucket_id = $7,
               redeemed_at = $8
         WHERE code_id = $1
        "#,
    )
    .bind(code_id)
    .bind(&req.tenant_id)
    .bind(&req.user_id)
    .bind(&req.idempotency_key)
    .bind(&request_digest)
    .bind(entry_out.entry.entry_id)
    .bind(bucket.bucket_id)
    .bind(req.now)
    .execute(&mut **tx)
    .await?;

    let next_redeemed = batch.redeemed_codes + 1;
    let next_batch_status = if next_redeemed >= batch.total_codes {
        "EXHAUSTED"
    } else {
        "ACTIVE"
    };
    sqlx::query(
        r#"
        UPDATE billing_redemption_batches
           SET redeemed_codes = $2,
               status = $3,
               updated_at = $4
         WHERE batch_id = $1
        "#,
    )
    .bind(batch_id)
    .bind(next_redeemed)
    .bind(next_batch_status)
    .bind(req.now)
    .execute(&mut **tx)
    .await?;

    Ok(RedeemCodeOutcome {
        wallet: updated_wallet,
        batch_id,
        code_id,
        bucket_id: bucket.bucket_id,
        ledger_entry_id: entry_out.entry.entry_id,
        credited_micro_credits: credit_amount,
        debt_repaid_micro_credits: debt_repaid,
        idempotent_replay: false,
    })
}

/// Lists redemption batches in reverse chronological order.
#[cfg(feature = "postgres")]
pub async fn list_redemption_batches(
    tx: &mut Transaction<'_, Postgres>,
    limit: i64,
    offset: i64,
) -> Result<Vec<RedemptionBatch>, LedgerError> {
    let lim = if limit <= 0 { 50 } else { limit.min(200) };
    let off = offset.max(0);
    let rows = sqlx::query(
        r#"
        SELECT batch_id, name, code_prefix, bucket_type, credit_amount_micro_credits,
               credit_valid_days, total_codes, redeemed_codes, max_per_tenant,
               allowed_regions, expires_at, status, created_by, created_at, updated_at
          FROM billing_redemption_batches
         ORDER BY created_at DESC
         LIMIT $1 OFFSET $2
        "#,
    )
    .bind(lim)
    .bind(off)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_redemption_batch(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
fn row_to_redemption_batch(row: sqlx::postgres::PgRow) -> Result<RedemptionBatch, LedgerError> {
    let bucket_type_str: String = row.try_get("bucket_type")?;
    let region_strs: Vec<String> = row.try_get("allowed_regions")?;
    let mut allowed_regions = Vec::with_capacity(region_strs.len());
    for r in region_strs {
        allowed_regions.push(r.parse()?);
    }
    Ok(RedemptionBatch {
        batch_id: row.try_get("batch_id")?,
        name: row.try_get("name")?,
        code_prefix: row.try_get("code_prefix")?,
        bucket_type: bucket_type_str.parse()?,
        credit_amount_micro_credits: MicroCredits::new(
            row.try_get("credit_amount_micro_credits")?,
        ),
        credit_valid_days: row.try_get("credit_valid_days")?,
        total_codes: row.try_get("total_codes")?,
        redeemed_codes: row.try_get("redeemed_codes")?,
        max_per_tenant: row.try_get("max_per_tenant")?,
        allowed_regions,
        expires_at: row.try_get("expires_at")?,
        status: row.try_get("status")?,
        created_by: row.try_get("created_by")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}
