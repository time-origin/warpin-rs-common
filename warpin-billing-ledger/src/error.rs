use thiserror::Error;
use uuid::Uuid;
use warpin_metering::{MeteringError, MicroCredits};

/// Structured domain error for `warpin-billing-ledger` with deterministic HTTP status
/// and machine-readable error code mappings (`400 / 402 / 403 / 404 / 409 / 500 / 503`).
#[derive(Debug, Error)]
pub enum LedgerError {
    // ── 402 Payment Required (business funds / quota / freeze controls ONLY) ──
    #[error("insufficient tenant credits: available={available}, requested={requested}")]
    InsufficientTenantCredits {
        available: MicroCredits,
        requested: MicroCredits,
    },

    #[error("space quota exceeded (space_id={space_id}, period={period_type}): remaining={remaining}, requested={requested}")]
    SpaceQuotaExceeded {
        space_id: String,
        period_type: String,
        remaining: MicroCredits,
        requested: MicroCredits,
    },

    #[error("user quota exceeded (user_id={user_id}, period={period_type}): remaining={remaining}, requested={requested}")]
    UserQuotaExceeded {
        user_id: String,
        period_type: String,
        remaining: MicroCredits,
        requested: MicroCredits,
    },

    #[error("app quota exceeded (app_id={app_id}, period={period_type}): remaining={remaining}, requested={requested}")]
    AppQuotaExceeded {
        app_id: String,
        period_type: String,
        remaining: MicroCredits,
        requested: MicroCredits,
    },

    #[error("single turn limit exceeded: limit={limit}, requested={requested}")]
    SingleTurnLimitExceeded {
        limit: MicroCredits,
        requested: MicroCredits,
    },

    #[error("wallet for tenant '{tenant_id}' is frozen or closed (status={status})")]
    WalletFrozen { tenant_id: String, status: String },

    #[error("member/subject is blocked by quota policy (scope={scope_type}, subject={subject_id})")]
    MemberBlocked {
        scope_type: String,
        subject_id: String,
    },

    // ── 403 Forbidden ──
    #[error("region '{wallet_region}' is not allowed for redemption batch {batch_id}")]
    RegionNotAllowed {
        batch_id: Uuid,
        wallet_region: String,
    },

    // ── 404 Not Found ──
    #[error("wallet not found for tenant '{tenant_id}'")]
    WalletNotFound { tenant_id: String },

    #[error("reservation {reservation_id} not found")]
    ReservationNotFound { reservation_id: Uuid },

    #[error("usage fact {event_id} not found")]
    UsageFactNotFound { event_id: Uuid },

    #[error("quota policy {policy_id} not found")]
    QuotaPolicyNotFound { policy_id: Uuid },

    #[error("redemption code not found")]
    RedemptionCodeNotFound,

    #[error("redemption batch {batch_id} not found")]
    RedemptionBatchNotFound { batch_id: Uuid },

    #[error("adjustment request {request_id} not found")]
    AdjustmentRequestNotFound { request_id: Uuid },

    #[error("topup SKU {sku_id} not found")]
    TopupSkuNotFound { sku_id: Uuid },

    #[error("price rule {price_id} not found")]
    PriceRuleNotFound { price_id: Uuid },

    // ── 409 Conflict ──
    #[error("idempotency conflict for key '{idempotency_key}': request payload digest mismatch")]
    IdempotencyConflict { idempotency_key: String },

    #[error("redemption code has already been redeemed")]
    CodeAlreadyRedeemed,

    #[error("redemption batch {batch_id} has been revoked or exhausted")]
    RedemptionBatchInactive { batch_id: Uuid, status: String },

    #[error("redemption code or batch {batch_id} has expired")]
    RedemptionCodeExpired { batch_id: Uuid },

    #[error("tenant '{tenant_id}' reached redemption limit ({max_per_tenant}) for batch {batch_id}")]
    BatchTenantLimitReached {
        batch_id: Uuid,
        tenant_id: String,
        max_per_tenant: i32,
    },

    #[error("price rule time interval overlaps with an existing active rule")]
    PriceIntervalOverlap(String),

    #[error("self-approval is forbidden for adjustment request {request_id} (actor={actor_id})")]
    SelfApprovalForbidden { request_id: Uuid, actor_id: String },

    #[error("adjustment request {request_id} payload digest mismatch")]
    AdjustmentPayloadMismatch { request_id: Uuid },

    #[error("adjustment request {request_id} is not pending approval (status={status})")]
    AdjustmentNotPending { request_id: Uuid, status: String },

    #[error("reservation {reservation_id} is not active (status={status})")]
    ReservationNotActive {
        reservation_id: Uuid,
        status: String,
    },

    #[error("stale lease epoch for reservation {reservation_id}: expected={expected}, actual={actual}")]
    StaleLeaseEpoch {
        reservation_id: Uuid,
        expected: i32,
        actual: i32,
    },

    #[error("retryable database serialization or deadlock conflict (sqlstate={sqlstate})")]
    RetryableConflict { sqlstate: String, message: String },

    // ── 400 Bad Request / Validation ──
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("ledger postings are unbalanced or insufficient: {0}")]
    UnbalancedLedgerEntry(String),

    #[error("metering error: {0}")]
    Metering(#[from] MeteringError),

    // ── 503 / 500 Database & Internal ──
    #[cfg(feature = "postgres")]
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("internal ledger error: {0}")]
    Internal(String),
}

impl LedgerError {
    /// Returns the canonical HTTP status code aligned with the Astro Nexus 401/402/403/404/409/503 spec.
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::InsufficientTenantCredits { .. }
            | Self::SpaceQuotaExceeded { .. }
            | Self::UserQuotaExceeded { .. }
            | Self::AppQuotaExceeded { .. }
            | Self::SingleTurnLimitExceeded { .. }
            | Self::WalletFrozen { .. }
            | Self::MemberBlocked { .. } => 402,

            Self::RegionNotAllowed { .. } => 403,

            Self::WalletNotFound { .. }
            | Self::ReservationNotFound { .. }
            | Self::UsageFactNotFound { .. }
            | Self::QuotaPolicyNotFound { .. }
            | Self::RedemptionCodeNotFound
            | Self::RedemptionBatchNotFound { .. }
            | Self::AdjustmentRequestNotFound { .. }
            | Self::TopupSkuNotFound { .. }
            | Self::PriceRuleNotFound { .. } => 404,

            Self::IdempotencyConflict { .. }
            | Self::CodeAlreadyRedeemed
            | Self::RedemptionBatchInactive { .. }
            | Self::RedemptionCodeExpired { .. }
            | Self::BatchTenantLimitReached { .. }
            | Self::PriceIntervalOverlap(_)
            | Self::SelfApprovalForbidden { .. }
            | Self::AdjustmentPayloadMismatch { .. }
            | Self::AdjustmentNotPending { .. }
            | Self::ReservationNotActive { .. }
            | Self::StaleLeaseEpoch { .. }
            | Self::RetryableConflict { .. } => 409,

            Self::InvalidInput(_) | Self::UnbalancedLedgerEntry(_) => 400,

            Self::Metering(MeteringError::PriceIntervalOverlap(_)) => 409,
            Self::Metering(_) => 400,

            #[cfg(feature = "postgres")]
            Self::Database(_) => 503,

            Self::Internal(_) => 500,
        }
    }

    /// Returns the stable machine-readable error code for API responses.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InsufficientTenantCredits { .. } => "INSUFFICIENT_TENANT_CREDITS",
            Self::SpaceQuotaExceeded { .. } => "SPACE_QUOTA_EXCEEDED",
            Self::UserQuotaExceeded { .. } => "USER_QUOTA_EXCEEDED",
            Self::AppQuotaExceeded { .. } => "APP_QUOTA_EXCEEDED",
            Self::SingleTurnLimitExceeded { .. } => "SINGLE_TURN_LIMIT_EXCEEDED",
            Self::WalletFrozen { .. } => "WALLET_FROZEN",
            Self::MemberBlocked { .. } => "MEMBER_BLOCKED",
            Self::RegionNotAllowed { .. } => "REGION_NOT_ALLOWED",
            Self::WalletNotFound { .. } => "WALLET_NOT_FOUND",
            Self::ReservationNotFound { .. } => "RESERVATION_NOT_FOUND",
            Self::UsageFactNotFound { .. } => "USAGE_FACT_NOT_FOUND",
            Self::QuotaPolicyNotFound { .. } => "QUOTA_POLICY_NOT_FOUND",
            Self::RedemptionCodeNotFound => "REDEMPTION_CODE_NOT_FOUND",
            Self::RedemptionBatchNotFound { .. } => "REDEMPTION_BATCH_NOT_FOUND",
            Self::AdjustmentRequestNotFound { .. } => "ADJUSTMENT_REQUEST_NOT_FOUND",
            Self::TopupSkuNotFound { .. } => "TOPUP_SKU_NOT_FOUND",
            Self::PriceRuleNotFound { .. } => "PRICE_RULE_NOT_FOUND",
            Self::IdempotencyConflict { .. } => "IDEMPOTENCY_CONFLICT",
            Self::CodeAlreadyRedeemed => "CODE_ALREADY_REDEEMED",
            Self::RedemptionBatchInactive { .. } => "REDEMPTION_BATCH_INACTIVE",
            Self::RedemptionCodeExpired { .. } => "REDEMPTION_CODE_EXPIRED",
            Self::BatchTenantLimitReached { .. } => "BATCH_TENANT_LIMIT_REACHED",
            Self::PriceIntervalOverlap(_) => "PRICE_INTERVAL_OVERLAP",
            Self::SelfApprovalForbidden { .. } => "SELF_APPROVAL_FORBIDDEN",
            Self::AdjustmentPayloadMismatch { .. } => "ADJUSTMENT_PAYLOAD_MISMATCH",
            Self::AdjustmentNotPending { .. } => "ADJUSTMENT_NOT_PENDING",
            Self::ReservationNotActive { .. } => "RESERVATION_NOT_ACTIVE",
            Self::StaleLeaseEpoch { .. } => "STALE_LEASE_EPOCH",
            Self::RetryableConflict { .. } => "RETRYABLE_DB_CONFLICT",
            Self::InvalidInput(_) => "INVALID_INPUT",
            Self::UnbalancedLedgerEntry(_) => "UNBALANCED_LEDGER_ENTRY",
            Self::Metering(MeteringError::PriceIntervalOverlap(_)) => "PRICE_INTERVAL_OVERLAP",
            Self::Metering(_) => "METERING_ERROR",
            #[cfg(feature = "postgres")]
            Self::Database(_) => "BILLING_DB_UNAVAILABLE",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }

    /// Returns `true` if this error represents a PostgreSQL serialization (`40001`) or deadlock (`40P01`) failure.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::RetryableConflict { .. } => true,
            #[cfg(feature = "postgres")]
            Self::Database(err) => is_retryable_sqlx_error(err),
            _ => false,
        }
    }
}

/// Returns `true` when `err` is PostgreSQL SQLSTATE `40P01` (`deadlock_detected`)
/// or `40001` (`serialization_failure`).
#[cfg(feature = "postgres")]
pub fn is_retryable_sqlx_error(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        return matches!(db_err.code().as_deref(), Some("40P01") | Some("40001"));
    }
    false
}
