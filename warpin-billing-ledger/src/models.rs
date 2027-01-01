use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use warpin_metering::{CurrencyCode, FiatMicros, MicroCredits};

use crate::error::LedgerError;

/// Billing geographic market region (`CN` vs `GLOBAL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BillingRegion {
    Cn,
    Global,
}

impl BillingRegion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cn => "CN",
            Self::Global => "GLOBAL",
        }
    }
}

impl fmt::Display for BillingRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BillingRegion {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "CN" => Ok(Self::Cn),
            "GLOBAL" => Ok(Self::Global),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid billing_region '{other}'"
            ))),
        }
    }
}

/// Lifecycle state of a tenant wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WalletStatus {
    Active,
    Frozen,
    Closed,
}

impl WalletStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Frozen => "FROZEN",
            Self::Closed => "CLOSED",
        }
    }
}

impl FromStr for WalletStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ACTIVE" => Ok(Self::Active),
            "FROZEN" => Ok(Self::Frozen),
            "CLOSED" => Ok(Self::Closed),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid wallet status '{other}'"
            ))),
        }
    }
}

/// Tenant unified credit wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingWallet {
    pub wallet_id: Uuid,
    pub tenant_id: String,
    pub billing_region: BillingRegion,
    pub country_code: String,
    pub preferred_currency: CurrencyCode,
    pub default_timezone: String,
    pub status: WalletStatus,
    pub available_micro_credits: MicroCredits,
    pub frozen_micro_credits: MicroCredits,
    pub debt_micro_credits: MicroCredits,
    pub credit_limit_micro_credits: MicroCredits,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// FEFO bucket category (`EXPIRING_BONUS` -> `PERMANENT_BONUS` -> `PAID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BucketType {
    ExpiringBonus,
    PermanentBonus,
    Paid,
}

impl BucketType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExpiringBonus => "EXPIRING_BONUS",
            Self::PermanentBonus => "PERMANENT_BONUS",
            Self::Paid => "PAID",
        }
    }
}

impl FromStr for BucketType {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "EXPIRING_BONUS" => Ok(Self::ExpiringBonus),
            "PERMANENT_BONUS" => Ok(Self::PermanentBonus),
            "PAID" => Ok(Self::Paid),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid bucket_type '{other}'"
            ))),
        }
    }
}

/// Provenance of a credit bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BucketSourceType {
    Topup,
    TopupBonus,
    SignupBonus,
    AdminGrant,
    RedemptionCode,
    Adjustment,
    RefundRestore,
}

impl BucketSourceType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Topup => "TOPUP",
            Self::TopupBonus => "TOPUP_BONUS",
            Self::SignupBonus => "SIGNUP_BONUS",
            Self::AdminGrant => "ADMIN_GRANT",
            Self::RedemptionCode => "REDEMPTION_CODE",
            Self::Adjustment => "ADJUSTMENT",
            Self::RefundRestore => "REFUND_RESTORE",
        }
    }
}

impl FromStr for BucketSourceType {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "TOPUP" => Ok(Self::Topup),
            "TOPUP_BONUS" => Ok(Self::TopupBonus),
            "SIGNUP_BONUS" => Ok(Self::SignupBonus),
            "ADMIN_GRANT" => Ok(Self::AdminGrant),
            "REDEMPTION_CODE" => Ok(Self::RedemptionCode),
            "ADJUSTMENT" => Ok(Self::Adjustment),
            "REFUND_RESTORE" => Ok(Self::RefundRestore),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid bucket source_type '{other}'"
            ))),
        }
    }
}

/// Lifecycle state of a credit bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BucketStatus {
    Active,
    Depleted,
    Expired,
}

impl BucketStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Depleted => "DEPLETED",
            Self::Expired => "EXPIRED",
        }
    }
}

impl FromStr for BucketStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ACTIVE" => Ok(Self::Active),
            "DEPLETED" => Ok(Self::Depleted),
            "EXPIRED" => Ok(Self::Expired),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid bucket status '{other}'"
            ))),
        }
    }
}

/// Individual FEFO credit bucket belonging to a tenant wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditBucket {
    pub bucket_id: Uuid,
    pub wallet_id: Uuid,
    pub tenant_id: String,
    pub bucket_type: BucketType,
    pub source_type: BucketSourceType,
    pub source_ref: String,
    pub initial_micro_credits: MicroCredits,
    pub remaining_micro_credits: MicroCredits,
    pub reserved_micro_credits: MicroCredits,
    pub expires_at: Option<DateTime<Utc>>,
    pub status: BucketStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Classification of an immutable double-entry ledger transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LedgerEntryType {
    Topup,
    Grant,
    Redeem,
    Hold,
    Settle,
    Release,
    Expire,
    Refund,
    DisputeHold,
    DisputeRelease,
    Clawback,
    DebtRepay,
    Adjustment,
}

impl LedgerEntryType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Topup => "TOPUP",
            Self::Grant => "GRANT",
            Self::Redeem => "REDEEM",
            Self::Hold => "HOLD",
            Self::Settle => "SETTLE",
            Self::Release => "RELEASE",
            Self::Expire => "EXPIRE",
            Self::Refund => "REFUND",
            Self::DisputeHold => "DISPUTE_HOLD",
            Self::DisputeRelease => "DISPUTE_RELEASE",
            Self::Clawback => "CLAWBACK",
            Self::DebtRepay => "DEBT_REPAY",
            Self::Adjustment => "ADJUSTMENT",
        }
    }
}

impl FromStr for LedgerEntryType {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "TOPUP" => Ok(Self::Topup),
            "GRANT" => Ok(Self::Grant),
            "REDEEM" => Ok(Self::Redeem),
            "HOLD" => Ok(Self::Hold),
            "SETTLE" => Ok(Self::Settle),
            "RELEASE" => Ok(Self::Release),
            "EXPIRE" => Ok(Self::Expire),
            "REFUND" => Ok(Self::Refund),
            "DISPUTE_HOLD" => Ok(Self::DisputeHold),
            "DISPUTE_RELEASE" => Ok(Self::DisputeRelease),
            "CLAWBACK" => Ok(Self::Clawback),
            "DEBT_REPAY" => Ok(Self::DebtRepay),
            "ADJUSTMENT" => Ok(Self::Adjustment),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid ledger entry_type '{other}'"
            ))),
        }
    }
}

/// Immutable double-entry ledger header row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub entry_id: Uuid,
    pub idempotency_key: String,
    pub request_digest: String,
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
    pub created_at: DateTime<Utc>,
}

/// Immutable double-entry posting line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerPosting {
    pub posting_id: i64,
    pub entry_id: Uuid,
    pub wallet_id: Uuid,
    pub tenant_id: String,
    pub asset_unit: String,
    pub account_code: String,
    pub bucket_id: Option<Uuid>,
    pub amount_micro_credits: MicroCredits,
    pub created_at: DateTime<Utc>,
}

/// Input specification for a balanced posting leg.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostingSpec {
    pub account_code: String,
    pub bucket_id: Option<Uuid>,
    pub amount_micro_credits: MicroCredits,
}

impl PostingSpec {
    pub const WALLET_AVAILABLE: &'static str = "wallet:available";
    pub const WALLET_FROZEN: &'static str = "wallet:frozen";
    pub const WALLET_DEBT: &'static str = "wallet:debt";

    pub fn new(
        account_code: impl Into<String>,
        bucket_id: Option<Uuid>,
        amount_micro_credits: MicroCredits,
    ) -> Self {
        Self {
            account_code: account_code.into(),
            bucket_id,
            amount_micro_credits,
        }
    }
}

/// Purpose of a credit reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReservationPurpose {
    Execution,
    Refund,
    Dispute,
}

impl ReservationPurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Execution => "EXECUTION",
            Self::Refund => "REFUND",
            Self::Dispute => "DISPUTE",
        }
    }
}

impl FromStr for ReservationPurpose {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "EXECUTION" => Ok(Self::Execution),
            "REFUND" => Ok(Self::Refund),
            "DISPUTE" => Ok(Self::Dispute),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid reservation purpose '{other}'"
            ))),
        }
    }
}

/// Lifecycle state of a Turn budget reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReservationStatus {
    Active,
    Finalizing,
    Settled,
    Released,
    ExpiredReview,
}

impl ReservationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Finalizing => "FINALIZING",
            Self::Settled => "SETTLED",
            Self::Released => "RELEASED",
            Self::ExpiredReview => "EXPIRED_REVIEW",
        }
    }
}

impl FromStr for ReservationStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ACTIVE" => Ok(Self::Active),
            "FINALIZING" => Ok(Self::Finalizing),
            "SETTLED" => Ok(Self::Settled),
            "RELEASED" => Ok(Self::Released),
            "EXPIRED_REVIEW" => Ok(Self::ExpiredReview),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid reservation status '{other}'"
            ))),
        }
    }
}

/// Turn-level budget reservation header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingReservation {
    pub reservation_id: Uuid,
    pub idempotency_key: String,
    pub request_digest: String,
    pub wallet_id: Uuid,
    pub tenant_id: String,
    pub space_id: String,
    pub user_id: String,
    pub app_id: String,
    pub session_id: Option<Uuid>,
    pub turn_id: Option<Uuid>,
    pub purpose: ReservationPurpose,
    pub lease_epoch: i32,
    pub reserved_micro_credits: MicroCredits,
    pub settled_micro_credits: MicroCredits,
    pub released_micro_credits: MicroCredits,
    pub status: ReservationStatus,
    pub lease_expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Bucket-level slice allocated to a reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationBucketAllocation {
    pub reservation_id: Uuid,
    pub bucket_id: Uuid,
    pub tenant_id: String,
    pub allocated_micro_credits: MicroCredits,
    pub settled_micro_credits: MicroCredits,
    pub released_micro_credits: MicroCredits,
    pub fefo_order: i32,
}

/// Quota policy scope type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuotaScopeType {
    Space,
    User,
    SpaceUser,
    App,
    DefaultMember,
}

impl QuotaScopeType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Space => "SPACE",
            Self::User => "USER",
            Self::SpaceUser => "SPACE_USER",
            Self::App => "APP",
            Self::DefaultMember => "DEFAULT_MEMBER",
        }
    }
}

impl FromStr for QuotaScopeType {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "SPACE" => Ok(Self::Space),
            "USER" => Ok(Self::User),
            "SPACE_USER" => Ok(Self::SpaceUser),
            "APP" => Ok(Self::App),
            "DEFAULT_MEMBER" => Ok(Self::DefaultMember),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid quota scope_type '{other}'"
            ))),
        }
    }
}

/// Concrete subject scope stored in `billing_quota_usage_windows` (never `DEFAULT_MEMBER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuotaSubjectScopeType {
    Space,
    User,
    SpaceUser,
    App,
}

impl QuotaSubjectScopeType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Space => "SPACE",
            Self::User => "USER",
            Self::SpaceUser => "SPACE_USER",
            Self::App => "APP",
        }
    }
}

impl FromStr for QuotaSubjectScopeType {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "SPACE" => Ok(Self::Space),
            "USER" => Ok(Self::User),
            "SPACE_USER" => Ok(Self::SpaceUser),
            "APP" => Ok(Self::App),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid quota subject_scope_type '{other}'"
            ))),
        }
    }
}

/// Quota window recurrence period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuotaPeriodType {
    Daily,
    Weekly,
    Monthly,
    #[serde(alias = "LIFETIME")]
    Total,
}

impl QuotaPeriodType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "DAILY",
            Self::Weekly => "WEEKLY",
            Self::Monthly => "MONTHLY",
            Self::Total => "TOTAL",
        }
    }

    pub const ALL: [Self; 4] = [Self::Daily, Self::Weekly, Self::Monthly, Self::Total];
}

impl FromStr for QuotaPeriodType {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "DAILY" => Ok(Self::Daily),
            "WEEKLY" => Ok(Self::Weekly),
            "MONTHLY" => Ok(Self::Monthly),
            "TOTAL" | "LIFETIME" => Ok(Self::Total),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid quota period_type '{other}'"
            ))),
        }
    }
}

/// Quota enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuotaEnforcementStatus {
    Active,
    Blocked,
    Disabled,
}

impl QuotaEnforcementStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Blocked => "BLOCKED",
            Self::Disabled => "DISABLED",
        }
    }
}

impl FromStr for QuotaEnforcementStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ACTIVE" => Ok(Self::Active),
            "BLOCKED" => Ok(Self::Blocked),
            "DISABLED" => Ok(Self::Disabled),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid quota enforcement_status '{other}'"
            ))),
        }
    }
}

/// Quota policy rule record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaPolicy {
    pub policy_id: Uuid,
    pub tenant_id: String,
    pub scope_type: QuotaScopeType,
    pub space_id: String,
    pub subject_id: String,
    pub period_type: QuotaPeriodType,
    pub timezone: String,
    pub hard_limit_micro_credits: MicroCredits,
    pub soft_alert_ratio_bps: i32,
    pub max_single_turn_micro_credits: Option<MicroCredits>,
    pub enforcement_status: QuotaEnforcementStatus,
    pub policy_version: i32,
    pub updated_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Independent subject-keyed usage counter window (NO `policy_id` in PK).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUsageWindow {
    pub tenant_id: String,
    pub subject_scope_type: QuotaSubjectScopeType,
    pub space_id: String,
    pub subject_id: String,
    pub period_type: QuotaPeriodType,
    pub window_start_utc: DateTime<Utc>,
    pub window_end_utc: Option<DateTime<Utc>>,
    pub timezone_snapshot: String,
    pub used_micro_credits: MicroCredits,
    pub reserved_micro_credits: MicroCredits,
    pub updated_at: DateTime<Utc>,
}

/// Quota allocation row attached to a reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationQuotaAllocation {
    pub reservation_id: Uuid,
    pub tenant_id: String,
    pub subject_scope_type: QuotaSubjectScopeType,
    pub space_id: String,
    pub subject_id: String,
    pub period_type: QuotaPeriodType,
    pub window_start_utc: DateTime<Utc>,
    pub allocated_micro_credits: MicroCredits,
    pub settled_micro_credits: MicroCredits,
    pub released_micro_credits: MicroCredits,
}

/// Soft alert triggered when a reservation crosses `soft_alert_ratio_bps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaSoftAlert {
    pub policy_id: Uuid,
    pub subject_scope_type: QuotaSubjectScopeType,
    pub space_id: String,
    pub subject_id: String,
    pub period_type: QuotaPeriodType,
    pub hard_limit_micro_credits: MicroCredits,
    pub projected_total_micro_credits: MicroCredits,
    pub soft_alert_ratio_bps: i32,
}

/// Settlement status of a persisted usage fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FactSettledStatus {
    Accepted,
    Settled,
    ZeroCharge,
    PendingPricing,
    NeedsReview,
}

impl FactSettledStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "ACCEPTED",
            Self::Settled => "SETTLED",
            Self::ZeroCharge => "ZERO_CHARGE",
            Self::PendingPricing => "PENDING_PRICING",
            Self::NeedsReview => "NEEDS_REVIEW",
        }
    }
}

impl FromStr for FactSettledStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ACCEPTED" => Ok(Self::Accepted),
            "SETTLED" => Ok(Self::Settled),
            "ZERO_CHARGE" => Ok(Self::ZeroCharge),
            "PENDING_PRICING" => Ok(Self::PendingPricing),
            "NEEDS_REVIEW" => Ok(Self::NeedsReview),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid settled_status '{other}'"
            ))),
        }
    }
}

/// Persisted usage fact row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageFactRecord {
    pub event_id: Uuid,
    pub operation_id: Uuid,
    pub attempt_id: Uuid,
    pub reservation_id: Option<Uuid>,
    pub payload_digest: String,
    pub tenant_id: String,
    pub space_id: String,
    pub user_id: Option<String>,
    pub app_id: Option<String>,
    pub project_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub turn_id: Option<Uuid>,
    pub swarm_agent_id: Option<Uuid>,
    pub agent_role: Option<String>,
    pub resource_kind: String,
    pub provider: String,
    pub model_key: String,
    pub adapter_version: String,
    pub provider_request_id: Option<String>,
    pub tenant_billable: bool,
    pub usage_status: String,
    pub raw_usage: serde_json::Value,
    pub normalized_metrics: serde_json::Value,
    pub attribution: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
    pub settled_status: FactSettledStatus,
    pub charged_micro_credits: MicroCredits,
    pub provider_cost_micros: FiatMicros,
    pub provider_cost_currency: CurrencyCode,
    pub cost_basis: String,
    pub cost_fx_rate_id: Option<Uuid>,
    pub reporting_currency: CurrencyCode,
    pub reporting_cost_micros: FiatMicros,
    pub ledger_entry_id: Option<Uuid>,
    pub recorded_at: DateTime<Utc>,
    pub settled_at: Option<DateTime<Utc>>,
}

/// Origin of a wallet deficit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeficitSourceType {
    ChargebackClawback,
    LateUsageOverrun,
    AdminAdjustment,
}

impl DeficitSourceType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChargebackClawback => "CHARGEBACK_CLAWBACK",
            Self::LateUsageOverrun => "LATE_USAGE_OVERRUN",
            Self::AdminAdjustment => "ADMIN_ADJUSTMENT",
        }
    }
}

impl FromStr for DeficitSourceType {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "CHARGEBACK_CLAWBACK" => Ok(Self::ChargebackClawback),
            "LATE_USAGE_OVERRUN" => Ok(Self::LateUsageOverrun),
            "ADMIN_ADJUSTMENT" => Ok(Self::AdminAdjustment),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid deficit source_type '{other}'"
            ))),
        }
    }
}

/// Lifecycle state of a deficit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeficitStatus {
    Open,
    Recovered,
    Waived,
}

impl DeficitStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Recovered => "RECOVERED",
            Self::Waived => "WAIVED",
        }
    }
}

impl FromStr for DeficitStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "OPEN" => Ok(Self::Open),
            "RECOVERED" => Ok(Self::Recovered),
            "WAIVED" => Ok(Self::Waived),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid deficit status '{other}'"
            ))),
        }
    }
}

/// Tracked negative shortfall record (keeps `wallet.available_micro_credits >= 0` intact).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeficitRecord {
    pub deficit_id: Uuid,
    pub wallet_id: Uuid,
    pub tenant_id: String,
    pub source_type: DeficitSourceType,
    pub source_ref: String,
    pub amount_micro_credits: MicroCredits,
    pub remaining_micro_credits: MicroCredits,
    pub status: DeficitStatus,
    pub ledger_entry_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Direction of a dual-approval admin adjustment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdjustmentDirection {
    Credit,
    Debit,
}

impl AdjustmentDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Credit => "CREDIT",
            Self::Debit => "DEBIT",
        }
    }
}

impl FromStr for AdjustmentDirection {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "CREDIT" => Ok(Self::Credit),
            "DEBIT" => Ok(Self::Debit),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid adjustment direction '{other}'"
            ))),
        }
    }
}

/// Lifecycle state of an adjustment approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdjustmentStatus {
    PendingApproval,
    ApprovedExecuted,
    Rejected,
    Cancelled,
}

impl AdjustmentStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "PENDING_APPROVAL",
            Self::ApprovedExecuted => "APPROVED_EXECUTED",
            Self::Rejected => "REJECTED",
            Self::Cancelled => "CANCELLED",
        }
    }
}

impl FromStr for AdjustmentStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PENDING_APPROVAL" => Ok(Self::PendingApproval),
            "APPROVED_EXECUTED" => Ok(Self::ApprovedExecuted),
            "REJECTED" => Ok(Self::Rejected),
            "CANCELLED" => Ok(Self::Cancelled),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid adjustment status '{other}'"
            ))),
        }
    }
}

/// Dual-admin manual adjustment request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdjustmentRequestRecord {
    pub request_id: Uuid,
    pub idempotency_key: String,
    pub tenant_id: String,
    pub direction: AdjustmentDirection,
    pub bucket_type: BucketType,
    pub amount_micro_credits: MicroCredits,
    pub expires_at: Option<DateTime<Utc>>,
    pub related_event_id: Option<Uuid>,
    pub reason: String,
    pub payload_digest: String,
    pub requested_by: String,
    pub approved_by: Option<String>,
    pub status: AdjustmentStatus,
    pub decision_note: Option<String>,
    pub ledger_entry_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

/// Regional signup bonus configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignupBonusConfig {
    pub billing_region: BillingRegion,
    pub enabled: bool,
    pub bonus_micro_credits: MicroCredits,
    pub valid_days: Option<i32>,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

/// Topup SKU catalog row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopupSku {
    pub sku_id: Uuid,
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
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Orthogonal payment status on `billing_recharge_orders`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaymentStatus {
    Created,
    Paying,
    Paid,
    Failed,
    Expired,
    Closed,
}

impl PaymentStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "CREATED",
            Self::Paying => "PAYING",
            Self::Paid => "PAID",
            Self::Failed => "FAILED",
            Self::Expired => "EXPIRED",
            Self::Closed => "CLOSED",
        }
    }
}

impl FromStr for PaymentStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "CREATED" => Ok(Self::Created),
            "PAYING" => Ok(Self::Paying),
            "PAID" => Ok(Self::Paid),
            "FAILED" => Ok(Self::Failed),
            "EXPIRED" => Ok(Self::Expired),
            "CLOSED" => Ok(Self::Closed),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid payment_status '{other}'"
            ))),
        }
    }
}

/// Orthogonal credit issuance status on `billing_recharge_orders`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CreditStatus {
    Pending,
    Credited,
    PartiallyClawedBack,
    ClawedBack,
}

impl CreditStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Credited => "CREDITED",
            Self::PartiallyClawedBack => "PARTIALLY_CLAWED_BACK",
            Self::ClawedBack => "CLAWED_BACK",
        }
    }
}

impl FromStr for CreditStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PENDING" => Ok(Self::Pending),
            "CREDITED" => Ok(Self::Credited),
            "PARTIALLY_CLAWED_BACK" => Ok(Self::PartiallyClawedBack),
            "CLAWED_BACK" => Ok(Self::ClawedBack),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid credit_status '{other}'"
            ))),
        }
    }
}

/// Orthogonal refund status on `billing_recharge_orders`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RefundStatus {
    None,
    Pending,
    PartiallyRefunded,
    Refunded,
}

impl RefundStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Pending => "PENDING",
            Self::PartiallyRefunded => "PARTIALLY_REFUNDED",
            Self::Refunded => "REFUNDED",
        }
    }
}

impl FromStr for RefundStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "NONE" => Ok(Self::None),
            "PENDING" => Ok(Self::Pending),
            "PARTIALLY_REFUNDED" => Ok(Self::PartiallyRefunded),
            "REFUNDED" => Ok(Self::Refunded),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid refund_status '{other}'"
            ))),
        }
    }
}

/// Orthogonal dispute/chargeback status on `billing_recharge_orders`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DisputeStatus {
    None,
    Opened,
    Won,
    Lost,
}

impl DisputeStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Opened => "OPENED",
            Self::Won => "WON",
            Self::Lost => "LOST",
        }
    }
}

impl FromStr for DisputeStatus {
    type Err = LedgerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "NONE" => Ok(Self::None),
            "OPENED" => Ok(Self::Opened),
            "WON" => Ok(Self::Won),
            "LOST" => Ok(Self::Lost),
            other => Err(LedgerError::InvalidInput(format!(
                "invalid dispute_status '{other}'"
            ))),
        }
    }
}

/// 4-status orthogonal recharge order record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RechargeOrder {
    pub order_id: Uuid,
    pub order_no: String,
    pub idempotency_key: String,
    pub request_digest: String,
    pub wallet_id: Uuid,
    pub tenant_id: String,
    pub sku_id: Option<Uuid>,
    pub billing_region: BillingRegion,
    pub channel: String,
    pub merchant_account: String,
    pub provider_env: String,
    pub provider_trade_no: Option<String>,
    pub currency: CurrencyCode,
    pub gross_amount_fiat_micros: FiatMicros,
    pub tax_amount_fiat_micros: FiatMicros,
    pub channel_fee_fiat_micros: FiatMicros,
    pub net_amount_fiat_micros: FiatMicros,
    pub fx_rate_id: Option<Uuid>,
    pub reporting_currency: CurrencyCode,
    pub reporting_gross_micros: FiatMicros,
    pub reporting_net_micros: FiatMicros,
    pub paid_micro_credits: MicroCredits,
    pub bonus_micro_credits: MicroCredits,
    pub bonus_valid_days: Option<i32>,
    pub payment_status: PaymentStatus,
    pub credit_status: CreditStatus,
    pub refund_status: RefundStatus,
    pub dispute_status: DisputeStatus,
    pub refund_policy_snapshot: serde_json::Value,
    pub ledger_entry_id: Option<Uuid>,
    pub created_by: String,
    pub note: String,
    pub paid_at: Option<DateTime<Utc>>,
    pub credited_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Redemption batch metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedemptionBatch {
    pub batch_id: Uuid,
    pub name: String,
    pub code_prefix: String,
    pub bucket_type: BucketType,
    pub credit_amount_micro_credits: MicroCredits,
    pub credit_valid_days: Option<i32>,
    pub total_codes: i32,
    pub redeemed_codes: i32,
    pub max_per_tenant: i32,
    pub allowed_regions: Vec<BillingRegion>,
    pub expires_at: Option<DateTime<Utc>>,
    pub status: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Persisted payment webhook deduplication record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentWebhookEventRecord {
    pub webhook_event_id: Uuid,
    pub provider: String,
    pub merchant_account: String,
    pub environment: String,
    pub event_type: String,
    pub provider_event_id: String,
    pub order_no: Option<String>,
    pub provider_trade_no: Option<String>,
    pub payload_digest: String,
    pub raw_payload: serde_json::Value,
    pub process_status: String,
    pub error_message: Option<String>,
    pub received_at: DateTime<Utc>,
    pub processed_at: Option<DateTime<Utc>>,
}
