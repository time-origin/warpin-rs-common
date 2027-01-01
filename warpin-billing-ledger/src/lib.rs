//! Immutable double-entry billing ledger, FEFO credit buckets, Turn budget reservations,
//! independent subject-scoped multi-timezone quotas, concurrent redemption codes, deficit
//! accounting, dual-approval adjustments, 4-status recharge orders, frozen `PaymentProvider`
//! trait, management reports, and three-way conservation reconciliation.
//!
//! ## Transaction Ownership Discipline
//!
//! Every mutating function in this crate takes `tx: &mut sqlx::Transaction<'_, sqlx::Postgres>`
//! and **never commits internally**. Callers compose multi-step operations inside a single
//! transaction (optionally wrapped with [`lock_order::run_retryable_tx`]) and commit or roll back
//! atomically.

pub mod adjustment;
pub mod bucket;
pub mod deficit;
pub mod error;
pub mod fx_repo;
pub mod ledger;
pub mod lock_order;
pub mod migrations;
pub mod models;
pub mod order;
pub mod payment_provider;
pub mod pricing_repo;
pub mod quota;
pub mod reconcile;
pub mod redemption;
pub mod reports_repo;
pub mod reservation;
pub mod wallet;

pub use error::LedgerError;
#[cfg(feature = "postgres")]
pub use error::is_retryable_sqlx_error;
pub use lock_order::{DEFAULT_MAX_TX_ATTEMPTS, TxIsolationLevel};
#[cfg(feature = "postgres")]
pub use lock_order::{
    BoxTxFuture, retry_backoff_duration, run_retryable_tx, run_retryable_tx_with_isolation,
};
#[cfg(feature = "postgres")]
pub use migrations::run_migrations;
pub use migrations::{MigrationScript, migration_sqls};
pub use models::*;
pub use payment_provider::{
    CheckoutSession, CreateCheckoutRequest, InitiateRefundRequest, NormalizedPaymentWebhook,
    PaymentProvider, PaymentProviderError, ProviderOrderSnapshot, ProviderRefundSnapshot,
};
pub use quota::{ComputedQuotaWindow, compute_quota_window};
pub use reconcile::{GlobalReconcileReport, ReconcileDiscrepancy, TenantReconcileReport};
pub use redemption::{
    HmacKeyRing, REDEMPTION_ALPHABET, REDEMPTION_PAYLOAD_LEN, generate_redemption_code,
    hmac_sha256_hex, mask_redemption_code, normalize_redemption_code,
};
pub use reports_repo::{
    CashflowReport, CashflowReportRow, CreditsFulfillmentReport, ReportTimeRange,
    RiskVarianceReport, ServiceContributionReport, ServiceContributionRow,
};
