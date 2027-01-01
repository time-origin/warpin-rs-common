//! Global lock ordering discipline and retryable PostgreSQL transaction wrapper.
//!
//! ## Global Lock Acquisition Order
//!
//! Every mutating operation in `warpin-billing-ledger` MUST acquire row locks strictly in this
//! ascending order to minimize deadlocks across concurrent reservations, settlements,
//! finalizations, topups, redemptions, expirations, and adjustments:
//!
//! 1. `billing_wallets` (`ORDER BY tenant_id ASC`, `FOR UPDATE`)
//! 2. `billing_redemption_tenant_counts` (`(batch_id, tenant_id)` `FOR UPDATE`)
//! 3. `billing_redemption_codes` (`code_hash` / `code_id` `FOR UPDATE`)
//! 4. `billing_redemption_batches` (`batch_id` `FOR UPDATE`)
//! 5. `billing_reservations` (`ORDER BY reservation_id ASC`, `FOR UPDATE`)
//! 6. `billing_credit_buckets` (under wallet lock; FEFO order or `ORDER BY bucket_id ASC`, `FOR UPDATE`)
//! 7. `billing_quota_usage_windows` (`ORDER BY (tenant_id, subject_scope_type, space_id, subject_id, period_type, window_start_utc) ASC`, `FOR UPDATE`)
//! 8. `billing_deficit_records` (`ORDER BY created_at ASC, deficit_id ASC`, `FOR UPDATE`)
//! 9. `billing_adjustment_requests` (`ORDER BY request_id ASC`, `FOR UPDATE`)
//! 10. `billing_ledger_entries` & `billing_ledger_postings` (append-only `INSERT`s)

#[cfg(feature = "postgres")]
use std::future::Future;
#[cfg(feature = "postgres")]
use std::pin::Pin;
#[cfg(feature = "postgres")]
use std::time::Duration;

#[cfg(feature = "postgres")]
use rand::Rng;
#[cfg(feature = "postgres")]
use sqlx::{PgPool, Postgres, Transaction};

#[cfg(feature = "postgres")]
use crate::error::{LedgerError, is_retryable_sqlx_error};

/// Default maximum attempts for retryable transactions (`1` initial + `4` retries = `5`).
pub const DEFAULT_MAX_TX_ATTEMPTS: usize = 5;

/// Canonical SQL transaction isolation levels supported by [`run_retryable_tx_with_isolation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxIsolationLevel {
    ReadCommitted,
    RepeatableRead,
    Serializable,
}

impl TxIsolationLevel {
    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::ReadCommitted => "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
            Self::RepeatableRead => "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
            Self::Serializable => "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
        }
    }
}

/// Computes exponential backoff duration with random jitter for retry attempt `attempt` (0-indexed).
#[cfg(feature = "postgres")]
pub fn retry_backoff_duration(attempt: usize) -> Duration {
    let shift = attempt.min(6) as u32;
    let base_ms: u64 = 10_u64.saturating_mul(1_u64 << shift);
    let jitter_ms: u64 = rand::thread_rng().gen_range(0..=20);
    Duration::from_millis((base_ms + jitter_ms).min(500))
}

/// Boxed transaction body future returned by closures passed into [`run_retryable_tx`].
#[cfg(feature = "postgres")]
pub type BoxTxFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, LedgerError>> + Send + 'a>>;

/// Executes a transactional closure against `pool` with automatic retries on PostgreSQL
/// deadlock (`40P01`) and serialization failure (`40001`), using exponential backoff + jitter
/// up to [`DEFAULT_MAX_TX_ATTEMPTS`] (5 attempts).
///
/// The closure receives `&mut Transaction<'_, Postgres>` and MUST NOT commit or roll back;
/// commit/rollback is managed atomically by this wrapper.
#[cfg(feature = "postgres")]
pub async fn run_retryable_tx<T, F>(pool: &PgPool, op: F) -> Result<T, LedgerError>
where
    T: Send,
    F: for<'a> FnMut(&'a mut Transaction<'_, Postgres>) -> BoxTxFuture<'a, T>,
{
    run_retryable_tx_with_isolation(
        pool,
        TxIsolationLevel::ReadCommitted,
        DEFAULT_MAX_TX_ATTEMPTS,
        op,
    )
    .await
}

/// Executes a transactional closure with an explicit [`TxIsolationLevel`] and custom retry cap.
#[cfg(feature = "postgres")]
pub async fn run_retryable_tx_with_isolation<T, F>(
    pool: &PgPool,
    isolation: TxIsolationLevel,
    max_attempts: usize,
    mut op: F,
) -> Result<T, LedgerError>
where
    T: Send,
    F: for<'a> FnMut(&'a mut Transaction<'_, Postgres>) -> BoxTxFuture<'a, T>,
{
    let attempts = max_attempts.max(1);
    let mut last_err: Option<LedgerError> = None;

    for attempt in 0..attempts {
        let mut tx = match pool.begin().await {
            Ok(tx) => tx,
            Err(err) if is_retryable_sqlx_error(&err) && attempt + 1 < attempts => {
                let backoff = retry_backoff_duration(attempt);
                tracing::warn!(
                    attempt = attempt + 1,
                    backoff_ms = backoff.as_millis() as u64,
                    error = %err,
                    "retryable error starting billing transaction"
                );
                last_err = Some(LedgerError::Database(err));
                tokio::time::sleep(backoff).await;
                continue;
            }
            Err(err) => return Err(LedgerError::Database(err)),
        };

        if isolation != TxIsolationLevel::ReadCommitted {
            sqlx::query(isolation.as_sql()).execute(&mut *tx).await?;
        }

        match op(&mut tx).await {
            Ok(value) => match tx.commit().await {
                Ok(()) => return Ok(value),
                Err(err) if is_retryable_sqlx_error(&err) && attempt + 1 < attempts => {
                    let backoff = retry_backoff_duration(attempt);
                    tracing::warn!(
                        attempt = attempt + 1,
                        backoff_ms = backoff.as_millis() as u64,
                        error = %err,
                        "retryable error committing billing transaction"
                    );
                    last_err = Some(LedgerError::Database(err));
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                Err(err) => return Err(LedgerError::Database(err)),
            },
            Err(err) if err.is_retryable() && attempt + 1 < attempts => {
                let _ = tx.rollback().await;
                let backoff = retry_backoff_duration(attempt);
                tracing::warn!(
                    attempt = attempt + 1,
                    backoff_ms = backoff.as_millis() as u64,
                    error = %err,
                    "retrying billing transaction after serialization/deadlock conflict"
                );
                last_err = Some(err);
                tokio::time::sleep(backoff).await;
                continue;
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        LedgerError::Internal("retryable transaction exhausted attempts without error".to_string())
    }))
}
