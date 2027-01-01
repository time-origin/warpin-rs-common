use chrono::{DateTime, Utc};
use thiserror::Error;
use uuid::Uuid;

use crate::pricing::PriceTrack;

/// Details describing two active price rules with overlapping effective intervals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceOverlapDetail {
    pub tenant_id: String,
    pub resource_kind: String,
    pub provider: String,
    pub model_key: String,
    pub metric_key: String,
    pub track: PriceTrack,
    pub existing_price_id: Uuid,
    pub conflicting_price_id: Uuid,
}

/// Details describing a missing active price rule for a required metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingPriceDetail {
    pub tenant_id: String,
    pub resource_kind: String,
    pub provider: String,
    pub model_key: String,
    pub metric_key: String,
    pub track: PriceTrack,
}

/// Errors returned by metering, normalization, pricing, and FX conversion routines.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MeteringError {
    /// Checked integer arithmetic exceeded `i64`/`i128` bounds.
    #[error("integer arithmetic overflow: {0}")]
    Overflow(String),

    /// Attempted to divide by zero (e.g., rational rate denominator is zero).
    #[error("division by zero")]
    DivisionByZero,

    /// Decimal-string representation was malformed, non-canonical, or out of `i64` range.
    #[error("invalid decimal string: {0}")]
    InvalidDecimalString(String),

    /// Currency code was not a valid uppercase ISO-4217 code or `CREDITS`.
    #[error("invalid currency code: {0}")]
    InvalidCurrencyCode(String),

    /// Rational rate violated invariants (`denominator <= 0` or `numerator < 0`, or zero FX rate).
    #[error("invalid rational rate: {0}")]
    InvalidRate(String),

    /// Division had a non-zero remainder while `RoundingMode::RejectInexact` was requested.
    #[error("inexact division rejected under RejectInexact rounding mode")]
    InexactRounding,

    /// Two active price rules overlapped in `[effective_from, effective_until)` on the same scope.
    #[error(
        "overlapping price rule interval for ({}, {}, {}, {}, {}, {:?}): {} overlaps {}",
        .0.tenant_id,
        .0.resource_kind,
        .0.provider,
        .0.model_key,
        .0.metric_key,
        .0.track,
        .0.existing_price_id,
        .0.conflicting_price_id
    )]
    PriceIntervalOverlap(Box<PriceOverlapDetail>),

    /// No active price rule matched a required metric on the given track.
    #[error(
        "missing active price rule for metric '{}' on track {:?} (tenant={}, resource={}, provider={}, model={})",
        .0.metric_key,
        .0.track,
        .0.tenant_id,
        .0.resource_kind,
        .0.provider,
        .0.model_key
    )]
    MissingPriceRule(Box<MissingPriceDetail>),

    /// No active FX rate snapshot covered the requested currency pair at `occurred_at`.
    #[error("missing active FX rate from {base_currency} to {quote_currency} at {occurred_at}")]
    MissingFxRate {
        base_currency: String,
        quote_currency: String,
        occurred_at: DateTime<Utc>,
    },

    /// Raw usage payload was structurally invalid, contained negative counts, or had inconsistent fields.
    #[error("invalid usage payload: {0}")]
    InvalidUsagePayload(String),

    /// Price rule configuration itself was invalid (e.g., `effective_until <= effective_from` or mixed track currencies).
    #[error("invalid price rule: {0}")]
    InvalidPriceRule(String),

    /// RFC 8785 JSON canonicalization failed while computing a deterministic digest.
    #[error("payload canonicalization failed: {0}")]
    Canonicalization(String),
}
