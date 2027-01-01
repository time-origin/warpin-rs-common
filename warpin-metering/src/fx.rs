use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::MeteringError;
use crate::money::{CurrencyCode, FiatMicros, RationalRate, RoundingMode, checked_mul_div_i128};
use crate::pricing::CostBasis;

/// Immutable historical FX rate snapshot (`1 base_currency = rate quote_currency`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxRateSnapshot {
    pub fx_id: Uuid,
    pub base_currency: CurrencyCode,
    pub quote_currency: CurrencyCode,
    pub rate: RationalRate,
    pub effective_from: DateTime<Utc>,
    #[serde(default)]
    pub effective_until: Option<DateTime<Utc>>,
    pub source: String,
}

impl FxRateSnapshot {
    /// Validates FX snapshot invariants (`rate > 0`, `effective_until > effective_from`).
    pub fn validate(&self) -> Result<(), MeteringError> {
        self.rate.validate()?;
        if self.rate.numerator == 0 {
            return Err(MeteringError::InvalidRate(format!(
                "FX rate {} must have positive numerator",
                self.fx_id
            )));
        }
        if let Some(until) = self.effective_until
            && until <= self.effective_from
        {
            return Err(MeteringError::InvalidRate(format!(
                "FX snapshot {} has effective_until ({until}) <= effective_from ({})",
                self.fx_id, self.effective_from
            )));
        }
        Ok(())
    }

    /// Returns `true` iff `[effective_from, effective_until)` covers `at`.
    pub fn is_effective_at(&self, at: DateTime<Utc>) -> bool {
        self.effective_from <= at && self.effective_until.is_none_or(|until| at < until)
    }
}

/// Deterministic FX conversion output into the reporting currency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportingConversion {
    pub source_currency: CurrencyCode,
    pub source_amount_micros: FiatMicros,
    pub reporting_currency: CurrencyCode,
    pub reporting_amount_micros: FiatMicros,
    pub fx_rate_id: Option<Uuid>,
    pub applied_rate: RationalRate,
    pub rounding: RoundingMode,
    pub cost_basis: CostBasis,
}

/// Finds the active [`FxRateSnapshot`] for `(from_currency -> reporting_currency)` at `occurred_at`.
///
/// If multiple snapshots cover `occurred_at`, picks the one with the latest `effective_from`
/// (tie-broken deterministically by `fx_id`).
pub fn find_active_fx_rate<'a>(
    from_currency: &CurrencyCode,
    reporting_currency: &CurrencyCode,
    occurred_at: DateTime<Utc>,
    snapshots: &'a [FxRateSnapshot],
) -> Result<Option<&'a FxRateSnapshot>, MeteringError> {
    let mut best: Option<&'a FxRateSnapshot> = None;

    for snap in snapshots {
        if &snap.base_currency != from_currency || &snap.quote_currency != reporting_currency {
            continue;
        }
        snap.validate()?;
        if !snap.is_effective_at(occurred_at) {
            continue;
        }

        best = match best {
            None => Some(snap),
            Some(current) => {
                if (snap.effective_from, snap.fx_id) > (current.effective_from, current.fx_id) {
                    Some(snap)
                } else {
                    Some(current)
                }
            }
        };
    }

    Ok(best)
}

/// Converts `amount_micros` from `from_currency` to `reporting_currency` at `occurred_at`
/// using [`RoundingMode::HalfUp`] and [`CostBasis::Estimated`].
///
/// - When `from_currency == reporting_currency`, performs a 1:1 identity conversion (attaching
///   an active identity snapshot's `fx_rate_id` if present, or `None` otherwise).
/// - When `from_currency != reporting_currency`, requires an active snapshot covering `occurred_at`
///   and returns [`MeteringError::MissingFxRate`] if none is found.
pub fn convert_to_reporting_currency(
    amount_micros: FiatMicros,
    from_currency: &CurrencyCode,
    reporting_currency: &CurrencyCode,
    occurred_at: DateTime<Utc>,
    snapshots: &[FxRateSnapshot],
) -> Result<ReportingConversion, MeteringError> {
    convert_to_reporting_currency_with_rounding(
        amount_micros,
        from_currency,
        reporting_currency,
        occurred_at,
        snapshots,
        RoundingMode::HalfUp,
        CostBasis::Estimated,
    )
}

/// Converts `amount_micros` to `reporting_currency` with explicit [`RoundingMode`] and [`CostBasis`].
pub fn convert_to_reporting_currency_with_rounding(
    amount_micros: FiatMicros,
    from_currency: &CurrencyCode,
    reporting_currency: &CurrencyCode,
    occurred_at: DateTime<Utc>,
    snapshots: &[FxRateSnapshot],
    rounding: RoundingMode,
    cost_basis: CostBasis,
) -> Result<ReportingConversion, MeteringError> {
    if from_currency == reporting_currency {
        let identity_snapshot =
            find_active_fx_rate(from_currency, reporting_currency, occurred_at, snapshots)?;
        if let Some(snap) = identity_snapshot
            && snap.rate.numerator != snap.rate.denominator
        {
            return Err(MeteringError::InvalidRate(format!(
                "identity FX snapshot {} for {from_currency}->{reporting_currency} must be 1:1, got {}/{}",
                snap.fx_id, snap.rate.numerator, snap.rate.denominator
            )));
        }

        return Ok(ReportingConversion {
            source_currency: from_currency.clone(),
            source_amount_micros: amount_micros,
            reporting_currency: reporting_currency.clone(),
            reporting_amount_micros: amount_micros,
            fx_rate_id: identity_snapshot.map(|s| s.fx_id),
            applied_rate: RationalRate::one(),
            rounding,
            cost_basis,
        });
    }

    let snap = find_active_fx_rate(from_currency, reporting_currency, occurred_at, snapshots)?
        .ok_or_else(|| MeteringError::MissingFxRate {
            base_currency: from_currency.as_str().to_string(),
            quote_currency: reporting_currency.as_str().to_string(),
            occurred_at,
        })?;

    let converted = checked_mul_div_i128(amount_micros.as_i64(), snap.rate, rounding)?;

    Ok(ReportingConversion {
        source_currency: from_currency.clone(),
        source_amount_micros: amount_micros,
        reporting_currency: reporting_currency.clone(),
        reporting_amount_micros: FiatMicros::new(converted),
        fx_rate_id: Some(snap.fx_id),
        applied_rate: snap.rate,
        rounding,
        cost_basis,
    })
}
