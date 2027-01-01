//! Historical FX rate snapshot repository.

#[cfg(feature = "postgres")]
use chrono::{DateTime, Utc};
#[cfg(feature = "postgres")]
use sqlx::{Postgres, Row, Transaction};
#[cfg(feature = "postgres")]
use warpin_metering::{CurrencyCode, FxRateSnapshot, RationalRate};

#[cfg(feature = "postgres")]
use crate::error::LedgerError;

/// Inserts a new immutable FX rate snapshot.
#[cfg(feature = "postgres")]
pub async fn insert_fx_rate(
    tx: &mut Transaction<'_, Postgres>,
    snapshot: &FxRateSnapshot,
    created_by: &str,
    now: DateTime<Utc>,
) -> Result<FxRateSnapshot, LedgerError> {
    snapshot.validate()?;
    let row = sqlx::query(
        r#"
        INSERT INTO billing_fx_rates (
            fx_id, base_currency, quote_currency, rate_numerator, rate_denominator,
            effective_from, effective_until, source, created_by, created_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        RETURNING fx_id, base_currency, quote_currency, rate_numerator, rate_denominator,
                  effective_from, effective_until, source
        "#,
    )
    .bind(snapshot.fx_id)
    .bind(snapshot.base_currency.as_str())
    .bind(snapshot.quote_currency.as_str())
    .bind(snapshot.rate.numerator)
    .bind(snapshot.rate.denominator)
    .bind(snapshot.effective_from)
    .bind(snapshot.effective_until)
    .bind(&snapshot.source)
    .bind(created_by)
    .bind(now)
    .fetch_one(&mut **tx)
    .await?;

    row_to_fx_snapshot(row)
}

/// Loads all FX rate snapshots covering `occurred_at`.
#[cfg(feature = "postgres")]
pub async fn load_active_fx_rates(
    tx: &mut Transaction<'_, Postgres>,
    occurred_at: DateTime<Utc>,
) -> Result<Vec<FxRateSnapshot>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT fx_id, base_currency, quote_currency, rate_numerator, rate_denominator,
               effective_from, effective_until, source
          FROM billing_fx_rates
         WHERE effective_from <= $1
           AND (effective_until IS NULL OR effective_until > $1)
         ORDER BY effective_from DESC, fx_id DESC
        "#,
    )
    .bind(occurred_at)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_fx_snapshot(row)?);
    }
    Ok(out)
}

/// Lists FX rate snapshots filtered optionally by currency pair.
#[cfg(feature = "postgres")]
pub async fn list_fx_rates(
    tx: &mut Transaction<'_, Postgres>,
    base_currency: Option<&str>,
    quote_currency: Option<&str>,
) -> Result<Vec<FxRateSnapshot>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT fx_id, base_currency, quote_currency, rate_numerator, rate_denominator,
               effective_from, effective_until, source
          FROM billing_fx_rates
         WHERE ($1::TEXT IS NULL OR base_currency = $1)
           AND ($2::TEXT IS NULL OR quote_currency = $2)
         ORDER BY base_currency ASC, quote_currency ASC, effective_from DESC
        "#,
    )
    .bind(base_currency)
    .bind(quote_currency)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_fx_snapshot(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
fn row_to_fx_snapshot(row: sqlx::postgres::PgRow) -> Result<FxRateSnapshot, LedgerError> {
    let base: String = row.try_get("base_currency")?;
    let quote: String = row.try_get("quote_currency")?;
    let rate = RationalRate::new(
        row.try_get("rate_numerator")?,
        row.try_get("rate_denominator")?,
    )?;
    Ok(FxRateSnapshot {
        fx_id: row.try_get("fx_id")?,
        base_currency: CurrencyCode::new(base)?,
        quote_currency: CurrencyCode::new(quote)?,
        rate,
        effective_from: row.try_get("effective_from")?,
        effective_until: row.try_get("effective_until")?,
        source: row.try_get("source")?,
    })
}
