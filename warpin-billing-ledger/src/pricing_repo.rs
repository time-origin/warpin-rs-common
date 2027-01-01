//! Immutable versioned price rule repository & regional signup bonus configuration CRUD (`T24`).

#[cfg(feature = "postgres")]
use chrono::{DateTime, Utc};
#[cfg(feature = "postgres")]
use sqlx::{Postgres, Row, Transaction};
#[cfg(feature = "postgres")]
use uuid::Uuid;
#[cfg(feature = "postgres")]
use warpin_metering::{
    CurrencyCode, MicroCredits, PriceRule, PriceRuleStatus, PriceTrack, RationalRate, RoundingMode,
};

#[cfg(feature = "postgres")]
use crate::error::LedgerError;
#[cfg(feature = "postgres")]
use crate::models::{BillingRegion, SignupBonusConfig};

/// Filter for listing price rules.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, Default)]
pub struct ListPriceRulesFilter {
    pub tenant_id: Option<String>,
    pub resource_kind: Option<String>,
    pub provider: Option<String>,
    pub model_key: Option<String>,
    pub track: Option<PriceTrack>,
    pub active_only: bool,
}

/// Inserts a new immutable price rule.
///
/// Maps PostgreSQL GiST exclusion violation (`23P01`) cleanly to [`LedgerError::PriceIntervalOverlap`].
#[cfg(feature = "postgres")]
pub async fn insert_price_rule(
    tx: &mut Transaction<'_, Postgres>,
    rule: &PriceRule,
    created_by: &str,
    now: DateTime<Utc>,
) -> Result<PriceRule, LedgerError> {
    rule.validate()?;
    let track_str = price_track_to_str(rule.track);
    let rounding_str = rounding_mode_to_str(rule.rounding);
    let status_str = price_status_to_str(rule.status);

    let res = sqlx::query(
        r#"
        INSERT INTO billing_price_rules (
            price_id, tenant_id, resource_kind, provider, model_key, metric_key, track,
            currency, rate_numerator, rate_denominator, rounding, reasoning_billed_separately,
            effective_from, effective_until, status, created_by, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $17)
        RETURNING price_id, tenant_id, resource_kind, provider, model_key, metric_key, track,
                  currency, rate_numerator, rate_denominator, rounding, reasoning_billed_separately,
                  effective_from, effective_until, status
        "#,
    )
    .bind(rule.price_id)
    .bind(&rule.tenant_id)
    .bind(&rule.resource_kind)
    .bind(&rule.provider)
    .bind(&rule.model_key)
    .bind(&rule.metric_key)
    .bind(track_str)
    .bind(rule.currency.as_str())
    .bind(rule.rate.numerator)
    .bind(rule.rate.denominator)
    .bind(rounding_str)
    .bind(rule.reasoning_billed_separately)
    .bind(rule.effective_from)
    .bind(rule.effective_until)
    .bind(status_str)
    .bind(created_by)
    .bind(now)
    .fetch_one(&mut **tx)
    .await;

    match res {
        Ok(row) => row_to_price_rule(row),
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23P01") => {
            Err(LedgerError::PriceIntervalOverlap(db_err.message().to_string()))
        }
        Err(err) => Err(LedgerError::Database(err)),
    }
}

/// Atomically publishes a new price rule version by closing any existing active rule on the
/// exact same `(tenant_id, resource_kind, provider, model_key, metric_key, track)` whose
/// `[effective_from, effective_until)` window spans `new_rule.effective_from` (setting its
/// `effective_until = new_rule.effective_from` while keeping it `ACTIVE` for historical replay),
/// then inserting `new_rule`.
#[cfg(feature = "postgres")]
pub async fn publish_price_rule_version(
    tx: &mut Transaction<'_, Postgres>,
    new_rule: &PriceRule,
    created_by: &str,
    now: DateTime<Utc>,
) -> Result<(Vec<Uuid>, PriceRule), LedgerError> {
    new_rule.validate()?;
    let track_str = price_track_to_str(new_rule.track);

    let closed_rows = sqlx::query(
        r#"
        UPDATE billing_price_rules
           SET effective_until = $7,
               updated_at = $8
         WHERE tenant_id = $1
           AND resource_kind = $2
           AND provider = $3
           AND model_key = $4
           AND metric_key = $5
           AND track = $6
           AND status = 'ACTIVE'
           AND effective_from < $7
           AND (effective_until IS NULL OR effective_until > $7)
        RETURNING price_id
        "#,
    )
    .bind(&new_rule.tenant_id)
    .bind(&new_rule.resource_kind)
    .bind(&new_rule.provider)
    .bind(&new_rule.model_key)
    .bind(&new_rule.metric_key)
    .bind(track_str)
    .bind(new_rule.effective_from)
    .bind(now)
    .fetch_all(&mut **tx)
    .await?;

    let mut closed_ids = Vec::with_capacity(closed_rows.len());
    for row in closed_rows {
        closed_ids.push(row.try_get("price_id")?);
    }

    let inserted = insert_price_rule(tx, new_rule, created_by, now).await?;
    Ok((closed_ids, inserted))
}

/// Retires an existing price rule (`status = 'RETIRED'`), leaving immutable rate fields untouched.
#[cfg(feature = "postgres")]
pub async fn retire_price_rule(
    tx: &mut Transaction<'_, Postgres>,
    price_id: Uuid,
    now: DateTime<Utc>,
) -> Result<PriceRule, LedgerError> {
    let row = sqlx::query(
        r#"
        UPDATE billing_price_rules
           SET status = 'RETIRED',
               updated_at = $2
         WHERE price_id = $1
        RETURNING price_id, tenant_id, resource_kind, provider, model_key, metric_key, track,
                  currency, rate_numerator, rate_denominator, rounding, reasoning_billed_separately,
                  effective_from, effective_until, status
        "#,
    )
    .bind(price_id)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;

    match row {
        Some(r) => row_to_price_rule(r),
        None => Err(LedgerError::PriceRuleNotFound { price_id }),
    }
}

/// Loads all active candidate [`PriceRule`]s matching a usage fact's scope (`exact` or `*` wildcards)
/// and effective timestamp `occurred_at`.
#[cfg(feature = "postgres")]
pub async fn load_candidate_price_rules(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    resource_kind: &str,
    provider: &str,
    model_key: &str,
    occurred_at: DateTime<Utc>,
) -> Result<Vec<PriceRule>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT price_id, tenant_id, resource_kind, provider, model_key, metric_key, track,
               currency, rate_numerator, rate_denominator, rounding, reasoning_billed_separately,
               effective_from, effective_until, status
          FROM billing_price_rules
         WHERE status = 'ACTIVE'
           AND resource_kind = $2
           AND (tenant_id = $1 OR tenant_id = '*')
           AND (provider = $3 OR provider = '*')
           AND (model_key = $4 OR model_key = '*')
           AND effective_from <= $5
           AND (effective_until IS NULL OR effective_until > $5)
         ORDER BY effective_from DESC, price_id ASC
        "#,
    )
    .bind(tenant_id)
    .bind(resource_kind)
    .bind(provider)
    .bind(model_key)
    .bind(occurred_at)
    .fetch_all(&mut **tx)
    .await?;

    let mut rules = Vec::with_capacity(rows.len());
    for row in rows {
        rules.push(row_to_price_rule(row)?);
    }
    Ok(rules)
}

/// Lists price rules matching optional filters.
#[cfg(feature = "postgres")]
pub async fn list_price_rules(
    tx: &mut Transaction<'_, Postgres>,
    filter: ListPriceRulesFilter,
) -> Result<Vec<PriceRule>, LedgerError> {
    let track_str = filter.track.map(|t| price_track_to_str(t).to_string());
    let rows = sqlx::query(
        r#"
        SELECT price_id, tenant_id, resource_kind, provider, model_key, metric_key, track,
               currency, rate_numerator, rate_denominator, rounding, reasoning_billed_separately,
               effective_from, effective_until, status
          FROM billing_price_rules
         WHERE ($1::TEXT IS NULL OR tenant_id = $1)
           AND ($2::TEXT IS NULL OR resource_kind = $2)
           AND ($3::TEXT IS NULL OR provider = $3)
           AND ($4::TEXT IS NULL OR model_key = $4)
           AND ($5::TEXT IS NULL OR track = $5)
           AND (NOT $6::BOOLEAN OR status = 'ACTIVE')
         ORDER BY resource_kind ASC, provider ASC, model_key ASC, metric_key ASC, track ASC, effective_from DESC
        "#,
    )
    .bind(filter.tenant_id)
    .bind(filter.resource_kind)
    .bind(filter.provider)
    .bind(filter.model_key)
    .bind(track_str)
    .bind(filter.active_only)
    .fetch_all(&mut **tx)
    .await?;

    let mut rules = Vec::with_capacity(rows.len());
    for row in rows {
        rules.push(row_to_price_rule(row)?);
    }
    Ok(rules)
}

/// Creates or updates regional `SIGNUP_BONUS` configuration (`CN` or `GLOBAL`).
#[cfg(feature = "postgres")]
pub async fn upsert_signup_bonus_config(
    tx: &mut Transaction<'_, Postgres>,
    billing_region: BillingRegion,
    enabled: bool,
    bonus_micro_credits: MicroCredits,
    valid_days: Option<i32>,
    updated_by: &str,
    now: DateTime<Utc>,
) -> Result<SignupBonusConfig, LedgerError> {
    if bonus_micro_credits.as_i64() < 0 {
        return Err(LedgerError::InvalidInput(
            "bonus_micro_credits must be non-negative".to_string(),
        ));
    }
    if let Some(d) = valid_days
        && d <= 0
    {
        return Err(LedgerError::InvalidInput(
            "valid_days must be positive when set".to_string(),
        ));
    }

    let row = sqlx::query(
        r#"
        INSERT INTO billing_signup_bonus_configs (
            billing_region, enabled, bonus_micro_credits, valid_days, updated_by, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (billing_region) DO UPDATE SET
            enabled = EXCLUDED.enabled,
            bonus_micro_credits = EXCLUDED.bonus_micro_credits,
            valid_days = EXCLUDED.valid_days,
            updated_by = EXCLUDED.updated_by,
            updated_at = EXCLUDED.updated_at
        RETURNING billing_region, enabled, bonus_micro_credits, valid_days, updated_by, updated_at
        "#,
    )
    .bind(billing_region.as_str())
    .bind(enabled)
    .bind(bonus_micro_credits.as_i64())
    .bind(valid_days)
    .bind(updated_by)
    .bind(now)
    .fetch_one(&mut **tx)
    .await?;

    row_to_signup_bonus_config(row)
}

/// Reads regional `SIGNUP_BONUS` configuration.
#[cfg(feature = "postgres")]
pub async fn get_signup_bonus_config(
    tx: &mut Transaction<'_, Postgres>,
    billing_region: BillingRegion,
) -> Result<Option<SignupBonusConfig>, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT billing_region, enabled, bonus_micro_credits, valid_days, updated_by, updated_at
          FROM billing_signup_bonus_configs
         WHERE billing_region = $1
        "#,
    )
    .bind(billing_region.as_str())
    .fetch_optional(&mut **tx)
    .await?;

    row.map(row_to_signup_bonus_config).transpose()
}

/// Lists all regional `SIGNUP_BONUS` configurations.
#[cfg(feature = "postgres")]
pub async fn list_signup_bonus_configs(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<SignupBonusConfig>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT billing_region, enabled, bonus_micro_credits, valid_days, updated_by, updated_at
          FROM billing_signup_bonus_configs
         ORDER BY billing_region ASC
        "#,
    )
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_signup_bonus_config(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
pub(crate) fn price_track_to_str(track: PriceTrack) -> &'static str {
    match track {
        PriceTrack::TenantCharge => "TENANT_CHARGE",
        PriceTrack::ProviderCost => "PROVIDER_COST",
    }
}

#[cfg(feature = "postgres")]
pub(crate) fn rounding_mode_to_str(mode: RoundingMode) -> &'static str {
    match mode {
        RoundingMode::Ceiling => "CEILING",
        RoundingMode::Floor => "FLOOR",
        RoundingMode::HalfUp => "HALF_UP",
        RoundingMode::RejectInexact => "REJECT_INEXACT",
    }
}

#[cfg(feature = "postgres")]
fn price_status_to_str(status: PriceRuleStatus) -> &'static str {
    match status {
        PriceRuleStatus::Active => "ACTIVE",
        PriceRuleStatus::Retired => "RETIRED",
    }
}

#[cfg(feature = "postgres")]
fn row_to_price_rule(row: sqlx::postgres::PgRow) -> Result<PriceRule, LedgerError> {
    let track_str: String = row.try_get("track")?;
    let track = match track_str.as_str() {
        "TENANT_CHARGE" => PriceTrack::TenantCharge,
        "PROVIDER_COST" => PriceTrack::ProviderCost,
        other => {
            return Err(LedgerError::InvalidInput(format!(
                "invalid price track '{other}'"
            )));
        }
    };

    let rounding_str: String = row.try_get("rounding")?;
    let rounding = match rounding_str.as_str() {
        "CEILING" => RoundingMode::Ceiling,
        "FLOOR" => RoundingMode::Floor,
        "HALF_UP" => RoundingMode::HalfUp,
        "REJECT_INEXACT" => RoundingMode::RejectInexact,
        other => {
            return Err(LedgerError::InvalidInput(format!(
                "invalid rounding mode '{other}'"
            )));
        }
    };

    let status_str: String = row.try_get("status")?;
    let status = match status_str.as_str() {
        "ACTIVE" => PriceRuleStatus::Active,
        "RETIRED" => PriceRuleStatus::Retired,
        other => {
            return Err(LedgerError::InvalidInput(format!(
                "invalid price rule status '{other}'"
            )));
        }
    };

    let currency_str: String = row.try_get("currency")?;
    let rate = RationalRate::new(
        row.try_get("rate_numerator")?,
        row.try_get("rate_denominator")?,
    )?;

    Ok(PriceRule {
        price_id: row.try_get("price_id")?,
        tenant_id: row.try_get("tenant_id")?,
        resource_kind: row.try_get("resource_kind")?,
        provider: row.try_get("provider")?,
        model_key: row.try_get("model_key")?,
        metric_key: row.try_get("metric_key")?,
        track,
        currency: CurrencyCode::new(currency_str)?,
        rate,
        rounding,
        reasoning_billed_separately: row.try_get("reasoning_billed_separately")?,
        effective_from: row.try_get("effective_from")?,
        effective_until: row.try_get("effective_until")?,
        status,
    })
}

#[cfg(feature = "postgres")]
fn row_to_signup_bonus_config(row: sqlx::postgres::PgRow) -> Result<SignupBonusConfig, LedgerError> {
    let region_str: String = row.try_get("billing_region")?;
    Ok(SignupBonusConfig {
        billing_region: region_str.parse()?,
        enabled: row.try_get("enabled")?,
        bonus_micro_credits: MicroCredits::new(row.try_get("bonus_micro_credits")?),
        valid_days: row.try_get("valid_days")?,
        updated_by: row.try_get("updated_by")?,
        updated_at: row.try_get("updated_at")?,
    })
}
