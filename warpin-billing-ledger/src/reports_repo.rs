//! Four separate management statistics reports (`R11 / §8.1`):
//! 1. `cashflow`: recharge cash inflow, taxes, channel fees, net receipts, and refunds
//! 2. `credits-fulfillment`: paid/bonus credit issuance, consumption, expiration, and unconsumed balances
//! 3. `service-contribution`: usage consumption vs estimated/verified upstream cost by service/model
//! 4. `risk-variance`: deficits, frozen wallets, stale review reservations, pending/uncertain facts, and subsidy cost

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[cfg(feature = "postgres")]
use sqlx::{Postgres, Row, Transaction};
use warpin_metering::{CurrencyCode, FiatMicros, MicroCredits};

#[cfg(feature = "postgres")]
use crate::error::LedgerError;
use crate::models::BillingRegion;

/// Inclusive-exclusive UTC time range `[from, until)` for management reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportTimeRange {
    pub from: DateTime<Utc>,
    pub until: DateTime<Utc>,
}

/// One row of the recharge cashflow report grouped by `(billing_region, currency, channel)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CashflowReportRow {
    pub billing_region: BillingRegion,
    pub currency: CurrencyCode,
    pub channel: String,
    pub paid_order_count: i64,
    pub refunded_order_count: i64,
    pub gross_fiat_micros: FiatMicros,
    pub tax_fiat_micros: FiatMicros,
    pub channel_fee_fiat_micros: FiatMicros,
    pub net_fiat_micros: FiatMicros,
    pub reporting_currency: CurrencyCode,
    pub reporting_gross_micros: FiatMicros,
    pub reporting_net_micros: FiatMicros,
}

/// Complete Report 1: Recharge Cashflow Report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CashflowReport {
    pub range: ReportTimeRange,
    pub accounting_basis: String,
    pub rows: Vec<CashflowReportRow>,
}

/// Complete Report 2: Credits Issuance & Fulfillment Report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditsFulfillmentReport {
    pub range: ReportTimeRange,
    pub accounting_basis: String,
    pub issued_paid_micro_credits: MicroCredits,
    pub issued_signup_bonus_micro_credits: MicroCredits,
    pub issued_topup_bonus_micro_credits: MicroCredits,
    pub issued_admin_grant_micro_credits: MicroCredits,
    pub issued_redemption_micro_credits: MicroCredits,
    pub issued_adjustment_micro_credits: MicroCredits,
    pub consumed_micro_credits: MicroCredits,
    pub expired_micro_credits: MicroCredits,
    pub outstanding_paid_micro_credits: MicroCredits,
    pub outstanding_permanent_bonus_micro_credits: MicroCredits,
    pub outstanding_expiring_bonus_micro_credits: MicroCredits,
    pub outstanding_frozen_micro_credits: MicroCredits,
}

/// One row of Report 3 grouped by `(resource_kind, provider, model_key, cost_basis, provider_cost_currency)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceContributionRow {
    pub resource_kind: String,
    pub provider: String,
    pub model_key: String,
    pub cost_basis: String,
    pub provider_cost_currency: CurrencyCode,
    pub reporting_currency: CurrencyCode,
    pub fact_count: i64,
    pub billable_fact_count: i64,
    pub non_billable_fact_count: i64,
    pub total_charged_micro_credits: MicroCredits,
    pub total_provider_cost_micros: FiatMicros,
    pub total_reporting_cost_micros: FiatMicros,
}

/// Complete Report 3: Service Consumption & Cost Contribution Report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceContributionReport {
    pub range: ReportTimeRange,
    pub accounting_basis: String,
    pub rows: Vec<ServiceContributionRow>,
}

/// Complete Report 4: Risk, Deficit & Variance Report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskVarianceReport {
    pub range: ReportTimeRange,
    pub accounting_basis: String,
    pub open_deficit_count: i64,
    pub open_deficit_micro_credits: MicroCredits,
    pub recovered_deficit_micro_credits: MicroCredits,
    pub waived_deficit_micro_credits: MicroCredits,
    pub frozen_wallet_count: i64,
    pub expired_review_reservation_count: i64,
    pub expired_review_reserved_micro_credits: MicroCredits,
    pub pending_pricing_fact_count: i64,
    pub needs_review_fact_count: i64,
    pub disputed_order_count: i64,
    pub subsidy_and_non_billable_reporting_cost_micros: FiatMicros,
}

/// Report 1: Recharge cashflow (cash receipts, taxes, channel fees, net receipts).
#[cfg(feature = "postgres")]
pub async fn query_cashflow_report(
    tx: &mut Transaction<'_, Postgres>,
    range: ReportTimeRange,
) -> Result<CashflowReport, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT billing_region,
               currency,
               channel,
               reporting_currency,
               COUNT(*) FILTER (WHERE payment_status = 'PAID')::BIGINT AS paid_order_count,
               COUNT(*) FILTER (WHERE refund_status IN ('PARTIALLY_REFUNDED', 'REFUNDED'))::BIGINT AS refunded_order_count,
               COALESCE(SUM(gross_amount_fiat_micros) FILTER (WHERE payment_status = 'PAID'), 0)::BIGINT AS gross_fiat_micros,
               COALESCE(SUM(tax_amount_fiat_micros) FILTER (WHERE payment_status = 'PAID'), 0)::BIGINT AS tax_fiat_micros,
               COALESCE(SUM(channel_fee_fiat_micros) FILTER (WHERE payment_status = 'PAID'), 0)::BIGINT AS channel_fee_fiat_micros,
               COALESCE(SUM(net_amount_fiat_micros) FILTER (WHERE payment_status = 'PAID'), 0)::BIGINT AS net_fiat_micros,
               COALESCE(SUM(reporting_gross_micros) FILTER (WHERE payment_status = 'PAID'), 0)::BIGINT AS reporting_gross_micros,
               COALESCE(SUM(reporting_net_micros) FILTER (WHERE payment_status = 'PAID'), 0)::BIGINT AS reporting_net_micros
          FROM billing_recharge_orders
         WHERE created_at >= $1 AND created_at < $2
         GROUP BY billing_region, currency, channel, reporting_currency
         ORDER BY billing_region ASC, currency ASC, channel ASC
        "#,
    )
    .bind(range.from)
    .bind(range.until)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let region_str: String = row.try_get("billing_region")?;
        let cur_str: String = row.try_get("currency")?;
        let rep_cur_str: String = row.try_get("reporting_currency")?;
        out.push(CashflowReportRow {
            billing_region: region_str.parse()?,
            currency: CurrencyCode::new(cur_str)?,
            channel: row.try_get("channel")?,
            paid_order_count: row.try_get("paid_order_count")?,
            refunded_order_count: row.try_get("refunded_order_count")?,
            gross_fiat_micros: FiatMicros::new(row.try_get("gross_fiat_micros")?),
            tax_fiat_micros: FiatMicros::new(row.try_get("tax_fiat_micros")?),
            channel_fee_fiat_micros: FiatMicros::new(row.try_get("channel_fee_fiat_micros")?),
            net_fiat_micros: FiatMicros::new(row.try_get("net_fiat_micros")?),
            reporting_currency: CurrencyCode::new(rep_cur_str)?,
            reporting_gross_micros: FiatMicros::new(row.try_get("reporting_gross_micros")?),
            reporting_net_micros: FiatMicros::new(row.try_get("reporting_net_micros")?),
        });
    }

    Ok(CashflowReport {
        range,
        accounting_basis: "CASHFLOW_RECHARGE_RECEIPTS".to_string(),
        rows: out,
    })
}

/// Report 2: Credits issuance, consumption, expiry, and current unconsumed bucket liability.
#[cfg(feature = "postgres")]
pub async fn query_credits_fulfillment_report(
    tx: &mut Transaction<'_, Postgres>,
    range: ReportTimeRange,
) -> Result<CreditsFulfillmentReport, LedgerError> {
    let issued_row = sqlx::query(
        r#"
        SELECT COALESCE(SUM(initial_micro_credits) FILTER (WHERE source_type = 'TOPUP'), 0)::BIGINT AS issued_paid,
               COALESCE(SUM(initial_micro_credits) FILTER (WHERE source_type = 'SIGNUP_BONUS'), 0)::BIGINT AS issued_signup_bonus,
               COALESCE(SUM(initial_micro_credits) FILTER (WHERE source_type = 'TOPUP_BONUS'), 0)::BIGINT AS issued_topup_bonus,
               COALESCE(SUM(initial_micro_credits) FILTER (WHERE source_type = 'ADMIN_GRANT'), 0)::BIGINT AS issued_admin_grant,
               COALESCE(SUM(initial_micro_credits) FILTER (WHERE source_type = 'REDEMPTION_CODE'), 0)::BIGINT AS issued_redemption,
               COALESCE(SUM(initial_micro_credits) FILTER (WHERE source_type = 'ADJUSTMENT'), 0)::BIGINT AS issued_adjustment
          FROM billing_credit_buckets
         WHERE created_at >= $1 AND created_at < $2
        "#,
    )
    .bind(range.from)
    .bind(range.until)
    .fetch_one(&mut **tx)
    .await?;

    let flow_row = sqlx::query(
        r#"
        SELECT COALESCE(SUM(p.amount_micro_credits) FILTER (WHERE p.account_code = 'system:usage_consumption'), 0)::BIGINT AS consumed,
               COALESCE(SUM(p.amount_micro_credits) FILTER (WHERE p.account_code = 'system:expiry_forfeiture'), 0)::BIGINT AS expired
          FROM billing_ledger_postings p
         WHERE p.created_at >= $1 AND p.created_at < $2
        "#,
    )
    .bind(range.from)
    .bind(range.until)
    .fetch_one(&mut **tx)
    .await?;

    let outstanding_row = sqlx::query(
        r#"
        SELECT COALESCE(SUM(remaining_micro_credits) FILTER (WHERE bucket_type = 'PAID'), 0)::BIGINT AS out_paid,
               COALESCE(SUM(remaining_micro_credits) FILTER (WHERE bucket_type = 'PERMANENT_BONUS'), 0)::BIGINT AS out_perm_bonus,
               COALESCE(SUM(remaining_micro_credits) FILTER (WHERE bucket_type = 'EXPIRING_BONUS'), 0)::BIGINT AS out_exp_bonus,
               COALESCE(SUM(reserved_micro_credits), 0)::BIGINT AS out_frozen
          FROM billing_credit_buckets
         WHERE status = 'ACTIVE'
        "#,
    )
    .fetch_one(&mut **tx)
    .await?;

    Ok(CreditsFulfillmentReport {
        range,
        accounting_basis: "CREDITS_ISSUANCE_AND_FULFILLMENT".to_string(),
        issued_paid_micro_credits: MicroCredits::new(issued_row.try_get("issued_paid")?),
        issued_signup_bonus_micro_credits: MicroCredits::new(
            issued_row.try_get("issued_signup_bonus")?,
        ),
        issued_topup_bonus_micro_credits: MicroCredits::new(
            issued_row.try_get("issued_topup_bonus")?,
        ),
        issued_admin_grant_micro_credits: MicroCredits::new(
            issued_row.try_get("issued_admin_grant")?,
        ),
        issued_redemption_micro_credits: MicroCredits::new(
            issued_row.try_get("issued_redemption")?,
        ),
        issued_adjustment_micro_credits: MicroCredits::new(
            issued_row.try_get("issued_adjustment")?,
        ),
        consumed_micro_credits: MicroCredits::new(flow_row.try_get("consumed")?),
        expired_micro_credits: MicroCredits::new(flow_row.try_get("expired")?),
        outstanding_paid_micro_credits: MicroCredits::new(outstanding_row.try_get("out_paid")?),
        outstanding_permanent_bonus_micro_credits: MicroCredits::new(
            outstanding_row.try_get("out_perm_bonus")?,
        ),
        outstanding_expiring_bonus_micro_credits: MicroCredits::new(
            outstanding_row.try_get("out_exp_bonus")?,
        ),
        outstanding_frozen_micro_credits: MicroCredits::new(outstanding_row.try_get("out_frozen")?),
    })
}

/// Report 3: Service consumption vs estimated/verified provider cost contribution.
#[cfg(feature = "postgres")]
pub async fn query_service_contribution_report(
    tx: &mut Transaction<'_, Postgres>,
    range: ReportTimeRange,
) -> Result<ServiceContributionReport, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT resource_kind,
               provider,
               model_key,
               cost_basis,
               provider_cost_currency,
               reporting_currency,
               COUNT(*)::BIGINT AS fact_count,
               COUNT(*) FILTER (WHERE tenant_billable = TRUE)::BIGINT AS billable_fact_count,
               COUNT(*) FILTER (WHERE tenant_billable = FALSE)::BIGINT AS non_billable_fact_count,
               COALESCE(SUM(charged_micro_credits), 0)::BIGINT AS total_charged,
               COALESCE(SUM(provider_cost_micros), 0)::BIGINT AS total_provider_cost,
               COALESCE(SUM(reporting_cost_micros), 0)::BIGINT AS total_reporting_cost
          FROM billing_usage_facts
         WHERE occurred_at >= $1 AND occurred_at < $2
           AND settled_status IN ('SETTLED', 'ZERO_CHARGE')
         GROUP BY resource_kind, provider, model_key, cost_basis, provider_cost_currency, reporting_currency
         ORDER BY resource_kind ASC, provider ASC, model_key ASC
        "#,
    )
    .bind(range.from)
    .bind(range.until)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let p_cur: String = row.try_get("provider_cost_currency")?;
        let r_cur: String = row.try_get("reporting_currency")?;
        out.push(ServiceContributionRow {
            resource_kind: row.try_get("resource_kind")?,
            provider: row.try_get("provider")?,
            model_key: row.try_get("model_key")?,
            cost_basis: row.try_get("cost_basis")?,
            provider_cost_currency: CurrencyCode::new(p_cur)?,
            reporting_currency: CurrencyCode::new(r_cur)?,
            fact_count: row.try_get("fact_count")?,
            billable_fact_count: row.try_get("billable_fact_count")?,
            non_billable_fact_count: row.try_get("non_billable_fact_count")?,
            total_charged_micro_credits: MicroCredits::new(row.try_get("total_charged")?),
            total_provider_cost_micros: FiatMicros::new(row.try_get("total_provider_cost")?),
            total_reporting_cost_micros: FiatMicros::new(row.try_get("total_reporting_cost")?),
        });
    }

    Ok(ServiceContributionReport {
        range,
        accounting_basis: "MANAGEMENT_STATISTICS_ESTIMATED_CATALOG_BASIS".to_string(),
        rows: out,
    })
}

/// Report 4: Risk, open/recovered deficits, frozen wallets, stale reservations, pending facts, and subsidies.
#[cfg(feature = "postgres")]
pub async fn query_risk_variance_report(
    tx: &mut Transaction<'_, Postgres>,
    range: ReportTimeRange,
) -> Result<RiskVarianceReport, LedgerError> {
    let deficit_row = sqlx::query(
        r#"
        SELECT COUNT(*) FILTER (WHERE status = 'OPEN')::BIGINT AS open_count,
               COALESCE(SUM(remaining_micro_credits) FILTER (WHERE status = 'OPEN'), 0)::BIGINT AS open_micros,
               COALESCE(SUM(amount_micro_credits - remaining_micro_credits) FILTER (WHERE updated_at >= $1 AND updated_at < $2), 0)::BIGINT AS recovered_micros,
               COALESCE(SUM(amount_micro_credits) FILTER (WHERE status = 'WAIVED' AND updated_at >= $1 AND updated_at < $2), 0)::BIGINT AS waived_micros
          FROM billing_deficit_records
        "#,
    )
    .bind(range.from)
    .bind(range.until)
    .fetch_one(&mut **tx)
    .await?;

    let frozen_wallet_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM billing_wallets WHERE status = 'FROZEN'",
    )
    .fetch_one(&mut **tx)
    .await?;

    let stale_res_row = sqlx::query(
        r#"
        SELECT COUNT(*)::BIGINT AS cnt,
               COALESCE(SUM(reserved_micro_credits - settled_micro_credits - released_micro_credits), 0)::BIGINT AS held_micros
          FROM billing_reservations
         WHERE status = 'EXPIRED_REVIEW'
        "#,
    )
    .fetch_one(&mut **tx)
    .await?;

    let facts_row = sqlx::query(
        r#"
        SELECT COUNT(*) FILTER (WHERE settled_status = 'PENDING_PRICING')::BIGINT AS pending_pricing,
               COUNT(*) FILTER (WHERE settled_status = 'NEEDS_REVIEW')::BIGINT AS needs_review,
               COALESCE(SUM(reporting_cost_micros) FILTER (
                   WHERE occurred_at >= $1 AND occurred_at < $2
                     AND (settled_status = 'ZERO_CHARGE' OR tenant_billable = FALSE)
               ), 0)::BIGINT AS subsidy_cost
          FROM billing_usage_facts
        "#,
    )
    .bind(range.from)
    .bind(range.until)
    .fetch_one(&mut **tx)
    .await?;

    let disputed_order_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)::BIGINT
          FROM billing_recharge_orders
         WHERE dispute_status IN ('OPENED', 'LOST')
        "#,
    )
    .fetch_one(&mut **tx)
    .await?;

    Ok(RiskVarianceReport {
        range,
        accounting_basis: "RISK_DEFICIT_AND_SUBSIDY_VARIANCE".to_string(),
        open_deficit_count: deficit_row.try_get("open_count")?,
        open_deficit_micro_credits: MicroCredits::new(deficit_row.try_get("open_micros")?),
        recovered_deficit_micro_credits: MicroCredits::new(
            deficit_row.try_get("recovered_micros")?,
        ),
        waived_deficit_micro_credits: MicroCredits::new(deficit_row.try_get("waived_micros")?),
        frozen_wallet_count,
        expired_review_reservation_count: stale_res_row.try_get("cnt")?,
        expired_review_reserved_micro_credits: MicroCredits::new(
            stale_res_row.try_get("held_micros")?,
        ),
        pending_pricing_fact_count: facts_row.try_get("pending_pricing")?,
        needs_review_fact_count: facts_row.try_get("needs_review")?,
        disputed_order_count,
        subsidy_and_non_billable_reporting_cost_micros: FiatMicros::new(
            facts_row.try_get("subsidy_cost")?,
        ),
    })
}
