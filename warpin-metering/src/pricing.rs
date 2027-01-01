use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelope::{UsageFactEnvelope, UsageStatus};
use crate::error::{MeteringError, MissingPriceDetail, PriceOverlapDetail};
use crate::money::{
    CurrencyCode, FiatMicros, MicroCredits, RationalRate, RoundingMode, checked_mul_div_i128,
    decimal_string_i64,
};
use crate::normalize::{
    NormalizationOptions, NormalizedMetric, NormalizedUsage, metrics, normalize_envelope,
};

/// Dual-track pricing ledger dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PriceTrack {
    /// Charge billed to the tenant wallet (typically in `CREDITS`).
    TenantCharge,
    /// Upstream provider cost tracked for financial contribution & margin accounting.
    ProviderCost,
}

/// Provenance of upstream provider cost valuation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CostBasis {
    /// Computed from catalog `PriceRule` rates at event time (`ESTIMATED_CATALOG`).
    Estimated,
    /// Reconciled / verified against vendor billing invoices.
    Reconciled,
}

/// Lifecycle state of an immutable versioned `PriceRule`.
///
/// Note: When publishing a new price version at timestamp `T`, close the previous rule by
/// setting `effective_until = Some(T)` while keeping `status = Active` so historical events
/// with `occurred_at < T` continue to replay deterministically. `Retired` marks a rule as
/// disabled/excluded from matching altogether.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PriceRuleStatus {
    Active,
    Retired,
}

/// Immutable versioned dual-track price rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceRule {
    pub price_id: Uuid,
    /// Exact tenant ID or `"*"` global wildcard.
    pub tenant_id: String,
    pub resource_kind: String,
    /// Exact provider key or `"*"` wildcard.
    pub provider: String,
    /// Exact model key or `"*"` wildcard.
    pub model_key: String,
    pub metric_key: String,
    pub track: PriceTrack,
    pub currency: CurrencyCode,
    pub rate: RationalRate,
    pub rounding: RoundingMode,
    pub reasoning_billed_separately: bool,
    pub effective_from: DateTime<Utc>,
    #[serde(default)]
    pub effective_until: Option<DateTime<Utc>>,
    pub status: PriceRuleStatus,
}

impl PriceRule {
    /// Validates internal rule invariants (`rate` valid, half-open window non-empty).
    pub fn validate(&self) -> Result<(), MeteringError> {
        self.rate.validate()?;
        if let Some(until) = self.effective_until
            && until <= self.effective_from
        {
            return Err(MeteringError::InvalidPriceRule(format!(
                "price rule {} has effective_until ({until}) <= effective_from ({})",
                self.price_id, self.effective_from
            )));
        }
        Ok(())
    }

    /// Returns `true` iff the rule is `Active` and `[effective_from, effective_until)` covers `at`.
    pub fn is_effective_at(&self, at: DateTime<Utc>) -> bool {
        self.status == PriceRuleStatus::Active
            && self.effective_from <= at
            && self.effective_until.is_none_or(|until| at < until)
    }

    fn specificity_rank(&self) -> (bool, bool, bool) {
        (
            self.tenant_id != "*",
            self.provider != "*",
            self.model_key != "*",
        )
    }
}

/// Query parameters for resolving a single active [`PriceRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriceQuery<'a> {
    pub tenant_id: &'a str,
    pub resource_kind: &'a str,
    pub provider: &'a str,
    pub model_key: &'a str,
    pub metric_key: &'a str,
    pub track: PriceTrack,
    pub occurred_at: DateTime<Utc>,
}

/// Validates that no two `Active` price rules share overlapping `[effective_from, effective_until)`
/// intervals on the same `(tenant_id, resource_kind, provider, model_key, metric_key, track)` scope.
///
/// Adjacent half-open windows `[t0, t1)` and `[t1, t2)` are valid (version rollover).
pub fn validate_no_overlap(rules: &[PriceRule]) -> Result<(), MeteringError> {
    type ScopeKey<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str, PriceTrack);

    let mut grouped: BTreeMap<ScopeKey<'_>, Vec<&PriceRule>> = BTreeMap::new();
    for rule in rules {
        if rule.status != PriceRuleStatus::Active {
            continue;
        }
        rule.validate()?;
        let key: ScopeKey<'_> = (
            rule.tenant_id.as_str(),
            rule.resource_kind.as_str(),
            rule.provider.as_str(),
            rule.model_key.as_str(),
            rule.metric_key.as_str(),
            rule.track,
        );
        grouped.entry(key).or_default().push(rule);
    }

    for ((tenant_id, resource_kind, provider, model_key, metric_key, track), mut bucket) in grouped
    {
        bucket.sort_by(|a, b| {
            a.effective_from
                .cmp(&b.effective_from)
                .then_with(|| a.effective_until.cmp(&b.effective_until))
                .then_with(|| a.price_id.cmp(&b.price_id))
        });

        for pair in bucket.windows(2) {
            let prev = pair[0];
            let next = pair[1];
            let overlaps = match prev.effective_until {
                None => true,
                Some(prev_until) => prev_until > next.effective_from,
            };
            if overlaps {
                return Err(MeteringError::PriceIntervalOverlap(Box::new(
                    PriceOverlapDetail {
                        tenant_id: tenant_id.to_string(),
                        resource_kind: resource_kind.to_string(),
                        provider: provider.to_string(),
                        model_key: model_key.to_string(),
                        metric_key: metric_key.to_string(),
                        track,
                        existing_price_id: prev.price_id,
                        conflicting_price_id: next.price_id,
                    },
                )));
            }
        }
    }

    Ok(())
}

/// Deterministically resolves the single highest-priority active [`PriceRule`] matching `query`.
///
/// Priority order: `(tenant_id exact > "*") -> (provider exact > "*") -> (model_key exact > "*")`.
/// Returns `Err(MeteringError::PriceIntervalOverlap)` if two active rules tie at the highest priority.
pub fn match_price_rule<'a>(
    rules: &'a [PriceRule],
    query: &PriceQuery<'_>,
) -> Result<Option<&'a PriceRule>, MeteringError> {
    let mut best: Option<&'a PriceRule> = None;

    for rule in rules {
        if rule.status != PriceRuleStatus::Active {
            continue;
        }
        if rule.track != query.track
            || rule.resource_kind != query.resource_kind
            || rule.metric_key != query.metric_key
        {
            continue;
        }
        if rule.tenant_id != query.tenant_id && rule.tenant_id != "*" {
            continue;
        }
        if rule.provider != query.provider && rule.provider != "*" {
            continue;
        }
        if rule.model_key != query.model_key && rule.model_key != "*" {
            continue;
        }
        rule.validate()?;
        if !rule.is_effective_at(query.occurred_at) {
            continue;
        }

        match best {
            None => best = Some(rule),
            Some(current) => {
                let candidate_rank = rule.specificity_rank();
                let current_rank = current.specificity_rank();
                if candidate_rank > current_rank {
                    best = Some(rule);
                } else if candidate_rank == current_rank {
                    return Err(MeteringError::PriceIntervalOverlap(Box::new(
                        PriceOverlapDetail {
                            tenant_id: rule.tenant_id.clone(),
                            resource_kind: rule.resource_kind.clone(),
                            provider: rule.provider.clone(),
                            model_key: rule.model_key.clone(),
                            metric_key: rule.metric_key.clone(),
                            track: rule.track,
                            existing_price_id: current.price_id,
                            conflicting_price_id: rule.price_id,
                        },
                    )));
                }
            }
        }
    }

    Ok(best)
}

/// Resolves the required active [`PriceRule`] or returns [`MeteringError::MissingPriceRule`].
pub fn require_price_rule<'a>(
    rules: &'a [PriceRule],
    query: &PriceQuery<'_>,
) -> Result<&'a PriceRule, MeteringError> {
    match_price_rule(rules, query)?.ok_or_else(|| {
        MeteringError::MissingPriceRule(Box::new(MissingPriceDetail {
            tenant_id: query.tenant_id.to_string(),
            resource_kind: query.resource_kind.to_string(),
            provider: query.provider.to_string(),
            model_key: query.model_key.to_string(),
            metric_key: query.metric_key.to_string(),
            track: query.track,
        }))
    })
}

/// Determines whether `reasoning_billed_separately` is enabled for the matching rule set on `track`.
///
/// Checks the highest-priority active rule for `llm.reasoning_tokens` first, then `llm.output_tokens`.
pub fn resolve_reasoning_billed_separately(
    rules: &[PriceRule],
    ctx: &PricingContext<'_>,
    track: PriceTrack,
) -> Result<bool, MeteringError> {
    let reasoning_query = PriceQuery {
        tenant_id: ctx.tenant_id,
        resource_kind: ctx.resource_kind,
        provider: ctx.provider,
        model_key: ctx.model_key,
        metric_key: metrics::LLM_REASONING_TOKENS,
        track,
        occurred_at: ctx.occurred_at,
    };
    if let Some(rule) = match_price_rule(rules, &reasoning_query)? {
        return Ok(rule.reasoning_billed_separately);
    }

    let output_query = PriceQuery {
        metric_key: metrics::LLM_OUTPUT_TOKENS,
        ..reasoning_query
    };
    if let Some(rule) = match_price_rule(rules, &output_query)? {
        return Ok(rule.reasoning_billed_separately);
    }

    Ok(false)
}

/// Input context for evaluating a usage fact against a set of price rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PricingContext<'a> {
    pub tenant_id: &'a str,
    pub resource_kind: &'a str,
    pub provider: &'a str,
    pub model_key: &'a str,
    pub tenant_billable: bool,
    pub usage_status: UsageStatus,
    pub occurred_at: DateTime<Utc>,
}

impl<'a> PricingContext<'a> {
    pub fn from_envelope(envelope: &'a UsageFactEnvelope) -> Self {
        Self {
            tenant_id: &envelope.tenant_id,
            resource_kind: &envelope.resource_kind,
            provider: &envelope.provider,
            model_key: &envelope.model_key,
            tenant_billable: envelope.tenant_billable,
            usage_status: envelope.usage_status,
            occurred_at: envelope.occurred_at,
        }
    }
}

/// Overall outcome of dual-track valuation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ValuationStatus {
    /// All required positive metrics on both tracks were priced cleanly.
    Valued,
    /// At least one positive metric lacked an active price rule (never silently valued as 0).
    PendingPricing,
    /// Underlying usage fact has `UsageStatus::Uncertain`; requires review before charging.
    UncertainUsage,
}

/// Priced line item for a single `NormalizedMetric` (per-line rounding frozen here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PricedMetricLine {
    pub metric_key: String,
    pub quantity: i64,
    pub price_id: Uuid,
    pub rate: RationalRate,
    pub rounding: RoundingMode,
    pub currency: CurrencyCode,
    #[serde(with = "decimal_string_i64")]
    pub amount_micros: i64,
}

/// Identifies a missing active price rule encountered during valuation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingRuleSpec {
    pub track: PriceTrack,
    pub metric_key: String,
}

/// Valuation result for a single track (`TenantCharge` or `ProviderCost`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackValuation {
    pub track: PriceTrack,
    /// `true` when `tenant_billable == false` waived charging on `TenantCharge`.
    pub non_billable: bool,
    pub currency: Option<CurrencyCode>,
    #[serde(with = "decimal_string_i64")]
    pub total_micros: i64,
    pub lines: Vec<PricedMetricLine>,
    pub missing_metrics: Vec<String>,
}

/// Complete dual-track valuation (`TenantCharge` + `ProviderCost`) for one `UsageFact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualTrackValuation {
    pub status: ValuationStatus,
    pub cost_basis: CostBasis,
    pub tenant_charge: TrackValuation,
    pub provider_cost: TrackValuation,
    pub tenant_charge_micro_credits: MicroCredits,
    pub provider_cost_micros: FiatMicros,
    pub provider_cost_currency: Option<CurrencyCode>,
    pub missing_rules: Vec<MissingRuleSpec>,
}

fn evaluate_single_track(
    ctx: &PricingContext<'_>,
    metrics_slice: &[NormalizedMetric],
    rules: &[PriceRule],
    track: PriceTrack,
    waive_billing: bool,
) -> Result<TrackValuation, MeteringError> {
    if waive_billing {
        return Ok(TrackValuation {
            track,
            non_billable: true,
            currency: Some(CurrencyCode::credits()),
            total_micros: 0,
            lines: Vec::new(),
            missing_metrics: Vec::new(),
        });
    }

    let mut total_micros: i64 = 0;
    let mut track_currency: Option<CurrencyCode> = None;
    let mut lines = Vec::new();
    let mut missing_metrics = Vec::new();

    for metric in metrics_slice {
        if metric.quantity < 0 {
            return Err(MeteringError::InvalidUsagePayload(format!(
                "negative quantity {} for metric '{}'",
                metric.quantity, metric.metric_key
            )));
        }
        if metric.quantity == 0 {
            continue;
        }

        let query = PriceQuery {
            tenant_id: ctx.tenant_id,
            resource_kind: ctx.resource_kind,
            provider: ctx.provider,
            model_key: ctx.model_key,
            metric_key: &metric.metric_key,
            track,
            occurred_at: ctx.occurred_at,
        };
        let matched = match_price_rule(rules, &query)?;

        let Some(rule) = matched else {
            missing_metrics.push(metric.metric_key.clone());
            continue;
        };

        if let Some(ref existing_currency) = track_currency {
            if existing_currency != &rule.currency {
                return Err(MeteringError::InvalidPriceRule(format!(
                    "mixed currencies within track {track:?}: '{existing_currency}' vs '{}' (price_id={})",
                    rule.currency, rule.price_id
                )));
            }
        } else {
            track_currency = Some(rule.currency.clone());
        }

        // Rounding is frozen per single NormalizedMetric line of a single UsageFact.
        let line_amount = checked_mul_div_i128(metric.quantity, rule.rate, rule.rounding)?;
        total_micros = total_micros.checked_add(line_amount).ok_or_else(|| {
            MeteringError::Overflow(format!(
                "track {track:?} total overflow: {total_micros} + {line_amount}"
            ))
        })?;

        lines.push(PricedMetricLine {
            metric_key: metric.metric_key.clone(),
            quantity: metric.quantity,
            price_id: rule.price_id,
            rate: rule.rate,
            rounding: rule.rounding,
            currency: rule.currency.clone(),
            amount_micros: line_amount,
        });
    }

    Ok(TrackValuation {
        track,
        non_billable: false,
        currency: track_currency,
        total_micros,
        lines,
        missing_metrics,
    })
}

/// Evaluates `TENANT_CHARGE` and `PROVIDER_COST` for a single usage fact's normalized metrics.
///
/// Guarantees:
/// - Rounding is applied independently per single [`NormalizedMetric`] line via `checked_mul_div_i128`.
/// - Missing active price rule for any positive metric returns [`ValuationStatus::PendingPricing`]
///   (never silently priced as `0`).
/// - When `ctx.tenant_billable == false`, `TenantCharge` is `0` (`non_billable = true`) while
///   `ProviderCost` still evaluates real upstream cost.
/// - Explicit `rate.numerator == 0` subsidy rules price cleanly to `0` with `ValuationStatus::Valued`.
/// - `UsageStatus::Uncertain` short-circuits to [`ValuationStatus::UncertainUsage`] without charging.
pub fn evaluate_dual_track(
    ctx: &PricingContext<'_>,
    normalized_metrics: &[NormalizedMetric],
    rules: &[PriceRule],
) -> Result<DualTrackValuation, MeteringError> {
    evaluate_dual_track_split(ctx, normalized_metrics, normalized_metrics, rules)
}

fn evaluate_dual_track_split(
    ctx: &PricingContext<'_>,
    tenant_metrics: &[NormalizedMetric],
    provider_metrics: &[NormalizedMetric],
    rules: &[PriceRule],
) -> Result<DualTrackValuation, MeteringError> {
    if ctx.usage_status == UsageStatus::Uncertain {
        let tenant_charge = TrackValuation {
            track: PriceTrack::TenantCharge,
            non_billable: !ctx.tenant_billable,
            currency: None,
            total_micros: 0,
            lines: Vec::new(),
            missing_metrics: Vec::new(),
        };
        let provider_cost = TrackValuation {
            track: PriceTrack::ProviderCost,
            non_billable: false,
            currency: None,
            total_micros: 0,
            lines: Vec::new(),
            missing_metrics: Vec::new(),
        };
        return Ok(DualTrackValuation {
            status: ValuationStatus::UncertainUsage,
            cost_basis: CostBasis::Estimated,
            tenant_charge,
            provider_cost,
            tenant_charge_micro_credits: MicroCredits::ZERO,
            provider_cost_micros: FiatMicros::ZERO,
            provider_cost_currency: None,
            missing_rules: Vec::new(),
        });
    }

    let tenant_charge = evaluate_single_track(
        ctx,
        tenant_metrics,
        rules,
        PriceTrack::TenantCharge,
        !ctx.tenant_billable,
    )?;
    let provider_cost = evaluate_single_track(
        ctx,
        provider_metrics,
        rules,
        PriceTrack::ProviderCost,
        false,
    )?;

    let mut missing_rules = Vec::new();
    for m in &tenant_charge.missing_metrics {
        missing_rules.push(MissingRuleSpec {
            track: PriceTrack::TenantCharge,
            metric_key: m.clone(),
        });
    }
    for m in &provider_cost.missing_metrics {
        missing_rules.push(MissingRuleSpec {
            track: PriceTrack::ProviderCost,
            metric_key: m.clone(),
        });
    }

    let status = if missing_rules.is_empty() {
        ValuationStatus::Valued
    } else {
        ValuationStatus::PendingPricing
    };

    let tenant_charge_micro_credits = MicroCredits::new(tenant_charge.total_micros);
    let provider_cost_micros = FiatMicros::new(provider_cost.total_micros);
    let provider_cost_currency = provider_cost.currency.clone();

    Ok(DualTrackValuation {
        status,
        cost_basis: CostBasis::Estimated,
        tenant_charge,
        provider_cost,
        tenant_charge_micro_credits,
        provider_cost_micros,
        provider_cost_currency,
        missing_rules,
    })
}

/// Convenience helper that resolves `reasoning_billed_separately` from `rules`, normalizes
/// `envelope.raw_usage`, and evaluates dual-track valuation in one call.
pub fn normalize_and_evaluate_dual_track(
    envelope: &UsageFactEnvelope,
    rules: &[PriceRule],
) -> Result<(NormalizedUsage, DualTrackValuation), MeteringError> {
    let base_ctx = PricingContext::from_envelope(envelope);
    let tenant_sep =
        resolve_reasoning_billed_separately(rules, &base_ctx, PriceTrack::TenantCharge)?;
    let provider_sep =
        resolve_reasoning_billed_separately(rules, &base_ctx, PriceTrack::ProviderCost)?;

    let tenant_normalized = normalize_envelope(
        envelope,
        NormalizationOptions {
            reasoning_billed_separately: tenant_sep,
        },
    )?;

    let provider_normalized = if provider_sep == tenant_sep {
        tenant_normalized.clone()
    } else {
        normalize_envelope(
            envelope,
            NormalizationOptions {
                reasoning_billed_separately: provider_sep,
            },
        )?
    };

    let effective_status = tenant_normalized
        .usage_status
        .merge_conservative(provider_normalized.usage_status);
    let mut ctx = base_ctx;
    ctx.usage_status = effective_status;

    let valuation = evaluate_dual_track_split(
        &ctx,
        &tenant_normalized.metrics,
        &provider_normalized.metrics,
        rules,
    )?;

    let primary_normalized = if envelope.tenant_billable {
        tenant_normalized
    } else {
        provider_normalized
    };

    Ok((primary_normalized, valuation))
}
