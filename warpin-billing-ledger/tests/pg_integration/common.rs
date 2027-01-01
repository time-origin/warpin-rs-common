use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::OnceCell;
use uuid::Uuid;
use warpin_billing_ledger::fx_repo::insert_fx_rate;
use warpin_billing_ledger::order::{AdminTopupRequest, admin_topup_with_optional_sku_bonus};
use warpin_billing_ledger::pricing_repo::insert_price_rule;
use warpin_billing_ledger::reconcile::reconcile_tenant;
use warpin_billing_ledger::wallet::{BootstrapWalletRequest, bootstrap_wallet_with_signup_bonus};
use warpin_billing_ledger::{BillingRegion, BillingWallet, run_migrations};
use warpin_metering::{
    CurrencyCode, FiatMicros, FxRateSnapshot, MICRO_CREDITS_PER_CREDIT, MicroCredits, PriceRule,
    PriceRuleStatus, PriceTrack, RationalRate, RoundingMode, UsageFactEnvelope, UsageStatus,
    metrics,
};

const DEFAULT_LOCAL_TEST_DB: &str = "postgres://postgres:test@127.0.0.1:55432/anc_billing_test";

static MIGRATED: OnceCell<()> = OnceCell::const_new();

/// Connects a `PgPool` and ensures migrations are applied once.
///
/// - If `BILLING_TEST_DATABASE_URL` is set, connection failure panics immediately (never silently skips).
/// - If unset, probes `DEFAULT_LOCAL_TEST_DB`; returns `None` only if no local test PG is listening.
pub async fn test_pool() -> Option<PgPool> {
    let explicit = std::env::var("BILLING_TEST_DATABASE_URL").ok();
    let url = explicit
        .clone()
        .unwrap_or_else(|| DEFAULT_LOCAL_TEST_DB.to_string());

    let pool_res = PgPoolOptions::new()
        .max_connections(32)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&url)
        .await;

    let pool = match pool_res {
        Ok(p) => p,
        Err(err) => {
            if explicit.is_some() {
                panic!(
                    "BILLING_TEST_DATABASE_URL was set to '{url}' but connection failed: {err}"
                );
            }
            eprintln!(
                "SKIPPED PG integration test (set BILLING_TEST_DATABASE_URL or start local test PG on 55432): {err}"
            );
            return None;
        }
    };

    MIGRATED
        .get_or_init(|| async {
            run_migrations(&pool)
                .await
                .expect("run_migrations must succeed on test Postgres");
        })
        .await;

    Some(pool)
}

pub fn test_database_url() -> String {
    std::env::var("BILLING_TEST_DATABASE_URL").unwrap_or_else(|_| DEFAULT_LOCAL_TEST_DB.to_string())
}

pub fn mc(credits: i64) -> MicroCredits {
    MicroCredits::from_credits(credits).expect("credits -> micro_credits")
}

pub fn unique_tenant(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

/// Creates a clean wallet (no signup bonus interference) with optional initial PAID topup.
pub async fn setup_tenant_with_credits(
    pool: &PgPool,
    prefix: &str,
    initial_credits: i64,
    now: DateTime<Utc>,
) -> BillingWallet {
    let tenant_id = unique_tenant(prefix);
    let mut tx = pool.begin().await.unwrap();
    let boot = bootstrap_wallet_with_signup_bonus(
        &mut tx,
        BootstrapWalletRequest {
            tenant_id: tenant_id.clone(),
            billing_region: BillingRegion::Cn,
            country_code: "CN".to_string(),
            preferred_currency: CurrencyCode::cny(),
            default_timezone: "Asia/Shanghai".to_string(),
            actor_id: Some("test-setup".to_string()),
            now,
        },
    )
    .await
    .unwrap();

    let mut wallet = boot.wallet;
    if initial_credits > 0 {
        let topup = admin_topup_with_optional_sku_bonus(
            &mut tx,
            AdminTopupRequest {
                tenant_id: tenant_id.clone(),
                idempotency_key: format!("init-topup-{tenant_id}"),
                order_no: None,
                sku_id: None,
                channel: "ADMIN_MANUAL".to_string(),
                currency: CurrencyCode::cny(),
                reporting_currency: CurrencyCode::cny(),
                gross_amount_fiat_micros: FiatMicros::new(initial_credits * 1_000),
                tax_amount_fiat_micros: FiatMicros::ZERO,
                channel_fee_fiat_micros: FiatMicros::ZERO,
                paid_micro_credits: mc(initial_credits),
                bonus_micro_credits: MicroCredits::ZERO,
                bonus_valid_days: None,
                created_by: "test-admin".to_string(),
                note: "test seed".to_string(),
                now,
            },
        )
        .await
        .unwrap();
        wallet = topup.wallet;
    }
    tx.commit().await.unwrap();
    wallet
}

/// Inserts deterministic tenant-scoped price rules where:
/// - `llm.uncached_input_tokens`: `1 Credit / 1 token` (`1_000_000 micro_credits / 1`) on `TenantCharge`
///   and `100_000 fiat_micros (CNY) / 1` on `ProviderCost`
/// - `llm.output_tokens`: `1 Credit / 1 token` on `TenantCharge` and `200_000 fiat_micros / 1` on `ProviderCost`
///
/// This lets tests construct exact Credit charges trivially via token counts.
pub async fn insert_unit_token_prices(
    pool: &PgPool,
    tenant_id: &str,
    provider: &str,
    model_key: &str,
    effective_from: DateTime<Utc>,
) {
    let mut tx = pool.begin().await.unwrap();
    for (metric_key, tenant_num, prov_num) in [
        (metrics::LLM_UNCACHED_INPUT_TOKENS, MICRO_CREDITS_PER_CREDIT, 100_000_i64),
        (metrics::LLM_OUTPUT_TOKENS, MICRO_CREDITS_PER_CREDIT, 200_000_i64),
    ] {
        insert_price_rule(
            &mut tx,
            &PriceRule {
                price_id: Uuid::new_v4(),
                tenant_id: tenant_id.to_string(),
                resource_kind: "llm_chat".to_string(),
                provider: provider.to_string(),
                model_key: model_key.to_string(),
                metric_key: metric_key.to_string(),
                track: PriceTrack::TenantCharge,
                currency: CurrencyCode::credits(),
                rate: RationalRate::new(tenant_num, 1).unwrap(),
                rounding: RoundingMode::Ceiling,
                reasoning_billed_separately: false,
                effective_from,
                effective_until: None,
                status: PriceRuleStatus::Active,
            },
            "test-admin",
            effective_from,
        )
        .await
        .unwrap();

        insert_price_rule(
            &mut tx,
            &PriceRule {
                price_id: Uuid::new_v4(),
                tenant_id: tenant_id.to_string(),
                resource_kind: "llm_chat".to_string(),
                provider: provider.to_string(),
                model_key: model_key.to_string(),
                metric_key: metric_key.to_string(),
                track: PriceTrack::ProviderCost,
                currency: CurrencyCode::cny(),
                rate: RationalRate::new(prov_num, 1).unwrap(),
                rounding: RoundingMode::Ceiling,
                reasoning_billed_separately: false,
                effective_from,
                effective_until: None,
                status: PriceRuleStatus::Active,
            },
            "test-admin",
            effective_from,
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

pub async fn insert_usd_to_cny_fx(
    pool: &PgPool,
    numerator: i64,
    denominator: i64,
    effective_from: DateTime<Utc>,
    effective_until: Option<DateTime<Utc>>,
) -> Uuid {
    let fx_id = Uuid::new_v4();
    let mut tx = pool.begin().await.unwrap();
    insert_fx_rate(
        &mut tx,
        &FxRateSnapshot {
            fx_id,
            base_currency: CurrencyCode::usd(),
            quote_currency: CurrencyCode::cny(),
            rate: RationalRate::new(numerator, denominator).unwrap(),
            effective_from,
            effective_until,
            source: "test-fx".to_string(),
        },
        "test-admin",
        effective_from,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    fx_id
}

/// Builds an OpenAI-format `UsageFactEnvelope` whose total tokens equal `prompt_tokens + completion_tokens`
/// (with unit pricing, this charges exactly `(prompt_tokens + completion_tokens)` Credits).
#[allow(clippy::too_many_arguments)]
pub fn make_llm_usage_envelope(
    event_id: Uuid,
    reservation_id: Option<Uuid>,
    tenant_id: &str,
    space_id: &str,
    user_id: Option<&str>,
    provider: &str,
    model_key: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
    occurred_at: DateTime<Utc>,
) -> UsageFactEnvelope {
    UsageFactEnvelope {
        event_id,
        operation_id: Uuid::new_v4(),
        attempt_id: Uuid::new_v4(),
        reservation_id,
        tenant_id: tenant_id.to_string(),
        space_id: space_id.to_string(),
        user_id: user_id.map(ToOwned::to_owned),
        app_id: None,
        resource_kind: "llm_chat".to_string(),
        provider: provider.to_string(),
        model_key: model_key.to_string(),
        adapter_version: "openai-v1".to_string(),
        provider_request_id: Some(format!("req-{}", event_id.simple())),
        tenant_billable: true,
        usage_status: UsageStatus::Exact,
        raw_usage: serde_json::json!({
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens
        }),
        occurred_at,
        attribution: BTreeMap::new(),
    }
}

/// Asserts 3-way financial conservation (`reconcile_tenant`) has ZERO discrepancies.
pub async fn assert_reconciled(pool: &PgPool, tenant_id: &str) {
    let mut tx = pool.begin().await.unwrap();
    let report = reconcile_tenant(&mut tx, tenant_id).await.unwrap();
    tx.commit().await.unwrap();
    assert!(
        report.ok,
        "reconcile_tenant FAILED for {tenant_id}: {report:#?}"
    );
}
