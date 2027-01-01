-- 001_billing_core.sql
-- Frozen Candidate v2.0 core schema for warpin-billing-ledger

CREATE EXTENSION IF NOT EXISTS btree_gist;

-- 1. Tenant Wallets
CREATE TABLE IF NOT EXISTS billing_wallets (
    wallet_id                  UUID PRIMARY KEY,
    tenant_id                  TEXT NOT NULL UNIQUE,
    billing_region             TEXT NOT NULL DEFAULT 'CN' CHECK (billing_region IN ('CN', 'GLOBAL')),
    country_code               TEXT NOT NULL DEFAULT 'CN',
    preferred_currency         TEXT NOT NULL DEFAULT 'CNY',
    default_timezone           TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    status                     TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'FROZEN', 'CLOSED')),
    available_micro_credits    BIGINT NOT NULL DEFAULT 0 CHECK (available_micro_credits >= 0),
    frozen_micro_credits       BIGINT NOT NULL DEFAULT 0 CHECK (frozen_micro_credits >= 0),
    debt_micro_credits         BIGINT NOT NULL DEFAULT 0 CHECK (debt_micro_credits >= 0),
    credit_limit_micro_credits BIGINT NOT NULL DEFAULT 0 CHECK (credit_limit_micro_credits >= 0),
    version                    BIGINT NOT NULL DEFAULT 1,
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (wallet_id, tenant_id)
);

-- 2. FEFO Credit Buckets
CREATE TABLE IF NOT EXISTS billing_credit_buckets (
    bucket_id                  UUID PRIMARY KEY,
    wallet_id                  UUID NOT NULL,
    tenant_id                  TEXT NOT NULL,
    bucket_type                TEXT NOT NULL CHECK (bucket_type IN ('EXPIRING_BONUS', 'PERMANENT_BONUS', 'PAID')),
    source_type                TEXT NOT NULL CHECK (source_type IN (
                                 'TOPUP', 'TOPUP_BONUS', 'SIGNUP_BONUS', 'ADMIN_GRANT',
                                 'REDEMPTION_CODE', 'ADJUSTMENT', 'REFUND_RESTORE'
                               )),
    source_ref                 TEXT NOT NULL,
    initial_micro_credits      BIGINT NOT NULL CHECK (initial_micro_credits > 0),
    remaining_micro_credits    BIGINT NOT NULL CHECK (remaining_micro_credits >= 0 AND remaining_micro_credits <= initial_micro_credits),
    reserved_micro_credits     BIGINT NOT NULL DEFAULT 0 CHECK (reserved_micro_credits >= 0 AND reserved_micro_credits <= remaining_micro_credits),
    expires_at                 TIMESTAMPTZ,
    status                     TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DEPLETED', 'EXPIRED')),
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (wallet_id, tenant_id) REFERENCES billing_wallets(wallet_id, tenant_id),
    UNIQUE (bucket_id, tenant_id),
    UNIQUE (bucket_id, wallet_id, tenant_id),
    CHECK ((bucket_type = 'EXPIRING_BONUS') = (expires_at IS NOT NULL))
);

-- 3. Immutable Double-Entry Ledger Entries
CREATE TABLE IF NOT EXISTS billing_ledger_entries (
    entry_id                      UUID PRIMARY KEY,
    idempotency_key               TEXT NOT NULL,
    request_digest                TEXT NOT NULL,
    wallet_id                     UUID NOT NULL,
    tenant_id                     TEXT NOT NULL,
    entry_type                    TEXT NOT NULL CHECK (entry_type IN (
                                    'TOPUP', 'GRANT', 'REDEEM', 'HOLD', 'SETTLE',
                                    'RELEASE', 'EXPIRE', 'REFUND', 'DISPUTE_HOLD',
                                    'DISPUTE_RELEASE', 'CLAWBACK', 'DEBT_REPAY', 'ADJUSTMENT'
                                  )),
    delta_available_micro_credits BIGINT NOT NULL DEFAULT 0,
    delta_frozen_micro_credits    BIGINT NOT NULL DEFAULT 0,
    delta_debt_micro_credits      BIGINT NOT NULL DEFAULT 0,
    balance_after_micro_credits   BIGINT NOT NULL,
    frozen_after_micro_credits    BIGINT NOT NULL,
    debt_after_micro_credits      BIGINT NOT NULL,
    ref_type                      TEXT NOT NULL,
    ref_id                        TEXT NOT NULL,
    actor_id                      TEXT,
    space_id                      TEXT,
    user_id                       TEXT,
    session_id                    UUID,
    metadata                      JSONB NOT NULL DEFAULT '{}'::jsonb,
    sealed                        BOOLEAN NOT NULL DEFAULT TRUE,
    created_xid                   BIGINT NOT NULL DEFAULT pg_current_xact_id()::text::bigint,
    created_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key),
    UNIQUE (entry_id, wallet_id, tenant_id),
    FOREIGN KEY (wallet_id, tenant_id) REFERENCES billing_wallets(wallet_id, tenant_id)
);

-- 4. Immutable Double-Entry Ledger Postings
CREATE TABLE IF NOT EXISTS billing_ledger_postings (
    posting_id           BIGSERIAL PRIMARY KEY,
    entry_id             UUID NOT NULL,
    wallet_id            UUID NOT NULL,
    tenant_id            TEXT NOT NULL,
    asset_unit           TEXT NOT NULL DEFAULT 'MICRO_CREDITS' CHECK (asset_unit = 'MICRO_CREDITS'),
    account_code         TEXT NOT NULL CHECK (
                           account_code IN ('wallet:available', 'wallet:frozen', 'wallet:debt')
                           OR account_code LIKE 'system:%'
                         ),
    bucket_id            UUID,
    amount_micro_credits BIGINT NOT NULL CHECK (amount_micro_credits <> 0),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (entry_id, wallet_id, tenant_id) REFERENCES billing_ledger_entries(entry_id, wallet_id, tenant_id),
    FOREIGN KEY (wallet_id, tenant_id) REFERENCES billing_wallets(wallet_id, tenant_id),
    FOREIGN KEY (bucket_id, wallet_id, tenant_id) REFERENCES billing_credit_buckets(bucket_id, wallet_id, tenant_id)
);

-- 5. Historical FX Rate Snapshots
CREATE TABLE IF NOT EXISTS billing_fx_rates (
    fx_id            UUID PRIMARY KEY,
    base_currency    TEXT NOT NULL,
    quote_currency   TEXT NOT NULL,
    rate_numerator   BIGINT NOT NULL CHECK (rate_numerator > 0),
    rate_denominator BIGINT NOT NULL CHECK (rate_denominator > 0),
    effective_from   TIMESTAMPTZ NOT NULL,
    effective_until  TIMESTAMPTZ,
    source           TEXT NOT NULL,
    created_by       TEXT NOT NULL DEFAULT 'system',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (effective_until IS NULL OR effective_until > effective_from)
);

-- 6. Immutable Versioned Dual-Track Price Rules
CREATE TABLE IF NOT EXISTS billing_price_rules (
    price_id                    UUID PRIMARY KEY,
    tenant_id                   TEXT NOT NULL DEFAULT '*',
    resource_kind               TEXT NOT NULL,
    provider                    TEXT NOT NULL DEFAULT '*',
    model_key                   TEXT NOT NULL DEFAULT '*',
    metric_key                  TEXT NOT NULL,
    track                       TEXT NOT NULL CHECK (track IN ('TENANT_CHARGE', 'PROVIDER_COST')),
    currency                    TEXT NOT NULL,
    rate_numerator              BIGINT NOT NULL CHECK (rate_numerator >= 0),
    rate_denominator            BIGINT NOT NULL CHECK (rate_denominator > 0),
    rounding                    TEXT NOT NULL DEFAULT 'CEILING' CHECK (rounding IN ('CEILING', 'FLOOR', 'HALF_UP', 'REJECT_INEXACT')),
    reasoning_billed_separately BOOLEAN NOT NULL DEFAULT FALSE,
    effective_from              TIMESTAMPTZ NOT NULL,
    effective_until             TIMESTAMPTZ,
    status                      TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RETIRED')),
    created_by                  TEXT NOT NULL DEFAULT 'system',
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (effective_until IS NULL OR effective_until > effective_from),
    CONSTRAINT excl_billing_price_rules_no_overlap EXCLUDE USING gist (
        tenant_id WITH =,
        resource_kind WITH =,
        provider WITH =,
        model_key WITH =,
        metric_key WITH =,
        track WITH =,
        tstzrange(effective_from, COALESCE(effective_until, 'infinity'::timestamptz), '[)') WITH &&
    ) WHERE (status = 'ACTIVE')
);

-- 7. Turn Budget Reservations
CREATE TABLE IF NOT EXISTS billing_reservations (
    reservation_id         UUID PRIMARY KEY,
    idempotency_key        TEXT NOT NULL,
    request_digest         TEXT NOT NULL,
    wallet_id              UUID NOT NULL,
    tenant_id              TEXT NOT NULL,
    space_id               TEXT NOT NULL DEFAULT '',
    user_id                TEXT NOT NULL DEFAULT '',
    app_id                 TEXT NOT NULL DEFAULT '',
    session_id             UUID,
    turn_id                UUID,
    purpose                TEXT NOT NULL DEFAULT 'EXECUTION' CHECK (purpose IN ('EXECUTION', 'REFUND', 'DISPUTE')),
    lease_epoch            INT NOT NULL DEFAULT 1,
    reserved_micro_credits BIGINT NOT NULL CHECK (reserved_micro_credits > 0),
    settled_micro_credits  BIGINT NOT NULL DEFAULT 0 CHECK (settled_micro_credits >= 0),
    released_micro_credits BIGINT NOT NULL DEFAULT 0 CHECK (released_micro_credits >= 0),
    status                 TEXT NOT NULL CHECK (status IN ('ACTIVE', 'FINALIZING', 'SETTLED', 'RELEASED', 'EXPIRED_REVIEW')),
    lease_expires_at       TIMESTAMPTZ NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key),
    UNIQUE (reservation_id, tenant_id),
    FOREIGN KEY (wallet_id, tenant_id) REFERENCES billing_wallets(wallet_id, tenant_id),
    CHECK (settled_micro_credits + released_micro_credits <= reserved_micro_credits)
);

CREATE TABLE IF NOT EXISTS billing_reservation_bucket_allocations (
    reservation_id          UUID NOT NULL,
    bucket_id               UUID NOT NULL,
    tenant_id               TEXT NOT NULL,
    allocated_micro_credits BIGINT NOT NULL CHECK (allocated_micro_credits > 0),
    settled_micro_credits   BIGINT NOT NULL DEFAULT 0 CHECK (settled_micro_credits >= 0),
    released_micro_credits  BIGINT NOT NULL DEFAULT 0 CHECK (released_micro_credits >= 0),
    fefo_order              INT NOT NULL DEFAULT 0,
    PRIMARY KEY (reservation_id, bucket_id),
    FOREIGN KEY (reservation_id, tenant_id) REFERENCES billing_reservations(reservation_id, tenant_id),
    FOREIGN KEY (bucket_id, tenant_id) REFERENCES billing_credit_buckets(bucket_id, tenant_id),
    CHECK (settled_micro_credits + released_micro_credits <= allocated_micro_credits)
);

-- 8. Subject-Scoped Quota Policies & Usage Windows (NO policy_id in usage windows PK!)
CREATE TABLE IF NOT EXISTS billing_quota_policies (
    policy_id                     UUID PRIMARY KEY,
    tenant_id                     TEXT NOT NULL,
    scope_type                    TEXT NOT NULL CHECK (scope_type IN ('SPACE', 'USER', 'SPACE_USER', 'APP', 'DEFAULT_MEMBER')),
    space_id                      TEXT NOT NULL DEFAULT '',
    subject_id                    TEXT NOT NULL DEFAULT '',
    period_type                   TEXT NOT NULL CHECK (period_type IN ('DAILY', 'WEEKLY', 'MONTHLY', 'TOTAL', 'LIFETIME')),
    timezone                      TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    hard_limit_micro_credits      BIGINT NOT NULL CHECK (hard_limit_micro_credits >= 0),
    soft_alert_ratio_bps          INT NOT NULL DEFAULT 8000 CHECK (soft_alert_ratio_bps BETWEEN 0 AND 10000),
    max_single_turn_micro_credits BIGINT CHECK (max_single_turn_micro_credits IS NULL OR max_single_turn_micro_credits > 0),
    enforcement_status            TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (enforcement_status IN ('ACTIVE', 'BLOCKED', 'DISABLED')),
    policy_version                INT NOT NULL DEFAULT 1,
    updated_by                    TEXT NOT NULL,
    created_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, scope_type, space_id, subject_id, period_type)
);

CREATE TABLE IF NOT EXISTS billing_quota_usage_windows (
    tenant_id              TEXT NOT NULL,
    subject_scope_type     TEXT NOT NULL CHECK (subject_scope_type IN ('SPACE', 'USER', 'SPACE_USER', 'APP')),
    space_id               TEXT NOT NULL DEFAULT '',
    subject_id             TEXT NOT NULL DEFAULT '',
    period_type            TEXT NOT NULL CHECK (period_type IN ('DAILY', 'WEEKLY', 'MONTHLY', 'TOTAL', 'LIFETIME')),
    window_start_utc       TIMESTAMPTZ NOT NULL,
    window_end_utc         TIMESTAMPTZ,
    timezone_snapshot      TEXT NOT NULL,
    used_micro_credits     BIGINT NOT NULL DEFAULT 0 CHECK (used_micro_credits >= 0),
    reserved_micro_credits BIGINT NOT NULL DEFAULT 0 CHECK (reserved_micro_credits >= 0),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, subject_scope_type, space_id, subject_id, period_type, window_start_utc)
);

CREATE TABLE IF NOT EXISTS billing_reservation_quota_allocations (
    reservation_id          UUID NOT NULL,
    tenant_id               TEXT NOT NULL,
    subject_scope_type      TEXT NOT NULL,
    space_id                TEXT NOT NULL DEFAULT '',
    subject_id              TEXT NOT NULL DEFAULT '',
    period_type             TEXT NOT NULL,
    window_start_utc        TIMESTAMPTZ NOT NULL,
    allocated_micro_credits BIGINT NOT NULL CHECK (allocated_micro_credits > 0),
    settled_micro_credits   BIGINT NOT NULL DEFAULT 0 CHECK (settled_micro_credits >= 0),
    released_micro_credits  BIGINT NOT NULL DEFAULT 0 CHECK (released_micro_credits >= 0),
    PRIMARY KEY (reservation_id, subject_scope_type, space_id, subject_id, period_type, window_start_utc),
    FOREIGN KEY (reservation_id, tenant_id) REFERENCES billing_reservations(reservation_id, tenant_id),
    FOREIGN KEY (tenant_id, subject_scope_type, space_id, subject_id, period_type, window_start_utc)
        REFERENCES billing_quota_usage_windows(tenant_id, subject_scope_type, space_id, subject_id, period_type, window_start_utc),
    CHECK (settled_micro_credits + released_micro_credits <= allocated_micro_credits)
);

CREATE TABLE IF NOT EXISTS billing_reservation_settlements (
    reservation_id        UUID NOT NULL REFERENCES billing_reservations(reservation_id),
    event_id              UUID NOT NULL,
    settled_micro_credits BIGINT NOT NULL CHECK (settled_micro_credits >= 0),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (reservation_id, event_id)
);

-- 9. Usage Facts & Dual-Track Priced Cost Lines
CREATE TABLE IF NOT EXISTS billing_usage_facts (
    event_id               UUID PRIMARY KEY,
    operation_id           UUID NOT NULL,
    attempt_id             UUID NOT NULL,
    reservation_id         UUID,
    payload_digest         TEXT NOT NULL,
    tenant_id              TEXT NOT NULL,
    space_id               TEXT NOT NULL,
    user_id                TEXT,
    app_id                 TEXT,
    project_id             UUID,
    session_id             UUID,
    turn_id                UUID,
    swarm_agent_id         UUID,
    agent_role             TEXT,
    resource_kind          TEXT NOT NULL,
    provider               TEXT NOT NULL,
    model_key              TEXT NOT NULL,
    adapter_version        TEXT NOT NULL,
    provider_request_id    TEXT,
    tenant_billable        BOOLEAN NOT NULL DEFAULT TRUE,
    usage_status           TEXT NOT NULL CHECK (usage_status IN ('EXACT', 'ESTIMATED', 'UNCERTAIN', 'CONFIRMED', 'ESTIMATED_FALLBACK')),
    raw_usage              JSONB NOT NULL,
    normalized_metrics     JSONB NOT NULL DEFAULT '[]'::jsonb,
    attribution            JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at            TIMESTAMPTZ NOT NULL,
    settled_status         TEXT NOT NULL DEFAULT 'ACCEPTED' CHECK (settled_status IN (
                             'ACCEPTED', 'SETTLED', 'ZERO_CHARGE', 'PENDING_PRICING', 'NEEDS_REVIEW'
                           )),
    charged_micro_credits  BIGINT NOT NULL DEFAULT 0 CHECK (charged_micro_credits >= 0),
    provider_cost_micros   BIGINT NOT NULL DEFAULT 0 CHECK (provider_cost_micros >= 0),
    provider_cost_currency TEXT NOT NULL DEFAULT 'CNY',
    cost_basis             TEXT NOT NULL DEFAULT 'ESTIMATED_CATALOG' CHECK (cost_basis IN (
                             'ESTIMATED_CATALOG', 'VENDOR_INVOICE_VERIFIED', 'VENDOR_INVOICE_ADJ'
                           )),
    cost_fx_rate_id        UUID REFERENCES billing_fx_rates(fx_id),
    reporting_currency     TEXT NOT NULL DEFAULT 'CNY',
    reporting_cost_micros  BIGINT NOT NULL DEFAULT 0 CHECK (reporting_cost_micros >= 0),
    ledger_entry_id        UUID REFERENCES billing_ledger_entries(entry_id),
    recorded_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    settled_at             TIMESTAMPTZ,
    FOREIGN KEY (reservation_id, tenant_id) REFERENCES billing_reservations(reservation_id, tenant_id)
);

CREATE TABLE IF NOT EXISTS billing_usage_cost_lines (
    line_id          UUID PRIMARY KEY,
    event_id         UUID NOT NULL REFERENCES billing_usage_facts(event_id),
    tenant_id        TEXT NOT NULL,
    track            TEXT NOT NULL CHECK (track IN ('TENANT_CHARGE', 'PROVIDER_COST')),
    metric_key       TEXT NOT NULL,
    quantity         BIGINT NOT NULL CHECK (quantity >= 0),
    price_id         UUID NOT NULL REFERENCES billing_price_rules(price_id),
    rate_numerator   BIGINT NOT NULL CHECK (rate_numerator >= 0),
    rate_denominator BIGINT NOT NULL CHECK (rate_denominator > 0),
    rounding         TEXT NOT NULL,
    currency         TEXT NOT NULL,
    amount_micros    BIGINT NOT NULL CHECK (amount_micros >= 0),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (event_id, track, metric_key)
);

-- 10. Topup SKUs, 4-Status Recharge Orders & Payment Webhooks
CREATE TABLE IF NOT EXISTS billing_topup_skus (
    sku_id              UUID PRIMARY KEY,
    sku_code            TEXT NOT NULL UNIQUE,
    billing_region      TEXT NOT NULL CHECK (billing_region IN ('CN', 'GLOBAL')),
    name                TEXT NOT NULL,
    currency            TEXT NOT NULL,
    price_fiat_micros   BIGINT NOT NULL CHECK (price_fiat_micros > 0),
    tax_inclusive       BOOLEAN NOT NULL DEFAULT TRUE,
    base_micro_credits  BIGINT NOT NULL CHECK (base_micro_credits > 0),
    bonus_micro_credits BIGINT NOT NULL DEFAULT 0 CHECK (bonus_micro_credits >= 0),
    bonus_valid_days    INT CHECK (bonus_valid_days IS NULL OR bonus_valid_days > 0),
    status              TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'INACTIVE')),
    sort_order          INT NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS billing_recharge_orders (
    order_id                 UUID PRIMARY KEY,
    order_no                 TEXT NOT NULL UNIQUE,
    idempotency_key          TEXT NOT NULL,
    request_digest           TEXT NOT NULL,
    wallet_id                UUID NOT NULL,
    tenant_id                TEXT NOT NULL,
    sku_id                   UUID REFERENCES billing_topup_skus(sku_id),
    billing_region           TEXT NOT NULL CHECK (billing_region IN ('CN', 'GLOBAL')),
    channel                  TEXT NOT NULL,
    merchant_account         TEXT NOT NULL DEFAULT 'default',
    provider_env             TEXT NOT NULL DEFAULT 'prod',
    provider_trade_no        TEXT,
    currency                 TEXT NOT NULL,
    gross_amount_fiat_micros BIGINT NOT NULL CHECK (gross_amount_fiat_micros >= 0),
    tax_amount_fiat_micros   BIGINT NOT NULL DEFAULT 0 CHECK (tax_amount_fiat_micros >= 0),
    channel_fee_fiat_micros  BIGINT NOT NULL DEFAULT 0 CHECK (channel_fee_fiat_micros >= 0),
    net_amount_fiat_micros   BIGINT NOT NULL CHECK (net_amount_fiat_micros >= 0),
    fx_rate_id               UUID REFERENCES billing_fx_rates(fx_id),
    reporting_currency       TEXT NOT NULL DEFAULT 'CNY',
    reporting_gross_micros   BIGINT NOT NULL DEFAULT 0 CHECK (reporting_gross_micros >= 0),
    reporting_net_micros     BIGINT NOT NULL DEFAULT 0 CHECK (reporting_net_micros >= 0),
    paid_micro_credits       BIGINT NOT NULL CHECK (paid_micro_credits >= 0),
    bonus_micro_credits      BIGINT NOT NULL DEFAULT 0 CHECK (bonus_micro_credits >= 0),
    bonus_valid_days         INT CHECK (bonus_valid_days IS NULL OR bonus_valid_days > 0),
    payment_status           TEXT NOT NULL DEFAULT 'CREATED' CHECK (payment_status IN ('CREATED', 'PAYING', 'PAID', 'FAILED', 'EXPIRED', 'CLOSED')),
    credit_status            TEXT NOT NULL DEFAULT 'PENDING' CHECK (credit_status IN ('PENDING', 'CREDITED', 'PARTIALLY_CLAWED_BACK', 'CLAWED_BACK')),
    refund_status            TEXT NOT NULL DEFAULT 'NONE' CHECK (refund_status IN ('NONE', 'PENDING', 'PARTIALLY_REFUNDED', 'REFUNDED')),
    dispute_status           TEXT NOT NULL DEFAULT 'NONE' CHECK (dispute_status IN ('NONE', 'OPENED', 'WON', 'LOST')),
    refund_policy_snapshot   JSONB NOT NULL DEFAULT '{"mode":"V1_MANUAL_NEGOTIATION_ONLY"}'::jsonb,
    ledger_entry_id          UUID REFERENCES billing_ledger_entries(entry_id),
    created_by               TEXT NOT NULL,
    note                     TEXT NOT NULL DEFAULT '',
    paid_at                  TIMESTAMPTZ,
    credited_at              TIMESTAMPTZ,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key),
    FOREIGN KEY (wallet_id, tenant_id) REFERENCES billing_wallets(wallet_id, tenant_id)
);

CREATE TABLE IF NOT EXISTS billing_payment_webhook_events (
    webhook_event_id  UUID PRIMARY KEY,
    provider          TEXT NOT NULL,
    merchant_account  TEXT NOT NULL DEFAULT 'default',
    environment       TEXT NOT NULL DEFAULT 'prod',
    event_type        TEXT NOT NULL,
    provider_event_id TEXT NOT NULL,
    order_no          TEXT,
    provider_trade_no TEXT,
    payload_digest    TEXT NOT NULL,
    raw_payload       JSONB NOT NULL,
    process_status    TEXT NOT NULL DEFAULT 'RECEIVED' CHECK (process_status IN ('RECEIVED', 'PROCESSED', 'IGNORED', 'FAILED')),
    error_message     TEXT,
    received_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at      TIMESTAMPTZ,
    UNIQUE (provider, environment, event_type, provider_event_id)
);

-- 11. Redemption Batches, High-Entropy Codes & Tenant Counts
CREATE TABLE IF NOT EXISTS billing_redemption_batches (
    batch_id                    UUID PRIMARY KEY,
    name                        TEXT NOT NULL,
    code_prefix                 TEXT NOT NULL DEFAULT 'ANC',
    bucket_type                 TEXT NOT NULL CHECK (bucket_type IN ('EXPIRING_BONUS', 'PERMANENT_BONUS', 'PAID')),
    credit_amount_micro_credits BIGINT NOT NULL CHECK (credit_amount_micro_credits > 0),
    credit_valid_days           INT CHECK (credit_valid_days IS NULL OR credit_valid_days > 0),
    total_codes                 INT NOT NULL CHECK (total_codes > 0),
    redeemed_codes              INT NOT NULL DEFAULT 0 CHECK (redeemed_codes >= 0 AND redeemed_codes <= total_codes),
    max_per_tenant              INT NOT NULL DEFAULT 1 CHECK (max_per_tenant > 0),
    allowed_regions             TEXT[] NOT NULL DEFAULT ARRAY['CN', 'GLOBAL']::TEXT[],
    expires_at                  TIMESTAMPTZ,
    status                      TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'EXHAUSTED', 'EXPIRED')),
    created_by                  TEXT NOT NULL,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((bucket_type = 'EXPIRING_BONUS') = (credit_valid_days IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS billing_redemption_codes (
    code_id                UUID PRIMARY KEY,
    batch_id               UUID NOT NULL REFERENCES billing_redemption_batches(batch_id),
    code_hash              TEXT NOT NULL UNIQUE,
    key_version            INT NOT NULL DEFAULT 1,
    masked_code            TEXT NOT NULL,
    status                 TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REDEEMED', 'REVOKED', 'EXPIRED')),
    redeemed_by_tenant_id  TEXT,
    redeemed_by_user_id    TEXT,
    redeem_idempotency_key TEXT,
    redeem_request_digest  TEXT,
    ledger_entry_id        UUID REFERENCES billing_ledger_entries(entry_id),
    bucket_id              UUID REFERENCES billing_credit_buckets(bucket_id),
    redeemed_at            TIMESTAMPTZ,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS billing_redemption_tenant_counts (
    batch_id       UUID NOT NULL REFERENCES billing_redemption_batches(batch_id),
    tenant_id      TEXT NOT NULL,
    redeemed_count INT NOT NULL DEFAULT 0 CHECK (redeemed_count >= 0),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (batch_id, tenant_id)
);

-- 12. Deficit Records, Dual-Approval Adjustment Requests & Signup Bonus Configs
CREATE TABLE IF NOT EXISTS billing_deficit_records (
    deficit_id              UUID PRIMARY KEY,
    wallet_id               UUID NOT NULL,
    tenant_id               TEXT NOT NULL,
    source_type             TEXT NOT NULL CHECK (source_type IN ('CHARGEBACK_CLAWBACK', 'LATE_USAGE_OVERRUN', 'ADMIN_ADJUSTMENT')),
    source_ref              TEXT NOT NULL,
    amount_micro_credits    BIGINT NOT NULL CHECK (amount_micro_credits > 0),
    remaining_micro_credits BIGINT NOT NULL CHECK (remaining_micro_credits >= 0 AND remaining_micro_credits <= amount_micro_credits),
    status                  TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'RECOVERED', 'WAIVED')),
    ledger_entry_id         UUID REFERENCES billing_ledger_entries(entry_id),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (wallet_id, tenant_id) REFERENCES billing_wallets(wallet_id, tenant_id)
);

CREATE TABLE IF NOT EXISTS billing_adjustment_requests (
    request_id           UUID PRIMARY KEY,
    idempotency_key      TEXT NOT NULL UNIQUE,
    tenant_id            TEXT NOT NULL,
    direction            TEXT NOT NULL CHECK (direction IN ('CREDIT', 'DEBIT')),
    bucket_type          TEXT NOT NULL CHECK (bucket_type IN ('PAID', 'PERMANENT_BONUS', 'EXPIRING_BONUS')),
    amount_micro_credits BIGINT NOT NULL CHECK (amount_micro_credits > 0),
    expires_at           TIMESTAMPTZ,
    related_event_id     UUID REFERENCES billing_usage_facts(event_id),
    reason               TEXT NOT NULL,
    payload_digest       TEXT NOT NULL,
    requested_by         TEXT NOT NULL,
    approved_by          TEXT,
    status               TEXT NOT NULL DEFAULT 'PENDING_APPROVAL' CHECK (status IN ('PENDING_APPROVAL', 'APPROVED_EXECUTED', 'REJECTED', 'CANCELLED')),
    decision_note        TEXT,
    ledger_entry_id      UUID REFERENCES billing_ledger_entries(entry_id),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at           TIMESTAMPTZ,
    CHECK (approved_by IS NULL OR approved_by <> requested_by),
    CHECK (direction = 'DEBIT' OR ((bucket_type = 'EXPIRING_BONUS') = (expires_at IS NOT NULL)))
);

CREATE TABLE IF NOT EXISTS billing_signup_bonus_configs (
    billing_region      TEXT PRIMARY KEY CHECK (billing_region IN ('CN', 'GLOBAL')),
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    bonus_micro_credits BIGINT NOT NULL DEFAULT 0 CHECK (bonus_micro_credits >= 0),
    valid_days          INT CHECK (valid_days IS NULL OR valid_days > 0),
    updated_by          TEXT NOT NULL DEFAULT 'system',
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
