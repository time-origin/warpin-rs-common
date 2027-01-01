-- 002_billing_indexes.sql
-- Operational, FEFO, pagination, pending-pricing, expiry, and management reporting indexes

-- FEFO bucket scan & overdue bucket expiry scan
CREATE INDEX IF NOT EXISTS idx_billing_buckets_fefo
    ON billing_credit_buckets (wallet_id, status, bucket_type, expires_at NULLS LAST, created_at, bucket_id);

CREATE INDEX IF NOT EXISTS idx_billing_buckets_overdue_expiry
    ON billing_credit_buckets (expires_at, wallet_id)
    WHERE status = 'ACTIVE' AND expires_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_billing_buckets_tenant_created
    ON billing_credit_buckets (tenant_id, created_at DESC);

-- Ledger pagination & posting lookups
CREATE INDEX IF NOT EXISTS idx_billing_ledger_entries_tenant_created
    ON billing_ledger_entries (tenant_id, created_at DESC, entry_id DESC);

CREATE INDEX IF NOT EXISTS idx_billing_ledger_entries_type_created
    ON billing_ledger_entries (entry_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_billing_ledger_postings_entry
    ON billing_ledger_postings (entry_id);

CREATE INDEX IF NOT EXISTS idx_billing_ledger_postings_wallet_account
    ON billing_ledger_postings (wallet_id, account_code);

-- Active reservation & stale lease scans
CREATE INDEX IF NOT EXISTS idx_billing_reservations_active_lease
    ON billing_reservations (lease_expires_at)
    WHERE status = 'ACTIVE';

CREATE INDEX IF NOT EXISTS idx_billing_reservations_tenant_status
    ON billing_reservations (tenant_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_billing_reservations_session
    ON billing_reservations (tenant_id, session_id)
    WHERE session_id IS NOT NULL;

-- Usage facts queries (tenant, session, user, pending pricing, reporting)
CREATE INDEX IF NOT EXISTS idx_billing_usage_facts_tenant_occurred
    ON billing_usage_facts (tenant_id, occurred_at DESC, event_id DESC);

CREATE INDEX IF NOT EXISTS idx_billing_usage_facts_session
    ON billing_usage_facts (tenant_id, session_id, occurred_at ASC)
    WHERE session_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_billing_usage_facts_tenant_user_occurred
    ON billing_usage_facts (tenant_id, user_id, occurred_at DESC)
    WHERE user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_billing_usage_facts_pending_pricing
    ON billing_usage_facts (settled_status, occurred_at ASC)
    WHERE settled_status IN ('ACCEPTED', 'PENDING_PRICING', 'NEEDS_REVIEW');

CREATE INDEX IF NOT EXISTS idx_billing_usage_facts_report_contribution
    ON billing_usage_facts (occurred_at, resource_kind, provider, model_key, settled_status);

CREATE INDEX IF NOT EXISTS idx_billing_usage_cost_lines_event
    ON billing_usage_cost_lines (event_id, track);

-- Pricing & FX lookups
CREATE INDEX IF NOT EXISTS idx_billing_price_rules_lookup
    ON billing_price_rules (status, resource_kind, track, effective_from DESC);

CREATE INDEX IF NOT EXISTS idx_billing_fx_rates_pair_effective
    ON billing_fx_rates (base_currency, quote_currency, effective_from DESC);

-- Quota policy lookups
CREATE INDEX IF NOT EXISTS idx_billing_quota_policies_tenant
    ON billing_quota_policies (tenant_id, enforcement_status, scope_type);

-- Recharge orders & webhook reporting
CREATE INDEX IF NOT EXISTS idx_billing_recharge_orders_tenant_created
    ON billing_recharge_orders (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_billing_recharge_orders_report_cashflow
    ON billing_recharge_orders (created_at, payment_status, billing_region, currency);

CREATE INDEX IF NOT EXISTS idx_billing_recharge_orders_trade_no
    ON billing_recharge_orders (provider_trade_no)
    WHERE provider_trade_no IS NOT NULL;

-- Redemption codes & batches
CREATE INDEX IF NOT EXISTS idx_billing_redemption_codes_batch_status
    ON billing_redemption_codes (batch_id, status);

-- Deficits & adjustments
CREATE INDEX IF NOT EXISTS idx_billing_deficit_records_wallet_status
    ON billing_deficit_records (wallet_id, status, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_billing_adjustment_requests_status_created
    ON billing_adjustment_requests (status, created_at DESC);
