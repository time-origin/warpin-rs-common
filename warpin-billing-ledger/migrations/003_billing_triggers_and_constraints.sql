-- 003_billing_triggers_and_constraints.sql
-- Database-enforced ledger immutability, same-transaction posting sealing,
-- commit-time double-entry balance verification, and price rule immutability.

-- 1 & 2. Immutability of billing_ledger_entries and billing_ledger_postings
CREATE OR REPLACE FUNCTION billing_forbid_ledger_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'BILLING_LEDGER_IMMUTABLE: % on % is forbidden', TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'P0001';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_billing_ledger_entries_immutable ON billing_ledger_entries;
CREATE TRIGGER trg_billing_ledger_entries_immutable
    BEFORE UPDATE OR DELETE ON billing_ledger_entries
    FOR EACH ROW
    EXECUTE FUNCTION billing_forbid_ledger_mutation();

DROP TRIGGER IF EXISTS trg_billing_ledger_postings_immutable ON billing_ledger_postings;
CREATE TRIGGER trg_billing_ledger_postings_immutable
    BEFORE UPDATE OR DELETE ON billing_ledger_postings
    FOR EACH ROW
    EXECUTE FUNCTION billing_forbid_ledger_mutation();

-- 3. Prevent appending postings to an already-committed ledger entry
CREATE OR REPLACE FUNCTION billing_enforce_posting_same_tx()
RETURNS TRIGGER AS $$
DECLARE
    v_parent_xid  BIGINT;
    v_current_xid BIGINT;
BEGIN
    SELECT created_xid
      INTO v_parent_xid
      FROM billing_ledger_entries
     WHERE entry_id = NEW.entry_id;

    IF v_parent_xid IS NULL THEN
        RAISE EXCEPTION 'BILLING_LEDGER_ENTRY_NOT_FOUND: entry_id=%', NEW.entry_id
            USING ERRCODE = 'P0001';
    END IF;

    v_current_xid := pg_current_xact_id()::text::bigint;
    IF v_parent_xid <> v_current_xid THEN
        RAISE EXCEPTION 'BILLING_LEDGER_SEALED: cannot append posting to committed entry_id=% (entry_xid=%, current_xid=%)',
            NEW.entry_id, v_parent_xid, v_current_xid
            USING ERRCODE = 'P0001';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_billing_ledger_postings_same_tx ON billing_ledger_postings;
CREATE TRIGGER trg_billing_ledger_postings_same_tx
    BEFORE INSERT ON billing_ledger_postings
    FOR EACH ROW
    EXECUTE FUNCTION billing_enforce_posting_same_tx();

-- 4. Commit-time double-entry verification: every entry MUST have >= 2 postings AND SUM = 0
CREATE OR REPLACE FUNCTION billing_verify_entry_balanced()
RETURNS TRIGGER AS $$
DECLARE
    v_count BIGINT;
    v_sum   BIGINT;
BEGIN
    SELECT COUNT(*), COALESCE(SUM(amount_micro_credits), 0)
      INTO v_count, v_sum
      FROM billing_ledger_postings
     WHERE entry_id = NEW.entry_id;

    IF v_count < 2 THEN
        RAISE EXCEPTION 'BILLING_LEDGER_UNBALANCED: entry_id=% has only % posting(s) (minimum 2 required)',
            NEW.entry_id, v_count
            USING ERRCODE = 'P0001';
    END IF;

    IF v_sum <> 0 THEN
        RAISE EXCEPTION 'BILLING_LEDGER_UNBALANCED: entry_id=% postings sum is % (must equal 0)',
            NEW.entry_id, v_sum
            USING ERRCODE = 'P0001';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_billing_ledger_postings_balanced ON billing_ledger_postings;
CREATE CONSTRAINT TRIGGER trg_billing_ledger_postings_balanced
    AFTER INSERT ON billing_ledger_postings
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION billing_verify_entry_balanced();

DROP TRIGGER IF EXISTS trg_billing_ledger_entries_has_balanced_postings ON billing_ledger_entries;
CREATE CONSTRAINT TRIGGER trg_billing_ledger_entries_has_balanced_postings
    AFTER INSERT ON billing_ledger_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION billing_verify_entry_balanced();

-- 5. Price rule immutability (forbid DELETE and rate/field mutation; only allow setting/narrowing effective_until or retiring)
CREATE OR REPLACE FUNCTION billing_enforce_price_rule_immutable()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'BILLING_PRICE_RULE_IMMUTABLE: DELETE on billing_price_rules is forbidden'
            USING ERRCODE = 'P0001';
    END IF;

    IF NEW.price_id <> OLD.price_id
       OR NEW.tenant_id <> OLD.tenant_id
       OR NEW.resource_kind <> OLD.resource_kind
       OR NEW.provider <> OLD.provider
       OR NEW.model_key <> OLD.model_key
       OR NEW.metric_key <> OLD.metric_key
       OR NEW.track <> OLD.track
       OR NEW.currency <> OLD.currency
       OR NEW.rate_numerator <> OLD.rate_numerator
       OR NEW.rate_denominator <> OLD.rate_denominator
       OR NEW.rounding <> OLD.rounding
       OR NEW.reasoning_billed_separately <> OLD.reasoning_billed_separately
       OR NEW.effective_from <> OLD.effective_from
       OR NEW.created_by <> OLD.created_by
       OR NEW.created_at <> OLD.created_at
    THEN
        RAISE EXCEPTION 'BILLING_PRICE_RULE_IMMUTABLE: immutable pricing fields cannot be updated for price_id=%', OLD.price_id
            USING ERRCODE = 'P0001';
    END IF;

    IF OLD.effective_until IS NOT NULL THEN
        IF NEW.effective_until IS NULL OR NEW.effective_until > OLD.effective_until THEN
            RAISE EXCEPTION 'BILLING_PRICE_RULE_IMMUTABLE: effective_until cannot be extended or cleared for price_id=%', OLD.price_id
                USING ERRCODE = 'P0001';
        END IF;
    END IF;

    IF OLD.status = 'RETIRED' AND NEW.status <> 'RETIRED' THEN
        RAISE EXCEPTION 'BILLING_PRICE_RULE_IMMUTABLE: retired price rule cannot be reactivated for price_id=%', OLD.price_id
            USING ERRCODE = 'P0001';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_billing_price_rules_immutable ON billing_price_rules;
CREATE TRIGGER trg_billing_price_rules_immutable
    BEFORE UPDATE OR DELETE ON billing_price_rules
    FOR EACH ROW
    EXECUTE FUNCTION billing_enforce_price_rule_immutable();
