# warpin-billing-ledger

Immutable double-entry billing ledger, FEFO credit buckets, Turn budget reservations, independent subject-scoped multi-timezone quotas, high-entropy concurrent redemption codes, deficit/debt accounting, dual-approval adjustments, 4-status recharge orders, and three-way conservation reconciliation backed by PostgreSQL.

## Design Guarantees

- **Caller-Owned Transactions**: Every mutating repository/service function takes `tx: &mut sqlx::Transaction<'_, sqlx::Postgres>` and never commits internally.
- **Database-Enforced Immutability & Double-Entry Balance**: Embedded SQL migrations install triggers blocking `UPDATE`/`DELETE` on ledger entries and postings, blocking appends to already-committed entries (`created_xid`), enforcing `COUNT(postings) >= 2 AND SUM(amount_micro_credits) = 0` at `COMMIT` via `DEFERRABLE INITIALLY DEFERRED` constraint triggers, enforcing composite cross-tenant foreign keys, and preventing in-place rate mutation or overlapping active windows on `billing_price_rules`.
- **Exact Integer Wire Protocol**: All monetary and credit quantities use `warpin_metering::money` (`MicroCredits`, `FiatMicros`, `RationalRate`) serialized strictly as JSON decimal strings.
- **Real-Time Expiry & Non-Resurrection**: FEFO bucket selection filters `expires_at IS NULL OR expires_at > $now` in real time, and finalizing a reservation never restores an already-expired bucket back to `available_micro_credits` (it posts an `EXPIRE` entry directly).
- **Independent Quota Subjects**: `billing_quota_usage_windows` is keyed by `(tenant_id, subject_scope_type, space_id, subject_id, period_type, window_start_utc)` (never `policy_id`), ensuring `DEFAULT_MEMBER` isolation, continuous usage tracking across policy upgrades, and DST/timezone-safe historical window attribution.
