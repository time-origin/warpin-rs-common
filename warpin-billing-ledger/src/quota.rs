//! Subject-scoped multi-timezone quota engine (`R03 / T06 / T07 / T08`).
//!
//! `billing_quota_usage_windows` is strictly keyed by
//! `(tenant_id, subject_scope_type, space_id, subject_id, period_type, window_start_utc)`
//! — NEVER by `policy_id`. This guarantees:
//! - Members inheriting `DEFAULT_MEMBER` get isolated per-user usage windows (`T06`).
//! - Adding a dedicated `USER` policy preserves current-period consumption and stacks
//!   different `period_type` policies cleanly (e.g., user `DAILY` + default `MONTHLY`) (`T07`).
//! - Late settlements attribute back to the reservation's original `window_start_utc` even
//!   if the tenant's policy timezone changed across a month boundary (`T08`).

#[cfg(feature = "postgres")]
use std::collections::BTreeMap;

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;
#[cfg(feature = "postgres")]
use sqlx::{Postgres, Row, Transaction};
#[cfg(feature = "postgres")]
use uuid::Uuid;
#[cfg(feature = "postgres")]
use warpin_metering::MicroCredits;

use crate::error::LedgerError;
use crate::models::QuotaPeriodType;
#[cfg(feature = "postgres")]
use crate::models::{
    QuotaEnforcementStatus, QuotaPolicy, QuotaScopeType, QuotaSoftAlert, QuotaSubjectScopeType,
    QuotaUsageWindow, ReservationQuotaAllocation,
};

/// Computed UTC window boundaries for a `(period_type, timezone, at_utc)` tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedQuotaWindow {
    pub window_start_utc: DateTime<Utc>,
    pub window_end_utc: Option<DateTime<Utc>>,
    pub timezone_snapshot: String,
}

/// Computes DST-safe UTC window boundaries `[window_start_utc, window_end_utc)` for `period_type`
/// in IANA `timezone` covering `at_utc`.
pub fn compute_quota_window(
    period_type: QuotaPeriodType,
    timezone: &str,
    at_utc: DateTime<Utc>,
) -> Result<ComputedQuotaWindow, LedgerError> {
    let tz: Tz = timezone
        .parse()
        .map_err(|_| LedgerError::InvalidInput(format!("invalid IANA timezone '{timezone}'")))?;

    if period_type == QuotaPeriodType::Total {
        return Ok(ComputedQuotaWindow {
            window_start_utc: DateTime::<Utc>::UNIX_EPOCH,
            window_end_utc: None,
            timezone_snapshot: timezone.to_string(),
        });
    }

    let local_dt = at_utc.with_timezone(&tz);
    let local_date = local_dt.date_naive();

    let (start_date, end_date) = match period_type {
        QuotaPeriodType::Daily => {
            let next = local_date
                .succ_opt()
                .ok_or_else(|| LedgerError::InvalidInput("date overflow".to_string()))?;
            (local_date, next)
        }
        QuotaPeriodType::Weekly => {
            let days_from_monday = i64::from(local_date.weekday().num_days_from_monday());
            let monday = local_date - Duration::days(days_from_monday);
            let next_monday = monday + Duration::days(7);
            (monday, next_monday)
        }
        QuotaPeriodType::Monthly => {
            let start = NaiveDate::from_ymd_opt(local_date.year(), local_date.month(), 1)
                .ok_or_else(|| LedgerError::InvalidInput("invalid month start".to_string()))?;
            let (ny, nm) = if local_date.month() == 12 {
                (local_date.year() + 1, 1)
            } else {
                (local_date.year(), local_date.month() + 1)
            };
            let end = NaiveDate::from_ymd_opt(ny, nm, 1)
                .ok_or_else(|| LedgerError::InvalidInput("invalid next month start".to_string()))?;
            (start, end)
        }
        QuotaPeriodType::Total => unreachable!(),
    };

    let window_start_utc = local_midnight_to_utc(tz, start_date)?;
    let window_end_utc = local_midnight_to_utc(tz, end_date)?;

    Ok(ComputedQuotaWindow {
        window_start_utc,
        window_end_utc: Some(window_end_utc),
        timezone_snapshot: timezone.to_string(),
    })
}

fn local_midnight_to_utc(tz: Tz, date: NaiveDate) -> Result<DateTime<Utc>, LedgerError> {
    let mut naive: NaiveDateTime = date
        .and_hms_opt(0, 0, 0)
        .ok_or_else(|| LedgerError::InvalidInput("invalid midnight".to_string()))?;

    // Handle rare DST spring-forward midnight transitions (e.g. America/Sao_Paulo) by advancing
    // in 15-minute steps until a valid local instant exists.
    for _ in 0..16 {
        if let Some(dt) = tz.from_local_datetime(&naive).earliest() {
            return Ok(dt.with_timezone(&Utc));
        }
        naive += Duration::minutes(15);
    }

    Err(LedgerError::InvalidInput(format!(
        "could not resolve local midnight for {date} in timezone {tz}"
    )))
}

/// Request to create or update a quota policy.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct UpsertQuotaPolicyRequest {
    pub tenant_id: String,
    pub scope_type: QuotaScopeType,
    pub space_id: String,
    pub subject_id: String,
    pub period_type: QuotaPeriodType,
    pub timezone: String,
    pub hard_limit_micro_credits: MicroCredits,
    pub soft_alert_ratio_bps: i32,
    pub max_single_turn_micro_credits: Option<MicroCredits>,
    pub enforcement_status: QuotaEnforcementStatus,
    pub updated_by: String,
    pub now: DateTime<Utc>,
}

/// Execution context identifying all quota subjects touched by a Turn or usage event.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct QuotaSubjectContext<'a> {
    pub tenant_id: &'a str,
    pub space_id: &'a str,
    pub user_id: &'a str,
    pub app_id: &'a str,
}

/// Effective policy bound to a concrete subject counter key.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub struct EffectiveQuotaTarget {
    pub policy: QuotaPolicy,
    pub subject_scope_type: QuotaSubjectScopeType,
    pub space_id: String,
    pub subject_id: String,
    pub window: ComputedQuotaWindow,
}

/// Creates or updates a quota policy, bumping `policy_version` on updates without ever
/// resetting existing `billing_quota_usage_windows` counters (`T07`).
#[cfg(feature = "postgres")]
pub async fn upsert_quota_policy(
    tx: &mut Transaction<'_, Postgres>,
    req: UpsertQuotaPolicyRequest,
) -> Result<QuotaPolicy, LedgerError> {
    if req.tenant_id.trim().is_empty() {
        return Err(LedgerError::InvalidInput(
            "tenant_id must not be empty".to_string(),
        ));
    }
    if req.hard_limit_micro_credits.as_i64() < 0 {
        return Err(LedgerError::InvalidInput(
            "hard_limit_micro_credits must be non-negative".to_string(),
        ));
    }
    if !(0..=10_000).contains(&req.soft_alert_ratio_bps) {
        return Err(LedgerError::InvalidInput(
            "soft_alert_ratio_bps must be in 0..=10000".to_string(),
        ));
    }
    if let Some(max_turn) = req.max_single_turn_micro_credits
        && max_turn.as_i64() <= 0
    {
        return Err(LedgerError::InvalidInput(
            "max_single_turn_micro_credits must be positive".to_string(),
        ));
    }
    req.timezone
        .parse::<Tz>()
        .map_err(|_| LedgerError::InvalidInput(format!("invalid IANA timezone '{}'", req.timezone)))?;

    // Normalize unused scope dimensions to empty string.
    let (space_id, subject_id) = match req.scope_type {
        QuotaScopeType::Space => {
            if req.space_id.trim().is_empty() {
                return Err(LedgerError::InvalidInput(
                    "SPACE policy requires space_id".to_string(),
                ));
            }
            (req.space_id, String::new())
        }
        QuotaScopeType::User => {
            if req.subject_id.trim().is_empty() {
                return Err(LedgerError::InvalidInput(
                    "USER policy requires subject_id (user_id)".to_string(),
                ));
            }
            (String::new(), req.subject_id)
        }
        QuotaScopeType::SpaceUser => {
            if req.space_id.trim().is_empty() || req.subject_id.trim().is_empty() {
                return Err(LedgerError::InvalidInput(
                    "SPACE_USER policy requires both space_id and subject_id".to_string(),
                ));
            }
            (req.space_id, req.subject_id)
        }
        QuotaScopeType::App => {
            if req.subject_id.trim().is_empty() {
                return Err(LedgerError::InvalidInput(
                    "APP policy requires subject_id (app_id)".to_string(),
                ));
            }
            (String::new(), req.subject_id)
        }
        QuotaScopeType::DefaultMember => (String::new(), String::new()),
    };

    let policy_id = Uuid::new_v4();
    let row = sqlx::query(
        r#"
        INSERT INTO billing_quota_policies (
            policy_id, tenant_id, scope_type, space_id, subject_id, period_type, timezone,
            hard_limit_micro_credits, soft_alert_ratio_bps, max_single_turn_micro_credits,
            enforcement_status, policy_version, updated_by, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 1, $12, $13, $13)
        ON CONFLICT (tenant_id, scope_type, space_id, subject_id, period_type)
        DO UPDATE SET
            timezone = EXCLUDED.timezone,
            hard_limit_micro_credits = EXCLUDED.hard_limit_micro_credits,
            soft_alert_ratio_bps = EXCLUDED.soft_alert_ratio_bps,
            max_single_turn_micro_credits = EXCLUDED.max_single_turn_micro_credits,
            enforcement_status = EXCLUDED.enforcement_status,
            policy_version = billing_quota_policies.policy_version + 1,
            updated_by = EXCLUDED.updated_by,
            updated_at = EXCLUDED.updated_at
        RETURNING policy_id, tenant_id, scope_type, space_id, subject_id, period_type, timezone,
                  hard_limit_micro_credits, soft_alert_ratio_bps, max_single_turn_micro_credits,
                  enforcement_status, policy_version, updated_by, created_at, updated_at
        "#,
    )
    .bind(policy_id)
    .bind(&req.tenant_id)
    .bind(req.scope_type.as_str())
    .bind(&space_id)
    .bind(&subject_id)
    .bind(req.period_type.as_str())
    .bind(&req.timezone)
    .bind(req.hard_limit_micro_credits.as_i64())
    .bind(req.soft_alert_ratio_bps)
    .bind(req.max_single_turn_micro_credits.map(MicroCredits::as_i64))
    .bind(req.enforcement_status.as_str())
    .bind(&req.updated_by)
    .bind(req.now)
    .fetch_one(&mut **tx)
    .await?;

    row_to_quota_policy(row)
}

/// Lists all quota policies configured for `tenant_id`.
#[cfg(feature = "postgres")]
pub async fn list_quota_policies(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
) -> Result<Vec<QuotaPolicy>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT policy_id, tenant_id, scope_type, space_id, subject_id, period_type, timezone,
               hard_limit_micro_credits, soft_alert_ratio_bps, max_single_turn_micro_credits,
               enforcement_status, policy_version, updated_by, created_at, updated_at
          FROM billing_quota_policies
         WHERE tenant_id = $1
         ORDER BY scope_type ASC, space_id ASC, subject_id ASC, period_type ASC
        "#,
    )
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_quota_policy(row)?);
    }
    Ok(out)
}

/// Sets a policy's `enforcement_status` (`ACTIVE` / `BLOCKED` / `DISABLED`) for block/unblock flows.
#[cfg(feature = "postgres")]
pub async fn set_quota_policy_status(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    policy_id: Uuid,
    status: QuotaEnforcementStatus,
    updated_by: &str,
    now: DateTime<Utc>,
) -> Result<QuotaPolicy, LedgerError> {
    let row = sqlx::query(
        r#"
        UPDATE billing_quota_policies
           SET enforcement_status = $3,
               policy_version = policy_version + 1,
               updated_by = $4,
               updated_at = $5
         WHERE tenant_id = $1 AND policy_id = $2
        RETURNING policy_id, tenant_id, scope_type, space_id, subject_id, period_type, timezone,
                  hard_limit_micro_credits, soft_alert_ratio_bps, max_single_turn_micro_credits,
                  enforcement_status, policy_version, updated_by, created_at, updated_at
        "#,
    )
    .bind(tenant_id)
    .bind(policy_id)
    .bind(status.as_str())
    .bind(updated_by)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;

    match row {
        Some(r) => row_to_quota_policy(r),
        None => Err(LedgerError::QuotaPolicyNotFound { policy_id }),
    }
}

/// Resolves all effective (`ACTIVE` or `BLOCKED`) quota policies applicable to `ctx` at `at_utc`.
///
/// Implements per-`period_type` `DEFAULT_MEMBER` fallback so that an explicit `USER` daily
/// policy stacks cleanly with a `DEFAULT_MEMBER` monthly policy (`T06`, `T07`).
#[cfg(feature = "postgres")]
pub async fn resolve_effective_quota_targets(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &QuotaSubjectContext<'_>,
    at_utc: DateTime<Utc>,
) -> Result<Vec<EffectiveQuotaTarget>, LedgerError> {
    let all_policies = list_quota_policies(tx, ctx.tenant_id).await?;
    let active_policies: Vec<QuotaPolicy> = all_policies
        .into_iter()
        .filter(|p| p.enforcement_status != QuotaEnforcementStatus::Disabled)
        .collect();

    let mut targets = Vec::new();

    // 1. SPACE policies
    if !ctx.space_id.is_empty() {
        for p in active_policies
            .iter()
            .filter(|p| p.scope_type == QuotaScopeType::Space && p.space_id == ctx.space_id)
        {
            let window = compute_quota_window(p.period_type, &p.timezone, at_utc)?;
            targets.push(EffectiveQuotaTarget {
                policy: p.clone(),
                subject_scope_type: QuotaSubjectScopeType::Space,
                space_id: ctx.space_id.to_string(),
                subject_id: String::new(),
                window,
            });
        }
    }

    // 2. USER policies with per-period_type DEFAULT_MEMBER fallback
    if !ctx.user_id.is_empty() {
        for period in QuotaPeriodType::ALL {
            let explicit_user = active_policies.iter().find(|p| {
                p.scope_type == QuotaScopeType::User
                    && p.subject_id == ctx.user_id
                    && p.period_type == period
            });

            let chosen = explicit_user.or_else(|| {
                active_policies.iter().find(|p| {
                    p.scope_type == QuotaScopeType::DefaultMember && p.period_type == period
                })
            });

            if let Some(p) = chosen {
                let window = compute_quota_window(p.period_type, &p.timezone, at_utc)?;
                targets.push(EffectiveQuotaTarget {
                    policy: p.clone(),
                    subject_scope_type: QuotaSubjectScopeType::User,
                    space_id: String::new(),
                    // ALWAYS the actual user_id — NEVER DEFAULT_MEMBER!
                    subject_id: ctx.user_id.to_string(),
                    window,
                });
            }
        }
    }

    // 3. SPACE_USER policies
    if !ctx.space_id.is_empty() && !ctx.user_id.is_empty() {
        for p in active_policies.iter().filter(|p| {
            p.scope_type == QuotaScopeType::SpaceUser
                && p.space_id == ctx.space_id
                && p.subject_id == ctx.user_id
        }) {
            let window = compute_quota_window(p.period_type, &p.timezone, at_utc)?;
            targets.push(EffectiveQuotaTarget {
                policy: p.clone(),
                subject_scope_type: QuotaSubjectScopeType::SpaceUser,
                space_id: ctx.space_id.to_string(),
                subject_id: ctx.user_id.to_string(),
                window,
            });
        }
    }

    // 4. APP policies
    if !ctx.app_id.is_empty() {
        for p in active_policies
            .iter()
            .filter(|p| p.scope_type == QuotaScopeType::App && p.subject_id == ctx.app_id)
        {
            let window = compute_quota_window(p.period_type, &p.timezone, at_utc)?;
            targets.push(EffectiveQuotaTarget {
                policy: p.clone(),
                subject_scope_type: QuotaSubjectScopeType::App,
                space_id: String::new(),
                subject_id: ctx.app_id.to_string(),
                window,
            });
        }
    }

    // Sort deterministically by canonical window PK to enforce Lock Order Step 7.
    targets.sort_by(|a, b| {
        (
            a.subject_scope_type,
            &a.space_id,
            &a.subject_id,
            a.policy.period_type,
            a.window.window_start_utc,
        )
            .cmp(&(
                b.subject_scope_type,
                &b.space_id,
                &b.subject_id,
                b.policy.period_type,
                b.window.window_start_utc,
            ))
    });

    Ok(targets)
}

/// Validated quota reservation plan computed after locking all matching subject windows
/// and verifying every limit BEFORE mutating any quota window or reservation table.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
pub(crate) struct PlannedQuotaItem {
    pub tenant_id: String,
    pub target: EffectiveQuotaTarget,
    pub new_reserved_micro_credits: MicroCredits,
}

#[cfg(feature = "postgres")]
#[derive(Debug, Clone, Default)]
pub(crate) struct PlannedQuotaReservations {
    pub items: Vec<PlannedQuotaItem>,
    pub soft_alerts: Vec<QuotaSoftAlert>,
}

/// Validates ALL effective quota policies (BLOCKED, single-turn cap, and every period hard limit)
/// and locks all matching subject usage windows in canonical order WITHOUT mutating balances.
///
/// When `existing_reservation_id` is provided (e.g. during [`crate::reservation::extend_reservation`]),
/// any policy matching an already-attached `(subject_scope_type, space_id, subject_id, period_type)`
/// is anchored to that reservation's original `window_start_utc` (while newly added policies compute
/// their window from `window_anchor_at`, i.e. `reservation.created_at`). This prevents period or
/// timezone boundary crossings during an active Turn from splitting allocations across two windows.
#[cfg(feature = "postgres")]
pub(crate) async fn plan_quota_reservations(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &QuotaSubjectContext<'_>,
    amount: MicroCredits,
    total_turn_reserved: MicroCredits,
    window_anchor_at: DateTime<Utc>,
    existing_reservation_id: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<PlannedQuotaReservations, LedgerError> {
    let existing_windows: BTreeMap<
        (QuotaSubjectScopeType, String, String, QuotaPeriodType),
        DateTime<Utc>,
    > = if let Some(res_id) = existing_reservation_id {
        let existing_allocs = lock_reservation_quota_allocations(tx, res_id).await?;
        let mut map = BTreeMap::new();
        for alloc in existing_allocs {
            map.entry((
                alloc.subject_scope_type,
                alloc.space_id,
                alloc.subject_id,
                alloc.period_type,
            ))
            .or_insert(alloc.window_start_utc);
        }
        map
    } else {
        BTreeMap::new()
    };

    let targets = resolve_effective_quota_targets(tx, ctx, window_anchor_at).await?;
    if targets.is_empty() {
        return Ok(PlannedQuotaReservations::default());
    }

    let mut anchored_targets: Vec<(EffectiveQuotaTarget, bool)> = targets
        .into_iter()
        .map(|mut t| {
            let key = (
                t.subject_scope_type,
                t.space_id.clone(),
                t.subject_id.clone(),
                t.policy.period_type,
            );
            if let Some(&orig_window_start) = existing_windows.get(&key) {
                t.window.window_start_utc = orig_window_start;
                (t, true)
            } else {
                (t, false)
            }
        })
        .collect();

    // Preserve deterministic canonical Step 7 lock order after re-anchoring `window_start_utc`.
    anchored_targets.sort_by(|(a, _), (b, _)| {
        (
            a.subject_scope_type,
            &a.space_id,
            &a.subject_id,
            a.policy.period_type,
            a.window.window_start_utc,
        )
            .cmp(&(
                b.subject_scope_type,
                &b.space_id,
                &b.subject_id,
                b.policy.period_type,
                b.window.window_start_utc,
            ))
    });

    for (t, _) in &anchored_targets {
        if t.policy.enforcement_status == QuotaEnforcementStatus::Blocked {
            return Err(LedgerError::MemberBlocked {
                scope_type: t.policy.scope_type.as_str().to_string(),
                subject_id: if t.subject_id.is_empty() {
                    t.space_id.clone()
                } else {
                    t.subject_id.clone()
                },
            });
        }
        if let Some(max_turn) = t.policy.max_single_turn_micro_credits
            && total_turn_reserved.as_i64() > max_turn.as_i64()
        {
            return Err(LedgerError::SingleTurnLimitExceeded {
                limit: max_turn,
                requested: total_turn_reserved,
            });
        }
    }

    let mut items = Vec::with_capacity(anchored_targets.len());
    let mut soft_alerts = Vec::new();

    for (mut t, is_anchored) in anchored_targets {
        let win = if is_anchored {
            let w = lock_usage_window_by_pk(
                tx,
                ctx.tenant_id,
                t.subject_scope_type,
                &t.space_id,
                &t.subject_id,
                t.policy.period_type,
                t.window.window_start_utc,
            )
            .await?;
            t.window = ComputedQuotaWindow {
                window_start_utc: w.window_start_utc,
                window_end_utc: w.window_end_utc,
                timezone_snapshot: w.timezone_snapshot.clone(),
            };
            w
        } else {
            upsert_and_lock_usage_window(
                tx,
                ctx.tenant_id,
                t.subject_scope_type,
                &t.space_id,
                &t.subject_id,
                t.policy.period_type,
                &t.window,
                now,
            )
            .await?
        };

        let current_total = win
            .used_micro_credits
            .checked_add(win.reserved_micro_credits)?;
        let projected_total = current_total.checked_add(amount)?;

        if projected_total.as_i64() > t.policy.hard_limit_micro_credits.as_i64() {
            let remaining = MicroCredits::new(
                (t.policy.hard_limit_micro_credits.as_i64() - current_total.as_i64()).max(0),
            );
            return Err(quota_exceeded_error(&t, remaining, amount));
        }

        let new_reserved = win.reserved_micro_credits.checked_add(amount)?;

        if t.policy.hard_limit_micro_credits.as_i64() > 0 {
            let lhs = i128::from(projected_total.as_i64()) * 10_000_i128;
            let rhs = i128::from(t.policy.hard_limit_micro_credits.as_i64())
                * i128::from(t.policy.soft_alert_ratio_bps);
            if lhs >= rhs {
                soft_alerts.push(QuotaSoftAlert {
                    policy_id: t.policy.policy_id,
                    subject_scope_type: t.subject_scope_type,
                    space_id: t.space_id.clone(),
                    subject_id: t.subject_id.clone(),
                    period_type: t.policy.period_type,
                    hard_limit_micro_credits: t.policy.hard_limit_micro_credits,
                    projected_total_micro_credits: projected_total,
                    soft_alert_ratio_bps: t.policy.soft_alert_ratio_bps,
                });
            }
        }

        items.push(PlannedQuotaItem {
            tenant_id: ctx.tenant_id.to_string(),
            target: t,
            new_reserved_micro_credits: new_reserved,
        });
    }

    Ok(PlannedQuotaReservations { items, soft_alerts })
}

/// Applies a validated [`PlannedQuotaReservations`] plan after the reservation header exists.
#[cfg(feature = "postgres")]
pub(crate) async fn apply_quota_reservations(
    tx: &mut Transaction<'_, Postgres>,
    reservation_id: Uuid,
    planned: PlannedQuotaReservations,
    amount: MicroCredits,
    now: DateTime<Utc>,
) -> Result<(Vec<ReservationQuotaAllocation>, Vec<QuotaSoftAlert>), LedgerError> {
    let mut allocations = Vec::with_capacity(planned.items.len());
    for item in planned.items {
        let t = item.target;
        sqlx::query(
            r#"
            UPDATE billing_quota_usage_windows
               SET reserved_micro_credits = $7,
                   updated_at = $8
             WHERE tenant_id = $1
               AND subject_scope_type = $2
               AND space_id = $3
               AND subject_id = $4
               AND period_type = $5
               AND window_start_utc = $6
            "#,
        )
        .bind(&item.tenant_id)
        .bind(t.subject_scope_type.as_str())
        .bind(&t.space_id)
        .bind(&t.subject_id)
        .bind(t.policy.period_type.as_str())
        .bind(t.window.window_start_utc)
        .bind(item.new_reserved_micro_credits.as_i64())
        .bind(now)
        .execute(&mut **tx)
        .await?;

        let alloc_row = sqlx::query(
            r#"
            INSERT INTO billing_reservation_quota_allocations (
                reservation_id, tenant_id, subject_scope_type, space_id, subject_id,
                period_type, window_start_utc, allocated_micro_credits,
                settled_micro_credits, released_micro_credits
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, 0)
            ON CONFLICT (reservation_id, subject_scope_type, space_id, subject_id, period_type, window_start_utc)
            DO UPDATE SET
                allocated_micro_credits = billing_reservation_quota_allocations.allocated_micro_credits + EXCLUDED.allocated_micro_credits
            RETURNING reservation_id, tenant_id, subject_scope_type, space_id, subject_id,
                      period_type, window_start_utc, allocated_micro_credits,
                      settled_micro_credits, released_micro_credits
            "#,
        )
        .bind(reservation_id)
        .bind(&item.tenant_id)
        .bind(t.subject_scope_type.as_str())
        .bind(&t.space_id)
        .bind(&t.subject_id)
        .bind(t.policy.period_type.as_str())
        .bind(t.window.window_start_utc)
        .bind(amount.as_i64())
        .fetch_one(&mut **tx)
        .await?;

        allocations.push(row_to_reservation_quota_allocation(alloc_row)?);
    }

    Ok((allocations, planned.soft_alerts))
}

/// Checks all effective quota policies, locks subject usage windows in canonical order,
/// reserves `amount` micro-credits on each window, and inserts `billing_reservation_quota_allocations`.
#[cfg(feature = "postgres")]
pub async fn reserve_quotas_for_reservation(
    tx: &mut Transaction<'_, Postgres>,
    reservation_id: Uuid,
    ctx: &QuotaSubjectContext<'_>,
    amount: MicroCredits,
    total_turn_reserved: MicroCredits,
    now: DateTime<Utc>,
) -> Result<(Vec<ReservationQuotaAllocation>, Vec<QuotaSoftAlert>), LedgerError> {
    let planned = plan_quota_reservations(
        tx,
        ctx,
        amount,
        total_turn_reserved,
        now,
        Some(reservation_id),
        now,
    )
    .await?;
    apply_quota_reservations(tx, reservation_id, planned, amount, now).await
}

/// Settles quota allocations attached to `reservation_id`:
/// - Groups allocations by `(subject_scope_type, space_id, subject_id, period_type)` so that
///   even if multiple windows ever existed for one policy subject, `from_reservation` is drained
///   FIFO across windows and any `overrun` is attributed once (never double-counted).
/// - Moves `from_reservation` from `reserved_micro_credits` to `used_micro_credits` on each
///   attached original window (`T08` preserves original `window_start_utc`!).
/// - Adds any `overrun` directly to `used_micro_credits` on the earliest original window.
#[cfg(feature = "postgres")]
pub async fn settle_reservation_quotas(
    tx: &mut Transaction<'_, Postgres>,
    reservation_id: Uuid,
    from_reservation: MicroCredits,
    overrun: MicroCredits,
    now: DateTime<Utc>,
) -> Result<(), LedgerError> {
    if from_reservation.as_i64() < 0 || overrun.as_i64() < 0 {
        return Err(LedgerError::InvalidInput(
            "from_reservation and overrun must be non-negative".to_string(),
        ));
    }

    let allocs = lock_reservation_quota_allocations(tx, reservation_id).await?;
    let mut grouped: BTreeMap<
        (QuotaSubjectScopeType, String, String, QuotaPeriodType),
        Vec<ReservationQuotaAllocation>,
    > = BTreeMap::new();
    for alloc in allocs {
        grouped
            .entry((
                alloc.subject_scope_type,
                alloc.space_id.clone(),
                alloc.subject_id.clone(),
                alloc.period_type,
            ))
            .or_default()
            .push(alloc);
    }

    for group_allocs in grouped.into_values() {
        let mut remaining_from_res = from_reservation.as_i64();
        let mut row_takes: Vec<(ReservationQuotaAllocation, i64, i64)> =
            Vec::with_capacity(group_allocs.len());

        for alloc in group_allocs {
            let rem_alloc = (alloc.allocated_micro_credits.as_i64()
                - alloc.settled_micro_credits.as_i64()
                - alloc.released_micro_credits.as_i64())
            .max(0);
            let take_reserved = remaining_from_res.min(rem_alloc);
            remaining_from_res -= take_reserved;
            row_takes.push((alloc, take_reserved, take_reserved));
        }

        let extra_used = remaining_from_res + overrun.as_i64();
        if extra_used > 0
            && let Some((_, _, used_inc)) = row_takes.first_mut()
        {
            *used_inc += extra_used;
        }

        for (alloc, take_reserved, total_used_inc) in row_takes {
            if take_reserved == 0 && total_used_inc == 0 {
                continue;
            }

            let win = lock_usage_window_by_pk(
                tx,
                &alloc.tenant_id,
                alloc.subject_scope_type,
                &alloc.space_id,
                &alloc.subject_id,
                alloc.period_type,
                alloc.window_start_utc,
            )
            .await?;

            if take_reserved > 0 {
                sqlx::query(
                    r#"
                    UPDATE billing_reservation_quota_allocations
                       SET settled_micro_credits = settled_micro_credits + $7
                     WHERE reservation_id = $1
                       AND subject_scope_type = $2
                       AND space_id = $3
                       AND subject_id = $4
                       AND period_type = $5
                       AND window_start_utc = $6
                    "#,
                )
                .bind(reservation_id)
                .bind(alloc.subject_scope_type.as_str())
                .bind(&alloc.space_id)
                .bind(&alloc.subject_id)
                .bind(alloc.period_type.as_str())
                .bind(alloc.window_start_utc)
                .bind(take_reserved)
                .execute(&mut **tx)
                .await?;
            }

            let new_reserved = (win.reserved_micro_credits.as_i64() - take_reserved).max(0);
            let new_used = win.used_micro_credits.as_i64() + total_used_inc;

            sqlx::query(
                r#"
                UPDATE billing_quota_usage_windows
                   SET used_micro_credits = $7,
                       reserved_micro_credits = $8,
                       updated_at = $9
                 WHERE tenant_id = $1
                   AND subject_scope_type = $2
                   AND space_id = $3
                   AND subject_id = $4
                   AND period_type = $5
                   AND window_start_utc = $6
                "#,
            )
            .bind(&alloc.tenant_id)
            .bind(alloc.subject_scope_type.as_str())
            .bind(&alloc.space_id)
            .bind(&alloc.subject_id)
            .bind(alloc.period_type.as_str())
            .bind(alloc.window_start_utc)
            .bind(new_used)
            .bind(new_reserved)
            .bind(now)
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(())
}

/// Releases all remaining unconsumed `reserved_micro_credits` from the quota windows
/// attached to `reservation_id`.
#[cfg(feature = "postgres")]
pub async fn release_reservation_quotas(
    tx: &mut Transaction<'_, Postgres>,
    reservation_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), LedgerError> {
    let allocs = lock_reservation_quota_allocations(tx, reservation_id).await?;
    for alloc in allocs {
        let rem_alloc = alloc.allocated_micro_credits.as_i64()
            - alloc.settled_micro_credits.as_i64()
            - alloc.released_micro_credits.as_i64();
        if rem_alloc <= 0 {
            continue;
        }

        let win = lock_usage_window_by_pk(
            tx,
            &alloc.tenant_id,
            alloc.subject_scope_type,
            &alloc.space_id,
            &alloc.subject_id,
            alloc.period_type,
            alloc.window_start_utc,
        )
        .await?;

        sqlx::query(
            r#"
            UPDATE billing_reservation_quota_allocations
               SET released_micro_credits = released_micro_credits + $7
             WHERE reservation_id = $1
               AND subject_scope_type = $2
               AND space_id = $3
               AND subject_id = $4
               AND period_type = $5
               AND window_start_utc = $6
            "#,
        )
        .bind(reservation_id)
        .bind(alloc.subject_scope_type.as_str())
        .bind(&alloc.space_id)
        .bind(&alloc.subject_id)
        .bind(alloc.period_type.as_str())
        .bind(alloc.window_start_utc)
        .bind(rem_alloc)
        .execute(&mut **tx)
        .await?;

        let new_reserved = (win.reserved_micro_credits.as_i64() - rem_alloc).max(0);
        sqlx::query(
            r#"
            UPDATE billing_quota_usage_windows
               SET reserved_micro_credits = $7,
                   updated_at = $8
             WHERE tenant_id = $1
               AND subject_scope_type = $2
               AND space_id = $3
               AND subject_id = $4
               AND period_type = $5
               AND window_start_utc = $6
            "#,
        )
        .bind(&alloc.tenant_id)
        .bind(alloc.subject_scope_type.as_str())
        .bind(&alloc.space_id)
        .bind(&alloc.subject_id)
        .bind(alloc.period_type.as_str())
        .bind(alloc.window_start_utc)
        .bind(new_reserved)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Records `used_micro_credits` directly for an unreserved usage fact, attributing to an
/// existing window covering `occurred_at` if present (preserving original timezone windows)
/// or creating one from the effective policy's timezone.
#[cfg(feature = "postgres")]
pub async fn record_unreserved_quota_usage(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &QuotaSubjectContext<'_>,
    amount: MicroCredits,
    occurred_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(), LedgerError> {
    if amount.as_i64() <= 0 {
        return Ok(());
    }
    let targets = resolve_effective_quota_targets(tx, ctx, occurred_at).await?;
    for t in targets {
        // Prefer an existing window covering `occurred_at` in case policy timezone changed after
        // the window opened (`T08`).
        let existing_row = sqlx::query(
            r#"
            SELECT tenant_id, subject_scope_type, space_id, subject_id, period_type,
                   window_start_utc, window_end_utc, timezone_snapshot,
                   used_micro_credits, reserved_micro_credits, updated_at
              FROM billing_quota_usage_windows
             WHERE tenant_id = $1
               AND subject_scope_type = $2
               AND space_id = $3
               AND subject_id = $4
               AND period_type = $5
               AND window_start_utc <= $6
               AND (window_end_utc IS NULL OR window_end_utc > $6)
             ORDER BY window_start_utc ASC
             LIMIT 1
               FOR UPDATE
            "#,
        )
        .bind(ctx.tenant_id)
        .bind(t.subject_scope_type.as_str())
        .bind(&t.space_id)
        .bind(&t.subject_id)
        .bind(t.policy.period_type.as_str())
        .bind(occurred_at)
        .fetch_optional(&mut **tx)
        .await?;

        let win = match existing_row {
            Some(r) => row_to_usage_window(r)?,
            None => {
                upsert_and_lock_usage_window(
                    tx,
                    ctx.tenant_id,
                    t.subject_scope_type,
                    &t.space_id,
                    &t.subject_id,
                    t.policy.period_type,
                    &t.window,
                    now,
                )
                .await?
            }
        };

        let new_used = win.used_micro_credits.checked_add(amount)?;
        sqlx::query(
            r#"
            UPDATE billing_quota_usage_windows
               SET used_micro_credits = $7,
                   updated_at = $8
             WHERE tenant_id = $1
               AND subject_scope_type = $2
               AND space_id = $3
               AND subject_id = $4
               AND period_type = $5
               AND window_start_utc = $6
            "#,
        )
        .bind(&win.tenant_id)
        .bind(win.subject_scope_type.as_str())
        .bind(&win.space_id)
        .bind(&win.subject_id)
        .bind(win.period_type.as_str())
        .bind(win.window_start_utc)
        .bind(new_used.as_i64())
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Lists usage windows for a tenant (optionally filtered by scope and subject).
#[cfg(feature = "postgres")]
pub async fn list_quota_usage_windows(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    subject_scope_type: Option<QuotaSubjectScopeType>,
    subject_id: Option<&str>,
) -> Result<Vec<QuotaUsageWindow>, LedgerError> {
    let scope_str = subject_scope_type.map(|s| s.as_str().to_string());
    let rows = sqlx::query(
        r#"
        SELECT tenant_id, subject_scope_type, space_id, subject_id, period_type,
               window_start_utc, window_end_utc, timezone_snapshot,
               used_micro_credits, reserved_micro_credits, updated_at
          FROM billing_quota_usage_windows
         WHERE tenant_id = $1
           AND ($2::TEXT IS NULL OR subject_scope_type = $2)
           AND ($3::TEXT IS NULL OR subject_id = $3)
         ORDER BY subject_scope_type ASC, space_id ASC, subject_id ASC, period_type ASC, window_start_utc ASC
        "#,
    )
    .bind(tenant_id)
    .bind(scope_str)
    .bind(subject_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_usage_window(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
#[allow(clippy::too_many_arguments)]
async fn upsert_and_lock_usage_window(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    subject_scope_type: QuotaSubjectScopeType,
    space_id: &str,
    subject_id: &str,
    period_type: QuotaPeriodType,
    window: &ComputedQuotaWindow,
    now: DateTime<Utc>,
) -> Result<QuotaUsageWindow, LedgerError> {
    sqlx::query(
        r#"
        INSERT INTO billing_quota_usage_windows (
            tenant_id, subject_scope_type, space_id, subject_id, period_type,
            window_start_utc, window_end_utc, timezone_snapshot,
            used_micro_credits, reserved_micro_credits, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, 0, $9)
        ON CONFLICT (tenant_id, subject_scope_type, space_id, subject_id, period_type, window_start_utc)
        DO NOTHING
        "#,
    )
    .bind(tenant_id)
    .bind(subject_scope_type.as_str())
    .bind(space_id)
    .bind(subject_id)
    .bind(period_type.as_str())
    .bind(window.window_start_utc)
    .bind(window.window_end_utc)
    .bind(&window.timezone_snapshot)
    .bind(now)
    .execute(&mut **tx)
    .await?;

    lock_usage_window_by_pk(
        tx,
        tenant_id,
        subject_scope_type,
        space_id,
        subject_id,
        period_type,
        window.window_start_utc,
    )
    .await
}

#[cfg(feature = "postgres")]
async fn lock_usage_window_by_pk(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    subject_scope_type: QuotaSubjectScopeType,
    space_id: &str,
    subject_id: &str,
    period_type: QuotaPeriodType,
    window_start_utc: DateTime<Utc>,
) -> Result<QuotaUsageWindow, LedgerError> {
    let row = sqlx::query(
        r#"
        SELECT tenant_id, subject_scope_type, space_id, subject_id, period_type,
               window_start_utc, window_end_utc, timezone_snapshot,
               used_micro_credits, reserved_micro_credits, updated_at
          FROM billing_quota_usage_windows
         WHERE tenant_id = $1
           AND subject_scope_type = $2
           AND space_id = $3
           AND subject_id = $4
           AND period_type = $5
           AND window_start_utc = $6
           FOR UPDATE
        "#,
    )
    .bind(tenant_id)
    .bind(subject_scope_type.as_str())
    .bind(space_id)
    .bind(subject_id)
    .bind(period_type.as_str())
    .bind(window_start_utc)
    .fetch_one(&mut **tx)
    .await?;

    row_to_usage_window(row)
}

#[cfg(feature = "postgres")]
pub(crate) async fn lock_reservation_quota_allocations(
    tx: &mut Transaction<'_, Postgres>,
    reservation_id: Uuid,
) -> Result<Vec<ReservationQuotaAllocation>, LedgerError> {
    let rows = sqlx::query(
        r#"
        SELECT reservation_id, tenant_id, subject_scope_type, space_id, subject_id,
               period_type, window_start_utc, allocated_micro_credits,
               settled_micro_credits, released_micro_credits
          FROM billing_reservation_quota_allocations
         WHERE reservation_id = $1
         ORDER BY tenant_id ASC, subject_scope_type ASC, space_id ASC, subject_id ASC,
                  period_type ASC, window_start_utc ASC
           FOR UPDATE
        "#,
    )
    .bind(reservation_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row_to_reservation_quota_allocation(row)?);
    }
    Ok(out)
}

#[cfg(feature = "postgres")]
fn quota_exceeded_error(
    target: &EffectiveQuotaTarget,
    remaining: MicroCredits,
    requested: MicroCredits,
) -> LedgerError {
    match target.subject_scope_type {
        QuotaSubjectScopeType::Space => LedgerError::SpaceQuotaExceeded {
            space_id: target.space_id.clone(),
            period_type: target.policy.period_type.as_str().to_string(),
            remaining,
            requested,
        },
        QuotaSubjectScopeType::User | QuotaSubjectScopeType::SpaceUser => {
            LedgerError::UserQuotaExceeded {
                user_id: target.subject_id.clone(),
                period_type: target.policy.period_type.as_str().to_string(),
                remaining,
                requested,
            }
        }
        QuotaSubjectScopeType::App => LedgerError::AppQuotaExceeded {
            app_id: target.subject_id.clone(),
            period_type: target.policy.period_type.as_str().to_string(),
            remaining,
            requested,
        },
    }
}

#[cfg(feature = "postgres")]
fn row_to_quota_policy(row: sqlx::postgres::PgRow) -> Result<QuotaPolicy, LedgerError> {
    let scope_str: String = row.try_get("scope_type")?;
    let period_str: String = row.try_get("period_type")?;
    let status_str: String = row.try_get("enforcement_status")?;
    let max_turn: Option<i64> = row.try_get("max_single_turn_micro_credits")?;
    Ok(QuotaPolicy {
        policy_id: row.try_get("policy_id")?,
        tenant_id: row.try_get("tenant_id")?,
        scope_type: scope_str.parse()?,
        space_id: row.try_get("space_id")?,
        subject_id: row.try_get("subject_id")?,
        period_type: period_str.parse()?,
        timezone: row.try_get("timezone")?,
        hard_limit_micro_credits: MicroCredits::new(row.try_get("hard_limit_micro_credits")?),
        soft_alert_ratio_bps: row.try_get("soft_alert_ratio_bps")?,
        max_single_turn_micro_credits: max_turn.map(MicroCredits::new),
        enforcement_status: status_str.parse()?,
        policy_version: row.try_get("policy_version")?,
        updated_by: row.try_get("updated_by")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

#[cfg(feature = "postgres")]
fn row_to_usage_window(row: sqlx::postgres::PgRow) -> Result<QuotaUsageWindow, LedgerError> {
    let scope_str: String = row.try_get("subject_scope_type")?;
    let period_str: String = row.try_get("period_type")?;
    Ok(QuotaUsageWindow {
        tenant_id: row.try_get("tenant_id")?,
        subject_scope_type: scope_str.parse()?,
        space_id: row.try_get("space_id")?,
        subject_id: row.try_get("subject_id")?,
        period_type: period_str.parse()?,
        window_start_utc: row.try_get("window_start_utc")?,
        window_end_utc: row.try_get("window_end_utc")?,
        timezone_snapshot: row.try_get("timezone_snapshot")?,
        used_micro_credits: MicroCredits::new(row.try_get("used_micro_credits")?),
        reserved_micro_credits: MicroCredits::new(row.try_get("reserved_micro_credits")?),
        updated_at: row.try_get("updated_at")?,
    })
}

#[cfg(feature = "postgres")]
fn row_to_reservation_quota_allocation(
    row: sqlx::postgres::PgRow,
) -> Result<ReservationQuotaAllocation, LedgerError> {
    let scope_str: String = row.try_get("subject_scope_type")?;
    let period_str: String = row.try_get("period_type")?;
    Ok(ReservationQuotaAllocation {
        reservation_id: row.try_get("reservation_id")?,
        tenant_id: row.try_get("tenant_id")?,
        subject_scope_type: scope_str.parse()?,
        space_id: row.try_get("space_id")?,
        subject_id: row.try_get("subject_id")?,
        period_type: period_str.parse()?,
        window_start_utc: row.try_get("window_start_utc")?,
        allocated_micro_credits: MicroCredits::new(row.try_get("allocated_micro_credits")?),
        settled_micro_credits: MicroCredits::new(row.try_get("settled_micro_credits")?),
        released_micro_credits: MicroCredits::new(row.try_get("released_micro_credits")?),
    })
}
