//! Deterministic permission evaluation, URL exfiltration guard, and physical budget fuses.

mod budget;
mod exfiltration;
mod permission;

pub use budget::{BudgetGuard, BudgetLimits, BudgetTripReason};
pub use exfiltration::{
    EXFILTRATION_GUARD_BLOCKED_CODE, ExfiltrationAllowReason, ExfiltrationConfig,
    ExfiltrationDecision, ExfiltrationGuard, PolicyError,
};
pub use permission::{ActionRisk, LocalPermissionEvaluator, PermissionRequest, PolicyDecision};
