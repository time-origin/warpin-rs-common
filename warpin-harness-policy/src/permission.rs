use serde::{Deserialize, Serialize};
use warpin_harness_core::{ExecutionScope, LocalPermissionMode};

/// Risk class of a local operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRisk {
    ReadOnly,
    WorkspaceWrite,
    OutOfWorkspace,
    Destructive,
    SelfUpgrade,
}

/// Deterministic decision returned by `LocalPermissionEvaluator`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    RequireConfirmation { reason: String },
    Deny { code: String, reason: String },
}

/// Input to permission evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRequest {
    pub scope: ExecutionScope,
    pub mode: LocalPermissionMode,
    pub risk: ActionRisk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

impl PermissionRequest {
    pub fn new(scope: ExecutionScope, mode: LocalPermissionMode, risk: ActionRisk) -> Self {
        Self {
            scope,
            mode,
            risk,
            target: None,
        }
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }
}

/// Deterministic evaluator enforcing Sandbox-always-allow and the 15-cell Host truth table.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalPermissionEvaluator;

impl LocalPermissionEvaluator {
    pub const fn new() -> Self {
        Self
    }

    pub fn evaluate(&self, req: &PermissionRequest) -> PolicyDecision {
        // Invariant A: Sandbox scope ALWAYS allows without confirmation.
        if matches!(req.scope, ExecutionScope::Sandbox) {
            return PolicyDecision::Allow;
        }

        // Invariant B: Host scope full 15-cell truth table (3 modes x 5 risk classes).
        match (req.mode, req.risk) {
            // RequestReview: only ReadOnly auto-allows; all mutating/sensitive actions require confirmation.
            (LocalPermissionMode::RequestReview, ActionRisk::ReadOnly) => PolicyDecision::Allow,
            (LocalPermissionMode::RequestReview, risk) => PolicyDecision::RequireConfirmation {
                reason: confirm_reason(req.mode, risk, req.target.as_deref()),
            },

            // Auto: ReadOnly and WorkspaceWrite auto-allow; OutOfWorkspace / Destructive / SelfUpgrade require confirmation.
            (LocalPermissionMode::Auto, ActionRisk::ReadOnly | ActionRisk::WorkspaceWrite) => {
                PolicyDecision::Allow
            }
            (
                LocalPermissionMode::Auto,
                risk @ (ActionRisk::OutOfWorkspace
                | ActionRisk::Destructive
                | ActionRisk::SelfUpgrade),
            ) => PolicyDecision::RequireConfirmation {
                reason: confirm_reason(req.mode, risk, req.target.as_deref()),
            },

            // Turbo: all host actions execute without interactive confirmation.
            (LocalPermissionMode::Turbo, _) => PolicyDecision::Allow,
        }
    }
}

fn confirm_reason(mode: LocalPermissionMode, risk: ActionRisk, target: Option<&str>) -> String {
    let risk_label = match risk {
        ActionRisk::ReadOnly => "read-only host action",
        ActionRisk::WorkspaceWrite => "host workspace write",
        ActionRisk::OutOfWorkspace => "out-of-workspace host access",
        ActionRisk::Destructive => "destructive host operation",
        ActionRisk::SelfUpgrade => "host application self-upgrade",
    };
    let mode_label = match mode {
        LocalPermissionMode::RequestReview => "request_review",
        LocalPermissionMode::Auto => "auto",
        LocalPermissionMode::Turbo => "turbo",
    };
    match target {
        Some(t) if !t.trim().is_empty() => {
            format!("mode '{mode_label}' requires user confirmation for {risk_label} on '{t}'")
        }
        _ => format!("mode '{mode_label}' requires user confirmation for {risk_label}"),
    }
}
