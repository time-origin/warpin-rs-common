use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::SelfUpdateError;

/// Schema identifier for persisted self-update plans (`plan.json`).
pub const SELF_UPDATE_PLAN_SCHEMA: &str = "warpin-self-update-plan/v1";

/// Schema identifier for cross-restart handoff envelopes (`handoff.json`).
pub const HANDOFF_SCHEMA: &str = "warpin-handoff/v1";

/// Schema identifier for candidate boot acknowledgement records (`boot_ack.json`).
pub const BOOT_ACK_SCHEMA: &str = "warpin-boot-ack/v1";

/// Default watchdog timeout waiting for `boot_ack.json`, in seconds.
pub const DEFAULT_BOOT_ACK_TIMEOUT_SECS: u64 = 20;

/// Minimum allowed watchdog timeout, in seconds.
pub const MIN_BOOT_ACK_TIMEOUT_SECS: u64 = 5;

/// Maximum allowed watchdog timeout, in seconds.
pub const MAX_BOOT_ACK_TIMEOUT_SECS: u64 = 60;

/// Default maximum wait for running `host_pid` to exit before aborting swap, in seconds.
pub const DEFAULT_HOST_EXIT_TIMEOUT_SECS: u64 = 10;

/// Maximum number of bytes preserved in `crash_log_tail` (8 KiB, UTF-8 safe).
pub const MAX_CRASH_LOG_TAIL_BYTES: usize = 8 * 1024;

/// Watchdog polling cadence in milliseconds.
pub const WATCHDOG_POLL_INTERVAL_MS: u64 = 100;

/// Maximum number of retained entries in `history.json`.
pub const MAX_HISTORY_ENTRIES: usize = 50;

/// Clamp requested boot-ack timeout into `MIN_BOOT_ACK_TIMEOUT_SECS..=MAX_BOOT_ACK_TIMEOUT_SECS`.
pub fn clamp_boot_ack_timeout_secs(secs: Option<u64>) -> u64 {
    secs.unwrap_or(DEFAULT_BOOT_ACK_TIMEOUT_SECS)
        .clamp(MIN_BOOT_ACK_TIMEOUT_SECS, MAX_BOOT_ACK_TIMEOUT_SECS)
}

fn default_verify_codesign() -> bool {
    true
}

/// Validate a transaction identifier (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`).
pub fn validate_transaction_id(tx_id: &str) -> Result<(), SelfUpdateError> {
    let bytes = tx_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(SelfUpdateError::InvalidTransactionId(tx_id.to_string()));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(SelfUpdateError::InvalidTransactionId(tx_id.to_string()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(SelfUpdateError::InvalidTransactionId(tx_id.to_string()));
    }
    Ok(())
}

/// Validate an application bundle display/stem name (safe single directory stem).
pub fn validate_app_name(app_name: &str) -> Result<(), SelfUpdateError> {
    let trimmed = app_name.trim();
    if trimmed.is_empty() || trimmed != app_name {
        return Err(SelfUpdateError::InvalidAppName(
            app_name.to_string(),
            "must be non-empty without leading or trailing whitespace".to_string(),
        ));
    }
    if app_name.len() > 128 {
        return Err(SelfUpdateError::InvalidAppName(
            app_name.to_string(),
            "exceeds maximum length of 128 bytes".to_string(),
        ));
    }
    if app_name == "." || app_name == ".." || app_name.contains("..") {
        return Err(SelfUpdateError::InvalidAppName(
            app_name.to_string(),
            "must not contain '..' or be '.'".to_string(),
        ));
    }
    if app_name
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(SelfUpdateError::InvalidAppName(
            app_name.to_string(),
            "must not contain path separators or control characters".to_string(),
        ));
    }
    Ok(())
}

/// Validate a 64-character lowercase hexadecimal SHA-256 digest string.
pub fn validate_sha256_hex(digest: &str) -> Result<(), SelfUpdateError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(SelfUpdateError::InvalidArgument(format!(
            "invalid SHA-256 hex digest '{digest}'"
        )));
    }
    Ok(())
}

/// Immutable transaction plan written during `prepare_update` and consumed by `apply_plan`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdatePlan {
    pub schema: String,
    pub transaction_id: String,
    pub app_name: String,
    pub target_app_path: PathBuf,
    pub staged_candidate_path: PathBuf,
    pub backup_root: PathBuf,
    pub handoff_path: PathBuf,
    pub boot_ack_path: PathBuf,
    pub boot_log_path: PathBuf,
    pub boot_ack_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pid: Option<u32>,
    /// Captured process start timestamp (microseconds since Unix epoch) for `host_pid`,
    /// used to detect PID recycling before signaling `SIGTERM`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_started_at_us: Option<u64>,
    pub previous_version: String,
    pub target_version: String,
    pub expected_candidate_sha256: String,
    pub verify_codesign: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Lifecycle state recorded in `handoff.json`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HandoffOutcome {
    LaunchingCandidate,
    Succeeded,
    RolledBack,
    Failed,
}

/// Cross-restart session continuation & diagnostics envelope (`handoff.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandoffEnvelope {
    pub schema: String,
    pub transaction_id: String,
    pub previous_version: String,
    pub target_version: String,
    pub outcome: HandoffOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_log_tail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Acknowledgement written atomically by the newly launched candidate after WebView/IPC readiness.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootAck {
    pub schema: String,
    pub transaction_id: String,
    pub pid: u32,
    pub app_version: String,
    pub started_at: DateTime<Utc>,
    pub webview_ready_at: DateTime<Utc>,
}

impl BootAck {
    /// Construct a valid [`BootAck`] stamped with [`BOOT_ACK_SCHEMA`] and `Utc::now()` as `webview_ready_at`.
    pub fn new(
        transaction_id: impl Into<String>,
        pid: u32,
        app_version: impl Into<String>,
        started_at: DateTime<Utc>,
    ) -> Self {
        Self {
            schema: BOOT_ACK_SCHEMA.to_string(),
            transaction_id: transaction_id.into(),
            pid,
            app_version: app_version.into(),
            started_at,
            webview_ready_at: Utc::now(),
        }
    }
}

/// Metadata describing the most recent `LastKnownGood` backup slot (`backups/last-known-good.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LastKnownGoodRecord {
    pub transaction_id: String,
    pub backup_app_path: PathBuf,
    pub original_target_path: PathBuf,
    pub app_version: String,
    pub executable_sha256: String,
    pub backed_up_at: DateTime<Utc>,
}

/// Input parameters for [`crate::prepare_update`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrepareUpdateRequest {
    pub candidate_app_path: PathBuf,
    pub target_app_path: PathBuf,
    pub state_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_ack_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pid: Option<u32>,
    #[serde(default = "default_verify_codesign")]
    pub verify_codesign: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Output returned by [`crate::prepare_update`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrepareUpdateOutcome {
    pub transaction_id: String,
    pub plan_path: PathBuf,
    pub staged_candidate_path: PathBuf,
    pub candidate_sha256: String,
    pub target_app_path: PathBuf,
    pub previous_version: String,
    pub target_version: String,
    pub last_known_good_ready: bool,
    pub plan: UpdatePlan,
}

/// Outcome returned by [`crate::apply_plan`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApplyUpdateOutcome {
    Succeeded {
        transaction_id: String,
        target_app_path: PathBuf,
        previous_version: String,
        target_version: String,
        candidate_pid: u32,
        boot_ack: BootAck,
        last_known_good: LastKnownGoodRecord,
        handoff_path: PathBuf,
    },
    RolledBack {
        transaction_id: String,
        target_app_path: PathBuf,
        restored_version: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failed_bundle_path: Option<PathBuf>,
        rollback_reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        crash_log_tail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relaunched_pid: Option<u32>,
        handoff_path: PathBuf,
    },
}

/// Outcome returned by [`crate::rollback_to_last_known_good`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RollbackOutcome {
    pub transaction_id: String,
    pub restored_from_path: PathBuf,
    pub target_app_path: PathBuf,
    pub restored_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_bundle_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relaunched_pid: Option<u32>,
    pub handoff_path: PathBuf,
}

/// Optional handoff metadata fields that may be attached to a prepared plan right before commit.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanContextPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Historical record appended to `<state_dir>/history.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateHistoryEntry {
    pub transaction_id: String,
    pub action: String,
    pub outcome: HandoffOutcome,
    pub previous_version: String,
    pub target_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_reason: Option<String>,
    pub recorded_at: DateTime<Utc>,
}

/// Point-in-time snapshot of updater state returned by [`crate::inspect_status`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdaterStatusSummary {
    pub state_dir: PathBuf,
    pub lock_held: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_known_good: Option<LastKnownGoodRecord>,
    pub last_known_good_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_handoff: Option<HandoffEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_plan_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_plan: Option<UpdatePlan>,
    pub history: Vec<UpdateHistoryEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_timeout_enforces_bounds() {
        assert_eq!(clamp_boot_ack_timeout_secs(None), 20);
        assert_eq!(clamp_boot_ack_timeout_secs(Some(0)), 5);
        assert_eq!(clamp_boot_ack_timeout_secs(Some(4)), 5);
        assert_eq!(clamp_boot_ack_timeout_secs(Some(5)), 5);
        assert_eq!(clamp_boot_ack_timeout_secs(Some(35)), 35);
        assert_eq!(clamp_boot_ack_timeout_secs(Some(60)), 60);
        assert_eq!(clamp_boot_ack_timeout_secs(Some(999)), 60);
    }

    #[test]
    fn transaction_id_validation() {
        assert!(validate_transaction_id("tx-2026_01").is_ok());
        assert!(validate_transaction_id("a").is_ok());
        assert!(validate_transaction_id("").is_err());
        assert!(validate_transaction_id("-bad").is_err());
        assert!(validate_transaction_id("../escape").is_err());
        assert!(validate_transaction_id("tx/sub").is_err());
        assert!(validate_transaction_id("tx with space").is_err());
        assert!(validate_transaction_id(&"a".repeat(65)).is_err());
    }

    #[test]
    fn app_name_validation_allows_spaces_and_rejects_traversal() {
        assert!(validate_app_name("Astro Nexus Client").is_ok());
        assert!(validate_app_name("MyApp").is_ok());
        assert!(validate_app_name("").is_err());
        assert!(validate_app_name("  Astro").is_err());
        assert!(validate_app_name("..").is_err());
        assert!(validate_app_name("a/b").is_err());
        assert!(validate_app_name("a\\b").is_err());
        assert!(validate_app_name("a..b").is_err());
    }

    #[test]
    fn handoff_outcome_serializes_snake_case() {
        assert_eq!(
            serde_json::to_string(&HandoffOutcome::LaunchingCandidate).unwrap(),
            "\"launching_candidate\""
        );
        assert_eq!(
            serde_json::to_string(&HandoffOutcome::Succeeded).unwrap(),
            "\"succeeded\""
        );
        assert_eq!(
            serde_json::to_string(&HandoffOutcome::RolledBack).unwrap(),
            "\"rolled_back\""
        );
        assert_eq!(
            serde_json::to_string(&HandoffOutcome::Failed).unwrap(),
            "\"failed\""
        );
    }
}
