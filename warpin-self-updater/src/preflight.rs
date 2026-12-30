use std::fs;
use std::path::Path;

use chrono::Utc;
use uuid::Uuid;

use crate::bundle::{
    bundle_dir_name, inspect_app_bundle_with_hint, stage_copy_bundle, verify_bundle_signature,
};
use crate::error::SelfUpdateError;
use crate::fs_utils::{
    MAX_METADATA_FILE_BYTES, StateLockGuard, ensure_dir_secure, is_symlink_or_reparse_point,
    paths_are_same_entity, paths_overlap, read_file_bounded_nofollow, validate_strict_path,
    write_file_atomic_0600,
};
use crate::process::{capture_matching_host_started_at_us, validate_pid};
use crate::types::{
    LastKnownGoodRecord, PrepareUpdateOutcome, PrepareUpdateRequest, SELF_UPDATE_PLAN_SCHEMA,
    UpdatePlan, clamp_boot_ack_timeout_secs, validate_app_name, validate_transaction_id,
};

/// Run fail-closed pre-flight security checks, stage the candidate `.app` bundle cleanly into
/// `<state_dir>/staging/<tx_id>/<app_name>.app`, re-verify Mach-O/SHA-256/`codesign` after staging,
/// and atomically persist `<state_dir>/plans/<tx_id>.json` (`0600`) under the exclusive state lock.
pub fn prepare_update(req: PrepareUpdateRequest) -> Result<PrepareUpdateOutcome, SelfUpdateError> {
    let transaction_id = match req.transaction_id {
        Some(tx) => {
            validate_transaction_id(&tx)?;
            tx
        }
        None => Uuid::new_v4().to_string(),
    };

    if let Some(pid) = req.host_pid {
        validate_pid(pid, "host_pid")?;
    }

    // 1. Strict fail-closed path & symlink validation.
    validate_strict_path(&req.target_app_path, true)?;
    validate_strict_path(&req.candidate_app_path, true)?;
    validate_strict_path(&req.state_dir, false)?;

    if paths_are_same_entity(&req.candidate_app_path, &req.target_app_path)? {
        return Err(SelfUpdateError::InvalidArgument(
            "candidate_app_path and target_app_path must not refer to the same bundle".to_string(),
        ));
    }
    if paths_overlap(&req.candidate_app_path, &req.target_app_path) {
        return Err(SelfUpdateError::InvalidArgument(
            "candidate_app_path and target_app_path must not overlap".to_string(),
        ));
    }
    if paths_overlap(&req.state_dir, &req.target_app_path) {
        return Err(SelfUpdateError::InvalidArgument(
            "state_dir and target_app_path must not overlap".to_string(),
        ));
    }
    if paths_overlap(&req.state_dir, &req.candidate_app_path) {
        return Err(SelfUpdateError::InvalidArgument(
            "state_dir and candidate_app_path must not overlap".to_string(),
        ));
    }

    // Capture host start timestamp early (before codesign/ditto) so PID recycling is detected accurately.
    let host_started_at_us = req
        .host_pid
        .and_then(|pid| capture_matching_host_started_at_us(pid, &req.target_app_path));

    // 2. Inspect target & candidate app bundles (candidate must pass host-arch Mach-O/PE32+ & optional signature).
    let target_info = inspect_app_bundle_with_hint(&req.target_app_path, req.app_name.as_deref(), false)?;
    let candidate_hint = req
        .app_name
        .as_deref()
        .or(Some(target_info.bundle_stem.as_str()));
    let candidate_info = inspect_app_bundle_with_hint(&req.candidate_app_path, candidate_hint, true)?;

    if req.verify_codesign {
        verify_bundle_signature(&req.candidate_app_path, &candidate_info.executable_path)?;
    }

    let app_name = req
        .app_name
        .unwrap_or_else(|| target_info.bundle_stem.clone());
    validate_app_name(&app_name)?;

    let previous_version = req
        .previous_version
        .filter(|v| !v.trim().is_empty())
        .unwrap_or(target_info.version);
    let target_version = req
        .target_version
        .filter(|v| !v.trim().is_empty())
        .unwrap_or(candidate_info.version);

    // 3. Acquire exclusive state lock to prevent concurrent conflicting updates.
    let _lock = StateLockGuard::try_acquire(&req.state_dir)?;

    let staging_root = req.state_dir.join("staging");
    let tx_stage_dir = staging_root.join(&transaction_id);
    let staged_candidate_path = tx_stage_dir.join(bundle_dir_name(&app_name));
    let plans_dir = req.state_dir.join("plans");
    let plan_path = plans_dir.join(format!("{transaction_id}.json"));
    let backup_root = req.state_dir.join("backups");
    let lkg_tx_dir = backup_root.join("LastKnownGood").join(&transaction_id);
    let failed_tx_dir = backup_root.join("Failed").join(&transaction_id);
    let logs_dir = req.state_dir.join("logs");

    if fs::symlink_metadata(&tx_stage_dir).is_ok()
        || fs::symlink_metadata(&plan_path).is_ok()
        || fs::symlink_metadata(&lkg_tx_dir).is_ok()
        || fs::symlink_metadata(&failed_tx_dir).is_ok()
    {
        return Err(SelfUpdateError::TransactionAlreadyExists(transaction_id));
    }

    ensure_dir_secure(&tx_stage_dir)?;
    ensure_dir_secure(&plans_dir)?;
    ensure_dir_secure(&backup_root)?;
    ensure_dir_secure(&logs_dir)?;

    // 4. Stage candidate cleanly and re-verify SHA-256 + Mach-O/PE32+ + signature post-staging (anti-TOCTOU).
    let stage_result = (|| -> Result<(), SelfUpdateError> {
        stage_copy_bundle(&req.candidate_app_path, &staged_candidate_path)?;

        let staged_info =
            inspect_app_bundle_with_hint(&staged_candidate_path, Some(&app_name), true)?;
        if staged_info.executable_sha256 != candidate_info.executable_sha256 {
            return Err(SelfUpdateError::Sha256Mismatch {
                path: staged_info.executable_path,
                expected: candidate_info.executable_sha256.clone(),
                actual: staged_info.executable_sha256,
            });
        }
        if req.verify_codesign {
            verify_bundle_signature(&staged_candidate_path, &staged_info.executable_path)?;
        }
        Ok(())
    })();

    if let Err(err) = stage_result {
        let _ = fs::remove_dir_all(&tx_stage_dir);
        return Err(err);
    }

    // 5. Build and atomically persist UpdatePlan (`0600`).
    let plan = UpdatePlan {
        schema: SELF_UPDATE_PLAN_SCHEMA.to_string(),
        transaction_id: transaction_id.clone(),
        app_name,
        target_app_path: req.target_app_path.clone(),
        staged_candidate_path: staged_candidate_path.clone(),
        backup_root: backup_root.clone(),
        handoff_path: req.state_dir.join("handoff.json"),
        boot_ack_path: req.state_dir.join("boot_ack.json"),
        boot_log_path: logs_dir.join(format!("{transaction_id}-boot.log")),
        boot_ack_timeout_secs: clamp_boot_ack_timeout_secs(req.boot_ack_timeout_secs),
        host_pid: req.host_pid,
        host_started_at_us,
        previous_version: previous_version.clone(),
        target_version: target_version.clone(),
        expected_candidate_sha256: candidate_info.executable_sha256.clone(),
        verify_codesign: req.verify_codesign,
        session_id: req.session_id,
        project_id: req.project_id,
        turn_id: req.turn_id,
        workspace_path: req.workspace_path,
        summary: req.summary,
        created_at: Utc::now(),
    };

    let plan_bytes = serde_json::to_vec_pretty(&plan)?;
    if let Err(err) = write_file_atomic_0600(&plan_path, &plan_bytes) {
        let _ = fs::remove_dir_all(&tx_stage_dir);
        return Err(err);
    }

    let last_known_good_ready = check_last_known_good_ready(&backup_root);

    Ok(PrepareUpdateOutcome {
        transaction_id,
        plan_path,
        staged_candidate_path,
        candidate_sha256: candidate_info.executable_sha256,
        target_app_path: req.target_app_path,
        previous_version,
        target_version,
        last_known_good_ready,
        plan,
    })
}

pub(crate) fn check_last_known_good_ready(backup_root: &Path) -> bool {
    let record_path = backup_root.join("last-known-good.json");
    let Ok(bytes) = read_file_bounded_nofollow(&record_path, MAX_METADATA_FILE_BYTES) else {
        return false;
    };
    let Ok(record) = serde_json::from_slice::<LastKnownGoodRecord>(&bytes) else {
        return false;
    };
    if validate_strict_path(&record.backup_app_path, true).is_err() {
        return false;
    }
    fs::symlink_metadata(&record.backup_app_path)
        .map(|m| m.is_dir() && !is_symlink_or_reparse_point(&m))
        .unwrap_or(false)
}
