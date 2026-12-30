use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Utc;
use uuid::Uuid;

use crate::bundle::{
    atomic_move_bundle, best_effort_lsregister, inspect_app_bundle, verify_codesign,
};
use crate::error::SelfUpdateError;
use crate::fs_utils::{
    MAX_METADATA_FILE_BYTES, StateLockGuard, ensure_dir_secure, path_is_strictly_within,
    paths_are_same_entity, paths_overlap, read_bounded_tail_utf8, read_file_bounded_nofollow,
    remove_file_if_exists_nofollow, validate_binary_path, validate_strict_path,
    write_file_atomic_0600,
};
use crate::process::{
    cleanup_stray_process_group, detach_and_reap_in_background, is_pid_alive, process_pgid,
    spawn_candidate_monitored, spawn_detached_with_log, terminate_process_group_and_reap,
    wait_for_host_exit,
};
use crate::types::{
    ApplyUpdateOutcome, BOOT_ACK_SCHEMA, BootAck, DEFAULT_HOST_EXIT_TIMEOUT_SECS, HANDOFF_SCHEMA,
    HandoffEnvelope, HandoffOutcome, LastKnownGoodRecord, MAX_BOOT_ACK_TIMEOUT_SECS,
    MAX_CRASH_LOG_TAIL_BYTES, MAX_HISTORY_ENTRIES, MIN_BOOT_ACK_TIMEOUT_SECS, PlanContextPatch,
    RollbackOutcome, SELF_UPDATE_PLAN_SCHEMA, UpdateHistoryEntry, UpdatePlan, UpdaterStatusSummary,
    WATCHDOG_POLL_INTERVAL_MS, validate_app_name, validate_sha256_hex, validate_transaction_id,
};

const LAST_KNOWN_GOOD_FILE: &str = "last-known-good.json";
const HISTORY_FILE: &str = "history.json";
const HANDOFF_FILE: &str = "handoff.json";

/// Internal runtime tuning options used by unit/integration tests for fast deterministic timeouts.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ApplyRuntimeOptions {
    pub host_exit_timeout: Duration,
    pub sigterm_after: Duration,
    pub boot_ack_timeout_override: Option<Duration>,
}

impl Default for ApplyRuntimeOptions {
    fn default() -> Self {
        Self {
            host_exit_timeout: Duration::from_secs(DEFAULT_HOST_EXIT_TIMEOUT_SECS),
            sigterm_after: Duration::from_secs(1),
            boot_ack_timeout_override: None,
        }
    }
}

/// Spawn `warpin-updater apply --plan <plan_path>` completely detached in a new OS session (`setsid`),
/// with stdin=`/dev/null` and stdout/stderr redirected to `<state_dir>/logs/<tx_id>-updater.log`.
pub fn spawn_detached_updater(updater_bin: &Path, plan_path: &Path) -> Result<u32, SelfUpdateError> {
    validate_binary_path(updater_bin)?;
    let (plan, state_dir) = load_and_validate_plan(plan_path)?;

    let logs_dir = state_dir.join("logs");
    ensure_dir_secure(&logs_dir)?;
    let updater_log_path = logs_dir.join(format!("{}-updater.log", plan.transaction_id));

    let args = vec![
        OsString::from("apply"),
        OsString::from("--plan"),
        plan_path.as_os_str().to_os_string(),
    ];
    spawn_detached_with_log(updater_bin, &args, &updater_log_path, false)
}

/// Spawn `warpin-updater rollback --state-dir <state_dir>` completely detached in a new OS session (`setsid`).
pub fn spawn_detached_rollback(
    updater_bin: &Path,
    state_dir: &Path,
    host_pid: Option<u32>,
    relaunch: bool,
    reason: Option<&str>,
) -> Result<u32, SelfUpdateError> {
    validate_binary_path(updater_bin)?;
    validate_strict_path(state_dir, true)?;

    if let Some(pid) = host_pid
        && pid <= 1
    {
        return Err(SelfUpdateError::InvalidArgument(format!(
            "host_pid must be > 1, got {pid}"
        )));
    }

    let logs_dir = state_dir.join("logs");
    ensure_dir_secure(&logs_dir)?;
    let log_path = logs_dir.join(format!(
        "rollback-{}-updater.log",
        &Uuid::new_v4().simple().to_string()[..12]
    ));

    let mut args = vec![
        OsString::from("rollback"),
        OsString::from("--state-dir"),
        state_dir.as_os_str().to_os_string(),
    ];
    if let Some(pid) = host_pid {
        args.push(OsString::from("--host-pid"));
        args.push(OsString::from(pid.to_string()));
    }
    if !relaunch {
        args.push(OsString::from("--no-relaunch"));
    }
    if let Some(r) = reason
        && !r.trim().is_empty()
    {
        args.push(OsString::from("--reason"));
        args.push(OsString::from(r));
    }

    spawn_detached_with_log(updater_bin, &args, &log_path, false)
}

/// Attach or override optional conversation handoff metadata and `host_pid` on an already prepared
/// `plan.json` without mutating any security-sensitive paths or SHA-256 bindings.
pub fn patch_plan_context(
    plan_path: &Path,
    patch: PlanContextPatch,
) -> Result<UpdatePlan, SelfUpdateError> {
    let (mut plan, state_dir) = load_and_validate_plan(plan_path)?;
    let _lock = StateLockGuard::try_acquire(&state_dir)?;

    if let Some(pid) = patch.host_pid {
        if pid <= 1 {
            return Err(SelfUpdateError::InvalidArgument(format!(
                "host_pid must be > 1, got {pid}"
            )));
        }
        plan.host_pid = Some(pid);
    }
    if let Some(session_id) = patch.session_id {
        plan.session_id = Some(session_id);
    }
    if let Some(project_id) = patch.project_id {
        plan.project_id = Some(project_id);
    }
    if let Some(turn_id) = patch.turn_id {
        plan.turn_id = Some(turn_id);
    }
    if let Some(workspace_path) = patch.workspace_path {
        plan.workspace_path = Some(workspace_path);
    }
    if let Some(summary) = patch.summary {
        plan.summary = Some(summary);
    }

    let bytes = serde_json::to_vec_pretty(&plan)?;
    write_file_atomic_0600(plan_path, &bytes)?;
    Ok(plan)
}

/// Execute an atomic anti-brick self-update transaction from `plan_path`, running the `boot_ack`
/// watchdog loop and automatically rolling back to `LastKnownGood` on any post-swap crash or timeout.
pub fn apply_plan(plan_path: &Path) -> Result<ApplyUpdateOutcome, SelfUpdateError> {
    apply_plan_internal(plan_path, ApplyRuntimeOptions::default())
}

pub(crate) fn apply_plan_internal(
    plan_path: &Path,
    options: ApplyRuntimeOptions,
) -> Result<ApplyUpdateOutcome, SelfUpdateError> {
    // 1. Validate plan schema, paths, non-symlink targets, and state_dir containment.
    let (plan, state_dir) = load_and_validate_plan(plan_path)?;

    // 2. Acquire exclusive state lock (`flock`).
    let _lock = StateLockGuard::try_acquire(&state_dir)?;

    // 3. Re-verify target bundle and staged candidate SHA-256 + Mach-O + codesign BEFORE mutating anything.
    let target_info = inspect_app_bundle(&plan.target_app_path, false)?;
    let staged_info = inspect_app_bundle(&plan.staged_candidate_path, true)?;

    if staged_info.executable_sha256 != plan.expected_candidate_sha256 {
        return Err(SelfUpdateError::Sha256Mismatch {
            path: staged_info.executable_path,
            expected: plan.expected_candidate_sha256.clone(),
            actual: staged_info.executable_sha256,
        });
    }
    if plan.verify_codesign {
        verify_codesign(&plan.staged_candidate_path)?;
    }

    // 4. Wait up to 10s for running `host_pid` to exit cleanly (never mutating a running `.app`!).
    if let Some(host_pid) = plan.host_pid {
        wait_for_host_exit(host_pid, options.host_exit_timeout, options.sigterm_after)?;
    }

    // 5. Atomically move current `target_app_path` -> `<backup_root>/LastKnownGood/<tx_id>/<app_name>.app`
    //    and atomically write `<backup_root>/last-known-good.json`.
    let lkg_tx_dir = plan.backup_root.join("LastKnownGood").join(&plan.transaction_id);
    let lkg_app_path = lkg_tx_dir.join(format!("{}.app", plan.app_name));
    if fs::symlink_metadata(&lkg_app_path).is_ok() {
        return Err(SelfUpdateError::TransactionAlreadyExists(
            plan.transaction_id.clone(),
        ));
    }
    ensure_dir_secure(&lkg_tx_dir)?;

    atomic_move_bundle(&plan.target_app_path, &lkg_app_path)?;

    let lkg_record = LastKnownGoodRecord {
        transaction_id: plan.transaction_id.clone(),
        backup_app_path: lkg_app_path.clone(),
        original_target_path: plan.target_app_path.clone(),
        app_version: target_info.version.clone(),
        executable_sha256: target_info.executable_sha256.clone(),
        backed_up_at: Utc::now(),
    };
    let lkg_json_path = plan.backup_root.join(LAST_KNOWN_GOOD_FILE);
    if let Err(err) = write_json_atomic_0600(&lkg_json_path, &lkg_record) {
        // Restore target immediately if we couldn't record LastKnownGood metadata.
        let _ = atomic_move_bundle(&lkg_app_path, &plan.target_app_path);
        return Err(err);
    }

    // 6. Atomically move staged candidate -> `target_app_path`.
    if let Err(swap_err) = atomic_move_bundle(&plan.staged_candidate_path, &plan.target_app_path) {
        match atomic_move_bundle(&lkg_app_path, &plan.target_app_path) {
            Ok(()) => return Err(swap_err),
            Err(restore_err) => {
                return Err(SelfUpdateError::RollbackFailed {
                    trigger: format!("failed moving staged candidate into target: {swap_err}"),
                    rollback_error: restore_err.to_string(),
                });
            }
        }
    }

    // Clean up now-empty staging tx dir best-effort.
    if let Some(stage_tx_dir) = plan.staged_candidate_path.parent() {
        let _ = fs::remove_dir(stage_tx_dir);
    }

    let handoff_created_at = Utc::now();

    // 7. Post-swap verification (SHA-256 + Mach-O + codesign). If anything fails, immediately roll back!
    let installed_candidate_info = match verify_installed_candidate(&plan) {
        Ok(info) => info,
        Err(verify_err) => {
            return execute_automatic_rollback(
                &plan,
                &state_dir,
                &lkg_record,
                handoff_created_at,
                format!("post-swap verification failed: {verify_err}"),
            );
        }
    };

    best_effort_lsregister(&plan.target_app_path);

    // 8. Clear stale `boot_ack.json`, write `handoff.json` (`LaunchingCandidate`), and launch candidate!
    if let Err(e) = remove_file_if_exists_nofollow(&plan.boot_ack_path) {
        return execute_automatic_rollback(
            &plan,
            &state_dir,
            &lkg_record,
            handoff_created_at,
            format!("failed clearing stale boot_ack file: {e}"),
        );
    }

    let launching_handoff = build_handoff_envelope(
        &plan,
        HandoffOutcome::LaunchingCandidate,
        handoff_created_at,
        None,
        None,
    );
    if let Err(e) = write_json_atomic_0600(&plan.handoff_path, &launching_handoff) {
        return execute_automatic_rollback(
            &plan,
            &state_dir,
            &lkg_record,
            handoff_created_at,
            format!("failed writing launching handoff envelope: {e}"),
        );
    }

    let candidate_args = vec![
        OsString::from(format!("--self-update-tx={}", plan.transaction_id)),
        OsString::from(format!(
            "--boot-ack-file={}",
            plan.boot_ack_path.to_string_lossy()
        )),
    ];

    let mut candidate_child = match spawn_candidate_monitored(
        &installed_candidate_info.executable_path,
        &candidate_args,
        &plan.boot_log_path,
    ) {
        Ok(child) => child,
        Err(spawn_err) => {
            return execute_automatic_rollback(
                &plan,
                &state_dir,
                &lkg_record,
                handoff_created_at,
                format!("failed launching candidate executable: {spawn_err}"),
            );
        }
    };

    let candidate_pid = candidate_child.id();
    let boot_ack_timeout = options
        .boot_ack_timeout_override
        .unwrap_or_else(|| Duration::from_secs(plan.boot_ack_timeout_secs));
    let deadline = Instant::now() + boot_ack_timeout;

    // 9. Watchdog loop (polling every 100ms up to `boot_ack_timeout`).
    let rollback_reason = loop {
        match try_read_valid_boot_ack(&plan.boot_ack_path, &plan.transaction_id, candidate_pid) {
            Ok(Some(ack)) => {
                // Confirm the direct candidate process did not crash immediately after emitting boot_ack.
                match candidate_child.try_wait() {
                    Ok(None) => {
                        let succeeded_handoff = build_handoff_envelope(
                            &plan,
                            HandoffOutcome::Succeeded,
                            handoff_created_at,
                            None,
                            None,
                        );
                        write_json_atomic_0600(&plan.handoff_path, &succeeded_handoff)?;

                        let _ = append_history_entry(
                            &state_dir,
                            UpdateHistoryEntry {
                                transaction_id: plan.transaction_id.clone(),
                                action: "apply".to_string(),
                                outcome: HandoffOutcome::Succeeded,
                                previous_version: plan.previous_version.clone(),
                                target_version: plan.target_version.clone(),
                                rollback_reason: None,
                                recorded_at: Utc::now(),
                            },
                        );

                        detach_and_reap_in_background(candidate_child);

                        return Ok(ApplyUpdateOutcome::Succeeded {
                            transaction_id: plan.transaction_id,
                            target_app_path: plan.target_app_path,
                            previous_version: plan.previous_version,
                            target_version: plan.target_version,
                            candidate_pid: ack.pid,
                            boot_ack: ack,
                            last_known_good: lkg_record,
                            handoff_path: plan.handoff_path,
                        });
                    }
                    Ok(Some(status)) => {
                        cleanup_stray_process_group(candidate_pid);
                        break format!(
                            "candidate exited ({status}) immediately after writing boot_ack"
                        );
                    }
                    Err(err) => {
                        terminate_process_group_and_reap(&mut candidate_child, Duration::from_secs(2));
                        break format!("failed polling candidate process status: {err}");
                    }
                }
            }
            Ok(None) => {}
            Err(SelfUpdateError::SymlinkNotAllowed(p)) => {
                terminate_process_group_and_reap(&mut candidate_child, Duration::from_secs(2));
                break format!("boot_ack_path replaced by forbidden symlink '{}'", p.display());
            }
            Err(err) => {
                tracing::debug!(error = %err, "ignoring unreadable boot_ack_path during watchdog poll");
            }
        }

        // Check early candidate crash/exit — trigger immediate rollback without waiting out timeout.
        match candidate_child.try_wait() {
            Ok(Some(status)) => {
                cleanup_stray_process_group(candidate_pid);
                break format!(
                    "candidate process exited prematurely before boot_ack ({status})"
                );
            }
            Ok(None) => {}
            Err(err) => {
                terminate_process_group_and_reap(&mut candidate_child, Duration::from_secs(2));
                break format!("failed querying candidate exit status: {err}");
            }
        }

        if Instant::now() >= deadline {
            terminate_process_group_and_reap(&mut candidate_child, Duration::from_secs(2));
            break format!(
                "candidate did not emit valid boot_ack within {}s",
                boot_ack_timeout.as_secs().max(1)
            );
        }

        std::thread::sleep(Duration::from_millis(WATCHDOG_POLL_INTERVAL_MS));
    };

    // 10. Automatic anti-brick rollback!
    execute_automatic_rollback(
        &plan,
        &state_dir,
        &lkg_record,
        handoff_created_at,
        rollback_reason,
    )
}

fn verify_installed_candidate(
    plan: &UpdatePlan,
) -> Result<crate::bundle::AppBundleInfo, SelfUpdateError> {
    let info = inspect_app_bundle(&plan.target_app_path, true)?;
    if info.executable_sha256 != plan.expected_candidate_sha256 {
        return Err(SelfUpdateError::Sha256Mismatch {
            path: info.executable_path,
            expected: plan.expected_candidate_sha256.clone(),
            actual: info.executable_sha256,
        });
    }
    if plan.verify_codesign {
        verify_codesign(&plan.target_app_path)?;
    }
    Ok(info)
}

fn execute_automatic_rollback(
    plan: &UpdatePlan,
    state_dir: &Path,
    lkg_record: &LastKnownGoodRecord,
    handoff_created_at: chrono::DateTime<Utc>,
    rollback_reason: String,
) -> Result<ApplyUpdateOutcome, SelfUpdateError> {
    tracing::warn!(
        transaction_id = %plan.transaction_id,
        reason = %rollback_reason,
        "initiating automatic rollback to LastKnownGood"
    );

    let failed_bundle_path = if fs::symlink_metadata(&plan.target_app_path).is_ok() {
        let failed_dir = plan.backup_root.join("Failed").join(&plan.transaction_id);
        let failed_app = failed_dir.join(format!("{}.app", plan.app_name));
        if let Err(err) = ensure_dir_secure(&failed_dir)
            .and_then(|()| atomic_move_bundle(&plan.target_app_path, &failed_app))
        {
            write_failed_handoff_best_effort(plan, handoff_created_at, &rollback_reason, &err);
            return Err(SelfUpdateError::RollbackFailed {
                trigger: rollback_reason,
                rollback_error: format!("failed moving broken bundle to Failed slot: {err}"),
            });
        }
        Some(failed_app)
    } else {
        None
    };

    if let Err(err) = atomic_move_bundle(&lkg_record.backup_app_path, &plan.target_app_path) {
        write_failed_handoff_best_effort(plan, handoff_created_at, &rollback_reason, &err);
        return Err(SelfUpdateError::RollbackFailed {
            trigger: rollback_reason,
            rollback_error: format!("failed restoring LastKnownGood bundle: {err}"),
        });
    }

    // Re-verify restored bundle integrity & codesign (if enabled).
    let restored_info = match inspect_app_bundle(&plan.target_app_path, false) {
        Ok(info) => {
            if info.executable_sha256 != lkg_record.executable_sha256 {
                let err = SelfUpdateError::Sha256Mismatch {
                    path: info.executable_path,
                    expected: lkg_record.executable_sha256.clone(),
                    actual: info.executable_sha256,
                };
                write_failed_handoff_best_effort(plan, handoff_created_at, &rollback_reason, &err);
                return Err(SelfUpdateError::RollbackFailed {
                    trigger: rollback_reason,
                    rollback_error: err.to_string(),
                });
            }
            if plan.verify_codesign
                && let Err(cs_err) = verify_codesign(&plan.target_app_path)
            {
                tracing::warn!(
                    path = %plan.target_app_path.display(),
                    error = %cs_err,
                    "restored LastKnownGood bundle codesign verification warned"
                );
            }
            info
        }
        Err(err) => {
            write_failed_handoff_best_effort(plan, handoff_created_at, &rollback_reason, &err);
            return Err(SelfUpdateError::RollbackFailed {
                trigger: rollback_reason,
                rollback_error: format!("restored LastKnownGood bundle invalid: {err}"),
            });
        }
    };

    best_effort_lsregister(&plan.target_app_path);

    // Clean up stale/invalid boot_ack best-effort.
    let _ = remove_file_if_exists_nofollow(&plan.boot_ack_path);

    // Read bounded UTF-8-safe crash log tail (<= 8 KiB).
    let crash_log_tail =
        read_bounded_tail_utf8(&plan.boot_log_path, MAX_CRASH_LOG_TAIL_BYTES).unwrap_or(None);

    let rolled_back_handoff = build_handoff_envelope(
        plan,
        HandoffOutcome::RolledBack,
        handoff_created_at,
        crash_log_tail.clone(),
        Some(rollback_reason.clone()),
    );
    write_json_atomic_0600(&plan.handoff_path, &rolled_back_handoff)?;

    let _ = append_history_entry(
        state_dir,
        UpdateHistoryEntry {
            transaction_id: plan.transaction_id.clone(),
            action: "apply".to_string(),
            outcome: HandoffOutcome::RolledBack,
            previous_version: plan.previous_version.clone(),
            target_version: plan.target_version.clone(),
            rollback_reason: Some(rollback_reason.clone()),
            recorded_at: Utc::now(),
        },
    );

    // Automatically relaunch restored LastKnownGood app detached (to a separate relaunch log so boot_log stays intact).
    let relaunch_log = state_dir
        .join("logs")
        .join(format!("{}-relaunch.log", plan.transaction_id));
    let relaunch_args = vec![OsString::from(format!(
        "--self-update-tx={}",
        plan.transaction_id
    ))];
    let relaunched_pid = match spawn_detached_with_log(
        &restored_info.executable_path,
        &relaunch_args,
        &relaunch_log,
        true,
    ) {
        Ok(pid) => Some(pid),
        Err(err) => {
            tracing::error!(
                error = %err,
                executable = %restored_info.executable_path.display(),
                "rollback succeeded but relaunching restored LastKnownGood failed"
            );
            None
        }
    };

    Ok(ApplyUpdateOutcome::RolledBack {
        transaction_id: plan.transaction_id.clone(),
        target_app_path: plan.target_app_path.clone(),
        restored_version: lkg_record.app_version.clone(),
        failed_bundle_path,
        rollback_reason,
        crash_log_tail,
        relaunched_pid,
        handoff_path: plan.handoff_path.clone(),
    })
}

fn write_failed_handoff_best_effort(
    plan: &UpdatePlan,
    created_at: chrono::DateTime<Utc>,
    trigger: &str,
    rollback_err: &SelfUpdateError,
) {
    let crash_tail =
        read_bounded_tail_utf8(&plan.boot_log_path, MAX_CRASH_LOG_TAIL_BYTES).unwrap_or(None);
    let env = build_handoff_envelope(
        plan,
        HandoffOutcome::Failed,
        created_at,
        crash_tail,
        Some(format!("{trigger}; rollback error: {rollback_err}")),
    );
    let _ = write_json_atomic_0600(&plan.handoff_path, &env);
}

fn build_handoff_envelope(
    plan: &UpdatePlan,
    outcome: HandoffOutcome,
    created_at: chrono::DateTime<Utc>,
    crash_log_tail: Option<String>,
    rollback_reason: Option<String>,
) -> HandoffEnvelope {
    HandoffEnvelope {
        schema: HANDOFF_SCHEMA.to_string(),
        transaction_id: plan.transaction_id.clone(),
        previous_version: plan.previous_version.clone(),
        target_version: plan.target_version.clone(),
        outcome,
        session_id: plan.session_id.clone(),
        project_id: plan.project_id.clone(),
        turn_id: plan.turn_id.clone(),
        workspace_path: plan.workspace_path.clone(),
        summary: plan.summary.clone(),
        crash_log_tail,
        rollback_reason,
        created_at,
        updated_at: Utc::now(),
    }
}

/// Manually roll back the installed `.app` bundle to the recorded `LastKnownGood` backup slot.
pub fn rollback_to_last_known_good(
    state_dir: &Path,
    host_pid: Option<u32>,
    relaunch: bool,
) -> Result<RollbackOutcome, SelfUpdateError> {
    rollback_to_last_known_good_with_reason(state_dir, host_pid, relaunch, None)
}

/// Manually roll back to `LastKnownGood` with an optional human-readable reason recorded in `handoff.json`.
pub fn rollback_to_last_known_good_with_reason(
    state_dir: &Path,
    host_pid: Option<u32>,
    relaunch: bool,
    reason: Option<&str>,
) -> Result<RollbackOutcome, SelfUpdateError> {
    validate_strict_path(state_dir, true)?;

    if let Some(pid) = host_pid
        && pid <= 1
    {
        return Err(SelfUpdateError::InvalidArgument(format!(
            "host_pid must be > 1, got {pid}"
        )));
    }

    let _lock = StateLockGuard::try_acquire(state_dir)?;

    let backup_root = state_dir.join("backups");
    let lkg_json_path = backup_root.join(LAST_KNOWN_GOOD_FILE);
    let record_bytes = match read_file_bounded_nofollow(&lkg_json_path, MAX_METADATA_FILE_BYTES) {
        Ok(b) => b,
        Err(SelfUpdateError::PathNotFound(_)) => {
            return Err(SelfUpdateError::LastKnownGoodNotFound(
                state_dir.to_path_buf(),
            ));
        }
        Err(e) => return Err(e),
    };
    let record: LastKnownGoodRecord = serde_json::from_slice(&record_bytes)?;

    validate_transaction_id(&record.transaction_id)?;
    validate_sha256_hex(&record.executable_sha256)?;
    validate_strict_path(&record.backup_app_path, false)?;
    validate_strict_path(&record.original_target_path, false)?;

    if !path_is_strictly_within(&record.backup_app_path, &backup_root) {
        return Err(SelfUpdateError::InvalidPath {
            path: record.backup_app_path,
            reason: "LastKnownGood backup path escapes state_dir/backups".to_string(),
        });
    }
    if paths_overlap(&record.original_target_path, state_dir) {
        return Err(SelfUpdateError::InvalidPath {
            path: record.original_target_path,
            reason: "original_target_path overlaps state_dir".to_string(),
        });
    }

    if fs::symlink_metadata(&record.backup_app_path).is_err() {
        return Err(SelfUpdateError::LastKnownGoodNotFound(
            record.backup_app_path,
        ));
    }

    // Verify LastKnownGood bundle integrity & SHA-256 before mutating installed app.
    let lkg_info = inspect_app_bundle(&record.backup_app_path, false)?;
    if lkg_info.executable_sha256 != record.executable_sha256 {
        return Err(SelfUpdateError::Sha256Mismatch {
            path: lkg_info.executable_path,
            expected: record.executable_sha256,
            actual: lkg_info.executable_sha256,
        });
    }

    if let Some(pid) = host_pid {
        wait_for_host_exit(
            pid,
            Duration::from_secs(DEFAULT_HOST_EXIT_TIMEOUT_SECS),
            Duration::from_secs(1),
        )?;
    }

    let rollback_tx_id = format!("rb-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let mut previous_installed_version = "unknown".to_string();

    let failed_bundle_path = if fs::symlink_metadata(&record.original_target_path).is_ok() {
        if let Ok(cur_info) = inspect_app_bundle(&record.original_target_path, false) {
            previous_installed_version = cur_info.version;
        }
        let failed_dir = backup_root.join("Failed").join(&rollback_tx_id);
        let failed_app = failed_dir.join(format!("{}.app", lkg_info.bundle_stem));
        ensure_dir_secure(&failed_dir)?;
        atomic_move_bundle(&record.original_target_path, &failed_app)?;
        Some(failed_app)
    } else {
        None
    };

    if let Err(restore_err) =
        atomic_move_bundle(&record.backup_app_path, &record.original_target_path)
    {
        if let Some(ref failed_app) = failed_bundle_path {
            let _ = atomic_move_bundle(failed_app, &record.original_target_path);
        }
        return Err(restore_err);
    }

    let restored_info = inspect_app_bundle(&record.original_target_path, false)?;
    best_effort_lsregister(&record.original_target_path);

    let rollback_reason = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("manual rollback to LastKnownGood")
        .to_string();

    let now = Utc::now();
    let handoff_path = state_dir.join(HANDOFF_FILE);
    let handoff = HandoffEnvelope {
        schema: HANDOFF_SCHEMA.to_string(),
        transaction_id: rollback_tx_id.clone(),
        previous_version: record.app_version.clone(),
        target_version: previous_installed_version.clone(),
        outcome: HandoffOutcome::RolledBack,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: Some(rollback_reason.clone()),
        crash_log_tail: None,
        rollback_reason: Some(rollback_reason.clone()),
        created_at: now,
        updated_at: now,
    };
    write_json_atomic_0600(&handoff_path, &handoff)?;

    let _ = append_history_entry(
        state_dir,
        UpdateHistoryEntry {
            transaction_id: rollback_tx_id.clone(),
            action: "rollback".to_string(),
            outcome: HandoffOutcome::RolledBack,
            previous_version: previous_installed_version,
            target_version: record.app_version.clone(),
            rollback_reason: Some(rollback_reason),
            recorded_at: Utc::now(),
        },
    );

    let relaunched_pid = if relaunch {
        let relaunch_log = state_dir
            .join("logs")
            .join(format!("{rollback_tx_id}-relaunch.log"));
        let args = vec![OsString::from(format!("--self-update-tx={rollback_tx_id}"))];
        Some(spawn_detached_with_log(
            &restored_info.executable_path,
            &args,
            &relaunch_log,
            true,
        )?)
    } else {
        None
    };

    Ok(RollbackOutcome {
        transaction_id: rollback_tx_id,
        restored_from_path: record.backup_app_path,
        target_app_path: record.original_target_path,
        restored_version: record.app_version,
        failed_bundle_path,
        relaunched_pid,
        handoff_path,
    })
}

/// Atomically write a candidate [`BootAck`] JSON (`0600`) to `path`.
/// Desktop clients call this once their WebView and IPC bridge are ready.
pub fn write_boot_ack(path: &Path, ack: &BootAck) -> Result<(), SelfUpdateError> {
    if ack.schema != BOOT_ACK_SCHEMA {
        return Err(SelfUpdateError::InvalidSchema {
            expected: BOOT_ACK_SCHEMA.to_string(),
            actual: ack.schema.clone(),
        });
    }
    validate_transaction_id(&ack.transaction_id)?;
    if ack.pid <= 1 {
        return Err(SelfUpdateError::InvalidArgument(format!(
            "boot_ack pid must be > 1, got {}",
            ack.pid
        )));
    }
    if ack.app_version.trim().is_empty() {
        return Err(SelfUpdateError::InvalidArgument(
            "boot_ack app_version must be non-empty".to_string(),
        ));
    }
    write_json_atomic_0600(path, ack)
}

/// Non-destructively read `handoff.json` if present.
pub fn read_handoff(path: &Path) -> Result<Option<HandoffEnvelope>, SelfUpdateError> {
    validate_strict_path(path, false)?;
    match read_file_bounded_nofollow(path, MAX_METADATA_FILE_BYTES) {
        Ok(bytes) => {
            let env: HandoffEnvelope = serde_json::from_slice(&bytes)?;
            if env.schema != HANDOFF_SCHEMA {
                return Err(SelfUpdateError::InvalidSchema {
                    expected: HANDOFF_SCHEMA.to_string(),
                    actual: env.schema,
                });
            }
            Ok(Some(env))
        }
        Err(SelfUpdateError::PathNotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Atomically read and consume (delete) `handoff.json` on client startup.
/// Returns `Ok(None)` if no handoff file is present.
pub fn read_and_consume_handoff(path: &Path) -> Result<Option<HandoffEnvelope>, SelfUpdateError> {
    validate_strict_path(path, false)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SelfUpdateError::SymlinkNotAllowed(path.to_path_buf()));
            }
            if !meta.is_file() {
                return Err(SelfUpdateError::InvalidPath {
                    path: path.to_path_buf(),
                    reason: "handoff path must be a regular file".to_string(),
                });
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SelfUpdateError::io(
                format!("stat handoff '{}'", path.display()),
                e,
            ));
        }
    }

    let parent = path.parent().ok_or_else(|| SelfUpdateError::InvalidPath {
        path: path.to_path_buf(),
        reason: "handoff path has no parent directory".to_string(),
    })?;
    let claimed = parent.join(format!(
        ".warpin-handoff-claimed-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));

    match fs::rename(path, &claimed) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SelfUpdateError::io(
                format!("claim handoff '{}'", path.display()),
                e,
            ));
        }
    }

    let parsed = (|| -> Result<HandoffEnvelope, SelfUpdateError> {
        let bytes = read_file_bounded_nofollow(&claimed, MAX_METADATA_FILE_BYTES)?;
        let env: HandoffEnvelope = serde_json::from_slice(&bytes)?;
        if env.schema != HANDOFF_SCHEMA {
            return Err(SelfUpdateError::InvalidSchema {
                expected: HANDOFF_SCHEMA.to_string(),
                actual: env.schema,
            });
        }
        Ok(env)
    })();

    match parsed {
        Ok(env) => {
            let _ = fs::remove_file(&claimed);
            Ok(Some(env))
        }
        Err(err) => {
            // Preserve unreadable file so diagnostics aren't lost silently.
            let _ = fs::rename(&claimed, path);
            Err(err)
        }
    }
}

/// Read `handoff.json` and consume it ONLY if its outcome is terminal
/// (`Succeeded`, `RolledBack`, or `Failed`), leaving `LaunchingCandidate` untouched
/// until the detached watchdog finishes updating it.
pub fn read_and_consume_terminal_handoff(
    path: &Path,
) -> Result<Option<HandoffEnvelope>, SelfUpdateError> {
    let Some(env) = read_handoff(path)? else {
        return Ok(None);
    };
    if env.outcome == HandoffOutcome::LaunchingCandidate {
        return Ok(Some(env));
    }
    read_and_consume_handoff(path)
}

/// Inspect updater state under `state_dir` without mutating any files.
pub fn inspect_status(state_dir: &Path) -> Result<UpdaterStatusSummary, SelfUpdateError> {
    validate_strict_path(state_dir, false)?;

    let exists = match fs::symlink_metadata(state_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SelfUpdateError::SymlinkNotAllowed(state_dir.to_path_buf()));
            }
            if !meta.is_dir() {
                return Err(SelfUpdateError::InvalidPath {
                    path: state_dir.to_path_buf(),
                    reason: "state_dir must be a directory".to_string(),
                });
            }
            true
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => {
            return Err(SelfUpdateError::io(
                format!("stat state_dir '{}'", state_dir.display()),
                e,
            ));
        }
    };

    if !exists {
        return Ok(UpdaterStatusSummary {
            state_dir: state_dir.to_path_buf(),
            lock_held: false,
            last_known_good: None,
            last_known_good_exists: false,
            pending_handoff: None,
            latest_plan_path: None,
            latest_plan: None,
            history: Vec::new(),
        });
    }

    let lock_held = StateLockGuard::is_locked(state_dir)?;

    let backup_root = state_dir.join("backups");
    let lkg_path = backup_root.join(LAST_KNOWN_GOOD_FILE);
    let last_known_good = match read_file_bounded_nofollow(&lkg_path, MAX_METADATA_FILE_BYTES) {
        Ok(bytes) => serde_json::from_slice::<LastKnownGoodRecord>(&bytes).ok(),
        Err(_) => None,
    };
    let last_known_good_exists = last_known_good
        .as_ref()
        .map(|rec| {
            validate_strict_path(&rec.backup_app_path, true).is_ok()
                && fs::symlink_metadata(&rec.backup_app_path)
                    .map(|m| m.is_dir() && !m.file_type().is_symlink())
                    .unwrap_or(false)
        })
        .unwrap_or(false);

    let pending_handoff = read_handoff(&state_dir.join(HANDOFF_FILE)).unwrap_or(None);
    let (latest_plan_path, latest_plan) = find_latest_plan(&state_dir.join("plans"));
    let history = read_history(state_dir);

    Ok(UpdaterStatusSummary {
        state_dir: state_dir.to_path_buf(),
        lock_held,
        last_known_good,
        last_known_good_exists,
        pending_handoff,
        latest_plan_path,
        latest_plan,
        history,
    })
}

fn find_latest_plan(plans_dir: &Path) -> (Option<PathBuf>, Option<UpdatePlan>) {
    let Ok(entries) = fs::read_dir(plans_dir) else {
        return (None, None);
    };
    let mut best: Option<(PathBuf, UpdatePlan)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = read_file_bounded_nofollow(&path, MAX_METADATA_FILE_BYTES) else {
            continue;
        };
        let Ok(plan) = serde_json::from_slice::<UpdatePlan>(&bytes) else {
            continue;
        };
        if plan.schema != SELF_UPDATE_PLAN_SCHEMA {
            continue;
        }
        match &best {
            None => best = Some((path, plan)),
            Some((_, prev)) if plan.created_at > prev.created_at => best = Some((path, plan)),
            _ => {}
        }
    }
    match best {
        Some((p, plan)) => (Some(p), Some(plan)),
        None => (None, None),
    }
}

fn read_history(state_dir: &Path) -> Vec<UpdateHistoryEntry> {
    let path = state_dir.join(HISTORY_FILE);
    let Ok(bytes) = read_file_bounded_nofollow(&path, MAX_METADATA_FILE_BYTES) else {
        return Vec::new();
    };
    serde_json::from_slice::<Vec<UpdateHistoryEntry>>(&bytes).unwrap_or_default()
}

fn append_history_entry(
    state_dir: &Path,
    entry: UpdateHistoryEntry,
) -> Result<(), SelfUpdateError> {
    let mut history = read_history(state_dir);
    history.push(entry);
    if history.len() > MAX_HISTORY_ENTRIES {
        let excess = history.len() - MAX_HISTORY_ENTRIES;
        history.drain(0..excess);
    }
    write_json_atomic_0600(&state_dir.join(HISTORY_FILE), &history)
}

fn load_and_validate_plan(plan_path: &Path) -> Result<(UpdatePlan, PathBuf), SelfUpdateError> {
    validate_strict_path(plan_path, true)?;
    let bytes = read_file_bounded_nofollow(plan_path, MAX_METADATA_FILE_BYTES)?;
    let plan: UpdatePlan = serde_json::from_slice(&bytes)?;

    if plan.schema != SELF_UPDATE_PLAN_SCHEMA {
        return Err(SelfUpdateError::InvalidSchema {
            expected: SELF_UPDATE_PLAN_SCHEMA.to_string(),
            actual: plan.schema,
        });
    }
    validate_transaction_id(&plan.transaction_id)?;
    validate_app_name(&plan.app_name)?;
    validate_sha256_hex(&plan.expected_candidate_sha256)?;

    if plan.boot_ack_timeout_secs < MIN_BOOT_ACK_TIMEOUT_SECS
        || plan.boot_ack_timeout_secs > MAX_BOOT_ACK_TIMEOUT_SECS
    {
        return Err(SelfUpdateError::InvalidArgument(format!(
            "boot_ack_timeout_secs {} out of allowed range {}..={}",
            plan.boot_ack_timeout_secs, MIN_BOOT_ACK_TIMEOUT_SECS, MAX_BOOT_ACK_TIMEOUT_SECS
        )));
    }
    if let Some(pid) = plan.host_pid
        && pid <= 1
    {
        return Err(SelfUpdateError::InvalidArgument(format!(
            "plan host_pid must be > 1, got {pid}"
        )));
    }

    validate_strict_path(&plan.target_app_path, true)?;
    validate_strict_path(&plan.staged_candidate_path, true)?;
    validate_strict_path(&plan.backup_root, false)?;
    validate_strict_path(&plan.handoff_path, false)?;
    validate_strict_path(&plan.boot_ack_path, false)?;
    validate_strict_path(&plan.boot_log_path, false)?;

    let state_dir = plan
        .backup_root
        .parent()
        .ok_or_else(|| SelfUpdateError::InvalidPath {
            path: plan.backup_root.clone(),
            reason: "backup_root must reside inside a state_dir".to_string(),
        })?
        .to_path_buf();
    validate_strict_path(&state_dir, true)?;

    // Strictly confine all updater-owned outputs inside `state_dir` so a tampered `plan.json`
    // can never redirect writes/logs/deletions to arbitrary host paths.
    for (label, path) in [
        ("plan_path", plan_path),
        ("staged_candidate_path", plan.staged_candidate_path.as_path()),
        ("backup_root", plan.backup_root.as_path()),
        ("handoff_path", plan.handoff_path.as_path()),
        ("boot_ack_path", plan.boot_ack_path.as_path()),
        ("boot_log_path", plan.boot_log_path.as_path()),
    ] {
        if !path_is_strictly_within(path, &state_dir) {
            return Err(SelfUpdateError::InvalidPath {
                path: path.to_path_buf(),
                reason: format!("{label} must reside inside state_dir '{}'", state_dir.display()),
            });
        }
    }

    if paths_overlap(&plan.target_app_path, &state_dir) {
        return Err(SelfUpdateError::InvalidPath {
            path: plan.target_app_path.clone(),
            reason: "target_app_path must not overlap state_dir".to_string(),
        });
    }
    if paths_are_same_entity(&plan.staged_candidate_path, &plan.target_app_path)?
        || paths_overlap(&plan.staged_candidate_path, &plan.target_app_path)
    {
        return Err(SelfUpdateError::InvalidArgument(
            "staged_candidate_path and target_app_path must be distinct non-overlapping bundles"
                .to_string(),
        ));
    }

    Ok((plan, state_dir))
}

fn try_read_valid_boot_ack(
    boot_ack_path: &Path,
    expected_tx_id: &str,
    candidate_pid: u32,
) -> Result<Option<BootAck>, SelfUpdateError> {
    match fs::symlink_metadata(boot_ack_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SelfUpdateError::SymlinkNotAllowed(
                    boot_ack_path.to_path_buf(),
                ));
            }
            if !meta.is_file() {
                return Ok(None);
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SelfUpdateError::io(
                format!("stat boot_ack '{}'", boot_ack_path.display()),
                e,
            ));
        }
    }

    let bytes = read_file_bounded_nofollow(boot_ack_path, MAX_METADATA_FILE_BYTES)?;
    let Ok(ack) = serde_json::from_slice::<BootAck>(&bytes) else {
        return Ok(None);
    };

    if ack.schema != BOOT_ACK_SCHEMA {
        tracing::warn!(schema = %ack.schema, "ignoring boot_ack with unexpected schema");
        return Ok(None);
    }
    if ack.transaction_id != expected_tx_id {
        tracing::warn!(
            expected = expected_tx_id,
            actual = %ack.transaction_id,
            "ignoring boot_ack with mismatched transaction_id"
        );
        return Ok(None);
    }
    if ack.pid <= 1 || ack.pid == std::process::id() {
        tracing::warn!(pid = ack.pid, "ignoring boot_ack with invalid pid");
        return Ok(None);
    }
    if !is_pid_alive(ack.pid) {
        tracing::warn!(pid = ack.pid, "ignoring boot_ack whose pid is not alive");
        return Ok(None);
    }

    // Prevent spoofing boot_ack with an unrelated long-running system PID:
    // ack.pid must be the spawned candidate process itself or a member of its process group.
    if ack.pid != candidate_pid && process_pgid(ack.pid) != Some(candidate_pid) {
        tracing::warn!(
            ack_pid = ack.pid,
            candidate_pid,
            "ignoring boot_ack from PID outside candidate process group"
        );
        return Ok(None);
    }

    Ok(Some(ack))
}

fn write_json_atomic_0600<T: serde::Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), SelfUpdateError> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_file_atomic_0600(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preflight::prepare_update;
    use crate::types::PrepareUpdateRequest;
    use std::process::Command;

    fn test_workspace_tmp() -> tempfile::TempDir {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("target")
            .join("test-tmp");
        fs::create_dir_all(&base).unwrap();
        tempfile::Builder::new()
            .prefix("engine-unit-")
            .tempdir_in(base)
            .unwrap()
    }

    #[cfg(target_os = "macos")]
    fn compile_tiny_macho(c_src: &str, out_bin: &Path) {
        let src_path = out_bin.with_extension("c");
        fs::write(&src_path, c_src).unwrap();
        let out = Command::new("/usr/bin/cc")
            .arg("-O1")
            .arg(&src_path)
            .arg("-o")
            .arg(out_bin)
            .output()
            .expect("invoke /usr/bin/cc");
        assert!(
            out.status.success(),
            "cc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = fs::remove_file(&src_path);
    }

    #[cfg(target_os = "macos")]
    fn build_app_fixture(bundle_dir: &Path, exec_name: &str, version: &str, c_src: &str) {
        let contents = bundle_dir.join("Contents");
        let macos = contents.join("MacOS");
        fs::create_dir_all(&macos).unwrap();
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>{exec_name}</string>
  <key>CFBundleShortVersionString</key>
  <string>{version}</string>
  <key>CFBundleIdentifier</key>
  <string>io.warpin.test.fixture</string>
</dict>
</plist>
"#
        );
        fs::write(contents.join("Info.plist"), plist).unwrap();
        compile_tiny_macho(c_src, &macos.join(exec_name));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn fast_internal_timeout_rollback_kills_hung_candidate_and_restores_v1() {
        let tmp = test_workspace_tmp();
        let target = tmp.path().join("FastApp.app");
        let candidate = tmp.path().join("FastApp-v2.app");
        let state_dir = tmp.path().join("state");
        let relaunch_marker = tmp.path().join("v1-relaunched.txt");

        let v1_src = format!(
            r#"#include <stdio.h>
int main(int argc, char **argv) {{
    FILE *f = fopen("{}", "w");
    if (f) {{
        for (int i = 1; i < argc; i++) fprintf(f, "%s\n", argv[i]);
        fclose(f);
    }}
    return 0;
}}
"#,
            relaunch_marker.display()
        );
        let v2_hang_src = r#"#include <stdio.h>
#include <unistd.h>
int main(void) {
    fprintf(stderr, "v2 hanging forever before webview ready\n");
    fflush(stderr);
    sleep(30);
    return 0;
}
"#;
        build_app_fixture(&target, "FastApp", "1.0.0", &v1_src);
        build_app_fixture(&candidate, "FastApp", "2.0.0", v2_hang_src);

        let prep = prepare_update(PrepareUpdateRequest {
            candidate_app_path: candidate,
            target_app_path: target.clone(),
            state_dir: state_dir.clone(),
            transaction_id: Some("tx-fast-timeout".to_string()),
            app_name: None,
            previous_version: None,
            target_version: None,
            boot_ack_timeout_secs: Some(5),
            host_pid: None,
            verify_codesign: false,
            session_id: Some("sess-1".to_string()),
            project_id: Some("proj-1".to_string()),
            turn_id: None,
            workspace_path: None,
            summary: Some("timeout test".to_string()),
        })
        .unwrap();

        let outcome = apply_plan_internal(
            &prep.plan_path,
            ApplyRuntimeOptions {
                host_exit_timeout: Duration::from_secs(2),
                sigterm_after: Duration::from_millis(200),
                boot_ack_timeout_override: Some(Duration::from_millis(800)),
            },
        )
        .unwrap();

        match outcome {
            ApplyUpdateOutcome::RolledBack {
                restored_version,
                crash_log_tail,
                rollback_reason,
                ..
            } => {
                assert_eq!(restored_version, "1.0.0");
                assert!(rollback_reason.contains("boot_ack"));
                assert!(
                    crash_log_tail
                        .unwrap_or_default()
                        .contains("v2 hanging forever")
                );
            }
            other => panic!("expected RolledBack, got {other:?}"),
        }

        // Wait briefly for relaunched v1 to write marker file.
        for _ in 0..40 {
            if relaunch_marker.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(relaunch_marker.exists(), "v1 was not relaunched after rollback");

        let handoff = read_and_consume_handoff(&state_dir.join("handoff.json"))
            .unwrap()
            .unwrap();
        assert_eq!(handoff.outcome, HandoffOutcome::RolledBack);
        assert_eq!(handoff.session_id.as_deref(), Some("sess-1"));
        assert!(read_handoff(&state_dir.join("handoff.json")).unwrap().is_none());
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn host_refusing_sigterm_aborts_before_mutating_target() {
        let tmp = test_workspace_tmp();
        let target = tmp.path().join("Stubborn.app");
        let candidate = tmp.path().join("Stubborn-v2.app");
        let state_dir = tmp.path().join("state");
        let ready_file = tmp.path().join("stubborn-ready.txt");

        // Host process installs SIG_IGN for SIGTERM and signals readiness via file before sleeping.
        let stubborn_src = format!(
            r#"#include <signal.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {{
    signal(SIGTERM, SIG_IGN);
    FILE *f = fopen("{}", "w");
    if (f) {{
        fputs("ready\n", f);
        fclose(f);
    }}
    sleep(10);
    return 0;
}}
"#,
            ready_file.display()
        );
        build_app_fixture(&target, "Stubborn", "1.0.0", &stubborn_src);
        build_app_fixture(&candidate, "Stubborn", "2.0.0", &stubborn_src);

        let mut host = Command::new(target.join("Contents/MacOS/Stubborn"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let host_pid = host.id();

        // Wait until SIG_IGN is definitely installed (avoids macOS dyld/amfid first-run startup race).
        for _ in 0..100 {
            if ready_file.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(ready_file.exists(), "stubborn host did not become ready");

        let prep = prepare_update(PrepareUpdateRequest {
            candidate_app_path: candidate,
            target_app_path: target.clone(),
            state_dir: state_dir.clone(),
            transaction_id: Some("tx-stubborn-host".to_string()),
            app_name: None,
            previous_version: None,
            target_version: None,
            boot_ack_timeout_secs: Some(5),
            host_pid: Some(host_pid),
            verify_codesign: false,
            session_id: None,
            project_id: None,
            turn_id: None,
            workspace_path: None,
            summary: None,
        })
        .unwrap();

        let err = apply_plan_internal(
            &prep.plan_path,
            ApplyRuntimeOptions {
                host_exit_timeout: Duration::from_millis(450),
                sigterm_after: Duration::from_millis(100),
                boot_ack_timeout_override: Some(Duration::from_secs(2)),
            },
        )
        .unwrap_err();

        let _ = host.kill();
        let _ = host.wait();

        assert!(matches!(
            err,
            SelfUpdateError::HostStillRunning { pid, .. } if pid == host_pid
        ));
        // Target must still be untouched at v1.0.0!
        assert_eq!(inspect_app_bundle(&target, false).unwrap().version, "1.0.0");
    }
}
