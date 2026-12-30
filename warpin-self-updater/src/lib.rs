//! `warpin-self-updater` — macOS-first anti-brick atomic self-updater library and
//! detached `warpin-updater` CLI.
//!
//! # Core Architecture
//! 1. **Pre-flight & staging ([`prepare_update`])**: validates non-symlink entity `.app`
//!    bundles, rejects protected OS paths and traversal, verifies Mach-O host architecture,
//!    computes executable SHA-256, runs `/usr/bin/codesign --verify --strict --deep`, stages
//!    via `ditto -X` + `xattr -c -r -s`, re-verifies post-staging integrity, and atomically
//!    persists `plan.json` (`0600`) under an exclusive `flock` state lock.
//! 2. **Detached apply & `boot_ack` watchdog ([`spawn_detached_updater`], [`apply_plan`])**:
//!    runs in a separate `setsid()` OS session, waits cleanly for `host_pid` exit, atomically
//!    backs up the installed bundle to `LastKnownGood`, swaps the candidate into place,
//!    launches the candidate in its own process group, and monitors `boot_ack.json` for up to
//!    `20s` (clamped `5..=60s`). On early crash or timeout, it automatically terminates the
//!    candidate process group, restores `LastKnownGood`, captures a bounded (`<= 8 KiB`)
//!    UTF-8-safe `crash_log_tail` into `handoff.json`, and relaunches the restored host app.
//! 3. **Client integration helpers**: desktop apps call [`write_boot_ack`],
//!    [`read_and_consume_handoff`], [`read_and_consume_terminal_handoff`], [`read_handoff`],
//!    [`rollback_to_last_known_good`], and [`inspect_status`].

pub mod bundle;
pub mod engine;
pub mod error;
pub mod fs_utils;
pub mod preflight;
pub mod process;
pub mod types;

pub use bundle::{
    AppBundleInfo, CPU_TYPE_ARM64, CPU_TYPE_X86_64, compute_file_sha256_nofollow,
    inspect_app_bundle, verify_codesign, verify_macho_host_arch,
};
pub use engine::{
    apply_plan, inspect_status, patch_plan_context, read_and_consume_handoff,
    read_and_consume_terminal_handoff, read_handoff, rollback_to_last_known_good,
    rollback_to_last_known_good_with_reason, spawn_detached_rollback, spawn_detached_updater,
    write_boot_ack,
};
pub use error::SelfUpdateError;
pub use fs_utils::{
    StateLockGuard, ensure_parent_dir_for_validated_child, read_bounded_tail_utf8,
    validate_strict_path,
};
pub use preflight::prepare_update;
pub use process::is_pid_alive;
pub use types::{
    ApplyUpdateOutcome, BOOT_ACK_SCHEMA, BootAck, DEFAULT_BOOT_ACK_TIMEOUT_SECS,
    DEFAULT_HOST_EXIT_TIMEOUT_SECS, HANDOFF_SCHEMA, HandoffEnvelope, HandoffOutcome,
    LastKnownGoodRecord, MAX_BOOT_ACK_TIMEOUT_SECS, MAX_CRASH_LOG_TAIL_BYTES, MAX_HISTORY_ENTRIES,
    MIN_BOOT_ACK_TIMEOUT_SECS, PlanContextPatch, PrepareUpdateOutcome, PrepareUpdateRequest,
    RollbackOutcome, SELF_UPDATE_PLAN_SCHEMA, UpdateHistoryEntry, UpdatePlan,
    UpdaterStatusSummary, WATCHDOG_POLL_INTERVAL_MS, clamp_boot_ack_timeout_secs,
    validate_app_name, validate_sha256_hex, validate_transaction_id,
};
