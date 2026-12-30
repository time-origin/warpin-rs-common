use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::json;
use tracing_subscriber::EnvFilter;
use warpin_self_updater::{
    ApplyUpdateOutcome, PrepareUpdateRequest, SelfUpdateError, apply_plan, inspect_status,
    prepare_update, rollback_to_last_known_good_with_reason,
};

const USAGE: &str = r#"warpin-updater — detached anti-brick atomic self-updater CLI

USAGE:
  warpin-updater prepare --candidate <app> --target <app> --state-dir <dir> [OPTIONS]
  warpin-updater apply --plan <path> [--json]
  warpin-updater rollback --state-dir <dir> [--host-pid <pid>] [--reason <text>] [--no-relaunch] [--json]
  warpin-updater status --state-dir <dir> [--json]

PREPARE OPTIONS:
  --candidate <path>              Path to newly built candidate app bundle (.app on macOS, app dir on Windows)
  --target <path>                 Path to installed target app bundle (.app on macOS, app dir on Windows)
  --state-dir <dir>               Updater state directory
  --tx-id <id>                    Optional explicit transaction ID
  --app-name <name>               Optional app stem override
  --previous-version <ver>        Optional previous version override
  --target-version <ver>          Optional target version override
  --boot-ack-timeout-secs <secs>  Watchdog timeout (clamped 5..=60, default 20)
  --host-pid <pid>                Running host PID to wait for before swap
  --no-verify-codesign            Skip code signature verification (codesign / Authenticode; dev/test only)
  --session-id <id>               Optional conversation session_id for handoff
  --project-id <id>               Optional project_id for handoff
  --turn-id <id>                  Optional turn_id for handoff
  --workspace-path <path>         Optional workspace path for handoff
  --summary <text>                Optional summary text for handoff
  --json                          Emit machine-readable JSON to stdout

EXIT CODES:
  0  Command succeeded (including `apply` with valid candidate boot_ack)
  2  `apply` detected candidate failure/timeout and completed automatic rollback
  1  Command failed with an error
"#;

fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();

    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!("warpin-updater {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let json_mode = args.iter().any(|a| a == "--json");
    match dispatch(&args) {
        Ok(code) => code,
        Err(err) => {
            if json_mode {
                let payload = json!({
                    "ok": false,
                    "error": err.to_string(),
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_default());
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::from(1)
        }
    }
}

fn dispatch(args: &[String]) -> Result<ExitCode, SelfUpdateError> {
    let subcmd = args[0].as_str();
    let rest = &args[1..];
    match subcmd {
        "prepare" => cmd_prepare(rest),
        "apply" => cmd_apply(rest),
        "rollback" => cmd_rollback(rest),
        "status" => cmd_status(rest),
        other => Err(SelfUpdateError::InvalidArgument(format!(
            "unknown subcommand '{other}' (expected prepare, apply, rollback, or status)"
        ))),
    }
}

fn cmd_prepare(args: &[String]) -> Result<ExitCode, SelfUpdateError> {
    let mut candidate: Option<PathBuf> = None;
    let mut target: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut transaction_id: Option<String> = None;
    let mut app_name: Option<String> = None;
    let mut previous_version: Option<String> = None;
    let mut target_version: Option<String> = None;
    let mut boot_ack_timeout_secs: Option<u64> = None;
    let mut host_pid: Option<u32> = None;
    let mut verify_codesign = true;
    let mut session_id: Option<String> = None;
    let mut project_id: Option<String> = None;
    let mut turn_id: Option<String> = None;
    let mut workspace_path: Option<PathBuf> = None;
    let mut summary: Option<String> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--candidate" => candidate = Some(PathBuf::from(next_val(args, &mut i, "--candidate")?)),
            "--target" => target = Some(PathBuf::from(next_val(args, &mut i, "--target")?)),
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(args, &mut i, "--state-dir")?)),
            "--tx-id" => transaction_id = Some(next_val(args, &mut i, "--tx-id")?),
            "--app-name" => app_name = Some(next_val(args, &mut i, "--app-name")?),
            "--previous-version" => {
                previous_version = Some(next_val(args, &mut i, "--previous-version")?)
            }
            "--target-version" => {
                target_version = Some(next_val(args, &mut i, "--target-version")?)
            }
            "--boot-ack-timeout-secs" => {
                let raw = next_val(args, &mut i, "--boot-ack-timeout-secs")?;
                boot_ack_timeout_secs = Some(raw.parse::<u64>().map_err(|_| {
                    SelfUpdateError::InvalidArgument(format!(
                        "invalid integer for --boot-ack-timeout-secs: '{raw}'"
                    ))
                })?);
            }
            "--host-pid" => {
                let raw = next_val(args, &mut i, "--host-pid")?;
                host_pid = Some(raw.parse::<u32>().map_err(|_| {
                    SelfUpdateError::InvalidArgument(format!(
                        "invalid integer for --host-pid: '{raw}'"
                    ))
                })?);
            }
            "--no-verify-codesign" => verify_codesign = false,
            "--session-id" => session_id = Some(next_val(args, &mut i, "--session-id")?),
            "--project-id" => project_id = Some(next_val(args, &mut i, "--project-id")?),
            "--turn-id" => turn_id = Some(next_val(args, &mut i, "--turn-id")?),
            "--workspace-path" => {
                workspace_path = Some(PathBuf::from(next_val(args, &mut i, "--workspace-path")?))
            }
            "--summary" => summary = Some(next_val(args, &mut i, "--summary")?),
            "--json" => json_mode = true,
            flag => {
                return Err(SelfUpdateError::InvalidArgument(format!(
                    "unexpected flag for prepare: '{flag}'"
                )));
            }
        }
        i += 1;
    }

    let req = PrepareUpdateRequest {
        candidate_app_path: candidate
            .ok_or_else(|| SelfUpdateError::InvalidArgument("missing required --candidate".into()))?,
        target_app_path: target
            .ok_or_else(|| SelfUpdateError::InvalidArgument("missing required --target".into()))?,
        state_dir: state_dir
            .ok_or_else(|| SelfUpdateError::InvalidArgument("missing required --state-dir".into()))?,
        transaction_id,
        app_name,
        previous_version,
        target_version,
        boot_ack_timeout_secs,
        host_pid,
        verify_codesign,
        session_id,
        project_id,
        turn_id,
        workspace_path,
        summary,
    };

    let outcome = prepare_update(req)?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "prepared transaction {} ({} -> {}), plan: {}",
            outcome.transaction_id,
            outcome.previous_version,
            outcome.target_version,
            outcome.plan_path.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_apply(args: &[String]) -> Result<ExitCode, SelfUpdateError> {
    let mut plan_path: Option<PathBuf> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--plan" => plan_path = Some(PathBuf::from(next_val(args, &mut i, "--plan")?)),
            "--json" => json_mode = true,
            flag => {
                return Err(SelfUpdateError::InvalidArgument(format!(
                    "unexpected flag for apply: '{flag}'"
                )));
            }
        }
        i += 1;
    }

    let plan_path =
        plan_path.ok_or_else(|| SelfUpdateError::InvalidArgument("missing required --plan".into()))?;
    let outcome = apply_plan(&plan_path)?;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        match &outcome {
            ApplyUpdateOutcome::Succeeded {
                transaction_id,
                previous_version,
                target_version,
                candidate_pid,
                ..
            } => {
                println!(
                    "update {} succeeded ({} -> {}, pid {})",
                    transaction_id, previous_version, target_version, candidate_pid
                );
            }
            ApplyUpdateOutcome::RolledBack {
                transaction_id,
                restored_version,
                rollback_reason,
                ..
            } => {
                println!(
                    "update {} rolled back to {}: {}",
                    transaction_id, restored_version, rollback_reason
                );
            }
        }
    }

    match outcome {
        ApplyUpdateOutcome::Succeeded { .. } => Ok(ExitCode::SUCCESS),
        ApplyUpdateOutcome::RolledBack { .. } => Ok(ExitCode::from(2)),
    }
}

fn cmd_rollback(args: &[String]) -> Result<ExitCode, SelfUpdateError> {
    let mut state_dir: Option<PathBuf> = None;
    let mut host_pid: Option<u32> = None;
    let mut reason: Option<String> = None;
    let mut relaunch = true;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(args, &mut i, "--state-dir")?)),
            "--host-pid" => {
                let raw = next_val(args, &mut i, "--host-pid")?;
                host_pid = Some(raw.parse::<u32>().map_err(|_| {
                    SelfUpdateError::InvalidArgument(format!(
                        "invalid integer for --host-pid: '{raw}'"
                    ))
                })?);
            }
            "--reason" => reason = Some(next_val(args, &mut i, "--reason")?),
            "--no-relaunch" => relaunch = false,
            "--json" => json_mode = true,
            flag => {
                return Err(SelfUpdateError::InvalidArgument(format!(
                    "unexpected flag for rollback: '{flag}'"
                )));
            }
        }
        i += 1;
    }

    let state_dir = state_dir
        .ok_or_else(|| SelfUpdateError::InvalidArgument("missing required --state-dir".into()))?;
    let outcome = rollback_to_last_known_good_with_reason(
        &state_dir,
        host_pid,
        relaunch,
        reason.as_deref(),
    )?;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!(
            "rollback {} restored {} to {}",
            outcome.transaction_id,
            outcome.restored_version,
            outcome.target_app_path.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_status(args: &[String]) -> Result<ExitCode, SelfUpdateError> {
    let mut state_dir: Option<PathBuf> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(next_val(args, &mut i, "--state-dir")?)),
            "--json" => json_mode = true,
            flag => {
                return Err(SelfUpdateError::InvalidArgument(format!(
                    "unexpected flag for status: '{flag}'"
                )));
            }
        }
        i += 1;
    }

    let state_dir = state_dir
        .ok_or_else(|| SelfUpdateError::InvalidArgument("missing required --state-dir".into()))?;
    let status = inspect_status(&state_dir)?;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        println!(
            "state_dir: {}\nlock_held: {}\nlast_known_good_exists: {}\nhistory_entries: {}",
            status.state_dir.display(),
            status.lock_held,
            status.last_known_good_exists,
            status.history.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn next_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, SelfUpdateError> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| SelfUpdateError::InvalidArgument(format!("missing value for {flag}")))
}
