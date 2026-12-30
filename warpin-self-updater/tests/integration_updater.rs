#![cfg(target_os = "macos")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use warpin_self_updater::{
    ApplyUpdateOutcome, BOOT_ACK_SCHEMA, BootAck, HANDOFF_SCHEMA, HandoffEnvelope, HandoffOutcome,
    PlanContextPatch, PrepareUpdateOutcome, PrepareUpdateRequest, SelfUpdateError, StateLockGuard,
    UpdaterStatusSummary, apply_plan, inspect_app_bundle, inspect_status, is_pid_alive,
    patch_plan_context, prepare_update, read_and_consume_handoff,
    read_and_consume_terminal_handoff, read_handoff, rollback_to_last_known_good,
    spawn_detached_updater, write_boot_ack,
};

fn updater_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_warpin-updater"))
}

fn workspace_tempdir(prefix: &str) -> tempfile::TempDir {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("target")
        .join("test-tmp");
    fs::create_dir_all(&base).expect("create target/test-tmp");
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(base)
        .expect("create tempdir under target/test-tmp")
}

fn compile_c_binary(c_src: &str, out_bin: &Path, arch: Option<&str>) {
    let src_path = out_bin.with_extension("c");
    fs::write(&src_path, c_src).expect("write C fixture source");
    let mut cmd = Command::new("/usr/bin/cc");
    cmd.arg("-O1");
    if let Some(a) = arch {
        cmd.arg("-arch").arg(a);
    }
    let output = cmd
        .arg(&src_path)
        .arg("-o")
        .arg(out_bin)
        .output()
        .expect("invoke /usr/bin/cc");
    let _ = fs::remove_file(&src_path);
    assert!(
        output.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn create_app_bundle(
    bundle_path: &Path,
    exec_name: &str,
    version: &str,
    c_src: &str,
    arch: Option<&str>,
) {
    let contents = bundle_path.join("Contents");
    let macos = contents.join("MacOS");
    fs::create_dir_all(&macos).expect("create Contents/MacOS");
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>{exec_name}</string>
  <key>CFBundleShortVersionString</key>
  <string>{version}</string>
  <key>CFBundleVersion</key>
  <string>{version}</string>
  <key>CFBundleIdentifier</key>
  <string>io.warpin.updater.test.{exec_name}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
</dict>
</plist>
"#
    );
    fs::write(contents.join("Info.plist"), plist).expect("write Info.plist");
    compile_c_binary(c_src, &macos.join(exec_name), arch);
}

fn adhoc_codesign(bundle_path: &Path) {
    let out = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(bundle_path)
        .output()
        .expect("invoke /usr/bin/codesign");
    assert!(
        out.status.success(),
        "codesign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// C source for a v1 app that:
/// - when launched with `--host-mode`, traps SIGTERM and exits cleanly (0)
/// - otherwise (when relaunched after rollback) writes its argv to `marker_path` and exits 0.
fn v1_app_c_src(marker_path: &Path) -> String {
    format!(
        r#"#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t stop = 0;
static void on_term(int sig) {{ (void)sig; stop = 1; }}

int main(int argc, char **argv) {{
    int host_mode = 0;
    for (int i = 1; i < argc; i++) {{
        if (strcmp(argv[i], "--host-mode") == 0) host_mode = 1;
    }}
    if (host_mode) {{
        signal(SIGTERM, on_term);
        int ticks = 0;
        while (!stop && ticks < 200) {{
            usleep(50000);
            ticks++;
        }}
        return 0;
    }}
    FILE *f = fopen("{}", "w");
    if (f) {{
        for (int i = 1; i < argc; i++) {{
            fprintf(f, "%s\n", argv[i]);
        }}
        fclose(f);
    }}
    return 0;
}}
"#,
        marker_path.display()
    )
}

/// C source for a healthy v2 app that parses `--self-update-tx=` and `--boot-ack-file=`,
/// atomically writes a valid `BootAck` JSON using its own real PID, and stays alive up to 6s
/// (or exits immediately on SIGTERM).
fn v2_healthy_c_src(version: &str) -> String {
    format!(
        r#"#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t stop = 0;
static void on_term(int sig) {{ (void)sig; stop = 1; }}

int main(int argc, char **argv) {{
    signal(SIGTERM, on_term);
    const char *tx = NULL;
    const char *ack_file = NULL;
    for (int i = 1; i < argc; i++) {{
        if (strncmp(argv[i], "--self-update-tx=", 17) == 0) tx = argv[i] + 17;
        if (strncmp(argv[i], "--boot-ack-file=", 16) == 0) ack_file = argv[i] + 16;
    }}
    if (!tx || !ack_file) {{
        fprintf(stderr, "missing self-update args\n");
        return 2;
    }}
    char tmp_path[1024];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", ack_file, (int)getpid());
    FILE *f = fopen(tmp_path, "w");
    if (!f) {{
        perror("fopen");
        return 3;
    }}
    fprintf(f,
        "{{\"schema\":\"warpin-boot-ack/v1\",\"transaction_id\":\"%s\",\"pid\":%d,\"app_version\":\"{}\",\"started_at\":\"2026-12-30T00:00:00Z\",\"webview_ready_at\":\"2026-12-30T00:00:01Z\"}}",
        tx, (int)getpid());
    fclose(f);
    if (rename(tmp_path, ack_file) != 0) {{
        perror("rename");
        return 4;
    }}
    fprintf(stdout, "v2 boot_ack emitted for %s (pid=%d)\n", tx, (int)getpid());
    fflush(stdout);
    int ticks = 0;
    while (!stop && ticks < 120) {{
        usleep(50000);
        ticks++;
    }}
    return 0;
}}
"#,
        version
    )
}

fn v2_crash_134_c_src() -> &'static str {
    r#"#include <stdio.h>
#include <stdlib.h>

int main(void) {
    fprintf(stderr, "booting broken candidate...\n");
    fprintf(stderr, "FATAL panic: simulated crash\n");
    fflush(stderr);
    return 134;
}
"#
}

fn v2_hang_c_src() -> &'static str {
    r#"#include <stdio.h>
#include <unistd.h>

int main(void) {
    fprintf(stderr, "hung before webview ready\n");
    fflush(stderr);
    sleep(60);
    return 0;
}
"#
}

fn v2_spoofed_ack_c_src() -> &'static str {
    r#"#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *ack_file = NULL;
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--boot-ack-file=", 16) == 0) ack_file = argv[i] + 16;
    }
    if (ack_file) {
        FILE *f = fopen(ack_file, "w");
        if (f) {
            fprintf(f, "{\"schema\":\"warpin-boot-ack/v1\",\"transaction_id\":\"wrong-tx-id\",\"pid\":1,\"app_version\":\"2.0.0\",\"started_at\":\"2026-12-30T00:00:00Z\",\"webview_ready_at\":\"2026-12-30T00:00:01Z\"}");
            fclose(f);
        }
    }
    fprintf(stderr, "wrote spoofed boot_ack and crashing\n");
    fflush(stderr);
    usleep(150000);
    return 42;
}
"#
}

fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    path.exists()
}

fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    !is_pid_alive(pid)
}

#[test]
fn preflight_rejects_symlinks_system_paths_traversal_missing_plist_and_same_bundle() {
    let tmp = workspace_tempdir("preflight-sec-");
    let target = tmp.path().join("Sample.app");
    let candidate = tmp.path().join("Sample-v2.app");
    let state_dir = tmp.path().join("state");
    let marker = tmp.path().join("marker.txt");

    create_app_bundle(&target, "Sample", "1.0.0", &v1_app_c_src(&marker), None);
    create_app_bundle(&candidate, "Sample", "2.0.0", &v2_healthy_c_src("2.0.0"), None);

    // 1. Symlink target rejected
    let symlink_target = tmp.path().join("Symlink.app");
    std::os::unix::fs::symlink(&target, &symlink_target).unwrap();
    let res = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate.clone(),
        target_app_path: symlink_target,
        state_dir: state_dir.clone(),
        transaction_id: None,
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: None,
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    });
    assert!(matches!(res, Err(SelfUpdateError::SymlinkNotAllowed(_))));

    // 2. Protected system path rejected
    let res = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate.clone(),
        target_app_path: PathBuf::from("/System/Library/CoreServices/Finder.app"),
        state_dir: state_dir.clone(),
        transaction_id: None,
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: None,
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    });
    assert!(matches!(res, Err(SelfUpdateError::ProtectedPath(_))));

    // 3. `..` traversal rejected
    let traversal = tmp.path().join("sub").join("..").join("Sample.app");
    let res = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate.clone(),
        target_app_path: traversal,
        state_dir: state_dir.clone(),
        transaction_id: None,
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: None,
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    });
    assert!(matches!(res, Err(SelfUpdateError::InvalidPath { .. })));

    // 4. Missing Info.plist rejected
    let broken_bundle = tmp.path().join("Broken.app");
    fs::create_dir_all(broken_bundle.join("Contents/MacOS")).unwrap();
    let res = prepare_update(PrepareUpdateRequest {
        candidate_app_path: broken_bundle,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: None,
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: None,
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    });
    assert!(matches!(res, Err(SelfUpdateError::InvalidBundle { .. })));

    // 5. CFBundleExecutable path traversal rejected
    let escape_bundle = tmp.path().join("Escape.app");
    fs::create_dir_all(escape_bundle.join("Contents/MacOS")).unwrap();
    fs::write(
        escape_bundle.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>../Info.plist</string></dict></plist>"#,
    )
    .unwrap();
    let res = prepare_update(PrepareUpdateRequest {
        candidate_app_path: escape_bundle,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: None,
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: None,
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    });
    assert!(matches!(res, Err(SelfUpdateError::InvalidBundle { .. })));

    // 6. candidate == target rejected
    let res = prepare_update(PrepareUpdateRequest {
        candidate_app_path: target.clone(),
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: None,
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: None,
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    });
    assert!(matches!(res, Err(SelfUpdateError::InvalidArgument(_))));

    // 7. Wrong Mach-O arch rejected (x86_64 binary on arm64 host, or vice-versa)
    let wrong_arch = if std::env::consts::ARCH == "aarch64" {
        "x86_64"
    } else {
        "arm64"
    };
    let wrong_arch_app = tmp.path().join("WrongArch.app");
    create_app_bundle(
        &wrong_arch_app,
        "Sample",
        "2.0.0",
        &v2_healthy_c_src("2.0.0"),
        Some(wrong_arch),
    );
    let res = prepare_update(PrepareUpdateRequest {
        candidate_app_path: wrong_arch_app,
        target_app_path: target,
        state_dir,
        transaction_id: None,
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: None,
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    });
    assert!(matches!(
        res,
        Err(SelfUpdateError::ArchitectureMismatch { .. })
    ));
}

#[test]
fn apply_rejects_sha256_mismatch_and_tampered_plan_paths() {
    let tmp = workspace_tempdir("tamper-");
    let target = tmp.path().join("Tamper.app");
    let candidate = tmp.path().join("Tamper-v2.app");
    let state_dir = tmp.path().join("state");
    let marker = tmp.path().join("marker.txt");

    create_app_bundle(&target, "Tamper", "1.0.0", &v1_app_c_src(&marker), None);
    create_app_bundle(&candidate, "Tamper", "2.0.0", &v2_healthy_c_src("2.0.0"), None);

    let prep = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: Some("tx-tamper".to_string()),
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: Some(5),
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    })
    .unwrap();

    // Tamper with staged candidate executable bytes after prepare!
    let staged_exec = prep.staged_candidate_path.join("Contents/MacOS/Tamper");
    let mut bytes = fs::read(&staged_exec).unwrap();
    bytes.push(0x90);
    fs::write(&staged_exec, &bytes).unwrap();

    let err = apply_plan(&prep.plan_path).unwrap_err();
    assert!(matches!(err, SelfUpdateError::Sha256Mismatch { .. }));

    // Target bundle must remain completely untouched at v1!
    let target_info = inspect_app_bundle(&target, false).unwrap();
    assert_eq!(target_info.version, "1.0.0");

    // Also verify a tampered plan trying to widen state_dir via `backup_root` (P0)
    // or redirect `boot_ack_path`/`boot_log_path` outside authoritative `state_dir` is rejected.
    let victim_file = tmp.path().join("victim-user-file.txt");
    fs::write(&victim_file, "do-not-delete").unwrap();

    let mut widened_plan = prep.plan.clone();
    widened_plan.backup_root = tmp.path().join("widened-backups");
    widened_plan.boot_ack_path = victim_file.clone();
    widened_plan.boot_log_path = tmp.path().join("outside-escape.log");
    fs::write(
        &prep.plan_path,
        serde_json::to_vec_pretty(&widened_plan).unwrap(),
    )
    .unwrap();
    let err2 = apply_plan(&prep.plan_path).unwrap_err();
    assert!(
        matches!(err2, SelfUpdateError::InvalidPath { .. }),
        "expected InvalidPath on widened backup_root plan, got {err2:?}"
    );
    assert!(
        victim_file.exists(),
        "victim file outside state_dir must never be touched"
    );

    // Also verify a plan placed outside `<state_dir>/plans/` is rejected.
    let misplaced_plan_path = state_dir.join("tx-tamper.json");
    fs::write(
        &misplaced_plan_path,
        serde_json::to_vec_pretty(&prep.plan).unwrap(),
    )
    .unwrap();
    let err3 = apply_plan(&misplaced_plan_path).unwrap_err();
    assert!(matches!(err3, SelfUpdateError::InvalidPath { .. }));
}

#[test]
fn happy_path_detached_updater_swaps_v1_to_v2_and_preserves_lkg() {
    let tmp = workspace_tempdir("happy-detached-");
    let target = tmp.path().join("Astro Test App.app");
    let candidate = tmp.path().join("Astro Test App Candidate.app");
    let state_dir = tmp.path().join("state");
    let marker = tmp.path().join("v1-marker.txt");

    create_app_bundle(&target, "AstroTest", "1.0.0", &v1_app_c_src(&marker), None);
    create_app_bundle(
        &candidate,
        "AstroTest",
        "2.0.0",
        &v2_healthy_c_src("2.0.0"),
        None,
    );

    let v1_sha = inspect_app_bundle(&target, false).unwrap().executable_sha256;
    let v2_sha = inspect_app_bundle(&candidate, true)
        .unwrap()
        .executable_sha256;

    // Launch a real running v1 host process to prove updater waits & signals SIGTERM cleanly.
    let mut host_child: Child = Command::new(target.join("Contents/MacOS/AstroTest"))
        .arg("--host-mode")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn v1 host");
    let host_pid = host_child.id();

    let prep = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: Some("tx-happy-01".to_string()),
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: Some(15),
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    })
    .unwrap();

    // Attach host_pid & conversation context right before commit (same flow as ade.self_update_commit).
    let patched = patch_plan_context(
        &prep.plan_path,
        PlanContextPatch {
            host_pid: Some(host_pid),
            session_id: Some("session-abc".to_string()),
            project_id: Some("project-xyz".to_string()),
            turn_id: Some("turn-42".to_string()),
            workspace_path: Some(tmp.path().to_path_buf()),
            summary: Some("upgrade to 2.0.0".to_string()),
        },
    )
    .unwrap();
    assert_eq!(patched.host_pid, Some(host_pid));

    // Spawn REAL detached `warpin-updater apply --plan <plan_path>`!
    let updater_pid = spawn_detached_updater(&updater_bin(), &prep.plan_path).unwrap();
    assert!(updater_pid > 1);

    // Reap host child in background once SIGTERM exits it.
    let host_status = host_child.wait().expect("wait for v1 host");
    assert!(host_status.success(), "v1 host did not exit cleanly");

    // Wait for detached updater to finish and write terminal handoff.json.
    assert!(
        wait_for_pid_exit(updater_pid, Duration::from_secs(10)),
        "detached updater did not finish in time"
    );

    let handoff = read_handoff(&state_dir.join("handoff.json"))
        .unwrap()
        .expect("handoff.json present");
    assert_eq!(handoff.outcome, HandoffOutcome::Succeeded);
    assert_eq!(handoff.transaction_id, "tx-happy-01");
    assert_eq!(handoff.previous_version, "1.0.0");
    assert_eq!(handoff.target_version, "2.0.0");
    assert_eq!(handoff.session_id.as_deref(), Some("session-abc"));
    assert_eq!(handoff.project_id.as_deref(), Some("project-xyz"));
    assert_eq!(handoff.turn_id.as_deref(), Some("turn-42"));

    // Verify installed bundle is now v2.
    let installed = inspect_app_bundle(&target, true).unwrap();
    assert_eq!(installed.version, "2.0.0");
    assert_eq!(installed.executable_sha256, v2_sha);

    // Verify LastKnownGood preserved v1 cleanly!
    let status = inspect_status(&state_dir).unwrap();
    assert!(!status.lock_held);
    assert!(status.last_known_good_exists);
    let lkg = status.last_known_good.expect("lkg record");
    assert_eq!(lkg.app_version, "1.0.0");
    assert_eq!(lkg.executable_sha256, v1_sha);
    assert_eq!(status.history.len(), 1);
    assert_eq!(status.history[0].outcome, HandoffOutcome::Succeeded);

    // Verify updater log file was created under state_dir/logs/.
    assert!(state_dir.join("logs/tx-happy-01-updater.log").exists());

    // Stop the running v2 candidate cleanly so no background test process lingers.
    let ack_bytes = fs::read(state_dir.join("boot_ack.json")).unwrap();
    let ack: warpin_self_updater::BootAck = serde_json::from_slice(&ack_bytes).unwrap();
    unsafe {
        libc::kill(ack.pid as libc::pid_t, libc::SIGTERM);
    }
    let _ = wait_for_pid_exit(ack.pid, Duration::from_secs(3));

    // Also test manual rollback CLI right after successful upgrade!
    let rb_out = Command::new(updater_bin())
        .args([
            "rollback",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--no-relaunch",
            "--reason",
            "user requested rollback",
            "--json",
        ])
        .output()
        .expect("run warpin-updater rollback");
    assert!(
        rb_out.status.success(),
        "rollback CLI failed: {}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    let restored = inspect_app_bundle(&target, false).unwrap();
    assert_eq!(restored.version, "1.0.0");
    assert_eq!(restored.executable_sha256, v1_sha);

    let rb_handoff = read_and_consume_handoff(&state_dir.join("handoff.json"))
        .unwrap()
        .expect("rollback handoff");
    assert_eq!(rb_handoff.outcome, HandoffOutcome::RolledBack);
    assert_eq!(
        rb_handoff.rollback_reason.as_deref(),
        Some("user requested rollback")
    );
    assert!(read_handoff(&state_dir.join("handoff.json")).unwrap().is_none());

    // Second rollback after LKG already consumed returns LastKnownGoodNotFound cleanly.
    let second_rb = rollback_to_last_known_good(&state_dir, None, false);
    assert!(matches!(
        second_rb,
        Err(SelfUpdateError::LastKnownGoodNotFound(_))
    ));
}

#[test]
fn immediate_crash_rollback_restores_v1_and_captures_crash_log_fast() {
    let tmp = workspace_tempdir("crash-rollback-");
    let target = tmp.path().join("CrashApp.app");
    let candidate = tmp.path().join("CrashApp-v2.app");
    let state_dir = tmp.path().join("state");
    let relaunch_marker = tmp.path().join("v1-relaunched-after-crash.txt");

    create_app_bundle(
        &target,
        "CrashApp",
        "1.0.0",
        &v1_app_c_src(&relaunch_marker),
        None,
    );
    create_app_bundle(&candidate, "CrashApp", "2.0.0", v2_crash_134_c_src(), None);

    let v1_sha = inspect_app_bundle(&target, false).unwrap().executable_sha256;

    // Deliberately use 20s timeout to prove watchdog detects early exit 134 immediately (< 1s)
    // instead of wasting 20s!
    let prep = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: Some("tx-crash-134".to_string()),
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: Some(20),
        host_pid: None,
        verify_codesign: false,
        session_id: Some("sess-crash".to_string()),
        project_id: Some("proj-crash".to_string()),
        turn_id: None,
        workspace_path: None,
        summary: Some("crash rollback test".to_string()),
    })
    .unwrap();

    let started = Instant::now();
    let updater_pid = spawn_detached_updater(&updater_bin(), &prep.plan_path).unwrap();
    assert!(
        wait_for_pid_exit(updater_pid, Duration::from_secs(5)),
        "detached updater should roll back immediately on crash"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "expected immediate crash detection well below 20s timeout, took {elapsed:?}"
    );

    // Restored target must be v1 with original SHA-256!
    let restored = inspect_app_bundle(&target, false).unwrap();
    assert_eq!(restored.version, "1.0.0");
    assert_eq!(restored.executable_sha256, v1_sha);

    // Broken v2 bundle preserved in Failed slot!
    assert!(
        state_dir
            .join("backups/Failed/tx-crash-134/CrashApp.app")
            .is_dir()
    );

    // Relaunched v1 wrote marker with `--self-update-tx=tx-crash-134`!
    assert!(
        wait_for_file(&relaunch_marker, Duration::from_secs(3)),
        "v1 app was not automatically relaunched after crash rollback"
    );
    let marker_text = fs::read_to_string(&relaunch_marker).unwrap();
    assert!(marker_text.contains("--self-update-tx=tx-crash-134"));

    // handoff.json has outcome: RolledBack + crash_log_tail with exact panic line!
    let handoff = read_and_consume_handoff(&state_dir.join("handoff.json"))
        .unwrap()
        .expect("handoff.json");
    assert_eq!(handoff.outcome, HandoffOutcome::RolledBack);
    assert_eq!(handoff.session_id.as_deref(), Some("sess-crash"));
    assert!(
        handoff
            .crash_log_tail
            .as_deref()
            .unwrap_or("")
            .contains("FATAL panic: simulated crash"),
        "missing simulated crash in crash_log_tail: {:?}",
        handoff.crash_log_tail
    );
}

#[test]
fn timeout_rollback_kills_hung_candidate_and_restores_v1_via_cli() {
    let tmp = workspace_tempdir("timeout-cli-");
    let target = tmp.path().join("HangApp.app");
    let candidate = tmp.path().join("HangApp-v2.app");
    let state_dir = tmp.path().join("state");
    let relaunch_marker = tmp.path().join("v1-relaunched-after-timeout.txt");

    create_app_bundle(
        &target,
        "HangApp",
        "1.0.0",
        &v1_app_c_src(&relaunch_marker),
        None,
    );
    create_app_bundle(&candidate, "HangApp", "2.0.0", v2_hang_c_src(), None);

    let prep = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: Some("tx-timeout-5s".to_string()),
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: Some(5),
        host_pid: None,
        verify_codesign: false,
        session_id: Some("sess-timeout".to_string()),
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    })
    .unwrap();

    let output = Command::new(updater_bin())
        .args(["apply", "--plan", prep.plan_path.to_str().unwrap(), "--json"])
        .output()
        .expect("invoke warpin-updater apply");

    // Exit code 2 denotes clean automatic rollback.
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit code 2 on rollback, stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let outcome: ApplyUpdateOutcome =
        serde_json::from_slice(&output.stdout).expect("parse ApplyUpdateOutcome JSON");
    match outcome {
        ApplyUpdateOutcome::RolledBack {
            restored_version,
            crash_log_tail,
            ..
        } => {
            assert_eq!(restored_version, "1.0.0");
            assert!(
                crash_log_tail
                    .as_deref()
                    .unwrap_or("")
                    .contains("hung before webview ready")
            );
        }
        other => panic!("expected RolledBack, got {other:?}"),
    }

    assert!(wait_for_file(&relaunch_marker, Duration::from_secs(3)));
    let restored = inspect_app_bundle(&target, false).unwrap();
    assert_eq!(restored.version, "1.0.0");

    let handoff = read_handoff(&state_dir.join("handoff.json"))
        .unwrap()
        .expect("handoff");
    assert_eq!(handoff.outcome, HandoffOutcome::RolledBack);
}

#[test]
fn spoofed_boot_ack_is_ignored_and_triggers_rollback() {
    let tmp = workspace_tempdir("spoof-ack-");
    let target = tmp.path().join("SpoofApp.app");
    let candidate = tmp.path().join("SpoofApp-v2.app");
    let state_dir = tmp.path().join("state");
    let relaunch_marker = tmp.path().join("v1-relaunched-spoof.txt");

    create_app_bundle(
        &target,
        "SpoofApp",
        "1.0.0",
        &v1_app_c_src(&relaunch_marker),
        None,
    );
    create_app_bundle(&candidate, "SpoofApp", "2.0.0", v2_spoofed_ack_c_src(), None);

    let prep = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: Some("tx-spoof".to_string()),
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: Some(5),
        host_pid: None,
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    })
    .unwrap();

    let outcome = apply_plan(&prep.plan_path).unwrap();
    assert!(matches!(outcome, ApplyUpdateOutcome::RolledBack { .. }));
    assert_eq!(inspect_app_bundle(&target, false).unwrap().version, "1.0.0");
    assert!(wait_for_file(&relaunch_marker, Duration::from_secs(3)));
}

#[test]
fn real_adhoc_codesign_verify_succeeds_and_detects_tampering() {
    let tmp = workspace_tempdir("codesign-real-");
    let target = tmp.path().join("SignedApp.app");
    let candidate = tmp.path().join("SignedApp-v2.app");
    let tampered = tmp.path().join("SignedApp-Tampered.app");
    let state_dir = tmp.path().join("state");
    let marker = tmp.path().join("marker.txt");

    create_app_bundle(&target, "SignedApp", "1.0.0", &v1_app_c_src(&marker), None);
    create_app_bundle(
        &candidate,
        "SignedApp",
        "2.0.0",
        &v2_healthy_c_src("2.0.0"),
        None,
    );
    create_app_bundle(
        &tampered,
        "SignedApp",
        "2.0.1",
        &v2_healthy_c_src("2.0.1"),
        None,
    );

    adhoc_codesign(&target);
    adhoc_codesign(&candidate);
    adhoc_codesign(&tampered);

    // 1. Tamper with Info.plist of signed bundle -> codesign --verify --strict --deep MUST reject!
    let mut plist_text = fs::read_to_string(tampered.join("Contents/Info.plist")).unwrap();
    plist_text.push_str("\n<!-- tampered -->\n");
    fs::write(tampered.join("Contents/Info.plist"), plist_text).unwrap();

    let tampered_res = prepare_update(PrepareUpdateRequest {
        candidate_app_path: tampered,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: Some("tx-tampered-sig".to_string()),
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: Some(10),
        host_pid: None,
        verify_codesign: true,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    });
    assert!(
        matches!(tampered_res, Err(SelfUpdateError::CodesignFailed { .. })),
        "expected CodesignFailed on tampered signed bundle, got {tampered_res:?}"
    );

    // 2. Valid ad-hoc signed bundle passes prepare + ditto + xattr -crs + apply with verify_codesign: true!
    let prep = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: Some("tx-signed-ok".to_string()),
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: Some(10),
        host_pid: None,
        verify_codesign: true,
        session_id: Some("sess-signed".to_string()),
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    })
    .expect("prepare signed bundle");

    let outcome = apply_plan(&prep.plan_path).expect("apply signed bundle");
    match outcome {
        ApplyUpdateOutcome::Succeeded {
            target_version,
            candidate_pid,
            ..
        } => {
            assert_eq!(target_version, "2.0.0");
            unsafe {
                libc::kill(candidate_pid as libc::pid_t, libc::SIGTERM);
            }
            let _ = wait_for_pid_exit(candidate_pid, Duration::from_secs(3));
        }
        other => panic!("expected Succeeded on signed bundle, got {other:?}"),
    }

    assert_eq!(inspect_app_bundle(&target, true).unwrap().version, "2.0.0");
}

#[test]
fn write_boot_ack_and_terminal_handoff_helpers_validate_and_consume() {
    use chrono::Utc;
    use std::os::unix::fs::PermissionsExt;

    let tmp = workspace_tempdir("client-helpers-");
    let ack_path = tmp.path().join("state/boot_ack.json");
    let handoff_path = tmp.path().join("state/handoff.json");

    // Reject invalid pid <= 1
    let bad_pid_ack = BootAck::new("tx-ack-1", 1, "2.0.0", Utc::now());
    assert!(matches!(
        write_boot_ack(&ack_path, &bad_pid_ack),
        Err(SelfUpdateError::InvalidArgument(_))
    ));

    // Reject wrong schema
    let mut bad_schema_ack = BootAck::new("tx-ack-1", std::process::id(), "2.0.0", Utc::now());
    bad_schema_ack.schema = "wrong/v1".to_string();
    assert!(matches!(
        write_boot_ack(&ack_path, &bad_schema_ack),
        Err(SelfUpdateError::InvalidSchema { .. })
    ));

    // Valid boot_ack writes atomically with 0600 permissions
    let good_ack = BootAck::new("tx-ack-1", std::process::id(), "2.0.0", Utc::now());
    write_boot_ack(&ack_path, &good_ack).unwrap();
    assert_eq!(good_ack.schema, BOOT_ACK_SCHEMA);
    let mode = fs::symlink_metadata(&ack_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Non-terminal LaunchingCandidate handoff is NOT consumed by read_and_consume_terminal_handoff
    let now = Utc::now();
    let launching = HandoffEnvelope {
        schema: HANDOFF_SCHEMA.to_string(),
        transaction_id: "tx-ack-1".to_string(),
        previous_version: "1.0.0".to_string(),
        target_version: "2.0.0".to_string(),
        outcome: HandoffOutcome::LaunchingCandidate,
        session_id: Some("sess-1".to_string()),
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
        crash_log_tail: None,
        rollback_reason: None,
        created_at: now,
        updated_at: now,
    };
    fs::write(&handoff_path, serde_json::to_vec_pretty(&launching).unwrap()).unwrap();
    let peeked = read_and_consume_terminal_handoff(&handoff_path)
        .unwrap()
        .unwrap();
    assert_eq!(peeked.outcome, HandoffOutcome::LaunchingCandidate);
    assert!(handoff_path.exists(), "LaunchingCandidate must not be consumed");

    // Terminal Succeeded handoff IS atomically consumed
    let mut succeeded = launching;
    succeeded.outcome = HandoffOutcome::Succeeded;
    fs::write(&handoff_path, serde_json::to_vec_pretty(&succeeded).unwrap()).unwrap();
    let consumed = read_and_consume_terminal_handoff(&handoff_path)
        .unwrap()
        .unwrap();
    assert_eq!(consumed.outcome, HandoffOutcome::Succeeded);
    assert!(!handoff_path.exists(), "terminal handoff must be consumed");
    assert!(read_and_consume_handoff(&handoff_path).unwrap().is_none());
}

#[test]
fn cli_prepare_status_lock_contention_and_tampered_lkg_rejection() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = workspace_tempdir("cli-prepare-lock-");
    let target = tmp.path().join("CliApp.app");
    let candidate = tmp.path().join("CliApp-v2.app");
    let state_dir = tmp.path().join("state");
    let marker = tmp.path().join("marker.txt");

    create_app_bundle(&target, "CliApp", "1.0.0", &v1_app_c_src(&marker), None);
    create_app_bundle(&candidate, "CliApp", "2.0.0", &v2_healthy_c_src("2.0.0"), None);

    // 1. Run `warpin-updater prepare --json`
    let prep_out = Command::new(updater_bin())
        .args([
            "prepare",
            "--candidate",
            candidate.to_str().unwrap(),
            "--target",
            target.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--tx-id",
            "tx-cli-prep",
            "--boot-ack-timeout-secs",
            "12",
            "--no-verify-codesign",
            "--session-id",
            "sess-cli",
            "--json",
        ])
        .output()
        .expect("run warpin-updater prepare");
    assert!(
        prep_out.status.success(),
        "prepare CLI failed: {}",
        String::from_utf8_lossy(&prep_out.stderr)
    );
    let prep: PrepareUpdateOutcome =
        serde_json::from_slice(&prep_out.stdout).expect("parse PrepareUpdateOutcome JSON");
    assert_eq!(prep.transaction_id, "tx-cli-prep");
    assert_eq!(prep.plan.boot_ack_timeout_secs, 12);

    // Verify plan.json has strict 0600 permissions
    let plan_mode = fs::symlink_metadata(&prep.plan_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(plan_mode, 0o600);

    // 2. While lock is held, `status --json` reports `lock_held: true` and `apply_plan` fails with LockContended
    let lock = StateLockGuard::try_acquire(&state_dir).unwrap();
    let status_out = Command::new(updater_bin())
        .args(["status", "--state-dir", state_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run warpin-updater status");
    assert!(status_out.status.success());
    let status: UpdaterStatusSummary =
        serde_json::from_slice(&status_out.stdout).expect("parse UpdaterStatusSummary JSON");
    assert!(status.lock_held);
    assert_eq!(
        status.latest_plan.as_ref().map(|p| p.transaction_id.as_str()),
        Some("tx-cli-prep")
    );

    let contended = apply_plan(&prep.plan_path).unwrap_err();
    assert!(matches!(contended, SelfUpdateError::LockContended(_)));
    drop(lock);

    // 3. Apply cleanly, then tamper with LastKnownGood backup -> manual rollback MUST reject with Sha256Mismatch!
    let applied = apply_plan(&prep.plan_path).unwrap();
    let (cand_pid, lkg_backup_path) = match applied {
        ApplyUpdateOutcome::Succeeded {
            candidate_pid,
            last_known_good,
            ..
        } => (candidate_pid, last_known_good.backup_app_path),
        other => panic!("expected Succeeded, got {other:?}"),
    };
    unsafe {
        libc::kill(cand_pid as libc::pid_t, libc::SIGTERM);
    }
    let _ = wait_for_pid_exit(cand_pid, Duration::from_secs(3));

    let lkg_exec = lkg_backup_path.join("Contents/MacOS/CliApp");
    let mut bytes = fs::read(&lkg_exec).unwrap();
    bytes.push(0x41);
    fs::write(&lkg_exec, &bytes).unwrap();

    let rb_err = rollback_to_last_known_good(&state_dir, None, false).unwrap_err();
    assert!(matches!(rb_err, SelfUpdateError::Sha256Mismatch { .. }));
    // Target must remain untouched at v2.0.0 when tampered LKG is rejected!
    assert_eq!(inspect_app_bundle(&target, true).unwrap().version, "2.0.0");
}

#[test]
fn security_regressions_unicode_volfs_overflow_pid_mismatched_host_and_readonly_status() {
    let tmp = workspace_tempdir("sec-reg-");
    let target = tmp.path().join("GuardApp.app");
    let candidate = tmp.path().join("GuardApp-v2.app");
    let state_dir = tmp.path().join("state");
    let marker = tmp.path().join("marker.txt");

    create_app_bundle(&target, "GuardApp", "1.0.0", &v1_app_c_src(&marker), None);
    create_app_bundle(
        &candidate,
        "GuardApp",
        "2.0.0",
        &v2_healthy_c_src("2.0.0"),
        None,
    );

    // 1. APFS Unicode case-folding (`/ſystem/...`) and `/.vol/...` rejected by prepare_update
    for bypass in [
        "/\u{017f}ystem/Library/CoreServices/Finder.app",
        "/.vol/16777220/2",
        "/Application\u{017f}",
    ] {
        let res = prepare_update(PrepareUpdateRequest {
            candidate_app_path: candidate.clone(),
            target_app_path: PathBuf::from(bypass),
            state_dir: state_dir.clone(),
            transaction_id: None,
            app_name: None,
            previous_version: None,
            target_version: None,
            boot_ack_timeout_secs: None,
            host_pid: None,
            verify_codesign: false,
            session_id: None,
            project_id: None,
            turn_id: None,
            workspace_path: None,
            summary: None,
        });
        assert!(
            matches!(res, Err(SelfUpdateError::ProtectedPath(_))),
            "expected ProtectedPath for {bypass}, got {res:?}"
        );
    }

    // 2. Non-mutating inspect_status on existing empty state_dir must NOT create updater.lock
    fs::create_dir_all(&state_dir).unwrap();
    let empty_status = inspect_status(&state_dir).unwrap();
    assert!(!empty_status.lock_held);
    assert!(
        !state_dir.join(StateLockGuard::LOCK_FILE_NAME).exists(),
        "inspect_status must not create updater.lock"
    );

    // 3. `u32::MAX` overflow PID rejected by prepare_update
    let bad_pid = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate.clone(),
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: Some("tx-bad-pid".to_string()),
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: Some(5),
        host_pid: Some(u32::MAX),
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    });
    assert!(matches!(bad_pid, Err(SelfUpdateError::InvalidArgument(_))));

    // 4. Mismatched `host_pid` (an unrelated `/bin/sleep` process) must NEVER receive SIGTERM!
    let mut unrelated = Command::new("/bin/sleep")
        .arg("15")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn unrelated sleep");
    let unrelated_pid = unrelated.id();

    let prep = prepare_update(PrepareUpdateRequest {
        candidate_app_path: candidate,
        target_app_path: target.clone(),
        state_dir: state_dir.clone(),
        transaction_id: Some("tx-unrelated-host".to_string()),
        app_name: None,
        previous_version: None,
        target_version: None,
        boot_ack_timeout_secs: Some(10),
        host_pid: Some(unrelated_pid),
        verify_codesign: false,
        session_id: None,
        project_id: None,
        turn_id: None,
        workspace_path: None,
        summary: None,
    })
    .unwrap();

    // Because `/bin/sleep` does NOT reside inside `GuardApp.app`, host_started_at_us is NOT captured
    // and apply_plan MUST NOT signal `/bin/sleep`!
    assert!(prep.plan.host_started_at_us.is_none());

    let applied = apply_plan(&prep.plan_path).unwrap();
    let cand_pid = match applied {
        ApplyUpdateOutcome::Succeeded { candidate_pid, .. } => candidate_pid,
        other => panic!("expected Succeeded, got {other:?}"),
    };

    // Unrelated `/bin/sleep` process MUST still be alive!
    assert!(
        unrelated.try_wait().unwrap().is_none() && is_pid_alive(unrelated_pid),
        "unrelated host_pid process must NEVER be signaled with SIGTERM"
    );

    // Clean up both processes.
    let _ = unrelated.kill();
    let _ = unrelated.wait();
    unsafe {
        libc::kill(cand_pid as libc::pid_t, libc::SIGTERM);
    }
    let _ = wait_for_pid_exit(cand_pid, Duration::from_secs(3));
}
