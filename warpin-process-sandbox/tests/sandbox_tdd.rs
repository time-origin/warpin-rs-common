#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use axum::{Router, routing::get};
#[cfg(unix)]
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio_util::sync::CancellationToken;
use warpin_process_sandbox::TerminalMode;
#[cfg(unix)]
use warpin_process_sandbox::{
    ERR_CONCURRENCY_LIMIT_EXCEEDED, ERR_NON_LOOPBACK_PROBE_FORBIDDEN, ERR_PROBE_PROCESS_EXITED,
    ERR_PROCESS_NOT_FOUND, ERR_STDIN_CLOSED, ERR_STDIN_DISABLED, ERR_STDIN_PAYLOAD_TOO_LARGE,
    ERR_UNSUPPORTED_FOR_PIPE, IsolationMode, LogStream, LogStreamFilter, MAX_STDIN_WRITE_BYTES,
    ProcessState, PtySize, ReadyProbeSpec, SandboxLimits, SandboxProcessManager, SandboxSpawnSpec,
    TerminationKind, is_pid_alive,
};

#[cfg(unix)]
#[tokio::test]
async fn grandchild_tree_kill_and_descendant_pids_within_two_seconds() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-tree".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "sleep 60 & child=$!; echo GRANDCHILD_PID=$child; wait".into(),
            ],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: false,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let ready = mgr
        .wait_ready(
            &handle.process_id,
            ReadyProbeSpec::LogRegex {
                pattern: r"GRANDCHILD_PID=\d+".into(),
                stream: LogStreamFilter::Stdout,
            },
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let matched = ready.matched_line.expect("matched GRANDCHILD_PID line");
    let grandchild_pid: u32 = matched
        .trim()
        .strip_prefix("GRANDCHILD_PID=")
        .unwrap()
        .parse()
        .unwrap();

    assert!(is_pid_alive(handle.pid));
    assert!(is_pid_alive(grandchild_pid));

    // descendant_pids() must enumerate BOTH root parent and background grandchild.
    let descendants = mgr.descendant_pids(&handle.process_id).unwrap();
    assert!(
        descendants.contains(&handle.pid),
        "descendants {descendants:?} missing parent pid {}",
        handle.pid
    );
    assert!(
        descendants.contains(&grandchild_pid),
        "descendants {descendants:?} missing grandchild pid {grandchild_pid}"
    );

    let stop_started = Instant::now();
    let outcome = mgr.stop(&handle.process_id, false).await.unwrap();
    let elapsed = stop_started.elapsed();

    assert!(outcome.stopped);
    assert!(
        outcome.killed_pids_count >= 2,
        "expected >= 2 killed pids, got {}",
        outcome.killed_pids_count
    );
    assert!(
        elapsed <= Duration::from_secs(2),
        "stop exceeded 2s budget: {elapsed:?}"
    );

    // Allow kernel a tiny moment to complete reaping after SIGKILL.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!is_pid_alive(handle.pid), "parent pid still alive");
    assert!(!is_pid_alive(grandchild_pid), "grandchild pid still alive");
}

#[cfg(unix)]
#[tokio::test]
async fn drop_manager_cleans_up_active_process_groups() {
    let tmp = tempfile::tempdir().unwrap();
    let grandchild_pid: u32;
    let parent_pid: u32;

    {
        let mgr = SandboxProcessManager::default();
        let handle = mgr
            .start(SandboxSpawnSpec {
                session_key: "sess-drop".into(),
                workdir: tmp.path().to_path_buf(),
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    "sleep 60 & child=$!; echo DROP_CHILD=$child; wait".into(),
                ],
                env: BTreeMap::new(),
                allocate_port: false,
                isolation_mode: IsolationMode::StandardProcessGroup,
                isolated_home: false,
                extra_deny_write_paths: Vec::new(),
                max_lifetime_secs: None,
                ..SandboxSpawnSpec::default()
            })
            .await
            .unwrap();

        let ready = mgr
            .wait_ready(
                &handle.process_id,
                ReadyProbeSpec::LogRegex {
                    pattern: r"DROP_CHILD=\d+".into(),
                    stream: LogStreamFilter::Stdout,
                },
                5_000,
                CancellationToken::new(),
            )
            .await
            .unwrap();

        parent_pid = handle.pid;
        grandchild_pid = ready
            .matched_line
            .unwrap()
            .trim()
            .strip_prefix("DROP_CHILD=")
            .unwrap()
            .parse()
            .unwrap();
        assert!(is_pid_alive(grandchild_pid));
        // `mgr` drops here at scope end!
    }

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !is_pid_alive(grandchild_pid),
        "grandchild leaked after SandboxProcessManager Drop"
    );
    // Parent may be briefly zombie until init reaps or already gone; ensure not live after short wait.
    let deadline = Instant::now() + Duration::from_secs(1);
    while is_pid_alive(parent_pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !is_pid_alive(parent_pid),
        "parent leaked after SandboxProcessManager Drop"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn live_process_ring_buffer_overflow_cjk_is_utf8_safe() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::new(SandboxLimits {
        ring_buffer_bytes: 2 * 1024 * 1024,
        ..SandboxLimits::default()
    });

    // Generate > 2.6 MiB of multi-byte UTF-8 CJK output quickly via POSIX awk.
    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-cjk".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/usr/bin/awk".into(),
            args: vec![
                "BEGIN { s=\"中文日志测试数据🚀\"; for (k=0;k<6;k++) s=s s; for (i=1;i<=1800;i++) printf(\"line=%04d %s\\n\", i, s) }".into(),
            ],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: false,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let exit = mgr
        .wait_ready(
            &handle.process_id,
            ReadyProbeSpec::ExitZero,
            15_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(exit.ready);
    assert_eq!(exit.exit_code, Some(0));

    let mut cursor = Some(0u64);
    let mut last_seq = 0u64;
    let mut total_entries = 0usize;
    let mut dropped;
    loop {
        let slice = mgr
            .read_logs(
                &handle.process_id,
                cursor,
                Some(32 * 1024),
                LogStreamFilter::Stdout,
            )
            .unwrap();
        dropped = slice.dropped_bytes;
        for entry in &slice.entries {
            assert!(entry.seq > last_seq);
            last_seq = entry.seq;
            assert!(entry.text.contains("中文日志测试数据🚀"));
            total_entries += 1;
        }
        if !slice.truncated {
            break;
        }
        cursor = Some(slice.next_cursor);
    }

    assert!(
        dropped > 0,
        "expected >2 MiB output to overflow ring buffer"
    );
    assert!(total_entries > 0);
}

#[cfg(unix)]
#[tokio::test]
async fn ready_probes_http_tcp_logregex_exitzero_early_exit_and_ssrf_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    // 1. Spin up a real loopback Axum HTTP server.
    let app = Router::new().route("/health", get(|| async { "ok" }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Long-lived dummy process so probes check against live process state.
    let svc = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-probes".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "echo 'BOOTING'; echo 'SERVER_READY_OK'; sleep 30".into(),
            ],
            env: BTreeMap::new(),
            allocate_port: true,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: false,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();
    assert!(svc.allocated_port.unwrap_or(0) > 0);

    // LogRegex probe succeeds.
    let regex_res = mgr
        .wait_ready(
            &svc.process_id,
            ReadyProbeSpec::LogRegex {
                pattern: "SERVER_READY_OK".into(),
                stream: LogStreamFilter::Stdout,
            },
            3_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(regex_res.ready);
    assert_eq!(regex_res.matched_line.as_deref(), Some("SERVER_READY_OK"));

    // TcpConnect probe succeeds on loopback.
    let tcp_res = mgr
        .wait_ready(
            &svc.process_id,
            ReadyProbeSpec::TcpConnect {
                host: "127.0.0.1".into(),
                port: addr.port(),
            },
            3_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(tcp_res.ready);

    // HttpGet probe succeeds on loopback.
    let http_res = mgr
        .wait_ready(
            &svc.process_id,
            ReadyProbeSpec::HttpGet {
                url: format!("http://127.0.0.1:{}/health", addr.port()),
                expected_status_ranges: vec![(200, 299)],
            },
            3_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(http_res.ready);
    assert_eq!(http_res.http_status, Some(200));

    // Reject non-loopback HttpGet URLs cleanly without making outbound requests.
    for bad_url in ["https://example.com", "http://10.0.0.1:8080/health"] {
        let err = mgr
            .wait_ready(
                &svc.process_id,
                ReadyProbeSpec::HttpGet {
                    url: bad_url.into(),
                    expected_status_ranges: vec![(200, 299)],
                },
                2_000,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ERR_NON_LOOPBACK_PROBE_FORBIDDEN);
    }

    mgr.stop(&svc.process_id, true).await.unwrap();
    server_task.abort();

    // 2. Early exit fails IMMEDIATELY with tail logs instead of waiting for 10s timeout.
    let crash = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-probes".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "echo 'FATAL_BOOT_ERROR_42' >&2; exit 7".into()],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: false,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let started = Instant::now();
    let err = mgr
        .wait_ready(
            &crash.process_id,
            ReadyProbeSpec::TcpConnect {
                host: "127.0.0.1".into(),
                port: 1,
            },
            10_000,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ERR_PROBE_PROCESS_EXITED);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "early exit should fail immediately, took {:?}",
        started.elapsed()
    );
    assert!(
        err.tail_logs()
            .unwrap_or("")
            .contains("FATAL_BOOT_ERROR_42"),
        "tail logs missing crash diagnostic: {:?}",
        err.tail_logs()
    );

    // 3. ExitZero succeeds for zero exit.
    let cli_ok = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-probes".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "echo \"PORT=$PORT SANDBOX=$WARPIN_SANDBOX_PORT TMP=$TMPDIR\"".into(),
            ],
            env: BTreeMap::new(),
            allocate_port: true,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: false,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();
    let ok_res = mgr
        .wait_ready(
            &cli_ok.process_id,
            ReadyProbeSpec::ExitZero,
            3_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(ok_res.exit_code, Some(0));
    let expected_port = format!("PORT={}", cli_ok.allocated_port.unwrap());
    assert!(ok_res.tail_logs.contains(&expected_port));
}

#[cfg(unix)]
#[tokio::test]
async fn concurrency_cap_rejects_fifth_process_and_enforces_hard_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default(); // default cap = 4

    let mut ids = Vec::new();
    for _ in 0..4 {
        let h = mgr
            .start(SandboxSpawnSpec {
                session_key: "sess-cap".into(),
                workdir: tmp.path().to_path_buf(),
                program: "/bin/sleep".into(),
                args: vec!["30".into()],
                env: BTreeMap::new(),
                allocate_port: false,
                isolation_mode: IsolationMode::StandardProcessGroup,
                isolated_home: false,
                extra_deny_write_paths: Vec::new(),
                max_lifetime_secs: None,
                ..SandboxSpawnSpec::default()
            })
            .await
            .unwrap();
        ids.push(h.process_id);
    }

    // 5th concurrent process must be cleanly rejected.
    let err = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-cap".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sleep".into(),
            args: vec!["30".into()],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: false,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ERR_CONCURRENCY_LIMIT_EXCEEDED);

    // Stopping session frees all slots.
    let stopped = mgr.stop_session("sess-cap").await;
    assert_eq!(stopped.len(), 4);
    assert!(stopped.iter().all(|o| o.stopped));
    assert!(
        mgr.list(Some("sess-cap"))
            .iter()
            .all(|s| s.state == ProcessState::Stopped)
    );

    // Verify hard cap clamping even when caller passes excessive values.
    let clamped = SandboxProcessManager::new(SandboxLimits {
        max_concurrent_processes: 99,
        max_global_concurrent_processes: Some(999),
        max_log_read_bytes: 999_999_999,
        ..SandboxLimits::default()
    });
    assert_eq!(clamped.limits().max_concurrent_processes, 8);
    assert_eq!(clamped.limits().effective_global_limit(), 8);
    assert_eq!(clamped.limits().max_log_read_bytes, 128 * 1024);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_seatbelt_allows_workdir_and_denies_protected_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let workdir = tmp.path().join("workspace");
    let denied_dir = tmp.path().join("protected-secret");
    std::fs::create_dir_all(&workdir).unwrap();
    std::fs::create_dir_all(&denied_dir).unwrap();

    let mgr = SandboxProcessManager::default();

    // 1. Writing inside `workdir` and `$TMPDIR` must succeed.
    let allowed = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-seatbelt".into(),
            workdir: workdir.clone(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "echo ok > allowed.txt && echo tmpok > \"$TMPDIR/t.txt\"".into(),
            ],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StrictSeatbeltMacOs,
            isolated_home: false,
            extra_deny_write_paths: vec![denied_dir.clone()],
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let ok = mgr
        .wait_ready(
            &allowed.process_id,
            ReadyProbeSpec::ExitZero,
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(ok.exit_code, Some(0));
    assert_eq!(
        std::fs::read_to_string(workdir.join("allowed.txt"))
            .unwrap()
            .trim(),
        "ok"
    );

    // 2. Writing into `extra_deny_write_paths` directory must be DENIED by macOS Seatbelt.
    let denied_target = denied_dir.join("pwned.txt");
    let blocked = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-seatbelt".into(),
            workdir: workdir.clone(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                format!("echo bad > '{}'", denied_target.display()),
            ],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StrictSeatbeltMacOs,
            isolated_home: false,
            extra_deny_write_paths: vec![denied_dir.clone()],
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let err = mgr
        .wait_ready(
            &blocked.process_id,
            ReadyProbeSpec::ExitZero,
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ERR_PROBE_PROCESS_EXITED);
    assert!(
        !denied_target.exists(),
        "Seatbelt failed to block write to denied directory!"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_trapping_process_tree_escalates_to_sigkill_within_two_seconds() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    // Parent traps SIGTERM and ignores it; background grandchild sleeps 60s.
    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-sigterm-trap".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "trap '' TERM; (trap '' TERM; sleep 60) & child=$!; echo TRAP_CHILD=$child; while true; do sleep 1; done".into(),
            ],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: false,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let ready = mgr
        .wait_ready(
            &handle.process_id,
            ReadyProbeSpec::LogRegex {
                pattern: r"TRAP_CHILD=\d+".into(),
                stream: LogStreamFilter::Stdout,
            },
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let grandchild_pid: u32 = ready
        .matched_line
        .unwrap()
        .trim()
        .strip_prefix("TRAP_CHILD=")
        .unwrap()
        .parse()
        .unwrap();

    let started = Instant::now();
    let outcome = mgr.stop(&handle.process_id, false).await.unwrap();
    let elapsed = started.elapsed();

    assert!(outcome.stopped);
    assert!(outcome.forced_sigkill, "expected SIGKILL escalation");
    assert!(
        elapsed <= Duration::from_secs(2),
        "SIGKILL escalation exceeded 2s budget: {elapsed:?}"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!is_pid_alive(handle.pid));
    assert!(!is_pid_alive(grandchild_pid));
}

#[cfg(unix)]
#[tokio::test]
async fn stream_filter_and_probe_cancellation_work_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-streams".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "echo OUT_LINE; echo ERR_LINE >&2; sleep 30".into(),
            ],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: true,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    mgr.wait_ready(
        &handle.process_id,
        ReadyProbeSpec::LogRegex {
            pattern: "ERR_LINE".into(),
            stream: LogStreamFilter::Stderr,
        },
        3_000,
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let only_err = mgr
        .read_logs(&handle.process_id, None, None, LogStreamFilter::Stderr)
        .unwrap();
    assert!(only_err.entries.iter().any(|e| e.text == "ERR_LINE"));
    assert!(only_err.entries.iter().all(|e| e.text != "OUT_LINE"));

    // Verify CancellationToken cancels wait_ready cleanly.
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_trigger.cancel();
    });
    let err = mgr
        .wait_ready(
            &handle.process_id,
            ReadyProbeSpec::LogRegex {
                pattern: "NEVER_PRINTED".into(),
                stream: LogStreamFilter::All,
            },
            10_000,
            cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), warpin_process_sandbox::ERR_PROBE_CANCELLED);

    mgr.stop(&handle.process_id, true).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn parallel_starts_enforce_concurrency_cap_without_toctou_race() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default(); // cap = 4

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let m = mgr.clone();
        let dir = tmp.path().to_path_buf();
        set.spawn(async move {
            m.start(SandboxSpawnSpec {
                session_key: "sess-parallel".into(),
                workdir: dir,
                program: "/bin/sleep".into(),
                args: vec!["30".into()],
                env: BTreeMap::new(),
                allocate_port: false,
                isolation_mode: IsolationMode::StandardProcessGroup,
                isolated_home: false,
                extra_deny_write_paths: Vec::new(),
                max_lifetime_secs: None,
                ..SandboxSpawnSpec::default()
            })
            .await
        });
    }

    let mut ok_count = 0usize;
    let mut cap_err_count = 0usize;
    while let Some(res) = set.join_next().await {
        match res.unwrap() {
            Ok(_) => ok_count += 1,
            Err(e) if e.code() == ERR_CONCURRENCY_LIMIT_EXCEEDED => cap_err_count += 1,
            Err(other) => panic!("unexpected start error: {other}"),
        }
    }
    assert_eq!(
        ok_count, 4,
        "exact concurrency cap must hold under parallel starts"
    );
    assert_eq!(cap_err_count, 8);

    let stopped = mgr.stop_session("sess-parallel").await;
    assert_eq!(stopped.len(), 4);
}

#[cfg(unix)]
#[tokio::test]
async fn early_parent_exit_orphan_grandchild_is_reaped_and_repeated_stop_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    // Parent exits immediately after spawning a detached background `sleep 60` in the same PGID.
    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-orphan".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "sleep 60 >/dev/null 2>&1 & echo ORPHAN_PID=$!".into(),
            ],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: false,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let ready = mgr
        .wait_ready(
            &handle.process_id,
            ReadyProbeSpec::LogRegex {
                pattern: r"ORPHAN_PID=\d+".into(),
                stream: LogStreamFilter::Stdout,
            },
            3_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let orphan_pid: u32 = ready
        .matched_line
        .unwrap()
        .trim()
        .strip_prefix("ORPHAN_PID=")
        .unwrap()
        .parse()
        .unwrap();

    // Wait briefly so parent `sh` finishes exiting and is reaped.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        is_pid_alive(orphan_pid),
        "orphan grandchild should still be running"
    );

    // stop_session MUST still find and terminate the uncleaned PGID orphan!
    let outcomes = mgr.stop_session("sess-orphan").await;
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].stopped);

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !is_pid_alive(orphan_pid),
        "orphan grandchild leaked after stop_session"
    );

    // Calling stop(..., true) and descendant_pids() after tree cleanup must short-circuit safely.
    let second_stop = mgr.stop(&handle.process_id, true).await.unwrap();
    assert!(second_stop.stopped);
    assert_eq!(second_stop.killed_pids_count, 0);
    assert!(mgr.descendant_pids(&handle.process_id).unwrap().is_empty());
}

#[cfg(unix)]
fn python3_program() -> String {
    if std::path::Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3".to_string()
    } else {
        "python3".to_string()
    }
}

#[cfg(unix)]
async fn wait_for_terminal_state(
    mgr: &SandboxProcessManager,
    process_id: &str,
    timeout: Duration,
) -> warpin_process_sandbox::ProcessSummary {
    let deadline = Instant::now() + timeout;
    loop {
        let summary = mgr.get(process_id).expect("process summary should exist");
        if !summary.state.is_active() {
            return summary;
        }
        assert!(
            Instant::now() < deadline,
            "process '{process_id}' stayed Running past {timeout:?}: {summary:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn pipe_stdin_write_eof_validation_and_readonly_screen_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    // 1. Pipe process with enable_stdin = true computes sum from piped stdin upon EOF.
    let sum_proc = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-stdin".into(),
            workdir: tmp.path().to_path_buf(),
            program: python3_program(),
            args: vec![
                "-u".into(),
                "-c".into(),
                "import sys; nums = [int(x) for x in sys.stdin.read().split()]; print(f'\\x1b[32mSUM={sum(nums)}\\x1b[0m')".into(),
            ],
            enable_stdin: true,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    assert_eq!(sum_proc.terminal_mode, TerminalMode::Pipe);
    assert!(sum_proc.stdin_open);

    // Cross-session isolation must reject mismatched session_key on all 4 new methods.
    assert_eq!(
        mgr.write_stdin("wrong-sess", &sum_proc.process_id, b"1\n", false)
            .await
            .unwrap_err()
            .code(),
        ERR_PROCESS_NOT_FOUND
    );
    assert_eq!(
        mgr.resize_pty("wrong-sess", &sum_proc.process_id, 80, 24)
            .await
            .unwrap_err()
            .code(),
        ERR_PROCESS_NOT_FOUND
    );
    assert_eq!(
        mgr.read_terminal_screen("wrong-sess", &sum_proc.process_id)
            .await
            .unwrap_err()
            .code(),
        ERR_PROCESS_NOT_FOUND
    );
    assert_eq!(
        mgr.read_metrics("wrong-sess", &sum_proc.process_id)
            .await
            .unwrap_err()
            .code(),
        ERR_PROCESS_NOT_FOUND
    );

    // Oversized write (> 64 KiB) rejected cleanly before touching stdin.
    let too_big = vec![b'a'; MAX_STDIN_WRITE_BYTES + 1];
    assert_eq!(
        mgr.write_stdin("sess-stdin", &sum_proc.process_id, &too_big, false)
            .await
            .unwrap_err()
            .code(),
        ERR_STDIN_PAYLOAD_TOO_LARGE
    );

    // resize_pty on Pipe process returns structured ERR_UNSUPPORTED_FOR_PIPE.
    assert_eq!(
        mgr.resize_pty("sess-stdin", &sum_proc.process_id, 100, 30)
            .await
            .unwrap_err()
            .code(),
        ERR_UNSUPPORTED_FOR_PIPE
    );

    // Stream two chunks and close stdin (EOF).
    let w1 = mgr
        .write_stdin("sess-stdin", &sum_proc.process_id, b"10\n20\n", false)
        .await
        .unwrap();
    assert_eq!(w1.bytes_written, 6);
    assert!(w1.stdin_open);
    assert!(!w1.closed_stdin);

    let w2 = mgr
        .write_stdin("sess-stdin", &sum_proc.process_id, b"12\n", true)
        .await
        .unwrap();
    assert_eq!(w2.bytes_written, 3);
    assert!(!w2.stdin_open);
    assert!(w2.closed_stdin);

    // Writing after EOF must fail with ERR_STDIN_CLOSED.
    assert_eq!(
        mgr.write_stdin("sess-stdin", &sum_proc.process_id, b"99\n", false)
            .await
            .unwrap_err()
            .code(),
        ERR_STDIN_CLOSED
    );

    let ready = mgr
        .wait_ready(
            &sum_proc.process_id,
            ReadyProbeSpec::ExitZero,
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(ready.exit_code, Some(0));

    // Read-only Pipe screen summary must strip ANSI escape codes while preserving ansi_lines.
    let screen = mgr
        .read_terminal_screen("sess-stdin", &sum_proc.process_id)
        .await
        .unwrap();
    assert_eq!(screen.terminal_mode, TerminalMode::Pipe);
    assert!(!screen.alternate_screen);
    assert!(
        screen.plain_text.contains("SUM=42"),
        "expected ANSI-stripped SUM=42, got: {:?}",
        screen.plain_text
    );
    assert!(
        !screen.plain_text.contains('\x1b'),
        "plain_text should not retain ANSI escapes: {:?}",
        screen.plain_text
    );
    assert!(
        screen.ansi_lines.iter().any(|l| l.contains("\x1b[32m")),
        "ansi_lines should preserve original ANSI formatting: {:?}",
        screen.ansi_lines
    );

    let summary = mgr.get(&sum_proc.process_id).unwrap();
    assert!(!summary.stdin_open);
    assert_eq!(summary.state, ProcessState::Exited);
    assert_eq!(
        summary.termination_reason.as_ref().map(|r| r.kind),
        Some(TerminationKind::NormalExit)
    );

    // 2. Pipe process with default enable_stdin = false must reject write_stdin with ERR_STDIN_DISABLED.
    let no_stdin = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-stdin".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sleep".into(),
            args: vec!["10".into()],
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();
    assert!(!no_stdin.stdin_open);
    assert_eq!(
        mgr.write_stdin("sess-stdin", &no_stdin.process_id, b"hi\n", false)
            .await
            .unwrap_err()
            .code(),
        ERR_STDIN_DISABLED
    );
    mgr.stop(&no_stdin.process_id, true).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn pty_interactive_vt100_redraws_resize_sigwinch_ctrl_c_and_eot() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    // Interactive TUI Python script:
    // - Enters alternate screen, draws initial frame with SCORE: 10 and terminal size
    // - On SIGWINCH, redraws row 2 with RESIZED=<cols>x<rows>
    // - On receiving line 'inc', redraws row 1 with SCORE: 42
    // - On SIGINT (Ctrl+C), prints BYE_SIGINT and exits cleanly with code 0
    let tui_script = r#"
import os, signal, sys

state = {"score": 10}

def draw(tag="INIT"):
    sz = os.get_terminal_size(0)
    sys.stdout.write(
        f"\x1b[2J\x1b[1;1HSCORE: {state['score']}\x1b[2;1HSIZE={sz.columns}x{sz.lines} TAG={tag}\x1b[3;1HREADY\n"
    )
    sys.stdout.flush()

def on_winch(signum, frame):
    draw("WINCH")

def on_int(signum, frame):
    sys.stdout.write("\x1b[?1049lBYE_SIGINT\n")
    sys.stdout.flush()
    sys.exit(0)

signal.signal(signal.SIGWINCH, on_winch)
signal.signal(signal.SIGINT, on_int)

sys.stdout.write("\x1b[?1049h")
draw("INIT")

while True:
    try:
        line = sys.stdin.readline()
    except KeyboardInterrupt:
        on_int(signal.SIGINT, None)
    if not line:
        break
    if line.strip() == "inc":
        state["score"] = 42
        draw("INC")
"#;

    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-pty".into(),
            workdir: tmp.path().to_path_buf(),
            program: python3_program(),
            args: vec!["-u".into(), "-c".into(), tui_script.into()],
            terminal_mode: TerminalMode::Pty { cols: 60, rows: 16 },
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    assert_eq!(
        handle.terminal_mode,
        TerminalMode::Pty { cols: 60, rows: 16 }
    );
    assert!(handle.stdin_open);

    // Wait for initial render via vt100 screen.
    let deadline = Instant::now() + Duration::from_secs(5);
    let initial_screen = loop {
        let snap = mgr
            .read_terminal_screen("sess-pty", &handle.process_id)
            .await
            .unwrap();
        if snap.plain_text.contains("SCORE: 10") && snap.plain_text.contains("SIZE=60x16") {
            break snap;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for initial PTY render: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(initial_screen.alternate_screen);
    assert_eq!(initial_screen.cols, 60);
    assert_eq!(initial_screen.rows, 16);
    assert_eq!(initial_screen.lines.len(), 16);
    assert_eq!(initial_screen.ansi_lines.len(), 16);

    // Verify PTY stream also flows into RingLogBuffer tagged as LogStream::Pty.
    let pty_logs = mgr
        .read_logs(&handle.process_id, None, None, LogStreamFilter::Pty)
        .unwrap();
    assert!(!pty_logs.entries.is_empty());
    assert!(pty_logs.entries.iter().all(|e| e.stream == LogStream::Pty));

    // Send interactive command and verify in-place vt100 redraw.
    mgr.write_stdin("sess-pty", &handle.process_id, b"inc\n", false)
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap = mgr
            .read_terminal_screen("sess-pty", &handle.process_id)
            .await
            .unwrap();
        if snap.plain_text.contains("SCORE: 42") && snap.plain_text.contains("TAG=INC") {
            assert!(!snap.plain_text.contains("SCORE: 10"));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for PTY redraw: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Resize PTY and verify clamping + TIOCSWINSZ + SIGWINCH delivery + vt100 resize.
    let resized = mgr
        .resize_pty("sess-pty", &handle.process_id, 100, 30)
        .await
        .unwrap();
    assert_eq!(
        resized,
        PtySize {
            cols: 100,
            rows: 30
        }
    );
    assert_eq!(
        mgr.get(&handle.process_id).unwrap().terminal_mode,
        TerminalMode::Pty {
            cols: 100,
            rows: 30
        }
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap = mgr
            .read_terminal_screen("sess-pty", &handle.process_id)
            .await
            .unwrap();
        if snap.cols == 100
            && snap.rows == 30
            && snap.plain_text.contains("SIZE=100x30")
            && snap.plain_text.contains("TAG=WINCH")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for SIGWINCH redraw: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Send Ctrl+C (\x03) and verify child receives SIGINT and exits cleanly.
    mgr.write_stdin("sess-pty", &handle.process_id, b"\x03", false)
        .await
        .unwrap();

    let final_summary =
        wait_for_terminal_state(&mgr, &handle.process_id, Duration::from_secs(5)).await;
    assert_eq!(final_summary.state, ProcessState::Exited);
    assert_eq!(final_summary.exit_code, Some(0));
    assert!(!final_summary.stdin_open);

    tokio::time::sleep(Duration::from_millis(60)).await;
    let final_screen = mgr
        .read_terminal_screen("sess-pty", &handle.process_id)
        .await
        .unwrap();
    assert!(!final_screen.alternate_screen);
    assert!(
        final_screen.plain_text.contains("BYE_SIGINT"),
        "expected BYE_SIGINT on main screen: {:?}",
        final_screen.plain_text
    );
    assert!(!is_pid_alive(handle.pid));

    // Verify PTY close_stdin = true sends EOT (\x04) cleanly.
    let eot_proc = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-pty".into(),
            workdir: tmp.path().to_path_buf(),
            program: python3_program(),
            args: vec![
                "-u".into(),
                "-c".into(),
                "import sys; data = sys.stdin.read(); print('EOT_LEN=' + str(len(data.strip())))"
                    .into(),
            ],
            terminal_mode: TerminalMode::pty_default(),
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;
    let w = mgr
        .write_stdin("sess-pty", &eot_proc.process_id, b"hello\n", true)
        .await
        .unwrap();
    assert!(w.closed_stdin);
    assert!(!w.stdin_open);

    let eot_exit = mgr
        .wait_ready(
            &eot_proc.process_id,
            ReadyProbeSpec::ExitZero,
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(eot_exit.exit_code, Some(0));
    let eot_screen = mgr
        .read_terminal_screen("sess-pty", &eot_proc.process_id)
        .await
        .unwrap();
    assert!(
        eot_screen.plain_text.contains("EOT_LEN=5"),
        "expected EOT_LEN=5 in PTY screen: {:?}",
        eot_screen.plain_text
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_seatbelt_is_compatible_with_pty_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let workdir = tmp.path().join("workspace");
    let denied_dir = tmp.path().join("denied");
    std::fs::create_dir_all(&workdir).unwrap();
    std::fs::create_dir_all(&denied_dir).unwrap();

    let mgr = SandboxProcessManager::default();
    let denied_file = denied_dir.join("blocked.txt");

    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-pty-seatbelt".into(),
            workdir: workdir.clone(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                format!(
                    "tty >/dev/null && echo ok > allowed.txt && (echo bad > '{}' 2>/dev/null && echo BREACH || echo DENIED_OK)",
                    denied_file.display()
                ),
            ],
            isolation_mode: IsolationMode::StrictSeatbeltMacOs,
            extra_deny_write_paths: vec![denied_dir.clone()],
            terminal_mode: TerminalMode::pty_default(),
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let ready = mgr
        .wait_ready(
            &handle.process_id,
            ReadyProbeSpec::ExitZero,
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(ready.exit_code, Some(0));
    assert!(workdir.join("allowed.txt").exists());
    assert!(!denied_file.exists());

    let screen = mgr
        .read_terminal_screen("sess-pty-seatbelt", &handle.process_id)
        .await
        .unwrap();
    assert!(
        screen.plain_text.contains("DENIED_OK"),
        "expected DENIED_OK in Seatbelt PTY screen: {:?}",
        screen.plain_text
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn memory_circuit_breaker_terminates_tree_with_zero_orphans() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    // Spawn a process with a background sleep grandchild and allocate ~80 MiB of touched RAM.
    let script = r#"
import subprocess, time
child = subprocess.Popen(["/bin/sleep", "60"])
print(f"MEM_CHILD={child.pid}", flush=True)
buf = bytearray(80 * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = 1
print("ALLOC_DONE", flush=True)
time.sleep(30)
"#;

    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-mem".into(),
            workdir: tmp.path().to_path_buf(),
            program: python3_program(),
            args: vec!["-u".into(), "-c".into(), script.into()],
            max_memory_mb: Some(32),
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    // Wait briefly until grandchild PID is logged (or circuit breaker already tripped).
    let mut grandchild_pid: Option<u32> = None;
    let wait_started = Instant::now();
    let summary = loop {
        if grandchild_pid.is_none()
            && let Ok(logs) = mgr.read_logs(&handle.process_id, None, None, LogStreamFilter::Stdout)
        {
            for e in logs.entries {
                if let Some(rest) = e.text.trim().strip_prefix("MEM_CHILD=") {
                    grandchild_pid = rest.parse::<u32>().ok();
                }
            }
        }
        let s = mgr.get(&handle.process_id).unwrap();
        if !s.state.is_active() {
            break s;
        }
        assert!(
            wait_started.elapsed() <= Duration::from_secs(2),
            "memory circuit breaker exceeded 2s budget: {s:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    assert_eq!(summary.state, ProcessState::ResourceLimitExceeded);
    assert!(
        wait_started.elapsed() <= Duration::from_secs(2),
        "memory circuit breaker took {:?} (> 2s)",
        wait_started.elapsed()
    );
    let reason = summary
        .termination_reason
        .as_ref()
        .expect("termination_reason must be recorded");
    assert_eq!(reason.kind, TerminationKind::MemoryLimitExceeded);
    assert_eq!(reason.limit_value, 32 * 1024 * 1024);
    assert!(
        reason.observed_value > reason.limit_value,
        "observed RSS {} must exceed limit {}",
        reason.observed_value,
        reason.limit_value
    );

    let metrics = mgr
        .read_metrics("sess-mem", &handle.process_id)
        .await
        .unwrap();
    assert_eq!(metrics.state, ProcessState::ResourceLimitExceeded);
    assert_eq!(metrics.limits.max_memory_mb, 32);
    assert!(metrics.usage.peak_rss_bytes > 32 * 1024 * 1024);
    assert_eq!(
        metrics.termination_reason.as_ref().map(|r| r.kind),
        Some(TerminationKind::MemoryLimitExceeded)
    );

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !is_pid_alive(handle.pid),
        "root PID still alive after memory kill"
    );
    if let Some(gc) = grandchild_pid {
        assert!(
            !is_pid_alive(gc),
            "grandchild PID {gc} leaked after memory circuit breaker"
        );
    }
    assert!(mgr.descendant_pids(&handle.process_id).unwrap().is_empty());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn cpu_time_circuit_breaker_terminates_spinner_within_two_seconds_of_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    let started = Instant::now();
    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-cpu".into(),
            workdir: tmp.path().to_path_buf(),
            program: python3_program(),
            args: vec![
                "-c".into(),
                "x = 0\nwhile True:\n    x = (x + 1) & 0xFFFF".into(),
            ],
            max_cpu_time_secs: Some(1),
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let summary = wait_for_terminal_state(&mgr, &handle.process_id, Duration::from_secs(6)).await;
    let total_elapsed = started.elapsed();

    assert_eq!(summary.state, ProcessState::ResourceLimitExceeded);
    let reason = summary
        .termination_reason
        .as_ref()
        .expect("termination_reason must be recorded");
    assert_eq!(reason.kind, TerminationKind::CpuTimeLimitExceeded);
    assert_eq!(reason.limit_value, 1_000);
    assert!(reason.observed_value > 1_000);
    assert!(
        total_elapsed <= Duration::from_secs(4),
        "expected 1s CPU limit to trip and kill quickly, took {total_elapsed:?}"
    );

    let metrics = mgr
        .read_metrics("sess-cpu", &handle.process_id)
        .await
        .unwrap();
    assert!(metrics.usage.cpu_time_ms > 1_000);
    assert_eq!(metrics.limits.max_cpu_time_secs, 1);

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(!is_pid_alive(handle.pid));
    assert!(mgr.descendant_pids(&handle.process_id).unwrap().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn tree_process_count_circuit_breaker_terminates_fork_burst_with_zero_orphans() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    let started = Instant::now();
    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-fork".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "for i in 1 2 3 4 5 6 7 8; do sleep 60 & echo FORK_PID=$!; done; wait".into(),
            ],
            max_tree_processes: Some(4),
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let summary = wait_for_terminal_state(&mgr, &handle.process_id, Duration::from_secs(2)).await;
    let elapsed = started.elapsed();

    assert_eq!(summary.state, ProcessState::ResourceLimitExceeded);
    let reason = summary
        .termination_reason
        .as_ref()
        .expect("termination_reason must be recorded");
    assert_eq!(reason.kind, TerminationKind::TreeProcessLimitExceeded);
    assert_eq!(reason.limit_value, 4);
    assert!(
        reason.observed_value > 4,
        "observed process count {} should exceed 4",
        reason.observed_value
    );
    assert!(
        elapsed <= Duration::from_secs(2),
        "tree process circuit breaker exceeded 2s budget: {elapsed:?}"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !is_pid_alive(handle.pid),
        "root PID still alive after fork kill"
    );
    assert!(mgr.descendant_pids(&handle.process_id).unwrap().is_empty());

    let logs = mgr
        .read_logs(&handle.process_id, None, None, LogStreamFilter::Stdout)
        .unwrap();
    for entry in logs.entries {
        if let Some(pid_s) = entry.text.trim().strip_prefix("FORK_PID=")
            && let Ok(child_pid) = pid_s.parse::<u32>()
        {
            assert!(
                !is_pid_alive(child_pid),
                "forked child PID {child_pid} leaked after TreeProcessLimitExceeded"
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn resource_limits_hard_caps_and_read_metrics_are_non_bypassable() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::new(SandboxLimits {
        max_memory_mb: 99_999,
        max_cpu_time_secs: 99_999,
        max_tree_processes: 999,
        ..SandboxLimits::default()
    });
    assert_eq!(mgr.limits().max_memory_mb, 8192);
    assert_eq!(mgr.limits().max_cpu_time_secs, 3600);
    assert_eq!(mgr.limits().max_tree_processes, 128);

    // Lower manager limits cannot be bypassed by higher per-spawn overrides.
    let tight = SandboxProcessManager::new(SandboxLimits {
        max_memory_mb: 512,
        max_cpu_time_secs: 60,
        max_tree_processes: 8,
        ..SandboxLimits::default()
    });
    let handle = tight
        .start(SandboxSpawnSpec {
            session_key: "sess-metrics".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/sleep".into(),
            args: vec!["10".into()],
            max_memory_mb: Some(4096),
            max_cpu_time_secs: Some(1800),
            max_tree_processes: Some(64),
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let snap = tight
        .read_metrics("sess-metrics", &handle.process_id)
        .await
        .unwrap();
    assert_eq!(snap.limits.max_memory_mb, 512);
    assert_eq!(snap.limits.max_cpu_time_secs, 60);
    assert_eq!(snap.limits.max_tree_processes, 8);
    assert!(snap.usage.process_count >= 1);
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    assert!(snap.usage.rss_bytes > 0);

    let summary = tight.get(&handle.process_id).unwrap();
    assert!(summary.resource_usage.is_some());
    assert_eq!(summary.terminal_mode, TerminalMode::Pipe);
    assert!(!summary.stdin_open);

    tight.stop(&handle.process_id, true).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn pty_preserves_isolated_pgid_fd_cloexec_and_sub_2s_grandchild_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    // Verify inside PTY child:
    // 1) PGID == PID and SID == PID (isolated process group + new session via setsid)
    // 2) Only standard fds 0/1/2 (plus python's own internal fds, zero leaked PTY master fd)
    // 3) Spawn a SIGTERM-trapping grandchild `sleep 60` and verify mgr.stop() cleans all <= 2s
    let script = r#"
import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
pid = os.getpid()
pgid = os.getpgrp()
sid = os.getsid(0)
is_tty = os.isatty(0) and os.isatty(1)
# Check that no unexpected extra TTY master descriptors leaked into low fd slots 3..16
leaked = []
for fd in range(3, 16):
    try:
        os.fstat(fd)
        if os.isatty(fd):
            leaked.append(fd)
    except OSError:
        pass
child = subprocess.Popen(["/bin/sh", "-c", "trap '' TERM; sleep 60"])
print(f"PTY_META pid={pid} pgid={pgid} sid={sid} tty={is_tty} leaked={len(leaked)} child={child.pid}", flush=True)
while True:
    time.sleep(1)
"#;

    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-pty-iso".into(),
            workdir: tmp.path().to_path_buf(),
            program: python3_program(),
            args: vec!["-u".into(), "-c".into(), script.into()],
            terminal_mode: TerminalMode::pty_default(),
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let ready = mgr
        .wait_ready(
            &handle.process_id,
            ReadyProbeSpec::LogRegex {
                pattern: r"PTY_META pid=\d+ pgid=\d+ sid=\d+ tty=True leaked=0 child=\d+".into(),
                stream: LogStreamFilter::Pty,
            },
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let line = ready.matched_line.expect("PTY_META line");
    assert!(
        line.contains(&format!(
            "pid={} pgid={} sid={}",
            handle.pid, handle.pid, handle.pid
        )),
        "expected PGID == SID == PID ({}), got: {line}",
        handle.pid
    );
    let child_pid: u32 = line
        .split("child=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(is_pid_alive(child_pid));

    let stop_started = Instant::now();
    let outcome = mgr.stop(&handle.process_id, false).await.unwrap();
    let elapsed = stop_started.elapsed();
    assert!(outcome.stopped);
    assert!(outcome.forced_sigkill);
    assert!(
        elapsed <= Duration::from_secs(2),
        "PTY grandchild cleanup exceeded 2s: {elapsed:?}"
    );

    assert!(!is_pid_alive(handle.pid));
    assert!(!is_pid_alive(child_pid));
    assert!(mgr.descendant_pids(&handle.process_id).unwrap().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn pipe_cat_stdin_and_v010_serde_backward_compatibility() {
    // 1. Verify v0.1.0 JSON payloads deserialize cleanly with v0.2.0 defaults.
    let v010_limits_json = r#"{
        "max_concurrent_processes": 4,
        "ring_buffer_bytes": 2097152,
        "max_lifetime_secs": 1800,
        "stop_grace_ms": 1200,
        "max_log_read_bytes": 32768
    }"#;
    let limits: SandboxLimits = serde_json::from_str(v010_limits_json).unwrap();
    assert_eq!(limits.max_memory_mb, 2048);
    assert_eq!(limits.max_cpu_time_secs, 900);
    assert_eq!(limits.max_tree_processes, 32);

    let v010_spec_json = r#"{
        "session_key": "s1",
        "workdir": "/tmp",
        "program": "/bin/echo",
        "args": ["hi"]
    }"#;
    let spec: SandboxSpawnSpec = serde_json::from_str(v010_spec_json).unwrap();
    assert_eq!(spec.terminal_mode, TerminalMode::Pipe);
    assert!(!spec.enable_stdin);
    assert_eq!(spec.max_memory_mb, None);
    assert_eq!(spec.max_cpu_time_secs, None);
    assert_eq!(spec.max_tree_processes, None);

    // 2. Verify `/bin/cat` with Pipe stdin + EOF echoes exact UTF-8 lines and exits 0.
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();
    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-cat".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/cat".into(),
            enable_stdin: true,
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    mgr.write_stdin(
        "sess-cat",
        &handle.process_id,
        "第一行\n第二行🚀\n".as_bytes(),
        true,
    )
    .await
    .unwrap();

    let exit = mgr
        .wait_ready(
            &handle.process_id,
            ReadyProbeSpec::ExitZero,
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(exit.exit_code, Some(0));
    assert!(exit.tail_logs.contains("第一行"));
    assert!(exit.tail_logs.contains("第二行🚀"));
}

#[cfg(unix)]
fn count_open_fds() -> Option<usize> {
    #[cfg(target_os = "macos")]
    let dir = "/dev/fd";
    #[cfg(target_os = "linux")]
    let dir = "/proc/self/fd";
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let dir = "/dev/fd";

    std::fs::read_dir(dir).ok().map(|rd| rd.count())
}

#[cfg(unix)]
#[tokio::test]
async fn pty_huge_osc_and_csi_rep_stream_is_bounded_and_harmless() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    // Stream a 128 KiB OSC title payload + CSI REP 65535 bursts, then render a clean marker.
    let script = r#"
import sys
sys.stdout.write("\x1b]0;" + ("A" * (128 * 1024)) + "\x07")
sys.stdout.write("Z\x1b[65535b\r\n")
sys.stdout.write("\x1b[2J\x1b[1;1HSAFE_AFTER_FLOOD\r\n")
sys.stdout.flush()
"#;

    let handle = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-osc-dos".into(),
            workdir: tmp.path().to_path_buf(),
            program: python3_program(),
            args: vec!["-u".into(), "-c".into(), script.into()],
            terminal_mode: TerminalMode::pty_default(),
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();

    let exit = mgr
        .wait_ready(
            &handle.process_id,
            ReadyProbeSpec::ExitZero,
            5_000,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(exit.exit_code, Some(0));

    let screen = mgr
        .read_terminal_screen("sess-osc-dos", &handle.process_id)
        .await
        .unwrap();
    assert!(
        screen.plain_text.contains("SAFE_AFTER_FLOOD"),
        "expected clean recovery after 128 KiB OSC + CSI REP flood, got: {:?}",
        screen.plain_text
    );
    assert!(
        !screen.plain_text.contains("AAAA"),
        "oversized OSC payload should not leak onto screen: {:?}",
        screen.plain_text
    );
}

#[test]
fn v010_process_handle_info_and_summary_json_deserialize_without_v020_fields() {
    use warpin_process_sandbox::{ProcessHandleInfo, ProcessSummary};

    let handle_json = r#"{
        "process_id": "sbx_legacy1",
        "session_key": "sess-1",
        "pid": 1234,
        "pgid": 1234,
        "started_at_ms": 1700000000000,
        "state": "running",
        "isolation_mode": "standard_process_group"
    }"#;
    let handle: ProcessHandleInfo = serde_json::from_str(handle_json).unwrap();
    assert_eq!(handle.terminal_mode, TerminalMode::Pipe);
    assert!(!handle.stdin_open);

    let summary_json = r#"{
        "process_id": "sbx_legacy1",
        "session_key": "sess-1",
        "program": "/bin/echo",
        "args": ["ok"],
        "workdir": "/tmp",
        "pid": 1234,
        "pgid": 1234,
        "started_at_ms": 1700000000000,
        "uptime_ms": 50,
        "state": "exited",
        "exit_code": 0,
        "isolation_mode": "standard_process_group"
    }"#;
    let summary: ProcessSummary = serde_json::from_str(summary_json).unwrap();
    assert_eq!(summary.terminal_mode, TerminalMode::Pipe);
    assert!(!summary.stdin_open);
    assert_eq!(summary.termination_reason, None);
    assert_eq!(summary.resource_usage, None);
}

#[cfg(unix)]
#[tokio::test]
async fn pty_master_and_wakeup_fds_are_released_after_process_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = SandboxProcessManager::default();

    // Warm up one PTY process so any one-time runtime FDs are already allocated.
    let warmup = mgr
        .start(SandboxSpawnSpec {
            session_key: "sess-fd-leak".into(),
            workdir: tmp.path().to_path_buf(),
            program: "/bin/echo".into(),
            args: vec!["warmup".into()],
            terminal_mode: TerminalMode::pty_default(),
            ..SandboxSpawnSpec::default()
        })
        .await
        .unwrap();
    mgr.wait_ready(
        &warmup.process_id,
        ReadyProbeSpec::ExitZero,
        5_000,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let before_fds = count_open_fds().expect("open fd count should be readable");

    // Run 12 sequential PTY processes (all retained in the 64-record history table!).
    // If PTY master + wakeup pipe FDs (3 FDs per process = 36 FDs) leaked on finished records,
    // open FDs would grow by >= 36.
    for i in 0..12 {
        let h = mgr
            .start(SandboxSpawnSpec {
                session_key: "sess-fd-leak".into(),
                workdir: tmp.path().to_path_buf(),
                program: "/bin/echo".into(),
                args: vec![format!("pty-fd-check-{i}")],
                terminal_mode: TerminalMode::pty_default(),
                ..SandboxSpawnSpec::default()
            })
            .await
            .unwrap();
        let exit = mgr
            .wait_ready(
                &h.process_id,
                ReadyProbeSpec::ExitZero,
                5_000,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(exit.exit_code, Some(0));
    }

    // Allow the last reaper's reader join + IO resource release to settle.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let after_fds = count_open_fds().expect("open fd count should be readable");
    // All 13 records remain in manager history (not evicted), yet FDs must not accumulate.
    assert_eq!(mgr.list(Some("sess-fd-leak")).len(), 13);
    assert!(
        after_fds <= before_fds + 6,
        "PTY FDs appear retained on finished records: before={before_fds}, after={after_fds}"
    );
}
