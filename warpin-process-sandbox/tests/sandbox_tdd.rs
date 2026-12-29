use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::{Router, routing::get};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use warpin_process_sandbox::{
    ERR_CONCURRENCY_LIMIT_EXCEEDED, ERR_NON_LOOPBACK_PROBE_FORBIDDEN, ERR_PROBE_PROCESS_EXITED,
    IsolationMode, LogStreamFilter, ProcessState, ReadyProbeSpec, SandboxLimits,
    SandboxProcessManager, SandboxSpawnSpec, is_pid_alive,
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

    assert!(dropped > 0, "expected >2 MiB output to overflow ring buffer");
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
            args: vec![
                "-c".into(),
                "echo 'FATAL_BOOT_ERROR_42' >&2; exit 7".into(),
            ],
            env: BTreeMap::new(),
            allocate_port: false,
            isolation_mode: IsolationMode::StandardProcessGroup,
            isolated_home: false,
            extra_deny_write_paths: Vec::new(),
            max_lifetime_secs: None,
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
        err.tail_logs().unwrap_or("").contains("FATAL_BOOT_ERROR_42"),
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
    assert_eq!(ok_count, 4, "exact concurrency cap must hold under parallel starts");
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
    assert!(is_pid_alive(orphan_pid), "orphan grandchild should still be running");

    // stop_session MUST still find and terminate the uncleaned PGID orphan!
    let outcomes = mgr.stop_session("sess-orphan").await;
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].stopped);

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!is_pid_alive(orphan_pid), "orphan grandchild leaked after stop_session");

    // Calling stop(..., true) and descendant_pids() after tree cleanup must short-circuit safely.
    let second_stop = mgr.stop(&handle.process_id, true).await.unwrap();
    assert!(second_stop.stopped);
    assert_eq!(second_stop.killed_pids_count, 0);
    assert!(mgr.descendant_pids(&handle.process_id).unwrap().is_empty());
}
