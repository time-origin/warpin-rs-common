# warpin-process-sandbox

Cross-platform process-group sandbox runner for local builds, services, CLIs, and desktop apps:

- **Process-tree isolation & sub-2s cleanup**: Unix `process_group(0)` (`SIGTERM -pgid` → grace → `SIGKILL -pgid`) and Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), plus automatic cleanup on `Drop`.
- **Bounded UTF-8-safe ring logs**: 2 MiB default per-process ring buffer with monotonic cursors, `dropped_bytes` accounting, stream filtering, and character-boundary-safe truncation.
- **Loopback-only readiness probes**: `HttpGet`, `TcpConnect`, `LogRegex`, and `ExitZero` with SSRF blocking and immediate failure + tail logs on early process exit.
- **Optional macOS Seatbelt write guardrails**: `/usr/bin/sandbox-exec` deny-write rules protecting `~/.ssh`, `~/Library/Keychains`, `~/.gnupg`, `~/.aws`, and caller-supplied extra paths while allowing sandbox workspace and temp directory writes.
- **Accurate descendant PID enumeration**: `descendant_pids(process_id)` returns the root PID plus all live descendants and process-group members for downstream PID-bound UI observation.
