# warpin-process-sandbox

Cross-platform process-group, POSIX PTY, and Windows ConPTY sandbox runner for local builds, services, CLIs, interactive TUIs, and desktop apps:

- **Pipe stdin, POSIX PTY (`openpty`) & Windows ConPTY + `vt100` virtual terminal frames**:
  - `TerminalMode::Pipe` (default) with optional `enable_stdin` for interactive/batch CLI piping and clean EOF delivery.
  - `TerminalMode::Pty { cols, rows }` (clamped `20..=300` × `5..=120`) on Unix/macOS (`libc::openpty` + `setsid` + `TIOCSCTTY` + `TIOCSWINSZ`) and Windows (`CreatePseudoConsole` + `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` + Job Object), streaming output through the bounded `TerminalInputSanitizer` (`<= 4 KiB` OSC/DCS cap, CSI `REP` clamp) into both the 2 MiB ring buffer (`LogStream::Pty`) and an in-memory `vt100::Parser` frame buffer.
  - Async `write_stdin` (64 KiB cap, bounded timeout, EOT on `close_stdin`), `resize_pty` (`TIOCSWINSZ` + `SIGWINCH` on Unix, `ResizePseudoConsole` on Windows), and `read_terminal_screen` (full `vt100` screen for PTY, ANSI-stripped tail summary for Pipe).
- **Cross-platform process-tree resource sampling & hard circuit breakers**:
  - Low-overhead native sampling (`proc_pidinfo(PROC_PIDTASKINFO)` + `mach_timebase_info` on macOS, `/proc` on Linux, Win32 `K32GetProcessMemoryInfo` + `GetProcessTimes` + Job Object `JobObjectBasicAccountingInformation` on Windows) aggregated across the entire process tree every 250 ms.
  - Non-bypassable hard caps and automatic `<= 2s` force-termination on memory (`max_memory_mb`), cumulative CPU time (`max_cpu_time_secs`), and process-tree count (`max_tree_processes`) breaches, recording structured `TerminationReason`.
- **Process-tree isolation & sub-2s cleanup**: Unix isolated process groups (`SIGTERM -pgid` → grace → `SIGKILL -pgid`), Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), zero-fork descendant enumeration on macOS/Linux, and automatic cleanup on `Drop`.
- **Bounded UTF-8-safe ring logs**: 2 MiB default per-process ring buffer with monotonic cursors, `dropped_bytes` accounting, `stdout` / `stderr` / `pty` filtering, and character-boundary-safe truncation.
- **Loopback-only readiness probes**: `HttpGet`, `TcpConnect`, `LogRegex`, and `ExitZero` with SSRF blocking and immediate failure + tail logs on early process exit.
- **Optional macOS Seatbelt write guardrails**: `/usr/bin/sandbox-exec` deny-write rules protecting `~/.ssh`, `~/Library/Keychains`, `~/.gnupg`, `~/.aws`, and caller-supplied extra paths while allowing sandbox workspace and temp directory writes (compatible with both Pipe and PTY modes).
