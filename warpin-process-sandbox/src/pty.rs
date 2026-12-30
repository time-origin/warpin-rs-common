//! Terminal transport abstraction (`Pipe` vs POSIX `Pty`), `vt100` virtual terminal screen
//! buffer, ANSI escape stripping, and Unix `openpty` lifecycle management.

use std::num::NonZeroU16;

use serde::{Deserialize, Serialize};

use crate::manager::ProcessState;
use crate::ring_log::LogEntry;

pub const DEFAULT_PTY_COLS: u16 = 80;
pub const DEFAULT_PTY_ROWS: u16 = 24;
pub const MIN_PTY_COLS: u16 = 20;
pub const MAX_PTY_COLS: u16 = 300;
pub const MIN_PTY_ROWS: u16 = 5;
pub const MAX_PTY_ROWS: u16 = 120;

/// Hard per-call payload limit for [`crate::SandboxProcessManager::write_stdin`] (64 KiB).
pub const MAX_STDIN_WRITE_BYTES: usize = 64 * 1024;

const DEFAULT_VT100_SCROLLBACK_ROWS: usize = 100;
/// Maximum payload bytes allowed in a single OSC/DCS/SOS/PM/APC string sequence before aborting
/// via ECMA-48 CAN (`0x18`) as defense-in-depth against Cargo feature unification enabling `vte/std`.
pub(crate) const MAX_VT_STRING_SEQ_BYTES: usize = 4 * 1024;
const MAX_CSI_PARAM_BYTES: usize = 64;
const MAX_CSI_REP_COUNT: u32 = MAX_PTY_COLS as u32;
pub(crate) const PIPE_SCREEN_TAIL_LINES: usize = 48;
pub(crate) const PIPE_SCREEN_TAIL_BYTES: usize = 16 * 1024;

const fn default_pty_cols() -> u16 {
    DEFAULT_PTY_COLS
}

const fn default_pty_rows() -> u16 {
    DEFAULT_PTY_ROWS
}

/// Terminal transport mode for a managed sandbox process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TerminalMode {
    /// Separate `stdout` / `stderr` pipes (and optional `stdin` pipe when `enable_stdin = true`).
    #[default]
    Pipe,
    /// Real POSIX pseudo-terminal (`openpty` + `setsid` + `TIOCSCTTY`) with `vt100` screen buffer.
    Pty {
        #[serde(default = "default_pty_cols")]
        cols: u16,
        #[serde(default = "default_pty_rows")]
        rows: u16,
    },
}

impl TerminalMode {
    /// Convenience constructor for a default `80×24` PTY mode.
    pub const fn pty_default() -> Self {
        Self::Pty {
            cols: DEFAULT_PTY_COLS,
            rows: DEFAULT_PTY_ROWS,
        }
    }

    /// Returns a clamped copy (`cols: 20..=300`, `rows: 5..=120` in `Pty` mode).
    pub const fn normalized(self) -> Self {
        match self {
            Self::Pipe => Self::Pipe,
            Self::Pty { cols, rows } => {
                let sz = PtySize::new(cols, rows);
                Self::Pty {
                    cols: sz.cols,
                    rows: sz.rows,
                }
            }
        }
    }

    pub const fn is_pty(self) -> bool {
        matches!(self, Self::Pty { .. })
    }

    pub const fn pty_size(self) -> Option<PtySize> {
        match self {
            Self::Pipe => None,
            Self::Pty { cols, rows } => Some(PtySize::new(cols, rows)),
        }
    }
}

/// Clamped terminal dimensions for PTY processes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

impl Default for PtySize {
    fn default() -> Self {
        Self {
            cols: DEFAULT_PTY_COLS,
            rows: DEFAULT_PTY_ROWS,
        }
    }
}

impl PtySize {
    /// Creates a `PtySize` clamped to non-bypassable bounds (`cols: 20..=300`, `rows: 5..=120`).
    pub const fn new(cols: u16, rows: u16) -> Self {
        let clamped_cols = if cols < MIN_PTY_COLS {
            MIN_PTY_COLS
        } else if cols > MAX_PTY_COLS {
            MAX_PTY_COLS
        } else {
            cols
        };
        let clamped_rows = if rows < MIN_PTY_ROWS {
            MIN_PTY_ROWS
        } else if rows > MAX_PTY_ROWS {
            MAX_PTY_ROWS
        } else {
            rows
        };
        Self {
            cols: clamped_cols,
            rows: clamped_rows,
        }
    }
}

/// Outcome returned by [`crate::SandboxProcessManager::write_stdin`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteStdinOutcome {
    pub process_id: String,
    pub bytes_written: usize,
    pub stdin_open: bool,
    pub closed_stdin: bool,
}

/// Rendered terminal frame snapshot returned by [`crate::SandboxProcessManager::read_terminal_screen`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalScreenSnapshot {
    pub process_id: String,
    pub terminal_mode: TerminalMode,
    pub cols: u16,
    pub rows: u16,
    pub cursor_row: u16,
    pub cursor_col: u16,
    pub alternate_screen: bool,
    pub plain_text: String,
    pub lines: Vec<String>,
    pub ansi_lines: Vec<String>,
    pub state: ProcessState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub updated_at_ms: i64,
}

/// Streaming byte-level sanitizer guarding `vt100::Parser` against oversized OSC/DCS/SOS/PM/APC
/// payloads (hard cap 4 KiB) and CSI `REP` (`\x1b[<N>b`) amplification (clamped to `MAX_PTY_COLS`).
///
/// Mirrors `vte-0.15`'s 7-bit ESC state machine so UTF-8 multibyte bytes (`0x80..=0xFF` in ground
/// state) pass through untouched without corrupting CJK or emoji sequences.
#[derive(Debug, Default)]
struct TerminalInputSanitizer {
    state: SanitizerState,
}

#[derive(Debug, Default)]
enum SanitizerState {
    #[default]
    Ground,
    Escape,
    StringSeq {
        is_osc: bool,
        bytes_seen: usize,
        aborted: bool,
    },
    /// Saw `0x1B` while discarding an aborted string sequence; swallow `\` (ST) or start a new ESC.
    StringAbortedEsc,
    Csi {
        buf: Vec<u8>,
        overflowed: bool,
    },
}

impl TerminalInputSanitizer {
    fn sanitize(&mut self, input: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.reserve(input.len());

        for &b in input {
            self.step(b, out);
        }
    }

    fn step(&mut self, b: u8, out: &mut Vec<u8>) {
        match &mut self.state {
            SanitizerState::Ground => {
                if b == 0x1B {
                    self.state = SanitizerState::Escape;
                } else {
                    out.push(b);
                }
            }
            SanitizerState::Escape => match b {
                b']' => {
                    out.push(0x1B);
                    out.push(b']');
                    self.state = SanitizerState::StringSeq {
                        is_osc: true,
                        bytes_seen: 0,
                        aborted: false,
                    };
                }
                b'P' | b'X' | b'^' | b'_' => {
                    out.push(0x1B);
                    out.push(b);
                    self.state = SanitizerState::StringSeq {
                        is_osc: false,
                        bytes_seen: 0,
                        aborted: false,
                    };
                }
                b'[' => {
                    self.state = SanitizerState::Csi {
                        buf: Vec::with_capacity(16),
                        overflowed: false,
                    };
                }
                0x1B => {
                    // Stay in Escape; drop redundant leading ESC.
                }
                0x18 | 0x1A => {
                    out.push(b);
                    self.state = SanitizerState::Ground;
                }
                _ => {
                    out.push(0x1B);
                    out.push(b);
                    self.state = SanitizerState::Ground;
                }
            },
            SanitizerState::StringSeq {
                is_osc,
                bytes_seen,
                aborted,
            } => {
                let is_osc_val = *is_osc;
                let was_aborted = *aborted;
                match b {
                    0x18 | 0x1A => {
                        if !was_aborted {
                            out.push(b);
                        }
                        self.state = SanitizerState::Ground;
                    }
                    0x07 if is_osc_val => {
                        if !was_aborted {
                            out.push(0x07);
                        }
                        self.state = SanitizerState::Ground;
                    }
                    0x9C if !is_osc_val => {
                        if !was_aborted {
                            out.push(0x9C);
                        }
                        self.state = SanitizerState::Ground;
                    }
                    0x1B => {
                        if !was_aborted {
                            self.state = SanitizerState::Escape;
                        } else {
                            self.state = SanitizerState::StringAbortedEsc;
                        }
                    }
                    _ => {
                        if was_aborted {
                            // Drop remainder of oversized sequence.
                        } else if *bytes_seen < MAX_VT_STRING_SEQ_BYTES {
                            *bytes_seen += 1;
                            out.push(b);
                        } else {
                            *aborted = true;
                            // Abort in-progress OSC/DCS/APC cleanly in vte::Parser.
                            out.push(0x18);
                        }
                    }
                }
            }
            SanitizerState::StringAbortedEsc => {
                if b == b'\\' {
                    // Consumed ST (`ESC \`) terminating the aborted sequence.
                    self.state = SanitizerState::Ground;
                } else {
                    self.state = SanitizerState::Escape;
                    self.step(b, out);
                }
            }
            SanitizerState::Csi { buf, overflowed } => match b {
                0x18 | 0x1A => {
                    out.push(b);
                    self.state = SanitizerState::Ground;
                }
                0x1B => {
                    self.state = SanitizerState::Escape;
                }
                0x00..=0x17 | 0x19 | 0x1C..=0x1F => {
                    out.push(b);
                }
                0x20..=0x3F => {
                    if !*overflowed && buf.len() < MAX_CSI_PARAM_BYTES {
                        buf.push(b);
                    } else {
                        *overflowed = true;
                    }
                }
                0x40..=0x7E => {
                    let was_overflowed = *overflowed;
                    let params = std::mem::take(buf);
                    self.state = SanitizerState::Ground;
                    if !was_overflowed {
                        emit_sanitized_csi(&params, b, out);
                    }
                }
                _ => {
                    // DEL (0x7F) and bytes >= 0x80 ignored inside CSI per vte.
                }
            },
        }
    }
}

fn emit_sanitized_csi(params: &[u8], final_byte: u8, out: &mut Vec<u8>) {
    if final_byte == b'b' {
        // CSI REP (`\x1b[<N>b`): clamp count to MAX_CSI_REP_COUNT to prevent CPU amplification.
        let raw_num = params
            .split(|&c| c == b';' || c == b':')
            .next()
            .unwrap_or(&[]);
        if !raw_num.is_empty() && raw_num.iter().all(u8::is_ascii_digit) {
            let parsed = std::str::from_utf8(raw_num)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(u32::MAX);
            if parsed > MAX_CSI_REP_COUNT {
                out.extend_from_slice(b"\x1b[");
                out.extend_from_slice(MAX_CSI_REP_COUNT.to_string().as_bytes());
                out.push(b'b');
                return;
            }
        }
    }
    out.extend_from_slice(b"\x1b[");
    out.extend_from_slice(params);
    out.push(final_byte);
}

/// Pure-Rust `vt100` virtual terminal screen state attached to a PTY process.
pub(crate) struct VirtualTerminalScreen {
    parser: vt100::Parser,
    sanitizer: TerminalInputSanitizer,
    scratch: Vec<u8>,
    updated_at_ms: i64,
}

impl VirtualTerminalScreen {
    pub fn new(size: PtySize, started_at_ms: i64) -> Self {
        let clamped = PtySize::new(size.cols, size.rows);
        let rows_nz = NonZeroU16::new(clamped.rows).expect("MIN_PTY_ROWS >= 5 is non-zero");
        let cols_nz = NonZeroU16::new(clamped.cols).expect("MIN_PTY_COLS >= 20 is non-zero");
        Self {
            parser: vt100::Parser::new(rows_nz, cols_nz, DEFAULT_VT100_SCROLLBACK_ROWS),
            sanitizer: TerminalInputSanitizer::default(),
            scratch: Vec::new(),
            updated_at_ms: started_at_ms,
        }
    }

    pub fn process(&mut self, bytes: &[u8], ts_ms: i64) {
        if !bytes.is_empty() {
            self.sanitizer.sanitize(bytes, &mut self.scratch);
            if !self.scratch.is_empty() {
                self.parser.process(&self.scratch);
            }
            // Release oversized scratch capacity if a burst occurred.
            if self.scratch.capacity() > 32 * 1024 {
                self.scratch = Vec::new();
            }
            self.updated_at_ms = ts_ms;
        }
    }

    pub fn resize(&mut self, size: PtySize, ts_ms: i64) {
        let clamped = PtySize::new(size.cols, size.rows);
        let rows_nz = NonZeroU16::new(clamped.rows).expect("MIN_PTY_ROWS >= 5 is non-zero");
        let cols_nz = NonZeroU16::new(clamped.cols).expect("MIN_PTY_COLS >= 20 is non-zero");
        self.parser.set_size(rows_nz, cols_nz);
        self.updated_at_ms = ts_ms;
    }

    pub fn snapshot(
        &self,
        process_id: String,
        state: ProcessState,
        exit_code: Option<i32>,
    ) -> TerminalScreenSnapshot {
        let screen = self.parser.screen();
        let (rows_nz, cols_nz) = screen.size();
        let rows = rows_nz.get();
        let cols = cols_nz.get();
        let (cursor_row, cursor_col) = screen.cursor_position();
        let alternate_screen = screen.alternate_screen();
        let plain_text = screen.contents();
        let lines: Vec<String> = screen.rows(0, cols).collect();
        let ansi_lines: Vec<String> = screen.rows_formatted(0, cols).collect();

        TerminalScreenSnapshot {
            process_id,
            terminal_mode: TerminalMode::Pty { cols, rows },
            cols,
            rows,
            cursor_row,
            cursor_col,
            alternate_screen,
            plain_text,
            lines,
            ansi_lines,
            state,
            exit_code,
            updated_at_ms: self.updated_at_ms,
        }
    }
}

/// Builds a read-only ANSI-stripped screen summary for a `TerminalMode::Pipe` process
/// from its most recent ring-buffer log entries.
pub(crate) fn build_pipe_screen_snapshot(
    process_id: String,
    tail_entries: &[LogEntry],
    fallback_ts_ms: i64,
    state: ProcessState,
    exit_code: Option<i32>,
) -> TerminalScreenSnapshot {
    let mut ansi_lines = Vec::with_capacity(tail_entries.len());
    let mut lines = Vec::with_capacity(tail_entries.len());
    for entry in tail_entries {
        ansi_lines.push(entry.text.clone());
        lines.push(strip_ansi_escapes(&entry.text));
    }

    let updated_at_ms = tail_entries
        .last()
        .map_or(fallback_ts_ms, |e| e.timestamp_ms);
    let plain_text = lines.join("\n");
    let rows = lines.len().min(MAX_PTY_ROWS as usize) as u16;
    let cursor_row = rows.saturating_sub(1);
    let cursor_col = lines
        .last()
        .map_or(0, |line| line.chars().count().min(u16::MAX as usize) as u16);

    TerminalScreenSnapshot {
        process_id,
        terminal_mode: TerminalMode::Pipe,
        cols: DEFAULT_PTY_COLS,
        rows,
        cursor_row,
        cursor_col,
        alternate_screen: false,
        plain_text,
        lines,
        ansi_lines,
        state,
        exit_code,
        updated_at_ms,
    }
}

/// Strips ANSI CSI, OSC, DCS/APC/PM, and 2-byte ESC escape sequences in linear `O(n)` time
/// while preserving UTF-8 characters and normal whitespace.
pub fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // CSI sequence: ESC [ <params/intermediates 0x20..=0x3F> <final 0x40..=0x7E>
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC sequence: terminated by BEL (\x07) or ST (ESC \)
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some('P' | 'X' | '^' | '_') => {
                    // DCS / SOS / PM / APC: terminated by ST (ESC \)
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some('(' | ')' | '*' | '+' | '-' | '.' | '/' | '#') => {
                    // Character-set designation / 3-byte ESC sequence.
                    chars.next();
                    let _ = chars.next();
                }
                Some(_) => {
                    // 2-byte ESC sequence.
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch == '\r' {
            continue;
        }
        out.push(ch);
    }

    out
}

#[cfg(unix)]
pub(crate) mod unix_pty {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use chrono::Utc;
    use tokio::process::Command;

    use super::{PtySize, VirtualTerminalScreen};
    use crate::error::SandboxError;
    use crate::ring_log::{LogStream, RingLogBuffer, Utf8LineDecoder};
    use crate::tree_kill::to_killable_pid_t;

    const PTY_READ_CHUNK_BYTES: usize = 8 * 1024;
    const PTY_MAX_CHUNKS_PER_DRAIN: usize = 8;
    const PTY_MAX_LINE_BYTES: usize = 16 * 1024;
    const PTY_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

    pub(crate) struct UnixPtyPair {
        pub master_fd: OwnedFd,
        pub slave_fd: OwnedFd,
    }

    pub(crate) struct UnixPtyWakeupPipe {
        pub read_fd: OwnedFd,
        pub write_fd: OwnedFd,
    }

    pub(crate) struct UnixPtyMaster {
        master_fd: Arc<OwnedFd>,
        wakeup_write: Mutex<Option<OwnedFd>>,
    }

    fn set_cloexec(fd: libc::c_int) -> Result<(), std::io::Error> {
        // SAFETY: `fd` is an open file descriptor owned by the caller.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_nonblock(fd: libc::c_int) -> Result<(), std::io::Error> {
        // SAFETY: `fd` is an open file descriptor owned by the caller.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn make_winsize(size: PtySize) -> libc::winsize {
        let clamped = PtySize::new(size.cols, size.rows);
        libc::winsize {
            ws_row: clamped.rows,
            ws_col: clamped.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }

    /// Allocates a real POSIX PTY pair with `FD_CLOEXEC` set immediately on both ends
    /// and `O_NONBLOCK` set on the master fd.
    pub(crate) fn open_pty_pair(size: PtySize) -> Result<UnixPtyPair, SandboxError> {
        let mut master_raw: libc::c_int = -1;
        let mut slave_raw: libc::c_int = -1;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let ws = make_winsize(size);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let mut ws = make_winsize(size);

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let rc = unsafe {
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                std::ptr::null_mut(),
                std::ptr::null(),
                &ws as *const libc::winsize,
            )
        };

        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let rc = unsafe {
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut ws as *mut libc::winsize,
            )
        };

        if rc != 0 || master_raw < 0 || slave_raw < 0 {
            return Err(SandboxError::PtyOperationFailed(format!(
                "openpty failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // Immediately wrap in OwnedFd so any error below cleanly closes both descriptors.
        // SAFETY: `openpty` succeeded and returned two newly opened unique descriptors.
        let master_fd = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let slave_fd = unsafe { OwnedFd::from_raw_fd(slave_raw) };

        set_cloexec(master_fd.as_raw_fd()).map_err(|err| {
            SandboxError::PtyOperationFailed(format!(
                "failed to set FD_CLOEXEC on PTY master: {err}"
            ))
        })?;
        set_cloexec(slave_fd.as_raw_fd()).map_err(|err| {
            SandboxError::PtyOperationFailed(format!(
                "failed to set FD_CLOEXEC on PTY slave: {err}"
            ))
        })?;
        set_nonblock(master_fd.as_raw_fd()).map_err(|err| {
            SandboxError::PtyOperationFailed(format!(
                "failed to set O_NONBLOCK on PTY master: {err}"
            ))
        })?;

        // Ensure window size is applied on master explicitly as well.
        // SAFETY: `master_fd` is a valid PTY master and `ws` is a valid `libc::winsize`.
        let ioctl_rc = unsafe {
            libc::ioctl(
                master_fd.as_raw_fd(),
                libc::TIOCSWINSZ as _,
                &ws as *const libc::winsize,
            )
        };
        if ioctl_rc != 0 {
            return Err(SandboxError::PtyOperationFailed(format!(
                "initial TIOCSWINSZ failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(UnixPtyPair {
            master_fd,
            slave_fd,
        })
    }

    /// Attaches the PTY slave to stdin/stdout/stderr and configures `pre_exec` to create a new
    /// session (`setsid`, guaranteeing `PGID == child_pid`) and acquire the slave as controlling TTY.
    ///
    /// Note: Do NOT also call `cmd.process_group(0)` in PTY mode — `setsid()` fails with `EPERM`
    /// if the child is already a process group leader, and `setsid()` itself sets `pgid == pid`.
    pub(crate) fn configure_command_for_pty(
        cmd: &mut Command,
        slave_fd: &OwnedFd,
    ) -> Result<(), SandboxError> {
        let stdin_fd = slave_fd.try_clone().map_err(|err| {
            SandboxError::PtyOperationFailed(format!("failed to dup PTY slave for stdin: {err}"))
        })?;
        let stdout_fd = slave_fd.try_clone().map_err(|err| {
            SandboxError::PtyOperationFailed(format!("failed to dup PTY slave for stdout: {err}"))
        })?;
        let stderr_fd = slave_fd.try_clone().map_err(|err| {
            SandboxError::PtyOperationFailed(format!("failed to dup PTY slave for stderr: {err}"))
        })?;

        cmd.stdin(Stdio::from(stdin_fd))
            .stdout(Stdio::from(stdout_fd))
            .stderr(Stdio::from(stderr_fd));

        // SAFETY: Only async-signal-safe syscalls (`setsid`, `ioctl(TIOCSCTTY)`) run in `pre_exec`.
        // `std::process::Command` dups stdin/stdout/stderr onto fds 0/1/2 before invoking `pre_exec`.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0 as libc::c_int) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        Ok(())
    }

    pub(crate) fn create_wakeup_pipe() -> Result<UnixPtyWakeupPipe, SandboxError> {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element `c_int` array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(SandboxError::PtyOperationFailed(format!(
                "failed to create PTY wakeup pipe: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `pipe` succeeded and returned two open file descriptors.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        set_cloexec(read_fd.as_raw_fd()).map_err(|err| {
            SandboxError::PtyOperationFailed(format!(
                "failed to set FD_CLOEXEC on pipe read: {err}"
            ))
        })?;
        set_cloexec(write_fd.as_raw_fd()).map_err(|err| {
            SandboxError::PtyOperationFailed(format!(
                "failed to set FD_CLOEXEC on pipe write: {err}"
            ))
        })?;
        set_nonblock(read_fd.as_raw_fd()).map_err(|err| {
            SandboxError::PtyOperationFailed(format!(
                "failed to set O_NONBLOCK on pipe read: {err}"
            ))
        })?;
        set_nonblock(write_fd.as_raw_fd()).map_err(|err| {
            SandboxError::PtyOperationFailed(format!(
                "failed to set O_NONBLOCK on pipe write: {err}"
            ))
        })?;

        Ok(UnixPtyWakeupPipe { read_fd, write_fd })
    }

    impl UnixPtyMaster {
        /// Creates a `UnixPtyMaster` using a pre-allocated wakeup pipe and spawns its
        /// event-driven `poll()` reader task feeding both `RingLogBuffer` (`LogStream::Pty`)
        /// and the `vt100` `VirtualTerminalScreen`. Infallible so post-spawn setup cannot fail.
        pub(crate) fn start(
            master_fd: OwnedFd,
            wakeup_pipe: UnixPtyWakeupPipe,
            logs: Arc<Mutex<RingLogBuffer>>,
            screen: Arc<Mutex<VirtualTerminalScreen>>,
        ) -> (Arc<Self>, tokio::task::JoinHandle<()>) {
            let master_arc = Arc::new(master_fd);
            let master_for_reader = Arc::clone(&master_arc);
            let wakeup_read = wakeup_pipe.read_fd;
            let wakeup_write = wakeup_pipe.write_fd;

            let reader_handle = tokio::task::spawn_blocking(move || {
                pump_pty_master(master_for_reader, wakeup_read, logs, screen);
            });

            let handle = Arc::new(Self {
                master_fd: master_arc,
                wakeup_write: Mutex::new(Some(wakeup_write)),
            });

            (handle, reader_handle)
        }

        /// Writes `bytes` to the PTY master with bounded non-blocking `poll(POLLOUT)` waiting.
        pub(crate) async fn write_all(&self, bytes: Vec<u8>) -> Result<usize, SandboxError> {
            if bytes.is_empty() {
                return Ok(0);
            }
            let master_fd = Arc::clone(&self.master_fd);
            tokio::task::spawn_blocking(move || write_all_nonblock(&master_fd, &bytes))
                .await
                .map_err(|err| {
                    SandboxError::PtyOperationFailed(format!("PTY write task failed: {err}"))
                })?
        }

        /// Updates PTY kernel window size (`TIOCSWINSZ`) and notifies the isolated process group (`SIGWINCH`).
        pub(crate) fn resize(&self, pgid: u32, size: PtySize) -> Result<(), SandboxError> {
            let ws = make_winsize(size);
            // SAFETY: `master_fd` is an open PTY master owned by `self.master_fd`.
            let rc = unsafe {
                libc::ioctl(
                    self.master_fd.as_raw_fd(),
                    libc::TIOCSWINSZ as _,
                    &ws as *const libc::winsize,
                )
            };
            if rc != 0 {
                return Err(SandboxError::PtyOperationFailed(format!(
                    "TIOCSWINSZ failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if let Some(pgid_t) = to_killable_pid_t(pgid) {
                // SAFETY: `pgid_t > 1`, targeting only this isolated sandbox process group.
                unsafe {
                    let _ = libc::kill(-pgid_t, libc::SIGWINCH);
                }
            }
            Ok(())
        }

        /// Signals the blocking PTY reader thread to exit cleanly (idempotent).
        pub(crate) fn signal_reader_shutdown(&self) {
            if let Ok(mut guard) = self.wakeup_write.lock() {
                guard.take();
            }
        }
    }

    fn write_all_nonblock(master_fd: &OwnedFd, bytes: &[u8]) -> Result<usize, SandboxError> {
        let fd = master_fd.as_raw_fd();
        let deadline = Instant::now() + PTY_WRITE_TIMEOUT;
        let mut offset = 0usize;

        while offset < bytes.len() {
            // SAFETY: `fd` is open and `bytes[offset..]` is valid for read.
            let n =
                unsafe { libc::write(fd, bytes[offset..].as_ptr().cast(), bytes.len() - offset) };
            if n > 0 {
                offset += n as usize;
                continue;
            }
            if n == 0 {
                return Err(SandboxError::StdinClosed(
                    "PTY master closed during write".to_string(),
                ));
            }

            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(SandboxError::PtyOperationFailed(
                            "timed out waiting for PTY master write readiness".to_string(),
                        ));
                    }
                    let wait_ms = (deadline - now).as_millis().min(250) as libc::c_int;
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    // SAFETY: single valid pollfd entry.
                    let prc = unsafe { libc::poll(&mut pfd, 1, wait_ms.max(1)) };
                    if prc < 0 {
                        let perr = std::io::Error::last_os_error();
                        if perr.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        return Err(SandboxError::PtyOperationFailed(format!(
                            "poll(POLLOUT) on PTY master failed: {perr}"
                        )));
                    }
                    if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                        return Err(SandboxError::StdinClosed(
                            "PTY slave disconnected during write".to_string(),
                        ));
                    }
                }
                Some(libc::EIO | libc::EPIPE | libc::EBADF) => {
                    return Err(SandboxError::StdinClosed(format!(
                        "PTY slave is closed: {err}"
                    )));
                }
                _ => {
                    return Err(SandboxError::PtyOperationFailed(format!(
                        "write to PTY master failed: {err}"
                    )));
                }
            }
        }

        Ok(offset)
    }

    fn drain_master_nonblock(
        master_raw: libc::c_int,
        buf: &mut [u8],
        decoder: &mut Utf8LineDecoder,
        logs: &Arc<Mutex<RingLogBuffer>>,
        screen: &Arc<Mutex<VirtualTerminalScreen>>,
        max_chunks: usize,
    ) -> DrainStatus {
        let mut chunks_read = 0usize;
        while chunks_read < max_chunks {
            // SAFETY: `master_raw` is open (`Arc<OwnedFd>` alive) and `buf` is writable.
            let n = unsafe { libc::read(master_raw, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                chunks_read += 1;
                let chunk = &buf[..n as usize];
                let ts = Utc::now().timestamp_millis();
                if let Ok(mut scr) = screen.lock() {
                    scr.process(chunk, ts);
                }
                decoder.push_bytes(chunk, |line| {
                    if let Ok(mut guard) = logs.lock() {
                        guard.push(LogStream::Pty, line, ts);
                    }
                });
                continue;
            }
            if n == 0 {
                return DrainStatus::Eof;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => return DrainStatus::WouldBlock,
                _ => return DrainStatus::Eof,
            }
        }
        DrainStatus::BudgetReached
    }

    enum DrainStatus {
        WouldBlock,
        BudgetReached,
        Eof,
    }

    fn pump_pty_master(
        master_fd: Arc<OwnedFd>,
        wakeup_read: OwnedFd,
        logs: Arc<Mutex<RingLogBuffer>>,
        screen: Arc<Mutex<VirtualTerminalScreen>>,
    ) {
        let master_raw = master_fd.as_raw_fd();
        let wakeup_raw = wakeup_read.as_raw_fd();
        let mut buf = vec![0u8; PTY_READ_CHUNK_BYTES];
        let mut decoder = Utf8LineDecoder::new(PTY_MAX_LINE_BYTES);

        loop {
            let mut pfds = [
                libc::pollfd {
                    fd: master_raw,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wakeup_raw,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];

            // SAFETY: `pfds` contains two valid open descriptors kept alive for this scope.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
            if rc < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }

            let master_revents = pfds[0].revents;
            if master_revents & libc::POLLNVAL != 0 {
                break;
            }
            if master_revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                match drain_master_nonblock(
                    master_raw,
                    &mut buf,
                    &mut decoder,
                    &logs,
                    &screen,
                    PTY_MAX_CHUNKS_PER_DRAIN,
                ) {
                    DrainStatus::Eof => break,
                    DrainStatus::BudgetReached => {
                        // Yield briefly under continuous flood so `read_terminal_screen` / `resize_pty`
                        // can acquire `screen.lock()` without starvation.
                        std::thread::yield_now();
                    }
                    DrainStatus::WouldBlock => {
                        if master_revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                            break;
                        }
                    }
                }
            }

            if pfds[1].revents != 0 {
                let _ = drain_master_nonblock(
                    master_raw,
                    &mut buf,
                    &mut decoder,
                    &logs,
                    &screen,
                    PTY_MAX_CHUNKS_PER_DRAIN,
                );
                break;
            }
        }

        let ts = Utc::now().timestamp_millis();
        decoder.finish(|line| {
            if let Ok(mut guard) = logs.lock() {
                guard.push(LogStream::Pty, line, ts);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pty_size_clamps_to_non_bypassable_bounds() {
        assert_eq!(
            PtySize::new(1, 1),
            PtySize {
                cols: MIN_PTY_COLS,
                rows: MIN_PTY_ROWS
            }
        );
        assert_eq!(
            PtySize::new(9999, 9999),
            PtySize {
                cols: MAX_PTY_COLS,
                rows: MAX_PTY_ROWS
            }
        );
        assert_eq!(
            TerminalMode::Pty {
                cols: 10,
                rows: 500
            }
            .normalized(),
            TerminalMode::Pty {
                cols: MIN_PTY_COLS,
                rows: MAX_PTY_ROWS
            }
        );
    }

    #[test]
    fn strip_ansi_escapes_handles_csi_osc_charset_and_cjk() {
        let raw = "\x1b[32mHello\x1b[0m \x1b]0;Window Title\x07\x1b[1;31m世界🚀\x1b[0m\r\n";
        assert_eq!(strip_ansi_escapes(raw), "Hello 世界🚀\n");

        let st_osc = "\x1b]8;;https://example.com\x1b\\Link\x1b]8;;\x1b\\";
        assert_eq!(strip_ansi_escapes(st_osc), "Link");
    }

    #[test]
    fn virtual_terminal_screen_tracks_redraws_alt_screen_and_resize() {
        let mut vts = VirtualTerminalScreen::new(PtySize::new(40, 10), 1_000);
        vts.process(b"\x1b[?1049h\x1b[2J\x1b[1;1HSCORE: 10\x1b[2;1H####", 1_100);
        let snap = vts.snapshot("p1".into(), ProcessState::Running, None);
        assert!(snap.alternate_screen);
        assert_eq!(snap.cols, 40);
        assert_eq!(snap.rows, 10);
        assert_eq!(snap.lines[0], "SCORE: 10");
        assert_eq!(snap.lines[1], "####");
        assert_eq!(snap.cursor_row, 1);
        assert_eq!(snap.cursor_col, 4);
        assert_eq!(snap.updated_at_ms, 1_100);

        // Overwrite line 1 in-place.
        vts.process(b"\x1b[1;1HSCORE: 99", 1_200);
        let snap2 = vts.snapshot("p1".into(), ProcessState::Running, None);
        assert_eq!(snap2.lines[0], "SCORE: 99");
        assert!(snap2.plain_text.contains("SCORE: 99"));

        // Resize updates dimensions.
        vts.resize(PtySize::new(100, 30), 1_300);
        let snap3 = vts.snapshot("p1".into(), ProcessState::Running, None);
        assert_eq!(snap3.cols, 100);
        assert_eq!(snap3.rows, 30);
    }

    #[test]
    fn oversized_osc_stream_is_bounded_and_preserves_subsequent_utf8_rendering() {
        let mut vts = VirtualTerminalScreen::new(PtySize::new(80, 24), 1_000);
        // Feed a 128 KiB unterminated-then-ST-terminated OSC title payload split across chunks.
        vts.process(b"\x1b]0;", 1_001);
        let junk = vec![b'A'; 4096];
        for i in 0..32 {
            vts.process(&junk, 1_002 + i);
        }
        // Terminate with ST (`ESC \`) followed immediately by valid UTF-8 CJK + emoji text.
        vts.process("\x1b\\OK_AFTER_OSC 你好🚀".as_bytes(), 1_100);

        let snap = vts.snapshot("p-osc".into(), ProcessState::Running, None);
        assert!(
            snap.plain_text.contains("OK_AFTER_OSC 你好🚀"),
            "screen did not recover after oversized OSC: {:?}",
            snap.plain_text
        );
        assert!(
            !snap.plain_text.contains("AAAA"),
            "oversized OSC payload leaked onto screen: {:?}",
            snap.plain_text
        );

        // Also test BEL-terminated huge OSC delivered 1 byte at a time after a huge chunk.
        let mut vts2 = VirtualTerminalScreen::new(PtySize::new(80, 24), 2_000);
        let mut huge_bel = b"\x1b]0;".to_vec();
        huge_bel.extend(std::iter::repeat_n(b'B', 80 * 1024));
        huge_bel.push(0x07);
        huge_bel.extend_from_slice(b"BEL_RECOVERED");
        vts2.process(&huge_bel, 2_001);
        let snap2 = vts2.snapshot("p-osc2".into(), ProcessState::Running, None);
        assert_eq!(snap2.plain_text, "BEL_RECOVERED");
    }

    #[test]
    fn csi_rep_amplification_is_clamped_and_fast() {
        let mut vts = VirtualTerminalScreen::new(PtySize::new(80, 24), 1_000);
        let started = std::time::Instant::now();
        // Repeat CSI REP 65535 many times — must stay clamped & complete in a few ms.
        let payload = b"X\x1b[65535b".repeat(50);
        vts.process(&payload, 1_010);
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "CSI REP processing took too long ({elapsed:?}), clamping failed"
        );
        let snap = vts.snapshot("p-rep".into(), ProcessState::Running, None);
        assert!(snap.lines[0].starts_with("XXXX"));
    }
}
