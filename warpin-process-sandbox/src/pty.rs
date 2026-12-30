//! Terminal transport abstraction (`Pipe`, POSIX `Pty`, and Windows ConPTY), `vt100` virtual
//! terminal screen buffer, ANSI escape stripping, and platform PTY lifecycle management.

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
    /// Real pseudo-terminal (POSIX `openpty` + `setsid` + `TIOCSCTTY` on Unix, ConPTY on Windows)
    /// with `vt100` screen buffer.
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

/// Quotes a single command-line argument according to Microsoft C runtime (`CommandLineToArgvW`) rules.
#[cfg(any(windows, test))]
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\x0B' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            // Double preceding backslashes and escape the quote itself.
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    // Double trailing backslashes before closing quote.
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds a NUL-terminated UTF-16 Windows command line for `CreateProcessW`.
#[cfg(any(windows, test))]
pub(crate) fn build_windows_command_line(
    program: &str,
    args: &[String],
) -> Result<Vec<u16>, crate::error::SandboxError> {
    if program.contains('\0')
        || program.contains('"')
        || program.contains('\r')
        || program.contains('\n')
    {
        return Err(crate::error::SandboxError::InvalidSpec(
            "program contains forbidden NUL, quote, or newline character".to_string(),
        ));
    }
    let mut line = quote_windows_arg(program);
    for arg in args {
        if arg.contains('\0') {
            return Err(crate::error::SandboxError::InvalidSpec(
                "argument contains NUL byte".to_string(),
            ));
        }
        line.push(' ');
        line.push_str(&quote_windows_arg(arg));
    }
    let mut wide: Vec<u16> = line.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Builds a case-insensitively deduplicated, sorted, double-NUL-terminated UTF-16 environment
/// block suitable for `CreateProcessW(..., CREATE_UNICODE_ENVIRONMENT, ...)`.
///
/// Preserves valid Windows hidden per-drive variables (leading `'='` such as `=C:`, `=D:`,
/// `=::`, `=ExitCode`) inherited from `base_env`, while strictly rejecting any `'='` or NUL
/// in caller-supplied `overrides`.
#[cfg(any(windows, test))]
pub(crate) fn build_windows_environment_block(
    base_env: &[(String, String)],
    overrides: &[(String, String)],
) -> Result<Vec<u16>, crate::error::SandboxError> {
    use std::collections::BTreeMap;

    // Key by uppercase name for case-insensitive Windows deduplication while preserving casing.
    let mut merged: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (k, v) in base_env {
        if k.is_empty() || k.contains('\0') || v.contains('\0') {
            continue;
        }
        if let Some(rest) = k.strip_prefix('=') {
            // Valid Windows hidden per-drive / exit-code entries have a single leading '='.
            if rest.is_empty() || rest.contains('=') {
                continue;
            }
        } else if k.contains('=') {
            continue;
        }
        merged.insert(k.to_uppercase(), (k.clone(), v.clone()));
    }

    for (k, v) in overrides {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(crate::error::SandboxError::InvalidSpec(format!(
                "invalid environment entry for key '{k}'"
            )));
        }
        merged.insert(k.to_uppercase(), (k.clone(), v.clone()));
    }

    let mut block = Vec::new();
    for (k, v) in merged.into_values() {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg(windows)]
pub(crate) mod windows_pty {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use chrono::Utc;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::Console::{
        COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
    };
    use windows_sys::Win32::System::IO::CancelIoEx;
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
        InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, ResumeThread, STARTUPINFOEXW,
        STARTUPINFOW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    };

    use super::{
        PtySize, VirtualTerminalScreen, build_windows_command_line,
        build_windows_environment_block,
    };
    use crate::error::SandboxError;
    use crate::ring_log::{LogStream, RingLogBuffer, Utf8LineDecoder};
    use crate::tree_kill::WindowsJobHandle;

    const PTY_READ_CHUNK_BYTES: usize = 8 * 1024;
    const PTY_MAX_CHUNKS_PER_YIELD: usize = 8;
    const PTY_MAX_LINE_BYTES: usize = 16 * 1024;
    const PTY_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

    /// RAII wrapper around an owned Win32 kernel `HANDLE`.
    pub(crate) struct OwnedWinHandle {
        handle: HANDLE,
    }

    // SAFETY: Win32 kernel handles (pipes, process handles, thread handles) are thread-safe to
    // transfer across threads and synchronize via kernel APIs.
    unsafe impl Send for OwnedWinHandle {}
    unsafe impl Sync for OwnedWinHandle {}

    impl OwnedWinHandle {
        pub(crate) fn new(handle: HANDLE) -> Option<Self> {
            if handle == 0 || handle == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self { handle })
            }
        }

        pub(crate) fn raw(&self) -> HANDLE {
            self.handle
        }
    }

    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: `self.handle` is exclusively owned and closed exactly once here.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
                self.handle = 0;
            }
        }
    }

    /// Pointer-aligned RAII wrapper around a Win32 `PROC_THREAD_ATTRIBUTE_LIST`.
    struct ProcThreadAttrList {
        _storage: Vec<usize>,
        ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
    }

    impl ProcThreadAttrList {
        fn new_for_pseudoconsole(hpc: HPCON) -> Result<Self, SandboxError> {
            let mut required_bytes: usize = 0;
            // First call queries the required byte size (expected to return FALSE with ERROR_INSUFFICIENT_BUFFER).
            unsafe {
                let _ = InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut required_bytes);
            }
            if required_bytes == 0 {
                return Err(SandboxError::PtyOperationFailed(format!(
                    "InitializeProcThreadAttributeList size query failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let words = required_bytes.div_ceil(size_of::<usize>());
            let mut storage = vec![0usize; words];
            let ptr = storage.as_mut_ptr().cast::<c_void>();
            let mut buf_size = storage.len() * size_of::<usize>();

            // SAFETY: `ptr` points to a pointer-aligned buffer of `buf_size` bytes.
            let init_ok =
                unsafe { InitializeProcThreadAttributeList(ptr, 1, 0, &mut buf_size) };
            if init_ok == 0 {
                return Err(SandboxError::PtyOperationFailed(format!(
                    "InitializeProcThreadAttributeList failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let guard = Self {
                _storage: storage,
                ptr,
            };

            // SAFETY: Per MSDN, `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` takes the `HPCON` value
            // directly cast to `*const c_void` (NOT a pointer to `HPCON`) with size `size_of::<HPCON>()`.
            let update_ok = unsafe {
                UpdateProcThreadAttribute(
                    guard.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                    hpc as *const c_void,
                    size_of::<HPCON>(),
                    null_mut(),
                    null(),
                )
            };
            if update_ok == 0 {
                return Err(SandboxError::PtyOperationFailed(format!(
                    "UpdateProcThreadAttribute(PSEUDOCONSOLE) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            Ok(guard)
        }

        fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.ptr
        }
    }

    impl Drop for ProcThreadAttrList {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was initialized by `InitializeProcThreadAttributeList` and
                // `_storage` is still alive during `Drop::drop`.
                unsafe {
                    DeleteProcThreadAttributeList(self.ptr);
                }
                self.ptr = null_mut();
            }
        }
    }

    struct ScopedHpcon(HPCON);

    impl ScopedHpcon {
        fn into_raw(mut self) -> HPCON {
            let h = self.0;
            self.0 = 0;
            h
        }
    }

    impl Drop for ScopedHpcon {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: Closes an un-transferred `HPCON` on early spawn error.
                unsafe {
                    ClosePseudoConsole(self.0);
                }
                self.0 = 0;
            }
        }
    }

    fn create_non_inheritable_pipe() -> Result<(OwnedWinHandle, OwnedWinHandle), SandboxError> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 0,
        };
        let mut read_raw: HANDLE = 0;
        let mut write_raw: HANDLE = 0;
        // SAFETY: Valid output handle pointers and non-inheritable `SECURITY_ATTRIBUTES`.
        let ok = unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, 0) };
        if ok == 0 {
            return Err(SandboxError::PtyOperationFailed(format!(
                "CreatePipe failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let read_h = OwnedWinHandle::new(read_raw).ok_or_else(|| {
            SandboxError::PtyOperationFailed("CreatePipe returned invalid read handle".to_string())
        })?;
        let write_h = OwnedWinHandle::new(write_raw).ok_or_else(|| {
            SandboxError::PtyOperationFailed("CreatePipe returned invalid write handle".to_string())
        })?;
        Ok((read_h, write_h))
    }

    fn to_coord(size: PtySize) -> COORD {
        let clamped = PtySize::new(size.cols, size.rows);
        COORD {
            X: clamped.cols as i16,
            Y: clamped.rows as i16,
        }
    }

    fn encode_wide_path(path: &Path) -> Result<Vec<u16>, SandboxError> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(SandboxError::InvalidSpec(
                "workdir path contains NUL character".to_string(),
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    /// Active Windows ConPTY controller managing `HPCON`, stdin pipe, and output reader shutdown.
    pub(crate) struct WindowsPtyMaster {
        hpc: Mutex<Option<HPCON>>,
        input_write: Mutex<Option<Arc<OwnedWinHandle>>>,
        output_read: Arc<OwnedWinHandle>,
        shutdown_requested: Arc<AtomicBool>,
    }

    // SAFETY: All Win32 handles inside `WindowsPtyMaster` are synchronized via `Mutex` / `Arc`.
    unsafe impl Send for WindowsPtyMaster {}
    unsafe impl Sync for WindowsPtyMaster {}

    impl WindowsPtyMaster {
        /// Writes `bytes` to the ConPTY input pipe with a hard 5s timeout (`CancelIoEx` on timeout).
        pub(crate) async fn write_all(&self, bytes: Vec<u8>) -> Result<usize, SandboxError> {
            if bytes.is_empty() {
                return Ok(0);
            }
            let write_handle = self
                .input_write
                .lock()
                .map_err(|_| SandboxError::Internal("ConPTY input mutex poisoned".to_string()))?
                .clone()
                .ok_or_else(|| {
                    SandboxError::StdinClosed("ConPTY input pipe is already closed".to_string())
                })?;

            let handle_for_cancel = Arc::clone(&write_handle);
            let io_task =
                tokio::task::spawn_blocking(move || write_all_win_pipe(&write_handle, &bytes));

            match tokio::time::timeout(PTY_WRITE_TIMEOUT, io_task).await {
                Ok(Ok(res)) => res,
                Ok(Err(join_err)) => Err(SandboxError::PtyOperationFailed(format!(
                    "ConPTY write task failed: {join_err}"
                ))),
                Err(_) => {
                    // SAFETY: `handle_for_cancel` keeps the pipe handle valid while cancelling pending I/O.
                    unsafe {
                        let _ = CancelIoEx(handle_for_cancel.raw(), null());
                    }
                    Err(SandboxError::PtyOperationFailed(
                        "timed out waiting for ConPTY input write readiness".to_string(),
                    ))
                }
            }
        }

        /// Resizes the active ConPTY via `ResizePseudoConsole`.
        pub(crate) fn resize(&self, _pgid: u32, size: PtySize) -> Result<(), SandboxError> {
            let guard = self
                .hpc
                .lock()
                .map_err(|_| SandboxError::Internal("ConPTY handle mutex poisoned".to_string()))?;
            let Some(hpc) = *guard else {
                return Err(SandboxError::PtyOperationFailed(
                    "ConPTY handle already closed".to_string(),
                ));
            };
            let coord = to_coord(size);
            // SAFETY: `hpc` is held open under the `self.hpc` lock.
            let hr = unsafe { ResizePseudoConsole(hpc, coord) };
            if hr < 0 {
                return Err(SandboxError::PtyOperationFailed(format!(
                    "ResizePseudoConsole failed with HRESULT 0x{:08X}",
                    hr as u32
                )));
            }
            Ok(())
        }

        /// Idempotently closes the input write handle and `HPCON`, allowing `conhost.exe` to flush
        /// final buffered output and deliver `ERROR_BROKEN_PIPE` EOF to the reader thread.
        pub(crate) fn close_pseudo_console(&self) {
            if let Ok(mut guard) = self.input_write.lock() {
                guard.take();
            }
            let hpc_opt = self.hpc.lock().ok().and_then(|mut g| g.take());
            if let Some(hpc) = hpc_opt {
                // SAFETY: `hpc` was removed from `self.hpc` so `ClosePseudoConsole` runs at most once.
                unsafe {
                    ClosePseudoConsole(hpc);
                }
            }
        }

        /// Closes the pseudoconsole FIRST (while the reader thread is still draining `output_read`
        /// so `ClosePseudoConsole` never deadlocks on a full pipe), then flags reader shutdown and
        /// cancels any remaining pending `ReadFile`.
        pub(crate) fn signal_reader_shutdown(&self) {
            self.close_pseudo_console();
            self.shutdown_requested.store(true, Ordering::Release);
            // SAFETY: `self.output_read` is kept alive by `Arc` while cancelling any blocked `ReadFile`.
            unsafe {
                let _ = CancelIoEx(self.output_read.raw(), null());
            }
        }
    }

    impl Drop for WindowsPtyMaster {
        fn drop(&mut self) {
            self.signal_reader_shutdown();
        }
    }

    /// Result of spawning a sandboxed child attached to a real Windows ConPTY + Job Object.
    pub(crate) struct WindowsConPtySpawn {
        pub pid: u32,
        pub process_handle: Arc<OwnedWinHandle>,
        pub windows_job: Option<WindowsJobHandle>,
        pub master: Arc<WindowsPtyMaster>,
        pub reader_handle: tokio::task::JoinHandle<()>,
    }

    /// Spawns `program` with `args` attached to a fresh Windows ConPTY and Job Object,
    /// streaming ConPTY output through `VirtualTerminalScreen` and `RingLogBuffer(LogStream::Pty)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_conpty_process(
        program: &str,
        args: &[String],
        workdir: &Path,
        env_overrides: &[(String, String)],
        size: PtySize,
        logs: Arc<Mutex<RingLogBuffer>>,
        screen: Arc<Mutex<VirtualTerminalScreen>>,
    ) -> Result<WindowsConPtySpawn, SandboxError> {
        let mut cmdline = build_windows_command_line(program, args)?;
        let base_env: Vec<(String, String)> = std::env::vars().collect();
        let env_block = build_windows_environment_block(&base_env, env_overrides)?;
        let workdir_wide = encode_wide_path(workdir)?;

        let (pty_in_read, pty_in_write) = create_non_inheritable_pipe()?;
        let (pty_out_read, pty_out_write) = create_non_inheritable_pipe()?;

        let mut raw_hpc: HPCON = 0;
        // SAFETY: Both pipe handles are open; `CreatePseudoConsole` duplicates them into conhost.
        let hr = unsafe {
            CreatePseudoConsole(
                to_coord(size),
                pty_in_read.raw(),
                pty_out_write.raw(),
                0,
                &mut raw_hpc,
            )
        };
        // Close the ConPTY-side pipe ends immediately regardless of result so parent never holds
        // `pty_out_write` open (which would block EOF after `ClosePseudoConsole`).
        drop(pty_in_read);
        drop(pty_out_write);

        if hr < 0 || raw_hpc == 0 {
            return Err(SandboxError::PtyOperationFailed(format!(
                "CreatePseudoConsole failed with HRESULT 0x{:08X}",
                hr as u32
            )));
        }
        let scoped_hpc = ScopedHpcon(raw_hpc);

        let attr_list = ProcThreadAttrList::new_for_pseudoconsole(scoped_hpc.0)?;
        let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si_ex.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si_ex.lpAttributeList = attr_list.as_ptr();

        let job = WindowsJobHandle::create().map_err(|err| {
            SandboxError::SpawnFailed(format!(
                "failed to create Windows Job Object for ConPTY child '{program}': {err}"
            ))
        })?;

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let creation_flags = EXTENDED_STARTUPINFO_PRESENT
            | CREATE_NEW_PROCESS_GROUP
            | CREATE_UNICODE_ENVIRONMENT
            | CREATE_SUSPENDED;

        // SAFETY: `cmdline` is mutable NUL-terminated UTF-16, `env_block` is double-NUL UTF-16,
        // `workdir_wide` is NUL-terminated UTF-16, and `si_ex.StartupInfo` begins a valid `STARTUPINFOEXW`.
        let created = unsafe {
            CreateProcessW(
                null(),
                cmdline.as_mut_ptr(),
                null(),
                null(),
                0,
                creation_flags,
                env_block.as_ptr().cast(),
                workdir_wide.as_ptr(),
                &si_ex.StartupInfo as *const STARTUPINFOW,
                &mut pi,
            )
        };
        drop(attr_list);

        if created == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "CreateProcessW(ConPTY) failed for '{program}': {}",
                std::io::Error::last_os_error()
            )));
        }

        let proc_handle = OwnedWinHandle::new(pi.hProcess).ok_or_else(|| {
            if pi.hThread != 0 && pi.hThread != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(pi.hThread);
                }
            }
            SandboxError::SpawnFailed("CreateProcessW returned invalid hProcess".to_string())
        })?;
        let thread_handle = OwnedWinHandle::new(pi.hThread).ok_or_else(|| {
            unsafe {
                let _ = TerminateProcess(proc_handle.raw(), 1);
            }
            SandboxError::SpawnFailed("CreateProcessW returned invalid hThread".to_string())
        })?;

        let pid = pi.dwProcessId;
        // Fail closed if Job Object assignment fails on the suspended child: terminate immediately
        // so an un-jailed process is never resumed.
        if let Err(err) = job.assign_process_handle(proc_handle.raw()) {
            unsafe {
                let _ = TerminateProcess(proc_handle.raw(), 1);
            }
            return Err(SandboxError::SpawnFailed(format!(
                "failed to assign ConPTY process {pid} to Windows Job Object: {err}"
            )));
        }
        let windows_job = Some(job);

        // Resume primary thread now that Job Object assignment is complete.
        // SAFETY: `thread_handle` is the valid suspended primary thread handle from `CreateProcessW`.
        let resume_rc = unsafe { ResumeThread(thread_handle.raw()) };
        drop(thread_handle);
        if resume_rc == u32::MAX {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = TerminateProcess(proc_handle.raw(), 1);
            }
            return Err(SandboxError::SpawnFailed(format!(
                "ResumeThread failed for ConPTY child '{program}': {err}"
            )));
        }

        let output_read = Arc::new(pty_out_read);
        let output_for_reader = Arc::clone(&output_read);
        let shutdown_requested = Arc::new(AtomicBool::new(false));
        let shutdown_for_reader = Arc::clone(&shutdown_requested);

        let reader_handle = tokio::task::spawn_blocking(move || {
            pump_conpty_output(output_for_reader, shutdown_for_reader, logs, screen);
        });

        let master = Arc::new(WindowsPtyMaster {
            hpc: Mutex::new(Some(scoped_hpc.into_raw())),
            input_write: Mutex::new(Some(Arc::new(pty_in_write))),
            output_read,
            shutdown_requested,
        });

        Ok(WindowsConPtySpawn {
            pid,
            process_handle: Arc::new(proc_handle),
            windows_job,
            master,
            reader_handle,
        })
    }

    /// Blocks until the Windows process handle signals exit and returns its exit code.
    pub(crate) fn wait_win_process_exit(handle: &OwnedWinHandle) -> Option<i32> {
        // SAFETY: `handle` is a valid process handle kept alive by caller's `Arc`.
        let wait_rc = unsafe { WaitForSingleObject(handle.raw(), INFINITE) };
        if wait_rc != WAIT_OBJECT_0 {
            return None;
        }
        let mut code: u32 = 0;
        // SAFETY: `handle` is valid and exited.
        let ok = unsafe { GetExitCodeProcess(handle.raw(), &mut code) };
        (ok != 0).then_some(code as i32)
    }

    /// Best-effort immediate termination of a Windows process handle.
    pub(crate) fn terminate_win_process_handle(handle: &OwnedWinHandle) {
        // SAFETY: `handle` is an open process handle with `PROCESS_TERMINATE`.
        unsafe {
            let _ = TerminateProcess(handle.raw(), 1);
        }
    }

    fn write_all_win_pipe(handle: &OwnedWinHandle, bytes: &[u8]) -> Result<usize, SandboxError> {
        let mut offset = 0usize;
        while offset < bytes.len() {
            let remaining = &bytes[offset..];
            let chunk_len = remaining.len().min(u32::MAX as usize) as u32;
            let mut written: u32 = 0;
            // SAFETY: `handle` is open and `remaining` is valid for read of `chunk_len` bytes.
            let ok = unsafe {
                WriteFile(
                    handle.raw(),
                    remaining.as_ptr(),
                    chunk_len,
                    &mut written,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error().map(|c| c as u32) {
                    Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA) => {
                        return Err(SandboxError::StdinClosed(format!(
                            "ConPTY input pipe is closed: {err}"
                        )));
                    }
                    Some(ERROR_OPERATION_ABORTED) => {
                        return Err(SandboxError::PtyOperationFailed(
                            "ConPTY input write aborted due to timeout or shutdown".to_string(),
                        ));
                    }
                    _ => {
                        return Err(SandboxError::PtyOperationFailed(format!(
                            "WriteFile to ConPTY input pipe failed: {err}"
                        )));
                    }
                }
            }
            if written == 0 {
                return Err(SandboxError::StdinClosed(
                    "ConPTY input pipe closed during write".to_string(),
                ));
            }
            offset += written as usize;
        }
        Ok(offset)
    }

    fn pump_conpty_output(
        output_read: Arc<OwnedWinHandle>,
        shutdown_requested: Arc<AtomicBool>,
        logs: Arc<Mutex<RingLogBuffer>>,
        screen: Arc<Mutex<VirtualTerminalScreen>>,
    ) {
        let mut buf = vec![0u8; PTY_READ_CHUNK_BYTES];
        let mut decoder = Utf8LineDecoder::new(PTY_MAX_LINE_BYTES);
        let mut chunks_since_yield = 0usize;

        while !shutdown_requested.load(Ordering::Acquire) {
            let mut bytes_read: u32 = 0;
            // SAFETY: `output_read` is kept alive by `Arc` and `buf` is writable.
            let ok = unsafe {
                ReadFile(
                    output_read.raw(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut bytes_read,
                    null_mut(),
                )
            };
            if ok == 0 || bytes_read == 0 {
                break;
            }

            let chunk = &buf[..bytes_read as usize];
            let ts = Utc::now().timestamp_millis();
            if let Ok(mut scr) = screen.lock() {
                scr.process(chunk, ts);
            }
            decoder.push_bytes(chunk, |line| {
                if let Ok(mut guard) = logs.lock() {
                    guard.push(LogStream::Pty, line, ts);
                }
            });

            chunks_since_yield += 1;
            if chunks_since_yield >= PTY_MAX_CHUNKS_PER_YIELD {
                chunks_since_yield = 0;
                std::thread::yield_now();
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

    #[test]
    fn windows_command_line_quoting_and_env_block_handle_spaces_quotes_and_dedup() {
        assert_eq!(quote_windows_arg("simple.exe"), "simple.exe");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(
            quote_windows_arg(r#"C:\Program Files\App\bin.exe"#),
            r#""C:\Program Files\App\bin.exe""#
        );
        assert_eq!(
            quote_windows_arg(r#"a\"b c\"#),
            r#""a\\\"b c\\""#
        );

        let wide = build_windows_command_line(
            r#"C:\Program Files\python.exe"#,
            &["-c".into(), r#"print("hi there")"#.into()],
        )
        .unwrap();
        assert_eq!(wide.last(), Some(&0));
        let decoded = String::from_utf16(&wide[..wide.len() - 1]).unwrap();
        assert_eq!(
            decoded,
            r#""C:\Program Files\python.exe" -c "print(\"hi there\")""#
        );
        assert!(build_windows_command_line("bad\0prog", &[]).is_err());
        assert!(build_windows_command_line(r#"bad"prog.exe"#, &[]).is_err());
        assert!(build_windows_command_line("bad\rprog.exe", &[]).is_err());
        assert!(build_windows_command_line("bad\nprog.exe", &[]).is_err());

        let env_block = build_windows_environment_block(
            &[
                ("=C:".into(), r#"C:\Users\dev"#.into()),
                ("=D:".into(), r#"D:\work"#.into()),
                ("=::".into(), r#"::\ "#.into()),
                ("=ExitCode".into(), "00000000".into()),
                ("Path".into(), r#"C:\Windows"#.into()),
                ("FOO".into(), "1".into()),
            ],
            &[
                ("PATH".into(), r#"C:\Custom"#.into()),
                ("TERM".into(), "xterm-256color".into()),
            ],
        )
        .unwrap();
        assert!(env_block.ends_with(&[0, 0]));
        let entries: Vec<String> = env_block[..env_block.len() - 1]
            .split(|&u| u == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf16(s).unwrap())
            .collect();
        assert_eq!(
            entries,
            vec![
                r#"=::=::\ "#,
                r#"=C:=C:\Users\dev"#,
                r#"=D:=D:\work"#,
                "=ExitCode=00000000",
                "FOO=1",
                r#"PATH=C:\Custom"#,
                "TERM=xterm-256color",
            ]
        );
        // Caller overrides MUST still strictly reject any '=' in keys.
        assert!(
            build_windows_environment_block(&[], &[("=C:".into(), r#"C:\"#.into())]).is_err()
        );
        assert!(
            build_windows_environment_block(&[], &[("BAD=KEY".into(), "1".into())]).is_err()
        );
    }
}
