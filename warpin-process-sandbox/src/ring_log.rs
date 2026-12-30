//! Bounded, monotonic-cursor, UTF-8-safe ring log buffer for sandboxed processes.

use std::collections::VecDeque;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Accounted memory overhead per stored [`LogEntry`] so empty/tiny lines cannot OOM the buffer.
pub const ENTRY_OVERHEAD_BYTES: usize = 64;
/// Maximum number of entries returned in a single [`RingLogBuffer::read`] call.
pub const MAX_ENTRIES_PER_READ: usize = 2048;

/// Stream origin of a captured log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
    Pty,
}

/// Filter applied when reading or probing captured log entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStreamFilter {
    #[default]
    All,
    Stdout,
    Stderr,
    Pty,
}

impl LogStreamFilter {
    pub const fn matches(self, stream: LogStream) -> bool {
        match self {
            Self::All => true,
            Self::Stdout => matches!(stream, LogStream::Stdout),
            Self::Stderr => matches!(stream, LogStream::Stderr),
            Self::Pty => matches!(stream, LogStream::Pty),
        }
    }
}

/// Single log line or chunk captured from a managed process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub stream: LogStream,
    pub timestamp_ms: i64,
    pub text: String,
}

/// Incremental log slice returned from [`RingLogBuffer::read`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingLogSlice {
    pub entries: Vec<LogEntry>,
    pub next_cursor: u64,
    pub earliest_cursor: u64,
    pub dropped_bytes: u64,
    pub truncated: bool,
}

/// Truncates `input` to a prefix of at most `max_bytes` bytes without splitting UTF-8 code points.
pub fn truncate_utf8_prefix(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Truncates `input` to a suffix of at most `max_bytes` bytes without splitting UTF-8 code points.
pub fn truncate_utf8_suffix(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut start = input.len() - max_bytes;
    while start < input.len() && !input.is_char_boundary(start) {
        start += 1;
    }
    &input[start..]
}

fn entry_accounted_bytes(text_len: usize) -> usize {
    text_len.saturating_add(ENTRY_OVERHEAD_BYTES)
}

/// Fixed-capacity FIFO ring buffer for stdout/stderr entries.
///
/// Tracks both payload byte length (`current_bytes`) and total accounted memory including
/// [`ENTRY_OVERHEAD_BYTES`] per entry (`accounted_bytes`) so streams of empty or 1-byte lines
/// cannot grow memory without bound.
#[derive(Debug)]
pub struct RingLogBuffer {
    capacity_bytes: usize,
    current_bytes: usize,
    accounted_bytes: usize,
    dropped_bytes: u64,
    dropped_entries: u64,
    next_seq: u64,
    entries: VecDeque<LogEntry>,
}

impl RingLogBuffer {
    /// Creates a new ring buffer capped at `capacity_bytes` (clamped to at least 256 bytes).
    pub fn new(capacity_bytes: usize) -> Self {
        Self {
            capacity_bytes: capacity_bytes.max(256),
            current_bytes: 0,
            accounted_bytes: 0,
            dropped_bytes: 0,
            dropped_entries: 0,
            next_seq: 1,
            entries: VecDeque::new(),
        }
    }

    pub const fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }

    /// Payload bytes currently retained across all entries.
    pub const fn current_bytes(&self) -> usize {
        self.current_bytes
    }

    /// Accounted memory bytes (payload + per-entry struct overhead) currently retained.
    pub const fn accounted_bytes(&self) -> usize {
        self.accounted_bytes
    }

    /// Number of retained entries currently in the ring buffer.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total payload bytes evicted or trimmed due to capacity enforcement.
    pub const fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes
    }

    /// Total entries evicted due to capacity enforcement.
    pub const fn dropped_entries(&self) -> u64 {
        self.dropped_entries
    }

    pub fn earliest_cursor(&self) -> u64 {
        self.entries
            .front()
            .map_or(self.next_seq, |entry| entry.seq)
    }

    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Appends a log entry, evicting oldest entries when capacity (including per-entry overhead)
    /// is exceeded.
    ///
    /// If `text` alone exceeds the buffer's maximum payload budget, its UTF-8-safe suffix is kept
    /// and the discarded prefix byte length is added to [`Self::dropped_bytes`].
    pub fn push(&mut self, stream: LogStream, mut text: String, timestamp_ms: i64) -> u64 {
        let max_single_payload = self.capacity_bytes.saturating_sub(ENTRY_OVERHEAD_BYTES);
        if text.len() > max_single_payload {
            let kept = truncate_utf8_suffix(&text, max_single_payload).to_owned();
            let discarded = text.len().saturating_sub(kept.len());
            self.dropped_bytes = self.dropped_bytes.saturating_add(discarded as u64);
            text = kept;
        }

        let incoming_payload = text.len();
        let incoming_accounted = entry_accounted_bytes(incoming_payload);

        while self.accounted_bytes.saturating_add(incoming_accounted) > self.capacity_bytes {
            if let Some(evicted) = self.entries.pop_front() {
                let evicted_payload = evicted.text.len();
                let evicted_accounted = entry_accounted_bytes(evicted_payload);
                self.current_bytes = self.current_bytes.saturating_sub(evicted_payload);
                self.accounted_bytes = self.accounted_bytes.saturating_sub(evicted_accounted);
                self.dropped_bytes = self.dropped_bytes.saturating_add(evicted_payload as u64);
                self.dropped_entries = self.dropped_entries.saturating_add(1);
            } else {
                break;
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.current_bytes = self.current_bytes.saturating_add(incoming_payload);
        self.accounted_bytes = self.accounted_bytes.saturating_add(incoming_accounted);
        self.entries.push_back(LogEntry {
            seq,
            stream,
            timestamp_ms,
            text,
        });
        seq
    }

    /// Reads entries starting at `seq >= cursor.unwrap_or(0)` up to `max_bytes` (accounting for
    /// empty/short line overhead and a strict per-read entry cap).
    pub fn read(
        &self,
        cursor: Option<u64>,
        max_bytes: usize,
        filter: LogStreamFilter,
    ) -> RingLogSlice {
        let earliest_cursor = self.earliest_cursor();
        let start_seq = cursor.unwrap_or(0);
        let budget = max_bytes.max(1);
        // Bound entry count so empty lines cannot bypass byte budgets with massive JSON arrays.
        let max_entries = (budget / 16).clamp(1, MAX_ENTRIES_PER_READ);

        let mut out = Vec::new();
        let mut used_bytes = 0usize;
        let mut truncated = false;
        let mut next_cursor = self.next_seq;

        for entry in &self.entries {
            if entry.seq < start_seq {
                continue;
            }
            if !filter.matches(entry.stream) {
                continue;
            }

            if out.len() >= max_entries {
                next_cursor = entry.seq;
                truncated = true;
                break;
            }

            // Charge at least 1 byte for empty lines so they consume read budget.
            let entry_cost = entry.text.len().max(1);
            if used_bytes.saturating_add(entry_cost) > budget {
                if out.is_empty() {
                    // Guarantee forward progress even when a single entry exceeds `max_bytes`.
                    let clipped = truncate_utf8_prefix(&entry.text, budget).to_owned();
                    let mut clipped_entry = entry.clone();
                    clipped_entry.text = clipped;
                    next_cursor = entry.seq.saturating_add(1);
                    out.push(clipped_entry);
                    truncated = true;
                } else {
                    next_cursor = entry.seq;
                    truncated = true;
                }
                break;
            }

            used_bytes = used_bytes.saturating_add(entry_cost);
            out.push(entry.clone());
        }

        RingLogSlice {
            entries: out,
            next_cursor,
            earliest_cursor,
            dropped_bytes: self.dropped_bytes,
            truncated,
        }
    }

    /// Finds the first retained log line matching `regex` and `filter`.
    pub fn find_matching_line(&self, regex: &Regex, filter: LogStreamFilter) -> Option<String> {
        self.entries
            .iter()
            .filter(|entry| filter.matches(entry.stream))
            .find(|entry| regex.is_match(&entry.text))
            .map(|entry| entry.text.clone())
    }

    /// Collects the most recent retained log output up to `max_bytes`, preserving UTF-8 boundaries.
    pub fn tail_text(&self, max_bytes: usize) -> String {
        if max_bytes == 0 || self.entries.is_empty() {
            return String::new();
        }

        let mut chunks: Vec<&str> = Vec::new();
        let mut remaining = max_bytes;

        for entry in self.entries.iter().rev() {
            let line = entry.text.as_str();
            let separator_cost = usize::from(!chunks.is_empty());
            if line.len() + separator_cost <= remaining {
                chunks.push(line);
                remaining -= line.len() + separator_cost;
            } else {
                let avail = remaining.saturating_sub(separator_cost);
                if avail > 0 {
                    let suffix = truncate_utf8_suffix(line, avail);
                    if !suffix.is_empty() {
                        chunks.push(suffix);
                    }
                }
                break;
            }
            if remaining == 0 {
                break;
            }
        }

        chunks.reverse();
        chunks.join("\n")
    }

    /// Returns up to the most recent `max_entries` retained log entries fitting within `max_bytes`.
    pub fn tail_entries(&self, max_entries: usize, max_bytes: usize) -> Vec<LogEntry> {
        if max_entries == 0 || max_bytes == 0 || self.entries.is_empty() {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut remaining = max_bytes;

        for entry in self.entries.iter().rev() {
            if out.len() >= max_entries {
                break;
            }
            let cost = entry.text.len().max(1);
            if cost <= remaining {
                remaining -= cost;
                out.push(entry.clone());
            } else if out.is_empty() {
                let mut clipped = entry.clone();
                clipped.text = truncate_utf8_suffix(&entry.text, remaining).to_owned();
                out.push(clipped);
                break;
            } else {
                break;
            }
        }

        out.reverse();
        out
    }
}

/// Incremental UTF-8 line decoder that preserves multi-byte characters split across `read()` calls
/// and bounds individual line lengths so huge outputs without newlines cannot exhaust memory.
#[derive(Debug)]
pub struct Utf8LineDecoder {
    pending_utf8: Vec<u8>,
    current_line: String,
    max_line_bytes: usize,
}

impl Utf8LineDecoder {
    pub fn new(max_line_bytes: usize) -> Self {
        Self {
            pending_utf8: Vec::new(),
            current_line: String::new(),
            max_line_bytes: max_line_bytes.max(256),
        }
    }

    /// Feeds raw bytes from a pipe and invokes `emit` for each completed line or bounded chunk.
    pub fn push_bytes<F>(&mut self, chunk: &[u8], mut emit: F)
    where
        F: FnMut(String),
    {
        if chunk.is_empty() {
            return;
        }
        self.pending_utf8.extend_from_slice(chunk);

        loop {
            match std::str::from_utf8(&self.pending_utf8) {
                Ok(valid) => {
                    let owned = valid.to_owned();
                    self.pending_utf8.clear();
                    self.push_valid_str(&owned, &mut emit);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&self.pending_utf8[..valid_up_to])
                            .expect("valid_up_to slice must be valid UTF-8")
                            .to_owned();
                        self.push_valid_str(&valid, &mut emit);
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            self.push_valid_str("\u{FFFD}", &mut emit);
                            let drain_end = valid_up_to + invalid_len;
                            self.pending_utf8.drain(..drain_end);
                        }
                        None => {
                            if valid_up_to > 0 {
                                self.pending_utf8.drain(..valid_up_to);
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    /// Flushes any trailing partial UTF-8 bytes or unterminated line on EOF.
    pub fn finish<F>(&mut self, mut emit: F)
    where
        F: FnMut(String),
    {
        if !self.pending_utf8.is_empty() {
            let lossy = String::from_utf8_lossy(&self.pending_utf8).into_owned();
            self.pending_utf8.clear();
            self.push_valid_str(&lossy, &mut emit);
        }
        if !self.current_line.is_empty() {
            let line = std::mem::take(&mut self.current_line);
            emit(line);
        }
    }

    fn push_valid_str<F>(&mut self, text: &str, emit: &mut F)
    where
        F: FnMut(String),
    {
        for ch in text.chars() {
            if ch == '\n' {
                if self.current_line.ends_with('\r') {
                    self.current_line.pop();
                }
                let line = std::mem::take(&mut self.current_line);
                emit(line);
                continue;
            }
            if self.current_line.len() + ch.len_utf8() > self.max_line_bytes {
                let line = std::mem::take(&mut self.current_line);
                emit(line);
            }
            self.current_line.push(ch);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_overflow_cjk_preserves_utf8_and_monotonic_cursor() {
        let cap = 2 * 1024 * 1024; // 2 MiB
        let mut ring = RingLogBuffer::new(cap);
        let unit = "日志行-中文测试-🚀-".repeat(20);
        let mut total_pushed = 0u64;

        for i in 0..7500u64 {
            let line = format!("[{i:05}] {unit}");
            total_pushed += line.len() as u64;
            ring.push(LogStream::Stdout, line, 1_700_000_000_000 + i as i64);
        }

        assert!(ring.accounted_bytes() <= cap);
        assert!(ring.current_bytes() <= cap);
        assert!(ring.dropped_bytes() > 0);
        assert_eq!(
            ring.current_bytes() as u64 + ring.dropped_bytes(),
            total_pushed
        );
        assert!(ring.earliest_cursor() > 1);

        let mut cursor = Some(1u64);
        let mut seen_seqs = Vec::new();
        loop {
            let slice = ring.read(cursor, 32 * 1024, LogStreamFilter::All);
            assert_eq!(slice.earliest_cursor, ring.earliest_cursor());
            assert_eq!(slice.dropped_bytes, ring.dropped_bytes());
            for entry in &slice.entries {
                assert!(std::str::from_utf8(entry.text.as_bytes()).is_ok());
                if let Some(&prev) = seen_seqs.last() {
                    assert!(entry.seq > prev);
                }
                seen_seqs.push(entry.seq);
            }
            if !slice.truncated {
                assert_eq!(slice.next_cursor, ring.next_seq());
                break;
            }
            assert!(slice.next_cursor > cursor.unwrap_or(0));
            cursor = Some(slice.next_cursor);
        }

        assert!(!seen_seqs.is_empty());
        assert_eq!(*seen_seqs.first().unwrap(), ring.earliest_cursor());
        assert_eq!(*seen_seqs.last().unwrap(), ring.next_seq() - 1);

        let tail_poll = ring.read(Some(ring.next_seq()), 32 * 1024, LogStreamFilter::All);
        assert!(tail_poll.entries.is_empty());
        assert_eq!(tail_poll.next_cursor, ring.next_seq());
    }

    #[test]
    fn empty_and_one_byte_lines_cannot_oom_buffer_or_bypass_read_cap() {
        let cap = 64 * 1024;
        let mut ring = RingLogBuffer::new(cap);
        for i in 0..50_000i64 {
            ring.push(LogStream::Stdout, String::new(), i);
        }
        assert!(ring.accounted_bytes() <= cap);
        assert!(ring.len() <= cap / ENTRY_OVERHEAD_BYTES);
        assert!(ring.dropped_entries() > 48_000);
        assert!(ring.earliest_cursor() > 48_000);

        // Reading with tiny 256-byte budget must strictly bound returned empty entries.
        let slice = ring.read(None, 256, LogStreamFilter::All);
        assert!(slice.entries.len() <= 16);
        assert!(slice.truncated);

        // Also test 1-byte lines.
        let mut ring_1b = RingLogBuffer::new(cap);
        for i in 0..50_000i64 {
            ring_1b.push(LogStream::Stdout, "x".to_string(), i);
        }
        assert!(ring_1b.accounted_bytes() <= cap);
        assert!(ring_1b.len() <= cap / (ENTRY_OVERHEAD_BYTES + 1));
        assert_eq!(
            ring_1b.current_bytes() as u64 + ring_1b.dropped_bytes(),
            50_000
        );
    }

    #[test]
    fn utf8_truncation_and_split_chunk_decoder_never_corrupt_cjk() {
        let sample = "你好世界🚀测试";
        for max_b in 0..=sample.len() + 2 {
            let pref = truncate_utf8_prefix(sample, max_b);
            assert!(pref.len() <= max_b);
            assert!(sample.starts_with(pref));
            let suff = truncate_utf8_suffix(sample, max_b);
            assert!(suff.len() <= max_b);
            assert!(sample.ends_with(suff));
        }

        let raw = "第一行中文\r\n第二行🚀完成\n最后一行".as_bytes();
        let mut decoder = Utf8LineDecoder::new(1024);
        let mut lines = Vec::new();
        for b in raw {
            decoder.push_bytes(&[*b], |line| lines.push(line));
        }
        decoder.finish(|line| lines.push(line));
        assert_eq!(lines, vec!["第一行中文", "第二行🚀完成", "最后一行"]);
    }

    #[test]
    fn single_oversized_entry_truncates_safely_on_read_and_push() {
        let mut ring = RingLogBuffer::new(256);
        let big = "中".repeat(200);
        ring.push(LogStream::Stderr, big, 100);
        assert!(ring.accounted_bytes() <= 256);
        assert!(ring.dropped_bytes() > 0);

        let slice = ring.read(None, 10, LogStreamFilter::Stderr);
        assert_eq!(slice.entries.len(), 1);
        assert_eq!(slice.entries[0].text, "中中中");
        assert!(slice.truncated);
    }
}
