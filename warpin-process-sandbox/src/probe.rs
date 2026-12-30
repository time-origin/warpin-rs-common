//! Loopback-guarded readiness probes (`HttpGet`, `TcpConnect`, `LogRegex`, `ExitZero`).

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};

use crate::error::SandboxError;
use crate::ring_log::{LogStreamFilter, RingLogBuffer};

/// Maximum tail log size attached to probe outcomes and failure diagnostics (4 KiB).
pub const PROBE_TAIL_LOG_BYTES: usize = 4096;

fn default_http_status_ranges() -> Vec<(u16, u16)> {
    vec![(200, 399)]
}

fn default_loopback_host() -> String {
    "127.0.0.1".to_string()
}

/// Readiness probe strategy passed to [`crate::SandboxProcessManager::wait_ready`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadyProbeSpec {
    /// Polls an HTTP endpoint strictly restricted to `127.0.0.1` or `localhost`.
    HttpGet {
        url: String,
        #[serde(default = "default_http_status_ranges")]
        expected_status_ranges: Vec<(u16, u16)>,
    },
    /// Attempts a TCP connection strictly restricted to `127.0.0.1` or `localhost`.
    TcpConnect {
        #[serde(default = "default_loopback_host")]
        host: String,
        port: u16,
    },
    /// Waits until a log entry matching `pattern` appears in the process ring buffer.
    LogRegex {
        pattern: String,
        #[serde(default)]
        stream: LogStreamFilter,
    },
    /// Waits until the process exits cleanly with exit code 0.
    ExitZero,
}

/// Outcome returned when a readiness probe succeeds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyProbeOutcome {
    pub ready: bool,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub tail_logs: String,
}

/// Validates that `raw_url` is strictly `http://127.0.0.1[:port]/...` or `http://localhost[:port]/...`
/// with no embedded credentials.
pub fn validate_loopback_http_url(raw_url: &str) -> Result<Url, SandboxError> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        SandboxError::NonLoopbackProbeForbidden(format!("invalid probe URL '{trimmed}': {err}"))
    })?;

    if parsed.scheme() != "http" {
        return Err(SandboxError::NonLoopbackProbeForbidden(format!(
            "probe URL scheme '{}' is forbidden; only loopback http:// is allowed",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SandboxError::NonLoopbackProbeForbidden(
            "probe URL must not contain embedded credentials".to_string(),
        ));
    }

    let is_allowed_host = match parsed.host() {
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        _ => false,
    };
    if !is_allowed_host {
        return Err(SandboxError::NonLoopbackProbeForbidden(format!(
            "probe URL host '{}' is forbidden; only 127.0.0.1 or localhost is allowed",
            parsed.host_str().unwrap_or("<none>")
        )));
    }

    Ok(parsed)
}

/// Validates that `host` is strictly `127.0.0.1` or `localhost`.
pub fn validate_loopback_host(host: &str) -> Result<&'static str, SandboxError> {
    let trimmed = host.trim();
    if trimmed == "127.0.0.1" {
        Ok("127.0.0.1")
    } else if trimmed.eq_ignore_ascii_case("localhost") {
        Ok("localhost")
    } else {
        Err(SandboxError::NonLoopbackProbeForbidden(format!(
            "TCP probe host '{trimmed}' is forbidden; only 127.0.0.1 or localhost is allowed"
        )))
    }
}

/// Snapshot of current process exit state supplied by [`crate::SandboxProcessManager`].
#[derive(Clone, Copy, Debug)]
pub struct ProcessExitSnapshot {
    pub exited: bool,
    pub exit_code: Option<i32>,
}

/// Executes a readiness probe against a managed process, failing immediately if the process exits early.
pub async fn run_ready_probe<F>(
    probe: ReadyProbeSpec,
    timeout_ms: u64,
    cancel: CancellationToken,
    logs: Arc<Mutex<RingLogBuffer>>,
    exit_notify: Arc<Notify>,
    io_done_notify: Arc<Notify>,
    get_exit_state: F,
) -> Result<ReadyProbeOutcome, SandboxError>
where
    F: Fn() -> ProcessExitSnapshot,
{
    let started = Instant::now();
    let deadline = started + Duration::from_millis(timeout_ms.max(1));

    // Pre-validate probe configuration before entering the poll loop.
    let validated_http = match &probe {
        ReadyProbeSpec::HttpGet {
            url,
            expected_status_ranges,
        } => {
            let parsed = validate_loopback_http_url(url)?;
            let ranges = if expected_status_ranges.is_empty() {
                default_http_status_ranges()
            } else {
                expected_status_ranges.clone()
            };
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_millis(2000))
                .build()
                .map_err(|err| {
                    SandboxError::Internal(format!("failed to build loopback probe client: {err}"))
                })?;
            Some((parsed, ranges, client))
        }
        _ => None,
    };

    let validated_tcp = match &probe {
        ReadyProbeSpec::TcpConnect { host, port } => {
            let clean_host = validate_loopback_host(host)?;
            if *port == 0 {
                return Err(SandboxError::InvalidSpec(
                    "TCP probe port must be non-zero".to_string(),
                ));
            }
            Some((clean_host, *port))
        }
        _ => None,
    };

    let compiled_regex = match &probe {
        ReadyProbeSpec::LogRegex { pattern, stream } => {
            let rx = Regex::new(pattern).map_err(|err| {
                SandboxError::InvalidRegex(format!("invalid LogRegex pattern '{pattern}': {err}"))
            })?;
            Some((rx, *stream))
        }
        _ => None,
    };

    let read_tail = || -> String {
        logs.lock()
            .map(|guard| guard.tail_text(PROBE_TAIL_LOG_BYTES))
            .unwrap_or_default()
    };

    loop {
        if cancel.is_cancelled() {
            return Err(SandboxError::ProbeCancelled(
                "readiness probe cancelled".to_string(),
            ));
        }

        // Check probe condition first (important for LogRegex / ExitZero if already satisfied).
        if let Some((ref rx, stream_filter)) = compiled_regex
            && let Ok(guard) = logs.lock()
            && let Some(matched) = guard.find_matching_line(rx, stream_filter)
        {
            let tail = guard.tail_text(PROBE_TAIL_LOG_BYTES);
            return Ok(ReadyProbeOutcome {
                ready: true,
                elapsed_ms: started.elapsed().as_millis() as u64,
                http_status: None,
                matched_line: Some(matched),
                exit_code: get_exit_state().exit_code,
                tail_logs: tail,
            });
        }

        let snap = get_exit_state();
        if snap.exited {
            // Briefly allow stdout/stderr reader tasks to flush final bytes into the ring buffer.
            let _ =
                tokio::time::timeout(Duration::from_millis(80), io_done_notify.notified()).await;

            if matches!(probe, ReadyProbeSpec::ExitZero) {
                let tail = read_tail();
                if snap.exit_code == Some(0) {
                    return Ok(ReadyProbeOutcome {
                        ready: true,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        http_status: None,
                        matched_line: None,
                        exit_code: Some(0),
                        tail_logs: tail,
                    });
                }
                return Err(SandboxError::ProbeProcessExited {
                    exit_code: snap.exit_code,
                    tail_logs: tail,
                });
            }

            // Final check for LogRegex after draining final log lines before failing.
            if let Some((ref rx, stream_filter)) = compiled_regex
                && let Ok(guard) = logs.lock()
                && let Some(matched) = guard.find_matching_line(rx, stream_filter)
            {
                let tail = guard.tail_text(PROBE_TAIL_LOG_BYTES);
                return Ok(ReadyProbeOutcome {
                    ready: true,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    http_status: None,
                    matched_line: Some(matched),
                    exit_code: snap.exit_code,
                    tail_logs: tail,
                });
            }

            return Err(SandboxError::ProbeProcessExited {
                exit_code: snap.exit_code,
                tail_logs: read_tail(),
            });
        }

        if let Some((ref url, ref ranges, ref client)) = validated_http {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                let req_fut = client.get(url.as_str()).send();
                let resp_res = tokio::select! {
                    _ = cancel.cancelled() => {
                        return Err(SandboxError::ProbeCancelled("readiness probe cancelled".to_string()));
                    }
                    _ = exit_notify.notified() => None,
                    res = tokio::time::timeout(remaining.min(Duration::from_millis(1500)), req_fut) => {
                        match res {
                            Ok(Ok(resp)) => Some(resp),
                            _ => None,
                        }
                    }
                };
                if let Some(resp) = resp_res {
                    let status = resp.status().as_u16();
                    if ranges.iter().any(|&(lo, hi)| status >= lo && status <= hi) {
                        return Ok(ReadyProbeOutcome {
                            ready: true,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            http_status: Some(status),
                            matched_line: None,
                            exit_code: None,
                            tail_logs: read_tail(),
                        });
                    }
                }
            }
        } else if let Some((host, port)) = validated_tcp {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                let addr = format!("{host}:{port}");
                let conn_res = tokio::select! {
                    _ = cancel.cancelled() => {
                        return Err(SandboxError::ProbeCancelled("readiness probe cancelled".to_string()));
                    }
                    _ = exit_notify.notified() => None,
                    res = tokio::time::timeout(remaining.min(Duration::from_millis(500)), TcpStream::connect(&addr)) => {
                        match res {
                            Ok(Ok(_stream)) => Some(()),
                            _ => None,
                        }
                    }
                };
                if conn_res.is_some() {
                    return Ok(ReadyProbeOutcome {
                        ready: true,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        http_status: None,
                        matched_line: None,
                        exit_code: None,
                        tail_logs: read_tail(),
                    });
                }
            }
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(SandboxError::ProbeTimeout {
                message: format!("readiness probe timed out after {timeout_ms}ms"),
                tail_logs: read_tail(),
            });
        }

        let sleep_dur = (deadline - now).min(Duration::from_millis(50));
        tokio::select! {
            _ = cancel.cancelled() => {
                return Err(SandboxError::ProbeCancelled("readiness probe cancelled".to_string()));
            }
            _ = exit_notify.notified() => {}
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_url_guard_allows_only_127_0_0_1_and_localhost_http() {
        assert!(validate_loopback_http_url("http://127.0.0.1:3000/health").is_ok());
        assert!(validate_loopback_http_url("http://localhost:8080/ready?ok=1").is_ok());
        assert!(validate_loopback_http_url("http://LOCALHOST:5173/").is_ok());

        for forbidden in [
            "https://example.com",
            "http://example.com:8080",
            "http://10.0.0.1:8080/health",
            "http://192.168.1.1/status",
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.2:8080/",
            "http://127.0.0.1.evil.com/",
            "https://127.0.0.1:3000/",
            "file:///etc/passwd",
            "http://user:pass@127.0.0.1:3000/",
            "javascript:alert(1)",
        ] {
            let err = validate_loopback_http_url(forbidden).unwrap_err();
            assert_eq!(
                err.code(),
                crate::error::ERR_NON_LOOPBACK_PROBE_FORBIDDEN,
                "expected rejection for {forbidden}"
            );
        }

        assert!(validate_loopback_host("127.0.0.1").is_ok());
        assert!(validate_loopback_host("localhost").is_ok());
        assert!(validate_loopback_host("10.0.0.1").is_err());
        assert!(validate_loopback_host("example.com").is_err());
    }
}
