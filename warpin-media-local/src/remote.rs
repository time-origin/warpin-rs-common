//! Bounded SSRF-safe remote presigned & public video fetchers streaming directly into an
//! RAII `TempMediaFile` (auto-deleted on `Drop`).

use futures::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_TYPE, HeaderMap, LOCATION, RANGE};
use sha2::{Digest, Sha256};
use std::error::Error as StdError;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;
use url::Url;
use warpin_web_fetch::{
    VideoBlockedReason, detect_video_access_block, is_blocked_host, is_blocked_ip,
    is_valid_video_magic,
};

use crate::error::MediaLocalError;

pub const DEFAULT_PUBLIC_VIDEO_MAX_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB default cap
pub const HARD_REMOTE_MAX_BYTES: u64 = 200 * 1024 * 1024; // 200 MiB hard cap
pub const DEFAULT_REMOTE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_REMOTE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10 * 60);
pub const DEFAULT_REMOTE_MAX_REDIRECTS: usize = 3;
pub const DEFAULT_PUBLIC_VIDEO_MAX_REDIRECTS: usize = 5;
const MAGIC_PROBE_BUFFER_LEN: usize = 512;
const ERROR_SNIPPET_MAX_BYTES: usize = 32_768;

#[derive(Clone, Debug)]
pub struct RemoteFetchConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_redirects: usize,
    pub user_agent: String,
    #[cfg(test)]
    pub(crate) allow_loopback_for_tests: bool,
}

impl Default for RemoteFetchConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_REMOTE_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REMOTE_REQUEST_TIMEOUT,
            max_redirects: DEFAULT_REMOTE_MAX_REDIRECTS,
            user_agent: "WarpinMediaLocal/0.2".to_string(),
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }
}

/// Configuration for fetching public HTTPS direct videos and HLS segments.
#[derive(Clone, Debug)]
pub struct PublicVideoFetchConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_redirects: usize,
    pub user_agent: String,
    /// Strictly `false` by default (required on cloud servers). Desktop clients behind
    /// TUN proxies (Clash/Mihomo/Surge) may opt in to allow RFC 2544 Fake-IP (`198.18.0.0/15`)
    /// ONLY for validated non-IP public DNS hostnames.
    pub allow_desktop_tun_fake_ip: bool,
    #[cfg(test)]
    pub(crate) allow_loopback_for_tests: bool,
}

impl Default for PublicVideoFetchConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_REMOTE_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REMOTE_REQUEST_TIMEOUT,
            max_redirects: DEFAULT_PUBLIC_VIDEO_MAX_REDIRECTS,
            user_agent: "WarpinMediaLocal/0.2".to_string(),
            allow_desktop_tun_fake_ip: false,
            #[cfg(test)]
            allow_loopback_for_tests: false,
        }
    }
}

/// RAII temporary media file automatically removed from disk when dropped.
#[derive(Debug)]
pub struct TempMediaFile {
    file: NamedTempFile,
    size_bytes: u64,
    sha256: String,
    content_type: Option<String>,
}

impl TempMediaFile {
    pub(crate) fn from_named_temp(
        file: NamedTempFile,
        size_bytes: u64,
        sha256: String,
        content_type: Option<String>,
    ) -> Self {
        Self {
            file,
            size_bytes,
            sha256,
            content_type,
        }
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }

    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }
}

#[derive(Clone, Debug)]
struct RemoteMediaDnsResolver {
    allow_desktop_tun_fake_ip: bool,
    #[cfg(test)]
    allow_loopback: bool,
}

impl RemoteMediaDnsResolver {
    fn new(allow_desktop_tun_fake_ip: bool, #[cfg(test)] allow_loopback: bool) -> Self {
        Self {
            allow_desktop_tun_fake_ip,
            #[cfg(test)]
            allow_loopback,
        }
    }
}

fn is_ip_literal_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.parse::<IpAddr>().is_ok()
}

fn is_rfc2544_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b & 0xfe) == 18
        }
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b & 0xfe) == 18
        }),
    }
}

/// Evaluates whether a DNS-resolved IP should be blocked for a validated non-IP public DNS
/// hostname on a desktop client.
///
/// Permits RFC 2544 TUN Fake-IP addresses (`198.18.0.0/15` and IPv4-mapped
/// `::ffff:198.18.0.0/111`) used by desktop TUN proxies (Clash/Mihomo/Surge) when resolving
/// public HTTPS domains (where TLS SNI + certificate verification still authenticate the real
/// public hostname), while strictly blocking loopback, RFC 1918 private, link-local/metadata,
/// CGNAT (`100.64.0.0/10` incl. `100.100.100.200`), ULA, unspecified, multicast, broadcast,
/// and other reserved ranges.
pub fn is_blocked_resolved_ip_for_desktop_hostname(ip: IpAddr) -> bool {
    if is_rfc2544_fake_ip(ip) {
        return false;
    }
    is_blocked_ip(ip)
}

fn validate_resolved_addrs_for_host_policy(
    host: &str,
    resolved: impl IntoIterator<Item = SocketAddr>,
    allow_desktop_tun_fake_ip: bool,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, MediaLocalError> {
    if !allow_loopback && is_blocked_host(host) {
        return Err(MediaLocalError::RemoteFetchRejected {
            reason: format!("DNS resolution blocked for host '{host}'"),
        });
    }

    // Only allow desktop TUN Fake-IP (`198.18.0.0/15`) when opted-in AND `host` is a validated
    // non-IP public DNS hostname; raw IP literals are already blocked before DNS.
    let is_public_hostname = !is_blocked_host(host) && !is_ip_literal_host(host);
    let mut safe = Vec::new();
    for addr in resolved {
        let ip = addr.ip();
        if allow_loopback && ip.is_loopback() {
            safe.push(addr);
            continue;
        }
        let blocked = if allow_desktop_tun_fake_ip && is_public_hostname {
            is_blocked_resolved_ip_for_desktop_hostname(ip)
        } else {
            is_blocked_ip(ip)
        };
        if blocked {
            return Err(MediaLocalError::RemoteFetchRejected {
                reason: format!("resolved IP '{ip}' is blocked by SSRF policy"),
            });
        }
        safe.push(addr);
    }

    if safe.is_empty() {
        return Err(MediaLocalError::RemoteFetchRejected {
            reason: "DNS returned no permitted IP addresses".to_string(),
        });
    }

    Ok(safe)
}

#[cfg(test)]
fn validate_resolved_addrs_for_host(
    host: &str,
    resolved: impl IntoIterator<Item = SocketAddr>,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, MediaLocalError> {
    validate_resolved_addrs_for_host_policy(host, resolved, true, allow_loopback)
}

impl Resolve for RemoteMediaDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let allow_fake_ip = self.allow_desktop_tun_fake_ip;
        #[cfg(test)]
        let allow_loopback = self.allow_loopback;
        #[cfg(not(test))]
        let allow_loopback = false;

        Box::pin(async move {
            if !allow_loopback && is_blocked_host(&host) {
                return Err(Box::new(MediaLocalError::RemoteFetchRejected {
                    reason: format!("DNS resolution blocked for host '{host}'"),
                }) as Box<dyn std::error::Error + Send + Sync>);
            }

            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| {
                    Box::new(MediaLocalError::RemoteFetchFailed {
                        detail: format!("DNS resolution failed: {err}"),
                    }) as Box<dyn std::error::Error + Send + Sync>
                })?;

            let safe = validate_resolved_addrs_for_host_policy(
                &host,
                resolved,
                allow_fake_ip,
                allow_loopback,
            )
            .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;

            let addrs: Addrs = Box::new(safe.into_iter());
            Ok(addrs)
        })
    }
}

pub(crate) fn validate_https_media_url(
    raw_url: &str,
    #[cfg(test)] allow_loopback_for_tests: bool,
) -> Result<Url, MediaLocalError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(MediaLocalError::RemoteFetchRejected {
            reason: "remote media URL must not be empty".to_string(),
        });
    }
    let parsed = Url::parse(trimmed).map_err(|err| MediaLocalError::RemoteFetchRejected {
        reason: format!("malformed remote URL: {err}"),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MediaLocalError::RemoteFetchRejected {
            reason: "embedded credentials in URL are not allowed".to_string(),
        });
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| MediaLocalError::RemoteFetchRejected {
            reason: "remote media URL must contain a host".to_string(),
        })?;

    #[cfg(test)]
    let loopback_allowed = allow_loopback_for_tests && is_loopback_test_host(host);
    #[cfg(not(test))]
    let loopback_allowed = false;

    if parsed.scheme() != "https" && !(loopback_allowed && parsed.scheme() == "http") {
        return Err(MediaLocalError::RemoteFetchRejected {
            reason: format!(
                "remote media URL must use https:// scheme (got '{}')",
                parsed.scheme()
            ),
        });
    }

    if !loopback_allowed && is_blocked_host(host) {
        return Err(MediaLocalError::RemoteFetchRejected {
            reason: format!("remote media host '{host}' is blocked by SSRF policy"),
        });
    }

    Ok(parsed)
}

fn validate_remote_url(raw_url: &str, config: &RemoteFetchConfig) -> Result<Url, MediaLocalError> {
    #[cfg(test)]
    {
        validate_https_media_url(raw_url, config.allow_loopback_for_tests)
    }
    #[cfg(not(test))]
    {
        let _ = config;
        validate_https_media_url(raw_url)
    }
}

pub(crate) fn validate_public_video_url(
    raw_url: &str,
    config: &PublicVideoFetchConfig,
) -> Result<Url, MediaLocalError> {
    #[cfg(test)]
    {
        validate_https_media_url(raw_url, config.allow_loopback_for_tests)
    }
    #[cfg(not(test))]
    {
        let _ = config;
        validate_https_media_url(raw_url)
    }
}

pub(crate) fn build_public_video_client(
    config: &PublicVideoFetchConfig,
) -> Result<reqwest::Client, MediaLocalError> {
    #[cfg(test)]
    let resolver = Arc::new(RemoteMediaDnsResolver::new(
        config.allow_desktop_tun_fake_ip,
        config.allow_loopback_for_tests,
    ));
    #[cfg(not(test))]
    let resolver = Arc::new(RemoteMediaDnsResolver::new(
        config.allow_desktop_tun_fake_ip,
    ));

    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(config.connect_timeout)
        .timeout(config.request_timeout)
        .user_agent(config.user_agent.clone())
        .dns_resolver(resolver)
        .build()
        .map_err(|err| MediaLocalError::RemoteFetchFailed {
            detail: format!("failed to build HTTP client: {err}"),
        })
}

pub(crate) async fn send_public_video_get_with_redirects(
    client: &reqwest::Client,
    raw_url: &str,
    range_header: Option<&str>,
    cancel: &CancellationToken,
    config: &PublicVideoFetchConfig,
) -> Result<(Url, reqwest::Response), MediaLocalError> {
    let mut current_url = validate_public_video_url(raw_url, config)?;
    let max_hops = config.max_redirects.min(DEFAULT_PUBLIC_VIDEO_MAX_REDIRECTS);

    for hop in 0..=max_hops {
        if cancel.is_cancelled() {
            return Err(MediaLocalError::Cancelled);
        }
        let validated = validate_public_video_url(current_url.as_str(), config)?;
        let mut req = client.get(validated.clone());
        if let Some(range) = range_header {
            req = req.header(RANGE, range);
        }
        let send_fut = req.send();
        let resp = tokio::select! {
            _ = cancel.cancelled() => return Err(MediaLocalError::Cancelled),
            res = send_fut => res.map_err(classify_reqwest_remote_error)?,
        };

        let status = resp.status();
        if status.is_redirection() {
            if hop >= max_hops {
                return Err(MediaLocalError::BudgetExceeded {
                    detail: format!("exceeded maximum redirects ({max_hops})"),
                });
            }
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| MediaLocalError::RemoteFetchFailed {
                    detail: format!("redirect {} missing Location header", status.as_u16()),
                })?;
            let next = validated.join(loc.trim()).map_err(|err| {
                MediaLocalError::RemoteFetchRejected {
                    reason: format!("invalid redirect Location: {err}"),
                }
            })?;
            validate_public_video_url(next.as_str(), config)?;
            current_url = next;
            continue;
        }

        return Ok((current_url, resp));
    }

    Err(MediaLocalError::BudgetExceeded {
        detail: format!("exceeded maximum redirects ({max_hops})"),
    })
}

pub(crate) async fn read_snippet_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, MediaLocalError> {
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = tokio::select! {
        _ = cancel.cancelled() => return Err(MediaLocalError::Cancelled),
        item = stream.next() => item,
    } {
        let chunk = chunk_res.map_err(|err| MediaLocalError::RemoteFetchFailed {
            detail: format!("error reading response snippet: {}", err.without_url()),
        })?;
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    Ok(buf)
}

pub(crate) fn classify_non_success_video_response(
    status: u16,
    headers: &HeaderMap,
    snippet: &[u8],
) -> MediaLocalError {
    if let Some((reason, detail)) = detect_video_access_block(status, headers, snippet) {
        return MediaLocalError::AccessBlocked { reason, detail };
    }
    MediaLocalError::RemoteFetchFailed {
        detail: format!("remote server returned HTTP {status}"),
    }
}

pub(crate) fn classify_non_video_payload(
    status: u16,
    headers: &HeaderMap,
    prefix: &[u8],
    content_type: Option<&str>,
) -> MediaLocalError {
    if let Some((reason, detail)) = detect_video_access_block(status, headers, prefix) {
        return MediaLocalError::AccessBlocked { reason, detail };
    }
    let lower = String::from_utf8_lossy(&prefix[..prefix.len().min(8192)]).to_ascii_lowercase();
    if lower.contains("type=\"password\"")
        || lower.contains("type='password'")
        || lower.contains("sign in to watch")
        || lower.contains("login required")
    {
        return MediaLocalError::AccessBlocked {
            reason: VideoBlockedReason::AuthRequired,
            detail: "HTML login page received instead of video media".to_string(),
        };
    }
    if lower.contains("subscribe to watch")
        || lower.contains("paywall")
        || lower.contains("members-only")
    {
        return MediaLocalError::AccessBlocked {
            reason: VideoBlockedReason::PaywallRequired,
            detail: "HTML paywall page received instead of video media".to_string(),
        };
    }
    MediaLocalError::UnsupportedFormat {
        detail: format!(
            "remote URL did not return valid video media (content-type: {})",
            content_type.unwrap_or("unknown")
        ),
    }
}

#[cfg(test)]
fn is_loopback_test_host(host: &str) -> bool {
    let unbracketed = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    if unbracketed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn infer_temp_suffix(url: &Url) -> String {
    let ext = url
        .path_segments()
        .and_then(|mut s| s.next_back())
        .and_then(|seg| seg.rsplit_once('.').map(|(_, e)| e))
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty() && e.len() <= 10 && e.bytes().all(|b| b.is_ascii_alphanumeric()));
    match ext {
        Some(e) => format!(".{e}"),
        None => ".bin".to_string(),
    }
}

fn infer_video_suffix(url: &Url, detected_magic_ext: &str) -> String {
    let url_ext = url
        .path_segments()
        .and_then(|mut s| s.next_back())
        .and_then(|seg| seg.rsplit_once('.').map(|(_, e)| e))
        .map(|e| e.trim().to_ascii_lowercase());
    match url_ext.as_deref() {
        Some("mp4" | "mov" | "m4v") if matches!(detected_magic_ext, "mp4" | "mov") => {
            format!(".{}", url_ext.unwrap())
        }
        Some("webm" | "mkv") if detected_magic_ext == "webm" => format!(".{}", url_ext.unwrap()),
        Some("ts" | "m2ts") if detected_magic_ext == "ts" => format!(".{}", url_ext.unwrap()),
        _ => format!(".{detected_magic_ext}"),
    }
}

fn normalize_expected_sha256(
    expected_sha256: Option<&str>,
) -> Result<Option<String>, MediaLocalError> {
    match expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_hex) => {
            if raw_hex.len() != 64 || !raw_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(MediaLocalError::RemoteFetchRejected {
                    reason: "expected_sha256 must be a 64-character hex digest".to_string(),
                });
            }
            Ok(Some(raw_hex.to_ascii_lowercase()))
        }
        None => Ok(None),
    }
}

/// Fetches a remote HTTPS presigned media URL into an auto-deleted `TempMediaFile` with
/// SSRF/DNS-rebinding protection, hard size cap (`<= 200 MiB`), cancellation, and optional SHA-256 check.
pub async fn fetch_remote_media_to_temp(
    url: &str,
    max_bytes: u64,
    expected_sha256: Option<&str>,
    cancel: CancellationToken,
) -> Result<TempMediaFile, MediaLocalError> {
    fetch_remote_media_to_temp_with_config(
        url,
        max_bytes,
        expected_sha256,
        cancel,
        &RemoteFetchConfig::default(),
    )
    .await
}

pub async fn fetch_remote_media_to_temp_with_config(
    raw_url: &str,
    max_bytes: u64,
    expected_sha256: Option<&str>,
    cancel: CancellationToken,
    config: &RemoteFetchConfig,
) -> Result<TempMediaFile, MediaLocalError> {
    if cancel.is_cancelled() {
        return Err(MediaLocalError::Cancelled);
    }

    let effective_max = max_bytes.clamp(1, HARD_REMOTE_MAX_BYTES);
    let mut current_url = validate_remote_url(raw_url, config)?;
    let normalized_expected_sha = normalize_expected_sha256(expected_sha256)?;

    #[cfg(test)]
    let resolver = Arc::new(RemoteMediaDnsResolver::new(
        true,
        config.allow_loopback_for_tests,
    ));
    #[cfg(not(test))]
    let resolver = Arc::new(RemoteMediaDnsResolver::new(true));

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(config.connect_timeout)
        .timeout(config.request_timeout)
        .user_agent(config.user_agent.clone())
        .dns_resolver(resolver)
        .build()
        .map_err(|err| MediaLocalError::RemoteFetchFailed {
            detail: format!("failed to build HTTP client: {err}"),
        })?;

    let max_hops = config.max_redirects.min(DEFAULT_REMOTE_MAX_REDIRECTS);
    let mut response = None;

    for hop in 0..=max_hops {
        if cancel.is_cancelled() {
            return Err(MediaLocalError::Cancelled);
        }
        let validated = validate_remote_url(current_url.as_str(), config)?;
        let send_fut = client.get(validated.clone()).send();
        let resp = tokio::select! {
            _ = cancel.cancelled() => return Err(MediaLocalError::Cancelled),
            res = send_fut => res.map_err(classify_reqwest_remote_error)?,
        };

        let status = resp.status();
        if status.is_redirection() {
            if hop >= max_hops {
                return Err(MediaLocalError::RemoteFetchFailed {
                    detail: format!("exceeded maximum redirects ({max_hops})"),
                });
            }
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| MediaLocalError::RemoteFetchFailed {
                    detail: format!("redirect {} missing Location header", status.as_u16()),
                })?;
            let next = validated.join(loc.trim()).map_err(|err| {
                MediaLocalError::RemoteFetchRejected {
                    reason: format!("invalid redirect Location: {err}"),
                }
            })?;
            validate_remote_url(next.as_str(), config)?;
            current_url = next;
            continue;
        }

        if !status.is_success() {
            return Err(MediaLocalError::RemoteFetchFailed {
                detail: format!("remote server returned HTTP {}", status.as_u16()),
            });
        }

        response = Some(resp);
        break;
    }

    let resp = response.ok_or_else(|| MediaLocalError::RemoteFetchFailed {
        detail: "no HTTP response received".to_string(),
    })?;

    if let Some(content_len) = resp.content_length()
        && content_len > effective_max
    {
        return Err(MediaLocalError::FileTooLarge {
            size_bytes: content_len,
            max_bytes: effective_max,
        });
    }

    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_string())
        .filter(|s| !s.is_empty());

    let suffix = infer_temp_suffix(&current_url);
    let mut temp_file = tempfile::Builder::new()
        .prefix("warpin-media-")
        .suffix(&suffix)
        .tempfile()?;

    let mut hasher = Sha256::new();
    let mut total_written: u64 = 0;
    let mut stream = resp.bytes_stream();

    while let Some(chunk_res) = tokio::select! {
        _ = cancel.cancelled() => return Err(MediaLocalError::Cancelled),
        item = stream.next() => item,
    } {
        let chunk = chunk_res.map_err(|err| MediaLocalError::RemoteFetchFailed {
            detail: format!("error reading remote media stream: {}", err.without_url()),
        })?;
        let next_total = total_written.saturating_add(chunk.len() as u64);
        if next_total > effective_max {
            return Err(MediaLocalError::FileTooLarge {
                size_bytes: next_total,
                max_bytes: effective_max,
            });
        }
        hasher.update(&chunk);
        temp_file.write_all(&chunk)?;
        total_written = next_total;
    }
    temp_file.flush()?;

    let actual_sha = hex::encode(hasher.finalize());
    if let Some(expected) = normalized_expected_sha
        && actual_sha != expected
    {
        // `temp_file` drops here and deletes itself automatically!
        return Err(MediaLocalError::HashMismatch {
            expected,
            actual: actual_sha,
        });
    }

    Ok(TempMediaFile {
        file: temp_file,
        size_bytes: total_written,
        sha256: actual_sha,
        content_type,
    })
}

/// Downloads a bounded public HTTPS direct video into an RAII `TempMediaFile` (auto-deleted on Drop).
///
/// Enforces:
/// - Default cap `64 MiB`, hard cap `200 MiB` (`HARD_REMOTE_MAX_BYTES`)
/// - Optional SHA-256 verification when `expected_sha256` is provided
/// - Strict SSRF + redirect re-check (<= 5 hops) + connection-layer DNS guard
/// - Magic-byte validation rejecting HTML/login/CAPTCHA/non-video responses
pub async fn fetch_public_video_url_to_temp(
    url: &str,
    max_bytes: Option<u64>,
    expected_sha256: Option<&str>,
    cancel: CancellationToken,
) -> Result<TempMediaFile, MediaLocalError> {
    fetch_public_video_url_to_temp_with_config(
        url,
        max_bytes,
        expected_sha256,
        cancel,
        &PublicVideoFetchConfig::default(),
    )
    .await
}

pub async fn fetch_public_video_url_to_temp_with_config(
    raw_url: &str,
    max_bytes: Option<u64>,
    expected_sha256: Option<&str>,
    cancel: CancellationToken,
    config: &PublicVideoFetchConfig,
) -> Result<TempMediaFile, MediaLocalError> {
    if cancel.is_cancelled() {
        return Err(MediaLocalError::Cancelled);
    }

    let effective_max = max_bytes
        .unwrap_or(DEFAULT_PUBLIC_VIDEO_MAX_BYTES)
        .clamp(1, HARD_REMOTE_MAX_BYTES);
    let normalized_expected_sha = normalize_expected_sha256(expected_sha256)?;
    let client = build_public_video_client(config)?;

    let (resolved_url, resp) =
        send_public_video_get_with_redirects(&client, raw_url, None, &cancel, config).await?;

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if !resp.status().is_success() {
        let snippet = read_snippet_bounded(resp, ERROR_SNIPPET_MAX_BYTES, &cancel).await?;
        return Err(classify_non_success_video_response(
            status, &headers, &snippet,
        ));
    }

    // Reject obvious HLS playlists or HTML/text responses upfront (still classifying login/CAPTCHA!).
    if let Some(ct) = content_type.as_deref() {
        if matches!(
            ct,
            "application/vnd.apple.mpegurl" | "application/x-mpegurl" | "audio/mpegurl"
        ) {
            return Err(MediaLocalError::UnsupportedFormat {
                detail: "URL returned an HLS playlist; use fetch_hls_window_to_temp or read_public_video_url".to_string(),
            });
        }
        if matches!(
            ct,
            "text/html" | "application/xhtml+xml" | "text/plain" | "application/json"
        ) {
            let snippet = read_snippet_bounded(resp, ERROR_SNIPPET_MAX_BYTES, &cancel).await?;
            return Err(classify_non_video_payload(
                status,
                &headers,
                &snippet,
                Some(ct),
            ));
        }
    }

    if let Some(content_len) = resp.content_length()
        && content_len > effective_max
    {
        return Err(MediaLocalError::FileTooLarge {
            size_bytes: content_len,
            max_bytes: effective_max,
        });
    }

    // Buffer leading bytes first to verify real video magic BEFORE writing to disk!
    let mut stream = resp.bytes_stream();
    let mut prefix = Vec::with_capacity(MAGIC_PROBE_BUFFER_LEN);
    let mut eof = false;

    while prefix.len() < MAGIC_PROBE_BUFFER_LEN {
        match tokio::select! {
            _ = cancel.cancelled() => return Err(MediaLocalError::Cancelled),
            item = stream.next() => item,
        } {
            Some(chunk_res) => {
                let chunk = chunk_res.map_err(|err| MediaLocalError::RemoteFetchFailed {
                    detail: format!("error reading public video stream: {}", err.without_url()),
                })?;
                if prefix.len() as u64 + chunk.len() as u64 > effective_max {
                    return Err(MediaLocalError::FileTooLarge {
                        size_bytes: prefix.len() as u64 + chunk.len() as u64,
                        max_bytes: effective_max,
                    });
                }
                prefix.extend_from_slice(&chunk);
            }
            None => {
                eof = true;
                break;
            }
        }
    }

    let Some(magic_ext) = is_valid_video_magic(&prefix) else {
        return Err(classify_non_video_payload(
            status,
            &headers,
            &prefix,
            content_type.as_deref(),
        ));
    };

    let suffix = infer_video_suffix(&resolved_url, magic_ext);
    let mut temp_file = tempfile::Builder::new()
        .prefix("warpin-pubvid-")
        .suffix(&suffix)
        .tempfile()?;

    let mut hasher = Sha256::new();
    hasher.update(&prefix);
    temp_file.write_all(&prefix)?;
    let mut total_written: u64 = prefix.len() as u64;

    if !eof {
        while let Some(chunk_res) = tokio::select! {
            _ = cancel.cancelled() => return Err(MediaLocalError::Cancelled),
            item = stream.next() => item,
        } {
            let chunk = chunk_res.map_err(|err| MediaLocalError::RemoteFetchFailed {
                detail: format!("error reading public video stream: {}", err.without_url()),
            })?;
            let next_total = total_written.saturating_add(chunk.len() as u64);
            if next_total > effective_max {
                return Err(MediaLocalError::FileTooLarge {
                    size_bytes: next_total,
                    max_bytes: effective_max,
                });
            }
            hasher.update(&chunk);
            temp_file.write_all(&chunk)?;
            total_written = next_total;
        }
    }
    temp_file.flush()?;

    let actual_sha = hex::encode(hasher.finalize());
    if let Some(expected) = normalized_expected_sha
        && actual_sha != expected
    {
        return Err(MediaLocalError::HashMismatch {
            expected,
            actual: actual_sha,
        });
    }

    Ok(TempMediaFile {
        file: temp_file,
        size_bytes: total_written,
        sha256: actual_sha,
        content_type,
    })
}

/// Walks `reqwest::Error`'s `source()` chain so connection-layer DNS/SSRF rejections
/// are preserved as `RemoteFetchRejected` without leaking raw presigned URLs.
pub(crate) fn classify_reqwest_remote_error(err: reqwest::Error) -> MediaLocalError {
    let mut current: Option<&(dyn StdError + 'static)> = err.source();
    while let Some(source) = current {
        if let Some(media_err) = source.downcast_ref::<MediaLocalError>() {
            match media_err {
                MediaLocalError::RemoteFetchRejected { reason } => {
                    return MediaLocalError::RemoteFetchRejected {
                        reason: reason.clone(),
                    };
                }
                MediaLocalError::Cancelled => return MediaLocalError::Cancelled,
                _ => {}
            }
        }
        current = source.source();
    }
    MediaLocalError::RemoteFetchFailed {
        detail: err.without_url().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn rejects_ssrf_loopback_metadata_and_non_https_schemes() {
        for bad_url in [
            "http://127.0.0.1/video.mp4",
            "https://127.0.0.1/video.mp4",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "https://100.100.100.200/latest/meta-data",
            "https://198.18.0.176/file.mp4",
            "https://198.19.255.254/file.mp4",
            "https://[::ffff:198.18.0.176]/file.mp4",
            "https://10.0.0.5/internal.mp4",
            "https://[::1]/video.mp4",
            "https://localhost/video.mp4",
            "https://nas.local/video.mp4",
            "https://metadata.internal/video.mp4",
            "file:///etc/passwd",
            "http://public.example.com/not-https.mp4",
            "https://user:secret@public.example.com/video.mp4",
        ] {
            let err =
                fetch_remote_media_to_temp(bad_url, 1024 * 1024, None, CancellationToken::new())
                    .await
                    .expect_err(&format!("expected '{bad_url}' to be rejected"));
            assert!(
                matches!(err, MediaLocalError::RemoteFetchRejected { .. }),
                "expected RemoteFetchRejected for '{bad_url}', got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn allows_desktop_fake_ip_for_public_dns_hostname_while_blocking_raw_ip_and_private_ips()
    {
        let public_host = "anc-bucket.obs.cn-southwest-2.myhuaweicloud.com";

        // 1) Raw Fake-IP literal URLs and DNS lookups are STILL rejected before DNS!
        for raw_literal in [
            "https://198.18.0.176/file.mp4",
            "https://198.19.0.1/file.mp4",
            "https://[::ffff:198.18.0.176]/file.mp4",
        ] {
            let err = validate_remote_url(raw_literal, &RemoteFetchConfig::default())
                .expect_err(&format!("expected raw Fake-IP '{raw_literal}' to be rejected"));
            assert!(matches!(err, MediaLocalError::RemoteFetchRejected { .. }));
        }

        let strict_resolver = RemoteMediaDnsResolver::new(true, false);
        let fake_ip_name: Name = "198.18.0.176".parse().unwrap();
        let raw_dns_err = strict_resolver
            .resolve(fake_ip_name)
            .await
            .err()
            .expect("raw 198.18.0.176 must be rejected by DNS resolver");
        assert!(matches!(
            raw_dns_err.downcast_ref::<MediaLocalError>(),
            Some(MediaLocalError::RemoteFetchRejected { .. })
        ));

        // 2) Resolved 198.18.0.0/15 (and IPv4-mapped ::ffff:198.18.0.0/111) for a validated
        //    non-IP public DNS hostname is ALLOWED!
        for fake_ip in ["198.18.0.176", "198.19.255.254", "::ffff:198.18.0.176"] {
            let addr = SocketAddr::new(fake_ip.parse().unwrap(), 443);
            let ok = validate_resolved_addrs_for_host(public_host, [addr], false).unwrap_or_else(
                |err| panic!("expected Fake-IP {fake_ip} for {public_host} to be allowed: {err}"),
            );
            assert_eq!(ok, vec![addr]);
            assert!(!is_blocked_resolved_ip_for_desktop_hostname(addr.ip()));
        }

        // 3) Loopback, RFC 1918, link-local/metadata, CGNAT/Alibaba metadata, ULA, multicast,
        //    unspecified, broadcast, and reserved IPs are STILL strictly rejected for ANY hostname!
        for blocked_ip in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.200",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.51.100.1",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
            "::198.18.0.176",
        ] {
            let ip: IpAddr = blocked_ip.parse().unwrap();
            assert!(
                is_blocked_resolved_ip_for_desktop_hostname(ip),
                "expected resolved IP {blocked_ip} to remain strictly blocked"
            );
            let err =
                validate_resolved_addrs_for_host(public_host, [SocketAddr::new(ip, 443)], false)
                    .expect_err(&format!(
                        "expected {blocked_ip} to be rejected for {public_host}"
                    ));
            assert!(matches!(err, MediaLocalError::RemoteFetchRejected { .. }));
        }

        // 4) Mixed resolution containing one Fake-IP and one blocked IP still fails closed!
        let mixed_err = validate_resolved_addrs_for_host(
            public_host,
            [
                SocketAddr::new("198.18.0.176".parse().unwrap(), 443),
                SocketAddr::new("127.0.0.1".parse().unwrap(), 443),
            ],
            false,
        )
        .expect_err("mixed resolution with loopback IP must fail closed");
        assert!(matches!(
            mixed_err,
            MediaLocalError::RemoteFetchRejected { .. }
        ));

        // 5) Raw 198.18.0.176 passed to validate_resolved_addrs_for_host is still rejected!
        let raw_host_err = validate_resolved_addrs_for_host(
            "198.18.0.176",
            [SocketAddr::new("198.18.0.176".parse().unwrap(), 443)],
            false,
        )
        .expect_err("raw Fake-IP host must never be permitted");
        assert!(matches!(
            raw_host_err,
            MediaLocalError::RemoteFetchRejected { .. }
        ));

        // 6) PublicVideoFetchConfig defaults to allow_desktop_tun_fake_ip = false!
        assert!(!PublicVideoFetchConfig::default().allow_desktop_tun_fake_ip);
        let cloud_err = validate_resolved_addrs_for_host_policy(
            public_host,
            [SocketAddr::new("198.18.0.176".parse().unwrap(), 443)],
            false,
            false,
        )
        .expect_err("cloud policy (allow_desktop_tun_fake_ip=false) must block 198.18.0.176");
        assert!(matches!(
            cloud_err,
            MediaLocalError::RemoteFetchRejected { .. }
        ));
    }

    #[tokio::test]
    async fn streams_bounded_payload_verifies_sha256_enforces_size_cap_and_deletes_on_drop() {
        let payload = b"REAL-PRESIGNED-MEDIA-BYTES-12345".to_vec();
        let expected_sha = hex::encode(Sha256::digest(&payload));
        let payload_ok = payload.clone();
        let payload_big = vec![0xABu8; 4096];

        let app = Router::new()
            .route(
                "/clip.mp4",
                get(move || {
                    let body = payload_ok.clone();
                    async move { (StatusCode::OK, [(CONTENT_TYPE, "video/mp4")], body) }
                }),
            )
            .route(
                "/oversize.mp4",
                get(move || {
                    let body = payload_big.clone();
                    async move { (StatusCode::OK, [(CONTENT_TYPE, "video/mp4")], body) }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = RemoteFetchConfig {
            allow_loopback_for_tests: true,
            ..Default::default()
        };

        // 1) Happy path with SHA-256 verification and RAII Drop cleanup
        let fetched = fetch_remote_media_to_temp_with_config(
            &format!("http://{addr}/clip.mp4?sig=1"),
            1024,
            Some(&expected_sha),
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap();
        let temp_path = fetched.path().to_path_buf();
        assert!(temp_path.exists());
        assert!(temp_path.to_string_lossy().ends_with(".mp4"));
        assert_eq!(fetched.size_bytes(), payload.len() as u64);
        assert_eq!(fetched.sha256(), expected_sha);
        assert_eq!(fetched.content_type(), Some("video/mp4"));
        assert_eq!(std::fs::read(&temp_path).unwrap(), payload);
        drop(fetched);
        assert!(
            !temp_path.exists(),
            "TempMediaFile must delete itself on Drop"
        );

        // 2) SHA-256 mismatch rejected
        let mismatch = fetch_remote_media_to_temp_with_config(
            &format!("http://{addr}/clip.mp4"),
            1024,
            Some(&"0".repeat(64)),
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(mismatch, MediaLocalError::HashMismatch { .. }));

        // 3) Oversize response rejected
        let oversize = fetch_remote_media_to_temp_with_config(
            &format!("http://{addr}/oversize.mp4"),
            1024,
            None,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(oversize, MediaLocalError::FileTooLarge { .. }));

        // 4) Connection-layer DNS resolver rejects loopback host AND classify_reqwest_remote_error
        //    preserves RemoteFetchRejected through reqwest's Error::source() chain!
        let strict_resolver = RemoteMediaDnsResolver::new(true, false);
        let name: Name = "localhost".parse().unwrap();
        let dns_err = strict_resolver
            .resolve(name)
            .await
            .err()
            .expect("expected DNS rejection");
        let downcast = dns_err
            .downcast_ref::<MediaLocalError>()
            .expect("DNS error must be downcastable MediaLocalError");
        assert!(matches!(
            downcast,
            MediaLocalError::RemoteFetchRejected { .. }
        ));

        let dns_client = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(RemoteMediaDnsResolver::new(true, false)))
            .build()
            .unwrap();
        let req_err = dns_client
            .get("https://localhost/video.mp4?Token=SECRET_QUERY")
            .send()
            .await
            .unwrap_err();
        let classified = classify_reqwest_remote_error(req_err);
        assert!(
            matches!(classified, MediaLocalError::RemoteFetchRejected { .. }),
            "expected RemoteFetchRejected through reqwest source chain, got {classified:?}"
        );
    }

    #[tokio::test]
    async fn public_video_fetch_validates_magic_bytes_rejects_html_and_enforces_redirects_and_cap()
    {
        let mut valid_mp4 = Vec::new();
        valid_mp4.extend_from_slice(&20u32.to_be_bytes());
        valid_mp4.extend_from_slice(b"ftypisom\x00\x00\x02\x00isom");
        valid_mp4.extend_from_slice(&[0u8; 64]);
        let valid_sha = hex::encode(Sha256::digest(&valid_mp4));
        let mp4_route = valid_mp4.clone();

        let app = Router::new()
            .route(
                "/stream/ok",
                get(move || {
                    let b = mp4_route.clone();
                    async move { (StatusCode::OK, [(CONTENT_TYPE, "video/mp4")], b) }
                }),
            )
            .route(
                "/disguised.mp4",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "video/mp4")],
                        "<!doctype html><html><body><form><input type=\"password\"></form>Sign in to watch</body></html>",
                    )
                }),
            )
            .route(
                "/garbage.mp4",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/octet-stream")],
                        b"NOT-A-VIDEO-CONTAINER-BYTES-AT-ALL".to_vec(),
                    )
                }),
            )
            .route(
                "/redirect-to-meta.mp4",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(LOCATION, "https://169.254.169.254/latest/meta-data")],
                    )
                }),
            )
            .route("/auth.mp4", get(|| async { StatusCode::UNAUTHORIZED }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = PublicVideoFetchConfig {
            allow_loopback_for_tests: true,
            ..Default::default()
        };

        // 1) Valid MP4 even on extensionless path gets `.mp4` suffix & verifies SHA-256 + RAII Drop!
        let ok = fetch_public_video_url_to_temp_with_config(
            &format!("http://{addr}/stream/ok"),
            Some(4096),
            Some(&valid_sha),
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap();
        let path = ok.path().to_path_buf();
        assert!(path.to_string_lossy().ends_with(".mp4"));
        assert_eq!(ok.size_bytes(), valid_mp4.len() as u64);
        assert!(path.exists());
        drop(ok);
        assert!(!path.exists());

        // 2) HTML login disguised with Content-Type: video/mp4 is rejected as AuthRequired
        let disguised = fetch_public_video_url_to_temp_with_config(
            &format!("http://{addr}/disguised.mp4"),
            Some(4096),
            None,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            disguised,
            MediaLocalError::AccessBlocked {
                reason: VideoBlockedReason::AuthRequired,
                ..
            }
        ));

        // 3) Arbitrary non-video binary rejected as UnsupportedFormat
        let garbage = fetch_public_video_url_to_temp_with_config(
            &format!("http://{addr}/garbage.mp4"),
            Some(4096),
            None,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(garbage, MediaLocalError::UnsupportedFormat { .. }));

        // 4) Redirect to metadata IP rejected by SSRF
        let ssrf = fetch_public_video_url_to_temp_with_config(
            &format!("http://{addr}/redirect-to-meta.mp4"),
            Some(4096),
            None,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(ssrf, MediaLocalError::RemoteFetchRejected { .. }));

        // 5) HTTP 401 -> AccessBlocked(AuthRequired)
        let auth = fetch_public_video_url_to_temp_with_config(
            &format!("http://{addr}/auth.mp4"),
            Some(4096),
            None,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            auth,
            MediaLocalError::AccessBlocked {
                reason: VideoBlockedReason::AuthRequired,
                ..
            }
        ));

        // 6) Byte cap enforced cleanly
        let too_big = fetch_public_video_url_to_temp_with_config(
            &format!("http://{addr}/stream/ok"),
            Some(16),
            None,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(too_big, MediaLocalError::FileTooLarge { .. }));
    }
}
