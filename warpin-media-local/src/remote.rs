//! Bounded SSRF-safe remote presigned media fetcher streaming directly into an
//! RAII `TempMediaFile` (auto-deleted on `Drop`).

use futures::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_TYPE, LOCATION};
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
use warpin_web_fetch::{is_blocked_host, is_blocked_ip};

use crate::error::MediaLocalError;

pub const HARD_REMOTE_MAX_BYTES: u64 = 200 * 1024 * 1024; // 200 MiB
pub const DEFAULT_REMOTE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_REMOTE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10 * 60);
pub const DEFAULT_REMOTE_MAX_REDIRECTS: usize = 3;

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
            user_agent: "WarpinMediaLocal/0.1".to_string(),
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
    #[cfg(test)]
    allow_loopback: bool,
}

impl RemoteMediaDnsResolver {
    fn new(#[cfg(test)] allow_loopback: bool) -> Self {
        Self {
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

fn validate_resolved_addrs_for_host(
    host: &str,
    resolved: impl IntoIterator<Item = SocketAddr>,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, MediaLocalError> {
    if !allow_loopback && is_blocked_host(host) {
        return Err(MediaLocalError::RemoteFetchRejected {
            reason: format!("DNS resolution blocked for host '{host}'"),
        });
    }

    // Only allow desktop TUN Fake-IP (`198.18.0.0/15`) when `host` is a validated non-IP
    // public DNS hostname; raw IP literals are already blocked before DNS.
    let is_public_hostname = !is_blocked_host(host) && !is_ip_literal_host(host);
    let mut safe = Vec::new();
    for addr in resolved {
        let ip = addr.ip();
        if allow_loopback && ip.is_loopback() {
            safe.push(addr);
            continue;
        }
        let blocked = if is_public_hostname {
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

impl Resolve for RemoteMediaDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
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

            let safe = validate_resolved_addrs_for_host(&host, resolved, allow_loopback)
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;

            let addrs: Addrs = Box::new(safe.into_iter());
            Ok(addrs)
        })
    }
}

fn validate_remote_url(raw_url: &str, config: &RemoteFetchConfig) -> Result<Url, MediaLocalError> {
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
    let loopback_allowed = config.allow_loopback_for_tests && is_loopback_test_host(host);
    #[cfg(not(test))]
    let loopback_allowed = {
        let _ = config;
        false
    };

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

    let normalized_expected_sha = match expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_hex) => {
            if raw_hex.len() != 64 || !raw_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(MediaLocalError::RemoteFetchRejected {
                    reason: "expected_sha256 must be a 64-character hex digest".to_string(),
                });
            }
            Some(raw_hex.to_ascii_lowercase())
        }
        None => None,
    };

    #[cfg(test)]
    let resolver = Arc::new(RemoteMediaDnsResolver::new(config.allow_loopback_for_tests));
    #[cfg(not(test))]
    let resolver = Arc::new(RemoteMediaDnsResolver::new());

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

/// Walks `reqwest::Error`'s `source()` chain so connection-layer DNS/SSRF rejections
/// are preserved as `RemoteFetchRejected` without leaking raw presigned URLs.
fn classify_reqwest_remote_error(err: reqwest::Error) -> MediaLocalError {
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
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;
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
            let err = fetch_remote_media_to_temp(bad_url, 1024 * 1024, None, CancellationToken::new())
                .await
                .expect_err(&format!("expected '{bad_url}' to be rejected"));
            assert!(
                matches!(err, MediaLocalError::RemoteFetchRejected { .. }),
                "expected RemoteFetchRejected for '{bad_url}', got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn allows_desktop_fake_ip_for_public_dns_hostname_while_blocking_raw_ip_and_private_ips() {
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

        let strict_resolver = RemoteMediaDnsResolver::new(false);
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
            let ok = validate_resolved_addrs_for_host(public_host, [addr], false)
                .unwrap_or_else(|err| {
                    panic!("expected Fake-IP {fake_ip} for {public_host} to be allowed: {err}")
                });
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
            let err = validate_resolved_addrs_for_host(
                public_host,
                [SocketAddr::new(ip, 443)],
                false,
            )
            .expect_err(&format!("expected {blocked_ip} to be rejected for {public_host}"));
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
        assert!(matches!(mixed_err, MediaLocalError::RemoteFetchRejected { .. }));

        // 5) Raw 198.18.0.176 passed to validate_resolved_addrs_for_host is still rejected!
        let raw_host_err = validate_resolved_addrs_for_host(
            "198.18.0.176",
            [SocketAddr::new("198.18.0.176".parse().unwrap(), 443)],
            false,
        )
        .expect_err("raw Fake-IP host must never be permitted");
        assert!(matches!(raw_host_err, MediaLocalError::RemoteFetchRejected { .. }));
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
        assert!(!temp_path.exists(), "TempMediaFile must delete itself on Drop");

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
        let strict_resolver = RemoteMediaDnsResolver::new(false);
        let name: Name = "localhost".parse().unwrap();
        let dns_err = strict_resolver
            .resolve(name)
            .await
            .err()
            .expect("expected DNS rejection");
        let downcast = dns_err
            .downcast_ref::<MediaLocalError>()
            .expect("DNS error must be downcastable MediaLocalError");
        assert!(matches!(downcast, MediaLocalError::RemoteFetchRejected { .. }));

        let dns_client = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(RemoteMediaDnsResolver::new(false)))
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
}
