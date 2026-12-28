//! Native streaming presigned upload engine (`<= 200 MiB`) with 64 KiB chunked disk
//! streaming, connection-layer SSRF/DNS-rebinding protection, progress events, and cancellation.

use bytes::Bytes;
use futures::{Stream, StreamExt};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::error::Error as StdError;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use url::Url;
use warpin_web_fetch::{is_blocked_host, is_blocked_ip};

use crate::allowlist::DroppedFileAllowlist;
use crate::config::{HARD_MAX_STREAM_UPLOAD_BYTES, TauriHarnessConfig};
use crate::error::{
    ERR_FILE_NOT_FOUND, ERR_FILE_OPEN_FAILED, ERR_FILE_READ_FAILED, ERR_FILE_TOO_LARGE,
    ERR_FILE_UNREADABLE, ERR_INVALID_PATH, ERR_NOT_A_REGULAR_FILE, ERR_PATH_TRAVERSAL_REJECTED,
    ERR_PRESIGNED_UPLOAD_FAILED, ERR_PRESIGNED_UPLOAD_URL_REJECTED, ERR_UPLOAD_CANCELLED,
    ERR_UPLOAD_PATH_NOT_AUTHORIZED, HarnessIpcError, classify_file_io_error,
    is_permission_denied_io_error,
};
use crate::ingest::{has_parent_dir_component, infer_mime_from_path};

pub const STREAM_CHUNK_SIZE: usize = 64 * 1024; // 64 KiB
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const PROGRESS_EMIT_MIN_INTERVAL: Duration = Duration::from_millis(50);
const MAX_UPLOAD_ID_LEN: usize = 128;
const MAX_ERROR_BODY_BYTES: usize = 4096;

const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamUploadRequest {
    pub upload_id: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub staging_token: Option<String>,
    pub upload_url: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub max_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamUploadResult {
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    pub bytes_uploaded: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadProgressEvent {
    pub upload_id: String,
    pub loaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: f64,
}

/// Thread-safe registry of in-flight streaming uploads keyed by `upload_id` for cancellation.
#[derive(Clone, Default)]
pub struct ActiveStreamUploads {
    tokens: Arc<Mutex<HashMap<String, CancellationToken>>>,
}

impl ActiveStreamUploads {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn register(
        &self,
        upload_id: &str,
    ) -> Result<(CancellationToken, ActiveUploadGuard), HarnessIpcError> {
        let trimmed = upload_id.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_UPLOAD_ID_LEN {
            return Err(HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_FAILED,
                "uploadId must be 1..=128 non-empty characters",
            ));
        }

        let mut guard = self.tokens.lock().map_err(|_| {
            HarnessIpcError::new(ERR_PRESIGNED_UPLOAD_FAILED, "upload tracker unavailable")
        })?;
        if guard.contains_key(trimmed) {
            return Err(HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_FAILED,
                format!("uploadId '{trimmed}' is already in progress"),
            ));
        }

        let token = CancellationToken::new();
        guard.insert(trimmed.to_string(), token.clone());
        Ok((
            token,
            ActiveUploadGuard {
                tokens: Arc::clone(&self.tokens),
                upload_id: trimmed.to_string(),
            },
        ))
    }

    /// Cancels an active upload by `upload_id`. Returns `true` if a live upload was signalled.
    pub fn cancel(&self, upload_id: &str) -> bool {
        let trimmed = upload_id.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Ok(guard) = self.tokens.lock() else {
            return false;
        };
        if let Some(token) = guard.get(trimmed) {
            token.cancel();
            true
        } else {
            false
        }
    }
}

pub(crate) struct ActiveUploadGuard {
    tokens: Arc<Mutex<HashMap<String, CancellationToken>>>,
    upload_id: String,
}

impl Drop for ActiveUploadGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tokens.lock() {
            guard.remove(&self.upload_id);
        }
    }
}

/// Connection-layer DNS resolver preventing DNS rebinding to private/loopback/metadata IPs.
#[derive(Clone, Debug)]
struct UploadDnsResolver {
    #[cfg(test)]
    allow_loopback: bool,
}

impl UploadDnsResolver {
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
) -> Result<Vec<SocketAddr>, HarnessIpcError> {
    if !allow_loopback && is_blocked_host(host) {
        return Err(HarnessIpcError::new(
            ERR_PRESIGNED_UPLOAD_URL_REJECTED,
            format!("DNS resolution blocked for host '{host}'"),
        ));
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
            return Err(HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                format!("resolved IP '{ip}' is blocked by SSRF policy"),
            ));
        }
        safe.push(addr);
    }

    if safe.is_empty() {
        return Err(HarnessIpcError::new(
            ERR_PRESIGNED_UPLOAD_URL_REJECTED,
            "DNS returned no permitted IP addresses",
        ));
    }

    Ok(safe)
}

impl Resolve for UploadDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        #[cfg(test)]
        let allow_loopback = self.allow_loopback;
        #[cfg(not(test))]
        let allow_loopback = false;

        Box::pin(async move {
            if !allow_loopback && is_blocked_host(&host) {
                return Err(Box::new(HarnessIpcError::new(
                    ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                    format!("DNS resolution blocked for host '{host}'"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| {
                    Box::new(HarnessIpcError::new(
                        ERR_PRESIGNED_UPLOAD_FAILED,
                        format!("DNS resolution failed: {err}"),
                    )) as Box<dyn std::error::Error + Send + Sync>
                })?;

            let safe = validate_resolved_addrs_for_host(&host, resolved, allow_loopback)
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;

            let addrs: Addrs = Box::new(safe.into_iter());
            Ok(addrs)
        })
    }
}

enum UploadPayloadSource {
    Memory {
        bytes: Vec<u8>,
        media_type: String,
        canonical_promise: Option<PathBuf>,
    },
    DiskFile {
        canonical: PathBuf,
        file: tokio::fs::File,
        total_bytes: u64,
        media_type: String,
    },
}

fn redact_url_for_error(url: &Url) -> String {
    let host = url.host_str().unwrap_or("<unknown>");
    format!("{}://{}{}", url.scheme(), host, url.path())
}

fn calc_percent(loaded: u64, total: u64) -> f64 {
    if total == 0 {
        100.0
    } else {
        ((loaded as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
    }
}

fn build_upload_headers(
    raw_headers: Option<&BTreeMap<String, String>>,
    content_type: &str,
    total_bytes: u64,
) -> Result<HeaderMap, HarnessIpcError> {
    let mut map = HeaderMap::new();
    let ct_value = HeaderValue::from_str(content_type).map_err(|err| {
        HarnessIpcError::new(
            ERR_PRESIGNED_UPLOAD_FAILED,
            format!("invalid Content-Type header: {err}"),
        )
    })?;
    map.insert(CONTENT_TYPE, ct_value);
    map.insert(CONTENT_LENGTH, HeaderValue::from(total_bytes));

    if let Some(extra) = raw_headers {
        for (raw_name, raw_val) in extra {
            let lower = raw_name.trim().to_ascii_lowercase();
            if lower.is_empty() || FORBIDDEN_REQUEST_HEADERS.contains(&lower.as_str()) {
                return Err(HarnessIpcError::new(
                    ERR_PRESIGNED_UPLOAD_FAILED,
                    format!("header '{raw_name}' is not permitted in presigned upload requests"),
                ));
            }
            if lower == "content-type" {
                let val = HeaderValue::from_str(raw_val.trim()).map_err(|err| {
                    HarnessIpcError::new(
                        ERR_PRESIGNED_UPLOAD_FAILED,
                        format!("invalid Content-Type value: {err}"),
                    )
                })?;
                map.insert(CONTENT_TYPE, val);
                continue;
            }
            let name = HeaderName::from_bytes(lower.as_bytes()).map_err(|err| {
                HarnessIpcError::new(
                    ERR_PRESIGNED_UPLOAD_FAILED,
                    format!("invalid header name '{raw_name}': {err}"),
                )
            })?;
            let val = HeaderValue::from_str(raw_val.trim()).map_err(|err| {
                HarnessIpcError::new(
                    ERR_PRESIGNED_UPLOAD_FAILED,
                    format!("invalid header value for '{raw_name}': {err}"),
                )
            })?;
            map.insert(name, val);
        }
    }

    Ok(map)
}

async fn resolve_upload_source(
    allowlist: &DroppedFileAllowlist,
    path: Option<&str>,
    staging_token: Option<&str>,
    effective_max: u64,
) -> Result<UploadPayloadSource, HarnessIpcError> {
    let trimmed_path = path.map(str::trim).filter(|s| !s.is_empty());
    let trimmed_token = staging_token.map(str::trim).filter(|s| !s.is_empty());

    match (trimmed_path, trimmed_token) {
        (Some(_), Some(_)) => Err(HarnessIpcError::new(
            ERR_INVALID_PATH,
            "specify either path or stagingToken, not both",
        )),
        (None, None) => Err(HarnessIpcError::new(
            ERR_INVALID_PATH,
            "either path or stagingToken must be provided",
        )),
        (None, Some(token)) => {
            let item = allowlist.take_staged_media(token, effective_max)?;
            Ok(UploadPayloadSource::Memory {
                bytes: item.bytes,
                media_type: item.media_type,
                canonical_promise: None,
            })
        }
        (Some(raw_str), None) => {
            if raw_str.contains('\0') {
                return Err(HarnessIpcError::new(
                    ERR_INVALID_PATH,
                    "file path must not contain NUL bytes",
                ));
            }
            let raw_path = Path::new(raw_str);
            if has_parent_dir_component(raw_path) {
                return Err(HarnessIpcError::new(
                    ERR_PATH_TRAVERSAL_REJECTED,
                    "'..' segments are not allowed",
                ));
            }
            let canonical = fs::canonicalize(raw_path)
                .map_err(|err| classify_file_io_error(ERR_FILE_NOT_FOUND, raw_path, &err))?;
            if !allowlist.contains_canonical(&canonical) {
                return Err(HarnessIpcError::new(
                    ERR_UPLOAD_PATH_NOT_AUTHORIZED,
                    "file was not authorized by a native OS drop",
                ));
            }

            if let Some(snapshot) = allowlist.take_snapshot(&canonical, effective_max) {
                return Ok(UploadPayloadSource::Memory {
                    bytes: snapshot.bytes,
                    media_type: snapshot.media_type,
                    canonical_promise: Some(canonical),
                });
            }

            // Open first and inspect via fstat (`file.metadata().await`) to close stat->open TOCTOU.
            let file = tokio::fs::File::open(&canonical)
                .await
                .map_err(|err| classify_file_io_error(ERR_FILE_OPEN_FAILED, &canonical, &err))?;
            let meta = file.metadata().await.map_err(|err| {
                if is_permission_denied_io_error(&err) || err.kind() == std::io::ErrorKind::NotFound
                {
                    classify_file_io_error(ERR_FILE_UNREADABLE, &canonical, &err)
                } else {
                    HarnessIpcError::new(ERR_FILE_UNREADABLE, "failed to inspect file metadata")
                }
            })?;
            if !meta.is_file() {
                return Err(HarnessIpcError::new(
                    ERR_NOT_A_REGULAR_FILE,
                    "only regular files can be uploaded",
                ));
            }
            if meta.len() > effective_max {
                return Err(HarnessIpcError::new(
                    ERR_FILE_TOO_LARGE,
                    format!(
                        "file size ({} bytes) exceeds allowed streaming upload limit ({effective_max} bytes)",
                        meta.len()
                    ),
                ));
            }

            Ok(UploadPayloadSource::DiskFile {
                media_type: infer_mime_from_path(&canonical),
                canonical,
                file,
                total_bytes: meta.len(),
            })
        }
    }
}

fn make_memory_chunk_stream(
    bytes: Vec<u8>,
    upload_id: String,
    cancel: CancellationToken,
    on_progress: Arc<dyn Fn(UploadProgressEvent) + Send + Sync>,
) -> Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>> {
    let total_bytes = bytes.len() as u64;
    let stream = futures::stream::unfold(
        (bytes, 0usize, Instant::now(), false),
        move |(buf, offset, mut last_emit, emitted_start)| {
            let cancel = cancel.clone();
            let on_progress = Arc::clone(&on_progress);
            let upload_id = upload_id.clone();
            async move {
                if cancel.is_cancelled() {
                    let done_len = buf.len();
                    return Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            ERR_UPLOAD_CANCELLED,
                        )),
                        (buf, done_len, last_emit, true),
                    ));
                }
                if !emitted_start {
                    on_progress(UploadProgressEvent {
                        upload_id: upload_id.clone(),
                        loaded_bytes: 0,
                        total_bytes,
                        percent: calc_percent(0, total_bytes),
                    });
                    last_emit = Instant::now();
                }
                if offset >= buf.len() {
                    return None;
                }
                let end = (offset + STREAM_CHUNK_SIZE).min(buf.len());
                let chunk = Bytes::copy_from_slice(&buf[offset..end]);
                let loaded = end as u64;
                if loaded == total_bytes || last_emit.elapsed() >= PROGRESS_EMIT_MIN_INTERVAL {
                    on_progress(UploadProgressEvent {
                        upload_id,
                        loaded_bytes: loaded,
                        total_bytes,
                        percent: calc_percent(loaded, total_bytes),
                    });
                    last_emit = Instant::now();
                }
                Some((Ok(chunk), (buf, end, last_emit, true)))
            }
        },
    );
    Box::pin(stream)
}

fn make_file_chunk_stream(
    file: tokio::fs::File,
    canonical: PathBuf,
    total_bytes: u64,
    effective_max: u64,
    upload_id: String,
    cancel: CancellationToken,
    on_progress: Arc<dyn Fn(UploadProgressEvent) + Send + Sync>,
) -> Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>> {
    let stream = futures::stream::unfold(
        (file, 0u64, Instant::now(), false),
        move |(mut file, loaded, mut last_emit, emitted_start)| {
            let cancel = cancel.clone();
            let on_progress = Arc::clone(&on_progress);
            let upload_id = upload_id.clone();
            let canonical = canonical.clone();
            async move {
                if cancel.is_cancelled() {
                    return Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            ERR_UPLOAD_CANCELLED,
                        )),
                        (file, total_bytes, last_emit, true),
                    ));
                }
                if !emitted_start {
                    on_progress(UploadProgressEvent {
                        upload_id: upload_id.clone(),
                        loaded_bytes: 0,
                        total_bytes,
                        percent: calc_percent(0, total_bytes),
                    });
                    last_emit = Instant::now();
                }
                if loaded >= total_bytes {
                    return None;
                }

                let remaining = (total_bytes - loaded) as usize;
                let to_read = remaining.min(STREAM_CHUNK_SIZE);
                let mut buf = vec![0u8; to_read];

                let read_res = tokio::select! {
                    _ = cancel.cancelled() => {
                        return Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                ERR_UPLOAD_CANCELLED,
                            )),
                            (file, total_bytes, last_emit, true),
                        ));
                    }
                    res = file.read(&mut buf) => res,
                };

                match read_res {
                    Ok(0) => None,
                    Ok(n) => {
                        buf.truncate(n);
                        let new_loaded = loaded.saturating_add(n as u64);
                        if new_loaded > effective_max {
                            return Some((
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    format!(
                                        "{ERR_FILE_TOO_LARGE}: file grew beyond allowed limit ({effective_max} bytes)"
                                    ),
                                )),
                                (file, total_bytes, last_emit, true),
                            ));
                        }
                        if new_loaded == total_bytes
                            || last_emit.elapsed() >= PROGRESS_EMIT_MIN_INTERVAL
                        {
                            on_progress(UploadProgressEvent {
                                upload_id,
                                loaded_bytes: new_loaded,
                                total_bytes,
                                percent: calc_percent(new_loaded, total_bytes),
                            });
                            last_emit = Instant::now();
                        }
                        Some((Ok(Bytes::from(buf)), (file, new_loaded, last_emit, true)))
                    }
                    Err(err) => {
                        let classified = classify_file_io_error(ERR_FILE_READ_FAILED, &canonical, &err);
                        Some((
                            Err(std::io::Error::new(err.kind(), classified.to_string())),
                            (file, total_bytes, last_emit, true),
                        ))
                    }
                }
            }
        },
    );
    Box::pin(stream)
}

/// Streams an OS-authorized local file or staged memory media directly to a validated
/// presigned URL in 64 KiB chunks without copying the file into WebView memory.
pub async fn stream_upload_authorized_file_inner<R, F>(
    config: &TauriHarnessConfig<R>,
    allowlist: &DroppedFileAllowlist,
    active_uploads: &ActiveStreamUploads,
    req: StreamUploadRequest,
    on_progress: F,
) -> Result<StreamUploadResult, HarnessIpcError>
where
    R: tauri::Runtime,
    F: Fn(UploadProgressEvent) + Send + Sync + 'static,
{
    let parsed_url = config.validate_upload_url(&req.upload_url)?;
    let method_str = req
        .method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("PUT")
        .to_ascii_uppercase();
    let method = match method_str.as_str() {
        "PUT" => reqwest::Method::PUT,
        "POST" => reqwest::Method::POST,
        other => {
            return Err(HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_FAILED,
                format!("unsupported upload HTTP method '{other}' (only PUT and POST are allowed)"),
            ));
        }
    };

    let (cancel, _active_guard) = active_uploads.register(&req.upload_id)?;
    let hard_cap = config
        .max_stream_upload_bytes()
        .clamp(1, HARD_MAX_STREAM_UPLOAD_BYTES);
    let effective_max = req.max_bytes.unwrap_or(hard_cap).clamp(1, hard_cap);

    let source = resolve_upload_source(
        allowlist,
        req.path.as_deref(),
        req.staging_token.as_deref(),
        effective_max,
    )
    .await?;

    let progress_cb: Arc<dyn Fn(UploadProgressEvent) + Send + Sync> = Arc::new(on_progress);
    let upload_id = req.upload_id.trim().to_string();

    let (total_bytes, detected_mime, canonical_to_consume, body_stream) = match source {
        UploadPayloadSource::Memory {
            bytes,
            media_type,
            canonical_promise,
        } => {
            let len = bytes.len() as u64;
            let stream =
                make_memory_chunk_stream(bytes, upload_id.clone(), cancel.clone(), Arc::clone(&progress_cb));
            (len, media_type, canonical_promise, stream)
        }
        UploadPayloadSource::DiskFile {
            canonical,
            file,
            total_bytes,
            media_type,
        } => {
            let stream = make_file_chunk_stream(
                file,
                canonical.clone(),
                total_bytes,
                effective_max,
                upload_id.clone(),
                cancel.clone(),
                Arc::clone(&progress_cb),
            );
            (total_bytes, media_type, Some(canonical), stream)
        }
    };

    let effective_content_type = req
        .content_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(detected_mime.as_str());
    let headers = build_upload_headers(req.headers.as_ref(), effective_content_type, total_bytes)?;

    #[cfg(test)]
    let resolver = Arc::new(UploadDnsResolver::new(config.allows_loopback_for_tests()));
    #[cfg(not(test))]
    let resolver = Arc::new(UploadDnsResolver::new());

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .timeout(DEFAULT_UPLOAD_TIMEOUT)
        .dns_resolver(resolver)
        .build()
        .map_err(|err| {
            HarnessIpcError::new(
                ERR_PRESIGNED_UPLOAD_FAILED,
                format!("failed to initialize upload HTTP client: {err}"),
            )
        })?;

    let request = client
        .request(method, parsed_url.clone())
        .headers(headers)
        .body(reqwest::Body::wrap_stream(body_stream));

    let response = tokio::select! {
        _ = cancel.cancelled() => {
            return Err(HarnessIpcError::new(ERR_UPLOAD_CANCELLED, "presigned upload was cancelled"));
        }
        res = request.send() => res.map_err(|err| {
            if cancel.is_cancelled() {
                return HarnessIpcError::new(ERR_UPLOAD_CANCELLED, "presigned upload was cancelled");
            }
            classify_reqwest_upload_error(err, &parsed_url)
        })?,
    };

    let status = response.status();
    let etag = response
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if !status.is_success() {
        let body_snippet = read_bounded_error_snippet(response, MAX_ERROR_BODY_BYTES).await;
        let detail = if body_snippet.trim().is_empty() {
            format!(
                "HTTP {} from {}",
                status.as_u16(),
                redact_url_for_error(&parsed_url)
            )
        } else {
            format!(
                "HTTP {} from {}: {}",
                status.as_u16(),
                redact_url_for_error(&parsed_url),
                body_snippet.trim()
            )
        };
        return Err(HarnessIpcError::new(ERR_PRESIGNED_UPLOAD_FAILED, detail));
    }

    if let Some(canonical) = canonical_to_consume {
        allowlist.consume_promise_file_if_tracked(&canonical);
    }

    progress_cb(UploadProgressEvent {
        upload_id,
        loaded_bytes: total_bytes,
        total_bytes,
        percent: 100.0,
    });

    Ok(StreamUploadResult {
        status: status.as_u16(),
        etag,
        bytes_uploaded: total_bytes,
    })
}

/// Walks `reqwest::Error`'s `source()` chain to preserve DNS-level SSRF rejections and
/// mid-stream IO/size/cancellation error codes without ever formatting raw URL query secrets.
fn classify_reqwest_upload_error(err: reqwest::Error, parsed_url: &Url) -> HarnessIpcError {
    let mut current: Option<&(dyn StdError + 'static)> = err.source();
    while let Some(source) = current {
        if let Some(ipc_err) = source.downcast_ref::<HarnessIpcError>() {
            return ipc_err.clone();
        }
        if let Some(io_err) = source.downcast_ref::<std::io::Error>() {
            let text = io_err.to_string();
            for code in [
                ERR_UPLOAD_CANCELLED,
                ERR_PRESIGNED_UPLOAD_URL_REJECTED,
                crate::error::ERR_FILE_CONTAINER_PERMISSION_DENIED,
                crate::error::ERR_FILE_PERMISSION_DENIED,
                ERR_FILE_TOO_LARGE,
                ERR_FILE_READ_FAILED,
            ] {
                if let Some(rest) = text.strip_prefix(&format!("{code}: ")) {
                    return HarnessIpcError::new(code, rest);
                }
                if text == code {
                    return HarnessIpcError::new(code, text);
                }
            }
        }
        current = source.source();
    }

    HarnessIpcError::new(
        ERR_PRESIGNED_UPLOAD_FAILED,
        format!(
            "upload to {} failed: {}",
            redact_url_for_error(parsed_url),
            sanitize_reqwest_error(err)
        ),
    )
}

async fn read_bounded_error_snippet(response: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(max_bytes.min(1024));
    let mut stream = response.bytes_stream();
    while let Some(Ok(chunk)) = stream.next().await {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    String::from_utf8_lossy(&buf).chars().take(256).collect()
}

fn sanitize_reqwest_error(err: reqwest::Error) -> String {
    if err.is_timeout() {
        "request timed out".to_string()
    } else if err.is_connect() {
        "connection failed".to_string()
    } else if err.is_body() {
        "body stream failed".to_string()
    } else {
        // Avoid printing full URL with presigned query parameters
        err.without_url().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{HeaderMap as AxumHeaderMap, StatusCode};
    use axum::routing::put;
    use axum::Router;
    use futures::StreamExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    async fn spawn_mock_upload_server() -> (String, Arc<Mutex<Vec<u8>>>, Arc<AtomicUsize>) {
        let received = Arc::new(Mutex::new(Vec::new()));
        let req_count = Arc::new(AtomicUsize::new(0));

        let received_clone = Arc::clone(&received);
        let req_count_clone = Arc::clone(&req_count);

        let app = Router::new()
            .route(
                "/upload",
                put(move |headers: AxumHeaderMap, body: Body| {
                    let received = Arc::clone(&received_clone);
                    let req_count = Arc::clone(&req_count_clone);
                    async move {
                        req_count.fetch_add(1, Ordering::SeqCst);
                        assert!(headers.contains_key(CONTENT_LENGTH));
                        let mut stream = body.into_data_stream();
                        let mut buf = Vec::new();
                        while let Some(chunk) = stream.next().await {
                            let bytes = chunk.unwrap();
                            buf.extend_from_slice(&bytes);
                        }
                        *received.lock().unwrap() = buf;
                        (
                            StatusCode::OK,
                            [(ETAG, "\"etag-mock-123\"")],
                            "ok",
                        )
                    }
                }),
            )
            .route(
                "/slow",
                put(move |body: Body| async move {
                    let mut stream = body.into_data_stream();
                    while let Some(Ok(_)) = stream.next().await {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    StatusCode::OK
                }),
            )
            .route("/fail", put(|| async { (StatusCode::FORBIDDEN, "signature expired") }))
            .route(
                "/huge-fail",
                put(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "E".repeat(128 * 1024)) }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), received, req_count)
    }

    #[tokio::test]
    async fn streams_authorized_disk_file_in_chunks_emits_progress_and_returns_etag() {
        let (base_url, received, _count) = spawn_mock_upload_server().await;
        let tmp = TempDir::new().unwrap();
        let video_path = tmp.path().join("demo.mp4");
        // 300 KiB payload -> spans multiple 64 KiB chunks!
        let payload: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(&video_path, &payload).unwrap();

        let allowlist = DroppedFileAllowlist::new();
        allowlist.record_os_dropped_paths([&video_path]);

        let config =
            TauriHarnessConfig::<tauri::Wry>::default().with_allow_loopback_for_tests(true);
        let active = ActiveStreamUploads::new();
        let progress_events = Arc::new(Mutex::new(Vec::<UploadProgressEvent>::new()));
        let progress_clone = Arc::clone(&progress_events);

        let result = stream_upload_authorized_file_inner(
            &config,
            &allowlist,
            &active,
            StreamUploadRequest {
                upload_id: "up-1".to_string(),
                path: Some(video_path.to_string_lossy().into_owned()),
                staging_token: None,
                upload_url: format!("{base_url}/upload?X-Amz-Signature=SECRET"),
                method: None,
                headers: Some(BTreeMap::from([("x-custom-meta".to_string(), "v1".to_string())])),
                content_type: Some("video/mp4".to_string()),
                max_bytes: None,
            },
            move |ev| {
                progress_clone.lock().unwrap().push(ev);
            },
        )
        .await
        .unwrap();

        assert_eq!(result.status, 200);
        assert_eq!(result.etag.as_deref(), Some("\"etag-mock-123\""));
        assert_eq!(result.bytes_uploaded, payload.len() as u64);
        assert_eq!(*received.lock().unwrap(), payload);

        let events = progress_events.lock().unwrap();
        assert!(!events.is_empty());
        assert_eq!(events.first().unwrap().loaded_bytes, 0);
        assert_eq!(events.last().unwrap().loaded_bytes, payload.len() as u64);
        assert!((events.last().unwrap().percent - 100.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn streams_staged_media_token_and_cleans_up_promise_files_on_success() {
        let (base_url, received, _count) = spawn_mock_upload_server().await;
        let allowlist = DroppedFileAllowlist::new();
        let desc = allowlist
            .record_staged_media(
                "drag.png".to_string(),
                "image/png".to_string(),
                b"\x89PNG\r\n\x1a\nstaged-body".to_vec(),
            )
            .unwrap();

        let config =
            TauriHarnessConfig::<tauri::Wry>::default().with_allow_loopback_for_tests(true);
        let active = ActiveStreamUploads::new();

        let res = stream_upload_authorized_file_inner(
            &config,
            &allowlist,
            &active,
            StreamUploadRequest {
                upload_id: "up-staged".to_string(),
                path: None,
                staging_token: Some(desc.staging_token),
                upload_url: format!("{base_url}/upload"),
                method: Some("PUT".to_string()),
                headers: None,
                content_type: None,
                max_bytes: None,
            },
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(*received.lock().unwrap(), b"\x89PNG\r\n\x1a\nstaged-body");

        // Promise file is deleted upon successful upload!
        let tmp = TempDir::new().unwrap();
        let pdir = tmp.path().join("promise-1");
        fs::create_dir_all(&pdir).unwrap();
        let pfile = pdir.join("lark.mp4");
        fs::write(&pfile, b"promised-video-bytes").unwrap();
        allowlist
            .record_promise_file(&pfile, pdir.clone())
            .unwrap();

        let pres = stream_upload_authorized_file_inner(
            &config,
            &allowlist,
            &active,
            StreamUploadRequest {
                upload_id: "up-promise".to_string(),
                path: Some(pfile.to_string_lossy().into_owned()),
                staging_token: None,
                upload_url: format!("{base_url}/upload"),
                method: None,
                headers: None,
                content_type: None,
                max_bytes: None,
            },
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(pres.status, 200);
        assert!(!pfile.exists());
        assert!(!pdir.exists());
    }

    #[tokio::test]
    async fn rejects_ssrf_urls_unauthorized_paths_non_2xx_and_supports_cancellation() {
        let (base_url, _received, _count) = spawn_mock_upload_server().await;
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("clip.mp4");
        fs::write(&file, vec![42u8; 512 * 1024]).unwrap();

        let allowlist = DroppedFileAllowlist::new();
        let strict_cfg = TauriHarnessConfig::<tauri::Wry>::default();
        let active = ActiveStreamUploads::new();

        // 1) Default strict config rejects loopback URL immediately!
        let ssrf_err = stream_upload_authorized_file_inner(
            &strict_cfg,
            &allowlist,
            &active,
            StreamUploadRequest {
                upload_id: "up-ssrf".to_string(),
                path: Some(file.to_string_lossy().into_owned()),
                staging_token: None,
                upload_url: format!("{base_url}/upload"),
                method: None,
                headers: None,
                content_type: None,
                max_bytes: None,
            },
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(ssrf_err.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);

        // 2) Unauthorized path rejected even when URL is permitted
        let test_cfg =
            TauriHarnessConfig::<tauri::Wry>::default().with_allow_loopback_for_tests(true);
        let unauth_err = stream_upload_authorized_file_inner(
            &test_cfg,
            &allowlist,
            &active,
            StreamUploadRequest {
                upload_id: "up-unauth".to_string(),
                path: Some(file.to_string_lossy().into_owned()),
                staging_token: None,
                upload_url: format!("{base_url}/upload"),
                method: None,
                headers: None,
                content_type: None,
                max_bytes: None,
            },
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(unauth_err.code, ERR_UPLOAD_PATH_NOT_AUTHORIZED);

        // 3) Non-2xx returns PRESIGNED_UPLOAD_FAILED without leaking query secret
        allowlist.record_os_dropped_paths([&file]);
        let fail_err = stream_upload_authorized_file_inner(
            &test_cfg,
            &allowlist,
            &active,
            StreamUploadRequest {
                upload_id: "up-403".to_string(),
                path: Some(file.to_string_lossy().into_owned()),
                staging_token: None,
                upload_url: format!("{base_url}/fail?Signature=DO_NOT_LEAK"),
                method: None,
                headers: None,
                content_type: None,
                max_bytes: None,
            },
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(fail_err.code, ERR_PRESIGNED_UPLOAD_FAILED);
        assert!(!fail_err.message.contains("DO_NOT_LEAK"));

        // 4) In-flight cancellation returns UPLOAD_CANCELLED
        let active_cancel = active.clone();
        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            active_cancel.cancel("up-cancel")
        });

        let cancelled_err = stream_upload_authorized_file_inner(
            &test_cfg,
            &allowlist,
            &active,
            StreamUploadRequest {
                upload_id: "up-cancel".to_string(),
                path: Some(file.to_string_lossy().into_owned()),
                staging_token: None,
                upload_url: format!("{base_url}/slow"),
                method: None,
                headers: None,
                content_type: None,
                max_bytes: None,
            },
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(cancel_task.await.unwrap());
        assert_eq!(cancelled_err.code, ERR_UPLOAD_CANCELLED);

        // 5) Huge hostile error body is bounded cleanly without buffering full 128 KiB response
        let huge_err = stream_upload_authorized_file_inner(
            &test_cfg,
            &allowlist,
            &active,
            StreamUploadRequest {
                upload_id: "up-huge-err".to_string(),
                path: Some(file.to_string_lossy().into_owned()),
                staging_token: None,
                upload_url: format!("{base_url}/huge-fail?Signature=SECRET_2"),
                method: None,
                headers: None,
                content_type: None,
                max_bytes: None,
            },
            |_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(huge_err.code, ERR_PRESIGNED_UPLOAD_FAILED);
        assert!(huge_err.message.len() < 512);
        assert!(!huge_err.message.contains("SECRET_2"));

        // 6) Verify UploadDnsResolver rejects blocked host AND classify_reqwest_upload_error
        //    preserves PRESIGNED_UPLOAD_URL_REJECTED through reqwest's Error::source() chain!
        let strict_resolver = UploadDnsResolver::new(false);
        let name: Name = "localhost".parse().unwrap();
        let dns_err = strict_resolver
            .resolve(name)
            .await
            .err()
            .expect("expected DNS rejection");
        let downcast = dns_err
            .downcast_ref::<HarnessIpcError>()
            .expect("DNS error must be downcastable HarnessIpcError");
        assert_eq!(downcast.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);

        let dns_client = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(UploadDnsResolver::new(false)))
            .build()
            .unwrap();
        let req_url = Url::parse("https://localhost/upload?Signature=SUPER_SECRET").unwrap();
        let req_err = dns_client.put(req_url.clone()).send().await.unwrap_err();
        let classified = classify_reqwest_upload_error(req_err, &req_url);
        assert_eq!(classified.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);
        assert!(!classified.message.contains("SUPER_SECRET"));
    }

    #[tokio::test]
    async fn allows_desktop_fake_ip_for_public_dns_hostname_while_blocking_raw_ip_and_private_ips() {
        let public_host = "anc-bucket.obs.cn-southwest-2.myhuaweicloud.com";
        let strict_cfg = TauriHarnessConfig::<tauri::Wry>::default();

        // 1) Raw Fake-IP literals and blocked hosts are STILL rejected before DNS!
        for bad_url in [
            "https://198.18.0.176/file.mp4",
            "https://198.19.255.254/file.mp4",
            "https://[::ffff:198.18.0.176]/file.mp4",
            "https://100.100.100.200/upload",
            "https://169.254.169.254/upload",
            "https://127.0.0.1/upload",
            "https://localhost/upload",
            "https://device.local/upload",
            "https://meta.internal/upload",
        ] {
            let err = strict_cfg
                .validate_upload_url(bad_url)
                .expect_err(&format!("expected '{bad_url}' to be rejected"));
            assert_eq!(err.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);
        }

        let strict_resolver = UploadDnsResolver::new(false);
        let raw_name: Name = "198.18.0.176".parse().unwrap();
        let raw_dns_err = strict_resolver
            .resolve(raw_name)
            .await
            .err()
            .expect("raw 198.18.0.176 must be rejected by UploadDnsResolver");
        assert_eq!(
            raw_dns_err
                .downcast_ref::<HarnessIpcError>()
                .expect("must downcast to HarnessIpcError")
                .code,
            ERR_PRESIGNED_UPLOAD_URL_REJECTED
        );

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
        //    unspecified, broadcast, and reserved IPs are STILL strictly rejected!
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
            assert_eq!(err.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);
        }

        // 4) Mixed resolution containing one Fake-IP and one blocked IP still fails closed!
        let mixed_err = validate_resolved_addrs_for_host(
            public_host,
            [
                SocketAddr::new("198.18.0.176".parse().unwrap(), 443),
                SocketAddr::new("10.0.0.5".parse().unwrap(), 443),
            ],
            false,
        )
        .expect_err("mixed resolution with private IP must fail closed");
        assert_eq!(mixed_err.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);

        // 5) Raw 198.18.0.176 host passed directly to validate_resolved_addrs_for_host is rejected!
        let raw_host_err = validate_resolved_addrs_for_host(
            "198.18.0.176",
            [SocketAddr::new("198.18.0.176".parse().unwrap(), 443)],
            false,
        )
        .expect_err("raw Fake-IP host must never be permitted");
        assert_eq!(raw_host_err.code, ERR_PRESIGNED_UPLOAD_URL_REJECTED);
    }
}
