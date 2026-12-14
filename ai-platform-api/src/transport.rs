use std::time::Duration;

use bytes::Bytes;
use reqwest::header::CONTENT_TYPE;
use tokio_util::sync::CancellationToken;
use url::Url;
use warpin_errors::protocol::Kind as ProtocolKind;
use warpin_http::transport::{Authentication, HttpLimits, HttpTransport, Security};

use crate::error::AiPlatformError;

/// TLS and transport security options for AI platform clients.
#[derive(Clone, Debug, Default)]
pub struct TlsOptions {
    /// Optional custom PEM root CA certificate bytes (for internal/private endpoints).
    pub ca_cert_pem: Option<Vec<u8>>,
    /// Allows `http://` URLs when explicitly enabled (e.g. local loopback tests or
    /// cluster-internal gateways). Defaults to `false` (HTTPS required).
    pub allow_plaintext: bool,
}

impl TlsOptions {
    pub fn https_only() -> Self {
        Self {
            ca_cert_pem: None,
            allow_plaintext: false,
        }
    }

    pub fn allow_plaintext() -> Self {
        Self {
            ca_cert_pem: None,
            allow_plaintext: true,
        }
    }
}

/// Binary asset downloaded from a provider-issued URL (e.g. generated image, `.glb` mesh, preview).
#[derive(Clone, Debug)]
pub struct DownloadedAsset {
    pub bytes: Bytes,
    pub content_type: Option<String>,
}

/// Validates a base URL according to [`TlsOptions`].
pub(crate) fn validate_base_url(raw: &str, allow_plaintext: bool) -> Result<Url, AiPlatformError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AiPlatformError::configuration("base_url must not be empty"));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| AiPlatformError::configuration(format!("invalid base_url: {err}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(AiPlatformError::configuration(
            "base_url must not contain credentials or fragment",
        ));
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_plaintext => {}
        "http" => {
            return Err(AiPlatformError::configuration(
                "plaintext http:// base_url is rejected unless allow_plaintext is enabled",
            ));
        }
        other => {
            return Err(AiPlatformError::configuration(format!(
                "unsupported base_url scheme '{other}'"
            )));
        }
    }
    if parsed.host_str().is_none() {
        return Err(AiPlatformError::configuration(
            "base_url must specify a host",
        ));
    }
    Ok(parsed)
}

/// Builds a hardened `reqwest::Client` with redirects disabled and rustls TLS.
pub(crate) fn build_reqwest_client(
    target_url: &str,
    connect_timeout: Duration,
    request_timeout: Option<Duration>,
    tls: &TlsOptions,
) -> Result<reqwest::Client, AiPlatformError> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout.max(Duration::from_millis(200)))
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .redirect(reqwest::redirect::Policy::none());
    if target_url.starts_with("http://127.0.0.1")
        || target_url.starts_with("http://localhost")
        || target_url.starts_with("https://127.0.0.1")
        || target_url.starts_with("https://localhost")
    {
        builder = builder.no_proxy();
    }
    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout.max(Duration::from_millis(50)));
    }
    if let Some(pem) = &tls.ca_cert_pem {
        let cert = reqwest::Certificate::from_pem(pem).map_err(|err| {
            AiPlatformError::configuration(format!("invalid PEM CA certificate: {err}"))
        })?;
        builder = builder.add_root_certificate(cert);
    }
    builder.build().map_err(|err| {
        AiPlatformError::configuration(format!("failed to build HTTP client: {err}"))
    })
}

/// Downloads a provider-issued signed asset URL without attaching provider API credentials,
/// enforcing redirect-off, size bounds, total timeout, and cancellation.
///
/// Query parameters (which often carry temporary signatures) are never included in error messages.
pub async fn download_signed_url(
    raw_url: &str,
    max_bytes: usize,
    timeout: Duration,
    allow_plaintext: bool,
    cancel: &CancellationToken,
) -> Result<DownloadedAsset, AiPlatformError> {
    if cancel.is_cancelled() {
        return Err(AiPlatformError::cancelled("asset download cancelled"));
    }
    if max_bytes == 0 {
        return Err(AiPlatformError::configuration(
            "max_bytes for asset download must be positive",
        ));
    }
    let url = Url::parse(raw_url.trim())
        .map_err(|_| AiPlatformError::invalid_request("invalid asset download URL"))?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(AiPlatformError::invalid_request(
            "asset download URL must not contain credentials or fragment",
        ));
    }
    let security = match url.scheme() {
        "https" => Security::Https,
        "http" if allow_plaintext => Security::PlaintextAllowed,
        _ => {
            return Err(AiPlatformError::invalid_request(
                "asset download URL must use https://",
            ));
        }
    };
    let host = url
        .host_str()
        .ok_or_else(|| AiPlatformError::invalid_request("asset download URL missing host"))?;
    let origin_base = match url.port() {
        Some(port) => format!("{}://{host}:{port}/", url.scheme()),
        None => format!("{}://{host}/", url.scheme()),
    };
    let safe_label = format!("{}://{host}{}", url.scheme(), url.path());

    let bounded_max_bytes = max_bytes.min(64 * 1024 * 1024);
    let total_timeout = timeout.max(Duration::from_secs(1));
    let connect_timeout = Duration::from_secs(15).min(total_timeout);
    let limits = HttpLimits {
        connect_timeout,
        read_timeout: total_timeout,
        total_timeout,
        max_in_flight: 1,
        max_request_bytes: 1024,
        max_response_bytes: bounded_max_bytes,
    };
    let transport = HttpTransport::new(&origin_base, security, Authentication::None, limits)
        .map_err(|err| {
            AiPlatformError::configuration(format!(
                "failed initializing download transport for {safe_label}: {err}"
            ))
        })?;

    let response = tokio::select! {
        _ = cancel.cancelled() => {
            return Err(AiPlatformError::cancelled("asset download cancelled"));
        }
        res = transport.download(url) => res.map_err(|err| match err.kind {
            ProtocolKind::Connection => AiPlatformError::not_sent(format!(
                "failed connecting to download asset from {safe_label}"
            )),
            ProtocolKind::Capacity => AiPlatformError::rejected(format!(
                "asset from {safe_label} exceeds maximum allowed size ({max_bytes} bytes)"
            )),
            ProtocolKind::Timeout => AiPlatformError::not_sent(format!(
                "timed out downloading asset from {safe_label}"
            )),
            _ => AiPlatformError::rejected(format!(
                "failed downloading asset from {safe_label}: {err}"
            )),
        })?,
    };

    let status = response.status();
    if !status.is_success() {
        return Err(AiPlatformError::rejected(format!(
            "asset download from {safe_label} returned HTTP {}",
            status.as_u16()
        ))
        .with_status_code(status.as_u16()));
    }
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_string())
        .filter(|s| !s.is_empty());

    let body = tokio::select! {
        _ = cancel.cancelled() => {
            return Err(AiPlatformError::cancelled("asset download cancelled during read"));
        }
        res = response.bytes() => res.map_err(|err| match err.kind {
            ProtocolKind::Capacity => AiPlatformError::rejected(format!(
                "asset from {safe_label} exceeds maximum allowed size ({max_bytes} bytes)"
            )),
            ProtocolKind::Timeout => AiPlatformError::not_sent(format!(
                "timed out reading asset bytes from {safe_label}"
            )),
            _ => AiPlatformError::rejected(format!(
                "failed reading asset bytes from {safe_label}: {err}"
            )),
        })?,
    };

    if body.is_empty() {
        return Err(AiPlatformError::rejected(format!(
            "asset downloaded from {safe_label} is empty"
        )));
    }
    Ok(DownloadedAsset {
        bytes: Bytes::from(body),
        content_type,
    })
}

/// Parses a `Retry-After` HTTP header (integer seconds) clamped to `[min_secs, max_secs]`.
#[cfg(any(feature = "openai-compat", feature = "bailian"))]
pub(crate) fn parse_retry_after_secs(
    headers: &reqwest::header::HeaderMap,
    min_secs: u64,
    max_secs: u64,
) -> Option<Duration> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())?
        .trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs.clamp(min_secs, max_secs)))
}

/// Formats a `reqwest::Error` with its source chain while stripping query strings to avoid leaking signed URLs.
pub(crate) fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut parts = vec![err.to_string()];
    let mut source = err.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !parts.iter().any(|existing| existing == &text) {
            parts.push(text);
        }
        source = cause.source();
    }
    // Strip any query string portion if reqwest included a URL with query parameters.
    let joined = parts.join(" -> ");
    strip_url_queries(&joined)
}

fn strip_url_queries(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("http://").or_else(|| rest.find("https://")) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '"' | '\''))
            .unwrap_or(after.len());
        let token = &after[..end];
        if let Some(q) = token.find('?') {
            out.push_str(&token[..q]);
            out.push_str("?[REDACTED]");
        } else {
            out.push_str(token);
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_url_queries_redacts_signed_tokens() {
        let msg = "error sending request for url (https://oss.example.com/a/b.png?Signature=SECRET123&Expires=999): timeout";
        let sanitized = strip_url_queries(msg);
        assert!(!sanitized.contains("SECRET123"));
        assert!(sanitized.contains("https://oss.example.com/a/b.png?[REDACTED]"));
    }
}
