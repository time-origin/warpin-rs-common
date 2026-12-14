use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use reqwest::StatusCode;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use url::Url;
use warpin_errors::protocol::Kind as ProtocolKind;
use warpin_http::transport::{Authentication, HttpLimits, HttpTransport, Security};

use crate::auth::SecretString;
use crate::error::AiPlatformError;
use crate::transport::{
    DownloadedAsset, download_signed_url, parse_retry_after_secs, validate_base_url,
};

pub const DEFAULT_BAILIAN_BASE_URL: &str = "https://dashscope.aliyuncs.com";
pub const BAILIAN_IMAGE_PATH: &str = "api/v1/services/aigc/multimodal-generation/generation";
pub const MAX_REFERENCE_IMAGES: usize = 10;
pub const MAX_DATA_URI_IMAGE_BYTES: usize = 10 * 1024 * 1024;
pub const Z_IMAGE_MAX_PROMPT_CHARS: usize = 800;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(180);
const DEFAULT_QUEUE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_IN_FLIGHT: usize = 4;
const DEFAULT_MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Supported Alibaba Cloud Bailian (DashScope) 2D multimodal image models.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BailianImageModel {
    QwenImage21Turbo,
    ZImageTurbo,
    /// Forward-compatible custom Bailian / Wanx multimodal image model identifier.
    Custom(String),
}

impl BailianImageModel {
    pub fn as_str(&self) -> &str {
        match self {
            Self::QwenImage21Turbo => "qwen-image-2.1-turbo",
            Self::ZImageTurbo => "z-image-turbo",
            Self::Custom(name) => name.as_str(),
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AiPlatformError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(AiPlatformError::invalid_request(
                "Bailian image model name must be non-empty without control characters",
            ));
        }
        Ok(match trimmed {
            "qwen-image-2.1-turbo" => Self::QwenImage21Turbo,
            "z-image-turbo" => Self::ZImageTurbo,
            other => Self::Custom(other.to_string()),
        })
    }

    pub fn supports_reference_images(&self) -> bool {
        !matches!(self, Self::ZImageTurbo)
    }
}

/// Usage metadata reported by Bailian image generation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BailianImageUsage {
    pub image_count: u32,
    pub width: u32,
    pub height: u32,
}

/// Request payload for Alibaba Cloud Bailian multimodal image generation.
#[derive(Clone, Debug)]
pub struct BailianImageRequest {
    pub model: BailianImageModel,
    pub prompt: String,
    /// Optional reference images (`https://` presigned URLs or `data:image/...;base64,...`).
    pub reference_images: Vec<String>,
    /// Optional provider parameters (e.g. `size`, `n`, `watermark`, `prompt_extend`).
    pub parameters: Map<String, Value>,
}

impl BailianImageRequest {
    pub fn new(model: BailianImageModel, prompt: impl Into<String>) -> Self {
        Self {
            model,
            prompt: prompt.into(),
            reference_images: Vec::new(),
            parameters: Map::new(),
        }
    }

    /// Validates local request invariants before sending (never billed on failure).
    pub fn validate(&self) -> Result<(), AiPlatformError> {
        let prompt = self.prompt.trim();
        if prompt.is_empty() {
            return Err(AiPlatformError::invalid_request(
                "Bailian image prompt must not be empty",
            ));
        }
        if matches!(self.model, BailianImageModel::ZImageTurbo) {
            if !self.reference_images.is_empty() {
                return Err(AiPlatformError::invalid_request(
                    "z-image-turbo does not support reference images",
                ));
            }
            if prompt.chars().count() > Z_IMAGE_MAX_PROMPT_CHARS {
                return Err(AiPlatformError::invalid_request(format!(
                    "z-image-turbo prompt exceeds {Z_IMAGE_MAX_PROMPT_CHARS} characters"
                )));
            }
        }
        if self.reference_images.len() > MAX_REFERENCE_IMAGES {
            return Err(AiPlatformError::invalid_request(format!(
                "at most {MAX_REFERENCE_IMAGES} reference images are allowed"
            )));
        }
        for reference in &self.reference_images {
            validate_reference_image(reference)?;
        }
        Ok(())
    }

    /// Serializes this request into the DashScope multimodal generation JSON envelope.
    pub fn to_wire_body(&self) -> Result<Value, AiPlatformError> {
        self.validate()?;
        let mut content = Vec::with_capacity(self.reference_images.len() + 1);
        for reference in &self.reference_images {
            content.push(json!({ "image": reference }));
        }
        content.push(json!({ "text": self.prompt.trim() }));
        let mut body = Map::new();
        body.insert(
            "model".to_string(),
            Value::String(self.model.as_str().to_string()),
        );
        body.insert(
            "input".to_string(),
            json!({
                "messages": [{
                    "role": "user",
                    "content": content,
                }]
            }),
        );
        if !self.parameters.is_empty() {
            body.insert(
                "parameters".to_string(),
                Value::Object(self.parameters.clone()),
            );
        }
        Ok(Value::Object(body))
    }
}

/// Successful Bailian image generation output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BailianImageOutput {
    pub image_urls: Vec<String>,
    pub request_id: String,
    pub usage: BailianImageUsage,
}

/// Configuration for [`BailianImageClient`].
#[derive(Clone)]
pub struct BailianImageConfig {
    pub base_url: String,
    pub api_key: SecretString,
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
    /// Bounded FIFO concurrency limit enforced before upstream transmission.
    pub max_in_flight: usize,
    /// Maximum time a request waits in the FIFO queue before returning `FailureKind::NotSent`.
    pub queue_wait_timeout: Duration,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    /// Allows `http://` URLs for local tests only. Defaults to `false`.
    pub allow_plaintext: bool,
}

impl fmt::Debug for BailianImageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BailianImageConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .field("connect_timeout", &self.connect_timeout)
            .field("total_timeout", &self.total_timeout)
            .field("max_in_flight", &self.max_in_flight)
            .field("queue_wait_timeout", &self.queue_wait_timeout)
            .field("allow_plaintext", &self.allow_plaintext)
            .finish()
    }
}

impl BailianImageConfig {
    pub fn new(api_key: impl Into<SecretString>) -> Self {
        Self {
            base_url: DEFAULT_BAILIAN_BASE_URL.to_string(),
            api_key: api_key.into(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            queue_wait_timeout: DEFAULT_QUEUE_WAIT_TIMEOUT,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            allow_plaintext: false,
        }
    }
}

/// Stateless Alibaba Cloud Bailian 2D image generation client with bounded FIFO queuing
/// and billing-safe error classification.
#[derive(Clone)]
pub struct BailianImageClient {
    transport: Arc<HttpTransport>,
    queue: Arc<Semaphore>,
    queue_wait_timeout: Duration,
    allow_plaintext: bool,
    endpoint_label: String,
}

impl fmt::Debug for BailianImageClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BailianImageClient")
            .field("endpoint", &self.endpoint_label)
            .field("queue_wait_timeout", &self.queue_wait_timeout)
            .field("allow_plaintext", &self.allow_plaintext)
            .finish()
    }
}

impl BailianImageClient {
    pub fn new(config: BailianImageConfig) -> Result<Self, AiPlatformError> {
        if config.api_key.is_empty() {
            return Err(AiPlatformError::configuration(
                "Bailian api_key must not be empty",
            ));
        }
        let max_in_flight = config.max_in_flight.max(1);
        let base_url = normalize_bailian_origin(&config.base_url, config.allow_plaintext)?;
        let endpoint_label = format!("{base_url}{BAILIAN_IMAGE_PATH}");

        let total_timeout = config.total_timeout.max(Duration::from_secs(1));
        let connect_timeout = config
            .connect_timeout
            .max(Duration::from_millis(200))
            .min(total_timeout);
        let limits = HttpLimits {
            connect_timeout,
            read_timeout: total_timeout,
            total_timeout,
            max_in_flight,
            max_request_bytes: config.max_request_bytes.clamp(1024, 64 * 1024 * 1024),
            max_response_bytes: config.max_response_bytes.clamp(1024, 64 * 1024 * 1024),
        };
        let security = if config.allow_plaintext {
            Security::PlaintextAllowed
        } else {
            Security::Https
        };
        let authentication =
            Authentication::Bearer(config.api_key.expose_secret().trim().to_string());
        let transport = HttpTransport::new(base_url.as_str(), security, authentication, limits)
            .map_err(|err| {
                AiPlatformError::configuration(format!(
                    "failed initializing Bailian HTTP transport: {err}"
                ))
            })?;

        Ok(Self {
            transport: Arc::new(transport),
            queue: Arc::new(Semaphore::new(max_in_flight)),
            queue_wait_timeout: config.queue_wait_timeout.max(Duration::from_millis(50)),
            allow_plaintext: config.allow_plaintext,
            endpoint_label,
        })
    }

    /// Submits a synchronous multimodal image generation request to Bailian.
    ///
    /// Waits in a bounded FIFO queue up to `queue_wait_timeout`; if saturated, returns
    /// `FailureKind::NotSent` without contacting DashScope (safe to retry).
    pub async fn generate(
        &self,
        req: &BailianImageRequest,
        cancel: &CancellationToken,
    ) -> Result<BailianImageOutput, AiPlatformError> {
        if cancel.is_cancelled() {
            return Err(AiPlatformError::cancelled(
                "Bailian image generation cancelled before enqueue",
            ));
        }
        let wire_body = req.to_wire_body()?;
        let body_bytes = serde_json::to_vec(&wire_body).map_err(|err| {
            AiPlatformError::invalid_request(format!("failed serializing Bailian request: {err}"))
        })?;

        let _permit = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled(
                    "Bailian image generation cancelled while waiting in concurrency queue",
                ));
            }
            acquired = tokio::time::timeout(
                self.queue_wait_timeout,
                self.queue.clone().acquire_owned(),
            ) => {
                match acquired {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        return Err(AiPlatformError::not_sent(
                            "Bailian concurrency queue closed before send",
                        ));
                    }
                    Err(_) => {
                        return Err(AiPlatformError::not_sent(format!(
                            "Bailian concurrency queue wait exceeded {}ms before send",
                            self.queue_wait_timeout.as_millis()
                        )));
                    }
                }
            }
        };

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let response = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled(
                    "Bailian image generation cancelled during upstream call",
                ));
            }
            res = self.transport.request(
                reqwest::Method::POST,
                BAILIAN_IMAGE_PATH,
                headers,
                body_bytes,
            ) => res.map_err(|err| match err.kind {
                ProtocolKind::Connection | ProtocolKind::Capacity => {
                    AiPlatformError::not_sent(format!(
                        "Bailian image request was not transmitted: {err}"
                    ))
                }
                _ => AiPlatformError::provider_uncertain(format!(
                    "Bailian image outcome uncertain after send: {err}"
                )),
            })?,
        };

        let status = response.status();
        let retry_after = parse_retry_after_secs(response.headers(), 1, 60);
        let bytes = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled(
                    "Bailian image generation cancelled reading response",
                ));
            }
            res = response.bytes() => res.map_err(|err| {
                AiPlatformError::provider_uncertain(format!(
                    "Bailian image response read failed after send: {err}"
                ))
            })?,
        };

        parse_bailian_response(status, &bytes, retry_after, self.allow_plaintext)
    }

    /// Downloads a generated image from its temporary signed OSS URL without attaching
    /// the Bailian API key.
    pub async fn download_image(
        &self,
        image_url: &str,
        max_bytes: usize,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<DownloadedAsset, AiPlatformError> {
        download_signed_url(image_url, max_bytes, timeout, self.allow_plaintext, cancel).await
    }
}

/// Normalizes a DashScope / Bailian base URL to its origin with a trailing slash.
///
/// Accepts `https://dashscope.aliyuncs.com`, `https://dashscope.aliyuncs.com/compatible-mode/v1`,
/// or the full `/api/v1/services/aigc/multimodal-generation/generation` URL.
pub(crate) fn normalize_bailian_origin(
    raw: &str,
    allow_plaintext: bool,
) -> Result<Url, AiPlatformError> {
    let parsed = validate_base_url(raw, allow_plaintext)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| AiPlatformError::configuration("Bailian base_url missing host"))?;
    let origin = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}/", parsed.scheme()),
        None => format!("{}://{host}/", parsed.scheme()),
    };
    Url::parse(&origin)
        .map_err(|err| AiPlatformError::configuration(format!("invalid Bailian origin: {err}")))
}

fn validate_reference_image(reference: &str) -> Result<(), AiPlatformError> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Err(AiPlatformError::invalid_request(
            "reference image must not be empty",
        ));
    }
    if trimmed.starts_with("data:") {
        let Some((meta, b64)) = trimmed.split_once(',') else {
            return Err(AiPlatformError::invalid_request(
                "invalid data URI reference image",
            ));
        };
        let meta_lower = meta.to_ascii_lowercase();
        let allowed_prefix = [
            "data:image/jpeg;base64",
            "data:image/jpg;base64",
            "data:image/png;base64",
            "data:image/bmp;base64",
            "data:image/tiff;base64",
            "data:image/webp;base64",
            "data:image/gif;base64",
        ];
        if !allowed_prefix.iter().any(|p| meta_lower == *p) {
            return Err(AiPlatformError::invalid_request(
                "unsupported data URI image media type",
            ));
        }
        let decoded_len = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|_| AiPlatformError::invalid_request("invalid base64 in reference data URI"))?
            .len();
        if decoded_len == 0 || decoded_len > MAX_DATA_URI_IMAGE_BYTES {
            return Err(AiPlatformError::invalid_request(format!(
                "reference image size {decoded_len} bytes exceeds allowed bounds (1..={MAX_DATA_URI_IMAGE_BYTES})"
            )));
        }
        return Ok(());
    }

    let url = Url::parse(trimmed)
        .map_err(|_| AiPlatformError::invalid_request("reference image URL is invalid"))?;
    if url.scheme() != "https" {
        return Err(AiPlatformError::invalid_request(
            "reference image URL must use https://",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(AiPlatformError::invalid_request(
            "reference image URL must not contain credentials or fragment",
        ));
    }
    Ok(())
}

/// Billing-safe DashScope response parser.
///
/// Crucially:
/// - HTTP 429 or 4xx WITH generated `output` is classified as `ProviderUncertain` (may have billed).
/// - HTTP 429 WITHOUT output is classified as `RateLimited` with clamped `Retry-After` (safe to retry).
/// - HTTP 401/403 or `InvalidApiKey` without output is `Unauthorized`.
/// - HTTP 5xx, malformed JSON, or HTTP 200 without image URLs is `ProviderUncertain`.
pub fn parse_bailian_response(
    status: StatusCode,
    bytes: &[u8],
    retry_after: Option<Duration>,
    allow_plaintext_urls: bool,
) -> Result<BailianImageOutput, AiPlatformError> {
    let parsed: Result<Value, _> = serde_json::from_slice(bytes);

    let Ok(val) = parsed else {
        let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(200)]).to_string();
        let mut err = if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            AiPlatformError::unauthorized(format!(
                "Bailian returned HTTP {} with non-JSON body: {preview}",
                status.as_u16()
            ))
        } else if status == StatusCode::TOO_MANY_REQUESTS {
            AiPlatformError::rate_limited(format!(
                "Bailian returned HTTP 429 with non-JSON body: {preview}"
            ))
        } else {
            AiPlatformError::provider_uncertain(format!(
                "Bailian returned HTTP {} with malformed JSON: {preview}",
                status.as_u16()
            ))
        }
        .with_status_code(status.as_u16());
        if let Some(ra) = retry_after {
            err = err.with_retry_after(ra);
        }
        return Err(err);
    };

    let request_id = val
        .get("request_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let provider_code = val
        .get("code")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let provider_message = val
        .get("message")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    let has_output = val
        .get("output")
        .is_some_and(|v| !v.is_null() && v.as_object().is_none_or(|o| !o.is_empty()));

    if !status.is_success() || provider_code.is_some() {
        let code_str = provider_code.as_deref().unwrap_or("");
        let mut err = if has_output {
            // Provider returned both an error/non-2xx status and an output block — billing is uncertain.
            AiPlatformError::provider_uncertain(format!(
                "Bailian returned error ({}, HTTP {}) alongside non-empty output: {provider_message}",
                code_str,
                status.as_u16()
            ))
        } else if status == StatusCode::UNAUTHORIZED
            || status == StatusCode::FORBIDDEN
            || is_auth_error_code(code_str)
        {
            AiPlatformError::unauthorized(format!(
                "Bailian authentication failed ({code_str}, HTTP {}): {provider_message}",
                status.as_u16()
            ))
        } else if status == StatusCode::TOO_MANY_REQUESTS || is_throttling_code(code_str) {
            AiPlatformError::rate_limited(format!(
                "Bailian rate limited ({code_str}, HTTP {}): {provider_message}",
                status.as_u16()
            ))
        } else if status.is_client_error() || is_known_unbilled_rejection(code_str) {
            AiPlatformError::rejected(format!(
                "Bailian rejected request ({code_str}, HTTP {}): {provider_message}",
                status.as_u16()
            ))
        } else {
            AiPlatformError::provider_uncertain(format!(
                "Bailian returned uncertain failure ({code_str}, HTTP {}): {provider_message}",
                status.as_u16()
            ))
        }
        .with_status_code(status.as_u16());

        if let Some(c) = provider_code {
            err = err.with_provider_code(c);
        }
        if let Some(rid) = request_id {
            err = err.with_request_id(rid);
        }
        if let Some(ra) = retry_after {
            err = err.with_retry_after(ra);
        }
        return Err(err);
    }

    let mut image_urls = Vec::new();
    if let Some(choices) = val.pointer("/output/choices").and_then(Value::as_array) {
        for choice in choices {
            if let Some(content) = choice.pointer("/message/content").and_then(Value::as_array) {
                for part in content {
                    if let Some(img_url) = part
                        .get("image")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        validate_output_image_url(img_url, allow_plaintext_urls)?;
                        image_urls.push(img_url.to_string());
                    }
                }
            }
        }
    }
    if image_urls.is_empty()
        && let Some(results) = val.pointer("/output/results").and_then(Value::as_array)
    {
        for item in results {
            if let Some(img_url) = item
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_output_image_url(img_url, allow_plaintext_urls)?;
                image_urls.push(img_url.to_string());
            }
        }
    }

    if image_urls.is_empty() {
        let mut err = AiPlatformError::provider_uncertain(
            "Bailian returned HTTP 200 without any generated image URL",
        )
        .with_status_code(status.as_u16());
        if let Some(rid) = request_id {
            err = err.with_request_id(rid);
        }
        return Err(err);
    }

    let usage_obj = val.get("usage");
    let usage = BailianImageUsage {
        image_count: usage_obj
            .and_then(|u| u.get("image_count"))
            .and_then(Value::as_u64)
            .map(|n| n as u32)
            .unwrap_or(image_urls.len() as u32),
        width: usage_obj
            .and_then(|u| u.get("width"))
            .and_then(Value::as_u64)
            .map(|n| n as u32)
            .unwrap_or(0),
        height: usage_obj
            .and_then(|u| u.get("height"))
            .and_then(Value::as_u64)
            .map(|n| n as u32)
            .unwrap_or(0),
    };

    Ok(BailianImageOutput {
        image_urls,
        request_id: request_id.unwrap_or_default(),
        usage,
    })
}

fn validate_output_image_url(raw: &str, allow_plaintext: bool) -> Result<(), AiPlatformError> {
    let parsed = Url::parse(raw).map_err(|_| {
        AiPlatformError::provider_uncertain("Bailian returned a malformed generated image URL")
    })?;
    let scheme_ok = parsed.scheme() == "https" || (allow_plaintext && parsed.scheme() == "http");
    if !scheme_ok
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(AiPlatformError::provider_uncertain(
            "Bailian returned an unsafe generated image URL",
        ));
    }
    Ok(())
}

fn is_auth_error_code(code: &str) -> bool {
    matches!(
        code,
        "InvalidApiKey"
            | "AccessDenied"
            | "Unauthorized"
            | "Arrearage"
            | "AllocationQuota.FreeTierOnly"
    )
}

fn is_throttling_code(code: &str) -> bool {
    code.starts_with("Throttling") || code == "LimitRequests"
}

fn is_known_unbilled_rejection(code: &str) -> bool {
    matches!(
        code,
        "InvalidParameter"
            | "BadRequest"
            | "DataInspectionFailed"
            | "InvalidURL"
            | "ModelNotFound"
            | "UnsupportedOperation"
    )
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::header::{self, AUTHORIZATION};
    use axum::response::Response;
    use axum::routing::{get, post};
    use tokio::net::TcpListener;

    use super::*;
    use crate::error::FailureKind;

    #[test]
    fn z_image_turbo_rejects_reference_images_and_long_prompt() {
        let mut req = BailianImageRequest::new(BailianImageModel::ZImageTurbo, "a cute fox");
        req.reference_images
            .push("https://example.com/ref.png".to_string());
        let err = req.validate().expect_err("must reject ref image");
        assert_eq!(err.kind(), FailureKind::InvalidRequest);

        let long_req = BailianImageRequest::new(BailianImageModel::ZImageTurbo, "a".repeat(801));
        assert_eq!(
            long_req
                .validate()
                .expect_err("must reject long prompt")
                .kind(),
            FailureKind::InvalidRequest
        );
    }

    #[test]
    fn billing_safe_classification_distinguishes_429_with_and_without_output() {
        let unbilled_429 =
            br#"{"code":"Throttling.RateQuota","message":"too fast","request_id":"r1"}"#;
        let err = parse_bailian_response(
            StatusCode::TOO_MANY_REQUESTS,
            unbilled_429,
            Some(Duration::from_secs(3)),
            false,
        )
        .expect_err("429");
        assert_eq!(err.kind(), FailureKind::RateLimited);
        assert!(err.is_retryable_unbilled());
        assert_eq!(err.retry_after(), Some(Duration::from_secs(3)));

        let billed_429 = br#"{"code":"Throttling","message":"rate","request_id":"r2","output":{"choices":[{"message":{"content":[{"image":"https://oss.example.com/x.png"}]}}]}}"#;
        let err2 = parse_bailian_response(StatusCode::TOO_MANY_REQUESTS, billed_429, None, false)
            .expect_err("429 with output");
        assert_eq!(err2.kind(), FailureKind::ProviderUncertain);
        assert!(err2.is_outcome_unknown());
        assert!(!err2.is_retryable_unbilled());
    }

    #[tokio::test]
    async fn generate_and_download_and_fifo_queue_backpressure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let img_url = format!("http://{addr}/signed/out.png?Signature=SECRET_SIG");
        let img_url_for_handler = img_url.clone();

        let app = Router::new()
            .route(
                "/api/v1/services/aigc/multimodal-generation/generation",
                post(
                    move |headers: HeaderMap, axum::Json(body): axum::Json<Value>| {
                        let img_url = img_url_for_handler.clone();
                        async move {
                            assert_eq!(
                                headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()),
                                Some("Bearer sk-bailian-test")
                            );
                            if body
                                .pointer("/input/messages/0/content/0/text")
                                .and_then(Value::as_str)
                                == Some("slow")
                            {
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            }
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Body::from(
                                    json!({
                                        "request_id": "req-bailian-1",
                                        "output": {
                                            "choices": [{
                                                "message": {
                                                    "content": [{"image": img_url}]
                                                }
                                            }]
                                        },
                                        "usage": {"image_count": 1, "width": 1024, "height": 1024}
                                    })
                                    .to_string(),
                                ))
                                .expect("resp")
                        }
                    },
                ),
            )
            .route(
                "/signed/out.png",
                get(|headers: HeaderMap| async move {
                    // Must NOT leak Bailian API key to signed download origin!
                    assert!(headers.get(AUTHORIZATION).is_none());
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "image/png")
                        .body(Body::from(vec![
                            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
                        ]))
                        .expect("png")
                }),
            );

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = BailianImageConfig::new("sk-bailian-test");
        cfg.base_url = format!("http://{addr}/compatible-mode/v1");
        cfg.allow_plaintext = true;
        cfg.max_in_flight = 1;
        cfg.queue_wait_timeout = Duration::from_millis(80);
        let client = BailianImageClient::new(cfg).expect("client");
        let cancel = CancellationToken::new();

        // 1. Normal generation + unauthenticated signed-URL download
        let req = BailianImageRequest::new(BailianImageModel::QwenImage21Turbo, "cute panda");
        let out = client.generate(&req, &cancel).await.expect("generate");
        assert_eq!(out.request_id, "req-bailian-1");
        assert_eq!(out.usage.width, 1024);
        assert_eq!(out.image_urls.len(), 1);
        let asset = client
            .download_image(
                &out.image_urls[0],
                1024 * 1024,
                Duration::from_secs(5),
                &cancel,
            )
            .await
            .expect("download");
        assert_eq!(asset.content_type.as_deref(), Some("image/png"));
        assert_eq!(&asset.bytes[..4], b"\x89PNG");

        // 2. Bounded FIFO saturation returns NotSent (never hits upstream)
        let slow_req = BailianImageRequest::new(BailianImageModel::QwenImage21Turbo, "slow");
        let c1 = client.clone();
        let cancel1 = cancel.clone();
        let h1 = tokio::spawn(async move { c1.generate(&slow_req, &cancel1).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let err = client
            .generate(&req, &cancel)
            .await
            .expect_err("second request should time out in queue");
        assert_eq!(err.kind(), FailureKind::NotSent);
        assert!(err.is_retryable_unbilled());
        assert!(h1.await.expect("join").is_ok());
    }
}
