pub mod tc3;

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use warpin_errors::protocol::Kind as ProtocolKind;
use warpin_http::transport::{Authentication, HttpLimits, HttpTransport, Security};

use crate::auth::TencentTc3Credentials;
use crate::error::AiPlatformError;
use crate::tencent_hunyuan_3d::tc3::{Tc3SignInput, sign_tc3_request};
use crate::transport::{DownloadedAsset, download_signed_url, validate_base_url};

pub const DEFAULT_HUNYUAN_3D_ENDPOINT: &str = "https://ai3d.tencentcloudapi.com";
pub const DEFAULT_HUNYUAN_3D_REGION: &str = "ap-guangzhou";
pub const HUNYUAN_3D_SERVICE: &str = "ai3d";
pub const HUNYUAN_3D_API_VERSION: &str = "2025-05-13";

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_QUEUE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_IN_FLIGHT: usize = 4;
const DEFAULT_MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONSECUTIVE_POLL_ERRORS: usize = 3;

/// Tencent Cloud Hunyuan 3D API edition (Pro vs Rapid).
///
/// Reference: <https://cloud.tencent.com/document/product/1804/120829>
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hunyuan3DEdition {
    /// Professional edition (`SubmitHunyuanTo3DProJob` / `QueryHunyuanTo3DProJob`).
    #[default]
    Pro,
    /// Rapid edition (`SubmitHunyuanTo3DRapidJob` / `QueryHunyuanTo3DRapidJob`).
    Rapid,
}

impl Hunyuan3DEdition {
    pub fn submit_action(self) -> &'static str {
        match self {
            Self::Pro => "SubmitHunyuanTo3DProJob",
            Self::Rapid => "SubmitHunyuanTo3DRapidJob",
        }
    }

    pub fn query_action(self) -> &'static str {
        match self {
            Self::Pro => "QueryHunyuanTo3DProJob",
            Self::Rapid => "QueryHunyuanTo3DRapidJob",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pro => "pro",
            Self::Rapid => "rapid",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AiPlatformError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pro" | "hunyuan-3d-pro" | "hunyuan_3d_pro" => Ok(Self::Pro),
            "rapid" | "fast" | "hunyuan-3d-rapid" | "hunyuan_3d_rapid" => Ok(Self::Rapid),
            other => Err(AiPlatformError::invalid_request(format!(
                "unsupported Hunyuan 3D edition '{other}'; expected 'pro' or 'rapid'"
            ))),
        }
    }
}

/// Output 3D mesh format requested from Hunyuan 3D.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Hunyuan3DResultFormat {
    #[default]
    Glb,
    Obj,
    Fbx,
    Usdz,
    Stl,
}

impl Hunyuan3DResultFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Glb => "GLB",
            Self::Obj => "OBJ",
            Self::Fbx => "FBX",
            Self::Usdz => "USDZ",
            Self::Stl => "STL",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AiPlatformError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GLB" => Ok(Self::Glb),
            "OBJ" => Ok(Self::Obj),
            "FBX" => Ok(Self::Fbx),
            "USDZ" => Ok(Self::Usdz),
            "STL" => Ok(Self::Stl),
            other => Err(AiPlatformError::invalid_request(format!(
                "unsupported 3D result_format '{other}'; expected GLB, OBJ, FBX, USDZ, or STL"
            ))),
        }
    }
}

/// Additional multi-view reference image (`left` / `right` / `back`) for Hunyuan 3D Pro.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiViewImage {
    #[serde(rename = "ViewType")]
    pub view_type: String,
    #[serde(rename = "ViewImageUrl", skip_serializing_if = "Option::is_none")]
    pub view_image_url: Option<String>,
    #[serde(rename = "ViewImageBase64", skip_serializing_if = "Option::is_none")]
    pub view_image_base64: Option<String>,
}

/// Request parameters for submitting a Tencent Cloud Hunyuan 3D generation job.
#[derive(Clone, Debug, Default)]
pub struct Hunyuan3DSubmitRequest {
    pub edition: Hunyuan3DEdition,
    /// Text-to-3D description (up to 1024 chars per Tencent AI3D docs).
    pub prompt: Option<String>,
    /// Public/presigned HTTPS image URL for Image-to-3D.
    pub image_url: Option<String>,
    /// Raw base64-encoded image string for Image-to-3D (mutually exclusive with `image_url`).
    pub image_base64: Option<String>,
    /// Optional multi-view reference images (`left`, `right`, `back`).
    pub multi_view_images: Vec<MultiViewImage>,
    /// Requested output mesh format (defaults to `GLB` when `None`).
    pub result_format: Option<Hunyuan3DResultFormat>,
    /// Enable PBR material maps.
    pub enable_pbr: Option<bool>,
    /// Target polygon face count (Pro edition, e.g. 40000..=1500000).
    pub face_count: Option<u32>,
    /// Generation style mode (e.g. `"Normal"`, `"LowPoly"`, `"Geometry"`, `"Sketch"`).
    pub generate_type: Option<String>,
    /// Optional forward-compatible top-level Tencent API parameters.
    pub extra_params: Map<String, Value>,
}

impl Hunyuan3DSubmitRequest {
    pub fn from_prompt(edition: Hunyuan3DEdition, prompt: impl Into<String>) -> Self {
        Self {
            edition,
            prompt: Some(prompt.into()),
            ..Self::default()
        }
    }

    pub fn from_image_url(edition: Hunyuan3DEdition, image_url: impl Into<String>) -> Self {
        Self {
            edition,
            image_url: Some(image_url.into()),
            ..Self::default()
        }
    }

    pub fn from_image_base64(edition: Hunyuan3DEdition, image_base64: impl Into<String>) -> Self {
        Self {
            edition,
            image_base64: Some(image_base64.into()),
            ..Self::default()
        }
    }

    pub fn validate(&self, allow_plaintext: bool) -> Result<(), AiPlatformError> {
        let has_prompt = self.prompt.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_url = self
            .image_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_b64 = self
            .image_base64
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

        if !has_prompt && !has_url && !has_b64 {
            return Err(AiPlatformError::invalid_request(
                "Hunyuan 3D submit requires at least one of prompt, image_url, or image_base64",
            ));
        }
        if has_url && has_b64 {
            return Err(AiPlatformError::invalid_request(
                "Hunyuan 3D image_url and image_base64 are mutually exclusive",
            ));
        }
        if let Some(url) = self
            .image_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_base_url(url, allow_plaintext).map_err(|err| {
                AiPlatformError::invalid_request(format!("invalid image_url: {}", err.message()))
            })?;
        }
        for mv in &self.multi_view_images {
            if mv.view_type.trim().is_empty() {
                return Err(AiPlatformError::invalid_request(
                    "multi_view_images[].view_type must not be empty",
                ));
            }
            let mv_url = mv
                .view_image_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mv_b64 = mv
                .view_image_base64
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if mv_url.is_none() && mv_b64.is_none() {
                return Err(AiPlatformError::invalid_request(
                    "multi_view_images entry requires view_image_url or view_image_base64",
                ));
            }
            if mv_url.is_some() && mv_b64.is_some() {
                return Err(AiPlatformError::invalid_request(
                    "multi_view_images entry cannot set both view_image_url and view_image_base64",
                ));
            }
            if let Some(u) = mv_url {
                validate_base_url(u, allow_plaintext).map_err(|err| {
                    AiPlatformError::invalid_request(format!(
                        "invalid multi_view_images view_image_url: {}",
                        err.message()
                    ))
                })?;
            }
        }
        Ok(())
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        self.validate(allow_plaintext)?;
        let mut obj = Map::new();
        if let Some(prompt) = self
            .prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert("Prompt".to_string(), Value::String(prompt.to_string()));
        }
        if let Some(url) = self
            .image_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert("ImageUrl".to_string(), Value::String(url.to_string()));
        }
        if let Some(b64) = self
            .image_base64
            .as_deref()
            .map(strip_data_uri_prefix)
            .filter(|s| !s.is_empty())
        {
            obj.insert("ImageBase64".to_string(), Value::String(b64.to_string()));
        }
        if !self.multi_view_images.is_empty() {
            let normalized: Vec<MultiViewImage> = self
                .multi_view_images
                .iter()
                .map(|mv| MultiViewImage {
                    view_type: mv.view_type.trim().to_string(),
                    view_image_url: mv
                        .view_image_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                    view_image_base64: mv
                        .view_image_base64
                        .as_deref()
                        .map(strip_data_uri_prefix)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                })
                .collect();
            let val = serde_json::to_value(&normalized).map_err(|err| {
                AiPlatformError::invalid_request(format!(
                    "failed serializing multi_view_images: {err}"
                ))
            })?;
            obj.insert("MultiViewImages".to_string(), val);
        }
        if let Some(fmt) = self.result_format {
            obj.insert(
                "ResultFormat".to_string(),
                Value::String(fmt.as_str().to_string()),
            );
        }
        if let Some(enable_pbr) = self.enable_pbr {
            obj.insert("EnablePBR".to_string(), Value::Bool(enable_pbr));
        }
        if let Some(face_count) = self.face_count {
            obj.insert("FaceCount".to_string(), json!(face_count));
        }
        if let Some(gen_type) = self
            .generate_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert(
                "GenerateType".to_string(),
                Value::String(gen_type.to_string()),
            );
        }
        for (k, v) in &self.extra_params {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok(Value::Object(obj))
    }
}

/// Immediate response returned by `SubmitHunyuanTo3D{Pro,Rapid}Job`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hunyuan3DSubmitResponse {
    pub job_id: String,
    pub request_id: String,
}

/// Lifecycle state returned by `QueryHunyuanTo3D{Pro,Rapid}Job`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hunyuan3DJobStatus {
    Wait,
    Run,
    Fail,
    Done,
    Unknown(String),
}

impl Hunyuan3DJobStatus {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "WAIT" => Self::Wait,
            "RUN" => Self::Run,
            "FAIL" => Self::Fail,
            "DONE" => Self::Done,
            other => Self::Unknown(other.to_string()),
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Done | Self::Fail)
    }
}

/// A single generated 3D deliverable file + optional preview image URL from Hunyuan 3D.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hunyuan3DFile {
    pub file_type: String,
    pub url: String,
    pub preview_image_url: Option<String>,
}

/// Full query result for a Hunyuan 3D job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hunyuan3DJobResult {
    pub job_id: String,
    pub status: Hunyuan3DJobStatus,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub result_files: Vec<Hunyuan3DFile>,
    pub request_id: String,
}

/// Polling behavior for [`TencentHunyuan3DClient::wait_for_job`] and [`TencentHunyuan3DClient::generate_and_wait`].
#[derive(Copy, Clone, Debug)]
pub struct Hunyuan3DPollOptions {
    pub poll_interval: Duration,
    pub max_wait: Duration,
}

impl Default for Hunyuan3DPollOptions {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(3),
            max_wait: Duration::from_secs(300),
        }
    }
}

/// Configuration for [`TencentHunyuan3DClient`].
#[derive(Clone)]
pub struct TencentHunyuan3DConfig {
    pub endpoint: String,
    pub region: String,
    pub credentials: TencentTc3Credentials,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_in_flight: usize,
    pub queue_wait_timeout: Duration,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    /// Allows `http://` URLs for local tests only. Defaults to `false`.
    pub allow_plaintext: bool,
}

impl fmt::Debug for TencentHunyuan3DConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TencentHunyuan3DConfig")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("credentials", &self.credentials)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_in_flight", &self.max_in_flight)
            .field("allow_plaintext", &self.allow_plaintext)
            .finish()
    }
}

impl TencentHunyuan3DConfig {
    pub fn new(credentials: TencentTc3Credentials) -> Self {
        Self {
            endpoint: DEFAULT_HUNYUAN_3D_ENDPOINT.to_string(),
            region: DEFAULT_HUNYUAN_3D_REGION.to_string(),
            credentials,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            queue_wait_timeout: DEFAULT_QUEUE_WAIT_TIMEOUT,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            allow_plaintext: false,
        }
    }
}

/// Stateless Tencent Cloud Hunyuan 3D (`ai3d`) client using pure-Rust `TC3-HMAC-SHA256` signing.
#[derive(Clone)]
pub struct TencentHunyuan3DClient {
    transport: Arc<HttpTransport>,
    queue: Arc<Semaphore>,
    queue_wait_timeout: Duration,
    host: String,
    region: String,
    credentials: TencentTc3Credentials,
    allow_plaintext: bool,
}

impl fmt::Debug for TencentHunyuan3DClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TencentHunyuan3DClient")
            .field("host", &self.host)
            .field("region", &self.region)
            .field("credentials", &self.credentials)
            .field("allow_plaintext", &self.allow_plaintext)
            .finish()
    }
}

impl TencentHunyuan3DClient {
    pub fn new(config: TencentHunyuan3DConfig) -> Result<Self, AiPlatformError> {
        let parsed = validate_base_url(&config.endpoint, config.allow_plaintext)?;
        let host_name = parsed
            .host_str()
            .ok_or_else(|| AiPlatformError::configuration("Hunyuan 3D endpoint missing host"))?;
        let host = match parsed.port() {
            Some(port) => format!("{host_name}:{port}"),
            None => host_name.to_string(),
        };
        let origin = format!("{}://{host}/", parsed.scheme());

        let region = if config.region.trim().is_empty() {
            DEFAULT_HUNYUAN_3D_REGION.to_string()
        } else {
            config.region.trim().to_string()
        };

        let max_in_flight = config.max_in_flight.max(1);
        let total_timeout = config.request_timeout.max(Duration::from_secs(1));
        let connect_timeout = config
            .connect_timeout
            .max(Duration::from_millis(200))
            .min(total_timeout);
        let limits = HttpLimits {
            connect_timeout,
            read_timeout: total_timeout,
            total_timeout,
            max_in_flight: max_in_flight.saturating_mul(2),
            max_request_bytes: config.max_request_bytes.clamp(1024, 64 * 1024 * 1024),
            max_response_bytes: config.max_response_bytes.clamp(1024, 64 * 1024 * 1024),
        };
        let security = if config.allow_plaintext {
            Security::PlaintextAllowed
        } else {
            Security::Https
        };
        let transport = HttpTransport::new(&origin, security, Authentication::None, limits)
            .map_err(|err| {
                AiPlatformError::configuration(format!(
                    "failed initializing Hunyuan 3D transport: {err}"
                ))
            })?;

        Ok(Self {
            transport: Arc::new(transport),
            queue: Arc::new(Semaphore::new(max_in_flight)),
            queue_wait_timeout: config.queue_wait_timeout.max(Duration::from_millis(50)),
            host,
            region,
            credentials: config.credentials,
            allow_plaintext: config.allow_plaintext,
        })
    }

    /// Submits a paid 3D generation job (`SubmitHunyuanTo3DProJob` or `SubmitHunyuanTo3DRapidJob`).
    ///
    /// Transport timeouts/5xx after transmission return `FailureKind::ProviderUncertain` so
    /// callers never duplicate paid 3D job creation.
    pub async fn submit_job(
        &self,
        req: &Hunyuan3DSubmitRequest,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        if cancel.is_cancelled() {
            return Err(AiPlatformError::cancelled(
                "Hunyuan 3D submit cancelled before enqueue",
            ));
        }
        let body_value = req.to_wire_body(self.allow_plaintext)?;
        let _permit = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled(
                    "Hunyuan 3D submit cancelled waiting in concurrency queue",
                ));
            }
            acquired = tokio::time::timeout(
                self.queue_wait_timeout,
                self.queue.clone().acquire_owned(),
            ) => {
                match acquired {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        return Err(AiPlatformError::not_sent("Hunyuan 3D queue closed"));
                    }
                    Err(_) => {
                        return Err(AiPlatformError::not_sent(format!(
                            "Hunyuan 3D concurrency queue wait exceeded {}ms before submit",
                            self.queue_wait_timeout.as_millis()
                        )));
                    }
                }
            }
        };

        let response = self
            .invoke_action(req.edition.submit_action(), &body_value, true, cancel)
            .await?;

        let request_id = response
            .get("RequestId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let job_id = response
            .get("JobId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AiPlatformError::provider_uncertain(
                    "Hunyuan 3D submit response missing JobId; job may have been created",
                )
                .with_request_id(request_id.clone())
            })?
            .to_string();

        Ok(Hunyuan3DSubmitResponse { job_id, request_id })
    }

    /// Queries the status and generated artifacts of a Hunyuan 3D job (idempotent read).
    pub async fn query_job(
        &self,
        edition: Hunyuan3DEdition,
        job_id: &str,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let trimmed = job_id.trim();
        if trimmed.is_empty() {
            return Err(AiPlatformError::invalid_request(
                "Hunyuan 3D job_id must not be empty",
            ));
        }
        let payload = json!({ "JobId": trimmed });
        let response = self
            .invoke_action(edition.query_action(), &payload, false, cancel)
            .await?;

        let request_id = response
            .get("RequestId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let status_raw = response
            .get("Status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let status = Hunyuan3DJobStatus::parse(status_raw);
        let error_code = response
            .get("ErrorCode")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let error_message = response
            .get("ErrorMessage")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let mut result_files = Vec::new();
        if let Some(arr) = response.get("ResultFile3Ds").and_then(Value::as_array) {
            for item in arr {
                let url = item
                    .get("Url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(url) = url {
                    let file_type = item
                        .get("Type")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("GLB")
                        .to_string();
                    let preview_image_url = item
                        .get("PreviewImageUrl")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    result_files.push(Hunyuan3DFile {
                        file_type,
                        url: url.to_string(),
                        preview_image_url,
                    });
                }
            }
        }

        Ok(Hunyuan3DJobResult {
            job_id: trimmed.to_string(),
            status,
            error_code,
            error_message,
            result_files,
            request_id,
        })
    }

    /// Polls `query_job` until the job reaches `Done` or `Fail`, `max_wait` elapses, or `cancel` fires.
    pub async fn wait_for_job(
        &self,
        edition: Hunyuan3DEdition,
        job_id: &str,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let deadline = tokio::time::Instant::now() + opts.max_wait.max(Duration::from_secs(1));
        let poll_interval = opts.poll_interval.max(Duration::from_millis(50));
        let mut consecutive_transient = 0usize;

        loop {
            if cancel.is_cancelled() {
                return Err(AiPlatformError::cancelled(format!(
                    "Hunyuan 3D job {job_id} polling cancelled"
                )));
            }
            match self.query_job(edition, job_id, cancel).await {
                Ok(result) => {
                    consecutive_transient = 0;
                    if result.status.is_terminal() {
                        return Ok(result);
                    }
                }
                Err(err) if err.is_cancelled() || err.is_unauthorized() => {
                    return Err(err);
                }
                Err(err) => {
                    consecutive_transient += 1;
                    if consecutive_transient > MAX_CONSECUTIVE_POLL_ERRORS {
                        return Err(err);
                    }
                    warn!(
                        job_id,
                        attempt = consecutive_transient,
                        error = %err,
                        "transient error polling Hunyuan 3D job status; retrying"
                    );
                }
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(AiPlatformError::provider_uncertain(format!(
                    "Hunyuan 3D job {job_id} did not finish within {}s",
                    opts.max_wait.as_secs()
                )));
            }
            let sleep_for = poll_interval.min(deadline.saturating_duration_since(now));
            tokio::select! {
                _ = cancel.cancelled() => {
                    return Err(AiPlatformError::cancelled(format!(
                        "Hunyuan 3D job {job_id} polling cancelled during sleep"
                    )));
                }
                _ = tokio::time::sleep(sleep_for) => {}
            }
        }
    }

    /// Convenience helper: submits a job and polls until terminal `Done`/`Fail`.
    pub async fn generate_and_wait(
        &self,
        req: &Hunyuan3DSubmitRequest,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let submitted = self.submit_job(req, cancel).await?;
        let result = self
            .wait_for_job(req.edition, &submitted.job_id, opts, cancel)
            .await?;
        if result.status == Hunyuan3DJobStatus::Fail {
            let mut err = AiPlatformError::rejected(format!(
                "Hunyuan 3D job {} failed: {}",
                result.job_id,
                result
                    .error_message
                    .as_deref()
                    .unwrap_or("generation failed")
            ))
            .with_request_id(result.request_id.clone());
            if let Some(code) = &result.error_code {
                err = err.with_provider_code(code.clone());
            }
            return Err(err);
        }
        Ok(result)
    }

    /// Downloads a generated `.glb` mesh or preview image from its temporary signed COS URL
    /// without attaching Tencent TC3 credentials.
    pub async fn download_asset(
        &self,
        asset_url: &str,
        max_bytes: usize,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<DownloadedAsset, AiPlatformError> {
        download_signed_url(asset_url, max_bytes, timeout, self.allow_plaintext, cancel).await
    }

    /// Signs and sends a single Tencent Cloud API v3 action against `POST /`, returning the
    /// unwrapped `"Response"` JSON object.
    pub(crate) async fn invoke_action(
        &self,
        action: &str,
        payload: &Value,
        is_paid_mutation: bool,
        cancel: &CancellationToken,
    ) -> Result<Value, AiPlatformError> {
        let payload_bytes = serde_json::to_vec(payload).map_err(|err| {
            AiPlatformError::invalid_request(format!(
                "failed serializing Hunyuan 3D payload: {err}"
            ))
        })?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AiPlatformError::configuration("system clock precedes UNIX_EPOCH"))?
            .as_secs() as i64;

        let signed = sign_tc3_request(&Tc3SignInput {
            host: &self.host,
            service: HUNYUAN_3D_SERVICE,
            region: &self.region,
            action,
            version: HUNYUAN_3D_API_VERSION,
            timestamp,
            payload: &payload_bytes,
            credentials: &self.credentials,
        })?;

        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_str(&signed.content_type)
                .map_err(|_| AiPlatformError::configuration("invalid TC3 content-type"))?,
        );
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&signed.authorization)
                .map_err(|_| AiPlatformError::configuration("invalid TC3 authorization header"))?,
        );
        headers.insert(
            HeaderName::from_static("x-tc-action"),
            HeaderValue::from_str(&signed.x_tc_action)
                .map_err(|_| AiPlatformError::configuration("invalid X-TC-Action"))?,
        );
        headers.insert(
            HeaderName::from_static("x-tc-version"),
            HeaderValue::from_str(&signed.x_tc_version)
                .map_err(|_| AiPlatformError::configuration("invalid X-TC-Version"))?,
        );
        headers.insert(
            HeaderName::from_static("x-tc-timestamp"),
            HeaderValue::from_str(&signed.x_tc_timestamp)
                .map_err(|_| AiPlatformError::configuration("invalid X-TC-Timestamp"))?,
        );
        headers.insert(
            HeaderName::from_static("x-tc-region"),
            HeaderValue::from_str(&signed.x_tc_region)
                .map_err(|_| AiPlatformError::configuration("invalid X-TC-Region"))?,
        );
        if let Some(tok) = &signed.x_tc_token {
            headers.insert(
                HeaderName::from_static("x-tc-token"),
                HeaderValue::from_str(tok)
                    .map_err(|_| AiPlatformError::configuration("invalid X-TC-Token"))?,
            );
        }

        let response = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled(format!(
                    "Hunyuan 3D {action} cancelled during send"
                )));
            }
            res = self.transport.request(reqwest::Method::POST, "", headers, payload_bytes) => {
                res.map_err(|err| match err.kind {
                    ProtocolKind::Connection | ProtocolKind::Capacity => {
                        AiPlatformError::not_sent(format!(
                            "Hunyuan 3D {action} was not transmitted: {err}"
                        ))
                    }
                    _ if is_paid_mutation => AiPlatformError::provider_uncertain(format!(
                        "Hunyuan 3D {action} outcome uncertain after send: {err}"
                    )),
                    _ => AiPlatformError::provider_uncertain(format!(
                        "Hunyuan 3D {action} transport failed: {err}"
                    )),
                })?
            }
        };

        let status = response.status();
        let bytes = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled(format!(
                    "Hunyuan 3D {action} cancelled during body read"
                )));
            }
            res = response.bytes() => res.map_err(|err| {
                AiPlatformError::provider_uncertain(format!(
                    "Hunyuan 3D {action} response read failed: {err}"
                ))
            })?,
        };

        parse_tc3_response(action, status, &bytes)
    }
}

fn strip_data_uri_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with("data:")
        && let Some((meta, rest)) = trimmed.split_once(',')
        && meta.to_ascii_lowercase().contains(";base64")
    {
        return rest.trim();
    }
    trimmed
}

fn parse_tc3_response(
    action: &str,
    status: StatusCode,
    bytes: &[u8],
) -> Result<Value, AiPlatformError> {
    if !status.is_success() {
        let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(240)]).to_string();
        let err = match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => AiPlatformError::unauthorized(
                format!("Hunyuan 3D {action} HTTP {}: {preview}", status.as_u16()),
            ),
            StatusCode::TOO_MANY_REQUESTS => {
                AiPlatformError::rate_limited(format!("Hunyuan 3D {action} HTTP 429: {preview}"))
            }
            s if s.is_client_error() => AiPlatformError::rejected(format!(
                "Hunyuan 3D {action} HTTP {}: {preview}",
                s.as_u16()
            )),
            s => AiPlatformError::provider_uncertain(format!(
                "Hunyuan 3D {action} HTTP {}: {preview}",
                s.as_u16()
            )),
        };
        return Err(err.with_status_code(status.as_u16()));
    }

    let root: Value = serde_json::from_slice(bytes).map_err(|err| {
        AiPlatformError::provider_uncertain(format!(
            "Hunyuan 3D {action} returned malformed JSON: {err}"
        ))
        .with_status_code(status.as_u16())
    })?;

    let resp_obj = root.get("Response").ok_or_else(|| {
        AiPlatformError::provider_uncertain(format!(
            "Hunyuan 3D {action} JSON missing 'Response' envelope"
        ))
        .with_status_code(status.as_u16())
    })?;

    let request_id = resp_obj
        .get("RequestId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    if let Some(err_obj) = resp_obj.get("Error").filter(|v| !v.is_null()) {
        let code = err_obj
            .get("Code")
            .and_then(Value::as_str)
            .unwrap_or("UnknownError");
        let message = err_obj
            .get("Message")
            .and_then(Value::as_str)
            .unwrap_or("Tencent Cloud API returned an error");
        let mut err = classify_tc3_error_code(action, code, message)
            .with_status_code(status.as_u16())
            .with_provider_code(code.to_string());
        if !request_id.is_empty() {
            err = err.with_request_id(request_id);
        }
        return Err(err);
    }

    Ok(resp_obj.clone())
}

fn classify_tc3_error_code(action: &str, code: &str, message: &str) -> AiPlatformError {
    if code.starts_with("AuthFailure") || code.starts_with("UnauthorizedOperation") {
        AiPlatformError::unauthorized(format!(
            "Hunyuan 3D {action} auth error ({code}): {message}"
        ))
    } else if code.starts_with("RequestLimitExceeded")
        || code.starts_with("LimitExceeded")
        || code.contains("RateLimit")
    {
        AiPlatformError::rate_limited(format!("Hunyuan 3D {action} throttled ({code}): {message}"))
    } else if code.starts_with("InternalError") {
        AiPlatformError::provider_uncertain(format!(
            "Hunyuan 3D {action} internal error ({code}): {message}"
        ))
    } else {
        AiPlatformError::rejected(format!("Hunyuan 3D {action} rejected ({code}): {message}"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header;
    use axum::response::Response;
    use axum::routing::{get, post};
    use tokio::net::TcpListener;

    use super::*;
    use crate::error::FailureKind;

    #[tokio::test]
    async fn hunyuan_3d_pro_and_rapid_submit_poll_download_and_auth_error() {
        let poll_count = Arc::new(AtomicUsize::new(0));
        let poll_count_cl = poll_count.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let glb_url =
            format!("http://{addr}/cos/model.glb?q-sign-algorithm=sha1&q-signature=SECRET");
        let preview_url = format!("http://{addr}/cos/preview.png?q-signature=SECRET");
        let glb_url_h = glb_url.clone();
        let preview_url_h = preview_url.clone();

        let app = Router::new()
            .route(
                "/",
                post(move |headers: HeaderMap, axum::Json(body): axum::Json<Value>| {
                    let poll_count = poll_count_cl.clone();
                    let glb_url = glb_url_h.clone();
                    let preview_url = preview_url_h.clone();
                    async move {
                        let action = headers
                            .get("x-tc-action")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        let version = headers
                            .get("x-tc-version")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        let auth = headers
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        assert_eq!(version, HUNYUAN_3D_API_VERSION);
                        assert!(auth.starts_with("TC3-HMAC-SHA256 Credential="));

                        if auth.contains("AKID_BAD") {
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Body::from(
                                    json!({
                                        "Response": {
                                            "Error": {
                                                "Code": "AuthFailure.SignatureFailure",
                                                "Message": "The provided credentials could not be validated."
                                            },
                                            "RequestId": "req-auth-fail"
                                        }
                                    })
                                    .to_string(),
                                ))
                                .expect("resp");
                        }

                        match action {
                            "SubmitHunyuanTo3DProJob" | "SubmitHunyuanTo3DRapidJob" => {
                                assert_eq!(
                                    body.get("ResultFormat").and_then(Value::as_str),
                                    Some("GLB")
                                );
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Body::from(
                                        json!({
                                            "Response": {
                                                "JobId": format!("job-{action}-1"),
                                                "RequestId": "req-submit-1"
                                            }
                                        })
                                        .to_string(),
                                    ))
                                    .expect("resp")
                            }
                            "QueryHunyuanTo3DProJob" | "QueryHunyuanTo3DRapidJob" => {
                                let n = poll_count.fetch_add(1, Ordering::SeqCst);
                                if n == 0 {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Body::from(
                                            json!({
                                                "Response": {
                                                    "Status": "RUN",
                                                    "RequestId": "req-poll-1"
                                                }
                                            })
                                            .to_string(),
                                        ))
                                        .expect("resp")
                                } else {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Body::from(
                                            json!({
                                                "Response": {
                                                    "Status": "DONE",
                                                    "ResultFile3Ds": [{
                                                        "Type": "GLB",
                                                        "Url": glb_url,
                                                        "PreviewImageUrl": preview_url
                                                    }],
                                                    "RequestId": "req-poll-2"
                                                }
                                            })
                                            .to_string(),
                                        ))
                                        .expect("resp")
                                }
                            }
                            other => panic!("unexpected action {other}"),
                        }
                    }
                }),
            )
            .route(
                "/cos/model.glb",
                get(|headers: HeaderMap| async move {
                    // Must NOT leak Tencent Authorization header to COS download URL!
                    assert!(headers.get(AUTHORIZATION).is_none());
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "model/gltf-binary")
                        .body(Body::from(b"glTF\x02\x00\x00\x00".to_vec()))
                        .expect("glb")
                }),
            )
            .route(
                "/cos/preview.png",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "image/png")
                        .body(Body::from(vec![0x89, 0x50, 0x4E, 0x47]))
                        .expect("png")
                }),
            );

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let creds = TencentTc3Credentials::new("AKID_GOOD", "SECRET_GOOD").expect("creds");
        let mut cfg = TencentHunyuan3DConfig::new(creds);
        cfg.endpoint = format!("http://{addr}");
        cfg.allow_plaintext = true;
        let client = TencentHunyuan3DClient::new(cfg).expect("client");
        let cancel = CancellationToken::new();

        let mut req = Hunyuan3DSubmitRequest::from_prompt(Hunyuan3DEdition::Pro, "a tiny rocket");
        req.result_format = Some(Hunyuan3DResultFormat::Glb);
        req.enable_pbr = Some(true);

        let poll_opts = Hunyuan3DPollOptions {
            poll_interval: Duration::from_millis(50),
            max_wait: Duration::from_secs(5),
        };
        let done = client
            .generate_and_wait(&req, &poll_opts, &cancel)
            .await
            .expect("generate_and_wait");
        assert_eq!(done.status, Hunyuan3DJobStatus::Done);
        assert_eq!(done.result_files.len(), 1);
        assert_eq!(done.result_files[0].file_type, "GLB");

        let glb = client
            .download_asset(
                &done.result_files[0].url,
                10 * 1024 * 1024,
                Duration::from_secs(5),
                &cancel,
            )
            .await
            .expect("download glb");
        assert_eq!(glb.content_type.as_deref(), Some("model/gltf-binary"));
        assert_eq!(&glb.bytes[..4], b"glTF");

        // Rapid edition also works
        let mut rapid_req =
            Hunyuan3DSubmitRequest::from_prompt(Hunyuan3DEdition::Rapid, "a rapid cat");
        rapid_req.result_format = Some(Hunyuan3DResultFormat::Glb);
        let rapid_done = client
            .generate_and_wait(&rapid_req, &poll_opts, &cancel)
            .await
            .expect("rapid");
        assert_eq!(rapid_done.job_id, "job-SubmitHunyuanTo3DRapidJob-1");

        // Auth failure classification
        let bad_creds = TencentTc3Credentials::new("AKID_BAD", "SECRET_BAD").expect("bad creds");
        let mut bad_cfg = TencentHunyuan3DConfig::new(bad_creds);
        bad_cfg.endpoint = format!("http://{addr}");
        bad_cfg.allow_plaintext = true;
        let bad_client = TencentHunyuan3DClient::new(bad_cfg).expect("bad client");
        let err = bad_client
            .submit_job(&req, &cancel)
            .await
            .expect_err("auth failure");
        assert_eq!(err.kind(), FailureKind::Unauthorized);
        assert_eq!(err.provider_code(), Some("AuthFailure.SignatureFailure"));
    }
}
