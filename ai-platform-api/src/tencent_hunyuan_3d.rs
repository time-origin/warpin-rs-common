pub mod tc3;
pub mod types;

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use warpin_errors::protocol::Kind as ProtocolKind;
use warpin_http::transport::{Authentication, HttpLimits, HttpTransport, Security};

use crate::auth::{SecretString, TencentTc3Credentials};
use crate::error::AiPlatformError;
use crate::tencent_hunyuan_3d::tc3::{Tc3SignInput, sign_tc3_request};
pub use crate::tencent_hunyuan_3d::types::{
    AutoRiggingRequest, Convert3DFormatRequest, Convert3DFormatResponse, FaceLevel,
    Hunyuan3DEdition, Hunyuan3DFile, Hunyuan3DGenerateType, Hunyuan3DJobKind, Hunyuan3DJobResult,
    Hunyuan3DJobStatus, Hunyuan3DResultFormat, Hunyuan3DSubmitRequest, Hunyuan3DSubmitResponse,
    ImageInput, InputFile3D, MotionGenerationRequest, MultiViewImage, PartGenerationRequest,
    PolygonType, ProfileTo3DRequest, ReduceFaceRequest, TextureTo3DRequest, UvUnwrapRequest,
};
use crate::transport::{DownloadedAsset, download_signed_url, validate_base_url};

pub const DEFAULT_HUNYUAN_3D_ENDPOINT: &str = "https://ai3d.tencentcloudapi.com";
pub const DEFAULT_HUNYUAN_3D_OPENAI_ENDPOINT: &str = "https://api.ai3d.cloud.tencent.com";
pub const DEFAULT_HUNYUAN_3D_REGION: &str = "ap-guangzhou";
pub const HUNYUAN_3D_SERVICE: &str = "ai3d";
pub const HUNYUAN_3D_API_VERSION: &str = "2025-05-13";
pub const CONVERT_3D_FORMAT_ACTION: &str = "Convert3DFormat";
pub const HUNYUAN_3D_OPENAI_SUBMIT_PATH: &str = "v1/ai3d/submit";
pub const HUNYUAN_3D_OPENAI_QUERY_PATH: &str = "v1/ai3d/query";

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_QUEUE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_IN_FLIGHT: usize = 4;
const DEFAULT_MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONSECUTIVE_POLL_ERRORS: usize = 3;

/// Polling behavior for `wait_for_job_*` and `*_and_wait` methods.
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

/// Authentication and wire mode for [`TencentHunyuan3DClient`].
#[derive(Clone)]
pub enum TencentHunyuan3DAuth {
    /// Full Tencent Cloud API 3.0 (`TC3-HMAC-SHA256`) supporting all 19 official `ai3d/2025-05-13` actions.
    Tc3(TencentTc3Credentials),
    /// Official Tencent Hunyuan 3D OpenAI-compatible API Key mode (`Authorization: sk-...` on
    /// `https://api.ai3d.cloud.tencent.com/v1/ai3d/{submit,query}`), supporting Pro generation only.
    ApiKey(SecretString),
}

impl fmt::Debug for TencentHunyuan3DAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tc3(creds) => f.debug_tuple("Tc3").field(creds).finish(),
            Self::ApiKey(key) => f.debug_tuple("ApiKey").field(key).finish(),
        }
    }
}

/// Configuration for [`TencentHunyuan3DClient`].
#[derive(Clone)]
pub struct TencentHunyuan3DConfig {
    pub endpoint: String,
    pub region: String,
    pub auth: TencentHunyuan3DAuth,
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
            .field("auth", &self.auth)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_in_flight", &self.max_in_flight)
            .field("allow_plaintext", &self.allow_plaintext)
            .finish()
    }
}

impl TencentHunyuan3DConfig {
    /// Creates a full-capability TC3-HMAC-SHA256 configuration targeting `https://ai3d.tencentcloudapi.com`.
    pub fn new(credentials: TencentTc3Credentials) -> Self {
        Self {
            endpoint: DEFAULT_HUNYUAN_3D_ENDPOINT.to_string(),
            region: DEFAULT_HUNYUAN_3D_REGION.to_string(),
            auth: TencentHunyuan3DAuth::Tc3(credentials),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            queue_wait_timeout: DEFAULT_QUEUE_WAIT_TIMEOUT,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            allow_plaintext: false,
        }
    }

    /// Creates an OpenAI-compatible API Key (`sk-...`) configuration targeting
    /// `https://api.ai3d.cloud.tencent.com` (Pro generation submit/query only).
    pub fn with_api_key(api_key: impl Into<SecretString>) -> Self {
        Self {
            endpoint: DEFAULT_HUNYUAN_3D_OPENAI_ENDPOINT.to_string(),
            region: DEFAULT_HUNYUAN_3D_REGION.to_string(),
            auth: TencentHunyuan3DAuth::ApiKey(api_key.into()),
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

/// Stateless Tencent Cloud Hunyuan 3D (`ai3d` v`2025-05-13`) client implementing all 19 official
/// actions across 10 capabilities (via pure-Rust `TC3-HMAC-SHA256` signing) as well as the
/// official OpenAI-compatible API key Pro submit/query endpoints, with billing-safe
/// `ProviderUncertain` semantics.
#[derive(Clone)]
pub struct TencentHunyuan3DClient {
    transport: Arc<HttpTransport>,
    queue: Arc<Semaphore>,
    queue_wait_timeout: Duration,
    host: String,
    region: String,
    auth: TencentHunyuan3DAuth,
    allow_plaintext: bool,
}

impl fmt::Debug for TencentHunyuan3DClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TencentHunyuan3DClient")
            .field("host", &self.host)
            .field("region", &self.region)
            .field("auth", &self.auth)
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

        if let TencentHunyuan3DAuth::ApiKey(ref key) = config.auth
            && (key.is_empty() || key.expose_secret().chars().any(char::is_control))
        {
            return Err(AiPlatformError::configuration(
                "Hunyuan 3D OpenAI-compatible api_key must be non-empty without control characters",
            ));
        }

        Ok(Self {
            transport: Arc::new(transport),
            queue: Arc::new(Semaphore::new(max_in_flight)),
            queue_wait_timeout: config.queue_wait_timeout.max(Duration::from_millis(50)),
            host,
            region,
            auth: config.auth,
            allow_plaintext: config.allow_plaintext,
        })
    }

    // -----------------------------------------------------------------------
    // 1 & 2. Pro / Rapid 3D mesh generation
    // -----------------------------------------------------------------------

    pub async fn submit_job(
        &self,
        req: &Hunyuan3DSubmitRequest,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        let body = req.to_wire_body(self.allow_plaintext)?;
        self.submit_async_job(req.edition.into(), &body, cancel)
            .await
    }

    pub async fn generate_and_wait(
        &self,
        req: &Hunyuan3DSubmitRequest,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let submitted = self.submit_job(req, cancel).await?;
        self.wait_and_check_terminal(req.edition.into(), &submitted.job_id, opts, cancel)
            .await
    }

    // -----------------------------------------------------------------------
    // 3. Synchronous 3D format conversion (STL / USDZ / FBX / MP4 / GIF)
    // -----------------------------------------------------------------------

    pub async fn convert_3d_format(
        &self,
        req: &Convert3DFormatRequest,
        cancel: &CancellationToken,
    ) -> Result<Convert3DFormatResponse, AiPlatformError> {
        if cancel.is_cancelled() {
            return Err(AiPlatformError::cancelled(
                "Hunyuan 3D Convert3DFormat cancelled before enqueue",
            ));
        }
        let body = req.to_wire_body(self.allow_plaintext)?;
        let _permit = self
            .acquire_queue_permit(CONVERT_3D_FORMAT_ACTION, cancel)
            .await?;
        let response = self
            .invoke_action(CONVERT_3D_FORMAT_ACTION, &body, true, cancel)
            .await?;
        let request_id = response
            .get("RequestId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let result_file_3d = response
            .get("ResultFile3D")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AiPlatformError::provider_uncertain(
                    "Convert3DFormat response missing ResultFile3D URL",
                )
                .with_request_id(request_id.clone())
            })?
            .to_string();
        Ok(Convert3DFormatResponse {
            result_file_3d,
            request_id,
        })
    }

    // -----------------------------------------------------------------------
    // 4. Smart polygon reduction / retopology (SubmitReduceFaceJob)
    // -----------------------------------------------------------------------

    pub async fn submit_reduce_face_job(
        &self,
        req: &ReduceFaceRequest,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        let body = req.to_wire_body(self.allow_plaintext)?;
        self.submit_async_job(Hunyuan3DJobKind::ReduceFace, &body, cancel)
            .await
    }

    pub async fn reduce_face_and_wait(
        &self,
        req: &ReduceFaceRequest,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let submitted = self.submit_reduce_face_job(req, cancel).await?;
        self.wait_and_check_terminal(
            Hunyuan3DJobKind::ReduceFace,
            &submitted.job_id,
            opts,
            cancel,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // 5. Automated UV unfolding (SubmitHunyuanTo3DUVJob)
    // -----------------------------------------------------------------------

    pub async fn submit_uv_unwrap_job(
        &self,
        req: &UvUnwrapRequest,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        let body = req.to_wire_body(self.allow_plaintext)?;
        self.submit_async_job(Hunyuan3DJobKind::UvUnwrap, &body, cancel)
            .await
    }

    pub async fn unwrap_uv_and_wait(
        &self,
        req: &UvUnwrapRequest,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let submitted = self.submit_uv_unwrap_job(req, cancel).await?;
        self.wait_and_check_terminal(Hunyuan3DJobKind::UvUnwrap, &submitted.job_id, opts, cancel)
            .await
    }

    // -----------------------------------------------------------------------
    // 6. Texture / PBR material generation (SubmitTextureTo3DJob)
    // -----------------------------------------------------------------------

    pub async fn submit_texture_job(
        &self,
        req: &TextureTo3DRequest,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        let body = req.to_wire_body(self.allow_plaintext)?;
        self.submit_async_job(Hunyuan3DJobKind::Texture, &body, cancel)
            .await
    }

    pub async fn texture_and_wait(
        &self,
        req: &TextureTo3DRequest,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let submitted = self.submit_texture_job(req, cancel).await?;
        self.wait_and_check_terminal(Hunyuan3DJobKind::Texture, &submitted.job_id, opts, cancel)
            .await
    }

    // -----------------------------------------------------------------------
    // 7. 3D part / component generation (SubmitHunyuan3DPartJob)
    // -----------------------------------------------------------------------

    pub async fn submit_part_job(
        &self,
        req: &PartGenerationRequest,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        let body = req.to_wire_body(self.allow_plaintext)?;
        self.submit_async_job(Hunyuan3DJobKind::Part, &body, cancel)
            .await
    }

    pub async fn generate_part_and_wait(
        &self,
        req: &PartGenerationRequest,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let submitted = self.submit_part_job(req, cancel).await?;
        self.wait_and_check_terminal(Hunyuan3DJobKind::Part, &submitted.job_id, opts, cancel)
            .await
    }

    // -----------------------------------------------------------------------
    // 8. Portrait-to-3D character generation (SubmitProfileTo3DJob)
    // -----------------------------------------------------------------------

    pub async fn submit_profile_job(
        &self,
        req: &ProfileTo3DRequest,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        let body = req.to_wire_body(self.allow_plaintext)?;
        self.submit_async_job(Hunyuan3DJobKind::Profile, &body, cancel)
            .await
    }

    pub async fn profile_to_3d_and_wait(
        &self,
        req: &ProfileTo3DRequest,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let submitted = self.submit_profile_job(req, cancel).await?;
        self.wait_and_check_terminal(Hunyuan3DJobKind::Profile, &submitted.job_id, opts, cancel)
            .await
    }

    // -----------------------------------------------------------------------
    // 9. Automatic rigging & skinning (SubmitAutoRiggingJob)
    // -----------------------------------------------------------------------

    pub async fn submit_auto_rigging_job(
        &self,
        req: &AutoRiggingRequest,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        let body = req.to_wire_body(self.allow_plaintext)?;
        self.submit_async_job(Hunyuan3DJobKind::AutoRigging, &body, cancel)
            .await
    }

    pub async fn auto_rig_and_wait(
        &self,
        req: &AutoRiggingRequest,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let submitted = self.submit_auto_rigging_job(req, cancel).await?;
        self.wait_and_check_terminal(
            Hunyuan3DJobKind::AutoRigging,
            &submitted.job_id,
            opts,
            cancel,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // 10. Text-to-3D motion generation (SubmitHunyuanTo3DMotionJob)
    // -----------------------------------------------------------------------

    pub async fn submit_motion_job(
        &self,
        req: &MotionGenerationRequest,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        let body = req.to_wire_body(self.allow_plaintext)?;
        self.submit_async_job(Hunyuan3DJobKind::Motion, &body, cancel)
            .await
    }

    pub async fn generate_motion_and_wait(
        &self,
        req: &MotionGenerationRequest,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let submitted = self.submit_motion_job(req, cancel).await?;
        self.wait_and_check_terminal(Hunyuan3DJobKind::Motion, &submitted.job_id, opts, cancel)
            .await
    }

    // -----------------------------------------------------------------------
    // Unified Query / Poll / Download
    // -----------------------------------------------------------------------

    /// Queries a Pro or Rapid job by edition (backward-compatible helper).
    pub async fn query_job(
        &self,
        edition: Hunyuan3DEdition,
        job_id: &str,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        self.query_job_by_kind(edition.into(), job_id, cancel).await
    }

    /// Queries any of the 9 asynchronous Hunyuan 3D job kinds (idempotent read).
    pub async fn query_job_by_kind(
        &self,
        kind: Hunyuan3DJobKind,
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
            .invoke_action(kind.query_action(), &payload, false, cancel)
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

        let result_credit_details = response
            .get("ResultCreditDetails")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let result_credit_consumed = response.get("ResultCreditConsumed").and_then(Value::as_f64);
        let part_segmentation_info = response
            .get("PartSegmentationInfo")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let part_segmentation_info_url = response
            .get("PartSegmentationInfoUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        Ok(Hunyuan3DJobResult {
            job_id: trimmed.to_string(),
            job_kind: kind,
            status,
            error_code,
            error_message,
            result_files,
            result_credit_details,
            result_credit_consumed,
            part_segmentation_info,
            part_segmentation_info_url,
            request_id,
        })
    }

    /// Polls a Pro or Rapid job until terminal state.
    pub async fn wait_for_job(
        &self,
        edition: Hunyuan3DEdition,
        job_id: &str,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        self.wait_for_job_by_kind(edition.into(), job_id, opts, cancel)
            .await
    }

    /// Polls any asynchronous Hunyuan 3D job until `Done`, `Fail`, deadline, or cancellation.
    pub async fn wait_for_job_by_kind(
        &self,
        kind: Hunyuan3DJobKind,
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
                    "Hunyuan 3D {} job {job_id} polling cancelled",
                    kind.as_str()
                )));
            }
            match self.query_job_by_kind(kind, job_id, cancel).await {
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
                        job_kind = kind.as_str(),
                        attempt = consecutive_transient,
                        error = %err,
                        "transient error polling Hunyuan 3D job status; retrying"
                    );
                }
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(AiPlatformError::provider_uncertain(format!(
                    "Hunyuan 3D {} job {job_id} did not finish within {}s",
                    kind.as_str(),
                    opts.max_wait.as_secs()
                )));
            }
            let sleep_for = poll_interval.min(deadline.saturating_duration_since(now));
            tokio::select! {
                _ = cancel.cancelled() => {
                    return Err(AiPlatformError::cancelled(format!(
                        "Hunyuan 3D {} job {job_id} polling cancelled during sleep",
                        kind.as_str()
                    )));
                }
                _ = tokio::time::sleep(sleep_for) => {}
            }
        }
    }

    /// Downloads a generated mesh (`.glb`/`.obj`/`.fbx`/`.stl`/`.usdz`), video (`.mp4`/`.gif`),
    /// or preview image from its temporary signed COS URL without attaching Tencent TC3 credentials.
    pub async fn download_asset(
        &self,
        asset_url: &str,
        max_bytes: usize,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<DownloadedAsset, AiPlatformError> {
        download_signed_url(asset_url, max_bytes, timeout, self.allow_plaintext, cancel).await
    }

    // -----------------------------------------------------------------------
    // Internal transport helpers
    // -----------------------------------------------------------------------

    async fn acquire_queue_permit(
        &self,
        action: &str,
        cancel: &CancellationToken,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, AiPlatformError> {
        tokio::select! {
            _ = cancel.cancelled() => {
                Err(AiPlatformError::cancelled(format!(
                    "Hunyuan 3D {action} cancelled waiting in concurrency queue"
                )))
            }
            acquired = tokio::time::timeout(
                self.queue_wait_timeout,
                self.queue.clone().acquire_owned(),
            ) => {
                match acquired {
                    Ok(Ok(permit)) => Ok(permit),
                    Ok(Err(_)) => Err(AiPlatformError::not_sent("Hunyuan 3D queue closed")),
                    Err(_) => Err(AiPlatformError::not_sent(format!(
                        "Hunyuan 3D {action} queue wait exceeded {}ms before submit",
                        self.queue_wait_timeout.as_millis()
                    ))),
                }
            }
        }
    }

    async fn submit_async_job(
        &self,
        kind: Hunyuan3DJobKind,
        body_value: &Value,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DSubmitResponse, AiPlatformError> {
        let action = kind.submit_action();
        if cancel.is_cancelled() {
            return Err(AiPlatformError::cancelled(format!(
                "Hunyuan 3D {action} cancelled before enqueue"
            )));
        }
        let _permit = self.acquire_queue_permit(action, cancel).await?;
        let response = self.invoke_action(action, body_value, true, cancel).await?;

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
                AiPlatformError::provider_uncertain(format!(
                    "Hunyuan 3D {action} response missing JobId; job may have been created"
                ))
                .with_request_id(request_id.clone())
            })?
            .to_string();

        Ok(Hunyuan3DSubmitResponse { job_id, request_id })
    }

    async fn wait_and_check_terminal(
        &self,
        kind: Hunyuan3DJobKind,
        job_id: &str,
        opts: &Hunyuan3DPollOptions,
        cancel: &CancellationToken,
    ) -> Result<Hunyuan3DJobResult, AiPlatformError> {
        let result = self
            .wait_for_job_by_kind(kind, job_id, opts, cancel)
            .await?;
        if result.status == Hunyuan3DJobStatus::Fail {
            let mut err = AiPlatformError::rejected(format!(
                "Hunyuan 3D {} job {} failed: {}",
                kind.as_str(),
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

        let (request_path, headers) = match &self.auth {
            TencentHunyuan3DAuth::Tc3(credentials) => {
                let timestamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| {
                        AiPlatformError::configuration("system clock precedes UNIX_EPOCH")
                    })?
                    .as_secs() as i64;

                let signed = sign_tc3_request(&Tc3SignInput {
                    host: &self.host,
                    service: HUNYUAN_3D_SERVICE,
                    region: &self.region,
                    action,
                    version: HUNYUAN_3D_API_VERSION,
                    timestamp,
                    payload: &payload_bytes,
                    credentials,
                })?;

                let mut headers = HeaderMap::new();
                headers.insert(
                    CONTENT_TYPE,
                    HeaderValue::from_str(&signed.content_type)
                        .map_err(|_| AiPlatformError::configuration("invalid TC3 content-type"))?,
                );
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&signed.authorization).map_err(|_| {
                        AiPlatformError::configuration("invalid TC3 authorization header")
                    })?,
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
                ("", headers)
            }
            TencentHunyuan3DAuth::ApiKey(api_key) => {
                let path = match action {
                    "SubmitHunyuanTo3DProJob" => HUNYUAN_3D_OPENAI_SUBMIT_PATH,
                    "QueryHunyuanTo3DProJob" => HUNYUAN_3D_OPENAI_QUERY_PATH,
                    other => {
                        return Err(AiPlatformError::invalid_request(format!(
                            "Hunyuan 3D action '{other}' requires Tencent Cloud API 3.0 TC3 credentials (SecretId + SecretKey); OpenAI-compatible API key mode ({DEFAULT_HUNYUAN_3D_OPENAI_ENDPOINT}) only supports SubmitHunyuanTo3DProJob and QueryHunyuanTo3DProJob"
                        )));
                    }
                };
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(api_key.expose_secret().trim()).map_err(|_| {
                        AiPlatformError::configuration("invalid Hunyuan 3D API key header")
                    })?,
                );
                (path, headers)
            }
        };

        let response = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled(format!(
                    "Hunyuan 3D {action} cancelled during send"
                )));
            }
            res = self.transport.request(reqwest::Method::POST, request_path, headers, payload_bytes) => {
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

fn parse_tc3_response(
    action: &str,
    status: StatusCode,
    bytes: &[u8],
) -> Result<Value, AiPlatformError> {
    if !status.is_success() {
        let parsed_err = serde_json::from_slice::<Value>(bytes).ok();
        let openai_code = parsed_err
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let preview = parsed_err
            .as_ref()
            .and_then(|v| v.pointer("/error/message"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| String::from_utf8_lossy(&bytes[..bytes.len().min(240)]).to_string());
        let mut err = match status {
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
        }
        .with_status_code(status.as_u16());
        if let Some(code) = openai_code {
            err = err.with_provider_code(code);
        }
        return Err(err);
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
    use std::sync::Mutex;

    use axum::Router;
    use axum::body::Body;
    use axum::http::header;
    use axum::response::Response;
    use axum::routing::{get, post};
    use tokio::net::TcpListener;

    use super::*;
    use crate::error::FailureKind;

    #[test]
    fn enforces_official_pro_and_rapid_parameter_rules() {
        // Pro omits ResultFormat for default GLB/OBJ, only emits STL/USDZ/FBX
        let mut pro_default =
            Hunyuan3DSubmitRequest::from_prompt(Hunyuan3DEdition::Pro, "cute dragon");
        pro_default.result_format = Some(Hunyuan3DResultFormat::Glb);
        let wire = pro_default.to_wire_body(false).expect("pro wire");
        assert!(wire.get("ResultFormat").is_none());

        pro_default.result_format = Some(Hunyuan3DResultFormat::Stl);
        let wire_stl = pro_default.to_wire_body(false).expect("pro stl wire");
        assert_eq!(
            wire_stl.get("ResultFormat").and_then(Value::as_str),
            Some("STL")
        );

        // Pro rejects prompt + image unless generate_type == Sketch
        let mut pro_both = Hunyuan3DSubmitRequest::from_prompt(Hunyuan3DEdition::Pro, "dragon");
        pro_both.image_url = Some("https://example.com/a.png".to_string());
        assert_eq!(
            pro_both
                .to_wire_body(false)
                .expect_err("must reject")
                .kind(),
            FailureKind::InvalidRequest
        );
        pro_both.generate_type = Some("Sketch".to_string());
        assert!(pro_both.to_wire_body(false).is_ok());

        // Pro model 3.1 rejects LowPoly
        let mut pro_31 = Hunyuan3DSubmitRequest::from_prompt(Hunyuan3DEdition::Pro, "dragon");
        pro_31.model = Some("3.1".to_string());
        pro_31.generate_type = Some("LowPoly".to_string());
        assert_eq!(
            pro_31.to_wire_body(false).expect_err("3.1 lowpoly").kind(),
            FailureKind::InvalidRequest
        );

        // Rapid emits GLB/MP4 directly and rejects EnableGeometry + OBJ
        let mut rapid = Hunyuan3DSubmitRequest::from_prompt(Hunyuan3DEdition::Rapid, "fox");
        rapid.result_format = Some(Hunyuan3DResultFormat::Mp4);
        assert_eq!(
            rapid
                .to_wire_body(false)
                .expect("rapid mp4")
                .get("ResultFormat")
                .and_then(Value::as_str),
            Some("MP4")
        );
        rapid.enable_geometry = Some(true);
        rapid.result_format = Some(Hunyuan3DResultFormat::Obj);
        assert_eq!(
            rapid.to_wire_body(false).expect_err("geom+obj").kind(),
            FailureKind::InvalidRequest
        );
    }

    #[tokio::test]
    async fn exercises_all_19_official_hunyuan_3d_actions_end_to_end() {
        let seen_actions = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_cl = seen_actions.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let glb_url = format!("http://{addr}/cos/model.glb?q-signature=SECRET");
        let preview_url = format!("http://{addr}/cos/preview.png?q-signature=SECRET");
        let stl_url = format!("http://{addr}/cos/model.stl?q-signature=SECRET");
        let glb_h = glb_url.clone();
        let preview_h = preview_url.clone();
        let stl_h = stl_url.clone();

        let app = Router::new()
            .route(
                "/",
                post(move |headers: HeaderMap, axum::Json(_body): axum::Json<Value>| {
                    let seen = seen_cl.clone();
                    let glb_url = glb_h.clone();
                    let preview_url = preview_h.clone();
                    let stl_url = stl_h.clone();
                    async move {
                        let action = headers
                            .get("x-tc-action")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let auth = headers
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        assert_eq!(
                            headers.get("x-tc-version").and_then(|v| v.to_str().ok()),
                            Some(HUNYUAN_3D_API_VERSION)
                        );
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
                                                "Message": "invalid credentials"
                                            },
                                            "RequestId": "req-auth-fail"
                                        }
                                    })
                                    .to_string(),
                                ))
                                .expect("resp");
                        }

                        seen.lock().expect("lock").push(action.clone());

                        let resp_payload = if action == CONVERT_3D_FORMAT_ACTION {
                            json!({
                                "Response": {
                                    "ResultFile3D": stl_url,
                                    "RequestId": "req-convert-1"
                                }
                            })
                        } else if action.starts_with("Submit") {
                            json!({
                                "Response": {
                                    "JobId": format!("job-{action}"),
                                    "RequestId": format!("req-{action}")
                                }
                            })
                        } else {
                            json!({
                                "Response": {
                                    "Status": "DONE",
                                    "ResultFile3Ds": [{
                                        "Type": "GLB",
                                        "Url": glb_url,
                                        "PreviewImageUrl": preview_url
                                    }],
                                    "ResultCreditConsumed": 25.0,
                                    "PartSegmentationInfoUrl": format!("http://{addr}/cos/seg.json"),
                                    "RequestId": format!("req-{action}")
                                }
                            })
                        };

                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(resp_payload.to_string()))
                            .expect("resp")
                    }
                }),
            )
            .route(
                "/cos/model.glb",
                get(|headers: HeaderMap| async move {
                    assert!(headers.get(AUTHORIZATION).is_none());
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "model/gltf-binary")
                        .body(Body::from(b"glTF\x02\x00\x00\x00".to_vec()))
                        .expect("glb")
                }),
            );

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let creds = TencentTc3Credentials::new("AKID_ALL19", "SECRET_ALL19").expect("creds");
        let mut cfg = TencentHunyuan3DConfig::new(creds);
        cfg.endpoint = format!("http://{addr}");
        cfg.allow_plaintext = true;
        let client = TencentHunyuan3DClient::new(cfg).expect("client");
        let cancel = CancellationToken::new();
        let poll = Hunyuan3DPollOptions {
            poll_interval: Duration::from_millis(20),
            max_wait: Duration::from_secs(5),
        };

        // 1. Pro
        let pro_res = client
            .generate_and_wait(
                &Hunyuan3DSubmitRequest::from_prompt(Hunyuan3DEdition::Pro, "cute robot"),
                &poll,
                &cancel,
            )
            .await
            .expect("pro");
        assert_eq!(pro_res.result_credit_consumed, Some(25.0));

        // 2. Rapid
        let _ = client
            .generate_and_wait(
                &Hunyuan3DSubmitRequest::from_prompt(Hunyuan3DEdition::Rapid, "cute cat"),
                &poll,
                &cancel,
            )
            .await
            .expect("rapid");

        // 3. Convert3DFormat (sync)
        let conv = client
            .convert_3d_format(
                &Convert3DFormatRequest::new(&glb_url, Hunyuan3DResultFormat::Stl),
                &cancel,
            )
            .await
            .expect("convert");
        assert_eq!(conv.result_file_3d, stl_url);

        // 4. ReduceFace
        let mut rf = ReduceFaceRequest::new(InputFile3D::new("GLB", &glb_url));
        rf.polygon_type = Some(PolygonType::Quadrilateral);
        rf.face_level = Some(FaceLevel::Low);
        let _ = client
            .reduce_face_and_wait(&rf, &poll, &cancel)
            .await
            .expect("reduce_face");

        // 5. UV Unwrap
        let _ = client
            .unwrap_uv_and_wait(
                &UvUnwrapRequest::new(InputFile3D::new("GLB", &glb_url)),
                &poll,
                &cancel,
            )
            .await
            .expect("uv");

        // 6. Texture
        let mut tex = TextureTo3DRequest::new(InputFile3D::new("GLB", &glb_url));
        tex.prompt = Some("metallic gold finish".to_string());
        tex.enable_pbr = Some(true);
        tex.enable_keep_uv = Some(true);
        tex.texture_size = Some(2048);
        let _ = client
            .texture_and_wait(&tex, &poll, &cancel)
            .await
            .expect("texture");

        // 7. Part (FBX)
        let fbx_url = format!("http://{addr}/cos/model.fbx");
        let part_res = client
            .generate_part_and_wait(&PartGenerationRequest::new(&fbx_url), &poll, &cancel)
            .await
            .expect("part");
        assert!(part_res.part_segmentation_info_url.is_some());

        // 8. Profile
        let _ = client
            .profile_to_3d_and_wait(
                &ProfileTo3DRequest::new(ImageInput::from_url(&preview_url), "skateboard"),
                &poll,
                &cancel,
            )
            .await
            .expect("profile");

        // 9. AutoRigging
        let mut rig = AutoRiggingRequest::new(InputFile3D::new("GLB", &glb_url));
        rig.motion_type = Some(23);
        let _ = client
            .auto_rig_and_wait(&rig, &poll, &cancel)
            .await
            .expect("rig");

        // 10. Motion
        let mut motion = MotionGenerationRequest::new("jump forward happily");
        motion.duration = Some(5);
        motion.enable_mesh = Some(true);
        let _ = client
            .generate_motion_and_wait(&motion, &poll, &cancel)
            .await
            .expect("motion");

        // Verify ALL 19 official Tencent Cloud ai3d actions were invoked!
        {
            let recorded = seen_actions.lock().expect("lock");
            assert_eq!(
                recorded.len(),
                19,
                "expected all 19 actions, got: {recorded:?}"
            );
        }

        // Download asset without TC3 auth header leakage
        let asset = client
            .download_asset(&glb_url, 1024 * 1024, Duration::from_secs(5), &cancel)
            .await
            .expect("download");
        assert_eq!(&asset.bytes[..4], b"glTF");
    }

    #[tokio::test]
    async fn openai_compatible_api_key_mode_submits_queries_and_guards_non_pro_actions() {
        let app = Router::new()
            .route(
                "/v1/ai3d/submit",
                post(|headers: axum::http::HeaderMap, body: axum::body::Bytes| async move {
                    let auth = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    if auth != "sk-ai3d-valid" {
                        return Response::builder()
                            .status(401)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                r#"{"error":{"code":"invalid_api_key","message":"Incorrect API key"}}"#,
                            ))
                            .expect("resp");
                    }
                    let req: Value = serde_json::from_slice(&body).expect("json");
                    assert_eq!(req["Prompt"], "cute duck");
                    Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"Response":{"JobId":"job-openai-1","RequestId":"req-oa-1"}}"#,
                        ))
                        .expect("resp")
                }),
            )
            .route(
                "/v1/ai3d/query",
                post(|headers: axum::http::HeaderMap, body: axum::body::Bytes| async move {
                    let auth = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    if auth != "sk-ai3d-valid" {
                        return Response::builder()
                            .status(401)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                r#"{"error":{"code":"invalid_api_key","message":"Incorrect API key"}}"#,
                            ))
                            .expect("resp");
                    }
                    let req: Value = serde_json::from_slice(&body).expect("json");
                    if req["JobId"] == "probe-connectivity-check" {
                        return Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                r#"{"Response":{"RequestId":"req-oa-p","Error":{"Code":"FailedOperation.JobNotFound","Message":"not found"}}}"#,
                            ))
                            .expect("resp");
                    }
                    Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            r#"{"Response":{"Status":"DONE","ResultFile3Ds":[{"Type":"GLB","Url":"https://example.com/a.glb"}],"RequestId":"req-oa-2"}}"#,
                        ))
                        .expect("resp")
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cancel = CancellationToken::new();
        let mut cfg = TencentHunyuan3DConfig::with_api_key("sk-ai3d-valid");
        cfg.endpoint = format!("http://{addr}");
        cfg.allow_plaintext = true;
        let client = TencentHunyuan3DClient::new(cfg).expect("client");

        // 1. Pro submit & poll works via /v1/ai3d/submit + /v1/ai3d/query
        let req = Hunyuan3DSubmitRequest::from_prompt(Hunyuan3DEdition::Pro, "cute duck");
        let res = client
            .generate_and_wait(
                &req,
                &Hunyuan3DPollOptions {
                    poll_interval: Duration::from_millis(20),
                    max_wait: Duration::from_secs(5),
                },
                &cancel,
            )
            .await
            .expect("pro generate via api key");
        assert_eq!(res.job_id, "job-openai-1");
        assert_eq!(res.result_files.len(), 1);

        // 2. Non-Pro actions fail fast locally with InvalidRequest explaining TC3 requirement
        let uv_err = client
            .submit_uv_unwrap_job(
                &UvUnwrapRequest::new(InputFile3D::new("GLB", "https://example.com/a.glb")),
                &cancel,
            )
            .await
            .expect_err("uv must require TC3");
        assert_eq!(uv_err.kind(), FailureKind::InvalidRequest);
        assert!(uv_err.message().contains("TC3"));

        // 3. Invalid sk- key maps cleanly to Unauthorized with provider_code=invalid_api_key
        let mut bad_cfg = TencentHunyuan3DConfig::with_api_key("sk-ai3d-wrong");
        bad_cfg.endpoint = format!("http://{addr}");
        bad_cfg.allow_plaintext = true;
        let bad_client = TencentHunyuan3DClient::new(bad_cfg).expect("bad client");
        let auth_err = bad_client
            .query_job(Hunyuan3DEdition::Pro, "job-openai-1", &cancel)
            .await
            .expect_err("401");
        assert_eq!(auth_err.kind(), FailureKind::Unauthorized);
        assert_eq!(auth_err.provider_code(), Some("invalid_api_key"));
    }
}
