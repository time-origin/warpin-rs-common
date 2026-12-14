use std::time::{Duration, Instant};

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::auth::ProviderAuth;
use crate::error::AiPlatformError;
use crate::transport::{
    TlsOptions, build_reqwest_client, sanitize_reqwest_error, validate_base_url,
};

/// Platform family used to select the zero-billing connectivity probe strategy.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenAiCompatible,
    BailianImage,
    TencentHunyuan3D,
}

impl ProviderKind {
    /// Resolves a control-plane `api_format` string into a [`ProviderKind`].
    pub fn from_api_format(api_format: &str) -> Self {
        let normalized = api_format.trim().to_ascii_lowercase();
        if matches!(
            normalized.as_str(),
            "bailian_image"
                | "dashscope_image"
                | "dashscope_image_sync"
                | "dashscope"
                | "bailian"
                | "wanx"
        ) || normalized.starts_with("dashscope_")
            || normalized.starts_with("bailian_")
            || normalized.starts_with("wanx")
        {
            Self::BailianImage
        } else if matches!(
            normalized.as_str(),
            "tencent_ai3d" | "tencent_hunyuan_3d" | "hunyuan_3d" | "hunyuan3d" | "ai3d"
        ) {
            Self::TencentHunyuan3D
        } else {
            Self::OpenAiCompatible
        }
    }
}

/// Parameters for a zero-billing provider connectivity and authentication check.
#[derive(Clone, Debug)]
pub struct ProbeRequest {
    pub kind: ProviderKind,
    pub base_url: String,
    pub region: Option<String>,
    pub auth: ProviderAuth,
    pub timeout: Duration,
    pub tls: TlsOptions,
    /// Optional explicit probe path override (e.g. `"/models"`).
    pub probe_path: Option<String>,
}

/// Result of a zero-billing provider connectivity check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub success: bool,
    pub latency_ms: u64,
    pub status_code: Option<u16>,
    pub message: String,
}

/// Executes a zero-billing connectivity and credential probe appropriate for `req.kind`.
pub async fn probe_provider(
    req: &ProbeRequest,
    cancel: &CancellationToken,
) -> Result<ProbeOutcome, AiPlatformError> {
    if cancel.is_cancelled() {
        return Err(AiPlatformError::cancelled("provider probe cancelled"));
    }
    let timeout = req.timeout.max(Duration::from_secs(1));

    match req.kind {
        ProviderKind::OpenAiCompatible => probe_openai_compatible(req, timeout, cancel).await,
        ProviderKind::BailianImage => probe_bailian(req, timeout, cancel).await,
        ProviderKind::TencentHunyuan3D => probe_tencent_hunyuan_3d(req, timeout, cancel).await,
    }
}

async fn probe_openai_compatible(
    req: &ProbeRequest,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<ProbeOutcome, AiPlatformError> {
    let parsed = validate_base_url(&req.base_url, req.tls.allow_plaintext)?;
    let base_trimmed = parsed.as_str().trim_end_matches('/');
    let url = if let Some(custom_path) = req
        .probe_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        format!("{base_trimmed}/{}", custom_path.trim_start_matches('/'))
    } else if let Some(prefix) = base_trimmed.strip_suffix("/chat/completions") {
        format!("{prefix}/models")
    } else if base_trimmed.ends_with("/models") {
        base_trimmed.to_string()
    } else {
        format!("{base_trimmed}/models")
    };

    probe_http_get(&url, &req.auth, timeout, &req.tls, cancel).await
}

async fn probe_bailian(
    req: &ProbeRequest,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<ProbeOutcome, AiPlatformError> {
    let parsed = validate_base_url(&req.base_url, req.tls.allow_plaintext)?;
    let url = if let Some(custom_path) = req
        .probe_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        format!(
            "{}/{}",
            parsed.as_str().trim_end_matches('/'),
            custom_path.trim_start_matches('/')
        )
    } else {
        let base_trimmed = parsed.as_str().trim_end_matches('/');
        if base_trimmed.ends_with("/compatible-mode/v1") {
            format!("{base_trimmed}/models")
        } else {
            let host = parsed
                .host_str()
                .ok_or_else(|| AiPlatformError::configuration("Bailian base_url missing host"))?;
            match parsed.port() {
                Some(port) => format!(
                    "{}://{host}:{port}/compatible-mode/v1/models",
                    parsed.scheme()
                ),
                None => format!("{}://{host}/compatible-mode/v1/models", parsed.scheme()),
            }
        }
    };

    probe_http_get(&url, &req.auth, timeout, &req.tls, cancel).await
}

async fn probe_http_get(
    url: &str,
    auth: &ProviderAuth,
    timeout: Duration,
    tls: &TlsOptions,
    cancel: &CancellationToken,
) -> Result<ProbeOutcome, AiPlatformError> {
    let mut headers = HeaderMap::new();
    match auth {
        ProviderAuth::None => {}
        ProviderAuth::Bearer(secret) => {
            let token = secret.expose_secret().trim();
            if !token.is_empty() {
                let val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
                    AiPlatformError::configuration("invalid bearer token header characters")
                })?;
                headers.insert(AUTHORIZATION, val);
            }
        }
        ProviderAuth::ApiKeyHeader { header_name, key } => {
            let k = key.expose_secret().trim();
            if !k.is_empty() {
                let name = HeaderName::from_bytes(header_name.trim().as_bytes()).map_err(|_| {
                    AiPlatformError::configuration(format!("invalid header name '{header_name}'"))
                })?;
                let val = HeaderValue::from_str(k).map_err(|_| {
                    AiPlatformError::configuration("invalid API key header characters")
                })?;
                headers.insert(name, val);
            }
        }
        ProviderAuth::TencentTc3(_) => {
            return Err(AiPlatformError::configuration(
                "TencentTc3 credentials require ProviderKind::TencentHunyuan3D",
            ));
        }
    }

    let client = build_reqwest_client(
        url,
        Duration::from_secs(10).min(timeout),
        Some(timeout),
        tls,
    )?;
    let start = Instant::now();
    let send_fut = client.get(url).headers(headers).send();
    let result = tokio::select! {
        _ = cancel.cancelled() => {
            return Err(AiPlatformError::cancelled("provider probe cancelled"));
        }
        res = send_fut => res,
    };
    let latency_ms = start.elapsed().as_millis() as u64;

    match result {
        Ok(resp) => {
            let status = resp.status();
            Ok(ProbeOutcome {
                success: status.is_success(),
                latency_ms,
                status_code: Some(status.as_u16()),
                message: format!("HTTP {}", status.as_u16()),
            })
        }
        Err(err) => Ok(ProbeOutcome {
            success: false,
            latency_ms,
            status_code: None,
            message: format!("connection error: {}", sanitize_reqwest_error(&err)),
        }),
    }
}

#[cfg(feature = "tencent-ai3d")]
async fn probe_tencent_hunyuan_3d(
    req: &ProbeRequest,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<ProbeOutcome, AiPlatformError> {
    use crate::error::FailureKind;
    use crate::tencent_hunyuan_3d::{
        DEFAULT_HUNYUAN_3D_REGION, Hunyuan3DEdition, TencentHunyuan3DClient, TencentHunyuan3DConfig,
    };

    let mut cfg = match &req.auth {
        ProviderAuth::TencentTc3(creds) => TencentHunyuan3DConfig::new(creds.clone()),
        ProviderAuth::Bearer(secret) | ProviderAuth::ApiKeyHeader { key: secret, .. } => {
            if let Ok(creds) = crate::auth::TencentTc3Credentials::parse(secret.expose_secret()) {
                TencentHunyuan3DConfig::new(creds)
            } else if !secret.is_empty() {
                TencentHunyuan3DConfig::with_api_key(secret.clone())
            } else {
                return Err(AiPlatformError::configuration(
                    "Tencent Hunyuan 3D probe requires TC3 credentials or an OpenAI-compatible API key",
                ));
            }
        }
        ProviderAuth::None => {
            return Err(AiPlatformError::configuration(
                "Tencent Hunyuan 3D probe requires TC3 secret_id/secret_key or an OpenAI-compatible API key",
            ));
        }
    };
    let is_openai_key = matches!(
        cfg.auth,
        crate::tencent_hunyuan_3d::TencentHunyuan3DAuth::ApiKey(_)
    );
    if !req.base_url.trim().is_empty() {
        cfg.endpoint = req.base_url.trim().to_string();
    }
    if let Some(region) = req
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.region = region.to_string();
    } else {
        cfg.region = DEFAULT_HUNYUAN_3D_REGION.to_string();
    }
    cfg.request_timeout = timeout;
    cfg.connect_timeout = Duration::from_secs(10).min(timeout);
    cfg.allow_plaintext = req.tls.allow_plaintext;

    let client = TencentHunyuan3DClient::new(cfg)?;
    let start = Instant::now();
    // Querying a sentinel non-existent JobId incurs zero billing while validating
    // network reachability AND TC3-HMAC-SHA256 authentication on Tencent Cloud ai3d.
    let res = client
        .query_job(Hunyuan3DEdition::Pro, "probe-connectivity-check", cancel)
        .await;
    let latency_ms = start.elapsed().as_millis() as u64;

    let auth_label = if is_openai_key { "API key" } else { "TC3" };
    match res {
        Ok(_) => Ok(ProbeOutcome {
            success: true,
            latency_ms,
            status_code: Some(200),
            message: format!(
                "HTTP 200 (Tencent Cloud ai3d reachable and {auth_label} auth verified)"
            ),
        }),
        Err(err) if err.is_cancelled() => Err(err),
        Err(err) => match err.kind() {
            // Non-auth business rejection (e.g. InvalidParameter / JobNotFound for sentinel JobId)
            // proves Tencent Cloud verified our credentials and reached the ai3d service!
            FailureKind::Rejected => Ok(ProbeOutcome {
                success: true,
                latency_ms,
                status_code: err.status_code().or(Some(200)),
                message: format!(
                    "Tencent Cloud ai3d {auth_label} auth verified ({})",
                    err.provider_code().unwrap_or("sentinel_rejected")
                ),
            }),
            FailureKind::Unauthorized => Ok(ProbeOutcome {
                success: false,
                latency_ms,
                status_code: err.status_code(),
                message: format!(
                    "authentication failed ({}): {}",
                    err.provider_code().unwrap_or("AuthFailure"),
                    err.message()
                ),
            }),
            _ => Ok(ProbeOutcome {
                success: false,
                latency_ms,
                status_code: err.status_code(),
                message: err.to_string(),
            }),
        },
    }
}

#[cfg(not(feature = "tencent-ai3d"))]
async fn probe_tencent_hunyuan_3d(
    _req: &ProbeRequest,
    _timeout: Duration,
    _cancel: &CancellationToken,
) -> Result<ProbeOutcome, AiPlatformError> {
    Err(AiPlatformError::configuration(
        "tencent-ai3d feature is disabled in warpin-ai-platform-api",
    ))
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{StatusCode, header};
    use axum::response::Response;
    use axum::routing::{get, post};
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;
    #[cfg(feature = "tencent-ai3d")]
    use crate::auth::TencentTc3Credentials;

    #[tokio::test]
    async fn probes_openai_bailian_and_tencent_ai3d_with_zero_billing() {
        let app = Router::new()
            .route(
                "/v1/models",
                get(|| async { axum::Json(json!({"data": []})) }),
            )
            .route(
                "/compatible-mode/v1/models",
                get(|headers: HeaderMap| async move {
                    if headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
                        == Some("Bearer sk-bailian-ok")
                    {
                        StatusCode::OK
                    } else {
                        StatusCode::UNAUTHORIZED
                    }
                }),
            )
            .route(
                "/",
                post(|headers: HeaderMap| async move {
                    let auth = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    let body = if auth.contains("AKID_OK") {
                        json!({
                            "Response": {
                                "Error": {
                                    "Code": "InvalidParameterValue",
                                    "Message": "JobId not found"
                                },
                                "RequestId": "req-probe-ok"
                            }
                        })
                    } else {
                        json!({
                            "Response": {
                                "Error": {
                                    "Code": "AuthFailure.SecretIdNotFound",
                                    "Message": "SecretId not found"
                                },
                                "RequestId": "req-probe-bad"
                            }
                        })
                    };
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .expect("resp")
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cancel = CancellationToken::new();

        // 1. OpenAI-compatible
        let openai_out = probe_provider(
            &ProbeRequest {
                kind: ProviderKind::OpenAiCompatible,
                base_url: format!("http://{addr}/v1"),
                region: None,
                auth: ProviderAuth::bearer("sk-any"),
                timeout: Duration::from_secs(5),
                tls: TlsOptions::allow_plaintext(),
                probe_path: None,
            },
            &cancel,
        )
        .await
        .expect("openai probe");
        assert!(openai_out.success);

        // 2. Bailian Image (including DashScope /api/v1 base_url normalization)
        assert_eq!(
            ProviderKind::from_api_format("dashscope_image_sync"),
            ProviderKind::BailianImage
        );
        let bailian_out = probe_provider(
            &ProbeRequest {
                kind: ProviderKind::BailianImage,
                base_url: format!("http://{addr}/api/v1"),
                region: None,
                auth: ProviderAuth::bearer("sk-bailian-ok"),
                timeout: Duration::from_secs(5),
                tls: TlsOptions::allow_plaintext(),
                probe_path: None,
            },
            &cancel,
        )
        .await
        .expect("bailian probe");
        assert!(bailian_out.success);

        // 3. Tencent Hunyuan 3D (only when tencent-ai3d feature is enabled)
        #[cfg(feature = "tencent-ai3d")]
        {
            let tc_ok = probe_provider(
                &ProbeRequest {
                    kind: ProviderKind::TencentHunyuan3D,
                    base_url: format!("http://{addr}"),
                    region: Some("ap-guangzhou".to_string()),
                    auth: ProviderAuth::TencentTc3(
                        TencentTc3Credentials::new("AKID_OK", "SECRET_OK").expect("creds"),
                    ),
                    timeout: Duration::from_secs(5),
                    tls: TlsOptions::allow_plaintext(),
                    probe_path: None,
                },
                &cancel,
            )
            .await
            .expect("tc ok probe");
            assert!(tc_ok.success, "expected success, got: {tc_ok:?}");

            // 4. Tencent Hunyuan 3D (invalid credentials -> AuthFailure => success=false)
            let tc_bad = probe_provider(
                &ProbeRequest {
                    kind: ProviderKind::TencentHunyuan3D,
                    base_url: format!("http://{addr}"),
                    region: Some("ap-guangzhou".to_string()),
                    auth: ProviderAuth::TencentTc3(
                        TencentTc3Credentials::new("AKID_BAD", "SECRET_BAD").expect("creds"),
                    ),
                    timeout: Duration::from_secs(5),
                    tls: TlsOptions::allow_plaintext(),
                    probe_path: None,
                },
                &cancel,
            )
            .await
            .expect("tc bad probe");
            assert!(!tc_bad.success);
            assert!(tc_bad.message.contains("AuthFailure"));
        }
    }
}
