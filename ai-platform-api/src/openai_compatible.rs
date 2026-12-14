pub mod stream;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::auth::ProviderAuth;
use crate::error::AiPlatformError;
use crate::transport::{
    TlsOptions, build_reqwest_client, parse_retry_after_secs, sanitize_reqwest_error,
    validate_base_url,
};

pub const DEFAULT_CHAT_COMPLETIONS_PATH: &str = "/chat/completions";
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(180);
const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(180);

/// Callback invoked incrementally as assistant text deltas arrive during SSE streaming.
pub type DeltaCallback = Arc<dyn Fn(String) + Send + Sync>;

/// Tool function schema sent in OpenAI-compatible `tools[]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolFunctionDefinition {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

/// Tool entry sent in OpenAI-compatible `tools[]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    #[serde(rename = "type")]
    pub tool_type: String,
    pub function: ToolFunctionDefinition,
}

impl ToolDefinition {
    pub fn function(
        name: impl Into<String>,
        description: impl Into<String>,
        parameters: Value,
    ) -> Self {
        Self {
            tool_type: "function".to_string(),
            function: ToolFunctionDefinition {
                name: name.into(),
                description: description.into(),
                parameters,
            },
        }
    }
}

/// Function call payload returned by the model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionCall {
    pub name: String,
    pub arguments: String,
}

/// Tool call returned by the model or replayed in assistant history messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    #[serde(rename = "type", default = "default_function_type")]
    pub call_type: String,
    pub function: FunctionCall,
}

pub(crate) fn default_function_type() -> String {
    "function".to_string()
}

/// A single chat conversation message (system / user / assistant / tool).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Optional OpenAI multimodal `content` array (e.g. `[{"type":"text",...},{"type":"image_url",...}]`).
    /// When present, overrides `content` on the wire while keeping `content` for concise logs/summaries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multimodal_parts: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".to_string(),
            content: Some(content.into()),
            multimodal_parts: None,
            tool_call_id: None,
            name: None,
            tool_calls: Vec::new(),
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: Some(content.into()),
            multimodal_parts: None,
            tool_call_id: None,
            name: None,
            tool_calls: Vec::new(),
        }
    }

    pub fn user_multimodal(text_summary: Option<String>, parts: Vec<Value>) -> Self {
        Self {
            role: "user".to_string(),
            content: text_summary,
            multimodal_parts: Some(parts),
            tool_call_id: None,
            name: None,
            tool_calls: Vec::new(),
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".to_string(),
            content: Some(content.into()),
            multimodal_parts: None,
            tool_call_id: None,
            name: None,
            tool_calls: Vec::new(),
        }
    }

    pub fn assistant_tool_calls(content: Option<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: "assistant".to_string(),
            content,
            multimodal_parts: None,
            tool_call_id: None,
            name: None,
            tool_calls,
        }
    }

    pub fn tool_result(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: "tool".to_string(),
            content: Some(content.into()),
            multimodal_parts: None,
            tool_call_id: Some(tool_call_id.into()),
            name: None,
            tool_calls: Vec::new(),
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// Token usage reported by an OpenAI-compatible provider.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
    #[serde(default)]
    pub total_tokens: u64,
}

/// Chat completion request parameters.
#[derive(Clone, Debug)]
pub struct ChatCompletionRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    pub tools: Vec<ToolDefinition>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub response_format: Option<Value>,
    /// Additional provider-specific top-level fields (e.g. `enable_thinking: false`).
    pub extra_body: Map<String, Value>,
}

impl ChatCompletionRequest {
    pub fn new(model: impl Into<String>, messages: Vec<ChatMessage>) -> Self {
        Self {
            model: model.into(),
            messages,
            tools: Vec::new(),
            temperature: None,
            max_tokens: None,
            response_format: None,
            extra_body: Map::new(),
        }
    }
}

/// Decoded chat completion response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatCompletionResponse {
    pub content: Option<String>,
    pub tool_calls: Vec<ToolCall>,
    pub finish_reason: Option<String>,
    pub usage: Option<TokenUsage>,
    pub request_id: Option<String>,
}

/// Model descriptor returned by `GET /models`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelInfo {
    pub id: String,
    #[serde(default)]
    pub owned_by: Option<String>,
}

/// Bidirectional codec mapping canonical tool names (which may include `.` such as
/// `cloud.generate_image` or `ade.list_dir`) onto OpenAI wire-safe `[A-Za-z0-9_-]` names.
#[derive(Clone, Debug, Default)]
pub struct WireToolCodec {
    canonical_to_wire: HashMap<String, String>,
    wire_to_canonical: HashMap<String, String>,
}

impl WireToolCodec {
    pub fn from_definitions(tools: &[ToolDefinition]) -> Self {
        let mut codec = Self::default();
        for tool in tools {
            codec.register(&tool.function.name);
        }
        codec
    }

    pub fn register(&mut self, canonical: &str) -> String {
        if let Some(existing) = self.canonical_to_wire.get(canonical) {
            return existing.clone();
        }
        let base = sanitize_wire_tool_name(canonical);
        let mut candidate = base.clone();
        let mut suffix = 2usize;
        while self
            .wire_to_canonical
            .get(&candidate)
            .is_some_and(|existing| existing != canonical)
        {
            candidate = format!("{base}_{suffix}");
            suffix += 1;
        }
        self.canonical_to_wire
            .insert(canonical.to_string(), candidate.clone());
        self.wire_to_canonical
            .insert(candidate.clone(), canonical.to_string());
        candidate
    }

    pub fn encode(&mut self, canonical: &str) -> String {
        self.register(canonical)
    }

    pub fn decode(&self, wire_name: &str) -> String {
        self.wire_to_canonical
            .get(wire_name)
            .cloned()
            .unwrap_or_else(|| wire_name.to_string())
    }
}

fn sanitize_wire_tool_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "tool".to_string()
    } else {
        out
    }
}

/// Configuration for [`OpenAiCompatibleClient`].
#[derive(Clone)]
pub struct OpenAiCompatibleConfig {
    pub base_url: String,
    /// Relative path for chat completions (default `"/chat/completions"`).
    pub chat_path: String,
    pub auth: ProviderAuth,
    pub connect_timeout: Duration,
    /// Timeout for non-streaming requests and for receiving initial SSE response headers.
    pub request_timeout: Duration,
    /// Per-chunk idle timeout for SSE streaming responses (reset on every received chunk).
    pub stream_idle_timeout: Duration,
    pub tls: TlsOptions,
    pub extra_headers: Vec<(String, String)>,
}

impl fmt::Debug for OpenAiCompatibleConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiCompatibleConfig")
            .field("base_url", &self.base_url)
            .field("chat_path", &self.chat_path)
            .field("auth", &self.auth)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("stream_idle_timeout", &self.stream_idle_timeout)
            .field("tls", &self.tls)
            .field("extra_headers_count", &self.extra_headers.len())
            .finish()
    }
}

impl OpenAiCompatibleConfig {
    pub fn new(base_url: impl Into<String>, auth: ProviderAuth) -> Self {
        Self {
            base_url: base_url.into(),
            chat_path: DEFAULT_CHAT_COMPLETIONS_PATH.to_string(),
            auth,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            stream_idle_timeout: DEFAULT_STREAM_IDLE_TIMEOUT,
            tls: TlsOptions::https_only(),
            extra_headers: Vec::new(),
        }
    }
}

/// Stateless OpenAI-compatible HTTP client supporting Chat Completions, vision, tool calling,
/// SSE streaming with per-chunk idle timeout & micro-batching, and `/models` discovery.
#[derive(Clone)]
pub struct OpenAiCompatibleClient {
    base_url: String,
    chat_url: String,
    models_url: String,
    headers: HeaderMap,
    request_timeout: Duration,
    stream_idle_timeout: Duration,
    http: reqwest::Client,
}

impl fmt::Debug for OpenAiCompatibleClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiCompatibleClient")
            .field("chat_url", &self.chat_url)
            .field("models_url", &self.models_url)
            .field("request_timeout", &self.request_timeout)
            .field("stream_idle_timeout", &self.stream_idle_timeout)
            .finish()
    }
}

impl OpenAiCompatibleClient {
    pub fn new(config: OpenAiCompatibleConfig) -> Result<Self, AiPlatformError> {
        let parsed_base = validate_base_url(&config.base_url, config.tls.allow_plaintext)?;
        let base_trimmed = parsed_base.as_str().trim_end_matches('/').to_string();
        let chat_url = resolve_chat_url(&base_trimmed, &config.chat_path);
        let models_url = resolve_models_url(&base_trimmed);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        apply_provider_auth_headers(&mut headers, &config.auth)?;
        for (name, value) in &config.extra_headers {
            let header_name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|err| {
                AiPlatformError::configuration(format!("invalid extra header name '{name}': {err}"))
            })?;
            let header_val = HeaderValue::from_str(value.trim()).map_err(|err| {
                AiPlatformError::configuration(format!(
                    "invalid extra header value for '{name}': {err}"
                ))
            })?;
            headers.insert(header_name, header_val);
        }

        // Do NOT set a global request timeout on the reqwest::Client because SSE streams
        // enforce a per-phase headers timeout and a per-chunk idle timeout separately.
        let http = build_reqwest_client(&base_trimmed, config.connect_timeout, None, &config.tls)?;
        Ok(Self {
            base_url: base_trimmed,
            chat_url,
            models_url,
            headers,
            request_timeout: config.request_timeout.max(Duration::from_millis(50)),
            stream_idle_timeout: config.stream_idle_timeout.max(Duration::from_millis(50)),
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn chat_url(&self) -> &str {
        &self.chat_url
    }

    pub fn models_url(&self) -> &str {
        &self.models_url
    }

    /// Executes a non-streaming `POST /chat/completions` call.
    pub async fn chat_completion(
        &self,
        req: &ChatCompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<ChatCompletionResponse, AiPlatformError> {
        if cancel.is_cancelled() {
            return Err(AiPlatformError::cancelled(
                "chat completion cancelled before send",
            ));
        }
        let (body, codec) = build_chat_request_body(req, false)?;
        let send_fut = self
            .http
            .post(&self.chat_url)
            .headers(self.headers.clone())
            .json(&body)
            .send();

        let response = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled("chat completion cancelled during send"));
            }
            res = tokio::time::timeout(self.request_timeout, send_fut) => {
                match res {
                    Ok(Ok(resp)) => resp,
                    Ok(Err(err)) => return Err(classify_transport_error(&err, "chat completion send")),
                    Err(_) => {
                        return Err(AiPlatformError::provider_uncertain(format!(
                            "chat completion timed out after {}ms waiting for response headers",
                            self.request_timeout.as_millis()
                        )));
                    }
                }
            }
        };

        let status = response.status();
        let retry_after = parse_retry_after_secs(response.headers(), 1, 60);
        let request_id = extract_request_id(response.headers());
        let text = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled("chat completion cancelled reading body"));
            }
            res = tokio::time::timeout(self.request_timeout, response.text()) => {
                match res {
                    Ok(Ok(t)) => t,
                    Ok(Err(err)) => {
                        return Err(AiPlatformError::provider_uncertain(format!(
                            "failed reading chat completion body: {}",
                            sanitize_reqwest_error(&err)
                        )));
                    }
                    Err(_) => {
                        return Err(AiPlatformError::provider_uncertain(format!(
                            "timed out after {}ms reading chat completion body",
                            self.request_timeout.as_millis()
                        )));
                    }
                }
            }
        };

        if !status.is_success() {
            return Err(classify_http_error(status, &text, retry_after, request_id));
        }

        parse_chat_completion_json(&text, &codec, request_id)
    }

    /// Executes a streaming `POST /chat/completions` (`stream: true`) call with per-chunk
    /// idle timeout, UTF-8 safe line framing, delta micro-batching, JSON fallback, and one
    /// clean retry on zero-output transient failures.
    pub async fn chat_completion_stream(
        &self,
        req: &ChatCompletionRequest,
        on_delta: DeltaCallback,
        cancel: &CancellationToken,
    ) -> Result<ChatCompletionResponse, AiPlatformError> {
        if cancel.is_cancelled() {
            return Err(AiPlatformError::cancelled(
                "streaming chat completion cancelled before send",
            ));
        }
        let (body, codec) = build_chat_request_body(req, true)?;

        for attempt in 0..2 {
            match self
                .chat_completion_stream_once(&body, &codec, &on_delta, cancel)
                .await
            {
                Ok(resp) => return Ok(resp),
                Err((err, zero_output))
                    if attempt == 0
                        && zero_output
                        && !cancel.is_cancelled()
                        && !err.is_unauthorized()
                        && !err.is_cancelled()
                        && !matches!(
                            err.kind(),
                            crate::error::FailureKind::InvalidRequest
                                | crate::error::FailureKind::Configuration
                                | crate::error::FailureKind::Rejected
                        ) =>
                {
                    warn!(
                        error = %err,
                        "transient zero-output error during streaming chat completion; retrying once"
                    );
                    continue;
                }
                Err((err, _)) => return Err(err),
            }
        }

        Err(AiPlatformError::provider_uncertain(
            "streaming chat completion failed after retry",
        ))
    }

    async fn chat_completion_stream_once(
        &self,
        body: &Value,
        codec: &WireToolCodec,
        on_delta: &DeltaCallback,
        cancel: &CancellationToken,
    ) -> Result<ChatCompletionResponse, (AiPlatformError, bool)> {
        let send_fut = self
            .http
            .post(&self.chat_url)
            .headers(self.headers.clone())
            .json(body)
            .send();

        let response = tokio::select! {
            _ = cancel.cancelled() => {
                return Err((AiPlatformError::cancelled("streaming chat cancelled during send"), false));
            }
            res = tokio::time::timeout(self.request_timeout, send_fut) => {
                match res {
                    Ok(Ok(resp)) => resp,
                    Ok(Err(err)) => {
                        return Err((classify_transport_error(&err, "streaming chat send"), true));
                    }
                    Err(_) => {
                        return Err((
                            AiPlatformError::provider_uncertain(format!(
                                "streaming chat timed out after {}ms waiting for headers",
                                self.request_timeout.as_millis()
                            )),
                            true,
                        ));
                    }
                }
            }
        };

        let status = response.status();
        let retry_after = parse_retry_after_secs(response.headers(), 1, 60);
        let request_id = extract_request_id(response.headers());

        if !status.is_success() {
            let text = tokio::select! {
                _ = cancel.cancelled() => {
                    return Err((AiPlatformError::cancelled("streaming chat cancelled reading error"), false));
                }
                res = tokio::time::timeout(Duration::from_secs(15), response.text()) => {
                    match res {
                        Ok(Ok(t)) => t,
                        Ok(Err(err)) => format!("<failed reading error body: {}>", sanitize_reqwest_error(&err)),
                        Err(_) => "<timed out reading error body>".to_string(),
                    }
                }
            };
            let err = classify_http_error(status, &text, retry_after, request_id);
            let zero_output_retryable =
                status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS;
            return Err((err, zero_output_retryable));
        }

        // Graceful fallback when an OpenAI-compatible server ignores `stream: true` and responds with JSON.
        let is_json_response = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));

        if is_json_response {
            let text = tokio::select! {
                _ = cancel.cancelled() => {
                    return Err((AiPlatformError::cancelled("streaming chat cancelled reading JSON fallback"), false));
                }
                res = tokio::time::timeout(self.request_timeout, response.text()) => {
                    match res {
                        Ok(Ok(t)) => t,
                        Ok(Err(err)) => {
                            return Err((
                                AiPlatformError::provider_uncertain(format!(
                                    "failed reading JSON fallback body: {}",
                                    sanitize_reqwest_error(&err)
                                )),
                                true,
                            ));
                        }
                        Err(_) => {
                            return Err((
                                AiPlatformError::provider_uncertain("timed out reading JSON fallback body"),
                                true,
                            ));
                        }
                    }
                }
            };
            let resp =
                parse_chat_completion_json(&text, codec, request_id).map_err(|e| (e, false))?;
            if let Some(content) = &resp.content
                && !content.is_empty()
            {
                on_delta(content.clone());
            }
            return Ok(resp);
        }

        stream::consume_openai_sse_stream(
            response,
            codec,
            on_delta,
            self.stream_idle_timeout,
            request_id,
            cancel,
        )
        .await
    }

    /// Queries `GET /models` to enumerate models or check provider connectivity.
    pub async fn list_models(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Vec<ModelInfo>, AiPlatformError> {
        if cancel.is_cancelled() {
            return Err(AiPlatformError::cancelled("list_models cancelled"));
        }
        let send_fut = self
            .http
            .get(&self.models_url)
            .headers(self.headers.clone())
            .send();
        let response = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled("list_models cancelled during send"));
            }
            res = tokio::time::timeout(self.request_timeout, send_fut) => {
                match res {
                    Ok(Ok(resp)) => resp,
                    Ok(Err(err)) => return Err(classify_transport_error(&err, "list_models")),
                    Err(_) => {
                        return Err(AiPlatformError::not_sent(format!(
                            "list_models timed out after {}ms",
                            self.request_timeout.as_millis()
                        )));
                    }
                }
            }
        };
        let status = response.status();
        let retry_after = parse_retry_after_secs(response.headers(), 1, 60);
        let request_id = extract_request_id(response.headers());
        let text = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AiPlatformError::cancelled("list_models cancelled during read"));
            }
            res = tokio::time::timeout(self.request_timeout, response.text()) => {
                match res {
                    Ok(Ok(t)) => t,
                    Ok(Err(err)) => {
                        return Err(AiPlatformError::provider_uncertain(format!(
                            "list_models body read failed: {}",
                            sanitize_reqwest_error(&err)
                        )));
                    }
                    Err(_) => return Err(AiPlatformError::provider_uncertain("list_models body read timed out")),
                }
            }
        };
        if !status.is_success() {
            return Err(classify_http_error(status, &text, retry_after, request_id));
        }

        let val: Value = serde_json::from_str(&text).map_err(|err| {
            AiPlatformError::provider_uncertain(format!("invalid /models JSON: {err}"))
        })?;
        let items = val
            .get("data")
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
            .cloned()
            .unwrap_or_default();
        let mut models = Vec::with_capacity(items.len());
        for item in items {
            if let Ok(info) = serde_json::from_value::<ModelInfo>(item) {
                models.push(info);
            }
        }
        Ok(models)
    }
}

pub(crate) fn apply_provider_auth_headers(
    headers: &mut HeaderMap,
    auth: &ProviderAuth,
) -> Result<(), AiPlatformError> {
    match auth {
        ProviderAuth::None => Ok(()),
        ProviderAuth::Bearer(secret) => {
            let token = secret.expose_secret().trim();
            if token.is_empty() {
                return Ok(());
            }
            let val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
                AiPlatformError::configuration("invalid bearer token header characters")
            })?;
            headers.insert(AUTHORIZATION, val);
            Ok(())
        }
        ProviderAuth::ApiKeyHeader { header_name, key } => {
            let trimmed = key.expose_secret().trim();
            if trimmed.is_empty() {
                return Ok(());
            }
            let name = HeaderName::from_bytes(header_name.trim().as_bytes()).map_err(|_| {
                AiPlatformError::configuration(format!("invalid auth header name '{header_name}'"))
            })?;
            let val = HeaderValue::from_str(trimmed)
                .map_err(|_| AiPlatformError::configuration("invalid API key header characters"))?;
            headers.insert(name, val);
            Ok(())
        }
        ProviderAuth::TencentTc3(_) => Err(AiPlatformError::configuration(
            "TencentTc3 credentials cannot be used with OpenAiCompatibleClient",
        )),
    }
}

fn resolve_chat_url(base_trimmed: &str, chat_path: &str) -> String {
    let trimmed_path = chat_path.trim();
    if trimmed_path.starts_with("http://") || trimmed_path.starts_with("https://") {
        return trimmed_path.to_string();
    }
    if base_trimmed.ends_with("/chat/completions") {
        return base_trimmed.to_string();
    }
    let rel = if trimmed_path.is_empty() {
        DEFAULT_CHAT_COMPLETIONS_PATH
    } else {
        trimmed_path
    };
    let clean_rel = rel.trim_start_matches('/');
    if base_trimmed.ends_with("/v1")
        && let Some(stripped) = clean_rel.strip_prefix("v1/")
    {
        return format!("{base_trimmed}/{stripped}");
    }
    format!("{base_trimmed}/{clean_rel}")
}

fn resolve_models_url(base_trimmed: &str) -> String {
    if let Some(prefix) = base_trimmed.strip_suffix("/chat/completions") {
        return format!("{prefix}/models");
    }
    if base_trimmed.ends_with("/models") {
        return base_trimmed.to_string();
    }
    format!("{base_trimmed}/models")
}

fn build_chat_request_body(
    req: &ChatCompletionRequest,
    stream: bool,
) -> Result<(Value, WireToolCodec), AiPlatformError> {
    if req.model.trim().is_empty() {
        return Err(AiPlatformError::invalid_request(
            "chat completion model must not be empty",
        ));
    }

    let mut codec = WireToolCodec::from_definitions(&req.tools);
    let wire_messages: Vec<Value> = req
        .messages
        .iter()
        .map(|msg| serialize_wire_message(msg, &mut codec))
        .collect();

    let mut body = Map::new();
    body.insert("model".to_string(), Value::String(req.model.clone()));
    body.insert("messages".to_string(), Value::Array(wire_messages));
    if stream {
        body.insert("stream".to_string(), Value::Bool(true));
    }
    if let Some(temp) = req.temperature {
        body.insert("temperature".to_string(), json!(temp));
    }
    if let Some(max_tokens) = req.max_tokens {
        body.insert("max_tokens".to_string(), json!(max_tokens));
    }
    if let Some(rf) = &req.response_format {
        body.insert("response_format".to_string(), rf.clone());
    }
    if !req.tools.is_empty() {
        let wire_tools: Vec<Value> = req
            .tools
            .iter()
            .map(|tool| {
                let wire_name = codec.encode(&tool.function.name);
                json!({
                    "type": tool.tool_type,
                    "function": {
                        "name": wire_name,
                        "description": tool.function.description,
                        "parameters": tool.function.parameters,
                    }
                })
            })
            .collect();
        body.insert("tools".to_string(), Value::Array(wire_tools));
        body.insert("tool_choice".to_string(), Value::String("auto".to_string()));
    }
    for (k, v) in &req.extra_body {
        body.entry(k.clone()).or_insert_with(|| v.clone());
    }
    Ok((Value::Object(body), codec))
}

fn serialize_wire_message(msg: &ChatMessage, codec: &mut WireToolCodec) -> Value {
    let mut obj = Map::new();
    obj.insert("role".to_string(), Value::String(msg.role.clone()));
    if let Some(parts) = &msg.multimodal_parts {
        obj.insert("content".to_string(), Value::Array(parts.clone()));
    } else if let Some(content) = &msg.content {
        obj.insert("content".to_string(), Value::String(content.clone()));
    }
    if let Some(tool_call_id) = &msg.tool_call_id {
        obj.insert(
            "tool_call_id".to_string(),
            Value::String(tool_call_id.clone()),
        );
    }
    if let Some(name) = &msg.name {
        let wire_name = if msg.role == "tool" {
            codec.encode(name)
        } else {
            name.clone()
        };
        obj.insert("name".to_string(), Value::String(wire_name));
    }
    if !msg.tool_calls.is_empty() {
        let wire_calls: Vec<Value> = msg
            .tool_calls
            .iter()
            .map(|tc| {
                json!({
                    "id": tc.id,
                    "type": tc.call_type,
                    "function": {
                        "name": codec.encode(&tc.function.name),
                        "arguments": tc.function.arguments,
                    }
                })
            })
            .collect();
        obj.insert("tool_calls".to_string(), Value::Array(wire_calls));
    }
    Value::Object(obj)
}

pub(crate) fn extract_text_content(val: Option<Value>) -> Option<String> {
    match val? {
        Value::Null => None,
        Value::String(s) => Some(s),
        Value::Array(items) => {
            let mut out = String::new();
            for item in items {
                if let Some(text) = item.get("text").and_then(Value::as_str) {
                    out.push_str(text);
                } else if let Some(s) = item.as_str() {
                    out.push_str(s);
                }
            }
            if out.is_empty() { None } else { Some(out) }
        }
        other => Some(other.to_string()),
    }
}

pub(crate) fn parse_chat_completion_json(
    text: &str,
    codec: &WireToolCodec,
    header_request_id: Option<String>,
) -> Result<ChatCompletionResponse, AiPlatformError> {
    let val: Value = serde_json::from_str(text).map_err(|err| {
        let preview: String = text.chars().take(240).collect();
        AiPlatformError::provider_uncertain(format!(
            "invalid chat completion JSON ({err}): {preview}"
        ))
    })?;

    if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
        return Err(AiPlatformError::rejected(format!(
            "upstream chat error payload: {err_obj}"
        )));
    }

    let request_id = val
        .get("id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or(header_request_id);

    let usage = val
        .get("usage")
        .and_then(|u| serde_json::from_value::<TokenUsage>(u.clone()).ok());

    let choice = val
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| {
            AiPlatformError::provider_uncertain("chat completion response missing choices[0]")
        })?;

    let finish_reason = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let message = choice.get("message").ok_or_else(|| {
        AiPlatformError::provider_uncertain("chat completion response missing choices[0].message")
    })?;

    let content = extract_text_content(message.get("content").cloned()).filter(|s| !s.is_empty());

    let mut tool_calls = Vec::new();
    if let Some(arr) = message.get("tool_calls").and_then(Value::as_array) {
        for (idx, tc_val) in arr.iter().enumerate() {
            let id = tc_val
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("call_{idx}"));
            let call_type = tc_val
                .get("type")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(default_function_type);
            let func = tc_val.get("function");
            let wire_name = func
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let arguments = match func.and_then(|f| f.get("arguments")) {
                Some(Value::String(s)) if !s.is_empty() => s.clone(),
                Some(Value::Object(map)) => Value::Object(map.clone()).to_string(),
                _ => "{}".to_string(),
            };
            tool_calls.push(ToolCall {
                id,
                call_type,
                function: FunctionCall {
                    name: codec.decode(wire_name),
                    arguments,
                },
            });
        }
    }

    Ok(ChatCompletionResponse {
        content,
        tool_calls,
        finish_reason,
        usage,
        request_id,
    })
}

fn extract_request_id(headers: &HeaderMap) -> Option<String> {
    for key in ["x-request-id", "request-id", "x-dashscope-request-id"] {
        if let Some(val) = headers
            .get(key)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val.to_string());
        }
    }
    None
}

fn classify_transport_error(err: &reqwest::Error, context: &str) -> AiPlatformError {
    let detail = sanitize_reqwest_error(err);
    if err.is_connect() {
        AiPlatformError::not_sent(format!("{context} connection error: {detail}"))
    } else if err.is_timeout() {
        AiPlatformError::provider_uncertain(format!("{context} timeout: {detail}"))
    } else {
        AiPlatformError::provider_uncertain(format!("{context} transport error: {detail}"))
    }
}

fn classify_http_error(
    status: StatusCode,
    body: &str,
    retry_after: Option<Duration>,
    request_id: Option<String>,
) -> AiPlatformError {
    let preview: String = body.chars().take(320).collect();
    let mut err = match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => AiPlatformError::unauthorized(format!(
            "upstream returned HTTP {}: {preview}",
            status.as_u16()
        )),
        StatusCode::TOO_MANY_REQUESTS => {
            AiPlatformError::rate_limited(format!("upstream rate-limited HTTP 429: {preview}"))
        }
        s if s.is_client_error() => AiPlatformError::rejected(format!(
            "upstream rejected request HTTP {}: {preview}",
            s.as_u16()
        )),
        s => AiPlatformError::provider_uncertain(format!(
            "upstream returned HTTP {}: {preview}",
            s.as_u16()
        )),
    }
    .with_status_code(status.as_u16());

    if let Some(ra) = retry_after {
        err = err.with_retry_after(ra);
    }
    if let Some(rid) = request_id {
        err = err.with_request_id(rid);
    }
    err
}

#[allow(dead_code)]
pub(crate) fn finalize_streaming_tool_calls(
    acc: BTreeMap<usize, stream::StreamingToolCallAcc>,
    codec: &WireToolCodec,
) -> Vec<ToolCall> {
    acc.into_iter()
        .map(|(idx, item)| ToolCall {
            id: if item.id.trim().is_empty() {
                format!("call_{idx}")
            } else {
                item.id
            },
            call_type: if item.call_type.trim().is_empty() {
                default_function_type()
            } else {
                item.call_type
            },
            function: FunctionCall {
                name: codec.decode(&item.name),
                arguments: if item.arguments.is_empty() {
                    "{}".to_string()
                } else {
                    item.arguments
                },
            },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::header;
    use axum::response::Response;
    use axum::routing::{get, post};
    use tokio::net::TcpListener;

    use super::*;
    use crate::error::FailureKind;

    #[test]
    fn wire_tool_codec_round_trips_dotted_names_and_collisions() {
        let defs = vec![
            ToolDefinition::function("cloud.generate_image", "gen img", json!({})),
            ToolDefinition::function("cloud_generate_image", "collision", json!({})),
            ToolDefinition::function("cloud.generate_3d", "gen 3d", json!({})),
        ];
        let codec = WireToolCodec::from_definitions(&defs);
        let mut c2 = codec.clone();
        let w1 = c2.encode("cloud.generate_image");
        let w2 = c2.encode("cloud_generate_image");
        let w3 = c2.encode("cloud.generate_3d");
        assert_ne!(w1, w2);
        assert_eq!(codec.decode(&w1), "cloud.generate_image");
        assert_eq!(codec.decode(&w2), "cloud_generate_image");
        assert_eq!(codec.decode(&w3), "cloud.generate_3d");
    }

    #[tokio::test]
    async fn chat_completion_and_sse_streaming_and_401_classification() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_cl = attempts.clone();

        let app = Router::new()
            .route(
                "/v1/models",
                get(|| async {
                    axum::Json(json!({
                        "data": [{"id": "deepseek-chat", "owned_by": "deepseek"}]
                    }))
                }),
            )
            .route(
                "/v1/chat/completions",
                post(move |headers: HeaderMap, axum::Json(body): axum::Json<Value>| {
                    let attempts = attempts_cl.clone();
                    async move {
                        let auth = headers
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        if auth == "Bearer bad-key" {
                            return Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .body(Body::from(r#"{"error":"invalid api key"}"#))
                                .expect("response");
                        }
                        if body.get("stream").and_then(Value::as_bool) == Some(true) {
                            let n = attempts.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                // First attempt fails with 503 zero-output -> should retry once!
                                return Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(Body::from("upstream overloaded"))
                                    .expect("response");
                            }
                            // Second attempt streams Chinese UTF-8 text + dotted tool call!
                            let sse = concat!(
                                "data: {\"choices\":[{\"delta\":{\"content\":\"你好，\"}}]}\n\n",
                                "data: {\"choices\":[{\"delta\":{\"content\":\"世界！\"}}]}\n\n",
                                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"cloud_generate_3d\",\"arguments\":\"{\\\"prompt\\\":\"}}]}}]}\n\n",
                                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"cat\\\"}\"}}]}}]}\n\n",
                                "data: [DONE]\n\n"
                            );
                            return Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "text/event-stream")
                                .body(Body::from(sse))
                                .expect("response");
                        }
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(
                                json!({
                                    "id": "chatcmpl-1",
                                    "choices": [{
                                        "finish_reason": "stop",
                                        "message": {"role": "assistant", "content": "ok"}
                                    }],
                                    "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
                                })
                                .to_string(),
                            ))
                            .expect("response")
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = OpenAiCompatibleConfig::new(
            format!("http://{addr}/v1"),
            ProviderAuth::bearer("good-key"),
        );
        cfg.tls = TlsOptions::allow_plaintext();
        let client = OpenAiCompatibleClient::new(cfg).expect("client");
        let cancel = CancellationToken::new();

        // 1. list_models
        let models = client.list_models(&cancel).await.expect("list_models");
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "deepseek-chat");

        // 2. Non-streaming chat
        let req = ChatCompletionRequest::new("deepseek-chat", vec![ChatMessage::user("hi")]);
        let resp = client.chat_completion(&req, &cancel).await.expect("chat");
        assert_eq!(resp.content.as_deref(), Some("ok"));
        assert_eq!(resp.usage.expect("usage").total_tokens, 7);

        // 3. Streaming chat with 1 zero-output retry + UTF-8 + WireToolCodec decode
        let mut stream_req =
            ChatCompletionRequest::new("deepseek-chat", vec![ChatMessage::user("make 3d")]);
        stream_req.tools.push(ToolDefinition::function(
            "cloud.generate_3d",
            "3d",
            json!({}),
        ));
        let deltas = Arc::new(Mutex::new(Vec::<String>::new()));
        let deltas_cl = deltas.clone();
        let on_delta: DeltaCallback = Arc::new(move |chunk| {
            deltas_cl.lock().expect("lock").push(chunk);
        });
        let sresp = client
            .chat_completion_stream(&stream_req, on_delta, &cancel)
            .await
            .expect("stream");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(sresp.content.as_deref(), Some("你好，世界！"));
        assert_eq!(sresp.tool_calls.len(), 1);
        assert_eq!(sresp.tool_calls[0].function.name, "cloud.generate_3d");
        assert_eq!(
            sresp.tool_calls[0].function.arguments,
            r#"{"prompt":"cat"}"#
        );
        let joined: String = deltas.lock().expect("lock").concat();
        assert_eq!(joined, "你好，世界！");

        // 4. 401 unauthorized classification
        let mut bad_cfg = OpenAiCompatibleConfig::new(
            format!("http://{addr}/v1"),
            ProviderAuth::bearer("bad-key"),
        );
        bad_cfg.tls = TlsOptions::allow_plaintext();
        let bad_client = OpenAiCompatibleClient::new(bad_cfg).expect("bad client");
        let err = bad_client
            .chat_completion(&req, &cancel)
            .await
            .expect_err("must 401");
        assert_eq!(err.kind(), FailureKind::Unauthorized);
        assert!(err.is_unauthorized());
    }
}
