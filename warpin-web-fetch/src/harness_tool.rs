use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};
use warpin_harness_core::{
    HarnessError, HarnessTool, ToolContext, ToolDefinition, ToolOutput, ToolStatus, TrustBoundary,
};

use crate::{
    FetchOutcomeStatus, FetchRequest, SearchProvider, SearchRequest, WebFetchError, WebFetcher,
};

fn map_fetch_error(err: WebFetchError) -> HarnessError {
    match err {
        WebFetchError::InvalidUrl(msg) => HarnessError::InvalidInput { message: msg },
        WebFetchError::SsrfBlocked { target, reason } => HarnessError::PolicyDenied {
            code: "SSRF_BLOCKED".to_owned(),
            message: format!("{target}: {reason}"),
        },
        WebFetchError::TooManyRedirects { max_hops } => HarnessError::ExecutionFailed {
            code: "TOO_MANY_REDIRECTS".to_owned(),
            message: format!("exceeded {max_hops} redirect hops"),
        },
        WebFetchError::ResponseTooLarge { max_bytes } => HarnessError::BudgetExceeded {
            message: format!("response exceeded {max_bytes} bytes"),
        },
        WebFetchError::Cancelled => HarnessError::Cancelled,
        WebFetchError::Http(msg) => HarnessError::ExecutionFailed {
            code: "WEB_FETCH_HTTP_ERROR".to_owned(),
            message: msg,
        },
        WebFetchError::Provider { provider, message } => HarnessError::ExecutionFailed {
            code: "SEARCH_PROVIDER_ERROR".to_owned(),
            message: format!("{provider}: {message}"),
        },
    }
}

pub struct WebSearchTool {
    name: String,
    module: String,
    provider: Arc<dyn SearchProvider>,
}

impl WebSearchTool {
    pub fn new(provider: Arc<dyn SearchProvider>) -> Self {
        Self {
            name: "web.search".to_owned(),
            module: "web".to_owned(),
            provider,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }
}

#[async_trait]
impl HarnessTool for WebSearchTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: self.name.clone(),
            module: self.module.clone(),
            description:
                "Query a pluggable web search provider and return structured untrusted search hits"
                    .to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 20 },
                    "recency": { "type": "string", "enum": ["day", "week", "month", "year"] },
                    "domain_filter": { "type": "string" }
                }
            }),
        }
    }

    async fn execute(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutput, HarnessError> {
        if ctx.cancel.is_cancelled() {
            return Err(HarnessError::Cancelled);
        }
        let req: SearchRequest =
            serde_json::from_value(input).map_err(|e| HarnessError::InvalidInput {
                message: format!("invalid web.search input: {e}"),
            })?;
        let resp = self.provider.search(&req).await.map_err(map_fetch_error)?;
        let count = resp.hits.len();
        Ok(ToolOutput::ok(
            format!("Found {count} search results via {}", resp.provider),
            serde_json::to_value(&resp).unwrap_or(Value::Null),
            TrustBoundary::UntrustedExternal,
        ))
    }
}

pub struct WebFetchTool {
    name: String,
    module: String,
    fetcher: Arc<WebFetcher>,
}

impl WebFetchTool {
    pub fn new(fetcher: Arc<WebFetcher>) -> Self {
        Self {
            name: "web.fetch_url".to_owned(),
            module: "web".to_owned(),
            fetcher,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }
}

#[async_trait]
impl HarnessTool for WebFetchTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: self.name.clone(),
            module: self.module.clone(),
            description: "Fetch an external HTTP/HTTPS URL with connection-layer SSRF protection and HTML-to-Markdown cleanup".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "bypass_cache": { "type": "boolean" }
                }
            }),
        }
    }

    async fn execute(&self, ctx: &ToolContext, input: Value) -> Result<ToolOutput, HarnessError> {
        if ctx.cancel.is_cancelled() {
            return Err(HarnessError::Cancelled);
        }
        let req: FetchRequest =
            serde_json::from_value(input).map_err(|e| HarnessError::InvalidInput {
                message: format!("invalid web.fetch_url input: {e}"),
            })?;
        let page = self
            .fetcher
            .fetch(ctx, &req)
            .await
            .map_err(map_fetch_error)?;

        let (status, error_code) = match page.status {
            FetchOutcomeStatus::Ok | FetchOutcomeStatus::BinaryPassthrough => {
                (ToolStatus::Ok, None)
            }
            FetchOutcomeStatus::AuthRequired => {
                (ToolStatus::Denied, Some("auth_required".to_owned()))
            }
            FetchOutcomeStatus::BotChallenge => {
                (ToolStatus::Denied, Some("bot_challenge".to_owned()))
            }
        };

        Ok(ToolOutput {
            status,
            error_code,
            summary: format!("Fetched {} (HTTP {})", page.final_url, page.http_status),
            data: serde_json::to_value(&page).unwrap_or(Value::Null),
            truncated: false,
            next_cursor: None,
            trust_boundary: TrustBoundary::UntrustedExternal,
            multimodal_parts: Vec::new(),
        })
    }
}
