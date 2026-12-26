use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use warpin_harness_core::TrustBoundary;

use crate::WebFetchError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchRecency {
    Day,
    Week,
    Month,
    Year,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRequest {
    pub query: String,
    #[serde(default = "default_max_results")]
    pub max_results: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recency: Option<SearchRecency>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_filter: Option<String>,
}

fn default_max_results() -> usize {
    5
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchResponse {
    pub provider: String,
    pub query: String,
    pub hits: Vec<SearchHit>,
    pub trust_boundary: TrustBoundary,
}

#[async_trait]
pub trait SearchProvider: Send + Sync {
    fn name(&self) -> &'static str;
    async fn search(&self, req: &SearchRequest) -> Result<SearchResponse, WebFetchError>;
}

fn build_provider_client(timeout: Duration) -> Result<reqwest::Client, WebFetchError> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(8).min(timeout))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| WebFetchError::Http(format!("search client build failed: {e}")))
}

fn normalized_query(req: &SearchRequest) -> Result<(String, usize), WebFetchError> {
    let q = req.query.trim();
    if q.is_empty() {
        return Err(WebFetchError::InvalidUrl(
            "search query must not be empty".into(),
        ));
    }
    let count = req.max_results.clamp(1, 20);
    let effective_query = match req.domain_filter.as_deref().map(str::trim) {
        Some(domain) if !domain.is_empty() => format!("site:{domain} {q}"),
        _ => q.to_owned(),
    };
    Ok((effective_query, count))
}

#[derive(Clone)]
pub struct BochaSearchProvider {
    api_key: String,
    base_url: String,
    timeout: Duration,
}

impl fmt::Debug for BochaSearchProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BochaSearchProvider")
            .field("api_key", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl BochaSearchProvider {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            base_url: "https://api.bochaai.com".to_owned(),
            timeout: Duration::from_secs(15),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl SearchProvider for BochaSearchProvider {
    fn name(&self) -> &'static str {
        "bocha"
    }

    async fn search(&self, req: &SearchRequest) -> Result<SearchResponse, WebFetchError> {
        let (query, count) = normalized_query(req)?;
        let client = build_provider_client(self.timeout)?;
        let endpoint = format!("{}/v1/web-search", self.base_url.trim_end_matches('/'));
        let freshness = match req.recency {
            Some(SearchRecency::Day) => "oneDay",
            Some(SearchRecency::Week) => "oneWeek",
            Some(SearchRecency::Month) => "oneMonth",
            Some(SearchRecency::Year) => "oneYear",
            None => "noLimit",
        };

        let resp = client
            .post(&endpoint)
            .bearer_auth(&self.api_key)
            .json(&json!({
                "query": query,
                "count": count,
                "freshness": freshness,
                "summary": true,
            }))
            .send()
            .await
            .map_err(|e| WebFetchError::Provider {
                provider: self.name().to_owned(),
                message: e.to_string(),
            })?;

        if !resp.status().is_success() {
            return Err(WebFetchError::Provider {
                provider: self.name().to_owned(),
                message: format!("HTTP {}", resp.status().as_u16()),
            });
        }

        let payload: Value = resp.json().await.map_err(|e| WebFetchError::Provider {
            provider: self.name().to_owned(),
            message: format!("invalid JSON: {e}"),
        })?;

        let items = payload
            .pointer("/data/webPages/value")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let hits = items
            .into_iter()
            .take(count)
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.trim().to_owned();
                if url.is_empty() {
                    return None;
                }
                let title = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_owned();
                let snippet = item
                    .get("summary")
                    .or_else(|| item.get("snippet"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_owned();
                let published_at = item
                    .get("datePublished")
                    .or_else(|| item.get("dateLastCrawled"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let site_name = item
                    .get("siteName")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Some(SearchHit {
                    title,
                    url,
                    snippet,
                    published_at,
                    score: None,
                    site_name,
                })
            })
            .collect();

        Ok(SearchResponse {
            provider: self.name().to_owned(),
            query: req.query.clone(),
            hits,
            trust_boundary: TrustBoundary::UntrustedExternal,
        })
    }
}

#[derive(Clone)]
pub struct TavilySearchProvider {
    api_key: String,
    base_url: String,
    timeout: Duration,
}

impl fmt::Debug for TavilySearchProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TavilySearchProvider")
            .field("api_key", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl TavilySearchProvider {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            base_url: "https://api.tavily.com".to_owned(),
            timeout: Duration::from_secs(15),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl SearchProvider for TavilySearchProvider {
    fn name(&self) -> &'static str {
        "tavily"
    }

    async fn search(&self, req: &SearchRequest) -> Result<SearchResponse, WebFetchError> {
        let (_, count) = normalized_query(req)?;
        let client = build_provider_client(self.timeout)?;
        let endpoint = format!("{}/search", self.base_url.trim_end_matches('/'));
        let mut body = json!({
            "api_key": self.api_key,
            "query": req.query.trim(),
            "max_results": count,
        });
        if let Some(domain) = req
            .domain_filter
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
        {
            body["include_domains"] = json!([domain]);
        }
        if let Some(recency) = req.recency {
            let days = match recency {
                SearchRecency::Day => 1,
                SearchRecency::Week => 7,
                SearchRecency::Month => 30,
                SearchRecency::Year => 365,
            };
            body["days"] = json!(days);
        }

        let resp = client
            .post(&endpoint)
            .json(&body)
            .send()
            .await
            .map_err(|e| WebFetchError::Provider {
                provider: self.name().to_owned(),
                message: e.to_string(),
            })?;

        if !resp.status().is_success() {
            return Err(WebFetchError::Provider {
                provider: self.name().to_owned(),
                message: format!("HTTP {}", resp.status().as_u16()),
            });
        }

        let payload: Value = resp.json().await.map_err(|e| WebFetchError::Provider {
            provider: self.name().to_owned(),
            message: format!("invalid JSON: {e}"),
        })?;

        let items = payload
            .get("results")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let hits = items
            .into_iter()
            .take(count)
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.trim().to_owned();
                if url.is_empty() {
                    return None;
                }
                Some(SearchHit {
                    title: item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned(),
                    url,
                    snippet: item
                        .get("content")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned(),
                    published_at: item
                        .get("published_date")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    score: item.get("score").and_then(Value::as_f64),
                    site_name: None,
                })
            })
            .collect();

        Ok(SearchResponse {
            provider: self.name().to_owned(),
            query: req.query.clone(),
            hits,
            trust_boundary: TrustBoundary::UntrustedExternal,
        })
    }
}

#[derive(Clone)]
pub struct BraveSearchProvider {
    api_key: String,
    base_url: String,
    timeout: Duration,
}

impl fmt::Debug for BraveSearchProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BraveSearchProvider")
            .field("api_key", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl BraveSearchProvider {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            base_url: "https://api.search.brave.com".to_owned(),
            timeout: Duration::from_secs(15),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl SearchProvider for BraveSearchProvider {
    fn name(&self) -> &'static str {
        "brave"
    }

    async fn search(&self, req: &SearchRequest) -> Result<SearchResponse, WebFetchError> {
        let (query, count) = normalized_query(req)?;
        let client = build_provider_client(self.timeout)?;
        let endpoint = format!("{}/res/v1/web/search", self.base_url.trim_end_matches('/'));
        let mut url = url::Url::parse(&endpoint).map_err(|e| WebFetchError::Provider {
            provider: self.name().to_owned(),
            message: format!("invalid endpoint URL: {e}"),
        })?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("q", &query);
            pairs.append_pair("count", &count.to_string());
            if let Some(recency) = req.recency {
                let freshness = match recency {
                    SearchRecency::Day => "pd",
                    SearchRecency::Week => "pw",
                    SearchRecency::Month => "pm",
                    SearchRecency::Year => "py",
                };
                pairs.append_pair("freshness", freshness);
            }
        }

        let resp = client
            .get(url)
            .header("X-Subscription-Token", &self.api_key)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| WebFetchError::Provider {
                provider: self.name().to_owned(),
                message: e.to_string(),
            })?;

        if !resp.status().is_success() {
            return Err(WebFetchError::Provider {
                provider: self.name().to_owned(),
                message: format!("HTTP {}", resp.status().as_u16()),
            });
        }

        let payload: Value = resp.json().await.map_err(|e| WebFetchError::Provider {
            provider: self.name().to_owned(),
            message: format!("invalid JSON: {e}"),
        })?;

        let items = payload
            .pointer("/web/results")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let hits = items
            .into_iter()
            .take(count)
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.trim().to_owned();
                if url.is_empty() {
                    return None;
                }
                Some(SearchHit {
                    title: item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned(),
                    url,
                    snippet: item
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned(),
                    published_at: item.get("age").and_then(Value::as_str).map(str::to_owned),
                    score: None,
                    site_name: None,
                })
            })
            .collect();

        Ok(SearchResponse {
            provider: self.name().to_owned(),
            query: req.query.clone(),
            hits,
            trust_boundary: TrustBoundary::UntrustedExternal,
        })
    }
}

#[derive(Clone, Debug)]
pub struct SearxngSearchProvider {
    base_url: String,
    timeout: Duration,
}

impl SearxngSearchProvider {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            timeout: Duration::from_secs(15),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl SearchProvider for SearxngSearchProvider {
    fn name(&self) -> &'static str {
        "searxng"
    }

    async fn search(&self, req: &SearchRequest) -> Result<SearchResponse, WebFetchError> {
        let (query, count) = normalized_query(req)?;
        let client = build_provider_client(self.timeout)?;
        let endpoint = format!("{}/search", self.base_url.trim_end_matches('/'));
        let mut url = url::Url::parse(&endpoint).map_err(|e| WebFetchError::Provider {
            provider: self.name().to_owned(),
            message: format!("invalid endpoint URL: {e}"),
        })?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("q", &query);
            pairs.append_pair("format", "json");
            if let Some(recency) = req.recency {
                let tr = match recency {
                    SearchRecency::Day => "day",
                    SearchRecency::Week => "week",
                    SearchRecency::Month => "month",
                    SearchRecency::Year => "year",
                };
                pairs.append_pair("time_range", tr);
            }
        }

        let resp = client
            .get(url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| WebFetchError::Provider {
                provider: self.name().to_owned(),
                message: e.to_string(),
            })?;

        if !resp.status().is_success() {
            return Err(WebFetchError::Provider {
                provider: self.name().to_owned(),
                message: format!("HTTP {}", resp.status().as_u16()),
            });
        }

        let payload: Value = resp.json().await.map_err(|e| WebFetchError::Provider {
            provider: self.name().to_owned(),
            message: format!("invalid JSON: {e}"),
        })?;

        let items = payload
            .get("results")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let hits = items
            .into_iter()
            .take(count)
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.trim().to_owned();
                if url.is_empty() {
                    return None;
                }
                Some(SearchHit {
                    title: item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned(),
                    url,
                    snippet: item
                        .get("content")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned(),
                    published_at: item
                        .get("publishedDate")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    score: item.get("score").and_then(Value::as_f64),
                    site_name: item
                        .get("engine")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                })
            })
            .collect();

        Ok(SearchResponse {
            provider: self.name().to_owned(),
            query: req.query.clone(),
            hits,
            trust_boundary: TrustBoundary::UntrustedExternal,
        })
    }
}

/// Composite search provider trying configured providers in order until one succeeds.
pub struct FallbackSearchProvider {
    providers: Vec<Arc<dyn SearchProvider>>,
}

impl FallbackSearchProvider {
    pub fn new(providers: Vec<Arc<dyn SearchProvider>>) -> Self {
        Self { providers }
    }
}

#[async_trait]
impl SearchProvider for FallbackSearchProvider {
    fn name(&self) -> &'static str {
        "fallback"
    }

    async fn search(&self, req: &SearchRequest) -> Result<SearchResponse, WebFetchError> {
        let mut last_err = None;
        for provider in &self.providers {
            match provider.search(req).await {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    tracing::warn!(
                        provider = provider.name(),
                        error = %err,
                        "search provider failed, attempting fallback"
                    );
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| WebFetchError::Provider {
            provider: self.name().to_owned(),
            message: "no search providers configured".into(),
        }))
    }
}
