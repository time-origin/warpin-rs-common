use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use url::Url;
use warpin_harness_core::ToolContext;

use crate::{
    CacheConfig, ContentPipeline, ExtractedPage, FetchOutcomeStatus, SsrfDnsResolver, SsrfGuard,
    TenantFetchCache, WebFetchError,
};

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

#[derive(Clone, Debug)]
pub struct WebFetcherConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_redirects: usize,
    pub max_response_bytes: usize,
    pub user_agent: String,
    pub cache: CacheConfig,
}

impl Default for WebFetcherConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            user_agent: "WarpinHarnessFetch/0.1".to_owned(),
            cache: CacheConfig::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRequest {
    pub url: String,
    #[serde(default)]
    pub bypass_cache: bool,
}

pub struct WebFetcher {
    config: WebFetcherConfig,
    guard: SsrfGuard,
    client: reqwest::Client,
    pipeline: ContentPipeline,
    cache: Arc<TenantFetchCache>,
}

impl WebFetcher {
    pub fn new(config: WebFetcherConfig) -> Result<Self, WebFetchError> {
        Self::with_guard(config, SsrfGuard::new())
    }

    fn with_guard(config: WebFetcherConfig, guard: SsrfGuard) -> Result<Self, WebFetchError> {
        let resolver = Arc::new(SsrfDnsResolver::new(guard.clone()));
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(config.user_agent.clone())
            .dns_resolver(resolver)
            .build()
            .map_err(|e| WebFetchError::Http(format!("failed to build HTTP client: {e}")))?;

        let cache = Arc::new(TenantFetchCache::new(config.cache));
        Ok(Self {
            config,
            guard,
            client,
            pipeline: ContentPipeline::new(),
            cache,
        })
    }

    pub fn config(&self) -> &WebFetcherConfig {
        &self.config
    }

    pub fn guard(&self) -> &SsrfGuard {
        &self.guard
    }

    pub fn pipeline(&self) -> &ContentPipeline {
        &self.pipeline
    }

    pub fn cache(&self) -> &TenantFetchCache {
        &self.cache
    }

    pub async fn fetch(
        &self,
        ctx: &ToolContext,
        req: &FetchRequest,
    ) -> Result<ExtractedPage, WebFetchError> {
        if ctx.cancel.is_cancelled() {
            return Err(WebFetchError::Cancelled);
        }

        let requested_url = Url::parse(req.url.trim())
            .map_err(|e| WebFetchError::InvalidUrl(format!("invalid URL '{}': {e}", req.url)))?;
        self.guard.validate_url(&requested_url)?;

        let cache_tenant = ctx.tenant_id.as_deref();
        if !req.bypass_cache
            && let Some(tenant_id) = cache_tenant
            && let Some(cached) = self.cache.get(tenant_id, requested_url.as_str())
        {
            return Ok(cached);
        }

        let mut current_url = requested_url.clone();
        let max_hops = self.config.max_redirects.min(DEFAULT_MAX_REDIRECTS);

        for hop in 0..=max_hops {
            if ctx.cancel.is_cancelled() {
                return Err(WebFetchError::Cancelled);
            }
            self.guard.validate_url(&current_url)?;

            let send_fut = self.client.get(current_url.clone()).send();
            let response = tokio::select! {
                _ = ctx.cancel.cancelled() => return Err(WebFetchError::Cancelled),
                res = send_fut => res.map_err(map_reqwest_error)?,
            };

            let status = response.status();
            if status.is_redirection() {
                if hop >= max_hops {
                    return Err(WebFetchError::TooManyRedirects { max_hops });
                }
                let loc = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        WebFetchError::Http(format!(
                            "redirect {} missing Location header",
                            status.as_u16()
                        ))
                    })?;
                let next_url = current_url.join(loc.trim()).map_err(|e| {
                    WebFetchError::InvalidUrl(format!("invalid redirect Location: {e}"))
                })?;
                self.guard.validate_url(&next_url)?;
                current_url = next_url;
                continue;
            }

            let status_code = status.as_u16();
            let headers = response.headers().clone();

            // Check Content-Length upfront if provided
            if let Some(len) = response.content_length()
                && len as usize > self.config.max_response_bytes
            {
                return Err(WebFetchError::ResponseTooLarge {
                    max_bytes: self.config.max_response_bytes,
                });
            }

            // Stream body with hard byte cap + cancellation
            let mut body = Vec::new();
            let mut stream = response.bytes_stream();
            while let Some(chunk_res) = tokio::select! {
                _ = ctx.cancel.cancelled() => return Err(WebFetchError::Cancelled),
                item = stream.next() => item,
            } {
                let chunk = chunk_res.map_err(map_reqwest_error)?;
                if body.len().saturating_add(chunk.len()) > self.config.max_response_bytes {
                    return Err(WebFetchError::ResponseTooLarge {
                        max_bytes: self.config.max_response_bytes,
                    });
                }
                body.extend_from_slice(&chunk);
            }

            let extracted = self.pipeline.process_response(
                &requested_url,
                &current_url,
                status_code,
                &headers,
                &body,
            );

            if extracted.status == FetchOutcomeStatus::Ok
                && let Some(tenant_id) = cache_tenant
            {
                self.cache
                    .put(tenant_id, requested_url.as_str(), extracted.clone());
            }

            return Ok(extracted);
        }

        Err(WebFetchError::TooManyRedirects { max_hops })
    }
}

pub(crate) fn map_reqwest_error(err: reqwest::Error) -> WebFetchError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(cur) = source {
        if let Some(ssrf) = cur.downcast_ref::<WebFetchError>() {
            return match ssrf {
                WebFetchError::SsrfBlocked { target, reason } => WebFetchError::SsrfBlocked {
                    target: target.clone(),
                    reason: reason.clone(),
                },
                WebFetchError::InvalidUrl(m) => WebFetchError::InvalidUrl(m.clone()),
                WebFetchError::TooManyRedirects { max_hops } => WebFetchError::TooManyRedirects {
                    max_hops: *max_hops,
                },
                WebFetchError::ResponseTooLarge { max_bytes } => WebFetchError::ResponseTooLarge {
                    max_bytes: *max_bytes,
                },
                WebFetchError::Cancelled => WebFetchError::Cancelled,
                WebFetchError::Http(m) => WebFetchError::Http(m.clone()),
                WebFetchError::Provider { provider, message } => WebFetchError::Provider {
                    provider: provider.clone(),
                    message: message.clone(),
                },
            };
        }
        source = cur.source();
    }
    WebFetchError::Http(err.to_string())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{
        Router,
        http::{HeaderMap, HeaderValue, StatusCode},
        response::IntoResponse,
        routing::get,
    };
    use warpin_harness_core::TrustBoundary;

    use super::*;
    use crate::ssrf::TestDnsHook;

    struct RebindDnsHook {
        calls: AtomicUsize,
    }

    impl TestDnsHook for RebindDnsHook {
        fn resolve_host(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // First resolution returns private IP (simulating DNS rebind to 10.0.0.5 at connect time)
                Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))])
            } else {
                Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))])
            }
        }
    }

    #[tokio::test]
    async fn dns_rebinding_to_private_ip_is_blocked_at_connection_layer() {
        let hook = Arc::new(RebindDnsHook {
            calls: AtomicUsize::new(0),
        });
        let guard = SsrfGuard::with_test_dns_hook(hook);
        let fetcher = WebFetcher::with_guard(WebFetcherConfig::default(), guard).unwrap();
        let ctx = ToolContext::default().with_tenant_id("t1");

        let err = fetcher
            .fetch(
                &ctx,
                &FetchRequest {
                    url: "http://rebind.attacker.example/steal".into(),
                    bypass_cache: false,
                },
            )
            .await
            .expect_err("DNS rebinding must be blocked at connection layer");
        assert!(
            matches!(err, WebFetchError::SsrfBlocked { .. }),
            "expected SsrfBlocked, got {err:?}"
        );
    }

    #[tokio::test]
    async fn redirect_to_loopback_and_excessive_redirect_hops_are_blocked() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        let app = Router::new()
            .route(
                "/article",
                get(move || {
                    let h = Arc::clone(&hits_clone);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        (
                            [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                            "<html><head><title>Loopback Mock</title></head><body><article><h1>Hello</h1><p>Safe text</p></article></body></html>",
                        )
                    }
                }),
            )
            .route(
                "/redirect-to-internal",
                get(|| async {
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        axum::http::header::LOCATION,
                        HeaderValue::from_static("http://127.0.0.1:8080/admin"),
                    );
                    (StatusCode::FOUND, headers)
                }),
            )
            .route(
                "/hop1",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/hop2")],
                    )
                }),
            )
            .route(
                "/hop2",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/hop3")],
                    )
                }),
            )
            .route(
                "/hop3",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/hop4")],
                    )
                }),
            )
            .route(
                "/hop4",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/hop5")],
                    )
                }),
            )
            .route(
                "/hop5",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/hop6")],
                    )
                }),
            )
            .route(
                "/hop6",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "/article")],
                    )
                }),
            )
            .route(
                "/huge",
                get(|| async { "x".repeat(2048).into_response() }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let guard = SsrfGuard::with_loopback_override("public-test.example", addr);
        let cfg = WebFetcherConfig {
            max_response_bytes: 1024,
            ..Default::default()
        };
        let fetcher = WebFetcher::with_guard(cfg, guard).unwrap();

        let ctx_a = ToolContext::default().with_tenant_id("tenant-a");
        let ctx_b = ToolContext::default().with_tenant_id("tenant-b");

        // 1. Clean fetch + tenant-scoped cache hit for A, cache miss for B
        let url_article = format!("http://public-test.example:{}/article", addr.port());
        let p1 = fetcher
            .fetch(
                &ctx_a,
                &FetchRequest {
                    url: url_article.clone(),
                    bypass_cache: false,
                },
            )
            .await
            .expect("clean fetch");
        assert_eq!(p1.status, FetchOutcomeStatus::Ok);
        assert_eq!(p1.trust_boundary, TrustBoundary::UntrustedExternal);
        assert!(!p1.from_cache);
        assert!(p1.markdown.as_deref().unwrap().contains("Safe text"));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Tenant A second fetch hits cache (no extra HTTP call)
        let p1_cached = fetcher
            .fetch(
                &ctx_a,
                &FetchRequest {
                    url: url_article.clone(),
                    bypass_cache: false,
                },
            )
            .await
            .expect("cached fetch");
        assert!(p1_cached.from_cache);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Tenant B MUST NOT hit Tenant A's cache
        let p2 = fetcher
            .fetch(
                &ctx_b,
                &FetchRequest {
                    url: url_article,
                    bypass_cache: false,
                },
            )
            .await
            .expect("tenant b fetch");
        assert!(!p2.from_cache);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // 2. 302 redirect to http://127.0.0.1:8080/admin MUST be blocked on hop 2
        let redir_err = fetcher
            .fetch(
                &ctx_a,
                &FetchRequest {
                    url: format!(
                        "http://public-test.example:{}/redirect-to-internal",
                        addr.port()
                    ),
                    bypass_cache: true,
                },
            )
            .await
            .expect_err("redirect to loopback must fail");
        assert!(matches!(redir_err, WebFetchError::SsrfBlocked { .. }));

        // 3. >5 redirect hops MUST be blocked
        let hops_err = fetcher
            .fetch(
                &ctx_a,
                &FetchRequest {
                    url: format!("http://public-test.example:{}/hop1", addr.port()),
                    bypass_cache: true,
                },
            )
            .await
            .expect_err(">5 hops must fail");
        assert!(matches!(
            hops_err,
            WebFetchError::TooManyRedirects { max_hops: 5 }
        ));

        // 4. Response exceeding max_response_bytes is rejected
        let big_err = fetcher
            .fetch(
                &ctx_a,
                &FetchRequest {
                    url: format!("http://public-test.example:{}/huge", addr.port()),
                    bypass_cache: true,
                },
            )
            .await
            .expect_err("oversized body must fail");
        assert!(matches!(
            big_err,
            WebFetchError::ResponseTooLarge { max_bytes: 1024 }
        ));
    }
}
