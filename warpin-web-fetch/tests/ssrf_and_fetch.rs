use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::Query,
    http::StatusCode,
    routing::{get, post},
};
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use url::Url;
use warpin_harness_core::{HarnessRegistry, ToolContext, ToolStatus, TrustBoundary};
use warpin_web_fetch::{
    BochaSearchProvider, BraveSearchProvider, CacheConfig, ContentPipeline, ExtractedPage,
    FallbackSearchProvider, FetchOutcomeStatus, FetchRequest, SearchProvider, SearchRecency,
    SearchRequest, SearxngSearchProvider, SsrfGuard, TavilySearchProvider, TenantFetchCache,
    WebFetchError, WebFetchTool, WebFetcher, WebFetcherConfig, WebSearchTool, is_blocked_host,
    is_blocked_ip,
};

#[test]
fn ssrf_guard_blocks_loopback_private_link_local_metadata_ipv6_and_internal_suffixes() {
    let blocked_ips = [
        "127.0.0.1",
        "127.255.255.254",
        "0.0.0.0",
        "10.0.0.1",
        "10.255.1.2",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.5",
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::1",
        "::ffff:0:127.0.0.1",
        "2002:7f00:0001::",
        "100::1",
        "2001::1",
        "2001:2::1",
    ];
    for raw in blocked_ips {
        let ip: IpAddr = raw.parse().expect("valid ip");
        assert!(is_blocked_ip(ip), "expected blocked IP: {raw}");
    }

    let allowed_ips = [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    ];
    for raw in allowed_ips {
        let ip: IpAddr = raw.parse().expect("valid ip");
        assert!(!is_blocked_ip(ip), "expected public IP allowed: {raw}");
    }

    let blocked_hosts = [
        "localhost",
        "api.localhost",
        "printer.local",
        "metadata.google.internal",
        "db.internal",
        "control.default.svc.cluster.local",
        "127.0.0.1",
        "169.254.169.254",
        "fe80::1%eth0",
        "[fe80::1%25eth0]",
        "127.1",
        "10.1",
        "169.254.43518",
        "0177.0.0.1",
        "0x7f.1",
        "2130706433",
    ];
    for h in blocked_hosts {
        assert!(is_blocked_host(h), "expected blocked host: {h}");
    }
    assert!(!is_blocked_host("docs.rs"));
    assert!(!is_blocked_host("example.org"));

    let guard = SsrfGuard::new();
    let blocked_urls = [
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:9000/",
        "http://[fc00::1]/secret",
        "http://10.1.2.3/internal",
        "http://172.16.0.1/metrics",
        "http://192.168.1.1/router",
        "http://service.default.svc.cluster.local/api",
        "http://host.local/status",
        "http://vault.internal/v1",
        "file:///etc/passwd",
        "ftp://example.com/a",
    ];
    for raw in blocked_urls {
        let url = Url::parse(raw).expect("parse url");
        assert!(
            matches!(
                guard.validate_url(&url),
                Err(WebFetchError::SsrfBlocked { .. })
            ),
            "expected SsrfBlocked for {raw}"
        );
    }
}

#[tokio::test]
async fn web_fetcher_rejects_ssrf_urls_before_connecting() {
    let fetcher = WebFetcher::new(WebFetcherConfig::default()).expect("fetcher");
    let ctx = ToolContext::default().with_tenant_id("tenant-a");

    for raw in [
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/",
        "http://control.svc.cluster.local/health",
    ] {
        let res = fetcher
            .fetch(
                &ctx,
                &FetchRequest {
                    url: raw.to_owned(),
                    bypass_cache: false,
                },
            )
            .await;
        assert!(
            matches!(res, Err(WebFetchError::SsrfBlocked { .. })),
            "expected SsrfBlocked for {raw}, got {res:?}"
        );
    }
}

#[test]
fn content_pipeline_extracts_clean_markdown_and_detects_auth_and_bot_challenges() {
    let pipeline = ContentPipeline::new();
    let url = Url::parse("https://docs.example.org/guide").unwrap();

    // Clean article with scripts/styles/nav/ads stripped
    let html = r#"
    <html>
      <head>
        <title>Harness SDK Guide</title>
        <style>body { color: red; }</style>
        <script>alert('xss')</script>
      </head>
      <body>
        <nav><a href="/home">Home</a><a href="/pricing">Pricing</a></nav>
        <div class="cookie-banner">Accept all cookies</div>
        <article>
          <h1>Getting Started</h1>
          <p>Use <a href="/docs/core">warpin-harness-core</a> to register tools.</p>
          <ul>
            <li>Pure Rust extraction</li>
            <li>Connection-layer SSRF guard</li>
          </ul>
          <pre><code>cargo test --workspace</code></pre>
        </article>
        <footer>Copyright 2026</footer>
      </body>
    </html>
    "#;
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    let page = pipeline.process_response(&url, &url, 200, &headers, html.as_bytes());
    assert_eq!(page.status, FetchOutcomeStatus::Ok);
    assert_eq!(page.trust_boundary, TrustBoundary::UntrustedExternal);
    assert_eq!(page.title.as_deref(), Some("Harness SDK Guide"));
    let md = page.markdown.as_deref().unwrap();
    assert!(md.contains("# Getting Started"));
    assert!(md.contains("[warpin-harness-core](https://docs.example.org/docs/core)"));
    assert!(md.contains("- Pure Rust extraction"));
    assert!(md.contains("cargo test --workspace"));
    assert!(!md.contains("alert('xss')"));
    assert!(!md.contains("color: red"));
    assert!(!md.contains("Accept all cookies"));
    assert!(!md.contains("Copyright 2026"));

    // HTTP 401 -> auth_required
    let auth_page = pipeline.process_response(&url, &url, 401, &headers, b"Unauthorized");
    assert_eq!(auth_page.status, FetchOutcomeStatus::AuthRequired);
    assert_eq!(
        serde_json::to_string(&auth_page.status).unwrap(),
        "\"auth_required\""
    );

    // HTTP 403 Cloudflare challenge -> bot_challenge (never bypassed)
    let mut cf_headers = HeaderMap::new();
    cf_headers.insert("content-type", HeaderValue::from_static("text/html"));
    cf_headers.insert("cf-mitigated", HeaderValue::from_static("challenge"));
    let bot_page = pipeline.process_response(
        &url,
        &url,
        403,
        &cf_headers,
        b"<html><head><title>Just a moment...</title></head><body>Verify you are human</body></html>",
    );
    assert_eq!(bot_page.status, FetchOutcomeStatus::BotChallenge);
    assert_eq!(
        serde_json::to_string(&bot_page.status).unwrap(),
        "\"bot_challenge\""
    );
}

#[test]
fn tenant_fetch_cache_isolates_tenants_and_respects_ttl() {
    let cache = TenantFetchCache::new(CacheConfig {
        capacity: 16,
        ttl: Duration::from_secs(60),
    });
    let page = ExtractedPage {
        status: FetchOutcomeStatus::Ok,
        requested_url: "https://example.org/doc".into(),
        final_url: "https://example.org/doc".into(),
        http_status: 200,
        media_type: "text/html".into(),
        title: Some("Tenant A Secret Doc".into()),
        markdown: Some("Hello A".into()),
        challenge_reason: None,
        raw_bytes: None,
        fetched_at: Utc::now(),
        trust_boundary: TrustBoundary::UntrustedExternal,
        from_cache: false,
    };

    cache.put("tenant-a", "https://example.org/doc", page);
    let hit_a = cache.get("tenant-a", "https://example.org/doc");
    assert!(hit_a.is_some());
    assert!(hit_a.unwrap().from_cache);
    // Tenant B MUST NEVER hit Tenant A's cached entry
    assert!(cache.get("tenant-b", "https://example.org/doc").is_none());

    // Zero-TTL cache never serves stale entries; capacity=1 evicts LRU entry
    let lru_cache = TenantFetchCache::new(CacheConfig {
        capacity: 1,
        ttl: Duration::from_secs(60),
    });
    let page2 = ExtractedPage {
        status: FetchOutcomeStatus::Ok,
        requested_url: "https://example.org/1".into(),
        final_url: "https://example.org/1".into(),
        http_status: 200,
        media_type: "text/html".into(),
        title: None,
        markdown: Some("one".into()),
        challenge_reason: None,
        raw_bytes: None,
        fetched_at: Utc::now(),
        trust_boundary: TrustBoundary::UntrustedExternal,
        from_cache: false,
    };
    let mut page3 = page2.clone();
    page3.requested_url = "https://example.org/2".into();
    lru_cache.put("t1", "https://example.org/1", page2);
    lru_cache.put("t1", "https://example.org/2", page3);
    assert!(lru_cache.get("t1", "https://example.org/1").is_none());
    assert!(lru_cache.get("t1", "https://example.org/2").is_some());
}

#[tokio::test]
async fn all_four_search_providers_parse_mock_responses_and_fallback_works() {
    let app = Router::new()
        .route(
            "/v1/web-search",
            post(|Json(body): Json<Value>| async move {
                let q = body["query"].as_str().unwrap_or("");
                Json(json!({
                    "data": {
                        "webPages": {
                            "value": [{
                                "name": format!("Bocha result for {q}"),
                                "url": "https://bocha.example.org/1",
                                "summary": "Bocha summary snippet",
                                "datePublished": "2026-12-20",
                                "siteName": "BochaDocs"
                            }]
                        }
                    }
                }))
            }),
        )
        .route(
            "/search",
            post(|Json(body): Json<Value>| async move {
                let q = body["query"].as_str().unwrap_or("");
                Json(json!({
                    "results": [{
                        "title": format!("Tavily result for {q}"),
                        "url": "https://tavily.example.org/1",
                        "content": "Tavily snippet",
                        "score": 0.95,
                        "published_date": "2026-12-21"
                    }]
                }))
            })
            .get(
                |Query(params): Query<std::collections::HashMap<String, String>>| async move {
                    let q = params.get("q").cloned().unwrap_or_default();
                    Json(json!({
                        "results": [{
                            "title": format!("SearXNG result for {q}"),
                            "url": "https://searx.example.org/1",
                            "content": "SearXNG snippet",
                            "publishedDate": "2026-12-22",
                            "score": 0.88
                        }]
                    }))
                },
            ),
        )
        .route(
            "/res/v1/web/search",
            get(
                |Query(params): Query<std::collections::HashMap<String, String>>| async move {
                    let q = params.get("q").cloned().unwrap_or_default();
                    Json(json!({
                        "web": {
                            "results": [{
                                "title": format!("Brave result for {q}"),
                                "url": "https://brave.example.org/1",
                                "description": "Brave snippet",
                                "age": "2 days ago"
                            }]
                        }
                    }))
                },
            ),
        )
        .route(
            "/broken/v1/web-search",
            post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let req = SearchRequest {
        query: "rust harness".into(),
        max_results: 3,
        recency: Some(SearchRecency::Week),
        domain_filter: None,
    };

    let bocha = BochaSearchProvider::new("secret-bocha-key").with_base_url(&base);
    assert!(!format!("{bocha:?}").contains("secret-bocha-key"));
    assert!(format!("{bocha:?}").contains("[REDACTED]"));
    let r = bocha.search(&req).await.expect("bocha");
    assert_eq!(r.provider, "bocha");
    assert_eq!(r.trust_boundary, TrustBoundary::UntrustedExternal);
    assert_eq!(r.hits[0].url, "https://bocha.example.org/1");

    let tavily = TavilySearchProvider::new("secret-tavily-key").with_base_url(&base);
    assert!(!format!("{tavily:?}").contains("secret-tavily-key"));
    assert!(format!("{tavily:?}").contains("[REDACTED]"));
    let r = tavily.search(&req).await.expect("tavily");
    assert_eq!(r.provider, "tavily");
    assert_eq!(r.hits[0].url, "https://tavily.example.org/1");

    let brave = BraveSearchProvider::new("secret-brave-key").with_base_url(&base);
    assert!(!format!("{brave:?}").contains("secret-brave-key"));
    assert!(format!("{brave:?}").contains("[REDACTED]"));
    let r = brave.search(&req).await.expect("brave");
    assert_eq!(r.provider, "brave");
    assert_eq!(r.hits[0].url, "https://brave.example.org/1");

    let searx = SearxngSearchProvider::new(&base);
    let r = searx.search(&req).await.expect("searxng");
    assert_eq!(r.provider, "searxng");
    assert_eq!(r.hits[0].url, "https://searx.example.org/1");

    // Fallback provider degrades cleanly when first provider fails
    let broken = Arc::new(BochaSearchProvider::new("k").with_base_url(format!("{base}/broken")));
    let backup = Arc::new(SearxngSearchProvider::new(&base));
    let fallback = FallbackSearchProvider::new(vec![broken, backup]);
    let r = fallback.search(&req).await.expect("fallback");
    assert_eq!(r.provider, "searxng");

    // HarnessTool adapter registration and execution
    let mut registry = HarnessRegistry::from_enable_flag("web");
    registry
        .register(Arc::new(WebSearchTool::new(Arc::new(
            SearxngSearchProvider::new(&base),
        ))))
        .expect("register web.search");
    registry
        .register(Arc::new(WebFetchTool::new(Arc::new(
            WebFetcher::new(WebFetcherConfig::default()).unwrap(),
        ))))
        .expect("register web.fetch_url");

    let out = registry
        .execute(
            "web.search",
            &ToolContext::default().with_tenant_id("t1"),
            json!({"query": "rust harness", "max_results": 2}),
        )
        .await
        .expect("web.search tool");
    assert_eq!(out.status, ToolStatus::Ok);
    assert_eq!(out.trust_boundary, TrustBoundary::UntrustedExternal);

    // WebFetchTool enforces SSRF guard through HarnessRegistry
    let ssrf_err = registry
        .execute(
            "web.fetch_url",
            &ToolContext::default().with_tenant_id("t1"),
            json!({"url": "http://169.254.169.254/latest/meta-data"}),
        )
        .await;
    assert!(matches!(
        ssrf_err,
        Err(warpin_harness_core::HarnessError::PolicyDenied { ref code, .. }) if code == "SSRF_BLOCKED"
    ));
}
