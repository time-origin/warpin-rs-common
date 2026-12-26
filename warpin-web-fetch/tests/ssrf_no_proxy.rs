use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use warpin_harness_core::ToolContext;
use warpin_web_fetch::{FetchRequest, WebFetchError, WebFetcher, WebFetcherConfig};

/// Runs in its own OS test process (`tests/ssrf_no_proxy.rs`) and sets proxy env vars
/// BEFORE spawning the Tokio runtime so there is zero concurrent env mutation.
#[test]
fn env_proxy_cannot_bypass_ssrf_guard() {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock proxy");
    std_listener.set_nonblocking(true).expect("nonblocking");
    let proxy_addr = std_listener.local_addr().expect("proxy addr");
    let proxy_url = format!("http://{proxy_addr}");

    // SAFETY: single-threaded process before runtime startup.
    unsafe {
        std::env::set_var("HTTP_PROXY", &proxy_url);
        std::env::set_var("HTTPS_PROXY", &proxy_url);
        std::env::set_var("ALL_PROXY", &proxy_url);
        std::env::set_var("http_proxy", &proxy_url);
        std::env::set_var("https_proxy", &proxy_url);
        std::env::set_var("all_proxy", &proxy_url);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build runtime");

    rt.block_on(async move {
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&proxy_hits);

        let listener = tokio::net::TcpListener::from_std(std_listener).expect("tokio listener");
        let proxy_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nLEAKED",
                )
                .await;
            }
        });

        let fetcher = WebFetcher::new(WebFetcherConfig::default()).expect("fetcher");
        let ctx = ToolContext::default().with_tenant_id("tenant-proxy-test");

        // 1. Metadata / loopback URLs are rejected before any connection
        let meta_err = fetcher
            .fetch(
                &ctx,
                &FetchRequest {
                    url: "http://169.254.169.254/latest/meta-data".into(),
                    bypass_cache: true,
                },
            )
            .await
            .expect_err("metadata URL must be blocked");
        assert!(matches!(meta_err, WebFetchError::SsrfBlocked { .. }));

        // 2. Unresolvable external domain MUST NOT be forwarded to HTTP_PROXY (which would return 200 LEAKED!)
        let non_existent = fetcher
            .fetch(
                &ctx,
                &FetchRequest {
                    url: "http://nonexistent.invalid/secret".into(),
                    bypass_cache: true,
                },
            )
            .await;
        assert!(
            non_existent.is_err(),
            "WebFetcher must ignore HTTP_PROXY; got {non_existent:?}"
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "mock HTTP_PROXY must receive zero connections when no_proxy() is enforced"
        );

        proxy_task.abort();
    });
}
