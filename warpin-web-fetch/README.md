# warpin-web-fetch

Controlled web search and SSRF-hardened web fetching for the Warpin Harness SDK:

- `SearchProvider` trait with `BochaSearchProvider`, `TavilySearchProvider`, `BraveSearchProvider`, and `SearxngSearchProvider`
- Connection-layer `SsrfGuard` with custom `reqwest::dns::Resolve` blocking loopback, private, link-local, cloud metadata (`169.254.169.254`), IPv6 private/loopback, and internal suffixes, plus `<= 5`-hop redirect re-validation
- `ContentPipeline`: HTML cleanup, Readability-style Markdown conversion, and compliant `auth_required` / `bot_challenge` detection
- Tenant-scoped LRU cache and `HarnessTool` adapters (`web.search`, `web.fetch_url`)
