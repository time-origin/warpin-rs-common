//! Controlled web search providers, connection-layer SSRF guard, HTML-to-Markdown extraction,
//! and tenant-scoped LRU caching for the Warpin Harness SDK.

mod cache;
mod error;
mod fetcher;
mod harness_tool;
mod pipeline;
mod search;
mod ssrf;

pub use cache::{CacheConfig, TenantFetchCache};
pub use error::WebFetchError;
pub use fetcher::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_REDIRECTS, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_REQUEST_TIMEOUT, FetchRequest, WebFetcher, WebFetcherConfig,
};
pub use harness_tool::{WebFetchTool, WebSearchTool};
pub use pipeline::{ContentPipeline, ExtractedPage, FetchOutcomeStatus};
pub use search::{
    BochaSearchProvider, BraveSearchProvider, FallbackSearchProvider, SearchHit, SearchProvider,
    SearchRecency, SearchRequest, SearchResponse, SearxngSearchProvider, TavilySearchProvider,
};
pub use ssrf::{SsrfDnsResolver, SsrfGuard, is_blocked_host, is_blocked_ip};
