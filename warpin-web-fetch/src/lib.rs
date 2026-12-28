//! Controlled web search providers, connection-layer SSRF guard, HTML-to-Markdown extraction,
//! and tenant-scoped LRU caching for the Warpin Harness SDK.

mod cache;
mod error;
mod fetcher;
mod harness_tool;
mod pipeline;
mod search;
mod ssrf;
pub mod video_url;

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
pub use ssrf::{
    SsrfDnsResolver, SsrfGuard, is_blocked_host, is_blocked_ip, is_rfc2544_fake_ip,
};
pub use video_url::{
    DEFAULT_DIRECT_PROBE_BYTES, DEFAULT_HLS_PLAYLIST_MAX_BYTES, DEFAULT_MAX_SUBTITLE_TRACKS,
    DEFAULT_MAX_TRANSCRIPT_CHARS, DEFAULT_SUBTITLE_MAX_BYTES, DEFAULT_VIDEO_HTML_MAX_BYTES,
    HlsByteRange, HlsMapInit, HlsSegment, HlsVariant, ParsedHlsPlaylist, PublicVideoInspectConfig,
    PublicVideoInspection, PublicVideoSubtitleTrack, PublicVideoUrlKind, SubtitleCue,
    VideoBlockedReason, detect_video_access_block, inspect_public_video_url, is_valid_video_magic,
    parse_hls_playlist, parse_iso8601_duration_ms, parse_srt, parse_webvtt, select_hls_variant,
};
