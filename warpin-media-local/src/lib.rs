//! Open local heavy-media probe and windowed read engine for the Warpin Harness SDK.
//!
//! Combines:
//! - Zero-dependency macOS native backend (`AVFoundation`, `CoreGraphics`, `ImageIO`, `PDFKit`)
//! - Cross-platform `ffmpeg`/`ffprobe` fallback backend
//! - Pluggable `TranscriptProvider` (defaulting cleanly to `UnconfiguredTranscriptProvider`)
//! - SSRF-safe bounded remote presigned & public direct video fetching into auto-deleted RAII temp files
//! - Bounded HLS `.m3u8` windowed fetching with Fail-Closed DRM protection
//! - Unified `LocalMediaEngine` returning `warpin_content_extract::ExtractResult`

pub mod engine;
pub mod error;
pub mod ffmpeg_backend;
pub mod hls;
#[cfg(target_os = "macos")]
pub mod macos_backend;
pub mod remote;
pub mod transcript;
pub mod types;

pub use engine::{
    DEFAULT_MAX_INLINE_AUDIO_BYTES, LocalMediaConfig, LocalMediaEngine, PublicVideoReadRequest,
    read_public_video_url,
};
pub use error::MediaLocalError;
pub use ffmpeg_backend::{DEFAULT_FFMPEG_TIMEOUT, FfmpegBackend, FfmpegBinaries, FfmpegConfig};
pub use hls::{
    FetchedHlsWindow, HARD_HLS_MAX_BYTES, HARD_HLS_MAX_SEGMENTS, HARD_HLS_PLAYLIST_MAX_BYTES,
    HARD_HLS_WINDOW_MS, HlsContainerFormat, HlsWindowConfig, fetch_hls_window_to_temp,
    fetch_hls_window_to_temp_with_config,
};
pub use remote::{
    DEFAULT_PUBLIC_VIDEO_MAX_BYTES, DEFAULT_PUBLIC_VIDEO_MAX_REDIRECTS,
    DEFAULT_REMOTE_CONNECT_TIMEOUT, DEFAULT_REMOTE_MAX_REDIRECTS, DEFAULT_REMOTE_REQUEST_TIMEOUT,
    HARD_REMOTE_MAX_BYTES, PublicVideoFetchConfig, RemoteFetchConfig, TempMediaFile,
    fetch_public_video_url_to_temp, fetch_public_video_url_to_temp_with_config,
    fetch_remote_media_to_temp, fetch_remote_media_to_temp_with_config,
    is_blocked_resolved_ip_for_desktop_hostname,
};
pub use transcript::{TranscriptProvider, UnconfiguredTranscriptProvider};
pub use types::{
    AudioProbe, AudioSlice, ExtractedFrame, MEDIA_DIM_HIGH, MEDIA_DIM_LOW, MEDIA_DIM_MEDIUM,
    MediaBackendKind, PdfVisionProbe, RenderedPdfPage, TranscriptResult, TranscriptSegment,
    TranscriptStatus, VideoProbe, max_dim_for_resolution,
};
