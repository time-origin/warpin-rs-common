//! Unified `LocalMediaEngine` orchestrating macOS native (`AVFoundation`/`PDFKit`),
//! cross-platform `ffmpeg`/`ffprobe`, `warpin-content-extract`, and pluggable `TranscriptProvider`.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use url::Url;
use warpin_content_extract::{
    ExtractInput, ExtractResult, ExtractStatus, ExtractorRegistry, SniffResult, sniff_media_type,
};
use warpin_harness_core::{
    AttachmentKind, AudioWindowOptions, DEFAULT_AUDIO_WINDOW_MS, DEFAULT_DOCUMENT_WINDOW_PAGES,
    DEFAULT_VIDEO_MAX_FRAMES, DocumentLayer, DocumentWindowOptions, HARD_AUDIO_MAX_WINDOW_MS,
    HARD_DOCUMENT_MAX_PAGES, HARD_VIDEO_MAX_FRAMES, MAX_VIDEO_FPS, MediaResolution, MultimodalPart,
    ProbeMetadata, ReadWindowOptions, ToolContext, VideoLayer, VideoWindowOptions,
};
use warpin_web_fetch::{
    PublicVideoInspectConfig, PublicVideoUrlKind, VideoBlockedReason, inspect_public_video_url,
};

use crate::error::MediaLocalError;
use crate::ffmpeg_backend::{FfmpegBackend, FfmpegConfig};
use crate::hls::{HARD_HLS_WINDOW_MS, HlsWindowConfig, fetch_hls_window_to_temp_with_config};
#[cfg(target_os = "macos")]
use crate::macos_backend;
use crate::remote::{PublicVideoFetchConfig, fetch_public_video_url_to_temp_with_config};
use crate::transcript::{TranscriptProvider, UnconfiguredTranscriptProvider};
use crate::types::{
    AudioProbe, AudioSlice, ExtractedFrame, MediaBackendKind, PdfVisionProbe, RenderedPdfPage,
    TranscriptResult, TranscriptStatus, VideoProbe, max_dim_for_resolution,
};

/// Maximum inline audio slice bytes embedded in `MultimodalPart::InputAudio` (`10 MiB`).
pub const DEFAULT_MAX_INLINE_AUDIO_BYTES: usize = 10 * 1024 * 1024;
/// Maximum file size loaded into memory for non-heavy fallback extraction (`50 MiB`).
const MAX_FALLBACK_EXTRACT_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct LocalMediaConfig {
    pub ffmpeg: FfmpegConfig,
    pub max_inline_audio_bytes: usize,
}

impl Default for LocalMediaConfig {
    fn default() -> Self {
        Self {
            ffmpeg: FfmpegConfig::default(),
            max_inline_audio_bytes: DEFAULT_MAX_INLINE_AUDIO_BYTES,
        }
    }
}

/// Request parameters for reading a bounded progressive window from a public video URL
/// (direct `.mp4`/`.mov`/`.m4v`/`.webm`/`.mkv` or HLS `.m3u8`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicVideoReadRequest {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_frames: Option<usize>,
    #[serde(default)]
    pub resolution: MediaResolution,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub include_audio: bool,
    /// Strictly `false` by default (required on cloud servers).
    #[serde(default)]
    pub allow_desktop_tun_fake_ip: bool,
}

impl PublicVideoReadRequest {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            start_ms: None,
            end_ms: None,
            fps: None,
            max_frames: None,
            resolution: MediaResolution::default(),
            max_bytes: None,
            expected_sha256: None,
            include_audio: false,
            allow_desktop_tun_fake_ip: false,
        }
    }
}

/// Unified free-function entrypoint combining bounded public video (direct or HLS `.m3u8`)
/// fetch + `LocalMediaEngine` progressive frame extraction + RAII temp cleanup.
pub async fn read_public_video_url(
    engine: &LocalMediaEngine,
    req: &PublicVideoReadRequest,
    cancel: CancellationToken,
) -> Result<ExtractResult, MediaLocalError> {
    engine.read_public_video_url(req, cancel).await
}

/// High-level local media probe and windowed read engine.
pub struct LocalMediaEngine {
    config: LocalMediaConfig,
    ffmpeg: FfmpegBackend,
    transcript_provider: Arc<dyn TranscriptProvider>,
    content_registry: ExtractorRegistry,
}

impl Default for LocalMediaEngine {
    fn default() -> Self {
        Self::new(LocalMediaConfig::default())
    }
}

impl LocalMediaEngine {
    pub fn new(config: LocalMediaConfig) -> Self {
        let ffmpeg = FfmpegBackend::new(config.ffmpeg.clone());
        Self {
            config,
            ffmpeg,
            transcript_provider: Arc::new(UnconfiguredTranscriptProvider),
            content_registry: ExtractorRegistry::default_registry(),
        }
    }

    pub fn with_transcript_provider(mut self, provider: Arc<dyn TranscriptProvider>) -> Self {
        self.transcript_provider = provider;
        self
    }

    pub fn transcript_provider(&self) -> &dyn TranscriptProvider {
        self.transcript_provider.as_ref()
    }

    pub fn preferred_video_backend(&self) -> MediaBackendKind {
        #[cfg(target_os = "macos")]
        {
            MediaBackendKind::MacOsNative
        }
        #[cfg(not(target_os = "macos"))]
        {
            if self.ffmpeg.is_available() {
                MediaBackendKind::Ffmpeg
            } else {
                MediaBackendKind::Unavailable
            }
        }
    }

    /// Probes lightweight objective metadata for any local file (video, audio, PDF, or general document).
    pub async fn probe_file(&self, path: &Path) -> Result<ProbeMetadata, MediaLocalError> {
        let (canonical, meta, sniff) = inspect_local_file(path)?;
        let file_name = canonical
            .file_name()
            .map(|s| s.to_string_lossy().into_owned());

        match sniff.attachment_kind {
            AttachmentKind::Video => {
                let vp = self.probe_video(&canonical, CancellationToken::new()).await?;
                let mut probe =
                    ProbeMetadata::new(AttachmentKind::Video, &sniff.media_type, meta.len());
                probe.file_name = file_name;
                probe.duration_ms = Some(vp.duration_ms);
                probe.width = Some(vp.width);
                probe.height = Some(vp.height);
                probe.extra = json!({
                    "nominal_fps": vp.nominal_fps,
                    "has_audio": vp.has_audio,
                    "video_codec": vp.video_codec,
                    "audio_codec": vp.audio_codec,
                    "backend": vp.backend,
                });
                Ok(probe)
            }
            AttachmentKind::Audio => {
                let ap = self.probe_audio(&canonical, CancellationToken::new()).await?;
                let mut probe =
                    ProbeMetadata::new(AttachmentKind::Audio, &sniff.media_type, meta.len());
                probe.file_name = file_name;
                probe.duration_ms = Some(ap.duration_ms);
                probe.extra = json!({
                    "channels": ap.channels,
                    "sample_rate_hz": ap.sample_rate_hz,
                    "codec": ap.codec,
                    "backend": ap.backend,
                });
                Ok(probe)
            }
            AttachmentKind::Document if sniff.media_type == "application/pdf" => {
                self.probe_pdf_metadata(&canonical, meta.len(), file_name)
                    .await
            }
            _ => {
                if meta.len() > MAX_FALLBACK_EXTRACT_BYTES {
                    return Err(MediaLocalError::FileTooLarge {
                        size_bytes: meta.len(),
                        max_bytes: MAX_FALLBACK_EXTRACT_BYTES,
                    });
                }
                let bytes = fs::read(&canonical)?;
                let probe = self
                    .content_registry
                    .probe(file_name.as_deref(), None, &bytes)?;
                Ok(probe)
            }
        }
    }

    /// Reads a strictly budgeted window of a video, audio, PDF (visual/text), or general file.
    pub async fn read_file_window(
        &self,
        path: &Path,
        window: Option<ReadWindowOptions>,
        cancel: CancellationToken,
    ) -> Result<ExtractResult, MediaLocalError> {
        if cancel.is_cancelled() {
            return Err(MediaLocalError::Cancelled);
        }
        let (canonical, meta, sniff) = inspect_local_file(path)?;
        let file_name = canonical
            .file_name()
            .map(|s| s.to_string_lossy().into_owned());

        match sniff.attachment_kind {
            AttachmentKind::Video => {
                let opts = match window {
                    Some(ReadWindowOptions::Video(v)) => v,
                    None => VideoWindowOptions::default(),
                    Some(_) => {
                        return Err(MediaLocalError::InvalidWindow(
                            "expected video ReadWindowOptions for video file".to_string(),
                        ));
                    }
                };
                self.read_video_window(&canonical, meta.len(), file_name, &sniff, opts, cancel)
                    .await
            }
            AttachmentKind::Audio => {
                let opts = match window {
                    Some(ReadWindowOptions::Audio(a)) => a,
                    None => AudioWindowOptions::default(),
                    Some(_) => {
                        return Err(MediaLocalError::InvalidWindow(
                            "expected audio ReadWindowOptions for audio file".to_string(),
                        ));
                    }
                };
                self.read_audio_window(&canonical, meta.len(), file_name, &sniff, opts, cancel)
                    .await
            }
            AttachmentKind::Document if sniff.media_type == "application/pdf" => {
                let opts = match window {
                    Some(ReadWindowOptions::Document(d)) => d,
                    None => DocumentWindowOptions::default(),
                    Some(_) => {
                        return Err(MediaLocalError::InvalidWindow(
                            "expected document ReadWindowOptions for PDF file".to_string(),
                        ));
                    }
                };
                self.read_pdf_window(&canonical, meta.len(), file_name, opts, cancel)
                    .await
            }
            _ => {
                if meta.len() > MAX_FALLBACK_EXTRACT_BYTES {
                    return Err(MediaLocalError::FileTooLarge {
                        size_bytes: meta.len(),
                        max_bytes: MAX_FALLBACK_EXTRACT_BYTES,
                    });
                }
                let bytes = fs::read(&canonical)?;
                let res = self.content_registry.extract(&ExtractInput {
                    file_name: file_name.as_deref(),
                    declared_mime: None,
                    bytes: &bytes,
                    window,
                })?;
                Ok(res)
            }
        }
    }

    /// Unified high-level entrypoint combining public direct video (`.mp4`/`.mov`/`.webm`)
    /// OR HLS `.m3u8` bounded fetch + progressive frame extraction + automatic RAII cleanup.
    pub async fn read_public_video_url(
        &self,
        req: &PublicVideoReadRequest,
        cancel: CancellationToken,
    ) -> Result<ExtractResult, MediaLocalError> {
        let fetch_cfg = PublicVideoFetchConfig {
            allow_desktop_tun_fake_ip: req.allow_desktop_tun_fake_ip,
            ..Default::default()
        };
        let mut hls_cfg = HlsWindowConfig {
            fetch: fetch_cfg.clone(),
            truncate_to_segment_cap: true,
            ..Default::default()
        };
        if let Some(cap) = req.max_bytes {
            hls_cfg.max_bytes = cap;
        }
        self.read_public_video_url_with_config(req, &fetch_cfg, &hls_cfg, cancel)
            .await
    }

    pub async fn read_public_video_url_with_config(
        &self,
        req: &PublicVideoReadRequest,
        fetch_config: &PublicVideoFetchConfig,
        hls_config: &HlsWindowConfig,
        cancel: CancellationToken,
    ) -> Result<ExtractResult, MediaLocalError> {
        if cancel.is_cancelled() {
            return Err(MediaLocalError::Cancelled);
        }

        let raw_fps = req.fps.unwrap_or(1.0);
        if !raw_fps.is_finite() || raw_fps <= 0.0 || raw_fps > MAX_VIDEO_FPS {
            return Err(MediaLocalError::InvalidWindow(format!(
                "video fps must be in (0, {MAX_VIDEO_FPS}]"
            )));
        }
        if req.end_ms == Some(0) {
            return Err(MediaLocalError::InvalidWindow(
                "video end_ms must be > 0".to_string(),
            ));
        }
        if let (Some(start), Some(end)) = (req.start_ms, req.end_ms)
            && end <= start
        {
            return Err(MediaLocalError::InvalidWindow(
                "video end_ms must be > start_ms".to_string(),
            ));
        }

        let effective_max_frames = req
            .max_frames
            .unwrap_or(DEFAULT_VIDEO_MAX_FRAMES)
            .clamp(1, HARD_VIDEO_MAX_FRAMES);

        let trimmed_url = req.url.trim();
        let parsed_url =
            Url::parse(trimmed_url).map_err(|err| MediaLocalError::RemoteFetchRejected {
                reason: format!("malformed remote URL: {err}"),
            })?;

        let mut layers = vec![VideoLayer::Frames, VideoLayer::Transcript];
        if req.include_audio {
            layers.push(VideoLayer::Audio);
        }

        match classify_public_video_ext(&parsed_url) {
            Some(PublicVideoTarget::Hls) => {
                self.read_public_hls_video_url(
                    trimmed_url,
                    req,
                    raw_fps,
                    effective_max_frames,
                    layers,
                    hls_config,
                    cancel,
                )
                .await
            }
            Some(PublicVideoTarget::Direct) => {
                self.read_public_direct_video_url(
                    trimmed_url,
                    req,
                    raw_fps,
                    effective_max_frames,
                    layers,
                    fetch_config,
                    cancel,
                )
                .await
            }
            None => {
                // Extensionless or web page URL: inspect metadata/headers first via warpin-web-fetch
                let inspect_cfg = PublicVideoInspectConfig {
                    allow_desktop_tun_fake_ip: fetch_config.allow_desktop_tun_fake_ip,
                    ..Default::default()
                };
                let ctx = ToolContext::default().with_cancel(cancel.clone());
                let inspection = inspect_public_video_url(&ctx, trimmed_url, &inspect_cfg)
                    .await
                    .map_err(|err| match err {
                        warpin_web_fetch::WebFetchError::Cancelled => MediaLocalError::Cancelled,
                        warpin_web_fetch::WebFetchError::SsrfBlocked { target, reason } => {
                            MediaLocalError::RemoteFetchRejected {
                                reason: format!("{target}: {reason}"),
                            }
                        }
                        other => MediaLocalError::RemoteFetchFailed {
                            detail: other.to_string(),
                        },
                    })?;

                if let Some(reason) = inspection.blocked_reason {
                    let detail = inspection
                        .blocked_detail
                        .unwrap_or_else(|| format!("video URL blocked ({reason:?})"));
                    return Err(match reason {
                        VideoBlockedReason::DrmProtected => {
                            MediaLocalError::DrmProtected { detail }
                        }
                        VideoBlockedReason::SsrfBlocked => {
                            MediaLocalError::RemoteFetchRejected { reason: detail }
                        }
                        VideoBlockedReason::ExceedsBudget => {
                            MediaLocalError::BudgetExceeded { detail }
                        }
                        VideoBlockedReason::UnsupportedMedia => {
                            MediaLocalError::UnsupportedFormat { detail }
                        }
                        VideoBlockedReason::AuthRequired
                        | VideoBlockedReason::PaywallRequired
                        | VideoBlockedReason::BotChallenge => {
                            MediaLocalError::AccessBlocked { reason, detail }
                        }
                    });
                }

                match inspection.kind {
                    PublicVideoUrlKind::HlsPlaylist => {
                        let target = inspection
                            .hls_playlist_url
                            .as_deref()
                            .unwrap_or(&inspection.resolved_url);
                        self.read_public_hls_video_url(
                            target,
                            req,
                            raw_fps,
                            effective_max_frames,
                            layers,
                            hls_config,
                            cancel,
                        )
                        .await
                    }
                    PublicVideoUrlKind::DirectVideo => {
                        let target = inspection
                            .direct_media_url
                            .as_deref()
                            .unwrap_or(&inspection.resolved_url);
                        self.read_public_direct_video_url(
                            target,
                            req,
                            raw_fps,
                            effective_max_frames,
                            layers,
                            fetch_config,
                            cancel,
                        )
                        .await
                    }
                    PublicVideoUrlKind::VideoWebPage => {
                        if let Some(hls_url) = inspection.hls_playlist_url.as_deref() {
                            self.read_public_hls_video_url(
                                hls_url,
                                req,
                                raw_fps,
                                effective_max_frames,
                                layers,
                                hls_config,
                                cancel,
                            )
                            .await
                        } else if let Some(direct_url) = inspection.direct_media_url.as_deref() {
                            self.read_public_direct_video_url(
                                direct_url,
                                req,
                                raw_fps,
                                effective_max_frames,
                                layers,
                                fetch_config,
                                cancel,
                            )
                            .await
                        } else {
                            Err(MediaLocalError::UnsupportedFormat {
                                detail: "no playable direct video or HLS stream found on video web page".to_string(),
                            })
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_public_direct_video_url(
        &self,
        target_url: &str,
        req: &PublicVideoReadRequest,
        raw_fps: f64,
        max_frames: usize,
        layers: Vec<VideoLayer>,
        fetch_config: &PublicVideoFetchConfig,
        cancel: CancellationToken,
    ) -> Result<ExtractResult, MediaLocalError> {
        let temp_media = fetch_public_video_url_to_temp_with_config(
            target_url,
            req.max_bytes,
            req.expected_sha256.as_deref(),
            cancel.clone(),
            fetch_config,
        )
        .await?;

        let (canonical, meta, sniff) = inspect_local_file(temp_media.path())?;
        let file_name = Url::parse(target_url)
            .ok()
            .and_then(|u| {
                u.path_segments()
                    .and_then(|mut s| s.next_back())
                    .map(str::to_owned)
            })
            .filter(|s| !s.is_empty())
            .or_else(|| {
                canonical
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
            });

        let opts = VideoWindowOptions {
            start_time_ms: req.start_ms,
            end_time_ms: req.end_ms,
            fps: Some(raw_fps),
            layers,
            media_resolution: req.resolution,
        };

        let mut res = self
            .read_video_window_with_cap(
                &canonical,
                meta.len(),
                file_name,
                &sniff,
                opts,
                Some(max_frames),
                cancel,
            )
            .await?;

        res.probe.sha256 = Some(temp_media.sha256().to_string());
        if let Some(obj) = res.structured.as_object_mut() {
            obj.insert("source_url".to_string(), json!(req.url));
            obj.insert("resolved_media_url".to_string(), json!(target_url));
            obj.insert("source_kind".to_string(), json!("direct_video"));
            obj.insert("max_frames".to_string(), json!(max_frames));
        }

        // Explicitly drop RAII temp file before returning so disk cleanup is immediate & deterministic.
        drop(temp_media);
        Ok(res)
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_public_hls_video_url(
        &self,
        target_url: &str,
        req: &PublicVideoReadRequest,
        raw_fps: f64,
        max_frames: usize,
        layers: Vec<VideoLayer>,
        hls_config: &HlsWindowConfig,
        cancel: CancellationToken,
    ) -> Result<ExtractResult, MediaLocalError> {
        let default_span_ms = ((max_frames as f64 / raw_fps) * 1000.0)
            .round()
            .max(1000.0) as u64;
        let max_hls_window = hls_config.max_window_ms.clamp(1, HARD_HLS_WINDOW_MS);

        let (req_start_ms, req_end_ms, mut window_clamped) = match (req.start_ms, req.end_ms) {
            (None, None) => (0, default_span_ms.min(max_hls_window), false),
            (Some(s), None) => (
                s,
                s.saturating_add(default_span_ms.min(max_hls_window)),
                false,
            ),
            (None, Some(e)) => (
                e.saturating_sub(default_span_ms.min(max_hls_window)),
                e,
                false,
            ),
            (Some(s), Some(e)) => {
                if e.saturating_sub(s) > max_hls_window {
                    (s, s.saturating_add(max_hls_window), true)
                } else {
                    (s, e, false)
                }
            }
        };

        let mut effective_hls_cfg = hls_config.clone();
        effective_hls_cfg.truncate_to_segment_cap = true;

        let hls = fetch_hls_window_to_temp_with_config(
            target_url,
            req_start_ms,
            req_end_ms,
            cancel.clone(),
            &effective_hls_cfg,
        )
        .await?;

        if hls.truncated_by_budget {
            window_clamped = true;
        }

        let effective_global_end_ms = req_end_ms.min(hls.fetched_end_ms).min(hls.total_duration_ms);
        let (canonical, meta, sniff) = inspect_local_file(hls.path())?;
        let local_probe = self.probe_video(&canonical, cancel.clone()).await?;
        let fetched_span_ms = hls.fetched_end_ms.saturating_sub(hls.fetched_start_ms);

        // Determine whether the concatenated temp file preserves absolute stream PTS/tfdt
        // (e.g. fMP4 starting at fetched_start_ms) or resets timestamps to 0ms.
        let uses_absolute_pts = hls.fetched_start_ms > 0
            && local_probe.duration_ms > fetched_span_ms.saturating_add(500)
            && req_start_ms < local_probe.duration_ms;

        let (local_start_ms, local_end_ms, ts_offset_ms) = if uses_absolute_pts {
            let ls = req_start_ms.min(local_probe.duration_ms.saturating_sub(1));
            let le = effective_global_end_ms
                .min(local_probe.duration_ms)
                .max(ls.saturating_add(1));
            (ls, le, 0u64)
        } else {
            let ls = req_start_ms.saturating_sub(hls.fetched_start_ms);
            let le_raw = effective_global_end_ms.saturating_sub(hls.fetched_start_ms);
            let le = if local_probe.duration_ms > 0 {
                le_raw.min(local_probe.duration_ms).max(ls.saturating_add(1))
            } else {
                le_raw.max(ls.saturating_add(1))
            };
            (ls, le, hls.fetched_start_ms)
        };

        let opts = VideoWindowOptions {
            start_time_ms: Some(local_start_ms),
            end_time_ms: Some(local_end_ms),
            fps: Some(raw_fps),
            layers,
            media_resolution: req.resolution,
        };

        let mut res = self
            .read_video_window_with_cap(
                &canonical,
                meta.len(),
                Some(
                    Url::parse(&hls.resolved_playlist_url)
                        .ok()
                        .and_then(|u| {
                            u.path_segments()
                                .and_then(|mut s| s.next_back())
                                .map(str::to_owned)
                        })
                        .unwrap_or_else(|| "playlist.m3u8".to_string()),
                ),
                &sniff,
                opts,
                Some(max_frames),
                cancel,
            )
            .await?;

        let actual_global_end_ms = res
            .structured
            .get("end_time_ms")
            .and_then(|v| v.as_u64())
            .map(|e| e.saturating_add(ts_offset_ms))
            .unwrap_or(effective_global_end_ms)
            .min(hls.total_duration_ms);
        let actual_global_start_ms = res
            .structured
            .get("start_time_ms")
            .and_then(|v| v.as_u64())
            .map(|s| s.saturating_add(ts_offset_ms))
            .unwrap_or(req_start_ms);

        let truncated = window_clamped
            || res.truncated
            || (hls.total_duration_ms > 0 && actual_global_end_ms < hls.total_duration_ms);
        let next_cursor = truncated.then(|| format!("time_ms:{actual_global_end_ms}"));

        res.status = if truncated {
            ExtractStatus::Truncated
        } else {
            ExtractStatus::Ok
        };
        res.truncated = truncated;
        res.next_cursor = next_cursor;
        res.probe.duration_ms = Some(hls.total_duration_ms);
        res.probe.sha256 = Some(hls.media_file.sha256().to_string());

        if let Some(obj) = res.structured.as_object_mut() {
            // Adjust frame timestamps to global stream timeline when local file started at 0ms.
            if ts_offset_ms > 0
                && let Some(frames) = obj.get_mut("frames").and_then(|v| v.as_array_mut())
            {
                for f in frames {
                    if let Some(ts) = f.get("timestamp_ms").and_then(|v| v.as_u64()) {
                        f["timestamp_ms"] = json!(ts.saturating_add(ts_offset_ms));
                    }
                }
            }
            obj.insert("source_url".to_string(), json!(req.url));
            obj.insert("source_kind".to_string(), json!("hls_playlist"));
            obj.insert("hls_playlist_url".to_string(), json!(hls.resolved_playlist_url));
            obj.insert("hls_container".to_string(), json!(hls.container));
            obj.insert("hls_segments_total".to_string(), json!(hls.total_segments));
            obj.insert("hls_segments_fetched".to_string(), json!(hls.fetched_segments));
            obj.insert("hls_fetched_start_ms".to_string(), json!(hls.fetched_start_ms));
            obj.insert("hls_fetched_end_ms".to_string(), json!(hls.fetched_end_ms));
            obj.insert("hls_init_segment_bytes".to_string(), json!(hls.init_segment_bytes));
            obj.insert("start_time_ms".to_string(), json!(actual_global_start_ms));
            obj.insert("end_time_ms".to_string(), json!(actual_global_end_ms));
            obj.insert("duration_ms".to_string(), json!(hls.total_duration_ms));
            obj.insert("max_frames".to_string(), json!(max_frames));
        }

        // Explicitly drop RAII HLS temp file before returning.
        drop(hls);
        Ok(res)
    }

    pub async fn probe_video(
        &self,
        path: &Path,
        cancel: CancellationToken,
    ) -> Result<VideoProbe, MediaLocalError> {
        #[cfg(target_os = "macos")]
        {
            let path_owned = path.to_path_buf();
            let mac_res = tokio::task::spawn_blocking(move || {
                macos_backend::probe_video_macos(&path_owned)
            })
            .await
            .map_err(|err| MediaLocalError::MediaProcessingFailed {
                backend: MediaBackendKind::MacOsNative,
                detail: format!("blocking probe task panicked: {err}"),
            })?;

            match mac_res {
                Ok(probe) => Ok(probe),
                Err(mac_err) => {
                    if self.ffmpeg.is_available() {
                        self.ffmpeg.probe_video(path, cancel).await
                    } else {
                        Err(mac_err)
                    }
                }
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.ffmpeg.probe_video(path, cancel).await
        }
    }

    pub async fn probe_audio(
        &self,
        path: &Path,
        cancel: CancellationToken,
    ) -> Result<AudioProbe, MediaLocalError> {
        #[cfg(target_os = "macos")]
        {
            let path_owned = path.to_path_buf();
            let mac_res = tokio::task::spawn_blocking(move || {
                macos_backend::probe_audio_macos(&path_owned)
            })
            .await
            .map_err(|err| MediaLocalError::MediaProcessingFailed {
                backend: MediaBackendKind::MacOsNative,
                detail: format!("blocking audio probe task panicked: {err}"),
            })?;

            match mac_res {
                Ok(probe) => Ok(probe),
                Err(mac_err) => {
                    if self.ffmpeg.is_available() {
                        self.ffmpeg.probe_audio(path, cancel).await
                    } else {
                        Err(mac_err)
                    }
                }
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.ffmpeg.probe_audio(path, cancel).await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn extract_video_frames(
        &self,
        path: &Path,
        start_ms: u64,
        end_ms: u64,
        fps: f64,
        timestamps_ms: &[u64],
        max_dim: u32,
        cancel: CancellationToken,
    ) -> Result<Vec<ExtractedFrame>, MediaLocalError> {
        if cancel.is_cancelled() {
            return Err(MediaLocalError::Cancelled);
        }

        #[cfg(target_os = "macos")]
        {
            let path_owned = path.to_path_buf();
            let ts_owned = timestamps_ms.to_vec();
            let mac_res = tokio::task::spawn_blocking(move || {
                macos_backend::extract_video_frames_macos(&path_owned, &ts_owned, max_dim)
            })
            .await
            .map_err(|err| MediaLocalError::MediaProcessingFailed {
                backend: MediaBackendKind::MacOsNative,
                detail: format!("blocking frame extraction task panicked: {err}"),
            })?;

            match mac_res {
                Ok(frames) => Ok(frames),
                Err(mac_err) => {
                    if self.ffmpeg.is_available() {
                        self.ffmpeg
                            .extract_video_frames(
                                path,
                                start_ms,
                                end_ms,
                                fps,
                                max_dim,
                                timestamps_ms.len(),
                                cancel,
                            )
                            .await
                    } else {
                        Err(mac_err)
                    }
                }
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.ffmpeg
                .extract_video_frames(
                    path,
                    start_ms,
                    end_ms,
                    fps,
                    max_dim,
                    timestamps_ms.len(),
                    cancel,
                )
                .await
        }
    }

    async fn extract_audio_window(
        &self,
        path: &Path,
        start_ms: u64,
        end_ms: u64,
        cancel: CancellationToken,
    ) -> Result<AudioSlice, MediaLocalError> {
        if cancel.is_cancelled() {
            return Err(MediaLocalError::Cancelled);
        }

        #[cfg(target_os = "macos")]
        {
            let path_owned = path.to_path_buf();
            let mac_res = tokio::task::spawn_blocking(move || {
                macos_backend::extract_audio_window_macos(&path_owned, start_ms, end_ms)
            })
            .await
            .map_err(|err| MediaLocalError::MediaProcessingFailed {
                backend: MediaBackendKind::MacOsNative,
                detail: format!("blocking audio export task panicked: {err}"),
            })?;

            match mac_res {
                Ok(slice) => Ok(slice),
                Err(mac_err) => {
                    if self.ffmpeg.is_available() {
                        self.ffmpeg
                            .extract_audio_window(path, start_ms, end_ms, cancel)
                            .await
                    } else {
                        Err(mac_err)
                    }
                }
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.ffmpeg
                .extract_audio_window(path, start_ms, end_ms, cancel)
                .await
        }
    }

    async fn probe_pdf_vision(&self, path: &Path) -> Result<PdfVisionProbe, MediaLocalError> {
        #[cfg(target_os = "macos")]
        {
            let path_owned = path.to_path_buf();
            tokio::task::spawn_blocking(move || macos_backend::probe_pdf_macos(&path_owned))
                .await
                .map_err(|err| MediaLocalError::MediaProcessingFailed {
                    backend: MediaBackendKind::MacOsNative,
                    detail: format!("blocking PDF probe task panicked: {err}"),
                })?
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = path;
            Err(MediaLocalError::BackendUnavailable {
                detail: "native PDF visual rendering backend is not available on this platform"
                    .to_string(),
            })
        }
    }

    async fn render_pdf_pages(
        &self,
        path: &Path,
        start_page: u32,
        end_page: u32,
        max_dim: u32,
    ) -> Result<Vec<RenderedPdfPage>, MediaLocalError> {
        #[cfg(target_os = "macos")]
        {
            let path_owned = path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                macos_backend::render_pdf_pages_macos(&path_owned, start_page, end_page, max_dim)
            })
            .await
            .map_err(|err| MediaLocalError::MediaProcessingFailed {
                backend: MediaBackendKind::MacOsNative,
                detail: format!("blocking PDF render task panicked: {err}"),
            })?
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (path, start_page, end_page, max_dim);
            Err(MediaLocalError::BackendUnavailable {
                detail: "native PDF visual rendering backend is not available on this platform"
                    .to_string(),
            })
        }
    }

    async fn probe_pdf_metadata(
        &self,
        canonical: &Path,
        size_bytes: u64,
        file_name: Option<String>,
    ) -> Result<ProbeMetadata, MediaLocalError> {
        let mut probe = ProbeMetadata::new(AttachmentKind::Document, "application/pdf", size_bytes);
        probe.file_name = file_name.clone();

        let vision_probe = self.probe_pdf_vision(canonical).await.ok();
        if let Some(vp) = &vision_probe {
            probe.page_count = Some(vp.page_count);
            probe.extra = json!({
                "first_page_width_pt": vp.first_page_width_pt,
                "first_page_height_pt": vp.first_page_height_pt,
                "vision_backend": vp.backend,
            });
        }

        if size_bytes <= MAX_FALLBACK_EXTRACT_BYTES
            && let Ok(bytes) = fs::read(canonical)
            && let Ok(text_probe) =
                self.content_registry
                    .probe(file_name.as_deref(), Some("application/pdf"), &bytes)
        {
            if probe.page_count.is_none() {
                probe.page_count = text_probe.page_count;
            }
            probe.has_text_layer = text_probe.has_text_layer;
            probe.sha256 = text_probe.sha256;
        }

        Ok(probe)
    }

    async fn read_video_window(
        &self,
        canonical: &Path,
        size_bytes: u64,
        file_name: Option<String>,
        sniff: &SniffResult,
        opts: VideoWindowOptions,
        cancel: CancellationToken,
    ) -> Result<ExtractResult, MediaLocalError> {
        self.read_video_window_with_cap(canonical, size_bytes, file_name, sniff, opts, None, cancel)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_video_window_with_cap(
        &self,
        canonical: &Path,
        size_bytes: u64,
        file_name: Option<String>,
        sniff: &SniffResult,
        opts: VideoWindowOptions,
        max_frames_override: Option<usize>,
        cancel: CancellationToken,
    ) -> Result<ExtractResult, MediaLocalError> {
        let raw_fps = opts.fps.unwrap_or(1.0);
        if !raw_fps.is_finite() || raw_fps <= 0.0 || raw_fps > MAX_VIDEO_FPS {
            return Err(MediaLocalError::InvalidWindow(format!(
                "video fps must be in (0, {MAX_VIDEO_FPS}]"
            )));
        }
        if opts.end_time_ms == Some(0) {
            return Err(MediaLocalError::InvalidWindow(
                "video end_time_ms must be > 0".to_string(),
            ));
        }
        if let (Some(start), Some(end)) = (opts.start_time_ms, opts.end_time_ms)
            && end <= start
        {
            return Err(MediaLocalError::InvalidWindow(
                "video end_time_ms must be > start_time_ms".to_string(),
            ));
        }

        let vp = self.probe_video(canonical, cancel.clone()).await?;
        let duration_ms = vp.duration_ms;

        let default_cap = max_frames_override
            .unwrap_or(DEFAULT_VIDEO_MAX_FRAMES)
            .clamp(1, HARD_VIDEO_MAX_FRAMES);
        let hard_cap = max_frames_override
            .unwrap_or(HARD_VIDEO_MAX_FRAMES)
            .clamp(1, HARD_VIDEO_MAX_FRAMES);

        let default_span_ms = ((default_cap as f64 / raw_fps) * 1000.0)
            .round()
            .max(1000.0) as u64;
        let hard_span_ms = ((hard_cap as f64 / raw_fps) * 1000.0)
            .floor()
            .max(1000.0) as u64;

        let explicit_both_bounds = opts.start_time_ms.is_some() && opts.end_time_ms.is_some();
        let max_frames_for_window = if explicit_both_bounds {
            hard_cap
        } else {
            default_cap
        };

        let (start_ms, mut end_ms, mut clamped_budget) = match (opts.start_time_ms, opts.end_time_ms)
        {
            (None, None) => (0, default_span_ms, false),
            (Some(s), None) => (s, s.saturating_add(default_span_ms), false),
            (None, Some(e)) => (e.saturating_sub(default_span_ms), e, false),
            (Some(s), Some(e)) => {
                if e.saturating_sub(s) > hard_span_ms {
                    (s, s.saturating_add(hard_span_ms), true)
                } else {
                    (s, e, false)
                }
            }
        };

        if duration_ms > 0 {
            if start_ms >= duration_ms {
                return Err(MediaLocalError::InvalidWindow(format!(
                    "video start_time_ms ({start_ms}) is at or past video duration ({duration_ms} ms)"
                )));
            }
            if end_ms > duration_ms {
                end_ms = duration_ms;
                clamped_budget = false;
            }
        }

        let layers = if opts.layers.is_empty() {
            vec![VideoLayer::Frames, VideoLayer::Audio]
        } else {
            opts.layers.clone()
        };

        let want_frames = layers.contains(&VideoLayer::Frames);
        let want_audio = layers.contains(&VideoLayer::Audio);
        let want_transcript = layers.contains(&VideoLayer::Transcript);

        let timestamps =
            compute_video_sample_timestamps(start_ms, end_ms, raw_fps, max_frames_for_window);
        let max_dim = max_dim_for_resolution(opts.media_resolution);

        let mut multimodal_parts = Vec::new();
        let mut frame_entries = Vec::new();

        if want_frames {
            let frames = self
                .extract_video_frames(
                    canonical,
                    start_ms,
                    end_ms,
                    raw_fps,
                    &timestamps,
                    max_dim,
                    cancel.clone(),
                )
                .await?;
            for frame in frames {
                frame_entries.push(json!({
                    "timestamp_ms": frame.timestamp_ms,
                    "width": frame.width,
                    "height": frame.height,
                    "media_type": frame.media_type,
                    "size_bytes": frame.bytes.len(),
                }));
                multimodal_parts.push(MultimodalPart::ImageBase64 {
                    media_type: frame.media_type,
                    data_base64: base64::engine::general_purpose::STANDARD.encode(&frame.bytes),
                    width: (frame.width > 0).then_some(frame.width),
                    height: (frame.height > 0).then_some(frame.height),
                });
            }
        }

        let mut audio_slice_opt: Option<AudioSlice> = None;
        let mut audio_meta = serde_json::Value::Null;
        if (want_audio || (want_transcript && self.transcript_provider.is_configured()))
            && vp.has_audio
            && end_ms > start_ms
            && let Ok(slice) = self
                .extract_audio_window(canonical, start_ms, end_ms, cancel.clone())
                .await
        {
            audio_meta = json!({
                "start_ms": slice.start_ms,
                "end_ms": slice.end_ms,
                "format": slice.format,
                "media_type": slice.media_type,
                "size_bytes": slice.bytes.len(),
            });
            if want_audio && slice.bytes.len() <= self.config.max_inline_audio_bytes {
                multimodal_parts.push(MultimodalPart::InputAudio {
                    format: slice.format.clone(),
                    data_base64: base64::engine::general_purpose::STANDARD.encode(&slice.bytes),
                });
            }
            audio_slice_opt = Some(slice);
        }

        let transcript_result: Option<TranscriptResult> = if want_transcript {
            if !vp.has_audio {
                Some(TranscriptResult {
                    status: TranscriptStatus::NoAudioTrack,
                    segments: Vec::new(),
                    language: None,
                    message: Some("Video file has no audio track.".to_string()),
                })
            } else if !self.transcript_provider.is_configured() {
                Some(TranscriptResult {
                    status: TranscriptStatus::ProviderNotConfigured,
                    segments: Vec::new(),
                    language: None,
                    message: Some(
                        "No ASR/speech-to-text TranscriptProvider is configured; sampled video frames are still returned."
                            .to_string(),
                    ),
                })
            } else if let Some(slice) = &audio_slice_opt {
                match self.transcript_provider.transcribe(slice, cancel.clone()).await {
                    Ok(res) => Some(res),
                    Err(MediaLocalError::Cancelled) => return Err(MediaLocalError::Cancelled),
                    Err(err) => Some(TranscriptResult {
                        status: TranscriptStatus::Failed,
                        segments: Vec::new(),
                        language: None,
                        message: Some(err.to_string()),
                    }),
                }
            } else {
                Some(TranscriptResult {
                    status: TranscriptStatus::Failed,
                    segments: Vec::new(),
                    language: None,
                    message: Some("Failed to extract audio window for transcription.".to_string()),
                })
            }
        } else {
            None
        };

        let truncated = clamped_budget || (duration_ms > 0 && end_ms < duration_ms);
        let next_cursor = truncated.then(|| format!("time_ms:{end_ms}"));

        let mut probe = ProbeMetadata::new(AttachmentKind::Video, &sniff.media_type, size_bytes);
        probe.file_name = file_name;
        probe.duration_ms = Some(duration_ms);
        probe.width = Some(vp.width);
        probe.height = Some(vp.height);
        probe.extra = json!({
            "nominal_fps": vp.nominal_fps,
            "has_audio": vp.has_audio,
            "video_codec": vp.video_codec,
            "audio_codec": vp.audio_codec,
            "backend": vp.backend,
        });

        let content_text = transcript_result
            .as_ref()
            .filter(|t| t.status == TranscriptStatus::Ok && !t.segments.is_empty())
            .map(|t| {
                t.segments
                    .iter()
                    .map(|seg| format!("[{}ms-{}ms] {}", seg.start_ms, seg.end_ms, seg.text))
                    .collect::<Vec<_>>()
                    .join("\n")
            });

        let transcript_status_str = transcript_result.as_ref().map(|t| t.status.as_str());

        Ok(ExtractResult {
            status: if truncated {
                ExtractStatus::Truncated
            } else {
                ExtractStatus::Ok
            },
            probe,
            content_text,
            structured: json!({
                "format": "video",
                "backend": vp.backend,
                "start_time_ms": start_ms,
                "end_time_ms": end_ms,
                "duration_ms": duration_ms,
                "fps": raw_fps,
                "media_resolution": opts.media_resolution,
                "frame_count": frame_entries.len(),
                "frames": frame_entries,
                "audio": audio_meta,
                "transcript_status": transcript_status_str,
                "transcript": transcript_result,
                "budget_clamped": clamped_budget,
            }),
            multimodal_parts,
            truncated,
            next_cursor,
        })
    }

    async fn read_audio_window(
        &self,
        canonical: &Path,
        size_bytes: u64,
        file_name: Option<String>,
        sniff: &SniffResult,
        opts: AudioWindowOptions,
        cancel: CancellationToken,
    ) -> Result<ExtractResult, MediaLocalError> {
        if opts.end_time_ms == Some(0) {
            return Err(MediaLocalError::InvalidWindow(
                "audio end_time_ms must be > 0".to_string(),
            ));
        }
        if let (Some(start), Some(end)) = (opts.start_time_ms, opts.end_time_ms)
            && end <= start
        {
            return Err(MediaLocalError::InvalidWindow(
                "audio end_time_ms must be > start_time_ms".to_string(),
            ));
        }

        let ap = self.probe_audio(canonical, cancel.clone()).await?;
        let duration_ms = ap.duration_ms;

        let (start_ms, mut end_ms, mut clamped_budget) = match (opts.start_time_ms, opts.end_time_ms)
        {
            (None, None) => (0, DEFAULT_AUDIO_WINDOW_MS, false),
            (Some(s), None) => (s, s.saturating_add(DEFAULT_AUDIO_WINDOW_MS), false),
            (None, Some(e)) => (e.saturating_sub(DEFAULT_AUDIO_WINDOW_MS), e, false),
            (Some(s), Some(e)) => {
                if e.saturating_sub(s) > HARD_AUDIO_MAX_WINDOW_MS {
                    (s, s.saturating_add(HARD_AUDIO_MAX_WINDOW_MS), true)
                } else {
                    (s, e, false)
                }
            }
        };

        if duration_ms > 0 {
            if start_ms >= duration_ms {
                return Err(MediaLocalError::InvalidWindow(format!(
                    "audio start_time_ms ({start_ms}) is at or past audio duration ({duration_ms} ms)"
                )));
            }
            if end_ms > duration_ms {
                end_ms = duration_ms;
                clamped_budget = false;
            }
        }

        let mut multimodal_parts = Vec::new();
        let slice = if end_ms > start_ms {
            self.extract_audio_window(canonical, start_ms, end_ms, cancel.clone())
                .await
                .ok()
        } else {
            None
        };

        if let Some(s) = &slice
            && s.bytes.len() <= self.config.max_inline_audio_bytes
        {
            multimodal_parts.push(MultimodalPart::InputAudio {
                format: s.format.clone(),
                data_base64: base64::engine::general_purpose::STANDARD.encode(&s.bytes),
            });
        }

        let transcript = if !self.transcript_provider.is_configured() {
            TranscriptResult {
                status: TranscriptStatus::ProviderNotConfigured,
                segments: Vec::new(),
                language: None,
                message: Some(
                    "No ASR/speech-to-text TranscriptProvider is configured; transcript is unavailable."
                        .to_string(),
                ),
            }
        } else if let Some(s) = &slice {
            match self.transcript_provider.transcribe(s, cancel.clone()).await {
                Ok(res) => res,
                Err(MediaLocalError::Cancelled) => return Err(MediaLocalError::Cancelled),
                Err(err) => TranscriptResult {
                    status: TranscriptStatus::Failed,
                    segments: Vec::new(),
                    language: None,
                    message: Some(err.to_string()),
                },
            }
        } else {
            TranscriptResult {
                status: TranscriptStatus::Failed,
                segments: Vec::new(),
                language: None,
                message: Some("Unable to extract bounded audio slice for transcription.".to_string()),
            }
        };

        let truncated = clamped_budget || (duration_ms > 0 && end_ms < duration_ms);
        let next_cursor = truncated.then(|| format!("time_ms:{end_ms}"));

        let mut probe = ProbeMetadata::new(AttachmentKind::Audio, &sniff.media_type, size_bytes);
        probe.file_name = file_name;
        probe.duration_ms = Some(duration_ms);
        probe.extra = json!({
            "channels": ap.channels,
            "sample_rate_hz": ap.sample_rate_hz,
            "codec": ap.codec,
            "backend": ap.backend,
        });

        let content_text = if transcript.status == TranscriptStatus::Ok && !transcript.segments.is_empty()
        {
            Some(
                transcript
                    .segments
                    .iter()
                    .map(|seg| format!("[{}ms-{}ms] {}", seg.start_ms, seg.end_ms, seg.text))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        } else {
            None
        };

        Ok(ExtractResult {
            status: if truncated {
                ExtractStatus::Truncated
            } else {
                ExtractStatus::Ok
            },
            probe,
            content_text,
            structured: json!({
                "format": "audio",
                "backend": ap.backend,
                "start_time_ms": start_ms,
                "end_time_ms": end_ms,
                "duration_ms": duration_ms,
                "channels": ap.channels,
                "sample_rate_hz": ap.sample_rate_hz,
                "codec": ap.codec,
                "audio_slice_bytes": slice.as_ref().map(|s| s.bytes.len()),
                "transcript_status": transcript.status.as_str(),
                "transcript": transcript,
                "budget_clamped": clamped_budget,
            }),
            multimodal_parts,
            truncated,
            next_cursor,
        })
    }

    async fn read_pdf_window(
        &self,
        canonical: &Path,
        size_bytes: u64,
        file_name: Option<String>,
        opts: DocumentWindowOptions,
        cancel: CancellationToken,
    ) -> Result<ExtractResult, MediaLocalError> {
        if cancel.is_cancelled() {
            return Err(MediaLocalError::Cancelled);
        }
        if opts.start_page == Some(0) || opts.end_page == Some(0) {
            return Err(MediaLocalError::InvalidWindow(
                "document page numbers are 1-indexed".to_string(),
            ));
        }
        if let (Some(s), Some(e)) = (opts.start_page, opts.end_page)
            && e < s
        {
            return Err(MediaLocalError::InvalidWindow(
                "document end_page must be >= start_page".to_string(),
            ));
        }

        let layers = if opts.layers.is_empty() {
            vec![DocumentLayer::PageImage]
        } else {
            opts.layers.clone()
        };
        let want_images = layers.contains(&DocumentLayer::PageImage);
        let want_text = layers.contains(&DocumentLayer::PageText);

        let vision_probe = self.probe_pdf_vision(canonical).await.ok();
        let pdf_bytes = if (want_text || vision_probe.is_none()) && size_bytes <= MAX_FALLBACK_EXTRACT_BYTES
        {
            Some(fs::read(canonical)?)
        } else {
            None
        };

        let total_pages = if let Some(vp) = &vision_probe {
            vp.page_count
        } else if let Some(bytes) = &pdf_bytes {
            self.content_registry
                .probe(file_name.as_deref(), Some("application/pdf"), bytes)?
                .page_count
                .unwrap_or(0)
        } else {
            0
        };

        if total_pages == 0 {
            let mut probe =
                ProbeMetadata::new(AttachmentKind::Document, "application/pdf", size_bytes);
            probe.file_name = file_name;
            probe.page_count = Some(0);
            probe.has_text_layer = Some(false);
            return Ok(ExtractResult {
                status: ExtractStatus::Ok,
                probe,
                content_text: Some(String::new()),
                structured: json!({ "format": "pdf", "page_count": 0, "pages": [] }),
                multimodal_parts: Vec::new(),
                truncated: false,
                next_cursor: None,
            });
        }

        if let Some(s) = opts.start_page
            && s > total_pages
        {
            return Err(MediaLocalError::InvalidWindow(format!(
                "document start_page ({s}) exceeds total pages ({total_pages})"
            )));
        }

        let (start_page, end_page, clamped_budget) = match (opts.start_page, opts.end_page) {
            (None, None) => (1, DEFAULT_DOCUMENT_WINDOW_PAGES.min(total_pages), false),
            (Some(s), None) => {
                let e = s
                    .saturating_add(DEFAULT_DOCUMENT_WINDOW_PAGES - 1)
                    .min(total_pages);
                (s, e, false)
            }
            (None, Some(e)) => {
                let e = e.min(total_pages);
                let s = e.saturating_sub(DEFAULT_DOCUMENT_WINDOW_PAGES - 1).max(1);
                (s, e, false)
            }
            (Some(s), Some(e)) => {
                let requested_end = e.min(total_pages);
                let capped = s.saturating_add(HARD_DOCUMENT_MAX_PAGES - 1);
                let budget_hit = requested_end > capped;
                let final_e = requested_end.min(capped);
                (s, final_e, budget_hit)
            }
        };

        let mut multimodal_parts = Vec::new();
        let mut rendered_meta = Vec::new();
        if want_images {
            let max_dim = max_dim_for_resolution(opts.media_resolution);
            let pages = self
                .render_pdf_pages(canonical, start_page, end_page, max_dim)
                .await?;
            for page in pages {
                rendered_meta.push(json!({
                    "page": page.page_number,
                    "width": page.width,
                    "height": page.height,
                    "media_type": page.media_type,
                    "size_bytes": page.bytes.len(),
                }));
                multimodal_parts.push(MultimodalPart::ImageBase64 {
                    media_type: page.media_type,
                    data_base64: base64::engine::general_purpose::STANDARD.encode(&page.bytes),
                    width: (page.width > 0).then_some(page.width),
                    height: (page.height > 0).then_some(page.height),
                });
            }
        }

        let mut text_result: Option<ExtractResult> = None;
        if want_text
            && let Some(bytes) = &pdf_bytes
        {
            let text_window = ReadWindowOptions::Document(DocumentWindowOptions {
                start_page: Some(start_page),
                end_page: Some(end_page),
                layers: vec![DocumentLayer::PageText],
                media_resolution: opts.media_resolution,
            });
            text_result = self
                .content_registry
                .extract(&ExtractInput {
                    file_name: file_name.as_deref(),
                    declared_mime: Some("application/pdf"),
                    bytes,
                    window: Some(text_window),
                })
                .ok();
        }

        let truncated = clamped_budget || end_page < total_pages;
        let next_cursor = truncated.then(|| format!("page:{}", end_page + 1));

        let mut probe = ProbeMetadata::new(AttachmentKind::Document, "application/pdf", size_bytes);
        probe.file_name = file_name;
        probe.page_count = Some(total_pages);
        probe.has_text_layer = text_result
            .as_ref()
            .and_then(|r| r.probe.has_text_layer);
        if let Some(bytes) = &pdf_bytes {
            probe.sha256 = Some(hex::encode(Sha256::digest(bytes)));
        }

        // If caller asked ONLY for text and text extractor reported ScanPdfRequiresVision, preserve that status.
        let status = if !want_images
            && text_result
                .as_ref()
                .is_some_and(|r| r.status == ExtractStatus::ScanPdfRequiresVision)
        {
            ExtractStatus::ScanPdfRequiresVision
        } else if truncated {
            ExtractStatus::Truncated
        } else {
            ExtractStatus::Ok
        };

        Ok(ExtractResult {
            status,
            probe,
            content_text: text_result.and_then(|r| r.content_text),
            structured: json!({
                "format": "pdf",
                "page_count": total_pages,
                "start_page": start_page,
                "end_page": end_page,
                "media_resolution": opts.media_resolution,
                "rendered_pages": rendered_meta,
                "budget_clamped": clamped_budget,
                "vision_backend": vision_probe.map(|v| v.backend),
            }),
            multimodal_parts,
            truncated,
            next_cursor,
        })
    }
}

enum PublicVideoTarget {
    Direct,
    Hls,
}

fn classify_public_video_ext(url: &Url) -> Option<PublicVideoTarget> {
    let ext = url
        .path_segments()?
        .next_back()?
        .rsplit_once('.')
        .map(|(_, e)| e.trim().to_ascii_lowercase())?;
    match ext.as_str() {
        "m3u8" | "m3u" => Some(PublicVideoTarget::Hls),
        "mp4" | "mov" | "m4v" | "webm" | "mkv" => Some(PublicVideoTarget::Direct),
        _ => None,
    }
}

fn inspect_local_file(
    path: &Path,
) -> Result<(std::path::PathBuf, fs::Metadata, SniffResult), MediaLocalError> {
    if !path.exists() {
        return Err(MediaLocalError::FileNotFound(path.to_path_buf()));
    }
    let canonical = fs::canonicalize(path)?;
    let meta = fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(MediaLocalError::UnsupportedFormat {
            detail: "path must point to a regular file".to_string(),
        });
    }

    let mut head = Vec::with_capacity(8192);
    File::open(&canonical)?
        .take(8192)
        .read_to_end(&mut head)?;

    let file_name = canonical.file_name().and_then(|s| s.to_str());
    let ext = canonical
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    // Recognize MPEG-TS (.ts / .m2ts) by 0x47 sync bytes before text-extension fallback
    // (since `.ts` is otherwise classified as TypeScript text).
    let is_mpeg_ts = matches!(ext.as_deref(), Some("ts" | "m2ts"))
        && ((head.len() >= 376 && head[0] == 0x47 && head[188] == 0x47)
            || (head.len() >= 188 && head[0] == 0x47 && head[..188].contains(&0)));

    // Recognize MPEG-1 Layer III CRC-protected frame sync (`0xFF 0xFA`) for `.mp3` files
    // alongside standard `ID3` / `0xFF 0xFB|0xF3|0xF2` sniffing.
    let mut sniff = if is_mpeg_ts {
        SniffResult {
            media_type: "video/mp2t".to_string(),
            attachment_kind: AttachmentKind::Video,
            detected_by_magic: true,
            extension: ext.clone(),
            encoding: None,
        }
    } else if ext.as_deref() == Some("mp3")
        && head.len() >= 2
        && head[0] == 0xFF
        && head[1] == 0xFA
    {
        SniffResult {
            media_type: "audio/mpeg".to_string(),
            attachment_kind: AttachmentKind::Audio,
            detected_by_magic: true,
            extension: ext.clone(),
            encoding: None,
        }
    } else {
        sniff_media_type(file_name, None, &head)?
    };

    // Support additional container extensions (e.g. .avi, .aac, .m4a, .mov) cleanly.
    if sniff.attachment_kind == AttachmentKind::Binary
        && let Some(ext) = ext
    {
        match ext.as_str() {
            "avi" => {
                sniff.attachment_kind = AttachmentKind::Video;
                sniff.media_type = "video/x-msvideo".to_string();
            }
            "aac" => {
                sniff.attachment_kind = AttachmentKind::Audio;
                sniff.media_type = "audio/aac".to_string();
            }
            "opus" => {
                sniff.attachment_kind = AttachmentKind::Audio;
                sniff.media_type = "audio/opus".to_string();
            }
            _ => {}
        }
    }

    Ok((canonical, meta, sniff))
}

pub(crate) fn compute_video_sample_timestamps(
    start_ms: u64,
    end_ms: u64,
    fps: f64,
    max_frames: usize,
) -> Vec<u64> {
    if max_frames == 0 || end_ms <= start_ms || !fps.is_finite() || fps <= 0.0 {
        return Vec::new();
    }
    let span_ms = end_ms - start_ms;
    let step_ms = 1000.0 / fps;
    let mut out = Vec::new();
    let mut idx = 0usize;
    while out.len() < max_frames {
        let offset = (idx as f64 * step_ms).floor() as u64;
        if offset >= span_ms {
            break;
        }
        out.push(start_ms.saturating_add(offset));
        idx += 1;
    }
    if out.is_empty() {
        out.push(start_ms);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use tempfile::TempDir;
    #[cfg(target_os = "macos")]
    use warpin_harness_core::MediaResolution;

    #[test]
    fn inspect_local_file_recognizes_mp3_crc_sync_and_rejects_spoofed_mp3() {
        let tmp = TempDir::new().unwrap();

        let crc_mp3 = tmp.path().join("voice_crc.mp3");
        fs::write(&crc_mp3, [0xFF, 0xFA, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00]).unwrap();
        let (_, _, sniff) = inspect_local_file(&crc_mp3)
            .expect("CRC-sync 0xFF 0xFA .mp3 must be recognized cleanly");
        assert_eq!(sniff.attachment_kind, AttachmentKind::Audio);
        assert_eq!(sniff.media_type, "audio/mpeg");
        assert!(sniff.detected_by_magic);
        assert_eq!(sniff.extension.as_deref(), Some("mp3"));

        let spoofed_mp3 = tmp.path().join("fake.mp3");
        fs::write(&spoofed_mp3, b"\x7fELF\x02\x01\x01\x00not-an-mp3").unwrap();
        let err = inspect_local_file(&spoofed_mp3)
            .expect_err("spoofed ELF payload with .mp3 extension must still be rejected");
        assert!(matches!(err, MediaLocalError::Extract(_)));

        // MPEG-TS binary (.ts with 0x47 sync bytes) -> Video, while TypeScript (.ts text) -> Text!
        let mpeg_ts = tmp.path().join("stream.ts");
        let mut ts_bytes = vec![0u8; 376];
        ts_bytes[0] = 0x47;
        ts_bytes[188] = 0x47;
        fs::write(&mpeg_ts, ts_bytes).unwrap();
        let (_, _, ts_sniff) = inspect_local_file(&mpeg_ts).unwrap();
        assert_eq!(ts_sniff.attachment_kind, AttachmentKind::Video);
        assert_eq!(ts_sniff.media_type, "video/mp2t");

        let typescript_src = tmp.path().join("index.ts");
        fs::write(&typescript_src, "export const answer: number = 42;\n").unwrap();
        let (_, _, code_sniff) = inspect_local_file(&typescript_src).unwrap();
        assert_eq!(code_sniff.attachment_kind, AttachmentKind::Text);
    }

    struct StubTranscriptProvider;

    #[async_trait]
    impl TranscriptProvider for StubTranscriptProvider {
        fn name(&self) -> &'static str {
            "stub-asr"
        }

        fn is_configured(&self) -> bool {
            true
        }

        async fn transcribe(
            &self,
            audio: &AudioSlice,
            _cancel: CancellationToken,
        ) -> Result<TranscriptResult, MediaLocalError> {
            Ok(TranscriptResult {
                status: TranscriptStatus::Ok,
                segments: vec![crate::types::TranscriptSegment {
                    start_ms: audio.start_ms,
                    end_ms: audio.end_ms,
                    text: format!("transcribed {} bytes", audio.bytes.len()),
                    speaker: None,
                    confidence: Some(0.99),
                }],
                language: Some("en".to_string()),
                message: None,
            })
        }
    }

    #[cfg(target_os = "macos")]
    fn write_test_wav(path: &Path, duration_secs: u32, sample_rate: u32) {
        let num_channels: u16 = 1;
        let bits_per_sample: u16 = 16;
        let num_samples = duration_secs * sample_rate;
        let data_size = num_samples * u32::from(num_channels) * u32::from(bits_per_sample / 8);
        let byte_rate = sample_rate * u32::from(num_channels) * u32::from(bits_per_sample / 8);
        let block_align = num_channels * (bits_per_sample / 8);

        let mut buf = Vec::with_capacity(44 + data_size as usize);
        buf.extend_from_slice(b"RIFF");
        buf.extend_from_slice(&(36 + data_size).to_le_bytes());
        buf.extend_from_slice(b"WAVE");
        buf.extend_from_slice(b"fmt ");
        buf.extend_from_slice(&16u32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes()); // PCM
        buf.extend_from_slice(&num_channels.to_le_bytes());
        buf.extend_from_slice(&sample_rate.to_le_bytes());
        buf.extend_from_slice(&byte_rate.to_le_bytes());
        buf.extend_from_slice(&block_align.to_le_bytes());
        buf.extend_from_slice(&bits_per_sample.to_le_bytes());
        buf.extend_from_slice(b"data");
        buf.extend_from_slice(&data_size.to_le_bytes());
        for i in 0..num_samples {
            let t = i as f64 / sample_rate as f64;
            let sample = ((2.0 * std::f64::consts::PI * 440.0 * t).sin() * 10_000.0) as i16;
            buf.extend_from_slice(&sample.to_le_bytes());
        }
        fs::write(path, buf).unwrap();
    }

    #[tokio::test]
    async fn transcript_providers_and_timestamp_budget_math_work_cross_platform() {
        let slice = AudioSlice {
            start_ms: 0,
            end_ms: 1000,
            format: "m4a".to_string(),
            media_type: "audio/mp4".to_string(),
            bytes: vec![1, 2, 3, 4],
        };
        let unconfigured = UnconfiguredTranscriptProvider;
        assert!(!unconfigured.is_configured());
        let res = unconfigured
            .transcribe(&slice, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(res.status, TranscriptStatus::ProviderNotConfigured);
        assert!(res.segments.is_empty());

        let stub = StubTranscriptProvider;
        assert!(stub.is_configured());
        let ok = stub
            .transcribe(&slice, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(ok.status, TranscriptStatus::Ok);
        assert_eq!(ok.segments.len(), 1);

        let default_3fps_span = ((DEFAULT_VIDEO_MAX_FRAMES as f64 / 3.0) * 1000.0).round() as u64;
        assert_eq!(
            compute_video_sample_timestamps(0, default_3fps_span, 3.0, DEFAULT_VIDEO_MAX_FRAMES)
                .len(),
            DEFAULT_VIDEO_MAX_FRAMES
        );
        assert_eq!(
            compute_video_sample_timestamps(0, 100_000, 24.0, HARD_VIDEO_MAX_FRAMES).len(),
            HARD_VIDEO_MAX_FRAMES
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn e2e_macos_video_probe_frames_audio_transcript_and_budget_caps() {
        let tmp = TempDir::new().unwrap();
        let mp4_path = tmp.path().join("synth.mp4");
        macos_backend::synthesize_test_mp4(&mp4_path, 320, 240, 10, 3, true).unwrap();

        let engine = LocalMediaEngine::default();
        let probe = engine.probe_file(&mp4_path).await.unwrap();
        assert_eq!(probe.attachment_kind, AttachmentKind::Video);
        assert_eq!(probe.width, Some(320));
        assert_eq!(probe.height, Some(240));
        let dur = probe.duration_ms.unwrap();
        assert!((2800..=3200).contains(&dur), "unexpected duration_ms={dur}");
        assert_eq!(probe.extra["has_audio"], true);
        assert_eq!(probe.extra["backend"], "mac_os_native");

        // Read 2 seconds @ 2 FPS -> 4 real JPEG frames + explicit provider_not_configured transcript!
        let res = engine
            .read_file_window(
                &mp4_path,
                Some(ReadWindowOptions::Video(VideoWindowOptions {
                    start_time_ms: Some(0),
                    end_time_ms: Some(2000),
                    fps: Some(2.0),
                    layers: vec![VideoLayer::Frames, VideoLayer::Transcript],
                    media_resolution: MediaResolution::Low,
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap();

        assert_eq!(res.status, ExtractStatus::Truncated);
        assert!(res.truncated);
        assert_eq!(res.next_cursor.as_deref(), Some("time_ms:2000"));
        assert_eq!(res.structured["transcript_status"], "provider_not_configured");
        assert!(res.content_text.is_none(), "must never fabricate transcript text");
        assert_eq!(res.multimodal_parts.len(), 4);

        for part in &res.multimodal_parts {
            let MultimodalPart::ImageBase64 {
                media_type,
                data_base64,
                width,
                height,
            } = part
            else {
                panic!("expected ImageBase64 frame");
            };
            assert_eq!(media_type, "image/jpeg");
            assert!(width.unwrap() <= 512 && height.unwrap() <= 512);
            let raw = base64::engine::general_purpose::STANDARD
                .decode(data_base64)
                .unwrap();
            assert!(
                raw.len() > 100 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF,
                "frame must be valid JPEG bytes"
            );
        }

        // Budget clamping: requesting > 600 frames at 24 FPS over 100s clamps cleanly!
        let huge_timestamps = compute_video_sample_timestamps(0, 100_000, 24.0, HARD_VIDEO_MAX_FRAMES);
        assert_eq!(huge_timestamps.len(), HARD_VIDEO_MAX_FRAMES);

        // Default single-bound video window at fps=3.0 must NOT exceed DEFAULT_VIDEO_MAX_FRAMES (60)!
        let default_3fps_span = ((DEFAULT_VIDEO_MAX_FRAMES as f64 / 3.0) * 1000.0).round() as u64;
        let default_3fps_ts =
            compute_video_sample_timestamps(0, default_3fps_span, 3.0, DEFAULT_VIDEO_MAX_FRAMES);
        assert_eq!(default_3fps_ts.len(), DEFAULT_VIDEO_MAX_FRAMES);

        // Video (None, Some(0)) rejected cleanly!
        let zero_end = engine
            .read_file_window(
                &mp4_path,
                Some(ReadWindowOptions::Video(VideoWindowOptions {
                    start_time_ms: None,
                    end_time_ms: Some(0),
                    fps: Some(1.0),
                    layers: vec![VideoLayer::Frames],
                    media_resolution: MediaResolution::Low,
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(zero_end, MediaLocalError::InvalidWindow(_)));

        // Invalid FPS (> 24) rejected cleanly!
        let bad_fps = engine
            .read_file_window(
                &mp4_path,
                Some(ReadWindowOptions::Video(VideoWindowOptions {
                    fps: Some(30.0),
                    ..Default::default()
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(bad_fps, MediaLocalError::InvalidWindow(_)));

        // Pluggable TranscriptProvider works end-to-end with real extracted M4A audio slice!
        let asr_engine =
            LocalMediaEngine::default().with_transcript_provider(Arc::new(StubTranscriptProvider));
        let asr_res = asr_engine
            .read_file_window(
                &mp4_path,
                Some(ReadWindowOptions::Video(VideoWindowOptions {
                    start_time_ms: Some(0),
                    end_time_ms: Some(1000),
                    fps: Some(1.0),
                    layers: vec![VideoLayer::Transcript],
                    media_resolution: MediaResolution::Low,
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(asr_res.structured["transcript_status"], "ok");
        assert!(asr_res.content_text.as_deref().unwrap().contains("transcribed"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn e2e_macos_audio_probe_slice_and_unconfigured_transcript() {
        let tmp = TempDir::new().unwrap();
        let wav_path = tmp.path().join("tone.wav");
        write_test_wav(&wav_path, 3, 44_100);

        let engine = LocalMediaEngine::default();
        let probe = engine.probe_file(&wav_path).await.unwrap();
        assert_eq!(probe.attachment_kind, AttachmentKind::Audio);
        let dur = probe.duration_ms.unwrap();
        assert!((2800..=3200).contains(&dur), "unexpected audio duration={dur}");
        assert_eq!(probe.extra["channels"], 1);
        assert_eq!(probe.extra["sample_rate_hz"], 44_100);

        let res = engine
            .read_file_window(
                &wav_path,
                Some(ReadWindowOptions::Audio(AudioWindowOptions {
                    start_time_ms: Some(0),
                    end_time_ms: Some(1500),
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(res.status, ExtractStatus::Truncated);
        assert_eq!(res.next_cursor.as_deref(), Some("time_ms:1500"));
        assert_eq!(res.structured["transcript_status"], "provider_not_configured");
        assert!(res.content_text.is_none());
        assert_eq!(res.multimodal_parts.len(), 1);
        let MultimodalPart::InputAudio { format, data_base64 } = &res.multimodal_parts[0] else {
            panic!("expected InputAudio part");
        };
        assert_eq!(format, "m4a");
        let audio_bytes = base64::engine::general_purpose::STANDARD
            .decode(data_base64)
            .unwrap();
        assert!(audio_bytes.len() > 100);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn e2e_macos_pdf_probe_and_visual_page_rendering_with_budget_cap() {
        let tmp = TempDir::new().unwrap();
        let pdf_path = tmp.path().join("scanned.pdf");
        macos_backend::synthesize_test_pdf(&pdf_path, 4).unwrap();

        let engine = LocalMediaEngine::default();
        let probe = engine.probe_file(&pdf_path).await.unwrap();
        assert_eq!(probe.attachment_kind, AttachmentKind::Document);
        assert_eq!(probe.page_count, Some(4));
        assert_eq!(probe.has_text_layer, Some(false));

        // Render pages 1..=2 at Low resolution (<= 512px)
        let res = engine
            .read_file_window(
                &pdf_path,
                Some(ReadWindowOptions::Document(DocumentWindowOptions {
                    start_page: Some(1),
                    end_page: Some(2),
                    layers: vec![DocumentLayer::PageImage, DocumentLayer::PageText],
                    media_resolution: MediaResolution::Low,
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap();

        assert_eq!(res.status, ExtractStatus::Truncated);
        assert!(res.truncated);
        assert_eq!(res.next_cursor.as_deref(), Some("page:3"));
        assert_eq!(res.multimodal_parts.len(), 2);
        for part in &res.multimodal_parts {
            let MultimodalPart::ImageBase64 {
                media_type,
                data_base64,
                width,
                height,
            } = part
            else {
                panic!("expected ImageBase64 page");
            };
            assert_eq!(media_type, "image/jpeg");
            assert!(width.unwrap() <= 512 && height.unwrap() <= 512);
            let raw = base64::engine::general_purpose::STANDARD
                .decode(data_base64)
                .unwrap();
            assert!(
                raw.len() > 200 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF,
                "rendered PDF page must be valid JPEG bytes"
            );
        }

        // Requesting > 100 pages clamps cleanly to 100 and marks budget_clamped!
        let big_pdf = tmp.path().join("many.pdf");
        macos_backend::synthesize_test_pdf(&big_pdf, 105).unwrap();
        let clamped = engine
            .read_file_window(
                &big_pdf,
                Some(ReadWindowOptions::Document(DocumentWindowOptions {
                    start_page: Some(1),
                    end_page: Some(105),
                    layers: vec![DocumentLayer::PageImage],
                    media_resolution: MediaResolution::Low,
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(clamped.multimodal_parts.len(), HARD_DOCUMENT_MAX_PAGES as usize);
        assert_eq!(clamped.structured["budget_clamped"], true);
        assert_eq!(clamped.next_cursor.as_deref(), Some("page:101"));

        // Requesting end_page=200 on a 4-page PDF must NOT overshoot cursor past EOF!
        let no_overshoot = engine
            .read_file_window(
                &pdf_path,
                Some(ReadWindowOptions::Document(DocumentWindowOptions {
                    start_page: Some(1),
                    end_page: Some(200),
                    layers: vec![DocumentLayer::PageImage],
                    media_resolution: MediaResolution::Low,
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(no_overshoot.status, ExtractStatus::Ok);
        assert!(!no_overshoot.truncated);
        assert_eq!(no_overshoot.next_cursor, None);
        assert_eq!(no_overshoot.structured["budget_clamped"], false);

        // Requesting start_page > total_pages returns InvalidWindow instead of looping!
        let past_eof = engine
            .read_file_window(
                &pdf_path,
                Some(ReadWindowOptions::Document(DocumentWindowOptions {
                    start_page: Some(5),
                    end_page: Some(10),
                    layers: vec![DocumentLayer::PageImage],
                    media_resolution: MediaResolution::Low,
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(past_eof, MediaLocalError::InvalidWindow(_)));

        // Giant MediaBox PDF (100_000 x 100_000 pt) MUST clamp strictly to <= 512px at Low!
        let giant_pdf = tmp.path().join("giant.pdf");
        macos_backend::synthesize_test_pdf_with_box(&giant_pdf, 1, 100_000.0, 100_000.0).unwrap();
        let giant_res = engine
            .read_file_window(
                &giant_pdf,
                Some(ReadWindowOptions::Document(DocumentWindowOptions {
                    start_page: Some(1),
                    end_page: Some(1),
                    layers: vec![DocumentLayer::PageImage],
                    media_resolution: MediaResolution::Low,
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(giant_res.multimodal_parts.len(), 1);
        let MultimodalPart::ImageBase64 { width, height, .. } = &giant_res.multimodal_parts[0]
        else {
            panic!("expected ImageBase64");
        };
        assert!(width.unwrap() <= 512 && height.unwrap() <= 512);

        // Corrupt / 0-byte PDF returns clean error without panic or ObjC abort!
        let corrupt_pdf = tmp.path().join("corrupt.pdf");
        fs::write(&corrupt_pdf, b"%PDF-1.4\nGARBAGE-CORRUPT").unwrap();
        let corrupt_err = engine
            .read_file_window(
                &corrupt_pdf,
                Some(ReadWindowOptions::Document(DocumentWindowOptions {
                    start_page: Some(1),
                    end_page: Some(1),
                    layers: vec![DocumentLayer::PageImage],
                    media_resolution: MediaResolution::Low,
                })),
                CancellationToken::new(),
            )
            .await;
        assert!(corrupt_err.is_err());

        // end_time_ms = Some(0) rejected cleanly on video/audio!
        let wav_path = tmp.path().join("zero-end.wav");
        write_test_wav(&wav_path, 1, 44_100);
        let zero_end = engine
            .read_file_window(
                &wav_path,
                Some(ReadWindowOptions::Audio(AudioWindowOptions {
                    start_time_ms: None,
                    end_time_ms: Some(0),
                })),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(zero_end, MediaLocalError::InvalidWindow(_)));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn e2e_read_public_video_url_direct_mp4_and_hls_fmp4_on_macos_avfoundation() {
        use axum::Router;
        use axum::http::{StatusCode, header::CONTENT_TYPE};
        use axum::routing::get;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let tmp = TempDir::new().unwrap();

        // 1) Synthesize a real direct MP4 fixture (3s @ 10fps, 320x240, with audio)
        let direct_mp4_path = tmp.path().join("direct.mp4");
        macos_backend::synthesize_test_mp4(&direct_mp4_path, 320, 240, 10, 3, true).unwrap();
        let direct_bytes = fs::read(&direct_mp4_path).unwrap();

        // 2) Synthesize real Apple HLS CMAF fMP4 segments (6s, 2s fragments -> init.mp4 + seg_0..N.m4s)
        let hls_dir = tmp.path().join("hls_cmaf");
        fs::create_dir_all(&hls_dir).unwrap();
        let seg_count_u32 =
            macos_backend::synthesize_test_hls_fmp4(&hls_dir, 320, 240, 10, 6, 2, true).unwrap();
        let init_bytes = fs::read(hls_dir.join("init.mp4")).unwrap();
        let mut fmp4_segs = Vec::new();
        for idx in 0..seg_count_u32 {
            fmp4_segs.push(fs::read(hls_dir.join(format!("seg_{idx}.m4s"))).unwrap());
        }
        assert!(
            !init_bytes.is_empty() && fmp4_segs.len() >= 3,
            "expected init + >=3 fMP4 fragments, got init={} bytes, segs={}",
            init_bytes.len(),
            fmp4_segs.len()
        );

        let seg_hits: Vec<Arc<AtomicUsize>> = (0..fmp4_segs.len())
            .map(|_| Arc::new(AtomicUsize::new(0)))
            .collect();
        let seg_count = fmp4_segs.len();
        let seg_dur_secs = 6.0 / (seg_count as f64);

        let direct_for_route = direct_bytes.clone();
        let init_for_route = init_bytes.clone();
        let segs_arc = Arc::new(fmp4_segs);
        let hits_arc = Arc::new(seg_hits.clone());

        let mut media_m3u8 = format!(
            "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:{}\n#EXT-X-MAP:URI=\"init.mp4\"\n",
            seg_dur_secs.ceil() as u64
        );
        for idx in 0..seg_count {
            media_m3u8.push_str(&format!("#EXTINF:{seg_dur_secs:.3},\nseg/{idx}.m4s\n"));
        }
        media_m3u8.push_str("#EXT-X-ENDLIST\n");

        let app = Router::new()
            .route(
                "/public/clip.mp4",
                get(move || {
                    let b = direct_for_route.clone();
                    async move { (StatusCode::OK, [(CONTENT_TYPE, "video/mp4")], b) }
                }),
            )
            .route(
                "/public/login.mp4",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "text/html")],
                        "<html><body><form><input type=\"password\"></form>Sign in to watch</body></html>",
                    )
                }),
            )
            .route(
                "/hls/master.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=640x360\nmedia.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=4000000,RESOLUTION=1920x1080\nhigh.m3u8\n",
                    )
                }),
            )
            .route(
                "/hls/media.m3u8",
                get(move || {
                    let body = media_m3u8.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                            body,
                        )
                    }
                }),
            )
            .route(
                "/hls/drm.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXT-X-KEY:METHOD=AES-128,URI=\"https://example.org/key\"\n#EXTINF:2.0,\nseg/0.m4s\n",
                    )
                }),
            )
            .route(
                "/hls/init.mp4",
                get(move || {
                    let b = init_for_route.clone();
                    async move { (StatusCode::OK, [(CONTENT_TYPE, "video/mp4")], b) }
                }),
            )
            .route(
                "/hls/seg/{name}",
                get(move |axum::extract::Path(name): axum::extract::Path<String>| {
                    let segs = Arc::clone(&segs_arc);
                    let hits = Arc::clone(&hits_arc);
                    async move {
                        let idx: usize = name
                            .strip_suffix(".m4s")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(usize::MAX);
                        if idx < segs.len() {
                            hits[idx].fetch_add(1, Ordering::SeqCst);
                            (StatusCode::OK, [(CONTENT_TYPE, "video/mp4")], segs[idx].clone())
                        } else {
                            (StatusCode::NOT_FOUND, [(CONTENT_TYPE, "text/plain")], Vec::new())
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let fetch_cfg = PublicVideoFetchConfig {
            allow_loopback_for_tests: true,
            ..Default::default()
        };
        let hls_cfg = HlsWindowConfig {
            fetch: fetch_cfg.clone(),
            ..Default::default()
        };
        let engine = LocalMediaEngine::default();

        // A) Direct MP4 public URL -> real AVFoundation probe + JPEG frames + next_cursor + honest transcript_status
        let direct_req = PublicVideoReadRequest {
            url: format!("http://{addr}/public/clip.mp4"),
            start_ms: Some(0),
            end_ms: Some(2000),
            fps: Some(2.0),
            max_frames: Some(4),
            resolution: MediaResolution::Low,
            ..PublicVideoReadRequest::new("")
        };
        let direct_res = engine
            .read_public_video_url_with_config(
                &direct_req,
                &fetch_cfg,
                &hls_cfg,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(direct_res.status, ExtractStatus::Truncated);
        assert!(direct_res.truncated);
        assert_eq!(direct_res.next_cursor.as_deref(), Some("time_ms:2000"));
        assert_eq!(direct_res.probe.width, Some(320));
        assert_eq!(direct_res.probe.height, Some(240));
        assert_eq!(direct_res.structured["source_kind"], "direct_video");
        assert_eq!(
            direct_res.structured["transcript_status"],
            "provider_not_configured"
        );
        assert_eq!(direct_res.multimodal_parts.len(), 4);
        for part in &direct_res.multimodal_parts {
            let MultimodalPart::ImageBase64 { data_base64, .. } = part else {
                panic!("expected ImageBase64 frame");
            };
            let raw = base64::engine::general_purpose::STANDARD
                .decode(data_base64)
                .unwrap();
            assert!(raw.len() > 100 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF);
        }

        // B) HLS master -> media fMP4 bounded window [0, 2000] -> ONLY overlapping segment(s) downloaded!
        let hls_req = PublicVideoReadRequest {
            url: format!("http://{addr}/hls/master.m3u8"),
            start_ms: Some(0),
            end_ms: Some(1800),
            fps: Some(1.0),
            max_frames: Some(2),
            resolution: MediaResolution::Low,
            ..PublicVideoReadRequest::new("")
        };
        let hls_res = engine
            .read_public_video_url_with_config(
                &hls_req,
                &fetch_cfg,
                &hls_cfg,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(hls_res.status, ExtractStatus::Truncated);
        assert!(hls_res.truncated);
        assert!(hls_res.next_cursor.as_deref().unwrap().starts_with("time_ms:"));
        assert_eq!(hls_res.structured["source_kind"], "hls_playlist");
        assert_eq!(hls_res.structured["hls_container"], "fmp4");
        assert_eq!(
            hls_res.structured["transcript_status"],
            "provider_not_configured"
        );
        assert!(!hls_res.multimodal_parts.is_empty());
        for part in &hls_res.multimodal_parts {
            let MultimodalPart::ImageBase64 { data_base64, .. } = part else {
                panic!("expected ImageBase64 frame");
            };
            let raw = base64::engine::general_purpose::STANDARD
                .decode(data_base64)
                .unwrap();
            assert!(raw.len() > 100 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF);
        }
        // Last segment MUST NOT have been fetched when reading [0, 1800ms]!
        assert_eq!(
            seg_hits[seg_count - 1].load(Ordering::SeqCst),
            0,
            "tail HLS segment must never be downloaded for early window"
        );

        // C) HLS middle/tail window [3500, 5500] fetches ONLY tail segments (never seg_0!)
        //    and extracts REAL valid JPEG frames via AVFoundation!
        for hit in &seg_hits {
            hit.store(0, Ordering::SeqCst);
        }
        let hls_mid_req = PublicVideoReadRequest {
            url: format!("http://{addr}/hls/master.m3u8"),
            start_ms: Some(3500),
            end_ms: Some(5500),
            fps: Some(1.0),
            max_frames: Some(2),
            resolution: MediaResolution::Low,
            ..PublicVideoReadRequest::new("")
        };
        let hls_mid = engine
            .read_public_video_url_with_config(
                &hls_mid_req,
                &fetch_cfg,
                &hls_cfg,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(
            seg_hits[0].load(Ordering::SeqCst),
            0,
            "seg_0 must NEVER be fetched when reading [3500, 5500]"
        );
        assert!(!hls_mid.multimodal_parts.is_empty());
        assert_eq!(
            hls_mid.structured["transcript_status"],
            "provider_not_configured"
        );
        for part in &hls_mid.multimodal_parts {
            let MultimodalPart::ImageBase64 { data_base64, .. } = part else {
                panic!("expected ImageBase64 frame");
            };
            let raw = base64::engine::general_purpose::STANDARD
                .decode(data_base64)
                .unwrap();
            assert!(raw.len() > 100 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF);
        }
        assert!(
            hls_mid.structured["start_time_ms"].as_u64().unwrap() >= 3500,
            "unexpected hls_mid start_time_ms: {}",
            hls_mid.structured
        );

        // D) DRM HLS playlist rejected Fail-Closed as MediaLocalError::DrmProtected!
        let drm_err = engine
            .read_public_video_url_with_config(
                &PublicVideoReadRequest::new(format!("http://{addr}/hls/drm.m3u8")),
                &fetch_cfg,
                &hls_cfg,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(drm_err, MediaLocalError::DrmProtected { .. }));

        // E) Disguised HTML login .mp4 rejected as AccessBlocked(AuthRequired)!
        let login_err = engine
            .read_public_video_url_with_config(
                &PublicVideoReadRequest::new(format!("http://{addr}/public/login.mp4")),
                &fetch_cfg,
                &hls_cfg,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            login_err,
            MediaLocalError::AccessBlocked {
                reason: VideoBlockedReason::AuthRequired,
                ..
            }
        ));

        // F) SSRF private/metadata URL rejected via read_public_video_url!
        let ssrf_err = read_public_video_url(
            &engine,
            &PublicVideoReadRequest::new("https://169.254.169.254/latest/meta-data.mp4"),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(ssrf_err, MediaLocalError::RemoteFetchRejected { .. }));
    }
}
