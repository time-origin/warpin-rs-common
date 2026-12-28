//! Public video URL inspection (direct media, HLS `.m3u8`, and HTML5/OpenGraph/JSON-LD pages)
//! with strict connection-layer SSRF protection, Fail-Closed DRM/CAPTCHA/auth/paywall refusal,
//! and bounded WebVTT/SRT subtitle extraction.

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, HeaderMap, LOCATION, RANGE, WWW_AUTHENTICATE};
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use warpin_harness_core::{ToolContext, TrustBoundary};

use crate::fetcher::map_reqwest_error;
use crate::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_REDIRECTS, DEFAULT_REQUEST_TIMEOUT, SsrfDnsResolver,
    SsrfGuard, WebFetchError,
};

pub const DEFAULT_VIDEO_HTML_MAX_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard cap
pub const DEFAULT_HLS_PLAYLIST_MAX_BYTES: usize = 512 * 1024; // 512 KiB hard cap
pub const DEFAULT_SUBTITLE_MAX_BYTES: usize = 512 * 1024; // 512 KiB hard cap
pub const DEFAULT_DIRECT_PROBE_BYTES: usize = 65_536; // 64 KiB Range probe
pub const DEFAULT_MAX_SUBTITLE_TRACKS: usize = 4;
pub const DEFAULT_MAX_TRANSCRIPT_CHARS: usize = 64_000;
const ERROR_SNIPPET_MAX_BYTES: usize = 32_768;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicVideoUrlKind {
    DirectVideo,
    HlsPlaylist,
    VideoWebPage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoBlockedReason {
    AuthRequired,
    PaywallRequired,
    BotChallenge,
    DrmProtected,
    SsrfBlocked,
    UnsupportedMedia,
    ExceedsBudget,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtitleCue {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicVideoSubtitleTrack {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    pub url: String,
    /// `"vtt"` or `"srt"`.
    pub format: String,
    #[serde(default)]
    pub cues: Vec<SubtitleCue>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicVideoInspection {
    pub source_url: String,
    pub resolved_url: String,
    pub kind: PublicVideoUrlKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<VideoBlockedReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poster_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_media_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hls_playlist_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hls_segments_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hls_duration_ms: Option<u64>,
    #[serde(default)]
    pub subtitle_tracks: Vec<PublicVideoSubtitleTrack>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_text: Option<String>,
    pub trust_boundary: TrustBoundary,
}

impl PublicVideoInspection {
    fn blocked(
        source_url: String,
        resolved_url: String,
        kind: PublicVideoUrlKind,
        reason: VideoBlockedReason,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            source_url,
            resolved_url,
            kind,
            blocked_reason: Some(reason),
            blocked_detail: Some(detail.into()),
            title: None,
            description: None,
            duration_ms: None,
            poster_url: None,
            direct_media_url: None,
            hls_playlist_url: None,
            hls_segments_total: None,
            hls_duration_ms: None,
            subtitle_tracks: Vec::new(),
            transcript_text: None,
            trust_boundary: TrustBoundary::UntrustedExternal,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PublicVideoInspectConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_redirects: usize,
    pub max_html_bytes: usize,
    pub max_playlist_bytes: usize,
    pub max_subtitle_bytes: usize,
    pub max_subtitle_tracks: usize,
    pub max_transcript_chars: usize,
    pub user_agent: String,
    /// Strictly `false` by default (required on cloud servers). Desktop clients behind TUN
    /// proxies (Clash/Mihomo/Surge) may opt in to allow RFC 2544 Fake-IP (`198.18.0.0/15`)
    /// ONLY for validated non-IP public DNS hostnames.
    pub allow_desktop_tun_fake_ip: bool,
}

impl Default for PublicVideoInspectConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_html_bytes: DEFAULT_VIDEO_HTML_MAX_BYTES,
            max_playlist_bytes: DEFAULT_HLS_PLAYLIST_MAX_BYTES,
            max_subtitle_bytes: DEFAULT_SUBTITLE_MAX_BYTES,
            max_subtitle_tracks: DEFAULT_MAX_SUBTITLE_TRACKS,
            max_transcript_chars: DEFAULT_MAX_TRANSCRIPT_CHARS,
            user_agent: "WarpinHarnessFetch/0.2".to_owned(),
            allow_desktop_tun_fake_ip: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HlsByteRange {
    pub length: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HlsMapInit {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_range: Option<HlsByteRange>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HlsVariant {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codecs: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HlsSegment {
    pub uri: String,
    pub duration_ms: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub map: Option<HlsMapInit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_range: Option<HlsByteRange>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ParsedHlsPlaylist {
    Master {
        variants: Vec<HlsVariant>,
    },
    Media {
        target_duration_secs: Option<f64>,
        segments: Vec<HlsSegment>,
        total_duration_ms: u64,
    },
}

const BOT_CHALLENGE_MARKERS: &[&str] = &[
    "just a moment...",
    "verify you are human",
    "checking your browser",
    "cf-browser-verification",
    "challenges.cloudflare.com",
    "cf-turnstile",
    "g-recaptcha",
    "h-captcha",
    "hcaptcha",
    "altcha",
    "enable javascript and cookies to continue",
    "attention required! | cloudflare",
    "captcha-delivery",
    "please complete the security check",
    "bot detection",
];

const PAYWALL_MARKERS: &[&str] = &[
    "subscribe to watch",
    "members-only",
    "members only",
    "membership required",
    "subscription required",
    "purchase to watch",
    "premium members only",
    "unlock this video",
    "paywall",
];

const AUTH_HTML_MARKERS: &[&str] = &[
    "sign in to watch",
    "sign in to view",
    "log in to watch",
    "log in to view",
    "login required",
    "please sign in",
    "please log in",
    "this video is private",
    "private video",
];

/// Inspects a public video URL (direct video, HLS `.m3u8`, or public video HTML page)
/// with strict connection-layer SSRF checks, bounded reads, Fail-Closed DRM/CAPTCHA/auth/paywall
/// detection, and optional WebVTT/SRT subtitle extraction.
pub async fn inspect_public_video_url(
    ctx: &ToolContext,
    url: &str,
    config: &PublicVideoInspectConfig,
) -> Result<PublicVideoInspection, WebFetchError> {
    let guard = SsrfGuard::new().with_allow_desktop_tun_fake_ip(config.allow_desktop_tun_fake_ip);
    inspect_public_video_url_with_guard(ctx, url, config, guard).await
}

pub(crate) async fn inspect_public_video_url_with_guard(
    ctx: &ToolContext,
    raw_url: &str,
    config: &PublicVideoInspectConfig,
    guard: SsrfGuard,
) -> Result<PublicVideoInspection, WebFetchError> {
    if ctx.cancel.is_cancelled() {
        return Err(WebFetchError::Cancelled);
    }

    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(WebFetchError::InvalidUrl("URL must not be empty".into()));
    }

    let source_url = Url::parse(trimmed)
        .map_err(|e| WebFetchError::InvalidUrl(format!("invalid URL '{trimmed}': {e}")))?;
    let initial_kind = classify_url_hint(&source_url);

    if let Err(WebFetchError::SsrfBlocked { target, reason }) = guard.validate_url(&source_url) {
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            source_url.to_string(),
            initial_kind,
            VideoBlockedReason::SsrfBlocked,
            format!("{target}: {reason}"),
        ));
    }

    let client = build_client(config, &guard)?;
    let max_hops = config.max_redirects.min(DEFAULT_MAX_REDIRECTS);
    let max_html = config.max_html_bytes.clamp(1, DEFAULT_VIDEO_HTML_MAX_BYTES);
    let max_playlist = config
        .max_playlist_bytes
        .clamp(1, DEFAULT_HLS_PLAYLIST_MAX_BYTES);
    let max_subtitle = config
        .max_subtitle_bytes
        .clamp(1, DEFAULT_SUBTITLE_MAX_BYTES);

    match initial_kind {
        PublicVideoUrlKind::DirectVideo => {
            inspect_direct_video_candidate(
                ctx,
                &client,
                &guard,
                &source_url,
                max_hops,
                max_playlist,
            )
            .await
        }
        PublicVideoUrlKind::HlsPlaylist => {
            inspect_hls_playlist_url(
                ctx,
                &client,
                &guard,
                &source_url,
                &source_url,
                max_hops,
                max_playlist,
            )
            .await
        }
        PublicVideoUrlKind::VideoWebPage => {
            inspect_general_video_url(
                ctx,
                &client,
                &guard,
                &source_url,
                config,
                max_hops,
                max_html,
                max_playlist,
                max_subtitle,
            )
            .await
        }
    }
}

fn build_client(
    config: &PublicVideoInspectConfig,
    guard: &SsrfGuard,
) -> Result<reqwest::Client, WebFetchError> {
    let resolver = Arc::new(SsrfDnsResolver::new(guard.clone()));
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(config.connect_timeout)
        .timeout(config.request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(config.user_agent.clone())
        .dns_resolver(resolver)
        .build()
        .map_err(|e| WebFetchError::Http(format!("failed to build HTTP client: {e}")))
}

enum SendOutcome {
    Response {
        resolved_url: Url,
        response: reqwest::Response,
    },
    Blocked {
        resolved_url: Url,
        reason: VideoBlockedReason,
        detail: String,
    },
}

async fn send_with_ssrf_redirects(
    ctx: &ToolContext,
    client: &reqwest::Client,
    guard: &SsrfGuard,
    start_url: &Url,
    method: Method,
    range_header: Option<&str>,
    max_hops: usize,
) -> Result<SendOutcome, WebFetchError> {
    let mut current_url = start_url.clone();

    for hop in 0..=max_hops {
        if ctx.cancel.is_cancelled() {
            return Err(WebFetchError::Cancelled);
        }
        if let Err(WebFetchError::SsrfBlocked { target, reason }) = guard.validate_url(&current_url)
        {
            return Ok(SendOutcome::Blocked {
                resolved_url: current_url,
                reason: VideoBlockedReason::SsrfBlocked,
                detail: format!("{target}: {reason}"),
            });
        }

        let mut req = client.request(method.clone(), current_url.clone());
        if let Some(range) = range_header {
            req = req.header(RANGE, range);
        }

        let send_fut = req.send();
        let response = match tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(WebFetchError::Cancelled),
            res = send_fut => res,
        } {
            Ok(resp) => resp,
            Err(err) => match map_reqwest_error(err) {
                WebFetchError::SsrfBlocked { target, reason } => {
                    return Ok(SendOutcome::Blocked {
                        resolved_url: current_url,
                        reason: VideoBlockedReason::SsrfBlocked,
                        detail: format!("{target}: {reason}"),
                    });
                }
                other => return Err(other),
            },
        };

        let status = response.status();
        if status.is_redirection() {
            if hop >= max_hops {
                return Ok(SendOutcome::Blocked {
                    resolved_url: current_url,
                    reason: VideoBlockedReason::ExceedsBudget,
                    detail: format!("exceeded maximum redirects ({max_hops})"),
                });
            }
            let loc = response
                .headers()
                .get(LOCATION)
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
            if let Err(WebFetchError::SsrfBlocked { target, reason }) =
                guard.validate_url(&next_url)
            {
                return Ok(SendOutcome::Blocked {
                    resolved_url: next_url,
                    reason: VideoBlockedReason::SsrfBlocked,
                    detail: format!("{target}: {reason}"),
                });
            }
            current_url = next_url;
            continue;
        }

        return Ok(SendOutcome::Response {
            resolved_url: current_url,
            response,
        });
    }

    Ok(SendOutcome::Blocked {
        resolved_url: current_url,
        reason: VideoBlockedReason::ExceedsBudget,
        detail: format!("exceeded maximum redirects ({max_hops})"),
    })
}

async fn read_body_bounded(
    ctx: &ToolContext,
    response: reqwest::Response,
    max_bytes: usize,
    truncate_ok: bool,
) -> Result<Result<Vec<u8>, usize>, WebFetchError> {
    if !truncate_ok
        && let Some(len) = response.content_length()
        && len > max_bytes as u64
    {
        return Ok(Err(max_bytes));
    }

    let mut buf = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk_res) = tokio::select! {
        _ = ctx.cancel.cancelled() => return Err(WebFetchError::Cancelled),
        item = stream.next() => item,
    } {
        let chunk = chunk_res.map_err(map_reqwest_error)?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            if truncate_ok {
                let remaining = max_bytes.saturating_sub(buf.len());
                buf.extend_from_slice(&chunk[..remaining]);
                break;
            }
            return Ok(Err(max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(Ok(buf))
}

async fn inspect_direct_video_candidate(
    ctx: &ToolContext,
    client: &reqwest::Client,
    guard: &SsrfGuard,
    source_url: &Url,
    max_hops: usize,
    max_playlist: usize,
) -> Result<PublicVideoInspection, WebFetchError> {
    // Try bounded HEAD first to check headers/redirects without transferring payload.
    let head_outcome = send_with_ssrf_redirects(
        ctx,
        client,
        guard,
        source_url,
        Method::HEAD,
        None,
        max_hops,
    )
    .await?;

    let probe_url = match head_outcome {
        SendOutcome::Blocked {
            resolved_url,
            reason,
            detail,
        } => {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::DirectVideo,
                reason,
                detail,
            ));
        }
        SendOutcome::Response {
            resolved_url,
            response,
        } => {
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let media_type = extract_media_type(&headers);

            // Check immediate header-level bot challenge / auth / paywall on HEAD.
            if let Some((reason, detail)) = detect_header_access_block(status, &headers) {
                // For HTTP 403 without explicit challenge header, inspect a tiny GET body to
                // distinguish CAPTCHA/Cloudflare bot challenge from plain AuthRequired.
                if status == 403 && reason == VideoBlockedReason::AuthRequired {
                    return inspect_blocked_get_snippet(
                        ctx,
                        client,
                        guard,
                        source_url,
                        &resolved_url,
                        PublicVideoUrlKind::DirectVideo,
                        max_hops,
                    )
                    .await;
                }
                return Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    resolved_url.to_string(),
                    PublicVideoUrlKind::DirectVideo,
                    reason,
                    detail,
                ));
            }

            if status == 405 || status == 501 {
                // Server does not support HEAD; fall back cleanly to Range GET on resolved URL.
                resolved_url
            } else if !response.status().is_success() {
                return Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    resolved_url.to_string(),
                    PublicVideoUrlKind::DirectVideo,
                    VideoBlockedReason::UnsupportedMedia,
                    format!("HTTP {status} probing direct video URL"),
                ));
            } else if is_hls_content_type(&media_type) {
                return inspect_hls_playlist_url(
                    ctx,
                    client,
                    guard,
                    source_url,
                    &resolved_url,
                    max_hops,
                    max_playlist,
                )
                .await;
            } else {
                resolved_url
            }
        }
    };

    // Always verify actual media magic bytes via bounded Range GET (<= 64 KiB).
    let range_val = format!("bytes=0-{}", DEFAULT_DIRECT_PROBE_BYTES - 1);
    let get_outcome = send_with_ssrf_redirects(
        ctx,
        client,
        guard,
        &probe_url,
        Method::GET,
        Some(&range_val),
        max_hops,
    )
    .await?;

    let (resolved_url, response) = match get_outcome {
        SendOutcome::Blocked {
            resolved_url,
            reason,
            detail,
        } => {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::DirectVideo,
                reason,
                detail,
            ));
        }
        SendOutcome::Response {
            resolved_url,
            response,
        } => (resolved_url, response),
    };

    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let media_type = extract_media_type(&headers);

    if is_hls_content_type(&media_type) {
        return inspect_hls_playlist_url(
            ctx,
            client,
            guard,
            source_url,
            &resolved_url,
            max_hops,
            max_playlist,
        )
        .await;
    }

    let snippet = match read_body_bounded(ctx, response, DEFAULT_DIRECT_PROBE_BYTES, true).await? {
        Ok(b) => b,
        Err(max_b) => {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::DirectVideo,
                VideoBlockedReason::ExceedsBudget,
                format!("direct probe exceeded {max_b} bytes"),
            ));
        }
    };

    if let Some((reason, detail)) = detect_video_access_block(status, &headers, &snippet) {
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::DirectVideo,
            reason,
            detail,
        ));
    }

    if !(200..300).contains(&status) {
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::DirectVideo,
            VideoBlockedReason::UnsupportedMedia,
            format!("HTTP {status} probing direct video"),
        ));
    }

    verify_direct_video_probe_bytes(source_url, &resolved_url, &media_type, &snippet)
}

fn verify_direct_video_probe_bytes(
    source_url: &Url,
    resolved_url: &Url,
    media_type: &str,
    snippet: &[u8],
) -> Result<PublicVideoInspection, WebFetchError> {
    if is_valid_video_magic(snippet).is_some() {
        return Ok(PublicVideoInspection {
            source_url: source_url.to_string(),
            resolved_url: resolved_url.to_string(),
            kind: PublicVideoUrlKind::DirectVideo,
            blocked_reason: None,
            blocked_detail: None,
            title: filename_from_url(resolved_url),
            description: None,
            duration_ms: None,
            poster_url: None,
            direct_media_url: Some(resolved_url.to_string()),
            hls_playlist_url: None,
            hls_segments_total: None,
            hls_duration_ms: None,
            subtitle_tracks: Vec::new(),
            transcript_text: None,
            trust_boundary: TrustBoundary::UntrustedExternal,
        });
    }

    // Reject HTML login pages / paywalls / challenges disguised as `.mp4`!
    if is_html_content_type(media_type) || looks_like_html_bytes(snippet) {
        let html = String::from_utf8_lossy(snippet);
        if let Some((reason, detail)) = detect_html_gate(&html, None, false) {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::DirectVideo,
                reason,
                detail,
            ));
        }
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::DirectVideo,
            VideoBlockedReason::UnsupportedMedia,
            "HTML response received instead of video stream",
        ));
    }

    Ok(PublicVideoInspection::blocked(
        source_url.to_string(),
        resolved_url.to_string(),
        PublicVideoUrlKind::DirectVideo,
        VideoBlockedReason::UnsupportedMedia,
        format!("response payload failed video magic-byte verification (content-type: {media_type})"),
    ))
}

async fn inspect_blocked_get_snippet(
    ctx: &ToolContext,
    client: &reqwest::Client,
    guard: &SsrfGuard,
    source_url: &Url,
    target_url: &Url,
    kind: PublicVideoUrlKind,
    max_hops: usize,
) -> Result<PublicVideoInspection, WebFetchError> {
    let outcome = send_with_ssrf_redirects(
        ctx,
        client,
        guard,
        target_url,
        Method::GET,
        None,
        max_hops,
    )
    .await?;
    match outcome {
        SendOutcome::Blocked {
            resolved_url,
            reason,
            detail,
        } => Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            kind,
            reason,
            detail,
        )),
        SendOutcome::Response {
            resolved_url,
            response,
        } => {
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let body = read_body_bounded(ctx, response, ERROR_SNIPPET_MAX_BYTES, true)
                .await?
                .unwrap_or_default();
            let (reason, detail) = detect_video_access_block(status, &headers, &body)
                .unwrap_or_else(|| {
                    (
                        VideoBlockedReason::AuthRequired,
                        format!("HTTP {status} authentication/authorization required"),
                    )
                });
            Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                kind,
                reason,
                detail,
            ))
        }
    }
}

async fn inspect_hls_playlist_url(
    ctx: &ToolContext,
    client: &reqwest::Client,
    guard: &SsrfGuard,
    source_url: &Url,
    playlist_url: &Url,
    max_hops: usize,
    max_playlist: usize,
) -> Result<PublicVideoInspection, WebFetchError> {
    let outcome = send_with_ssrf_redirects(
        ctx,
        client,
        guard,
        playlist_url,
        Method::GET,
        None,
        max_hops,
    )
    .await?;

    let (resolved_url, response) = match outcome {
        SendOutcome::Blocked {
            resolved_url,
            reason,
            detail,
        } => {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::HlsPlaylist,
                reason,
                detail,
            ));
        }
        SendOutcome::Response {
            resolved_url,
            response,
        } => (resolved_url, response),
    };

    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = match read_body_bounded(ctx, response, max_playlist, false).await? {
        Ok(b) => b,
        Err(cap) => {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::HlsPlaylist,
                VideoBlockedReason::ExceedsBudget,
                format!("HLS playlist exceeded maximum size ({cap} bytes)"),
            ));
        }
    };

    if let Some((reason, detail)) = detect_video_access_block(status, &headers, &body) {
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::HlsPlaylist,
            reason,
            detail,
        ));
    }

    if !(200..300).contains(&status) {
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::HlsPlaylist,
            VideoBlockedReason::UnsupportedMedia,
            format!("HTTP {status} fetching HLS playlist"),
        ));
    }

    inspect_hls_playlist_body(
        ctx,
        client,
        guard,
        source_url,
        &resolved_url,
        &body,
        max_hops,
        max_playlist,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn inspect_hls_playlist_body(
    ctx: &ToolContext,
    client: &reqwest::Client,
    guard: &SsrfGuard,
    source_url: &Url,
    resolved_url: &Url,
    body: &[u8],
    max_hops: usize,
    max_playlist: usize,
) -> Result<PublicVideoInspection, WebFetchError> {
    let text = String::from_utf8_lossy(body);
    let parsed = match parse_hls_playlist(&text, resolved_url) {
        Ok(p) => p,
        Err(VideoBlockedReason::DrmProtected) => {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::HlsPlaylist,
                VideoBlockedReason::DrmProtected,
                "HLS playlist contains DRM / encrypted segments (#EXT-X-KEY or #EXT-X-SESSION-KEY)",
            ));
        }
        Err(other) => {
            if looks_like_html_bytes(body)
                && let Some((reason, detail)) = detect_html_gate(&text, None, false)
            {
                return Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    resolved_url.to_string(),
                    PublicVideoUrlKind::HlsPlaylist,
                    reason,
                    detail,
                ));
            }
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::HlsPlaylist,
                other,
                "invalid or unsupported HLS playlist",
            ));
        }
    };

    match parsed {
        ParsedHlsPlaylist::Media {
            segments,
            total_duration_ms,
            ..
        } => Ok(PublicVideoInspection {
            source_url: source_url.to_string(),
            resolved_url: resolved_url.to_string(),
            kind: PublicVideoUrlKind::HlsPlaylist,
            blocked_reason: None,
            blocked_detail: None,
            title: filename_from_url(resolved_url),
            description: None,
            duration_ms: Some(total_duration_ms),
            poster_url: None,
            direct_media_url: None,
            hls_playlist_url: Some(resolved_url.to_string()),
            hls_segments_total: Some(segments.len()),
            hls_duration_ms: Some(total_duration_ms),
            subtitle_tracks: Vec::new(),
            transcript_text: None,
            trust_boundary: TrustBoundary::UntrustedExternal,
        }),
        ParsedHlsPlaylist::Master { variants } => {
            let Some(chosen) = select_hls_variant(&variants) else {
                return Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    resolved_url.to_string(),
                    PublicVideoUrlKind::HlsPlaylist,
                    VideoBlockedReason::UnsupportedMedia,
                    "HLS master playlist has no playable variants",
                ));
            };

            let variant_url = Url::parse(&chosen.uri).map_err(|e| {
                WebFetchError::InvalidUrl(format!("invalid HLS variant URL '{}': {e}", chosen.uri))
            })?;

            // Strictly validate master -> media hop with SSRF guard!
            if let Err(WebFetchError::SsrfBlocked { target, reason }) =
                guard.validate_url(&variant_url)
            {
                return Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    variant_url.to_string(),
                    PublicVideoUrlKind::HlsPlaylist,
                    VideoBlockedReason::SsrfBlocked,
                    format!("HLS variant URL blocked by SSRF policy ({target}: {reason})"),
                ));
            }

            // Max 1 master -> media hop!
            let hop_outcome = send_with_ssrf_redirects(
                ctx,
                client,
                guard,
                &variant_url,
                Method::GET,
                None,
                max_hops,
            )
            .await?;

            let (media_url, media_resp) = match hop_outcome {
                SendOutcome::Blocked {
                    resolved_url: blocked_url,
                    reason,
                    detail,
                } => {
                    return Ok(PublicVideoInspection::blocked(
                        source_url.to_string(),
                        blocked_url.to_string(),
                        PublicVideoUrlKind::HlsPlaylist,
                        reason,
                        detail,
                    ));
                }
                SendOutcome::Response {
                    resolved_url: media_url,
                    response,
                } => (media_url, response),
            };

            let media_status = media_resp.status().as_u16();
            let media_headers = media_resp.headers().clone();
            let media_body = match read_body_bounded(ctx, media_resp, max_playlist, false).await? {
                Ok(b) => b,
                Err(cap) => {
                    return Ok(PublicVideoInspection::blocked(
                        source_url.to_string(),
                        media_url.to_string(),
                        PublicVideoUrlKind::HlsPlaylist,
                        VideoBlockedReason::ExceedsBudget,
                        format!("HLS media playlist exceeded maximum size ({cap} bytes)"),
                    ));
                }
            };

            if let Some((reason, detail)) =
                detect_video_access_block(media_status, &media_headers, &media_body)
            {
                return Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    media_url.to_string(),
                    PublicVideoUrlKind::HlsPlaylist,
                    reason,
                    detail,
                ));
            }

            if !(200..300).contains(&media_status) {
                return Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    media_url.to_string(),
                    PublicVideoUrlKind::HlsPlaylist,
                    VideoBlockedReason::UnsupportedMedia,
                    format!("HTTP {media_status} fetching HLS variant media playlist"),
                ));
            }

            let media_text = String::from_utf8_lossy(&media_body);
            match parse_hls_playlist(&media_text, &media_url) {
                Ok(ParsedHlsPlaylist::Media {
                    segments,
                    total_duration_ms,
                    ..
                }) => Ok(PublicVideoInspection {
                    source_url: source_url.to_string(),
                    resolved_url: resolved_url.to_string(),
                    kind: PublicVideoUrlKind::HlsPlaylist,
                    blocked_reason: None,
                    blocked_detail: None,
                    title: filename_from_url(resolved_url),
                    description: None,
                    duration_ms: Some(total_duration_ms),
                    poster_url: None,
                    direct_media_url: None,
                    hls_playlist_url: Some(media_url.to_string()),
                    hls_segments_total: Some(segments.len()),
                    hls_duration_ms: Some(total_duration_ms),
                    subtitle_tracks: Vec::new(),
                    transcript_text: None,
                    trust_boundary: TrustBoundary::UntrustedExternal,
                }),
                Ok(ParsedHlsPlaylist::Master { .. }) => Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    media_url.to_string(),
                    PublicVideoUrlKind::HlsPlaylist,
                    VideoBlockedReason::UnsupportedMedia,
                    "nested HLS master playlist exceeds max 1 master-to-media hop",
                )),
                Err(VideoBlockedReason::DrmProtected) => Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    media_url.to_string(),
                    PublicVideoUrlKind::HlsPlaylist,
                    VideoBlockedReason::DrmProtected,
                    "HLS media playlist contains DRM / encrypted segments (#EXT-X-KEY or #EXT-X-SESSION-KEY)",
                )),
                Err(other) => Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    media_url.to_string(),
                    PublicVideoUrlKind::HlsPlaylist,
                    other,
                    "invalid or unsupported HLS variant media playlist",
                )),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn inspect_general_video_url(
    ctx: &ToolContext,
    client: &reqwest::Client,
    guard: &SsrfGuard,
    source_url: &Url,
    config: &PublicVideoInspectConfig,
    max_hops: usize,
    max_html: usize,
    max_playlist: usize,
    max_subtitle: usize,
) -> Result<PublicVideoInspection, WebFetchError> {
    let outcome = send_with_ssrf_redirects(
        ctx,
        client,
        guard,
        source_url,
        Method::GET,
        None,
        max_hops,
    )
    .await?;

    let (resolved_url, response) = match outcome {
        SendOutcome::Blocked {
            resolved_url,
            reason,
            detail,
        } => {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::VideoWebPage,
                reason,
                detail,
            ));
        }
        SendOutcome::Response {
            resolved_url,
            response,
        } => (resolved_url, response),
    };

    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let media_type = extract_media_type(&headers);

    // Handle HTTP error / challenge / auth / paywall upfront without reading 2 MiB
    if !(200..300).contains(&status) || detect_header_access_block(status, &headers).is_some() {
        let snippet = read_body_bounded(ctx, response, ERROR_SNIPPET_MAX_BYTES, true)
            .await?
            .unwrap_or_default();
        if let Some((reason, detail)) = detect_video_access_block(status, &headers, &snippet) {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::VideoWebPage,
                reason,
                detail,
            ));
        }
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::VideoWebPage,
            VideoBlockedReason::UnsupportedMedia,
            format!("HTTP {status} fetching video URL"),
        ));
    }

    // Extensionless URL that serves video/* directly -> read only 64 KiB prefix & verify magic!
    if media_type.starts_with("video/") {
        let snippet = read_body_bounded(ctx, response, DEFAULT_DIRECT_PROBE_BYTES, true)
            .await?
            .unwrap_or_default();
        return verify_direct_video_probe_bytes(source_url, &resolved_url, &media_type, &snippet);
    }

    // Extensionless URL that serves an HLS playlist
    if is_hls_content_type(&media_type) {
        let body = match read_body_bounded(ctx, response, max_playlist, false).await? {
            Ok(b) => b,
            Err(cap) => {
                return Ok(PublicVideoInspection::blocked(
                    source_url.to_string(),
                    resolved_url.to_string(),
                    PublicVideoUrlKind::HlsPlaylist,
                    VideoBlockedReason::ExceedsBudget,
                    format!("HLS playlist exceeded maximum size ({cap} bytes)"),
                ));
            }
        };
        return inspect_hls_playlist_body(
            ctx,
            client,
            guard,
            source_url,
            &resolved_url,
            &body,
            max_hops,
            max_playlist,
        )
        .await;
    }

    // Extensionless URL with generic octet-stream may still be a direct video or HLS playlist!
    if matches!(
        media_type.as_str(),
        "application/octet-stream" | "binary/octet-stream"
    ) {
        let snippet = read_body_bounded(ctx, response, DEFAULT_DIRECT_PROBE_BYTES, true)
            .await?
            .unwrap_or_default();
        if is_valid_video_magic(&snippet).is_some() {
            return verify_direct_video_probe_bytes(
                source_url,
                &resolved_url,
                &media_type,
                &snippet,
            );
        }
        if starts_with_extm3u(&snippet) {
            return inspect_hls_playlist_body(
                ctx,
                client,
                guard,
                source_url,
                &resolved_url,
                &snippet,
                max_hops,
                max_playlist,
            )
            .await;
        }
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::VideoWebPage,
            VideoBlockedReason::UnsupportedMedia,
            format!("unsupported binary response (content-type: '{media_type}')"),
        ));
    }

    if !is_html_content_type(&media_type) && media_type != "text/plain" {
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::VideoWebPage,
            VideoBlockedReason::UnsupportedMedia,
            format!("unsupported media type '{media_type}'"),
        ));
    }

    let body = match read_body_bounded(ctx, response, max_html, false).await? {
        Ok(b) => b,
        Err(cap) => {
            return Ok(PublicVideoInspection::blocked(
                source_url.to_string(),
                resolved_url.to_string(),
                PublicVideoUrlKind::VideoWebPage,
                VideoBlockedReason::ExceedsBudget,
                format!("HTML page exceeded maximum size ({cap} bytes)"),
            ));
        }
    };

    // Detect raw HLS playlist served with text/plain
    if body.len() <= max_playlist && starts_with_extm3u(&body) {
        return inspect_hls_playlist_body(
            ctx,
            client,
            guard,
            source_url,
            &resolved_url,
            &body,
            max_hops,
            max_playlist,
        )
        .await;
    }

    if let Some((reason, detail)) = detect_video_access_block(status, &headers, &body) {
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::VideoWebPage,
            reason,
            detail,
        ));
    }

    let html = String::from_utf8_lossy(&body);
    let parsed = extract_video_page_metadata(&html, &resolved_url, guard);

    let has_playable_media =
        parsed.direct_media_url.is_some() || parsed.hls_playlist_url.is_some();

    // Check login form / paywall gates (never bypass!)
    if let Some((reason, detail)) =
        detect_html_gate(&html, parsed.is_accessible_for_free, has_playable_media)
    {
        return Ok(PublicVideoInspection::blocked(
            source_url.to_string(),
            resolved_url.to_string(),
            PublicVideoUrlKind::VideoWebPage,
            reason,
            detail,
        ));
    }

    // Fetch public <track> subtitle files (SSRF-guarded, <= 512 KiB each!)
    let mut subtitle_tracks = Vec::new();
    for track in parsed
        .candidate_tracks
        .into_iter()
        .take(config.max_subtitle_tracks)
    {
        if ctx.cancel.is_cancelled() {
            return Err(WebFetchError::Cancelled);
        }
        let Ok(track_url) = Url::parse(&track.url) else {
            continue;
        };
        if guard.validate_url(&track_url).is_err() {
            continue;
        }
        let Ok(SendOutcome::Response {
            resolved_url: resolved_track_url,
            response: track_resp,
        }) = send_with_ssrf_redirects(
            ctx,
            client,
            guard,
            &track_url,
            Method::GET,
            None,
            max_hops,
        )
        .await
        else {
            continue;
        };

        if !track_resp.status().is_success() {
            continue;
        }
        let Ok(Ok(track_bytes)) = read_body_bounded(ctx, track_resp, max_subtitle, false).await
        else {
            continue;
        };
        let track_text = String::from_utf8_lossy(&track_bytes);
        let (format, cues) = parse_subtitle_auto(&track_text, &resolved_track_url);
        if !cues.is_empty() {
            subtitle_tracks.push(PublicVideoSubtitleTrack {
                label: track.label,
                lang: track.lang,
                url: resolved_track_url.to_string(),
                format: format.to_owned(),
                cues,
            });
        }
    }

    let transcript_text = parsed
        .json_ld_transcript
        .filter(|t| !t.trim().is_empty())
        .or_else(|| {
            subtitle_tracks
                .iter()
                .find(|t| !t.cues.is_empty())
                .map(|t| format_cues_as_transcript(&t.cues))
        })
        .map(|t| truncate_chars(&t, config.max_transcript_chars));

    Ok(PublicVideoInspection {
        source_url: source_url.to_string(),
        resolved_url: resolved_url.to_string(),
        kind: PublicVideoUrlKind::VideoWebPage,
        blocked_reason: None,
        blocked_detail: None,
        title: parsed.title,
        description: parsed.description,
        duration_ms: parsed.duration_ms,
        poster_url: parsed.poster_url,
        direct_media_url: parsed.direct_media_url,
        hls_playlist_url: parsed.hls_playlist_url,
        hls_segments_total: None,
        hls_duration_ms: None,
        subtitle_tracks,
        transcript_text,
        trust_boundary: TrustBoundary::UntrustedExternal,
    })
}

fn classify_url_hint(url: &Url) -> PublicVideoUrlKind {
    match url_extension_lower(url).as_deref() {
        Some("mp4" | "mov" | "m4v" | "webm" | "mkv") => PublicVideoUrlKind::DirectVideo,
        Some("m3u8" | "m3u") => PublicVideoUrlKind::HlsPlaylist,
        _ => PublicVideoUrlKind::VideoWebPage,
    }
}

fn url_extension_lower(url: &Url) -> Option<String> {
    let seg = url.path_segments()?.next_back()?;
    let (_, ext) = seg.rsplit_once('.')?;
    let trimmed = ext.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 10 {
        None
    } else {
        Some(trimmed)
    }
}

fn filename_from_url(url: &Url) -> Option<String> {
    url.path_segments()?
        .next_back()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_media_type(headers: &HeaderMap) -> String {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "application/octet-stream".to_owned())
}

fn is_hls_content_type(media_type: &str) -> bool {
    matches!(
        media_type,
        "application/vnd.apple.mpegurl" | "application/x-mpegurl" | "audio/mpegurl"
    )
}

fn is_html_content_type(media_type: &str) -> bool {
    matches!(media_type, "text/html" | "application/xhtml+xml")
}

fn starts_with_extm3u(bytes: &[u8]) -> bool {
    let stripped = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let trimmed = stripped
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &stripped[i..])
        .unwrap_or(&[]);
    trimmed.starts_with(b"#EXTM3U")
}

fn looks_like_html_bytes(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(4096)];
    let lower = String::from_utf8_lossy(sample).to_ascii_lowercase();
    let trimmed = lower.trim_start();
    trimmed.starts_with("<!doctype html")
        || trimmed.starts_with("<html")
        || trimmed.starts_with("<head")
        || trimmed.starts_with("<body")
        || (lower.contains("<html") && (lower.contains("</html>") || lower.contains("<body")))
        || (lower.contains("<form") && lower.contains("<input"))
}

/// Validates leading bytes against known video container signatures, rejecting HTML/text/non-video.
///
/// Returns the canonical container extension (`"mp4"`, `"webm"`, `"ts"`, `"avi"`, `"flv"`, `"ogv"`)
/// when valid video magic bytes are matched.
pub fn is_valid_video_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.is_empty() || looks_like_html_bytes(bytes) || starts_with_extm3u(bytes) {
        return None;
    }

    // ISO Base Media (MP4 / MOV / M4V / fMP4): [size:4][ftyp|moov|mdat|wide|free|skip|styp]
    if bytes.len() >= 12 {
        let box_size = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let fourcc = &bytes[4..8];
        if fourcc == b"ftyp" || fourcc == b"styp" {
            // Exclude audio-only M4A brand if explicitly M4A without video? Actually allow ftyp video containers,
            // reject M4A audio-only brand when unambiguous.
            if &bytes[8..12] != b"M4A " {
                return Some("mp4");
            }
        }
        if matches!(fourcc, b"moov" | b"mdat" | b"wide" | b"free" | b"skip")
            && (box_size == 1 || box_size >= 8)
        {
            return Some("mov");
        }
    }

    // EBML (WebM / Matroska MKV)
    if bytes.len() >= 4 && &bytes[..4] == b"\x1A\x45\xDF\xA3" {
        return Some("webm");
    }

    // MPEG-TS (188-byte packets with 0x47 sync byte)
    if bytes.len() >= 376 && bytes[0] == 0x47 && bytes[188] == 0x47 {
        return Some("ts");
    }
    if bytes.len() >= 188 && bytes[0] == 0x47 && bytes[..188].contains(&0) {
        return Some("ts");
    }

    // AVI (RIFF....AVI )
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"AVI " {
        return Some("avi");
    }

    // FLV
    if bytes.len() >= 4 && &bytes[..3] == b"FLV" && bytes[3] == 0x01 {
        return Some("flv");
    }

    // Ogg video
    if bytes.len() >= 4 && &bytes[..4] == b"OggS" {
        return Some("ogv");
    }

    None
}

fn detect_header_access_block(
    status_code: u16,
    headers: &HeaderMap,
) -> Option<(VideoBlockedReason, String)> {
    if let Some(cf) = headers.get("cf-mitigated").and_then(|v| v.to_str().ok())
        && cf.to_ascii_lowercase().contains("challenge")
    {
        return Some((
            VideoBlockedReason::BotChallenge,
            "Cloudflare anti-bot challenge header (cf-mitigated: challenge)".into(),
        ));
    }
    if headers.contains_key("x-datadome") || headers.contains_key("x-captcha-required") {
        return Some((
            VideoBlockedReason::BotChallenge,
            "Anti-bot challenge header detected".into(),
        ));
    }
    if let Some(waf) = headers
        .get("x-amzn-waf-action")
        .and_then(|v| v.to_str().ok())
        && waf.to_ascii_lowercase().contains("captcha")
    {
        return Some((
            VideoBlockedReason::BotChallenge,
            "AWS WAF CAPTCHA challenge header detected".into(),
        ));
    }
    if status_code == 429 {
        return Some((
            VideoBlockedReason::BotChallenge,
            "HTTP 429 rate-limit / anti-bot throttle".into(),
        ));
    }
    if status_code == 402 {
        return Some((
            VideoBlockedReason::PaywallRequired,
            "HTTP 402 payment / subscription required".into(),
        ));
    }
    if status_code == 401 || status_code == 403 || headers.contains_key(WWW_AUTHENTICATE) {
        return Some((
            VideoBlockedReason::AuthRequired,
            format!("HTTP {status_code} authentication/authorization required"),
        ));
    }
    None
}

/// Inspects HTTP status, headers, and a bounded body sample for CAPTCHA/bot challenges,
/// paywalls, and authentication walls (Fail-Closed, zero bypass).
pub fn detect_video_access_block(
    status_code: u16,
    headers: &HeaderMap,
    body: &[u8],
) -> Option<(VideoBlockedReason, String)> {
    // 1. Header-level bot challenge ALWAYS wins over generic 403
    if let Some((VideoBlockedReason::BotChallenge, detail)) =
        detect_header_access_block(status_code, headers)
    {
        return Some((VideoBlockedReason::BotChallenge, detail));
    }

    // 2. Body-level CAPTCHA / Turnstile / anti-bot challenge check BEFORE generic 403 auth
    let sample = &body[..body.len().min(ERROR_SNIPPET_MAX_BYTES)];
    let lower = String::from_utf8_lossy(sample).to_ascii_lowercase();
    for marker in BOT_CHALLENGE_MARKERS {
        if lower.contains(marker)
            && (matches!(status_code, 403 | 429 | 503) || body.len() < 49_152)
        {
            return Some((
                VideoBlockedReason::BotChallenge,
                format!("Anti-bot / CAPTCHA challenge detected ('{marker}')"),
            ));
        }
    }

    // 3. Paywall HTTP 402 or 403 paywall body
    if status_code == 402 {
        return Some((
            VideoBlockedReason::PaywallRequired,
            "HTTP 402 payment / subscription required".into(),
        ));
    }
    if status_code == 403 && PAYWALL_MARKERS.iter().any(|m| lower.contains(m)) {
        return Some((
            VideoBlockedReason::PaywallRequired,
            "HTTP 403 paywall / subscription required".into(),
        ));
    }

    // 4. Auth HTTP 401 / 403 / WWW-Authenticate
    if status_code == 401 || status_code == 403 || headers.contains_key(WWW_AUTHENTICATE) {
        return Some((
            VideoBlockedReason::AuthRequired,
            format!("HTTP {status_code} authentication/authorization required"),
        ));
    }

    None
}

fn detect_html_gate(
    html: &str,
    is_accessible_for_free: Option<bool>,
    has_playable_media: bool,
) -> Option<(VideoBlockedReason, String)> {
    let lower = html.to_ascii_lowercase();

    // Bot challenge check on HTML body
    if html.len() < 131_072 && (!has_playable_media || html.len() < 49_152) {
        for marker in BOT_CHALLENGE_MARKERS {
            if lower.contains(marker) {
                return Some((
                    VideoBlockedReason::BotChallenge,
                    format!("Anti-bot / CAPTCHA challenge detected ('{marker}')"),
                ));
            }
        }
    }

    // Schema.org explicitly declares paywall (fail closed even if a preview contentUrl exists)
    if is_accessible_for_free == Some(false) {
        return Some((
            VideoBlockedReason::PaywallRequired,
            "VideoObject declares isAccessibleForFree=false".into(),
        ));
    }

    if has_playable_media {
        return None;
    }

    // Paywall phrases when no public playable media was found
    for marker in PAYWALL_MARKERS {
        if lower.contains(marker) {
            return Some((
                VideoBlockedReason::PaywallRequired,
                format!("Paywall detected ('{marker}')"),
            ));
        }
    }

    // Login form (<input type="password">) or explicit login wall without public media
    let has_password_input =
        lower.contains("type=\"password\"") || lower.contains("type='password'");
    let has_login_context = lower.contains("sign in")
        || lower.contains("log in")
        || lower.contains("login")
        || lower.contains("signin")
        || lower.contains("authenticate")
        || lower.contains("password");
    if has_password_input && has_login_context {
        return Some((
            VideoBlockedReason::AuthRequired,
            "Login form detected; authentication required".into(),
        ));
    }

    for marker in AUTH_HTML_MARKERS {
        if lower.contains(marker) {
            return Some((
                VideoBlockedReason::AuthRequired,
                format!("Authentication gate detected ('{marker}')"),
            ));
        }
    }

    None
}

/// Parses an HLS `.m3u8` playlist (master or media), enforcing Fail-Closed DRM rejection
/// on `#EXT-X-SESSION-KEY` or `#EXT-X-KEY` with any `METHOD != NONE` (or missing `METHOD`).
pub fn parse_hls_playlist(
    text: &str,
    base_url: &Url,
) -> Result<ParsedHlsPlaylist, VideoBlockedReason> {
    let clean = text.trim_start_matches('\u{FEFF}');
    let lines: Vec<&str> = clean.lines().map(str::trim).collect();

    let first_non_empty = lines
        .iter()
        .find(|l| !l.is_empty())
        .copied()
        .unwrap_or_default();
    if !first_non_empty.starts_with("#EXTM3U") {
        return Err(VideoBlockedReason::UnsupportedMedia);
    }

    // First pass: Fail-Closed DRM scan over EVERY line in the playlist!
    for line in &lines {
        if line.is_empty() || !line.starts_with('#') {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("#EXT-X-SESSION-KEY:") || upper == "#EXT-X-SESSION-KEY" {
            return Err(VideoBlockedReason::DrmProtected);
        }
        if upper.starts_with("#EXT-X-KEY:") || upper == "#EXT-X-KEY" {
            let attrs_str = line.split_once(':').map(|(_, v)| v).unwrap_or("");
            let attrs = parse_hls_attribute_list(attrs_str);
            let method = attrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("METHOD"))
                .map(|(_, v)| v.trim().trim_matches('"'));
            if !method.is_some_and(|m| m.eq_ignore_ascii_case("NONE")) {
                return Err(VideoBlockedReason::DrmProtected);
            }
        }
    }

    // Second pass: determine master vs media playlist
    let is_master = lines
        .iter()
        .any(|l| l.starts_with("#EXT-X-STREAM-INF:"));

    if is_master {
        let mut variants = Vec::new();
        let mut pending_stream_inf: Option<&str> = None;

        for line in &lines {
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("#EXT-X-STREAM-INF:") {
                pending_stream_inf = Some(rest);
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            if let Some(attrs_str) = pending_stream_inf.take() {
                let Ok(resolved) = base_url.join(line) else {
                    continue;
                };
                let attrs = parse_hls_attribute_list(attrs_str);
                let bandwidth = attrs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("BANDWIDTH"))
                    .and_then(|(_, v)| v.trim().parse::<u64>().ok());
                let resolution = attrs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("RESOLUTION"))
                    .and_then(|(_, v)| parse_resolution(v));
                let codecs = attrs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("CODECS"))
                    .map(|(_, v)| v.trim().trim_matches('"').to_owned());

                variants.push(HlsVariant {
                    uri: resolved.to_string(),
                    bandwidth,
                    resolution,
                    codecs,
                });
            }
        }

        return Ok(ParsedHlsPlaylist::Master { variants });
    }

    // Media playlist parsing
    let mut target_duration_secs = None;
    let mut active_map: Option<HlsMapInit> = None;
    let mut pending_duration_ms: Option<u64> = None;
    let mut pending_byte_range: Option<HlsByteRange> = None;
    let mut last_byterange_uri: Option<String> = None;
    let mut last_byterange_end: u64 = 0;
    let mut cursor_ms: u64 = 0;
    let mut segments = Vec::new();

    for line in &lines {
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXT-X-TARGETDURATION:") {
            target_duration_secs = rest.trim().parse::<f64>().ok();
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXT-X-MAP:") {
            let attrs = parse_hls_attribute_list(rest);
            if let Some((_, raw_uri)) = attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("URI"))
                && let Ok(resolved) = base_url.join(raw_uri.trim().trim_matches('"'))
            {
                let byte_range = attrs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("BYTERANGE"))
                    .and_then(|(_, v)| parse_hls_byterange(v.trim().trim_matches('"')));
                active_map = Some(HlsMapInit {
                    uri: resolved.to_string(),
                    byte_range,
                });
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXT-X-BYTERANGE:") {
            pending_byte_range = parse_hls_byterange(rest.trim());
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXTINF:") {
            let dur_str = rest.split(',').next().unwrap_or("").trim();
            if let Ok(secs) = dur_str.parse::<f64>()
                && secs.is_finite()
                && secs >= 0.0
            {
                pending_duration_ms = Some((secs * 1000.0).round() as u64);
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }

        if let Some(duration_ms) = pending_duration_ms.take() {
            let Ok(resolved) = base_url.join(line) else {
                pending_byte_range = None;
                continue;
            };
            let uri_str = resolved.to_string();
            let resolved_byte_range = pending_byte_range.take().map(|br| {
                let offset = match br.offset {
                    Some(off) => off,
                    None if last_byterange_uri.as_deref() == Some(uri_str.as_str()) => {
                        last_byterange_end
                    }
                    None => 0,
                };
                last_byterange_uri = Some(uri_str.clone());
                last_byterange_end = offset.saturating_add(br.length);
                HlsByteRange {
                    length: br.length,
                    offset: Some(offset),
                }
            });

            let start_ms = cursor_ms;
            let end_ms = cursor_ms.saturating_add(duration_ms);
            cursor_ms = end_ms;

            segments.push(HlsSegment {
                uri: uri_str,
                duration_ms,
                start_ms,
                end_ms,
                map: active_map.clone(),
                byte_range: resolved_byte_range,
            });
        }
    }

    if segments.is_empty() {
        return Err(VideoBlockedReason::UnsupportedMedia);
    }

    Ok(ParsedHlsPlaylist::Media {
        target_duration_secs,
        segments,
        total_duration_ms: cursor_ms,
    })
}

/// Selects a bounded HLS variant from a master playlist, preferring the lowest reasonable
/// bandwidth at `<= 720p` (or falling back to lowest bandwidth if resolution is unavailable or > 720p).
pub fn select_hls_variant(variants: &[HlsVariant]) -> Option<&HlsVariant> {
    if variants.is_empty() {
        return None;
    }

    // Tier 1: variants declaring height <= 720p
    let under_720: Vec<&HlsVariant> = variants
        .iter()
        .filter(|v| v.resolution.is_some_and(|(_, h)| h > 0 && h <= 720))
        .collect();
    if !under_720.is_empty() {
        return under_720.into_iter().min_by_key(|v| {
            (
                v.bandwidth.unwrap_or(u64::MAX),
                v.resolution.map(|(_, h)| h).unwrap_or(u32::MAX),
            )
        });
    }

    // Tier 2: variants without declared resolution
    let no_res: Vec<&HlsVariant> = variants.iter().filter(|v| v.resolution.is_none()).collect();
    if !no_res.is_empty() {
        return no_res
            .into_iter()
            .min_by_key(|v| v.bandwidth.unwrap_or(u64::MAX));
    }

    // Tier 3: all variants > 720p -> pick lowest height, then lowest bandwidth
    variants.iter().min_by_key(|v| {
        (
            v.resolution.map(|(_, h)| h).unwrap_or(u32::MAX),
            v.bandwidth.unwrap_or(u64::MAX),
        )
    })
}

fn parse_hls_attribute_list(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b',' || bytes[i] == b'\t') {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            continue;
        }
        let key = input[key_start..i].trim().to_owned();
        i += 1; // skip '='

        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            let s = input[val_start..i].to_owned();
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            s
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            input[val_start..i].trim().to_owned()
        };

        if !key.is_empty() {
            out.push((key, val));
        }
    }

    out
}

fn parse_resolution(raw: &str) -> Option<(u32, u32)> {
    let clean = raw.trim().trim_matches('"');
    let (w, h) = clean.split_once('x').or_else(|| clean.split_once('X'))?;
    Some((w.trim().parse().ok()?, h.trim().parse().ok()?))
}

fn parse_hls_byterange(raw: &str) -> Option<HlsByteRange> {
    if let Some((len_s, off_s)) = raw.split_once('@') {
        Some(HlsByteRange {
            length: len_s.trim().parse().ok()?,
            offset: Some(off_s.trim().parse().ok()?),
        })
    } else {
        Some(HlsByteRange {
            length: raw.trim().parse().ok()?,
            offset: None,
        })
    }
}

struct CandidateSubtitleTrack {
    url: String,
    lang: Option<String>,
    label: Option<String>,
}

struct ExtractedVideoPageMeta {
    title: Option<String>,
    description: Option<String>,
    duration_ms: Option<u64>,
    poster_url: Option<String>,
    direct_media_url: Option<String>,
    hls_playlist_url: Option<String>,
    json_ld_transcript: Option<String>,
    is_accessible_for_free: Option<bool>,
    candidate_tracks: Vec<CandidateSubtitleTrack>,
}

fn extract_video_page_metadata(
    html: &str,
    base_url: &Url,
    guard: &SsrfGuard,
) -> ExtractedVideoPageMeta {
    let doc = Html::parse_document(html);

    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut duration_ms: Option<u64> = None;
    let mut poster_url: Option<String> = None;
    let mut direct_media_url: Option<String> = None;
    let mut hls_playlist_url: Option<String> = None;
    let mut json_ld_transcript: Option<String> = None;
    let mut is_accessible_for_free: Option<bool> = None;
    let mut candidate_tracks: Vec<CandidateSubtitleTrack> = Vec::new();

    let mut og_video_urls: Vec<String> = Vec::new();
    let mut og_video_type: Option<String> = None;
    let mut meta_desc_fallback: Option<String> = None;

    // 1. OpenGraph & standard <meta> tags
    if let Ok(meta_sel) = Selector::parse("meta") {
        for el in doc.select(&meta_sel) {
            let content = el.value().attr("content").map(str::trim).unwrap_or("");
            if content.is_empty() {
                continue;
            }
            let key = el
                .value()
                .attr("property")
                .or_else(|| el.value().attr("name"))
                .map(|s| s.trim().to_ascii_lowercase());
            match key.as_deref() {
                Some("og:title") if title.is_none() => title = Some(content.to_owned()),
                Some("og:description") if description.is_none() => {
                    description = Some(content.to_owned());
                }
                Some("description") if meta_desc_fallback.is_none() => {
                    meta_desc_fallback = Some(content.to_owned());
                }
                Some("og:image" | "og:image:secure_url") if poster_url.is_none() => {
                    poster_url = resolve_safe_url(base_url, content, guard);
                }
                Some("og:video" | "og:video:url" | "og:video:secure_url") => {
                    og_video_urls.push(content.to_owned());
                }
                Some("og:video:type") if og_video_type.is_none() => {
                    og_video_type = Some(content.to_ascii_lowercase());
                }
                _ => {}
            }
        }
    }

    // 2. Schema.org JSON-LD VideoObject
    if let Ok(ld_sel) = Selector::parse("script[type=\"application/ld+json\"]") {
        for el in doc.select(&ld_sel) {
            let raw_json = el.text().collect::<String>();
            if let Ok(val) = serde_json::from_str::<Value>(raw_json.trim()) {
                let mut objects = Vec::new();
                collect_video_objects(&val, &mut objects);
                for obj in objects {
                    if title.is_none()
                        && let Some(s) = json_nonempty_str(obj, "name")
                    {
                        title = Some(s);
                    }
                    if description.is_none()
                        && let Some(s) = json_nonempty_str(obj, "description")
                    {
                        description = Some(s);
                    }
                    if duration_ms.is_none()
                        && let Some(dur) = json_nonempty_str(obj, "duration")
                    {
                        duration_ms = parse_iso8601_duration_ms(&dur);
                    }
                    if poster_url.is_none()
                        && let Some(thumb) = extract_json_ld_thumbnail(obj)
                    {
                        poster_url = resolve_safe_url(base_url, &thumb, guard);
                    }
                    if json_ld_transcript.is_none()
                        && let Some(tr) = json_nonempty_str(obj, "transcript")
                    {
                        json_ld_transcript = Some(tr);
                    }
                    if is_accessible_for_free.is_none()
                        && let Some(free) = extract_json_ld_bool(obj, "isAccessibleForFree")
                    {
                        is_accessible_for_free = Some(free);
                    }
                    if let Some(content_url) = json_nonempty_str(obj, "contentUrl") {
                        assign_media_candidate(
                            base_url,
                            &content_url,
                            None,
                            guard,
                            &mut direct_media_url,
                            &mut hls_playlist_url,
                        );
                    }
                }
            }
        }
    }

    // 3. HTML5 <video>, <source>, <track>
    if let Ok(video_sel) = Selector::parse("video") {
        let source_sel = Selector::parse("source").ok();
        let track_sel = Selector::parse("track").ok();

        for video in doc.select(&video_sel) {
            if poster_url.is_none()
                && let Some(poster) = video.value().attr("poster").map(str::trim)
                && !poster.is_empty()
            {
                poster_url = resolve_safe_url(base_url, poster, guard);
            }
            if let Some(src) = video.value().attr("src").map(str::trim)
                && !src.is_empty()
            {
                assign_media_candidate(
                    base_url,
                    src,
                    video.value().attr("type"),
                    guard,
                    &mut direct_media_url,
                    &mut hls_playlist_url,
                );
            }
            if let Some(ref sel) = source_sel {
                for src_el in video.select(sel) {
                    if let Some(src) = src_el.value().attr("src").map(str::trim)
                        && !src.is_empty()
                    {
                        assign_media_candidate(
                            base_url,
                            src,
                            src_el.value().attr("type"),
                            guard,
                            &mut direct_media_url,
                            &mut hls_playlist_url,
                        );
                    }
                }
            }
            if let Some(ref sel) = track_sel {
                for tr_el in video.select(sel) {
                    let kind = tr_el
                        .value()
                        .attr("kind")
                        .map(|s| s.trim().to_ascii_lowercase());
                    // HTML5 default <track> kind is subtitles; accept missing, subtitles, or captions.
                    if !matches!(kind.as_deref(), None | Some("subtitles") | Some("captions")) {
                        continue;
                    }
                    if let Some(src) = tr_el.value().attr("src").map(str::trim)
                        && !src.is_empty()
                        && let Some(resolved) = resolve_safe_url(base_url, src, guard)
                    {
                        candidate_tracks.push(CandidateSubtitleTrack {
                            url: resolved,
                            lang: tr_el
                                .value()
                                .attr("srclang")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned),
                            label: tr_el
                                .value()
                                .attr("label")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned),
                        });
                    }
                }
            }
        }
    }

    // 4. OpenGraph og:video candidates (only direct video or HLS, never text/html embeds!)
    for og_url in og_video_urls {
        assign_media_candidate(
            base_url,
            &og_url,
            og_video_type.as_deref(),
            guard,
            &mut direct_media_url,
            &mut hls_playlist_url,
        );
    }

    // 5. Fallback <title> and <meta name="description">
    if title.is_none()
        && let Ok(title_sel) = Selector::parse("title")
        && let Some(el) = doc.select(&title_sel).next()
    {
        let t = el.text().collect::<String>();
        let trimmed = t.split_whitespace().collect::<Vec<_>>().join(" ");
        if !trimmed.is_empty() {
            title = Some(trimmed);
        }
    }
    if description.is_none() {
        description = meta_desc_fallback;
    }

    ExtractedVideoPageMeta {
        title,
        description,
        duration_ms,
        poster_url,
        direct_media_url,
        hls_playlist_url,
        json_ld_transcript,
        is_accessible_for_free,
        candidate_tracks,
    }
}

fn resolve_safe_url(base_url: &Url, raw: &str, guard: &SsrfGuard) -> Option<String> {
    let resolved = base_url.join(raw.trim()).ok()?;
    guard.validate_url(&resolved).ok()?;
    Some(resolved.to_string())
}

fn assign_media_candidate(
    base_url: &Url,
    raw_url: &str,
    declared_type: Option<&str>,
    guard: &SsrfGuard,
    direct_media_url: &mut Option<String>,
    hls_playlist_url: &mut Option<String>,
) {
    let Some(resolved_str) = resolve_safe_url(base_url, raw_url, guard) else {
        return;
    };
    let Ok(resolved) = Url::parse(&resolved_str) else {
        return;
    };
    let type_lower = declared_type.map(|t| {
        t.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    });
    let ext = url_extension_lower(&resolved);

    if matches!(ext.as_deref(), Some("m3u8" | "m3u"))
        || type_lower.as_deref().is_some_and(is_hls_content_type)
    {
        if hls_playlist_url.is_none() {
            *hls_playlist_url = Some(resolved_str);
        }
        return;
    }

    // Never classify text/html embed URLs as direct video media!
    if matches!(
        type_lower.as_deref(),
        Some("text/html" | "application/x-shockwave-flash")
    ) {
        return;
    }

    let is_direct = matches!(
        ext.as_deref(),
        Some("mp4" | "mov" | "m4v" | "webm" | "mkv")
    ) || type_lower
        .as_deref()
        .is_some_and(|t| t.starts_with("video/"));
    if is_direct && direct_media_url.is_none() {
        *direct_media_url = Some(resolved_str);
    }
}

fn collect_video_objects<'a>(val: &'a Value, out: &mut Vec<&'a serde_json::Map<String, Value>>) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_video_objects(item, out);
            }
        }
        Value::Object(map) => {
            let is_video_obj = match map.get("@type") {
                Some(Value::String(s)) => s.eq_ignore_ascii_case("VideoObject"),
                Some(Value::Array(arr)) => arr.iter().any(|v| {
                    v.as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("VideoObject"))
                }),
                _ => false,
            };
            if is_video_obj {
                out.push(map);
            }
            if let Some(graph) = map.get("@graph") {
                collect_video_objects(graph, out);
            }
            if let Some(main_entity) = map.get("mainEntity") {
                collect_video_objects(main_entity, out);
            }
            if let Some(video) = map.get("video") {
                collect_video_objects(video, out);
            }
        }
        _ => {}
    }
}

fn json_nonempty_str(map: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_json_ld_thumbnail(map: &serde_json::Map<String, Value>) -> Option<String> {
    match map.get("thumbnailUrl")? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Array(arr) => arr
            .iter()
            .find_map(|v| match v {
                Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
                Value::Object(obj) => json_nonempty_str(obj, "url"),
                _ => None,
            }),
        Value::Object(obj) => json_nonempty_str(obj, "url"),
        _ => None,
    }
}

fn extract_json_ld_bool(map: &serde_json::Map<String, Value>, key: &str) -> Option<bool> {
    match map.get(key)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Parses an ISO-8601 duration string (e.g. `"PT1H2M3.5S"`, `"PT15M33S"`, `"P1DT2H"`) into milliseconds.
pub fn parse_iso8601_duration_ms(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_uppercase();
    let rest = s.strip_prefix('P')?;
    if rest.is_empty() {
        return None;
    }

    let (date_part, time_part) = match rest.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (rest, None),
    };

    let mut total_secs: f64 = 0.0;
    let mut matched_any = false;

    if !date_part.is_empty() {
        let mut num_buf = String::new();
        for ch in date_part.chars() {
            if ch.is_ascii_digit() || ch == '.' || ch == ',' {
                num_buf.push(if ch == ',' { '.' } else { ch });
            } else {
                let val: f64 = num_buf.parse().ok()?;
                num_buf.clear();
                match ch {
                    'D' => total_secs += val * 86_400.0,
                    'W' => total_secs += val * 7.0 * 86_400.0,
                    _ => return None,
                }
                matched_any = true;
            }
        }
        if !num_buf.is_empty() {
            return None;
        }
    }

    if let Some(t) = time_part {
        let mut num_buf = String::new();
        for ch in t.chars() {
            if ch.is_ascii_digit() || ch == '.' || ch == ',' {
                num_buf.push(if ch == ',' { '.' } else { ch });
            } else {
                let val: f64 = num_buf.parse().ok()?;
                num_buf.clear();
                match ch {
                    'H' => total_secs += val * 3600.0,
                    'M' => total_secs += val * 60.0,
                    'S' => total_secs += val,
                    _ => return None,
                }
                matched_any = true;
            }
        }
        if !num_buf.is_empty() {
            return None;
        }
    }

    if !matched_any || !total_secs.is_finite() || total_secs < 0.0 {
        return None;
    }
    Some((total_secs * 1000.0).round() as u64)
}

fn parse_subtitle_auto(text: &str, url: &Url) -> (&'static str, Vec<SubtitleCue>) {
    let trimmed = text.trim_start_matches('\u{FEFF}').trim_start();
    let is_vtt = trimmed.starts_with("WEBVTT")
        || url_extension_lower(url).as_deref() == Some("vtt");
    if is_vtt {
        ("vtt", parse_webvtt(text))
    } else {
        ("srt", parse_srt(text))
    }
}

/// Parses a WebVTT subtitle file into clean timestamped `SubtitleCue`s.
pub fn parse_webvtt(input: &str) -> Vec<SubtitleCue> {
    parse_cue_blocks(input, true)
}

/// Parses an SRT subtitle file into clean timestamped `SubtitleCue`s.
pub fn parse_srt(input: &str) -> Vec<SubtitleCue> {
    parse_cue_blocks(input, false)
}

fn parse_cue_blocks(input: &str, is_vtt: bool) -> Vec<SubtitleCue> {
    let normalized = input
        .trim_start_matches('\u{FEFF}')
        .replace("\r\n", "\n")
        .replace('\r', "\n");

    let mut cues = Vec::new();
    for raw_block in normalized.split("\n\n") {
        let lines: Vec<&str> = raw_block
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if lines.is_empty() {
            continue;
        }
        if is_vtt
            && (lines[0].starts_with("WEBVTT")
                || lines[0].starts_with("NOTE")
                || lines[0].starts_with("STYLE")
                || lines[0].starts_with("REGION"))
        {
            continue;
        }

        let Some(timing_idx) = lines.iter().position(|l| l.contains("-->")) else {
            continue;
        };
        let Some((start_ms, end_ms)) = parse_cue_timing_line(lines[timing_idx]) else {
            continue;
        };
        if timing_idx + 1 >= lines.len() {
            continue;
        }

        let text_joined = lines[timing_idx + 1..].join(" ");
        let cleaned = clean_subtitle_text(&text_joined);
        if !cleaned.is_empty() {
            cues.push(SubtitleCue {
                start_ms,
                end_ms,
                text: cleaned,
            });
        }
    }
    cues
}

fn parse_cue_timing_line(line: &str) -> Option<(u64, u64)> {
    let (left, right) = line.split_once("-->")?;
    let start_ms = parse_subtitle_timestamp_ms(left.trim())?;
    let end_tok = right.split_whitespace().next()?;
    let end_ms = parse_subtitle_timestamp_ms(end_tok)?;
    if end_ms < start_ms {
        return None;
    }
    Some((start_ms, end_ms))
}

fn parse_subtitle_timestamp_ms(raw: &str) -> Option<u64> {
    let clean = raw.trim().replace(',', ".");
    let parts: Vec<&str> = clean.split(':').collect();
    let (hours, mins, sec_str) = match parts.as_slice() {
        [m, s] => (0u64, m.parse::<u64>().ok()?, *s),
        [h, m, s] => (h.parse::<u64>().ok()?, m.parse::<u64>().ok()?, *s),
        _ => return None,
    };
    let (secs, millis) = match sec_str.split_once('.') {
        Some((s, frac)) => {
            let s_val = s.parse::<u64>().ok()?;
            let frac_digits: String = frac.chars().take(3).collect();
            if frac_digits.is_empty() || !frac_digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let ms = match frac_digits.len() {
                1 => frac_digits.parse::<u64>().ok()? * 100,
                2 => frac_digits.parse::<u64>().ok()? * 10,
                _ => frac_digits.parse::<u64>().ok()?,
            };
            (s_val, ms)
        }
        None => (sec_str.parse::<u64>().ok()?, 0),
    };

    Some(
        hours
            .saturating_mul(3_600_000)
            .saturating_add(mins.saturating_mul(60_000))
            .saturating_add(secs.saturating_mul(1_000))
            .saturating_add(millis),
    )
}

fn clean_subtitle_text(raw: &str) -> String {
    // Strip WebVTT/SRT inline tags like <b>, <i>, <c.color>, <00:01:02.000>
    let mut stripped = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => stripped.push(ch),
            _ => {}
        }
    }
    let decoded = stripped
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'");
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn format_cues_as_transcript(cues: &[SubtitleCue]) -> String {
    cues.iter()
        .map(|cue| {
            format!(
                "[{} - {}] {}",
                format_ms_short(cue.start_ms),
                format_ms_short(cue.end_ms),
                cue.text
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_ms_short(ms: u64) -> String {
    let total_secs = ms / 1000;
    let rem_ms = ms % 1000;
    let hrs = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hrs > 0 {
        format!("{hrs:02}:{mins:02}:{secs:02}.{rem_ms:03}")
    } else {
        format!("{mins:02}:{secs:02}.{rem_ms:03}")
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => text[..idx].to_owned(),
        None => text.to_owned(),
    }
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

    use super::*;
    use crate::ssrf::TestDnsHook;

    fn minimal_valid_mp4_bytes() -> Vec<u8> {
        // Minimal valid ISO-BMFF ftyp box (20 bytes)
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&20u32.to_be_bytes());
        bytes.extend_from_slice(b"ftyp");
        bytes.extend_from_slice(b"isom");
        bytes.extend_from_slice(&0x0000_0200u32.to_be_bytes());
        bytes.extend_from_slice(b"isom");
        bytes
    }

    #[test]
    fn parses_iso8601_durations_webvtt_and_srt_cleanly() {
        assert_eq!(parse_iso8601_duration_ms("PT1H2M3.5S"), Some(3_723_500));
        assert_eq!(parse_iso8601_duration_ms("PT15M33S"), Some(933_000));
        assert_eq!(parse_iso8601_duration_ms("PT45S"), Some(45_000));
        assert_eq!(parse_iso8601_duration_ms("P1DT0H0M10S"), Some(86_410_000));
        assert_eq!(parse_iso8601_duration_ms("PT"), None);
        assert_eq!(parse_iso8601_duration_ms("not-a-duration"), None);

        let vtt = "\u{FEFF}WEBVTT\n\nNOTE ignore this comment\n\n00:00:01.250 --> 00:00:04.500 align:start\n<b>Hello</b> &amp; welcome\n\n01:02.5 --> 01:05.0\nSecond <c.yellow>line</c>\n";
        let cues = parse_webvtt(vtt);
        assert_eq!(cues.len(), 2);
        assert_eq!(cues[0].start_ms, 1_250);
        assert_eq!(cues[0].end_ms, 4_500);
        assert_eq!(cues[0].text, "Hello & welcome");
        assert_eq!(cues[1].start_ms, 62_500);
        assert_eq!(cues[1].end_ms, 65_000);
        assert_eq!(cues[1].text, "Second line");

        let srt = "1\r\n00:00:00,500 --> 00:00:02,000\r\nFirst SRT cue\r\n\r\n2\r\n00:00:03,000 --> 00:00:05,250\r\nSecond SRT cue\r\n";
        let srt_cues = parse_srt(srt);
        assert_eq!(srt_cues.len(), 2);
        assert_eq!(srt_cues[0].start_ms, 500);
        assert_eq!(srt_cues[1].end_ms, 5_250);
        assert_eq!(srt_cues[1].text, "Second SRT cue");
    }

    #[test]
    fn parses_hls_master_media_and_rejects_drm_fail_closed() {
        let base = Url::parse("https://cdn.example.org/hls/master.m3u8").unwrap();
        let master = "\
#EXTM3U
#EXT-X-STREAM-INF:BANDWIDTH=4800000,RESOLUTION=1920x1080
1080p/index.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=1200000,RESOLUTION=1280x720
720p/index.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=600000,RESOLUTION=640x360
360p/index.m3u8
";
        let ParsedHlsPlaylist::Master { variants } =
            parse_hls_playlist(master, &base).expect("master playlist")
        else {
            panic!("expected Master");
        };
        assert_eq!(variants.len(), 3);
        let chosen = select_hls_variant(&variants).unwrap();
        assert_eq!(chosen.uri, "https://cdn.example.org/hls/360p/index.m3u8");
        assert_eq!(chosen.resolution, Some((640, 360)));

        // AES-128 key -> DrmProtected
        let drm_aes = "\
#EXTM3U
#EXT-X-TARGETDURATION:6
#EXT-X-KEY:METHOD=AES-128,URI=\"https://cdn.example.org/key.bin\"
#EXTINF:6.0,
seg0.ts
";
        assert_eq!(
            parse_hls_playlist(drm_aes, &base),
            Err(VideoBlockedReason::DrmProtected)
        );

        // SESSION-KEY -> DrmProtected
        let drm_session = "\
#EXTM3U
#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,URI=\"skd://fairplay\"
#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360
360p/index.m3u8
";
        assert_eq!(
            parse_hls_playlist(drm_session, &base),
            Err(VideoBlockedReason::DrmProtected)
        );

        // METHOD=NONE -> allowed!
        let none_key = "\
#EXTM3U
#EXT-X-TARGETDURATION:4
#EXT-X-KEY:METHOD=NONE
#EXT-X-MAP:URI=\"init.mp4\"
#EXTINF:4.0,
seg0.m4s
#EXTINF:4.5,
seg1.m4s
";
        let ParsedHlsPlaylist::Media {
            segments,
            total_duration_ms,
            ..
        } = parse_hls_playlist(none_key, &base).expect("METHOD=NONE allowed")
        else {
            panic!("expected Media");
        };
        assert_eq!(segments.len(), 2);
        assert_eq!(total_duration_ms, 8_500);
        assert_eq!(
            segments[0].map.as_ref().unwrap().uri,
            "https://cdn.example.org/hls/init.mp4"
        );
        assert_eq!(segments[1].start_ms, 4_000);
        assert_eq!(segments[1].end_ms, 8_500);
    }

    struct FakeIpDnsHook;

    impl TestDnsHook for FakeIpDnsHook {
        fn resolve_host(&self, _host: &str) -> Result<Vec<IpAddr>, String> {
            Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 176))])
        }
    }

    #[tokio::test]
    async fn desktop_tun_fake_ip_defaults_to_strict_false_and_opts_in_safely() {
        let guard_default = SsrfGuard::with_test_dns_hook(Arc::new(FakeIpDnsHook));
        assert!(!guard_default.allows_desktop_tun_fake_ip());
        let ctx = ToolContext::default();
        let blocked = inspect_public_video_url_with_guard(
            &ctx,
            "https://video.example.org/clip.mp4",
            &PublicVideoInspectConfig::default(),
            guard_default,
        )
        .await
        .expect("returns structured SsrfBlocked");
        assert_eq!(blocked.blocked_reason, Some(VideoBlockedReason::SsrfBlocked));

        // When opted in via test DNS hook, Fake-IP passes DNS check (then fails connect to unreachable test IP rather than SsrfBlocked)
        let guard_opt_in_dns =
            SsrfGuard::with_test_dns_hook_and_fake_ip(Arc::new(FakeIpDnsHook), true);
        assert!(guard_opt_in_dns.allows_desktop_tun_fake_ip());
        assert!(
            guard_opt_in_dns
                .validate_resolved_addr_for_host(
                    "video.example.org",
                    std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 176)), 443),
                )
                .is_ok()
        );
        // Raw IP literal and loopback remain strictly blocked even when opted in!
        assert!(
            guard_opt_in_dns
                .validate_resolved_addr_for_host(
                    "198.18.0.176",
                    std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 176)), 443),
                )
                .is_err()
        );
        assert!(
            guard_opt_in_dns
                .validate_resolved_addr_for_host(
                    "video.example.org",
                    std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
                )
                .is_err()
        );
    }

    #[tokio::test]
    async fn e2e_inspect_public_video_urls_direct_hls_html_subtitles_gates_and_ssrf() {
        let mp4_bytes = minimal_valid_mp4_bytes();
        let mp4_for_route = mp4_bytes.clone();
        let forbidden_track_hits = Arc::new(AtomicUsize::new(0));
        let forbidden_track_hits_clone = Arc::clone(&forbidden_track_hits);

        let app = Router::new()
            .route(
                "/clip.mp4",
                get(move || {
                    let b = mp4_for_route.clone();
                    async move { (StatusCode::OK, [(CONTENT_TYPE, "video/mp4")], b) }
                }),
            )
            .route(
                "/disguised-login.mp4",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "text/html; charset=utf-8")],
                        "<html><body><h1>Sign in to watch</h1><form><input type=\"password\" name=\"pw\"></form></body></html>",
                    )
                }),
            )
            .route(
                "/hls/master.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=3000000,RESOLUTION=1920x1080\n1080p.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=750000,RESOLUTION=854x480\n480p.m3u8\n",
                    )
                }),
            )
            .route(
                "/hls/480p.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4.0,\nseg0.ts\n#EXTINF:4.0,\nseg1.ts\n#EXTINF:2.5,\nseg2.ts\n#EXT-X-ENDLIST\n",
                    )
                }),
            )
            .route(
                "/hls/drm.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXT-X-KEY:METHOD=AES-128,URI=\"https://public-video.example/key\"\n#EXTINF:6.0,\nseg0.ts\n",
                    )
                }),
            )
            .route(
                "/hls/ssrf-master.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=500000,RESOLUTION=640x360\nhttp://169.254.169.254/latest/meta-data.m3u8\n",
                    )
                }),
            )
            .route(
                "/hls/huge.m3u8",
                get(|| async {
                    let mut big = String::from("#EXTM3U\n");
                    big.push_str(&"# comment padding\n".repeat(40_000));
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        big,
                    )
                }),
            )
            .route(
                "/watch/demo",
                get(|| async {
                    let html = r#"<!doctype html>
                    <html>
                    <head>
                      <title>Fallback Title</title>
                      <meta property="og:title" content="Public Demo Talk" />
                      <meta property="og:description" content="Open demo description" />
                      <meta property="og:image" content="/poster.jpg" />
                      <script type="application/ld+json">
                      {
                        "@context": "https://schema.org",
                        "@type": "VideoObject",
                        "name": "JSON-LD Demo Talk",
                        "duration": "PT2M15.5S",
                        "contentUrl": "/clip.mp4",
                        "thumbnailUrl": "/poster.jpg"
                      }
                      </script>
                    </head>
                    <body>
                      <video controls poster="/poster.jpg">
                        <source src="/clip.mp4" type="video/mp4" />
                        <track kind="subtitles" srclang="en" label="English" src="/subs/en.vtt" />
                        <track kind="captions" srclang="xx" label="InternalTrap" src="http://127.0.0.1:9/trap.vtt" />
                      </video>
                    </body>
                    </html>"#;
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "text/html; charset=utf-8")],
                        html,
                    )
                }),
            )
            .route(
                "/subs/en.vtt",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "text/vtt")],
                        "WEBVTT\n\n00:00:00.000 --> 00:00:03.200\nWelcome to the open demo.\n\n00:00:03.500 --> 00:00:06.000\nSubtitles parsed cleanly!\n",
                    )
                }),
            )
            .route(
                "/subs/zh.srt",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "text/plain; charset=utf-8")],
                        "1\r\n00:00:01,000 --> 00:00:03,000\r\nChinese SRT subtitle\r\n",
                    )
                }),
            )
            .route(
                "/watch/og-srt",
                get(move || async move {
                    let html = format!(
                        r#"<html><head>
                        <meta property="og:title" content="OG Video Only" />
                        <meta property="og:video:secure_url" content="http://public-video.example:{}/clip.mp4" />
                        <meta property="og:video:type" content="video/mp4" />
                        </head><body>
                        <video><track kind="captions" srclang="zh" label="Chinese" src="/subs/zh.srt" /></video>
                        </body></html>"#,
                        0
                    );
                    (StatusCode::OK, [(CONTENT_TYPE, "text/html")], html)
                }),
            )
            .route(
                "/octet-video",
                get({
                    let b = mp4_bytes.clone();
                    move || {
                        let body = b.clone();
                        async move {
                            (
                                StatusCode::OK,
                                [(CONTENT_TYPE, "application/octet-stream")],
                                body,
                            )
                        }
                    }
                }),
            )
            .route(
                "/trap.vtt",
                get(move || {
                    let hits = Arc::clone(&forbidden_track_hits_clone);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        "WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nSHOULD NEVER BE FETCHED\n"
                    }
                }),
            )
            .route("/auth-401", get(|| async { StatusCode::UNAUTHORIZED }))
            .route("/auth-403", get(|| async { StatusCode::FORBIDDEN }))
            .route("/rate-429", get(|| async { StatusCode::TOO_MANY_REQUESTS }))
            .route(
                "/captcha",
                get(|| async {
                    let mut headers = HeaderMap::new();
                    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
                    headers.insert("cf-mitigated", HeaderValue::from_static("challenge"));
                    (
                        StatusCode::FORBIDDEN,
                        headers,
                        "<html><head><title>Just a moment...</title></head><body>cf-turnstile verify you are human</body></html>",
                    )
                        .into_response()
                }),
            )
            .route(
                "/paywall",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "text/html")],
                        r#"<html><head><script type="application/ld+json">{"@type":"VideoObject","name":"Paid Course","isAccessibleForFree":false}</script></head><body><p>Subscribe to watch this members-only video</p></body></html>"#,
                    )
                }),
            )
            .route(
                "/paywall-with-preview",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "text/html")],
                        r#"<html><head><script type="application/ld+json">{"@type":"VideoObject","name":"Paid Preview","isAccessibleForFree":false,"contentUrl":"/clip.mp4"}</script></head><body><video><source src="/clip.mp4" type="video/mp4" /></video></body></html>"#,
                    )
                }),
            )
            .route(
                "/redirect-ssrf",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(LOCATION, "http://127.0.0.1:8080/secret.mp4")],
                    )
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let guard = SsrfGuard::with_loopback_overrides(vec![
            ("public-video.example".to_owned(), addr),
            ("cdn-subs.example".to_owned(), addr),
        ]);
        let cfg = PublicVideoInspectConfig::default();
        let ctx = ToolContext::default();
        let base = format!("http://public-video.example:{}", addr.port());

        // 1. Direct MP4 probe succeeds with magic-byte verification
        let direct = inspect_public_video_url_with_guard(
            &ctx,
            &format!("{base}/clip.mp4"),
            &cfg,
            guard.clone(),
        )
        .await
        .unwrap();
        assert_eq!(direct.kind, PublicVideoUrlKind::DirectVideo);
        assert_eq!(direct.blocked_reason, None);
        assert_eq!(
            direct.direct_media_url.as_deref(),
            Some(format!("{base}/clip.mp4").as_str())
        );
        assert_eq!(direct.trust_boundary, TrustBoundary::UntrustedExternal);

        // 2. HTML login page disguised as .mp4 is rejected as AuthRequired
        let disguised = inspect_public_video_url_with_guard(
            &ctx,
            &format!("{base}/disguised-login.mp4"),
            &cfg,
            guard.clone(),
        )
        .await
        .unwrap();
        assert_eq!(disguised.blocked_reason, Some(VideoBlockedReason::AuthRequired));
        assert!(disguised.direct_media_url.is_none());

        // 3. HLS master -> media selects 480p (<= 720p lowest bandwidth) and counts segments & duration
        let hls = inspect_public_video_url_with_guard(
            &ctx,
            &format!("{base}/hls/master.m3u8"),
            &cfg,
            guard.clone(),
        )
        .await
        .unwrap();
        assert_eq!(hls.kind, PublicVideoUrlKind::HlsPlaylist);
        assert_eq!(hls.blocked_reason, None);
        assert_eq!(
            hls.hls_playlist_url.as_deref(),
            Some(format!("{base}/hls/480p.m3u8").as_str())
        );
        assert_eq!(hls.hls_segments_total, Some(3));
        assert_eq!(hls.hls_duration_ms, Some(10_500));
        assert_eq!(hls.duration_ms, Some(10_500));

        // 4. HLS AES-128 DRM Fail-Closed
        let drm = inspect_public_video_url_with_guard(
            &ctx,
            &format!("{base}/hls/drm.m3u8"),
            &cfg,
            guard.clone(),
        )
        .await
        .unwrap();
        assert_eq!(drm.blocked_reason, Some(VideoBlockedReason::DrmProtected));

        // 5. HLS master variant pointing to cloud metadata is SSRF-blocked
        let hls_ssrf = inspect_public_video_url_with_guard(
            &ctx,
            &format!("{base}/hls/ssrf-master.m3u8"),
            &cfg,
            guard.clone(),
        )
        .await
        .unwrap();
        assert_eq!(hls_ssrf.blocked_reason, Some(VideoBlockedReason::SsrfBlocked));

        // 6. Oversized HLS playlist (> 512 KiB) returns ExceedsBudget
        let hls_big = inspect_public_video_url_with_guard(
            &ctx,
            &format!("{base}/hls/huge.m3u8"),
            &cfg,
            guard.clone(),
        )
        .await
        .unwrap();
        assert_eq!(hls_big.blocked_reason, Some(VideoBlockedReason::ExceedsBudget));

        // 7. HTML5 <video> + OpenGraph + JSON-LD + WebVTT <track> (and SSRF trap track skipped!)
        let page = inspect_public_video_url_with_guard(
            &ctx,
            &format!("{base}/watch/demo"),
            &cfg,
            guard.clone(),
        )
        .await
        .unwrap();
        assert_eq!(page.kind, PublicVideoUrlKind::VideoWebPage);
        assert_eq!(page.blocked_reason, None);
        assert_eq!(page.title.as_deref(), Some("Public Demo Talk"));
        assert_eq!(page.description.as_deref(), Some("Open demo description"));
        assert_eq!(page.duration_ms, Some(135_500));
        assert_eq!(
            page.poster_url.as_deref(),
            Some(format!("{base}/poster.jpg").as_str())
        );
        assert_eq!(
            page.direct_media_url.as_deref(),
            Some(format!("{base}/clip.mp4").as_str())
        );
        assert_eq!(page.subtitle_tracks.len(), 1);
        assert_eq!(page.subtitle_tracks[0].format, "vtt");
        assert_eq!(page.subtitle_tracks[0].lang.as_deref(), Some("en"));
        assert_eq!(page.subtitle_tracks[0].cues.len(), 2);
        assert!(
            page.transcript_text
                .as_deref()
                .unwrap()
                .contains("Subtitles parsed cleanly!")
        );
        assert_eq!(forbidden_track_hits.load(Ordering::SeqCst), 0);

        // 7b. Extensionless application/octet-stream with real MP4 magic -> DirectVideo!
        let octet_direct = inspect_public_video_url_with_guard(
            &ctx,
            &format!("{base}/octet-video"),
            &cfg,
            guard.clone(),
        )
        .await
        .unwrap();
        assert_eq!(octet_direct.kind, PublicVideoUrlKind::DirectVideo);
        assert_eq!(octet_direct.blocked_reason, None);
        assert_eq!(
            octet_direct.direct_media_url.as_deref(),
            Some(format!("{base}/octet-video").as_str())
        );

        // 7c. OpenGraph og:video:secure_url + SRT <track> parsing!
        let og_srt = inspect_public_video_url_with_guard(
            &ctx,
            &format!("{base}/watch/og-srt"),
            &cfg,
            guard.clone(),
        )
        .await
        .unwrap();
        assert_eq!(og_srt.kind, PublicVideoUrlKind::VideoWebPage);
        assert_eq!(og_srt.title.as_deref(), Some("OG Video Only"));
        assert_eq!(og_srt.subtitle_tracks.len(), 1);
        assert_eq!(og_srt.subtitle_tracks[0].format, "srt");
        assert_eq!(og_srt.subtitle_tracks[0].cues[0].text, "Chinese SRT subtitle");

        // 8. Auth / CAPTCHA / Paywall refusal
        for (path, expected) in [
            ("/auth-401", VideoBlockedReason::AuthRequired),
            ("/auth-403", VideoBlockedReason::AuthRequired),
            ("/rate-429", VideoBlockedReason::BotChallenge),
            ("/captcha", VideoBlockedReason::BotChallenge),
            ("/paywall", VideoBlockedReason::PaywallRequired),
            ("/paywall-with-preview", VideoBlockedReason::PaywallRequired),
            ("/redirect-ssrf", VideoBlockedReason::SsrfBlocked),
        ] {
            let res = inspect_public_video_url_with_guard(
                &ctx,
                &format!("{base}{path}"),
                &cfg,
                guard.clone(),
            )
            .await
            .unwrap();
            assert_eq!(
                res.blocked_reason,
                Some(expected),
                "unexpected blocked_reason for {path}: {res:?}"
            );
        }

        // 9. Direct initial SSRF URLs blocked before connect
        for bad in [
            "http://127.0.0.1:8080/video.mp4",
            "http://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/stream.m3u8",
            "https://[::1]/watch",
        ] {
            let res = inspect_public_video_url(&ctx, bad, &cfg).await.unwrap();
            assert_eq!(res.blocked_reason, Some(VideoBlockedReason::SsrfBlocked));
        }
    }
}
