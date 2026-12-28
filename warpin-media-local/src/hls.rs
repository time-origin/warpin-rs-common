//! Bounded, SSRF-safe HLS (`.m3u8`) windowed media fetcher.
//!
//! Enforces:
//! - Max 1 master -> media playlist hop (bounded variant selection <= 720p)
//! - Fail-Closed DRM rejection (`#EXT-X-KEY` with `METHOD != NONE`, `#EXT-X-SESSION-KEY`)
//! - Strict window, segment-count, and total-byte hard caps:
//!   - `<= 120_000 ms` window
//!   - `<= 32 MiB` total bytes
//!   - `<= 20` segments (NEVER downloads whole movies!)
//! - SSRF validation on playlist, variant, `#EXT-X-MAP` init segment, and EVERY selected segment
//! - Handles fMP4 (`#EXT-X-MAP` + `.m4s`/`.mp4`) and MPEG-TS (`.ts`) concatenation into an RAII `TempMediaFile`

use futures::StreamExt;
use reqwest::header::CONTENT_TYPE;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use tokio_util::sync::CancellationToken;
use url::Url;
use warpin_web_fetch::{
    HlsByteRange, HlsSegment, ParsedHlsPlaylist, VideoBlockedReason, parse_hls_playlist,
    select_hls_variant,
};

use crate::error::MediaLocalError;
use crate::remote::{
    PublicVideoFetchConfig, TempMediaFile, build_public_video_client,
    classify_non_success_video_response, classify_non_video_payload, read_snippet_bounded,
    send_public_video_get_with_redirects, validate_public_video_url,
};

pub const HARD_HLS_WINDOW_MS: u64 = 120_000; // 120 seconds hard cap
pub const HARD_HLS_MAX_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB hard cap
pub const HARD_HLS_MAX_SEGMENTS: usize = 20; // 20 segments hard cap
pub const HARD_HLS_PLAYLIST_MAX_BYTES: usize = 512 * 1024; // 512 KiB playlist hard cap
const ERROR_SNIPPET_MAX_BYTES: usize = 32_768;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HlsContainerFormat {
    Fmp4,
    Mp4,
    MpegTs,
}

#[derive(Clone, Debug)]
pub struct HlsWindowConfig {
    pub fetch: PublicVideoFetchConfig,
    pub max_window_ms: u64,
    pub max_bytes: u64,
    pub max_segments: usize,
    pub max_playlist_bytes: usize,
    /// When `false` (default for direct `fetch_hls_window_to_temp`), exceeding `max_segments`
    /// fails closed with `MediaLocalError::BudgetExceeded`. When `true` (used by progressive
    /// `read_public_video_url`), caps selected segments cleanly so callers can paginate via `next_cursor`.
    pub truncate_to_segment_cap: bool,
}

impl Default for HlsWindowConfig {
    fn default() -> Self {
        Self {
            fetch: PublicVideoFetchConfig::default(),
            max_window_ms: HARD_HLS_WINDOW_MS,
            max_bytes: HARD_HLS_MAX_BYTES,
            max_segments: HARD_HLS_MAX_SEGMENTS,
            max_playlist_bytes: HARD_HLS_PLAYLIST_MAX_BYTES,
            truncate_to_segment_cap: false,
        }
    }
}

/// RAII result of fetching a bounded time window from an HLS `.m3u8` stream.
/// Dropping `FetchedHlsWindow` deletes the underlying temporary media file automatically.
#[derive(Debug)]
pub struct FetchedHlsWindow {
    pub media_file: TempMediaFile,
    pub source_url: String,
    pub resolved_playlist_url: String,
    pub container: HlsContainerFormat,
    pub total_segments: usize,
    pub total_duration_ms: u64,
    pub fetched_segments: usize,
    pub fetched_start_ms: u64,
    pub fetched_end_ms: u64,
    pub requested_start_ms: u64,
    pub requested_end_ms: u64,
    pub init_segment_bytes: u64,
    pub total_bytes: u64,
    pub truncated_by_budget: bool,
}

impl FetchedHlsWindow {
    pub fn path(&self) -> &Path {
        self.media_file.path()
    }

    pub fn size_bytes(&self) -> u64 {
        self.media_file.size_bytes()
    }
}

/// Fetches ONLY the HLS segments overlapping `[start_ms, end_ms]` into an RAII temp file,
/// enforcing strict DRM Fail-Closed rejection, SSRF checks on every hop and segment, and hard
/// window (`<= 120_000 ms`), segment (`<= 20`), and byte (`<= 32 MiB`) budgets.
pub async fn fetch_hls_window_to_temp(
    url: &str,
    start_ms: u64,
    end_ms: u64,
    cancel: CancellationToken,
) -> Result<FetchedHlsWindow, MediaLocalError> {
    fetch_hls_window_to_temp_with_config(url, start_ms, end_ms, cancel, &HlsWindowConfig::default())
        .await
}

pub async fn fetch_hls_window_to_temp_with_config(
    raw_url: &str,
    start_ms: u64,
    end_ms: u64,
    cancel: CancellationToken,
    config: &HlsWindowConfig,
) -> Result<FetchedHlsWindow, MediaLocalError> {
    if cancel.is_cancelled() {
        return Err(MediaLocalError::Cancelled);
    }
    if end_ms <= start_ms {
        return Err(MediaLocalError::InvalidWindow(
            "HLS window end_ms must be > start_ms".to_string(),
        ));
    }

    let effective_max_window = config.max_window_ms.clamp(1, HARD_HLS_WINDOW_MS);
    let requested_span = end_ms - start_ms;
    if requested_span > effective_max_window {
        return Err(MediaLocalError::BudgetExceeded {
            detail: format!(
                "requested HLS window ({requested_span} ms) exceeds hard cap ({effective_max_window} ms)"
            ),
        });
    }

    let effective_max_bytes = config.max_bytes.clamp(1, HARD_HLS_MAX_BYTES);
    let effective_max_segments = config.max_segments.clamp(1, HARD_HLS_MAX_SEGMENTS);
    let effective_max_playlist = config
        .max_playlist_bytes
        .clamp(1, HARD_HLS_PLAYLIST_MAX_BYTES);

    let source_url = validate_public_video_url(raw_url, &config.fetch)?;
    let client = build_public_video_client(&config.fetch)?;

    // 1. Fetch & parse initial playlist (<= 512 KiB)
    let (first_resolved_url, first_text) = fetch_playlist_text(
        &client,
        source_url.as_str(),
        effective_max_playlist,
        &cancel,
        &config.fetch,
    )
    .await?;

    let first_parsed = parse_hls_playlist(&first_text, &first_resolved_url)
        .map_err(map_hls_parse_block_reason)?;

    // 2. Resolve at most 1 master -> media hop
    let (media_playlist_url, segments, total_duration_ms) = match first_parsed {
        ParsedHlsPlaylist::Media {
            segments,
            total_duration_ms,
            ..
        } => (first_resolved_url, segments, total_duration_ms),
        ParsedHlsPlaylist::Master { variants } => {
            let chosen =
                select_hls_variant(&variants).ok_or_else(|| MediaLocalError::UnsupportedFormat {
                    detail: "HLS master playlist has no playable variants".to_string(),
                })?;
            // Strictly validate variant URL via SSRF guard before following hop!
            validate_public_video_url(&chosen.uri, &config.fetch)?;

            let (variant_resolved_url, variant_text) = fetch_playlist_text(
                &client,
                &chosen.uri,
                effective_max_playlist,
                &cancel,
                &config.fetch,
            )
            .await?;

            match parse_hls_playlist(&variant_text, &variant_resolved_url)
                .map_err(map_hls_parse_block_reason)?
            {
                ParsedHlsPlaylist::Media {
                    segments,
                    total_duration_ms,
                    ..
                } => (variant_resolved_url, segments, total_duration_ms),
                ParsedHlsPlaylist::Master { .. } => {
                    return Err(MediaLocalError::UnsupportedFormat {
                        detail: "nested HLS master playlist exceeds max 1 master-to-media hop"
                            .to_string(),
                    });
                }
            }
        }
    };

    let total_segments = segments.len();
    if total_segments == 0 || total_duration_ms == 0 {
        return Err(MediaLocalError::UnsupportedFormat {
            detail: "HLS media playlist contains no playable segments".to_string(),
        });
    }
    if start_ms >= total_duration_ms {
        return Err(MediaLocalError::InvalidWindow(format!(
            "HLS start_ms ({start_ms}) is at or past playlist duration ({total_duration_ms} ms)"
        )));
    }

    // 3. Select ONLY segments overlapping [start_ms, end_ms)
    let mut selected: Vec<&HlsSegment> = segments
        .iter()
        .filter(|seg| seg.end_ms > start_ms && seg.start_ms < end_ms)
        .collect();

    if selected.is_empty() {
        return Err(MediaLocalError::InvalidWindow(format!(
            "no HLS segments overlap requested window [{start_ms}, {end_ms})"
        )));
    }

    let mut truncated_by_budget = false;
    if selected.len() > effective_max_segments {
        if config.truncate_to_segment_cap {
            selected.truncate(effective_max_segments);
            truncated_by_budget = true;
        } else {
            return Err(MediaLocalError::BudgetExceeded {
                detail: format!(
                    "HLS window overlaps {} segments, exceeding hard cap of {} segments",
                    selected.len(),
                    effective_max_segments
                ),
            });
        }
    }

    // 4. Pre-validate EVERY init map URL & EVERY selected segment URL via SSRF guard!
    for seg in &selected {
        if let Some(map) = &seg.map {
            validate_public_video_url(&map.uri, &config.fetch)?;
        }
        validate_public_video_url(&seg.uri, &config.fetch)?;
    }

    let container = classify_hls_container(&selected);
    let (suffix, content_type) = match container {
        HlsContainerFormat::Fmp4 | HlsContainerFormat::Mp4 => (".mp4", "video/mp4"),
        HlsContainerFormat::MpegTs => (".ts", "video/mp2t"),
    };

    let mut temp_file = tempfile::Builder::new()
        .prefix("warpin-hls-")
        .suffix(suffix)
        .tempfile()?;

    let mut hasher = Sha256::new();
    let mut total_written: u64 = 0;
    let mut total_wire_bytes: u64 = 0;
    let mut init_segment_bytes: u64 = 0;
    let mut last_written_map: Option<(String, Option<HlsByteRange>)> = None;

    // 5. Stream init segment(s) + selected media segments sequentially with hard byte cap!
    for seg in &selected {
        if cancel.is_cancelled() {
            return Err(MediaLocalError::Cancelled);
        }

        if let Some(map) = &seg.map {
            let map_key = (map.uri.clone(), map.byte_range);
            if last_written_map.as_ref() != Some(&map_key) {
                let written = stream_hls_resource_into(
                    &client,
                    &map.uri,
                    map.byte_range,
                    &cancel,
                    &config.fetch,
                    effective_max_bytes,
                    &mut total_written,
                    &mut total_wire_bytes,
                    &mut temp_file,
                    &mut hasher,
                )
                .await?;
                init_segment_bytes = init_segment_bytes.saturating_add(written);
                last_written_map = Some(map_key);
            }
        }

        stream_hls_resource_into(
            &client,
            &seg.uri,
            seg.byte_range,
            &cancel,
            &config.fetch,
            effective_max_bytes,
            &mut total_written,
            &mut total_wire_bytes,
            &mut temp_file,
            &mut hasher,
        )
        .await?;
    }

    temp_file.flush()?;
    let sha256 = hex::encode(hasher.finalize());
    let fetched_start_ms = selected.first().map(|s| s.start_ms).unwrap_or(0);
    let fetched_end_ms = selected.last().map(|s| s.end_ms).unwrap_or(fetched_start_ms);

    let media_file = TempMediaFile::from_named_temp(
        temp_file,
        total_written,
        sha256,
        Some(content_type.to_string()),
    );

    Ok(FetchedHlsWindow {
        media_file,
        source_url: source_url.to_string(),
        resolved_playlist_url: media_playlist_url.to_string(),
        container,
        total_segments,
        total_duration_ms,
        fetched_segments: selected.len(),
        fetched_start_ms,
        fetched_end_ms,
        requested_start_ms: start_ms,
        requested_end_ms: end_ms.min(total_duration_ms),
        init_segment_bytes,
        total_bytes: total_written,
        truncated_by_budget,
    })
}

fn map_hls_parse_block_reason(reason: VideoBlockedReason) -> MediaLocalError {
    match reason {
        VideoBlockedReason::DrmProtected => MediaLocalError::DrmProtected {
            detail: "HLS playlist declares encrypted/DRM media (#EXT-X-KEY or #EXT-X-SESSION-KEY)"
                .to_string(),
        },
        VideoBlockedReason::SsrfBlocked => MediaLocalError::RemoteFetchRejected {
            reason: "HLS playlist URL blocked by SSRF policy".to_string(),
        },
        VideoBlockedReason::ExceedsBudget => MediaLocalError::BudgetExceeded {
            detail: "HLS playlist exceeded size budget".to_string(),
        },
        VideoBlockedReason::AuthRequired
        | VideoBlockedReason::PaywallRequired
        | VideoBlockedReason::BotChallenge => MediaLocalError::AccessBlocked {
            reason,
            detail: format!("HLS playlist access blocked ({reason:?})"),
        },
        VideoBlockedReason::UnsupportedMedia => MediaLocalError::UnsupportedFormat {
            detail: "invalid or unsupported HLS playlist".to_string(),
        },
    }
}

fn classify_hls_container(selected: &[&HlsSegment]) -> HlsContainerFormat {
    if selected.iter().any(|s| s.map.is_some()) {
        return HlsContainerFormat::Fmp4;
    }
    if let Some(first) = selected.first()
        && let Ok(url) = Url::parse(&first.uri)
        && let Some(ext) = url
            .path_segments()
            .and_then(|mut s| s.next_back())
            .and_then(|seg| seg.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()))
        && matches!(ext.as_str(), "mp4" | "m4s" | "m4v" | "mov")
    {
        return HlsContainerFormat::Mp4;
    }
    HlsContainerFormat::MpegTs
}

async fn fetch_playlist_text(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
    cancel: &CancellationToken,
    config: &PublicVideoFetchConfig,
) -> Result<(Url, String), MediaLocalError> {
    let (resolved_url, resp) =
        send_public_video_get_with_redirects(client, url, None, cancel, config).await?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();

    if !resp.status().is_success() {
        let snippet = read_snippet_bounded(resp, ERROR_SNIPPET_MAX_BYTES, cancel).await?;
        return Err(classify_non_success_video_response(
            status, &headers, &snippet,
        ));
    }

    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(MediaLocalError::FileTooLarge {
            size_bytes: len,
            max_bytes: max_bytes as u64,
        });
    }

    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = tokio::select! {
        _ = cancel.cancelled() => return Err(MediaLocalError::Cancelled),
        item = stream.next() => item,
    } {
        let chunk = chunk_res.map_err(|err| MediaLocalError::RemoteFetchFailed {
            detail: format!("error reading HLS playlist: {}", err.without_url()),
        })?;
        let next_len = body.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(MediaLocalError::FileTooLarge {
                size_bytes: next_len as u64,
                max_bytes: max_bytes as u64,
            });
        }
        body.extend_from_slice(&chunk);
    }

    let text = String::from_utf8_lossy(&body).into_owned();
    Ok((resolved_url, text))
}

#[allow(clippy::too_many_arguments)]
async fn stream_hls_resource_into(
    client: &reqwest::Client,
    url: &str,
    byte_range: Option<HlsByteRange>,
    cancel: &CancellationToken,
    config: &PublicVideoFetchConfig,
    max_total_bytes: u64,
    total_written: &mut u64,
    total_wire_bytes: &mut u64,
    out_file: &mut tempfile::NamedTempFile,
    hasher: &mut Sha256,
) -> Result<u64, MediaLocalError> {
    let range_header = byte_range.and_then(|br| {
        if br.length == 0 {
            return None;
        }
        let start = br.offset.unwrap_or(0);
        let end = start.saturating_add(br.length).saturating_sub(1);
        Some(format!("bytes={start}-{end}"))
    });

    let (_, resp) = send_public_video_get_with_redirects(
        client,
        url,
        range_header.as_deref(),
        cancel,
        config,
    )
    .await?;

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_ascii_lowercase());

    if !resp.status().is_success() {
        let snippet = read_snippet_bounded(resp, ERROR_SNIPPET_MAX_BYTES, cancel).await?;
        return Err(classify_non_success_video_response(
            status, &headers, &snippet,
        ));
    }

    if matches!(
        content_type.as_deref(),
        Some("text/html" | "application/xhtml+xml")
    ) {
        let snippet = read_snippet_bounded(resp, ERROR_SNIPPET_MAX_BYTES, cancel).await?;
        return Err(classify_non_video_payload(
            status,
            &headers,
            &snippet,
            content_type.as_deref(),
        ));
    }

    // If a byte range was requested and the origin ignored Range (replied 200 OK instead of 206),
    // fail closed immediately if reaching the requested byte-range end would exceed the remaining
    // cumulative wire download budget — NEVER allow attacker-controlled offsets to download gigabytes!
    let client_side_slice = if status == 200 { byte_range } else { None };
    if let Some(br) = client_side_slice {
        let start = br.offset.unwrap_or(0);
        let end = start.saturating_add(br.length);
        let remaining_wire = max_total_bytes.saturating_sub(*total_wire_bytes);
        if end > remaining_wire {
            return Err(MediaLocalError::BudgetExceeded {
                detail: format!(
                    "un-ranged HTTP 200 HLS byte-range end ({end} bytes) exceeds remaining wire download budget ({remaining_wire} bytes)"
                ),
            });
        }
    } else if let Some(len) = resp.content_length()
        && total_wire_bytes.saturating_add(len) > max_total_bytes
    {
        return Err(MediaLocalError::FileTooLarge {
            size_bytes: total_wire_bytes.saturating_add(len),
            max_bytes: max_total_bytes,
        });
    }

    let mut stream = resp.bytes_stream();
    let mut written_this_res: u64 = 0;
    let mut stream_cursor: u64 = 0;
    let mut first_bytes = Vec::with_capacity(64);

    while let Some(chunk_res) = tokio::select! {
        _ = cancel.cancelled() => return Err(MediaLocalError::Cancelled),
        item = stream.next() => item,
    } {
        let chunk = chunk_res.map_err(|err| MediaLocalError::RemoteFetchFailed {
            detail: format!("error reading HLS segment: {}", err.without_url()),
        })?;

        let next_wire = total_wire_bytes.saturating_add(chunk.len() as u64);
        if next_wire > max_total_bytes {
            if client_side_slice.is_some() {
                return Err(MediaLocalError::BudgetExceeded {
                    detail: format!(
                        "HLS wire download ({next_wire} bytes) exceeded hard budget ({max_total_bytes} bytes)"
                    ),
                });
            }
            return Err(MediaLocalError::FileTooLarge {
                size_bytes: next_wire,
                max_bytes: max_total_bytes,
            });
        }
        *total_wire_bytes = next_wire;

        let slice_to_write: &[u8] = if let Some(br) = client_side_slice {
            let start = br.offset.unwrap_or(0);
            let end = start.saturating_add(br.length);
            let chunk_start = stream_cursor;
            let chunk_end = stream_cursor.saturating_add(chunk.len() as u64);
            stream_cursor = chunk_end;

            if chunk_end <= start || chunk_start >= end {
                if chunk_start >= end {
                    break;
                }
                continue;
            }
            let local_start = start.saturating_sub(chunk_start) as usize;
            let local_end = (end.min(chunk_end) - chunk_start) as usize;
            &chunk[local_start..local_end]
        } else {
            &chunk[..]
        };

        if slice_to_write.is_empty() {
            continue;
        }

        if first_bytes.len() < 64 {
            let take = (64 - first_bytes.len()).min(slice_to_write.len());
            first_bytes.extend_from_slice(&slice_to_write[..take]);
            if looks_like_html_segment(&first_bytes) {
                return Err(classify_non_video_payload(
                    status,
                    &headers,
                    &first_bytes,
                    content_type.as_deref(),
                ));
            }
        }

        let next_total = total_written.saturating_add(slice_to_write.len() as u64);
        if next_total > max_total_bytes {
            return Err(MediaLocalError::FileTooLarge {
                size_bytes: next_total,
                max_bytes: max_total_bytes,
            });
        }

        hasher.update(slice_to_write);
        out_file.write_all(slice_to_write)?;
        *total_written = next_total;
        written_this_res = written_this_res.saturating_add(slice_to_write.len() as u64);

        if let Some(br) = client_side_slice
            && written_this_res >= br.length
        {
            break;
        }
    }

    if written_this_res == 0 {
        return Err(MediaLocalError::RemoteFetchFailed {
            detail: "HLS segment returned empty body".to_string(),
        });
    }

    Ok(written_this_res)
}

fn looks_like_html_segment(bytes: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let trimmed = lower.trim_start();
    trimmed.starts_with("<!doctype html") || trimmed.starts_with("<html")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn fake_ts_packet(marker: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 376];
        pkt[0] = 0x47;
        pkt[1] = marker;
        pkt[188] = 0x47;
        pkt[189] = marker;
        pkt
    }

    #[tokio::test]
    async fn hls_window_fetches_only_overlapping_ts_segments_and_enforces_drm_ssrf_and_budgets() {
        let seg0_hits = Arc::new(AtomicUsize::new(0));
        let seg1_hits = Arc::new(AtomicUsize::new(0));
        let seg2_hits = Arc::new(AtomicUsize::new(0));
        let seg3_hits = Arc::new(AtomicUsize::new(0));

        let s0 = Arc::clone(&seg0_hits);
        let s1 = Arc::clone(&seg1_hits);
        let s2 = Arc::clone(&seg2_hits);
        let s3 = Arc::clone(&seg3_hits);

        let app = Router::new()
            .route(
                "/master.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=4500000,RESOLUTION=1920x1080\n1080p.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360\n360p.m3u8\n",
                    )
                }),
            )
            .route(
                "/360p.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-TARGETDURATION:10\n#EXTINF:10.0,\nseg0.ts\n#EXTINF:10.0,\nseg1.ts\n#EXTINF:10.0,\nseg2.ts\n#EXTINF:10.0,\nseg3.ts\n#EXT-X-ENDLIST\n",
                    )
                }),
            )
            .route(
                "/seg0.ts",
                get(move || {
                    let c = Arc::clone(&s0);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, [(CONTENT_TYPE, "video/mp2t")], fake_ts_packet(0))
                    }
                }),
            )
            .route(
                "/seg1.ts",
                get(move || {
                    let c = Arc::clone(&s1);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, [(CONTENT_TYPE, "video/mp2t")], fake_ts_packet(1))
                    }
                }),
            )
            .route(
                "/seg2.ts",
                get(move || {
                    let c = Arc::clone(&s2);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, [(CONTENT_TYPE, "video/mp2t")], fake_ts_packet(2))
                    }
                }),
            )
            .route(
                "/seg3.ts",
                get(move || {
                    let c = Arc::clone(&s3);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, [(CONTENT_TYPE, "video/mp2t")], fake_ts_packet(3))
                    }
                }),
            )
            .route(
                "/drm.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXT-X-KEY:METHOD=AES-128,URI=\"https://example.org/k\"\n#EXTINF:6.0,\nseg0.ts\n",
                    )
                }),
            )
            .route(
                "/drm-session.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,URI=\"skd://drm\"\n#EXT-X-STREAM-INF:BANDWIDTH=600000,RESOLUTION=640x360\n360p.m3u8\n",
                    )
                }),
            )
            .route(
                "/ssrf-seg.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:6.0,\nhttps://169.254.169.254/latest/meta-data.ts\n",
                    )
                }),
            )
            .route(
                "/many.m3u8",
                get(|| async {
                    let mut body = String::from("#EXTM3U\n#EXT-X-TARGETDURATION:2\n");
                    for i in 0..25 {
                        body.push_str(&format!("#EXTINF:2.0,\nseg{}.ts\n", i % 4));
                    }
                    body.push_str("#EXT-X-ENDLIST\n");
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        body,
                    )
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = HlsWindowConfig {
            fetch: PublicVideoFetchConfig {
                allow_loopback_for_tests: true,
                ..Default::default()
            },
            ..Default::default()
        };

        // 1) Request [12_000, 25_000] -> ONLY seg1 (10..20s) and seg2 (20..30s) downloaded!
        let fetched = fetch_hls_window_to_temp_with_config(
            &format!("http://{addr}/master.m3u8"),
            12_000,
            25_000,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap();

        assert_eq!(fetched.container, HlsContainerFormat::MpegTs);
        assert_eq!(fetched.total_segments, 4);
        assert_eq!(fetched.total_duration_ms, 40_000);
        assert_eq!(fetched.fetched_segments, 2);
        assert_eq!(fetched.fetched_start_ms, 10_000);
        assert_eq!(fetched.fetched_end_ms, 30_000);
        assert_eq!(fetched.size_bytes(), 752);
        assert_eq!(seg0_hits.load(Ordering::SeqCst), 0, "seg0 must NEVER be fetched");
        assert_eq!(seg1_hits.load(Ordering::SeqCst), 1);
        assert_eq!(seg2_hits.load(Ordering::SeqCst), 1);
        assert_eq!(seg3_hits.load(Ordering::SeqCst), 0, "seg3 must NEVER be fetched");

        let temp_path = fetched.path().to_path_buf();
        assert!(temp_path.exists());
        assert!(temp_path.to_string_lossy().ends_with(".ts"));
        let bytes = std::fs::read(&temp_path).unwrap();
        assert_eq!(bytes[1], 1);
        assert_eq!(bytes[377], 2);
        drop(fetched);
        assert!(!temp_path.exists(), "RAII temp file must be deleted on Drop");

        // 2) DRM AES-128 & SESSION-KEY fail closed as MediaLocalError::DrmProtected!
        for drm_path in ["/drm.m3u8", "/drm-session.m3u8"] {
            let err = fetch_hls_window_to_temp_with_config(
                &format!("http://{addr}{drm_path}"),
                0,
                5_000,
                CancellationToken::new(),
                &cfg,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, MediaLocalError::DrmProtected { .. }),
                "expected DrmProtected for {drm_path}, got {err:?}"
            );
        }

        // 3) Segment pointing to cloud metadata IP is SSRF-blocked!
        let ssrf_err = fetch_hls_window_to_temp_with_config(
            &format!("http://{addr}/ssrf-seg.m3u8"),
            0,
            5_000,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(ssrf_err, MediaLocalError::RemoteFetchRejected { .. }));

        // 4) Window > 120_000 ms rejected cleanly as BudgetExceeded!
        let win_err = fetch_hls_window_to_temp_with_config(
            &format!("http://{addr}/master.m3u8"),
            0,
            120_001,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(win_err, MediaLocalError::BudgetExceeded { .. }));

        // 5) > 20 overlapping segments rejected cleanly as BudgetExceeded!
        let seg_cap_err = fetch_hls_window_to_temp_with_config(
            &format!("http://{addr}/many.m3u8"),
            0,
            50_000,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(seg_cap_err, MediaLocalError::BudgetExceeded { .. }));

        // 6) Byte budget exceeded -> FileTooLarge!
        let small_byte_cfg = HlsWindowConfig {
            max_bytes: 500,
            ..cfg.clone()
        };
        let byte_err = fetch_hls_window_to_temp_with_config(
            &format!("http://{addr}/master.m3u8"),
            12_000,
            25_000,
            CancellationToken::new(),
            &small_byte_cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(byte_err, MediaLocalError::FileTooLarge { .. }));
    }

    #[tokio::test]
    async fn hls_byterange_http_200_unbounded_offset_fails_closed_with_budget_exceeded() {
        let chunks_emitted = Arc::new(AtomicUsize::new(0));
        let chunks_for_route = Arc::clone(&chunks_emitted);

        let app = Router::new()
            .route(
                "/huge-offset.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:6\n#EXTINF:6.0,\n#EXT-X-BYTERANGE:1024@100000000000\nblob.ts\n#EXT-X-ENDLIST\n",
                    )
                }),
            )
            .route(
                "/small-offset.m3u8",
                get(|| async {
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                        "#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:6\n#EXTINF:6.0,\n#EXT-X-BYTERANGE:376@64\nsmall.ts\n#EXT-X-ENDLIST\n",
                    )
                }),
            )
            .route(
                "/blob.ts",
                get(move || {
                    let counter = Arc::clone(&chunks_for_route);
                    async move {
                        let stream = futures::stream::iter((0..1000usize).map(move |_| {
                            counter.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, std::io::Error>(bytes::Bytes::from(vec![0x47u8; 64 * 1024]))
                        }));
                        (
                            StatusCode::OK,
                            [(CONTENT_TYPE, "video/mp2t")],
                            axum::body::Body::from_stream(stream),
                        )
                    }
                }),
            )
            .route(
                "/small.ts",
                get(|| async {
                    let mut buf = vec![0xAAu8; 64];
                    buf.extend_from_slice(&fake_ts_packet(7));
                    (StatusCode::OK, [(CONTENT_TYPE, "video/mp2t")], buf)
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = HlsWindowConfig {
            fetch: PublicVideoFetchConfig {
                allow_loopback_for_tests: true,
                ..Default::default()
            },
            max_bytes: 1024 * 1024, // 1 MiB budget
            ..Default::default()
        };

        // 1) Attacker-controlled #EXT-X-BYTERANGE:1024@100000000000 + un-ranged 200 OK
        //    MUST fail closed IMMEDIATELY with BudgetExceeded (client reads 0 body chunks;
        //    only kernel TCP send-buffer prefill occurs before connection close, never 1000 chunks!).
        let err = fetch_hls_window_to_temp_with_config(
            &format!("http://{addr}/huge-offset.m3u8"),
            0,
            6_000,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, MediaLocalError::BudgetExceeded { .. }),
            "expected BudgetExceeded for huge un-ranged byte-range offset, got {err:?}"
        );
        assert!(
            chunks_emitted.load(Ordering::SeqCst) < 64,
            "must stop immediately without draining unbounded wire bytes (emitted {} / 1000 chunks)",
            chunks_emitted.load(Ordering::SeqCst)
        );

        // 2) Even when byte-range end is tiny, an un-ranged 200 OK response whose body exceeds
        //    the remaining wire budget MUST fail closed cleanly via cumulative total_wire_bytes!
        let tiny_budget_cfg = HlsWindowConfig {
            max_bytes: 200,
            ..cfg.clone()
        };
        let mid_err = fetch_hls_window_to_temp_with_config(
            &format!("http://{addr}/small-offset.m3u8"),
            0,
            6_000,
            CancellationToken::new(),
            &tiny_budget_cfg,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(mid_err, MediaLocalError::BudgetExceeded { .. }),
            "expected BudgetExceeded when un-ranged 200 OK exceeds wire budget, got {mid_err:?}"
        );

        // 3) Legitimate small byte-range within budget still slices accurately on HTTP 200!
        let ok = fetch_hls_window_to_temp_with_config(
            &format!("http://{addr}/small-offset.m3u8"),
            0,
            6_000,
            CancellationToken::new(),
            &cfg,
        )
        .await
        .unwrap();
        assert_eq!(ok.size_bytes(), 376);
        let written = std::fs::read(ok.path()).unwrap();
        assert_eq!(written[0], 0x47);
        assert_eq!(written[1], 7);
    }
}
