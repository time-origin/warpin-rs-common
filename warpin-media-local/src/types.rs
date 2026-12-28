//! Core media probe, frame/audio/PDF output, and transcript types for `warpin-media-local`.

use serde::{Deserialize, Serialize};
use warpin_harness_core::MediaResolution;

pub const MEDIA_DIM_LOW: u32 = 512;
pub const MEDIA_DIM_MEDIUM: u32 = 1024;
pub const MEDIA_DIM_HIGH: u32 = 1536;

/// Maps `MediaResolution` to the maximum pixel dimension used for video frame and PDF page rendering.
pub const fn max_dim_for_resolution(resolution: MediaResolution) -> u32 {
    match resolution {
        MediaResolution::Low => MEDIA_DIM_LOW,
        MediaResolution::Medium => MEDIA_DIM_MEDIUM,
        MediaResolution::High => MEDIA_DIM_HIGH,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaBackendKind {
    MacOsNative,
    Ffmpeg,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VideoProbe {
    pub duration_ms: u64,
    pub width: u32,
    pub height: u32,
    pub nominal_fps: f64,
    pub has_audio: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_codec: Option<String>,
    pub backend: MediaBackendKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioProbe {
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_rate_hz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    pub backend: MediaBackendKind,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PdfVisionProbe {
    pub page_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_page_width_pt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_page_height_pt: Option<f64>,
    pub backend: MediaBackendKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedFrame {
    pub timestamp_ms: u64,
    pub width: u32,
    pub height: u32,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedPdfPage {
    pub page_number: u32,
    pub width: u32,
    pub height: u32,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioSlice {
    pub start_ms: u64,
    pub end_ms: u64,
    pub format: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TranscriptSegment {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speaker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptStatus {
    Ok,
    ProviderNotConfigured,
    NoAudioTrack,
    Failed,
}

impl TranscriptStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ProviderNotConfigured => "provider_not_configured",
            Self::NoAudioTrack => "no_audio_track",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TranscriptResult {
    pub status: TranscriptStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<TranscriptSegment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}
