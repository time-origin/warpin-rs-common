use serde::{Deserialize, Serialize};

use crate::HarnessError;

pub const DEFAULT_TEXT_MAX_LINES: usize = 800;
pub const HARD_TEXT_MAX_LINES: usize = 800;
pub const DEFAULT_TEXT_MAX_BYTES: usize = 46_080; // 45 KiB
pub const HARD_TEXT_MAX_BYTES: usize = 46_080;

pub const DEFAULT_DOCUMENT_WINDOW_PAGES: u32 = 10;
pub const HARD_DOCUMENT_MAX_PAGES: u32 = 100;

pub const DEFAULT_SPREADSHEET_MAX_CELLS: usize = 2_000;
pub const HARD_SPREADSHEET_MAX_CELLS: usize = 20_000;

pub const DEFAULT_AUDIO_WINDOW_MS: u64 = 300_000; // 5 min
pub const HARD_AUDIO_MAX_WINDOW_MS: u64 = 1_800_000; // 30 min

pub const DEFAULT_VIDEO_MAX_FRAMES: usize = 60;
pub const HARD_VIDEO_MAX_FRAMES: usize = 600;
pub const MAX_VIDEO_FPS: f64 = 24.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaResolution {
    Low,
    #[default]
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocumentLayer {
    PageText,
    PageImage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpreadsheetLayer {
    Data,
    Formulas,
    Visual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoLayer {
    Frames,
    Audio,
    Transcript,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextWindowOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lines: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentWindowOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_page: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_page: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<DocumentLayer>,
    #[serde(default)]
    pub media_resolution: MediaResolution,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpreadsheetWindowOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sheet_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sheet_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible_cells: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<SpreadsheetLayer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cells: Option<usize>,
    #[serde(default)]
    pub media_resolution: MediaResolution,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageWindowOptions {
    #[serde(default)]
    pub media_resolution: MediaResolution,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioWindowOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_time_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VideoWindowOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<VideoLayer>,
    #[serde(default)]
    pub media_resolution: MediaResolution,
}

/// Budgeted windowed-read parameters across all supported modalities.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadWindowOptions {
    Text(TextWindowOptions),
    Document(DocumentWindowOptions),
    Spreadsheet(SpreadsheetWindowOptions),
    Image(ImageWindowOptions),
    Audio(AudioWindowOptions),
    Video(VideoWindowOptions),
}

fn invalid_window(msg: impl Into<String>) -> HarnessError {
    HarnessError::InvalidWindow {
        message: msg.into(),
    }
}

impl ReadWindowOptions {
    /// Strictly validates window bounds against hard SDK budgets.
    pub fn validate(&self) -> Result<(), HarnessError> {
        match self {
            Self::Text(t) => {
                if t.start_line == Some(0) || t.end_line == Some(0) {
                    return Err(invalid_window("text line numbers are 1-indexed"));
                }
                if let (Some(s), Some(e)) = (t.start_line, t.end_line) {
                    if e < s {
                        return Err(invalid_window("text end_line must be >= start_line"));
                    }
                    let count = e - s + 1;
                    if count > HARD_TEXT_MAX_LINES {
                        return Err(invalid_window(format!(
                            "text line range ({count}) exceeds hard limit ({HARD_TEXT_MAX_LINES})"
                        )));
                    }
                }
                if let Some(max_lines) = t.max_lines
                    && (max_lines == 0 || max_lines > HARD_TEXT_MAX_LINES)
                {
                    return Err(invalid_window(format!(
                        "text max_lines must be in 1..={HARD_TEXT_MAX_LINES}"
                    )));
                }
                if let Some(max_bytes) = t.max_bytes
                    && (max_bytes == 0 || max_bytes > HARD_TEXT_MAX_BYTES)
                {
                    return Err(invalid_window(format!(
                        "text max_bytes must be in 1..={HARD_TEXT_MAX_BYTES}"
                    )));
                }
            }
            Self::Document(d) => {
                if d.start_page == Some(0) || d.end_page == Some(0) {
                    return Err(invalid_window("document page numbers are 1-indexed"));
                }
                if let (Some(s), Some(e)) = (d.start_page, d.end_page) {
                    if e < s {
                        return Err(invalid_window("document end_page must be >= start_page"));
                    }
                    let pages = e - s + 1;
                    if pages > HARD_DOCUMENT_MAX_PAGES {
                        return Err(invalid_window(format!(
                            "document page count ({pages}) exceeds hard limit ({HARD_DOCUMENT_MAX_PAGES})"
                        )));
                    }
                }
            }
            Self::Spreadsheet(s) => {
                if s.sheet_index == Some(0) {
                    return Err(invalid_window("spreadsheet sheet_index is 1-indexed"));
                }
                if let Some(max_cells) = s.max_cells
                    && (max_cells == 0 || max_cells > HARD_SPREADSHEET_MAX_CELLS)
                {
                    return Err(invalid_window(format!(
                        "spreadsheet max_cells must be in 1..={HARD_SPREADSHEET_MAX_CELLS}"
                    )));
                }
            }
            Self::Image(_) => {}
            Self::Audio(a) => {
                if let (Some(start), Some(end)) = (a.start_time_ms, a.end_time_ms) {
                    if end <= start {
                        return Err(invalid_window("audio end_time_ms must be > start_time_ms"));
                    }
                    let span = end - start;
                    if span > HARD_AUDIO_MAX_WINDOW_MS {
                        return Err(invalid_window(format!(
                            "audio window ({span} ms) exceeds hard limit ({HARD_AUDIO_MAX_WINDOW_MS} ms)"
                        )));
                    }
                }
            }
            Self::Video(v) => {
                let fps = v.fps.unwrap_or(1.0);
                if !fps.is_finite() || fps <= 0.0 || fps > MAX_VIDEO_FPS {
                    return Err(invalid_window(format!(
                        "video fps must be in (0, {MAX_VIDEO_FPS}]"
                    )));
                }
                if let (Some(start), Some(end)) = (v.start_time_ms, v.end_time_ms) {
                    if end <= start {
                        return Err(invalid_window("video end_time_ms must be > start_time_ms"));
                    }
                    let frames = ((end - start) as f64 / 1000.0) * fps;
                    if frames < 1.0 {
                        return Err(invalid_window(
                            "video window must cover at least 1 frame at the requested fps",
                        ));
                    }
                    if frames > HARD_VIDEO_MAX_FRAMES as f64 {
                        return Err(invalid_window(format!(
                            "video window ({frames:.1} frames) exceeds hard limit ({HARD_VIDEO_MAX_FRAMES})"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Clamps over-budget window ranges to hard SDK limits while rejecting inverted/zero indices.
    pub fn clamp(self) -> Result<Self, HarnessError> {
        match self {
            Self::Text(mut t) => {
                if t.start_line == Some(0) || t.end_line == Some(0) {
                    return Err(invalid_window("text line numbers are 1-indexed"));
                }
                if let (Some(s), Some(e)) = (t.start_line, t.end_line) {
                    if e < s {
                        return Err(invalid_window("text end_line must be >= start_line"));
                    }
                    let max_end = s.saturating_add(HARD_TEXT_MAX_LINES - 1);
                    if e > max_end {
                        t.end_line = Some(max_end);
                    }
                }
                if let Some(max_lines) = t.max_lines {
                    if max_lines == 0 {
                        return Err(invalid_window("text max_lines must be >= 1"));
                    }
                    t.max_lines = Some(max_lines.min(HARD_TEXT_MAX_LINES));
                }
                if let Some(max_bytes) = t.max_bytes {
                    if max_bytes == 0 {
                        return Err(invalid_window("text max_bytes must be >= 1"));
                    }
                    t.max_bytes = Some(max_bytes.min(HARD_TEXT_MAX_BYTES));
                }
                Ok(Self::Text(t))
            }
            Self::Document(mut d) => {
                if d.start_page == Some(0) || d.end_page == Some(0) {
                    return Err(invalid_window("document page numbers are 1-indexed"));
                }
                if let (Some(s), Some(e)) = (d.start_page, d.end_page) {
                    if e < s {
                        return Err(invalid_window("document end_page must be >= start_page"));
                    }
                    let max_end = s.saturating_add(HARD_DOCUMENT_MAX_PAGES - 1);
                    if e > max_end {
                        d.end_page = Some(max_end);
                    }
                }
                Ok(Self::Document(d))
            }
            Self::Spreadsheet(mut s) => {
                if s.sheet_index == Some(0) {
                    return Err(invalid_window("spreadsheet sheet_index is 1-indexed"));
                }
                if let Some(max_cells) = s.max_cells {
                    if max_cells == 0 {
                        return Err(invalid_window("spreadsheet max_cells must be >= 1"));
                    }
                    s.max_cells = Some(max_cells.min(HARD_SPREADSHEET_MAX_CELLS));
                }
                Ok(Self::Spreadsheet(s))
            }
            Self::Image(img) => Ok(Self::Image(img)),
            Self::Audio(mut a) => {
                if let (Some(start), Some(end)) = (a.start_time_ms, a.end_time_ms) {
                    if end <= start {
                        return Err(invalid_window("audio end_time_ms must be > start_time_ms"));
                    }
                    let max_end = start.saturating_add(HARD_AUDIO_MAX_WINDOW_MS);
                    if end > max_end {
                        a.end_time_ms = Some(max_end);
                    }
                }
                Ok(Self::Audio(a))
            }
            Self::Video(mut v) => {
                let fps = v.fps.unwrap_or(1.0);
                if !fps.is_finite() || fps <= 0.0 {
                    return Err(invalid_window("video fps must be > 0"));
                }
                let clamped_fps = fps.min(MAX_VIDEO_FPS);
                if v.fps.is_some() {
                    v.fps = Some(clamped_fps);
                }
                if let (Some(start), Some(end)) = (v.start_time_ms, v.end_time_ms) {
                    if end <= start {
                        return Err(invalid_window("video end_time_ms must be > start_time_ms"));
                    }
                    let max_span_ms =
                        ((HARD_VIDEO_MAX_FRAMES as f64 / clamped_fps) * 1000.0).floor() as u64;
                    let max_end = start.saturating_add(max_span_ms.max(1));
                    if end > max_end {
                        v.end_time_ms = Some(max_end);
                    }
                }
                Ok(Self::Video(v))
            }
        }
    }
}
