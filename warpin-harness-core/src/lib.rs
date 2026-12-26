//! Core business-blind contracts for the Warpin Harness SDK.

mod error;
mod tool;
mod types;
mod window;

pub use error::HarnessError;
pub use tool::{
    HarnessRegistry, HarnessTool, MultimodalPart, ToolContext, ToolDefinition, ToolOutput,
    ToolStatus,
};
pub use types::{
    AttachmentKind, ExecutionScope, LegacyOpenAssetRef, LocalPermissionMode, ProbeMetadata,
    TrustBoundary, TurnInputAsset, TurnInputSource, UrlFetchMode, WorkspaceScope,
};
pub use window::{
    AudioWindowOptions, DEFAULT_AUDIO_WINDOW_MS, DEFAULT_DOCUMENT_WINDOW_PAGES,
    DEFAULT_SPREADSHEET_MAX_CELLS, DEFAULT_TEXT_MAX_BYTES, DEFAULT_TEXT_MAX_LINES,
    DEFAULT_VIDEO_MAX_FRAMES, DocumentLayer, DocumentWindowOptions, HARD_AUDIO_MAX_WINDOW_MS,
    HARD_DOCUMENT_MAX_PAGES, HARD_SPREADSHEET_MAX_CELLS, HARD_TEXT_MAX_BYTES, HARD_TEXT_MAX_LINES,
    HARD_VIDEO_MAX_FRAMES, ImageWindowOptions, MAX_VIDEO_FPS, MediaResolution, ReadWindowOptions,
    SpreadsheetLayer, SpreadsheetWindowOptions, TextWindowOptions, VideoLayer, VideoWindowOptions,
};
