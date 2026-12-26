use thiserror::Error;
use warpin_harness_core::HarnessError;

#[derive(Debug, Error)]
pub enum ExtractError {
    #[error(
        "spoofed extension for '{file_name}': extension '.{extension}' contradicts detected media type '{detected_media_type}'"
    )]
    SpoofedExtension {
        file_name: String,
        extension: String,
        detected_media_type: String,
    },

    #[error("zip bomb detected: {reason}")]
    ZipBombDetected { reason: String },

    #[error("unsupported media type: {media_type}")]
    UnsupportedMediaType { media_type: String },

    #[error("invalid window or range: {0}")]
    InvalidWindow(String),

    #[error("malformed content: {0}")]
    MalformedContent(String),

    #[error(transparent)]
    Harness(#[from] HarnessError),
}
