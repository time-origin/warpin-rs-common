//! Pluggable ASR / speech-to-text provider contract.
//!
//! When no provider is configured, `UnconfiguredTranscriptProvider` explicitly reports
//! `TranscriptStatus::ProviderNotConfigured` and NEVER fabricates transcript text.

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::error::MediaLocalError;
use crate::types::{AudioSlice, TranscriptResult, TranscriptStatus};

#[async_trait]
pub trait TranscriptProvider: Send + Sync {
    fn name(&self) -> &'static str;

    fn is_configured(&self) -> bool;

    async fn transcribe(
        &self,
        audio: &AudioSlice,
        cancel: CancellationToken,
    ) -> Result<TranscriptResult, MediaLocalError>;
}

/// Default provider used when no local/cloud ASR engine is configured.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnconfiguredTranscriptProvider;

#[async_trait]
impl TranscriptProvider for UnconfiguredTranscriptProvider {
    fn name(&self) -> &'static str {
        "unconfigured"
    }

    fn is_configured(&self) -> bool {
        false
    }

    async fn transcribe(
        &self,
        _audio: &AudioSlice,
        cancel: CancellationToken,
    ) -> Result<TranscriptResult, MediaLocalError> {
        if cancel.is_cancelled() {
            return Err(MediaLocalError::Cancelled);
        }
        Ok(TranscriptResult {
            status: TranscriptStatus::ProviderNotConfigured,
            segments: Vec::new(),
            language: None,
            message: Some(
                "No ASR/speech-to-text TranscriptProvider is configured; transcript is unavailable."
                    .to_string(),
            ),
        })
    }
}
