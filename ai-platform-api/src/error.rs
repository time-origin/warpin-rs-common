use std::fmt;
use std::time::Duration;

use thiserror::Error;
use warpin_errors::protocol::{Kind as ProtocolKind, Phase, ProtocolError};

/// Semantic failure class for external AI platform calls.
///
/// Paid generation endpoints strictly distinguish unbilled retryable failures
/// (`NotSent`, `RateLimited`) from `ProviderUncertain`, where the provider may
/// have accepted and billed the request and callers must NOT blindly resend.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// Local request validation failed before sending (never billed).
    InvalidRequest,
    /// Client or credential configuration is invalid (never billed).
    Configuration,
    /// Request was never transmitted (connection failure, local queue saturation/timeout).
    /// Safe to retry with backoff.
    NotSent,
    /// Authentication or authorization failed (HTTP 401/403, `InvalidApiKey`, `AuthFailure.*`).
    Unauthorized,
    /// Rate limited / throttled without generated output (HTTP 429, `Throttling`, `RequestLimitExceeded`).
    /// Safe to retry after `retry_after`.
    RateLimited,
    /// Deterministic provider rejection without output (4xx, content moderation, invalid parameter).
    Rejected,
    /// Paid submission or generation outcome is unknown (HTTP 5xx, timeout after write,
    /// broken response stream, malformed JSON on 200, or 429 with partial output).
    /// Callers MUST NOT blindly resend.
    ProviderUncertain,
    /// Caller cancelled via `CancellationToken`.
    Cancelled,
}

impl fmt::Display for FailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::InvalidRequest => "invalid_request",
            Self::Configuration => "configuration",
            Self::NotSent => "not_sent",
            Self::Unauthorized => "unauthorized",
            Self::RateLimited => "rate_limited",
            Self::Rejected => "rejected",
            Self::ProviderUncertain => "provider_uncertain",
            Self::Cancelled => "cancelled",
        };
        f.write_str(label)
    }
}

/// Structured error returned by all `warpin-ai-platform-api` clients.
#[derive(Debug, Clone, Error)]
#[error("{kind}: {message}")]
pub struct AiPlatformError {
    kind: FailureKind,
    status_code: Option<u16>,
    provider_code: Option<String>,
    request_id: Option<String>,
    retry_after: Option<Duration>,
    message: String,
}

impl AiPlatformError {
    pub fn new(kind: FailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            status_code: None,
            provider_code: None,
            request_id: None,
            retry_after: None,
            message: message.into(),
        }
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(FailureKind::InvalidRequest, message)
    }

    pub fn configuration(message: impl Into<String>) -> Self {
        Self::new(FailureKind::Configuration, message)
    }

    pub fn not_sent(message: impl Into<String>) -> Self {
        Self::new(FailureKind::NotSent, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(FailureKind::Unauthorized, message)
    }

    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(FailureKind::RateLimited, message)
    }

    pub fn rejected(message: impl Into<String>) -> Self {
        Self::new(FailureKind::Rejected, message)
    }

    pub fn provider_uncertain(message: impl Into<String>) -> Self {
        Self::new(FailureKind::ProviderUncertain, message)
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(FailureKind::Cancelled, message)
    }

    pub fn with_status_code(mut self, status_code: u16) -> Self {
        self.status_code = Some(status_code);
        self
    }

    pub fn with_provider_code(mut self, provider_code: impl Into<String>) -> Self {
        let code = provider_code.into();
        if !code.trim().is_empty() {
            self.provider_code = Some(code);
        }
        self
    }

    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        let id = request_id.into();
        if !id.trim().is_empty() {
            self.request_id = Some(id);
        }
        self
    }

    pub fn with_retry_after(mut self, retry_after: Duration) -> Self {
        self.retry_after = Some(retry_after);
        self
    }

    pub fn kind(&self) -> FailureKind {
        self.kind
    }

    pub fn status_code(&self) -> Option<u16> {
        self.status_code
    }

    pub fn provider_code(&self) -> Option<&str> {
        self.provider_code.as_deref()
    }

    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }

    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns `true` when the request was guaranteed not billed and is safe to retry.
    pub fn is_retryable_unbilled(&self) -> bool {
        matches!(self.kind, FailureKind::NotSent | FailureKind::RateLimited)
    }

    /// Returns `true` when the upstream rejected credentials (e.g. HTTP 401 or `AuthFailure`).
    pub fn is_unauthorized(&self) -> bool {
        self.kind == FailureKind::Unauthorized
    }

    /// Returns `true` when the paid request outcome is unknown and MUST NOT be blindly resent.
    pub fn is_outcome_unknown(&self) -> bool {
        self.kind == FailureKind::ProviderUncertain
    }

    /// Returns `true` when aborted by caller cancellation.
    pub fn is_cancelled(&self) -> bool {
        self.kind == FailureKind::Cancelled
    }

    /// Maps this error into `warpin-errors`'s protocol error taxonomy.
    pub fn to_protocol_error(&self, phase: Phase) -> ProtocolError {
        let proto_kind = match self.kind {
            FailureKind::InvalidRequest => ProtocolKind::Protocol,
            FailureKind::Configuration => ProtocolKind::Configuration,
            FailureKind::NotSent => ProtocolKind::Capacity,
            FailureKind::Unauthorized => ProtocolKind::Authentication,
            FailureKind::RateLimited => ProtocolKind::Capacity,
            FailureKind::Rejected => ProtocolKind::Rejected,
            FailureKind::ProviderUncertain => ProtocolKind::OutcomeUnknown,
            FailureKind::Cancelled => ProtocolKind::Closed,
        };
        ProtocolError::new(proto_kind, phase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_unknown_maps_to_protocol_outcome_unknown() {
        let err = AiPlatformError::provider_uncertain("upstream timed out after write")
            .with_status_code(504)
            .with_request_id("req-123");
        assert!(err.is_outcome_unknown());
        assert!(!err.is_retryable_unbilled());
        assert_eq!(err.status_code(), Some(504));
        assert_eq!(err.request_id(), Some("req-123"));
        let proto = err.to_protocol_error(Phase::Write);
        assert_eq!(proto.kind, ProtocolKind::OutcomeUnknown);
    }

    #[test]
    fn retryable_unbilled_classes() {
        assert!(AiPlatformError::not_sent("queue full").is_retryable_unbilled());
        assert!(
            AiPlatformError::rate_limited("429")
                .with_retry_after(Duration::from_secs(5))
                .is_retryable_unbilled()
        );
        assert!(!AiPlatformError::rejected("bad param").is_retryable_unbilled());
        assert!(!AiPlatformError::unauthorized("401").is_retryable_unbilled());
        assert!(AiPlatformError::unauthorized("401").is_unauthorized());
    }
}
