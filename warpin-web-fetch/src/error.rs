use thiserror::Error;

#[derive(Debug, Error)]
pub enum WebFetchError {
    #[error("invalid url: {0}")]
    InvalidUrl(String),

    #[error("ssrf blocked ({target}): {reason}")]
    SsrfBlocked { target: String, reason: String },

    #[error("too many redirects (max {max_hops})")]
    TooManyRedirects { max_hops: usize },

    #[error("response body exceeded limit ({max_bytes} bytes)")]
    ResponseTooLarge { max_bytes: usize },

    #[error("request cancelled")]
    Cancelled,

    #[error("http error: {0}")]
    Http(String),

    #[error("provider error ({provider}): {message}")]
    Provider { provider: String, message: String },
}
