use thiserror::Error;

/// Unified error type for Harness SDK contracts, registry operations, and tool execution.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HarnessError {
    #[error("duplicate harness tool name: {name}")]
    DuplicateToolName { name: String },

    #[error("harness tool not found: {name}")]
    ToolNotFound { name: String },

    #[error("invalid harness input: {message}")]
    InvalidInput { message: String },

    #[error("invalid read window: {message}")]
    InvalidWindow { message: String },

    #[error("execution budget exceeded: {message}")]
    BudgetExceeded { message: String },

    #[error("policy denied ({code}): {message}")]
    PolicyDenied { code: String, message: String },

    #[error("operation cancelled")]
    Cancelled,

    #[error("tool execution failed ({code}): {message}")]
    ExecutionFailed { code: String, message: String },
}
