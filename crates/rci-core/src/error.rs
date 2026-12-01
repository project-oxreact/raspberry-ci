use thiserror::Error;

#[derive(Debug, Error)]
pub enum RciError {
    #[error("pipeline parse error: {0}")]
    PipelineParse(String),

    #[error("pipeline validation error: {0}")]
    PipelineValidation(String),

    #[error("dependency cycle detected: {0}")]
    CycleDetected(String),

    #[error("unknown step referenced: {0}")]
    UnknownStep(String),

    #[error("invalid state transition for step `{step}`: {from} -> {to}")]
    InvalidTransition {
        step: String,
        from: String,
        to: String,
    },

    #[error("vault error: {0}")]
    Vault(String),

    #[error("secret access denied for step `{step}` requesting `{secret}`")]
    SecretAccessDenied { step: String, secret: String },

    #[error("audit ledger integrity error: {0}")]
    LedgerIntegrity(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("cas error: {0}")]
    Cas(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, RciError>;
