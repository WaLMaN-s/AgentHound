//! Errors raised during report rendering.

/// Report formatting error.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// JSON serialization failed.
    #[error("failed to serialize report JSON: {0}")]
    Json(#[from] serde_json::Error),
}
