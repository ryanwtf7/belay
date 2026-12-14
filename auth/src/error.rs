//! Auth-layer errors. Display strings never include secrets or tokens.

/// Failure from any auth operation.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// Credentials are missing, invalid, or expired.
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    /// The request is malformed.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// The authorization code or refresh token is unknown, used, or expired.
    #[error("invalid grant")]
    InvalidGrant,
    /// The requested scope is not allowed.
    #[error("invalid scope: {0}")]
    InvalidScope(String),
    /// Too many failed attempts; retry later.
    #[error("rate limited")]
    RateLimited,
    /// Secret files are missing or malformed.
    #[error("secret error: {0}")]
    Secret(String),
    /// The SQLite store failed.
    #[error("store error: {0}")]
    Store(#[from] rusqlite::Error),
    /// An invariant was violated internally.
    #[error("internal error: {0}")]
    Internal(String),
}
