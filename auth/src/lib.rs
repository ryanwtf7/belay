//! OAuth 2.1 authorization server, token issuance, TOTP, and the auth store.
//!
//! This crate is used by `belay-mcp` (HTTP endpoints and bearer validation)
//! and by `belayctl` (initialization and local test tokens). It performs no
//! network I/O on its own.

#![forbid(unsafe_code)]

pub mod error;
pub mod oauth;
pub mod password;
pub mod pkce;
pub mod secrets;
pub mod store;
pub mod tokens;
pub mod totp;

pub use error::AuthError;
pub use oauth::{AuthContext, AuthService, OAuthConfig};
pub use store::AuthStore;

/// Current unix time in seconds.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
