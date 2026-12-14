//! JWT access tokens (HS256) and their validation.
//!
//! Access tokens are short-lived and bound to an audience (the MCP resource
//! URL). Refresh tokens are opaque and live in the store.

use std::collections::HashSet;

use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use belay_proto::{Scope, ScopeSet};

use crate::error::AuthError;

/// Claims embedded in an access token.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AccessClaims {
    /// Issuer, the public origin.
    pub iss: String,
    /// Subject, always the owner account.
    pub sub: String,
    /// Audience, the MCP resource this token is for.
    pub aud: String,
    /// Space-delimited scopes.
    pub scope: String,
    /// Issued at, unix seconds.
    pub iat: u64,
    /// Expiry, unix seconds.
    pub exp: u64,
    /// Unique token id.
    pub jti: String,
}

/// A freshly issued access token.
#[derive(Debug, Clone)]
pub struct IssuedToken {
    /// Compact JWT.
    pub token: String,
    /// Lifetime in seconds.
    pub expires_in: u64,
    /// Token id.
    pub jti: String,
}

/// Validated token contents.
#[derive(Debug, Clone)]
pub struct ValidatedToken {
    /// Owner account.
    pub subject: String,
    /// Granted scopes.
    pub scopes: ScopeSet,
    /// Audience the token was issued for.
    pub audience: String,
    /// Expiry, unix seconds.
    pub expires_at: u64,
    /// Token id.
    pub jti: String,
}

/// Issues and verifies HS256 access tokens.
pub struct TokenIssuer {
    encoding: EncodingKey,
    decoding: DecodingKey,
    issuer: String,
    audiences: Vec<String>,
    ttl_s: u64,
}

impl TokenIssuer {
    /// Create an issuer from a 32-byte HMAC key.
    pub fn new(
        signing_key: &[u8],
        issuer: impl Into<String>,
        audiences: Vec<String>,
        ttl_s: u64,
    ) -> Result<Self, AuthError> {
        let encoding = EncodingKey::from_secret(signing_key)
            .map_err(|err| AuthError::Secret(format!("invalid signing key: {err}")))?;
        let decoding = DecodingKey::from_secret(signing_key)
            .map_err(|err| AuthError::Secret(format!("invalid signing key: {err}")))?;
        Ok(Self {
            encoding,
            decoding,
            issuer: issuer.into(),
            audiences,
            ttl_s,
        })
    }

    /// Configured access-token lifetime in seconds.
    pub const fn ttl_s(&self) -> u64 {
        self.ttl_s
    }

    /// Issue a token for `audience`, which must be one of the accepted audiences.
    pub fn issue(
        &self,
        subject: &str,
        scopes: &ScopeSet,
        audience: &str,
        now: u64,
    ) -> Result<IssuedToken, AuthError> {
        self.issue_with_ttl(subject, scopes, audience, now, self.ttl_s)
    }

    /// Issue a token with an explicit lifetime. Used for short-lived local
    /// test tokens by `belayctl token`.
    pub fn issue_with_ttl(
        &self,
        subject: &str,
        scopes: &ScopeSet,
        audience: &str,
        now: u64,
        ttl_s: u64,
    ) -> Result<IssuedToken, AuthError> {
        if !self.audiences.iter().any(|allowed| allowed == audience) {
            return Err(AuthError::InvalidRequest(
                "audience is not this server".to_owned(),
            ));
        }
        let jti = ulid::Ulid::generate().to_string();
        let claims = AccessClaims {
            iss: self.issuer.clone(),
            sub: subject.to_owned(),
            aud: audience.to_owned(),
            scope: scopes.to_string(),
            iat: now,
            exp: now.saturating_add(ttl_s),
            jti: jti.clone(),
        };
        let token = encode(&Header::new(Algorithm::HS256), &claims, &self.encoding)
            .map_err(|err| AuthError::Internal(format!("token encoding failed: {err}")))?;
        Ok(IssuedToken {
            token,
            expires_in: ttl_s,
            jti,
        })
    }

    /// Verify a token at the current system time.
    pub fn verify(&self, token: &str) -> Result<ValidatedToken, AuthError> {
        self.verify_at(token, crate::now_unix())
    }

    /// Verify a token at a caller-supplied time. Used by tests.
    pub fn verify_at(&self, token: &str, now: u64) -> Result<ValidatedToken, AuthError> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = false;
        validation.validate_nbf = true;
        validation.leeway = 30;
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&self.audiences);
        validation.required_spec_claims = ["exp", "iat", "iss", "aud", "sub"]
            .into_iter()
            .map(str::to_owned)
            .collect::<HashSet<_>>();

        let data = decode::<AccessClaims>(token, &self.decoding, &validation).map_err(|_| {
            AuthError::Unauthenticated("access token is invalid or expired".to_owned())
        })?;
        let claims = data.claims;
        if claims.exp <= now {
            return Err(AuthError::Unauthenticated(
                "access token is expired".to_owned(),
            ));
        }
        if claims.iat > now.saturating_add(60) {
            return Err(AuthError::Unauthenticated(
                "access token is not valid yet".to_owned(),
            ));
        }
        let scopes = ScopeSet::parse(&claims.scope).map_err(|_| {
            AuthError::Unauthenticated("access token has unknown scopes".to_owned())
        })?;
        Ok(ValidatedToken {
            subject: claims.sub,
            scopes,
            audience: claims.aud,
            expires_at: claims.exp,
            jti: claims.jti,
        })
    }
}

/// Whether `requested` is fully covered by `allowed`.
pub fn scope_is_allowed(requested: &ScopeSet, allowed: &[Scope]) -> bool {
    requested.iter().all(|scope| allowed.contains(&scope))
}

/// Helper for tests and `belayctl token`: parse a scope list.
pub fn scopes_from_names(names: &[String]) -> Result<ScopeSet, AuthError> {
    let scopes = names
        .iter()
        .map(|name| {
            name.parse::<Scope>()
                .map_err(|_| AuthError::InvalidScope(name.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ScopeSet::new(scopes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issuer() -> TokenIssuer {
        TokenIssuer::new(
            &[7u8; 32],
            "https://belay.example.com",
            vec![
                "https://belay.example.com".to_owned(),
                "https://belay.example.com/mcp".to_owned(),
            ],
            900,
        )
        .unwrap()
    }

    #[test]
    fn issue_and_verify_round_trip() {
        let issuer = issuer();
        let scopes = ScopeSet::parse("belay.read belay.operate").unwrap();
        let issued = issuer
            .issue("owner", &scopes, "https://belay.example.com/mcp", 1_000)
            .unwrap();
        let validated = issuer.verify_at(&issued.token, 1_100).unwrap();
        assert_eq!(validated.subject, "owner");
        assert!(validated.scopes.contains(Scope::Operate));
        assert_eq!(validated.audience, "https://belay.example.com/mcp");
        assert_eq!(validated.expires_at, 1_900);
    }

    #[test]
    fn expired_token_is_rejected() {
        let issuer = issuer();
        let issued = issuer
            .issue(
                "owner",
                &ScopeSet::new([Scope::Read]),
                "https://belay.example.com",
                1_000,
            )
            .unwrap();
        assert!(issuer.verify_at(&issued.token, 1_901).is_err());
    }

    #[test]
    fn wrong_audience_is_rejected_at_issue_time() {
        let issuer = issuer();
        assert!(issuer
            .issue(
                "owner",
                &ScopeSet::new([Scope::Read]),
                "https://evil.example",
                1_000
            )
            .is_err());
    }

    #[test]
    fn foreign_signing_key_is_rejected() {
        let good = issuer();
        let issued = good
            .issue(
                "owner",
                &ScopeSet::new([Scope::Read]),
                "https://belay.example.com",
                1_000,
            )
            .unwrap();
        let other = TokenIssuer::new(
            &[8u8; 32],
            "https://belay.example.com",
            vec!["https://belay.example.com".to_owned()],
            900,
        )
        .unwrap();
        assert!(other.verify_at(&issued.token, 1_100).is_err());
    }

    #[test]
    fn scope_allowlist_is_enforced() {
        let allowed = vec![Scope::Read, Scope::Operate];
        assert!(scope_is_allowed(
            &ScopeSet::parse("belay.read").unwrap(),
            &allowed
        ));
        assert!(!scope_is_allowed(
            &ScopeSet::parse("belay.root").unwrap(),
            &allowed
        ));
    }
}
