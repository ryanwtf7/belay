//! TOTP verification for the owner login.
//!
//! Codes are single-use: verification returns the matched time step, and the
//! caller persists it so the same step cannot be replayed.

use totp_rs::{Algorithm, Builder, Totp};

use crate::error::AuthError;

/// TOTP verifier bound to the owner account.
pub struct TotpAuth {
    totp: Totp,
}

impl TotpAuth {
    /// Build a verifier from a 20-byte secret.
    pub fn new(secret: &[u8], account: &str, issuer: &str) -> Result<Self, AuthError> {
        if secret.len() < 20 {
            return Err(AuthError::Secret(
                "TOTP secret must be at least 20 bytes".to_owned(),
            ));
        }
        let totp = Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret.to_vec())
            .with_account_name(account)
            .with_issuer(Some(issuer))
            .build()
            .map_err(|err| AuthError::Secret(format!("invalid TOTP configuration: {err}")))?;
        Ok(Self { totp })
    }

    /// Provisioning URL for authenticator apps.
    pub fn to_url(&self) -> Result<String, AuthError> {
        self.totp
            .to_url()
            .map_err(|err| AuthError::Secret(format!("cannot build TOTP URL: {err}")))
    }

    /// Check a code at `now`, rejecting a step that was already used.
    ///
    /// Returns the matched step so the caller can persist it.
    pub fn verify(&self, code: &str, now: u64, last_step: Option<u64>) -> Result<u64, AuthError> {
        let code = code.trim();
        let matched = self
            .totp
            .check(code, now)
            .ok_or_else(|| AuthError::Unauthenticated("invalid TOTP code".to_owned()))?;
        if last_step.is_some_and(|last| matched <= last) {
            return Err(AuthError::Unauthenticated(
                "TOTP code was already used".to_owned(),
            ));
        }
        Ok(matched)
    }

    /// Generate the current code. Used by tests and `belayctl doctor`.
    pub fn generate_at(&self, now: u64) -> String {
        self.totp.generate(now).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"12345678901234567890";

    fn auth() -> TotpAuth {
        TotpAuth::new(SECRET, "owner", "Belay").unwrap()
    }

    #[test]
    fn generated_code_verifies_and_step_is_stable() {
        let auth = auth();
        let code = auth.generate_at(59);
        assert_eq!(code, "287082");
        let step = auth.verify(&code, 59, None).unwrap();
        assert_eq!(step, 1);
        assert_eq!(auth.verify(&code, 60, None).unwrap(), 1);
    }

    #[test]
    fn replayed_step_is_rejected() {
        let auth = auth();
        let code = auth.generate_at(59);
        let step = auth.verify(&code, 59, None).unwrap();
        assert!(auth.verify(&code, 60, Some(step)).is_err());
    }

    #[test]
    fn wrong_code_is_rejected() {
        let auth = auth();
        assert!(auth.verify("000000", 59, None).is_err());
        assert!(auth.verify("not-a-code", 59, None).is_err());
    }

    #[test]
    fn skew_allows_adjacent_window_once() {
        let auth = auth();
        let previous = auth.generate_at(29);
        assert!(auth.verify(&previous, 59, None).is_ok());
    }
}
