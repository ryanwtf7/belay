//! Loading and generating the owner secrets.
//!
//! Production layout: `/etc/belay/secrets` is `root:root 0700` and the service
//! receives copies through systemd `LoadCredential=`, which sets
//! `$CREDENTIALS_DIRECTORY`. Direct reads are used for development and by
//! `belayctl`.

use std::path::Path;

use crate::error::AuthError;

/// File name of the owner's Argon2 password hash.
pub const PASSWORD_FILE: &str = "owner.pw";
/// File name of the JWT signing key (32 bytes, hex-encoded).
pub const SIGNING_KEY_FILE: &str = "oauth_signing.key";
/// File name of the TOTP shared secret (20 bytes, hex-encoded).
pub const TOTP_FILE: &str = "totp.secret";

/// Loaded secrets needed by the server.
pub struct Secrets {
    /// Argon2 PHC string for the owner password.
    pub password_hash: String,
    /// HMAC key for access tokens.
    pub signing_key: Vec<u8>,
    /// Raw TOTP secret bytes.
    pub totp_secret: Vec<u8>,
}

impl Secrets {
    /// Load and validate the three secret files from `dir`.
    pub fn load(dir: &Path) -> Result<Self, AuthError> {
        let password_hash = read_trimmed(&dir.join(PASSWORD_FILE))?;
        if !password_hash.starts_with("$argon2") {
            return Err(AuthError::Secret(format!(
                "{PASSWORD_FILE} is not an Argon2 hash"
            )));
        }
        let signing_key = decode_hex(
            &read_trimmed(&dir.join(SIGNING_KEY_FILE))?,
            SIGNING_KEY_FILE,
        )?;
        if signing_key.len() != 32 {
            return Err(AuthError::Secret(format!(
                "{SIGNING_KEY_FILE} must be 32 bytes"
            )));
        }
        let totp_secret = decode_hex(&read_trimmed(&dir.join(TOTP_FILE))?, TOTP_FILE)?;
        if totp_secret.len() != 20 {
            return Err(AuthError::Secret(format!("{TOTP_FILE} must be 20 bytes")));
        }
        Ok(Self {
            password_hash,
            signing_key,
            totp_secret,
        })
    }
}

/// Secret material produced by `belayctl init`, ready to write to disk.
pub struct InitSecrets {
    /// Argon2 PHC string for the owner password.
    pub password_hash: String,
    /// Hex-encoded 32-byte signing key.
    pub signing_key_hex: String,
    /// Hex-encoded 20-byte TOTP secret.
    pub totp_secret_hex: String,
}

/// Generate a fresh password hash, signing key, and TOTP secret.
pub fn generate(password: &str) -> Result<InitSecrets, AuthError> {
    let mut signing = [0u8; 32];
    getrandom::fill(&mut signing)
        .map_err(|err| AuthError::Internal(format!("random source failed: {err}")))?;
    let mut totp = [0u8; 20];
    getrandom::fill(&mut totp)
        .map_err(|err| AuthError::Internal(format!("random source failed: {err}")))?;
    Ok(InitSecrets {
        password_hash: crate::password::hash_password(password)?,
        signing_key_hex: hex::encode(signing),
        totp_secret_hex: hex::encode(totp),
    })
}

fn read_trimmed(path: &Path) -> Result<String, AuthError> {
    std::fs::read_to_string(path)
        .map(|text| text.trim().to_owned())
        .map_err(|err| AuthError::Secret(format!("cannot read {}: {err}", path.display())))
}

fn decode_hex(value: &str, name: &str) -> Result<Vec<u8>, AuthError> {
    hex::decode(value).map_err(|_| AuthError::Secret(format!("{name} is not valid hex")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_secret_sizes_are_valid() {
        let generated = generate("correct horse battery staple").unwrap();
        assert_eq!(hex::decode(&generated.signing_key_hex).unwrap().len(), 32);
        assert_eq!(hex::decode(&generated.totp_secret_hex).unwrap().len(), 20);
        assert!(crate::password::verify_password(
            &generated.password_hash,
            "correct horse battery staple"
        ));
    }
}
