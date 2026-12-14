//! SQLite persistence for OAuth clients, codes, refresh tokens, and small
//! metadata values.
//!
//! Operations are short and serialized behind a mutex. That is deliberate:
//! traffic is a single owner plus one connector, and WAL keeps readers from
//! blocking the daemon later.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};

use crate::error::AuthError;

/// A dynamically registered OAuth client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// Opaque client identifier.
    pub id: String,
    /// Human-readable name from registration.
    pub name: String,
    /// Allowed exact redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Unix seconds.
    pub created_at: u64,
}

/// A pending authorization code.
#[derive(Debug, Clone)]
pub struct CodeRecord {
    /// Client that requested it.
    pub client_id: String,
    /// Redirect URI bound at authorization time.
    pub redirect_uri: String,
    /// S256 PKCE challenge.
    pub code_challenge: String,
    /// Granted scopes, space-delimited.
    pub scope: String,
    /// Audience (MCP resource URL).
    pub audience: String,
    /// Unix seconds.
    pub expires_at: u64,
}

/// A stored refresh token.
#[derive(Debug, Clone)]
pub struct RefreshRecord {
    /// Client that owns it.
    pub client_id: String,
    /// Granted scopes.
    pub scope: String,
    /// Audience.
    pub audience: String,
    /// Unix seconds.
    pub expires_at: u64,
}

/// SQLite-backed auth store.
pub struct AuthStore {
    connection: Mutex<Connection>,
}

impl AuthStore {
    /// Open (and create if needed) the database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let connection = Connection::open(path)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")?;
        Self::from_connection(connection)
    }

    /// Open an in-memory database. Used by tests.
    pub fn open_in_memory() -> Result<Self, AuthError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(connection: Connection) -> Result<Self, AuthError> {
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch(include_str!("schema.sql"))?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, AuthError> {
        self.connection
            .lock()
            .map_err(|_| AuthError::Internal("auth store lock poisoned".to_owned()))
    }

    /// Insert a registered client.
    pub fn insert_client(&self, client: &Client) -> Result<(), AuthError> {
        let redirects = serde_json::to_string(&client.redirect_uris)
            .map_err(|err| AuthError::Internal(format!("client encoding failed: {err}")))?;
        self.lock()?.execute(
            "INSERT INTO oauth_clients (client_id, name, redirect_uris, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![client.id, client.name, redirects, client.created_at as i64],
        )?;
        Ok(())
    }

    /// Look up a client.
    pub fn client(&self, client_id: &str) -> Result<Option<Client>, AuthError> {
        let row = self
            .lock()?
            .query_row(
                "SELECT client_id, name, redirect_uris, created_at FROM oauth_clients WHERE client_id = ?1",
                params![client_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(id, name, redirects, created_at)| {
            let redirect_uris: Vec<String> = serde_json::from_str(&redirects)
                .map_err(|err| AuthError::Internal(format!("stored client is corrupt: {err}")))?;
            Ok(Client {
                id,
                name,
                redirect_uris,
                created_at: created_at.max(0) as u64,
            })
        })
        .transpose()
    }

    /// Store an authorization code (already hashed).
    pub fn insert_code(&self, code_hash: &str, record: &CodeRecord) -> Result<(), AuthError> {
        self.lock()?.execute(
            "INSERT INTO oauth_codes
             (code_hash, client_id, redirect_uri, code_challenge, scope, audience, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                code_hash,
                record.client_id,
                record.redirect_uri,
                record.code_challenge,
                record.scope,
                record.audience,
                record.expires_at as i64
            ],
        )?;
        Ok(())
    }

    /// Remove and return an authorization code by hash.
    ///
    /// Deletion happens even when the caller then rejects the code, so a code
    /// can never be redeemed twice.
    pub fn take_code(&self, code_hash: &str) -> Result<Option<CodeRecord>, AuthError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let record = tx
            .query_row(
                "SELECT client_id, redirect_uri, code_challenge, scope, audience, expires_at
                 FROM oauth_codes WHERE code_hash = ?1",
                params![code_hash],
                |row| {
                    Ok(CodeRecord {
                        client_id: row.get(0)?,
                        redirect_uri: row.get(1)?,
                        code_challenge: row.get(2)?,
                        scope: row.get(3)?,
                        audience: row.get(4)?,
                        expires_at: row.get::<_, i64>(5)?.max(0) as u64,
                    })
                },
            )
            .optional()?;
        if record.is_some() {
            tx.execute(
                "DELETE FROM oauth_codes WHERE code_hash = ?1",
                params![code_hash],
            )?;
        }
        tx.commit()?;
        Ok(record)
    }

    /// Store a refresh token (already hashed).
    pub fn insert_refresh(
        &self,
        token_hash: &str,
        record: &RefreshRecord,
    ) -> Result<(), AuthError> {
        self.lock()?.execute(
            "INSERT INTO oauth_refresh (token_hash, client_id, scope, audience, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                token_hash,
                record.client_id,
                record.scope,
                record.audience,
                record.expires_at as i64
            ],
        )?;
        Ok(())
    }

    /// Remove and return a refresh token by hash (rotation).
    pub fn take_refresh(&self, token_hash: &str) -> Result<Option<RefreshRecord>, AuthError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let record = tx
            .query_row(
                "SELECT client_id, scope, audience, expires_at FROM oauth_refresh WHERE token_hash = ?1",
                params![token_hash],
                |row| {
                    Ok(RefreshRecord {
                        client_id: row.get(0)?,
                        scope: row.get(1)?,
                        audience: row.get(2)?,
                        expires_at: row.get::<_, i64>(3)?.max(0) as u64,
                    })
                },
            )
            .optional()?;
        if record.is_some() {
            tx.execute(
                "DELETE FROM oauth_refresh WHERE token_hash = ?1",
                params![token_hash],
            )?;
        }
        tx.commit()?;
        Ok(record)
    }

    /// Read a metadata value.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>, AuthError> {
        Ok(self
            .lock()?
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Write a metadata value.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), AuthError> {
        self.lock()?.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Atomically claim a TOTP step. Returns false if `step` was already used.
    pub fn claim_totp_step(&self, step: u64) -> Result<bool, AuthError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let last: Option<String> = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'totp_last_step'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let last = last.and_then(|value| value.parse::<u64>().ok());
        if last.is_some_and(|last| step <= last) {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('totp_last_step', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![step.to_string()],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Delete expired codes and refresh tokens.
    pub fn cleanup(&self, now: u64) -> Result<(), AuthError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM oauth_codes WHERE expires_at < ?1",
            params![now as i64],
        )?;
        conn.execute(
            "DELETE FROM oauth_refresh WHERE expires_at < ?1",
            params![now as i64],
        )?;
        Ok(())
    }

    /// Remove every outstanding code and refresh token. Used by panic.
    pub fn revoke_all(&self) -> Result<(), AuthError> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM oauth_codes", [])?;
        conn.execute("DELETE FROM oauth_refresh", [])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code() -> CodeRecord {
        CodeRecord {
            client_id: "client".to_owned(),
            redirect_uri: "https://claude.ai/api/mcp/auth_callback".to_owned(),
            code_challenge: "challenge".to_owned(),
            scope: "belay.read".to_owned(),
            audience: "https://belay.example.com/mcp".to_owned(),
            expires_at: 2_000,
        }
    }

    #[test]
    fn client_round_trip() {
        let store = AuthStore::open_in_memory().unwrap();
        let client = Client {
            id: "belay_abc".to_owned(),
            name: "Claude".to_owned(),
            redirect_uris: vec!["https://claude.ai/cb".to_owned()],
            created_at: 1,
        };
        store.insert_client(&client).unwrap();
        assert_eq!(store.client("belay_abc").unwrap(), Some(client));
        assert_eq!(store.client("missing").unwrap(), None);
    }

    #[test]
    fn code_can_be_taken_only_once() {
        let store = AuthStore::open_in_memory().unwrap();
        store.insert_code("hash", &code()).unwrap();
        assert!(store.take_code("hash").unwrap().is_some());
        assert!(store.take_code("hash").unwrap().is_none());
    }

    #[test]
    fn refresh_rotates() {
        let store = AuthStore::open_in_memory().unwrap();
        let record = RefreshRecord {
            client_id: "client".to_owned(),
            scope: "belay.read".to_owned(),
            audience: "https://belay.example.com/mcp".to_owned(),
            expires_at: 9_999,
        };
        store.insert_refresh("old", &record).unwrap();
        assert!(store.take_refresh("old").unwrap().is_some());
        assert!(store.take_refresh("old").unwrap().is_none());
    }

    #[test]
    fn totp_step_is_single_use_and_monotonic() {
        let store = AuthStore::open_in_memory().unwrap();
        assert!(store.claim_totp_step(10).unwrap());
        assert!(!store.claim_totp_step(10).unwrap());
        assert!(!store.claim_totp_step(9).unwrap());
        assert!(store.claim_totp_step(11).unwrap());
    }

    #[test]
    fn cleanup_removes_expired_rows() {
        let store = AuthStore::open_in_memory().unwrap();
        store.insert_code("hash", &code()).unwrap();
        store.cleanup(2_001).unwrap();
        assert!(store.take_code("hash").unwrap().is_none());
    }
}
