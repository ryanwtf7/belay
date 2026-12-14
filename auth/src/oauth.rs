//! OAuth 2.1 endpoints (PKCE, DCR, refresh) plus the TOTP login page.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use belay_proto::{Scope, ScopeSet};

use crate::error::AuthError;
use crate::pkce;
use crate::secrets::Secrets;
use crate::store::{AuthStore, Client, CodeRecord, RefreshRecord};
use crate::tokens::{scope_is_allowed, TokenIssuer};
use crate::totp::TotpAuth;

const CODE_TTL_S: u64 = 300;
const LOGIN_NONCE_TTL: Duration = Duration::from_secs(600);
const LOGIN_FAIL_LIMIT: u32 = 5;
const LOGIN_LOCK: Duration = Duration::from_secs(60);
const LOGIN_COOKIE: &str = "belay_login";

/// Settings the OAuth layer needs. Built from `belay.toml` in `belay-mcp`.
#[derive(Debug, Clone)]
pub struct OAuthConfig {
    /// Public origin, used as the OAuth issuer.
    pub issuer: String,
    /// Canonical MCP resource URL.
    pub resource: String,
    /// Path component of the resource URL, e.g. `/mcp`.
    pub resource_path: String,
    /// Owner account name.
    pub owner: String,
    /// Access token lifetime.
    pub access_token_ttl_s: u64,
    /// Refresh token lifetime.
    pub refresh_token_ttl_s: u64,
    /// Scopes the server will issue.
    pub allowed_scopes: Vec<Scope>,
    /// Mark the login cookie `Secure`. True whenever the issuer is HTTPS.
    pub secure_cookie: bool,
}

impl OAuthConfig {
    /// Whether the issuer uses HTTPS.
    pub fn is_https(&self) -> bool {
        self.issuer.starts_with("https://")
    }
}

/// Authenticated caller, inserted into HTTP request extensions by middleware
/// and read by MCP tool handlers.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Owner account.
    pub subject: String,
    /// Granted scopes.
    pub scopes: ScopeSet,
    /// Token audience.
    pub audience: String,
    /// Expiry, unix seconds.
    pub expires_at: u64,
    /// Token id.
    pub jti: String,
}

#[derive(Default)]
struct LoginState {
    /// nonce -> (created, params fingerprint)
    nonces: HashMap<String, (Instant, String)>,
    failures: u32,
    locked_until: Option<Instant>,
}

/// OAuth authorization server, token issuer, and login gate.
#[derive(Clone)]
pub struct AuthService {
    store: Arc<AuthStore>,
    issuer: Arc<TokenIssuer>,
    totp: Arc<TotpAuth>,
    password_hash: Arc<String>,
    config: Arc<OAuthConfig>,
    login: Arc<Mutex<LoginState>>,
}

impl AuthService {
    /// Build the service from loaded secrets and configuration.
    pub fn new(
        store: Arc<AuthStore>,
        secrets: &Secrets,
        config: OAuthConfig,
    ) -> Result<Self, AuthError> {
        let audiences = vec![config.issuer.clone(), config.resource.clone()];
        let issuer = TokenIssuer::new(
            &secrets.signing_key,
            config.issuer.clone(),
            audiences,
            config.access_token_ttl_s,
        )?;
        let totp = TotpAuth::new(&secrets.totp_secret, &config.owner, "Belay")?;
        Ok(Self {
            store,
            issuer: Arc::new(issuer),
            totp: Arc::new(totp),
            password_hash: Arc::new(secrets.password_hash.clone()),
            config: Arc::new(config),
            login: Arc::new(Mutex::new(LoginState::default())),
        })
    }

    /// The OAuth issuer origin.
    pub fn issuer(&self) -> &str {
        &self.config.issuer
    }

    /// The canonical MCP resource URL.
    pub fn resource(&self) -> &str {
        &self.config.resource
    }

    /// Space-delimited scopes advertised in challenges.
    pub fn challenge_scope(&self) -> String {
        self.config
            .allowed_scopes
            .iter()
            .map(|scope| scope.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// OTP provisioning URL. Only printed by `belayctl init`/`doctor`.
    pub fn totp_url(&self) -> Result<String, AuthError> {
        self.totp.to_url()
    }

    /// Verify a bearer token into an [`AuthContext`].
    pub fn verify_access_token(&self, token: &str) -> Result<AuthContext, AuthError> {
        let validated = self.issuer.verify(token)?;
        Ok(AuthContext {
            subject: validated.subject,
            scopes: validated.scopes,
            audience: validated.audience,
            expires_at: validated.expires_at,
            jti: validated.jti,
        })
    }

    /// Issue a local test token. Never exposed over HTTP.
    ///
    /// Requested scopes must still be in `allowed_scopes`; a local token cannot
    /// silently escalate beyond what the server would issue.
    pub fn issue_local_token(
        &self,
        scopes: &ScopeSet,
        audience: &str,
        ttl_s: u64,
    ) -> Result<String, AuthError> {
        if let Some(disallowed) = scopes
            .iter()
            .find(|scope| !self.config.allowed_scopes.contains(scope))
        {
            return Err(AuthError::InvalidScope(disallowed.as_str().to_owned()));
        }
        self.issuer
            .issue_with_ttl(
                &self.config.owner,
                scopes,
                audience,
                crate::now_unix(),
                ttl_s,
            )
            .map(|issued| issued.token)
    }

    fn load_client(&self, client_id: &str) -> Result<Option<Client>, AuthError> {
        self.store.client(client_id)
    }

    fn new_nonce(&self, fingerprint: &str) -> Result<String, AuthError> {
        let nonce = random_token(16)?;
        let mut state = self
            .login
            .lock()
            .map_err(|_| AuthError::Internal("login state poisoned".to_owned()))?;
        state
            .nonces
            .retain(|_, (created, _)| created.elapsed() < LOGIN_NONCE_TTL);
        state
            .nonces
            .insert(nonce.clone(), (Instant::now(), fingerprint.to_owned()));
        Ok(nonce)
    }

    fn consume_nonce(&self, nonce: &str, fingerprint: &str) -> bool {
        match self.login.lock() {
            Ok(mut state) => state
                .nonces
                .remove(nonce)
                .is_some_and(|(_, expected)| expected == fingerprint),
            Err(_) => false,
        }
    }

    fn locked_for(&self) -> Option<Duration> {
        let state = self.login.lock().ok()?;
        state
            .locked_until
            .and_then(|until| until.checked_duration_since(Instant::now()))
    }

    fn record_failure(&self) {
        if let Ok(mut state) = self.login.lock() {
            state.failures = state.failures.saturating_add(1);
            if state.failures >= LOGIN_FAIL_LIMIT {
                state.failures = 0;
                state.locked_until = Some(Instant::now() + LOGIN_LOCK);
            }
        }
    }

    fn clear_failures(&self) {
        if let Ok(mut state) = self.login.lock() {
            state.failures = 0;
            state.locked_until = None;
        }
    }

    fn validate_authorize(
        &self,
        params: &AuthorizeParams,
    ) -> Result<AuthorizedParams, OAuthFailure> {
        if params.response_type != "code" {
            return Err(OAuthFailure::new(
                "unsupported_response_type",
                "only response_type=code is supported",
            ));
        }
        if params.code_challenge.len() < 43 || params.code_challenge.len() > 128 {
            return Err(OAuthFailure::new(
                "invalid_request",
                "invalid PKCE challenge",
            ));
        }
        if params.code_challenge_method.as_deref() != Some("S256") {
            return Err(OAuthFailure::new(
                "invalid_request",
                "code_challenge_method must be S256",
            ));
        }

        let requested = match params.scope.as_deref() {
            Some(scope) if !scope.trim().is_empty() => ScopeSet::parse(scope).map_err(|_| {
                OAuthFailure::new("invalid_scope", "requested scope is not a Belay scope")
            })?,
            _ => ScopeSet::new(self.config.allowed_scopes.iter().copied()),
        };
        if requested.is_empty() || !scope_is_allowed(&requested, &self.config.allowed_scopes) {
            return Err(OAuthFailure::new(
                "invalid_scope",
                "requested scope is not issued by this server",
            ));
        }

        let audience = match params.resource.as_deref() {
            Some(resource)
                if resource == self.config.issuer || resource == self.config.resource =>
            {
                resource.to_owned()
            }
            Some(_) => {
                return Err(OAuthFailure::new(
                    "invalid_target",
                    "resource does not match this server",
                ))
            }
            None => self.config.resource.clone(),
        };

        Ok(AuthorizedParams {
            client_id: params.client_id.clone(),
            redirect_uri: params.redirect_uri.clone(),
            code_challenge: params.code_challenge.clone(),
            scopes: requested,
            audience,
            state: params.state.clone(),
        })
    }
}

/// Persistent login form state.
#[derive(Debug, Clone, Deserialize)]
struct AuthorizeParams {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    resource: Option<String>,
}

/// Validated authorization request.
#[derive(Debug, Clone)]
struct AuthorizedParams {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scopes: ScopeSet,
    audience: String,
    state: Option<String>,
}

impl AuthorizedParams {
    /// Bind the login nonce to the exact authorization request, so a nonce
    /// obtained for one client cannot be replayed with another client's params.
    fn fingerprint(&self) -> String {
        sha256_hex(&format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            self.client_id,
            self.redirect_uri,
            self.code_challenge,
            self.scopes,
            self.audience,
            self.state.as_deref().unwrap_or("")
        ))
    }
}

#[derive(Debug, Clone)]
struct OAuthFailure {
    error: &'static str,
    description: String,
}

impl OAuthFailure {
    fn new(error: &'static str, description: impl Into<String>) -> Self {
        Self {
            error,
            description: description.into(),
        }
    }
}

/// Login form POST body.
#[derive(Debug, Deserialize)]
struct LoginForm {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
    password: String,
    totp: String,
}

/// Token endpoint request.
#[derive(Debug, Deserialize)]
struct TokenForm {
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
}

/// Dynamic client registration body (RFC 7591 subset).
#[derive(Debug, Deserialize)]
struct RegistrationRequest {
    redirect_uris: Vec<String>,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
}

/// Token endpoint success body.
#[derive(Debug, Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    refresh_token: String,
    scope: String,
}

/// Build the OAuth and discovery router.
pub fn router(service: AuthService) -> Router {
    let resource_well_known = format!(
        "/.well-known/oauth-protected-resource{}",
        service.config.resource_path
    );
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(&resource_well_known, get(protected_resource_metadata))
        .route(
            "/.well-known/oauth-authorization-server",
            get(auth_server_metadata),
        )
        .route("/oauth/register", post(register))
        .route("/oauth/authorize", get(authorize_get).post(authorize_post))
        .route("/oauth/token", post(token))
        .with_state(service)
}

async fn protected_resource_metadata(
    State(service): State<AuthService>,
) -> Json<serde_json::Value> {
    let scopes: Vec<&str> = service
        .config
        .allowed_scopes
        .iter()
        .map(|scope| scope.as_str())
        .collect();
    Json(serde_json::json!({
        "resource": service.config.resource,
        "resource_name": "Belay",
        "authorization_servers": [service.config.issuer],
        "scopes_supported": scopes,
        "bearer_methods_supported": ["header"],
    }))
}

async fn auth_server_metadata(State(service): State<AuthService>) -> Json<serde_json::Value> {
    let issuer = &service.config.issuer;
    let scopes: Vec<&str> = service
        .config
        .allowed_scopes
        .iter()
        .map(|scope| scope.as_str())
        .collect();
    Json(serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "scopes_supported": scopes,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn register(
    State(service): State<AuthService>,
    Json(request): Json<RegistrationRequest>,
) -> Response {
    if request.redirect_uris.is_empty() || request.redirect_uris.len() > 10 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "one to ten redirect URIs are required",
        );
    }
    for uri in &request.redirect_uris {
        if !valid_redirect_uri(uri) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect URIs must be absolute HTTPS URLs (HTTP is allowed only for loopback)",
            );
        }
    }
    if request
        .token_endpoint_auth_method
        .as_deref()
        .is_some_and(|method| method != "none")
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "only public clients with token_endpoint_auth_method=none are supported",
        );
    }
    let allowed_grants = ["authorization_code", "refresh_token"];
    if let Some(grants) = &request.grant_types {
        if grants.is_empty()
            || grants
                .iter()
                .any(|grant| !allowed_grants.contains(&grant.as_str()))
        {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "unsupported grant type",
            );
        }
    }
    if let Some(types) = &request.response_types {
        if types.is_empty() || types.iter().any(|kind| kind != "code") {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "only response_type=code is supported",
            );
        }
    }
    let name = request
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("MCP client")
        .chars()
        .take(100)
        .collect::<String>();
    let client_id = match random_token(16) {
        Ok(random) => format!("belay_{random}"),
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "random source failed",
            )
        }
    };
    let client = Client {
        id: client_id.clone(),
        name,
        redirect_uris: request.redirect_uris.clone(),
        created_at: crate::now_unix(),
    };
    if service.store.insert_client(&client).is_err() {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "cannot store client",
        );
    }
    let body = serde_json::json!({
        "client_id": client.id,
        "client_id_issued_at": client.created_at,
        "client_name": client.name,
        "redirect_uris": client.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    no_store(&mut response);
    response
}

async fn authorize_get(
    State(service): State<AuthService>,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    let client = match service.load_client(&params.client_id) {
        Ok(Some(client)) => client,
        Ok(None) => {
            return error_page(
                StatusCode::BAD_REQUEST,
                "Unknown client. Register a connector first.",
            )
        }
        Err(_) => return error_page(StatusCode::INTERNAL_SERVER_ERROR, "Store unavailable."),
    };
    if !client
        .redirect_uris
        .iter()
        .any(|uri| uri == &params.redirect_uri)
    {
        return error_page(
            StatusCode::BAD_REQUEST,
            "redirect_uri is not registered for this client.",
        );
    }
    let authorized = match service.validate_authorize(&params) {
        Ok(authorized) => authorized,
        Err(failure) => return redirect_error(&params, &failure, service.issuer()),
    };
    let nonce = match service.new_nonce(&authorized.fingerprint()) {
        Ok(nonce) => nonce,
        Err(_) => return error_page(StatusCode::INTERNAL_SERVER_ERROR, "Cannot start a login."),
    };
    let html = login_page(&service, &authorized, None);
    let mut response = Html(html).into_response();
    let cookie = format!(
        "{LOGIN_COOKIE}={nonce}; Path=/oauth/authorize; HttpOnly; SameSite=Lax{}",
        if service.config.secure_cookie {
            "; Secure"
        } else {
            ""
        }
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

async fn authorize_post(
    State(service): State<AuthService>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let params = AuthorizeParams {
        response_type: form.response_type.clone(),
        client_id: form.client_id.clone(),
        redirect_uri: form.redirect_uri.clone(),
        code_challenge: form.code_challenge.clone(),
        code_challenge_method: form.code_challenge_method.clone(),
        state: form.state.clone(),
        scope: form.scope.clone(),
        resource: form.resource.clone(),
    };

    if let Some(wait) = service.locked_for() {
        return error_page(
            StatusCode::TOO_MANY_REQUESTS,
            &format!(
                "Too many failed logins. Retry in {} seconds.",
                wait.as_secs().max(1)
            ),
        );
    }

    let client = match service.load_client(&params.client_id) {
        Ok(Some(client)) => client,
        _ => return error_page(StatusCode::BAD_REQUEST, "Unknown client."),
    };
    if !client
        .redirect_uris
        .iter()
        .any(|uri| uri == &params.redirect_uri)
    {
        return error_page(StatusCode::BAD_REQUEST, "redirect_uri is not registered.");
    }
    let authorized = match service.validate_authorize(&params) {
        Ok(authorized) => authorized,
        Err(failure) => return redirect_error(&params, &failure, service.issuer()),
    };

    let nonce = cookie_value(&headers, LOGIN_COOKIE).unwrap_or_default();
    if nonce.is_empty() || !service.consume_nonce(&nonce, &authorized.fingerprint()) {
        return login_retry(
            &service,
            &authorized,
            "Login session expired. Try again.",
            StatusCode::BAD_REQUEST,
        );
    }

    let password_hash = Arc::clone(&service.password_hash);
    let password = form.password.clone();
    let password_ok = tokio::task::spawn_blocking(move || {
        crate::password::verify_password(password_hash.as_str(), &password)
    })
    .await
    .unwrap_or(false);
    if !password_ok {
        service.record_failure();
        return login_retry(
            &service,
            &authorized,
            "Wrong password or code.",
            StatusCode::UNAUTHORIZED,
        );
    }
    let now = crate::now_unix();
    let last_step = service
        .store
        .get_meta("totp_last_step")
        .ok()
        .flatten()
        .and_then(|value| value.parse::<u64>().ok());
    let step = match service.totp.verify(&form.totp, now, last_step) {
        Ok(step) => step,
        Err(_) => {
            service.record_failure();
            return login_retry(
                &service,
                &authorized,
                "Wrong password or code.",
                StatusCode::UNAUTHORIZED,
            );
        }
    };
    if !service.store.claim_totp_step(step).unwrap_or(false) {
        service.record_failure();
        return login_retry(
            &service,
            &authorized,
            "Code already used. Wait for the next one.",
            StatusCode::UNAUTHORIZED,
        );
    }
    service.clear_failures();

    let code = match random_token(32) {
        Ok(code) => code,
        Err(_) => return error_page(StatusCode::INTERNAL_SERVER_ERROR, "Random source failed."),
    };
    let record = CodeRecord {
        client_id: authorized.client_id.clone(),
        redirect_uri: authorized.redirect_uri.clone(),
        code_challenge: authorized.code_challenge.clone(),
        scope: authorized.scopes.to_string(),
        audience: authorized.audience.clone(),
        expires_at: now + CODE_TTL_S,
    };
    if service
        .store
        .insert_code(&sha256_hex(&code), &record)
        .is_err()
    {
        return error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Cannot store the authorization code.",
        );
    }
    match success_redirect(
        &authorized.redirect_uri,
        &code,
        authorized.state.as_deref(),
        service.issuer(),
    ) {
        Ok(response) => response,
        Err(_) => error_page(StatusCode::INTERNAL_SERVER_ERROR, "Invalid redirect URI."),
    }
}

async fn token(
    State(service): State<AuthService>,
    form: Result<Form<TokenForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "malformed token request",
        );
    };
    let Some(client_id) = form.client_id.clone() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id is required",
        );
    };
    match service.load_client(&client_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client")
        }
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "store unavailable",
            )
        }
    }

    match form.grant_type.as_str() {
        "authorization_code" => authorization_code_grant(&service, &client_id, form),
        "refresh_token" => refresh_grant(&service, &client_id, form),
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported grants: authorization_code, refresh_token",
        ),
    }
}

fn authorization_code_grant(service: &AuthService, client_id: &str, form: TokenForm) -> Response {
    let (Some(code), Some(redirect_uri), Some(verifier)) =
        (form.code, form.redirect_uri, form.code_verifier)
    else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code, redirect_uri, and code_verifier are required",
        );
    };
    let record = match service.store.take_code(&sha256_hex(&code)) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "code is unknown or used",
            )
        }
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "store unavailable",
            )
        }
    };
    let now = crate::now_unix();
    if record.expires_at < now
        || record.client_id != client_id
        || record.redirect_uri != redirect_uri
        || !pkce::verify_s256(&verifier, &record.code_challenge)
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "code is invalid or expired",
        );
    }
    let Ok(scopes) = ScopeSet::parse(&record.scope) else {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "stored scope is corrupt",
        );
    };
    let issued = match service
        .issuer
        .issue(&service.config.owner, &scopes, &record.audience, now)
    {
        Ok(issued) => issued,
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "cannot issue token",
            )
        }
    };
    let refresh = match random_token(32) {
        Ok(token) => token,
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "random source failed",
            )
        }
    };
    let refresh_record = RefreshRecord {
        client_id: client_id.to_owned(),
        scope: record.scope.clone(),
        audience: record.audience.clone(),
        expires_at: now + service.config.refresh_token_ttl_s,
    };
    if service
        .store
        .insert_refresh(&sha256_hex(&refresh), &refresh_record)
        .is_err()
    {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "cannot store refresh token",
        );
    }
    let _ = service.store.cleanup(now);
    token_json(TokenResponse {
        access_token: issued.token,
        token_type: "Bearer",
        expires_in: issued.expires_in,
        refresh_token: refresh,
        scope: record.scope,
    })
}

fn refresh_grant(service: &AuthService, client_id: &str, form: TokenForm) -> Response {
    let Some(refresh) = form.refresh_token else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "refresh_token is required",
        );
    };
    let record = match service.store.take_refresh(&sha256_hex(&refresh)) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "refresh token is unknown or used",
            )
        }
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "store unavailable",
            )
        }
    };
    let now = crate::now_unix();
    if record.expires_at < now || record.client_id != client_id {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "refresh token is expired",
        );
    }
    let Ok(scopes) = ScopeSet::parse(&record.scope) else {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "stored scope is corrupt",
        );
    };
    let issued = match service
        .issuer
        .issue(&service.config.owner, &scopes, &record.audience, now)
    {
        Ok(issued) => issued,
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "cannot issue token",
            )
        }
    };
    let rotated = match random_token(32) {
        Ok(token) => token,
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "random source failed",
            )
        }
    };
    let next = RefreshRecord {
        client_id: client_id.to_owned(),
        scope: record.scope.clone(),
        audience: record.audience.clone(),
        expires_at: now + service.config.refresh_token_ttl_s,
    };
    if service
        .store
        .insert_refresh(&sha256_hex(&rotated), &next)
        .is_err()
    {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "cannot store refresh token",
        );
    }
    token_json(TokenResponse {
        access_token: issued.token,
        token_type: "Bearer",
        expires_in: issued.expires_in,
        refresh_token: rotated,
        scope: record.scope,
    })
}

fn token_json(body: TokenResponse) -> Response {
    let mut response = Json(body).into_response();
    no_store(&mut response);
    response
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut response = (
        status,
        Json(serde_json::json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response();
    no_store(&mut response);
    response
}

fn no_store(response: &mut Response) {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

fn redirect_error(params: &AuthorizeParams, failure: &OAuthFailure, issuer: &str) -> Response {
    let mut url = match Url::parse(&params.redirect_uri) {
        Ok(url) => url,
        Err(_) => return error_page(StatusCode::BAD_REQUEST, "Invalid redirect URI."),
    };
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("error", failure.error);
        query.append_pair("error_description", &failure.description);
        if let Some(state) = &params.state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", issuer);
    }
    Redirect::to(url.as_str()).into_response()
}

fn success_redirect(
    redirect_uri: &str,
    code: &str,
    state: Option<&str>,
    issuer: &str,
) -> Result<Response, AuthError> {
    let mut url = Url::parse(redirect_uri)
        .map_err(|_| AuthError::InvalidRequest("invalid redirect URI".to_owned()))?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("code", code);
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", issuer);
    }
    Ok(Redirect::to(url.as_str()).into_response())
}

fn login_retry(
    service: &AuthService,
    authorized: &AuthorizedParams,
    message: &str,
    status: StatusCode,
) -> Response {
    let nonce = match service.new_nonce(&authorized.fingerprint()) {
        Ok(nonce) => nonce,
        Err(_) => return error_page(StatusCode::INTERNAL_SERVER_ERROR, "Cannot start a login."),
    };
    let html = login_page(service, authorized, Some(message));
    let mut response = (status, Html(html)).into_response();
    let cookie = format!(
        "{LOGIN_COOKIE}={nonce}; Path=/oauth/authorize; HttpOnly; SameSite=Lax{}",
        if service.config.secure_cookie {
            "; Secure"
        } else {
            ""
        }
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

fn login_page(service: &AuthService, params: &AuthorizedParams, error: Option<&str>) -> String {
    let error_html = error
        .map(|message| format!("<p class=\"error\">{}</p>", escape_html(message)))
        .unwrap_or_default();
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Belay login</title>
<style>
:root {{ color-scheme: dark; }}
body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; background: #10141a; color: #e6e9ef; font: 16px/1.5 system-ui, sans-serif; }}
main {{ width: min(92vw, 360px); padding: 28px; background: #171d26; border: 1px solid #28303d; border-radius: 14px; }}
h1 {{ font-size: 20px; margin: 0 0 4px; }}
p {{ margin: 0 0 18px; color: #9aa4b2; }}
label {{ display: block; font-size: 13px; margin: 14px 0 6px; color: #b7c0cd; }}
input {{ width: 100%; box-sizing: border-box; padding: 11px 12px; border-radius: 8px; border: 1px solid #2f3948; background: #0d1117; color: inherit; font: inherit; }}
input:focus {{ outline: 2px solid #3d7eff; outline-offset: 1px; }}
button {{ margin-top: 20px; width: 100%; padding: 12px; border: 0; border-radius: 8px; background: #3d7eff; color: white; font: inherit; font-weight: 600; cursor: pointer; }}
.error {{ color: #ff7b72; margin-bottom: 14px; }}
.hint {{ font-size: 12px; color: #7d8796; margin-top: 16px; }}
</style>
</head>
<body>
<main>
<h1>Belay</h1>
<p>Owner login for {issuer}.</p>
{error_html}
<form method="post" action="/oauth/authorize" autocomplete="off">
<input type="hidden" name="response_type" value="code">
<input type="hidden" name="client_id" value="{client_id}">
<input type="hidden" name="redirect_uri" value="{redirect_uri}">
<input type="hidden" name="code_challenge" value="{code_challenge}">
<input type="hidden" name="code_challenge_method" value="S256">
<input type="hidden" name="scope" value="{scope}">
<input type="hidden" name="resource" value="{audience}">
{state_input}
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<label for="totp">Authenticator code</label>
<input id="totp" name="totp" type="text" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="one-time-code" required>
<button type="submit">Sign in</button>
<p class="hint">Password and TOTP are required. Approvals for root commands happen outside this chat.</p>
</form>
</main>
</body>
</html>"#,
        issuer = escape_html(service.issuer()),
        error_html = error_html,
        client_id = escape_html(&params.client_id),
        redirect_uri = escape_html(&params.redirect_uri),
        code_challenge = escape_html(&params.code_challenge),
        scope = escape_html(&params.scopes.to_string()),
        audience = escape_html(&params.audience),
        state_input = params
            .state
            .as_deref()
            .map(|state| format!(
                "<input type=\"hidden\" name=\"state\" value=\"{}\">",
                escape_html(state)
            ))
            .unwrap_or_default(),
    )
}

fn error_page(status: StatusCode, message: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Belay</title><body style=\"font:16px/1.5 system-ui,sans-serif;padding:2rem\"><h1>Belay</h1><p>{}</p></body></html>",
        escape_html(message)
    );
    (status, Html(html)).into_response()
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

fn valid_redirect_uri(value: &str) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if url.fragment().is_some() || url.host_str().is_none() {
        return false;
    }
    if url.scheme() == "https" {
        return true;
    }
    if url.scheme() != "http" {
        return false;
    }
    let host = url.host_str().unwrap_or_default();
    host == "localhost" || host == "127.0.0.1" || host == "::1"
}

fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn random_token(bytes: usize) -> Result<String, AuthError> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer)
        .map_err(|err| AuthError::Internal(format!("random source failed: {err}")))?;
    Ok(URL_SAFE_NO_PAD.encode(buffer))
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uri_policy() {
        assert!(valid_redirect_uri(
            "https://claude.ai/api/mcp/auth_callback"
        ));
        assert!(valid_redirect_uri("http://127.0.0.1:33418/callback"));
        assert!(!valid_redirect_uri("http://example.com/callback"));
        assert!(!valid_redirect_uri("https://example.com/cb#fragment"));
        assert!(!valid_redirect_uri("javascript:alert(1)"));
    }

    #[test]
    fn html_escaping_covers_attributes() {
        assert_eq!(
            escape_html(r#"<script>"x"&'y'"#),
            "&lt;script&gt;&quot;x&quot;&amp;&#39;y&#39;"
        );
    }

    #[test]
    fn cookie_parsing_picks_named_value() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; belay_login=abc123; b=2"),
        );
        assert_eq!(
            cookie_value(&headers, LOGIN_COOKIE),
            Some("abc123".to_owned())
        );
        assert_eq!(cookie_value(&headers, "missing"), None);
    }

    #[test]
    fn login_fingerprint_binds_client_and_params() {
        let base = AuthorizedParams {
            client_id: "belay_a".to_owned(),
            redirect_uri: "https://claude.ai/cb".to_owned(),
            code_challenge: "challenge".to_owned(),
            scopes: ScopeSet::new([Scope::Read]),
            audience: "https://belay.example.com/mcp".to_owned(),
            state: Some("s".to_owned()),
        };
        let mut other = base.clone();
        assert_eq!(base.fingerprint(), other.fingerprint());
        other.client_id = "belay_b".to_owned();
        assert_ne!(base.fingerprint(), other.fingerprint());
        let mut other = base.clone();
        other.audience = "https://belay.example.com".to_owned();
        assert_ne!(base.fingerprint(), other.fingerprint());
    }
}
