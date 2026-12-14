//! Belay's stateless MCP server.
//!
//! It owns no sessions or jobs (that is `belayd`'s job) and keeps no state
//! beyond the auth database, so it can restart at any time. In M0 it exposes
//! the `ping` tool plus the OAuth endpoints a Claude connector needs.

#![forbid(unsafe_code)]

pub mod daemon;
pub mod limits;
pub mod prompts;
pub mod resources;
pub mod server;
pub mod tools;

use std::sync::Arc;

use anyhow::Context;
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use tokio_util::sync::CancellationToken;
use tower_http::trace::TraceLayer;
use tracing::info;

use belay_auth::oauth::{self, AuthService, OAuthConfig};
use belay_auth::secrets::Secrets;
use belay_auth::AuthStore;
use belay_core::Config;
use belay_proto::Scope;

use crate::daemon::DaemonClient;
use crate::limits::RateLimiter;
use crate::server::BelayServer;

/// Shared state for the HTTP layer.
#[derive(Clone)]
pub struct AppState {
    /// Validated configuration.
    pub config: Arc<Config>,
    /// OAuth service (also validates bearer tokens).
    pub auth: AuthService,
    /// Daemon client.
    pub daemon: DaemonClient,
    /// Per-tool rate limiter.
    pub limiter: Arc<RateLimiter>,
}

/// Build state from configuration: load secrets, open the auth store, and
/// construct the OAuth service.
pub fn build_state(config: Config) -> anyhow::Result<AppState> {
    config.validate().context("configuration is invalid")?;
    let secrets = Secrets::load(&config.credentials_dir())
        .context("cannot load secrets; run `belayctl init` first")?;
    let store = AuthStore::open(config.auth_db_path()).context("cannot open auth store")?;
    let oauth_config = OAuthConfig {
        issuer: config.issuer().to_owned(),
        resource: config.resource_url(),
        resource_path: config.server.resource_path.clone(),
        owner: config.auth.owner.clone(),
        access_token_ttl_s: config.auth.access_token_ttl_s,
        refresh_token_ttl_s: config.auth.refresh_token_ttl_s,
        allowed_scopes: config.auth.allowed_scopes.clone(),
        secure_cookie: config.issuer().starts_with("https://"),
    };
    let auth = AuthService::new(Arc::new(store), &secrets, oauth_config)
        .context("cannot configure OAuth")?;
    let daemon_socket = config.daemon.socket.clone();
    Ok(AppState {
        config: Arc::new(config),
        auth,
        daemon: DaemonClient::new(daemon_socket),
        limiter: Arc::new(RateLimiter::new(240, 60)),
    })
}

/// Assemble the HTTP application.
pub fn app(state: AppState) -> Router {
    let issuer = state.config.issuer().to_owned();
    let resource_path = state.config.server.resource_path.clone();
    let public_host = url::Url::parse(&issuer)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned));

    let mut allowed_hosts = vec!["127.0.0.1".to_owned(), "localhost".to_owned()];
    if let Some(host) = public_host {
        allowed_hosts.push(host);
    }

    let http_config =
        rmcp::transport::streamable_http_server::StreamableHttpServerConfig::default()
            .with_allowed_hosts(allowed_hosts)
            .with_max_request_body_bytes(1024 * 1024)
            .with_json_response(true)
            .with_cancellation_token(CancellationToken::new());

    let mcp_service = rmcp::transport::streamable_http_server::StreamableHttpService::new(
        {
            let state = state.clone();
            move || Ok(BelayServer::new(state.clone()))
        },
        rmcp::transport::streamable_http_server::session::local::LocalSessionManager::default()
            .into(),
        http_config,
    );

    let protected = Router::new()
        .route_service(&resource_path, mcp_service)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer,
        ))
        .with_state(state.clone());

    Router::new()
        .route("/healthz", get(health))
        .merge(oauth::router(state.auth.clone()))
        .merge(protected)
        .layer(TraceLayer::new_for_http())
}

async fn health() -> &'static str {
    "ok"
}

/// Bearer-token gate for every MCP request.
///
/// Rejections carry RFC 6750 / RFC 9728 hints so MCP clients can discover the
/// authorization server and retry with the right scope.
pub async fn require_bearer(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    if state.config.paths.state_dir.join("panic.flag").exists() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Belay is in panic mode; all requests are refused",
        )
            .into_response();
    }
    let Some(token) = bearer_token(request.headers()) else {
        return challenge(&state, "missing bearer token");
    };
    match state.auth.verify_access_token(token) {
        Ok(context) => {
            request.extensions_mut().insert(context);
            next.run(request).await
        }
        Err(error) => {
            info!(reason = %error, "rejected access token");
            challenge(&state, "invalid or expired token")
        }
    }
}

#[cfg(test)]
mod bearer_tests {
    use super::*;

    #[test]
    fn accepts_api_key_header_with_optional_bearer_prefix() {
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_static("raw-token"));
        assert_eq!(bearer_token(&headers), Some("raw-token"));

        headers.insert("x-api-key", HeaderValue::from_static("Bearer prefixed"));
        assert_eq!(bearer_token(&headers), Some("prefixed"));

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer auth"),
        );
        assert_eq!(bearer_token(&headers), Some("auth"));
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|token| !token.is_empty());
    if authorization.is_some() {
        return authorization;
    }

    headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .map(|value| value.strip_prefix("Bearer ").unwrap_or(value).trim())
        .filter(|token| !token.is_empty())
}

fn challenge(state: &AppState, reason: &str) -> Response {
    let metadata_url = format!(
        "{}/.well-known/oauth-protected-resource{}",
        state.config.issuer(),
        state.config.server.resource_path
    );
    let header_value = format!(
        "Bearer resource_metadata=\"{metadata_url}\", scope=\"{}\"",
        state.auth.challenge_scope()
    );
    let mut response = (StatusCode::UNAUTHORIZED, reason.to_owned()).into_response();
    if let Ok(value) = HeaderValue::from_str(&header_value) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    } else {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

/// Serve until SIGINT/SIGTERM.
pub async fn serve(config: Config) -> anyhow::Result<()> {
    let state = build_state(config)?;
    let bind = state.config.server.bind.clone();
    let router = app(state);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .with_context(|| format!("cannot bind {bind}"))?;
    info!(address = %listener.local_addr()?, "belay-mcp listening");
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("HTTP server failed")?;
    Ok(())
}

/// Scope required by the `ping` tool.
pub const PING_SCOPE: Scope = Scope::Read;
