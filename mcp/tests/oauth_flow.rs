//! End-to-end M0 flow: discovery, DCR, login with password + TOTP, PKCE token
//! exchange, refresh rotation, and an authenticated MCP `ping`.

use std::net::SocketAddr;
use std::path::Path;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Client, StatusCode};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use belay_auth::secrets;
use belay_auth::totp::TotpAuth;
use belay_core::config::{AuthConfig, PathsConfig, ServerConfig};
use belay_core::Config;
use belay_mcp::{app, build_state, AppState};
use belay_proto::{Scope, ScopeSet};

const PASSWORD: &str = "correct horse battery staple";
const REDIRECT_URI: &str = "https://claude.ai/api/mcp/auth_callback";

struct Harness {
    base: String,
    http: Client,
    totp: TotpAuth,
    state: AppState,
    root: std::path::PathBuf,
    _dir: TempDir,
    server: tokio::task::JoinHandle<()>,
    daemon: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
        self.daemon.abort();
    }
}

impl Harness {
    async fn start() -> Self {
        let dir = TempDir::new_in("/var/tmp").expect("temp dir");
        let root = dir.path().to_owned();
        let secrets_dir = dir.path().join("secrets");
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let generated = secrets::generate(PASSWORD).unwrap();
        write_secret(
            &secrets_dir,
            secrets::PASSWORD_FILE,
            &generated.password_hash,
        );
        write_secret(
            &secrets_dir,
            secrets::SIGNING_KEY_FILE,
            &generated.signing_key_hex,
        );
        write_secret(&secrets_dir, secrets::TOTP_FILE, &generated.totp_secret_hex);

        // Bind first so the public URL matches the real port.
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let address: SocketAddr = std_listener.local_addr().unwrap();
        let base = format!("http://{address}");

        let daemon = belay_core::config::DaemonConfig {
            socket: state_dir.join("belayd.sock"),
            root_socket: state_dir.join("root.sock"),
            ..belay_core::config::DaemonConfig::default()
        };
        let agents_dir = dir.path().join("agents");
        std::fs::create_dir_all(&agents_dir).unwrap();
        std::fs::write(
            agents_dir.join("shell.toml"),
            format!(
                "name = \"shell\"\ncommand = [\"sh\", \"-c\", \"cat\"]\ncwd_default = \"{}\"\nbackend = \"pty\"\nidle_ms = 500\n",
                dir.path().display()
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("policy.toml"),
            format!(
                "[paths]\nallowed_roots = [\"{}\"]\n[commands]\napproval_required = [\"rm -rf *\"]\ndeny = [\"shutdown*\"]\n",
                dir.path().display()
            ),
        )
        .unwrap();

        let config = Config {
            server: ServerConfig {
                bind: address.to_string(),
                public_url: base.clone(),
                resource_path: "/mcp".to_owned(),
            },
            paths: PathsConfig {
                state_dir,
                secrets_dir,
                agents_dir,
                projects_toml: dir.path().join("projects.toml"),
                policy_toml: dir.path().join("policy.toml"),
            },
            auth: AuthConfig {
                owner: "owner".to_owned(),
                access_token_ttl_s: 900,
                refresh_token_ttl_s: 86_400,
                allowed_scopes: vec![Scope::Read, Scope::Operate, Scope::Admin, Scope::Root],
            },
            daemon: daemon.clone(),
            notify: belay_core::config::NotifyConfig::default(),
        };
        config.validate().unwrap();
        let daemon_config = config.clone();
        let daemon_handle = tokio::spawn(async move {
            if let Err(error) = belayd::run(daemon_config).await {
                eprintln!("belayd test instance failed: {error:#}");
            }
        });
        let socket = daemon.socket.clone();
        for _ in 0..1200 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(socket.exists(), "daemon did not bind its socket");
        let state = build_state(config).unwrap();
        let router = app(state.clone());

        let server = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            axum::serve(listener, router).await.unwrap();
        });

        let secret = hex::decode(&generated.totp_secret_hex).unwrap();
        let totp = TotpAuth::new(&secret, "owner", "Belay").unwrap();
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .cookie_store(true)
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .unwrap();

        Self {
            base,
            http,
            totp,
            state,
            _dir: dir,
            root,
            server,
            daemon: daemon_handle,
        }
    }

    async fn tool(
        &self,
        token: &str,
        session: Option<&str>,
        protocol: &str,
        name: &str,
        args: serde_json::Value,
    ) -> serde_json::Value {
        let (status, _, body) = self
            .rpc(
                token,
                session,
                Some(protocol),
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": args}
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{name} transport failed: {body}");
        let response = parse_mcp_body(&body);
        tool_output(&response["result"])
    }

    async fn register(&self) -> String {
        let response = self
            .http
            .post(format!("{}/oauth/register", self.base))
            .json(&serde_json::json!({
                "client_name": "Claude",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body: serde_json::Value = response.json().await.unwrap();
        body["client_id"].as_str().unwrap().to_owned()
    }

    async fn authorize(&self, client_id: &str, verifier: &str) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let response = self
            .http
            .get(format!("{}/oauth/authorize", self.base))
            .query(&[
                ("response_type", "code"),
                ("client_id", client_id),
                ("redirect_uri", REDIRECT_URI),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
                ("scope", "belay.read belay.operate"),
                ("state", "state-123"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let html = response.text().await.unwrap();
        assert!(html.contains("Belay"));

        let code = self.totp.generate_at(belay_auth::now_unix());
        let response = self
            .http
            .post(format!("{}/oauth/authorize", self.base))
            .form(&[
                ("response_type", "code"),
                ("client_id", client_id),
                ("redirect_uri", REDIRECT_URI),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
                ("scope", "belay.read belay.operate"),
                ("state", "state-123"),
                ("password", PASSWORD),
                ("totp", code.as_str()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let url = url::Url::parse(&location).unwrap();
        assert_eq!(
            url.query_pairs().find(|(key, _)| key == "state").unwrap().1,
            "state-123"
        );
        url.query_pairs()
            .find(|(key, _)| key == "code")
            .expect("authorization code")
            .1
            .into_owned()
    }

    async fn exchange_code(
        &self,
        client_id: &str,
        code: &str,
        verifier: &str,
    ) -> serde_json::Value {
        let response = self
            .http
            .post(format!("{}/oauth/token", self.base))
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", client_id),
                ("code", code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", verifier),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.json().await.unwrap()
    }

    async fn initialize(&self, token: &str) -> (Option<String>, serde_json::Value) {
        let (status, headers, body) = self
            .rpc(
                token,
                None,
                None,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2026-07-28",
                        "capabilities": {},
                        "clientInfo": {"name": "belay-test", "version": "0.1"}
                    }
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "initialize failed: {body}");
        let session = headers
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        (session, parse_mcp_body(&body))
    }

    async fn rpc(
        &self,
        token: &str,
        session: Option<&str>,
        protocol: Option<&str>,
        body: serde_json::Value,
    ) -> (StatusCode, reqwest::header::HeaderMap, String) {
        self.rpc_with_header(
            AUTHORIZATION,
            format!("Bearer {token}"),
            session,
            protocol,
            body,
        )
        .await
    }

    async fn rpc_with_header(
        &self,
        header_name: reqwest::header::HeaderName,
        header_value: String,
        session: Option<&str>,
        protocol: Option<&str>,
        body: serde_json::Value,
    ) -> (StatusCode, reqwest::header::HeaderMap, String) {
        let mut request = self
            .http
            .post(format!("{}/mcp", self.base))
            .header(ACCEPT, "application/json, text/event-stream")
            .header(CONTENT_TYPE, "application/json")
            .header(header_name, header_value)
            .body(body.to_string());
        if let Some(session) = session {
            request = request.header("mcp-session-id", session);
        }
        if let Some(protocol) = protocol {
            request = request.header("MCP-Protocol-Version", protocol);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let text = response.text().await.unwrap();
        (status, headers, text)
    }
}

fn write_secret(dir: &Path, name: &str, value: &str) {
    std::fs::write(dir.join(name), value).unwrap();
}

fn parse_mcp_body(body: &str) -> serde_json::Value {
    if body.trim_start().starts_with('{') || body.trim_start().starts_with('[') {
        return serde_json::from_str(body).expect("JSON-RPC body");
    }
    let data = body
        .lines()
        .rev()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .find(|line| !line.is_empty())
        .expect("SSE data frame");
    serde_json::from_str(data).expect("JSON-RPC frame")
}

fn tool_output(result: &serde_json::Value) -> serde_json::Value {
    if let Some(structured) = result.get("structuredContent") {
        return structured.clone();
    }
    result
        .get("content")
        .and_then(|content| content.get(0))
        .and_then(|block| block.get("text"))
        .and_then(|text| text.as_str())
        .map(|text| serde_json::from_str(text).expect("tool output JSON"))
        .expect("structured tool output")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m0_connector_flow() {
    let harness = Harness::start().await;

    // Discovery documents.
    let metadata: serde_json::Value = harness
        .http
        .get(format!(
            "{}/.well-known/oauth-protected-resource",
            harness.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["resource"], format!("{}/mcp", harness.base));

    let metadata: serde_json::Value = harness
        .http
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            harness.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["issuer"], harness.base);
    assert_eq!(metadata["code_challenge_methods_supported"][0], "S256");

    // Unauthenticated MCP request gets a discovery challenge.
    let (status, headers, _) = harness
        .rpc(
            "not-a-token",
            None,
            None,
            serde_json::json!({"jsonrpc": "2.0", "id": 0, "method": "ping"}),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let challenge = headers.get(WWW_AUTHENTICATE).unwrap().to_str().unwrap();
    assert!(challenge.contains("resource_metadata="));
    assert!(challenge.contains("belay.read"));

    let client_id = harness.register().await;
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let code = harness.authorize(&client_id, verifier).await;
    let tokens = harness.exchange_code(&client_id, &code, verifier).await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(tokens["token_type"], "Bearer");

    // Authorization codes are single use.
    let response = harness
        .http
        .post(format!("{}/oauth/token", harness.base))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Static API-key auth works via X-API-Key with a raw token or Bearer prefix.
    for value in [access.clone(), format!("Bearer {access}")] {
        let (status, _, body) = harness
            .rpc_with_header(
                reqwest::header::HeaderName::from_static("x-api-key"),
                value,
                None,
                None,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2026-07-28",
                        "capabilities": {},
                        "clientInfo": {"name": "belay-test", "version": "0.1"}
                    }
                }),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "x-api-key initialize failed: {body}"
        );
    }

    // MCP handshake and ping.
    let (session, init) = harness.initialize(&access).await;
    let protocol = init["result"]["protocolVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _, body) = harness
        .rpc(
            &access,
            session.as_deref(),
            Some(&protocol),
            serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await;
    assert!(
        status.is_success(),
        "initialized notification failed: {body}"
    );

    let (status, _, body) = harness
        .rpc(
            &access,
            session.as_deref(),
            Some(&protocol),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "ping", "arguments": {}}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "tools/call failed: {body}");
    let response = parse_mcp_body(&body);
    let output = tool_output(&response["result"]);
    assert_eq!(output["ok"], true, "ping output: {output}");
    assert_eq!(output["data"]["subject"], "owner");
    let scopes = output["data"]["scopes"].as_array().unwrap();
    assert!(scopes.iter().any(|scope| scope == "belay.read"));

    // A token without any scope is refused by the tool, not just the transport.
    let limited = harness
        .state
        .auth
        .issue_local_token(
            &ScopeSet::new([]),
            &harness.state.config.resource_url(),
            300,
        )
        .unwrap();
    let (status, _, body) = harness
        .rpc(
            &limited,
            session.as_deref(),
            Some(&protocol),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "ping", "arguments": {}}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "gated call failed: {body}");
    let response = parse_mcp_body(&body);
    let output = tool_output(&response["result"]);
    assert_eq!(output["ok"], false);
    assert_eq!(output["error"]["code"], "forbidden");

    // Refresh rotation: old token dies, new token works.
    let response = harness
        .http
        .post(format!("{}/oauth/token", harness.base))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id.as_str()),
            ("refresh_token", refresh.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let refreshed: serde_json::Value = response.json().await.unwrap();
    assert_ne!(refreshed["refresh_token"].as_str().unwrap(), refresh);

    let response = harness
        .http
        .post(format!("{}/oauth/token", harness.base))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id.as_str()),
            ("refresh_token", refresh.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Wrong password never mints a code. Fetch a fresh login form first: the
    // nonce from the successful login was consumed.
    let response = harness
        .http
        .get(format!("{}/oauth/authorize", harness.base))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", REDIRECT_URI),
            (
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ),
            ("code_challenge_method", "S256"),
            ("scope", "belay.read"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = harness
        .http
        .post(format!("{}/oauth/authorize", harness.base))
        .form(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", REDIRECT_URI),
            (
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ),
            ("code_challenge_method", "S256"),
            ("scope", "belay.read"),
            ("password", "wrong password"),
            ("totp", "000000"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(LOCATION).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_jobs_sessions_files_events_and_approvals() {
    let harness = Harness::start().await;
    let client_id = harness.register().await;
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let code = harness.authorize(&client_id, verifier).await;
    let tokens = harness.exchange_code(&client_id, &code, verifier).await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let (session, init) = harness.initialize(&access).await;
    let protocol = init["result"]["protocolVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let session_ref = session.as_deref();

    // Detached job through the daemon.
    let job = harness
        .tool(
            &access,
            session_ref,
            &protocol,
            "job_start",
            serde_json::json!({
                "command": "printf hello-job",
                "cwd": harness.root.display().to_string(),
                "timeout_s": 10
            }),
        )
        .await;
    assert_eq!(job["ok"], true, "job_start: {job}");
    let job_id = job["data"]["id"].as_str().unwrap().to_owned();
    let waited = harness
        .tool(
            &access,
            session_ref,
            &protocol,
            "job_wait",
            serde_json::json!({"id": job_id, "timeout_ms": 10_000}),
        )
        .await;
    assert_eq!(waited["data"]["finished"], true, "job_wait: {waited}");
    let tail = harness
        .tool(
            &access,
            session_ref,
            &protocol,
            "job_tail",
            serde_json::json!({"id": job_id, "since": 0}),
        )
        .await;
    assert!(tail["data"]["stdout"]
        .as_str()
        .unwrap()
        .contains("hello-job"));

    // PTY session through the daemon.
    let started = harness
        .tool(
            &access,
            session_ref,
            &protocol,
            "session_start",
            serde_json::json!({
                "agent_type": "shell",
                "cwd": harness.root.display().to_string()
            }),
        )
        .await;
    assert_eq!(started["ok"], true, "session_start: {started}");
    let session_id = started["data"]["id"].as_str().unwrap().to_owned();
    harness
        .tool(
            &access,
            session_ref,
            &protocol,
            "session_send",
            serde_json::json!({"id": session_id, "text": "hello-session", "enter": true}),
        )
        .await;
    let mut output = String::new();
    let mut cursor = 0u64;
    for _ in 0..40 {
        let read = harness
            .tool(
                &access,
                session_ref,
                &protocol,
                "session_read",
                serde_json::json!({
                    "id": session_id,
                    "since_cursor": cursor,
                    "wait_ms": 500,
                    "mode": "text"
                }),
            )
            .await;
        if let Some(text) = read["data"]["text"].as_str() {
            output.push_str(text);
        }
        if let Some(next) = read["data"]["cursor"].as_u64() {
            cursor = next;
        }
        if output.contains("hello-session") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        output.contains("hello-session"),
        "session output: {output:?}"
    );

    // Watch matches existing output and lands in the journal.
    let watch = harness
        .tool(
            &access,
            session_ref,
            &protocol,
            "watch_create",
            serde_json::json!({"session_id": session_id, "regex": "hello-session", "once": true}),
        )
        .await;
    assert_eq!(watch["ok"], true, "watch_create: {watch}");
    let mut watch_found = false;
    for _ in 0..30 {
        let events = harness
            .tool(
                &access,
                session_ref,
                &protocol,
                "events_since",
                serde_json::json!({"cursor": 0, "limit": 200}),
            )
            .await;
        if events["data"]["events"]
            .as_array()
            .is_some_and(|items| items.iter().any(|event| event["kind"] == "watch_matched"))
        {
            watch_found = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(watch_found, "watch event missing");

    // Files require admin and stay inside the jail.
    let admin = harness
        .state
        .auth
        .issue_local_token(
            &ScopeSet::new([Scope::Admin]),
            &harness.state.config.resource_url(),
            300,
        )
        .unwrap();
    let note = harness.root.join("note.txt");
    let written = harness
        .tool(
            &admin,
            session_ref,
            &protocol,
            "fs_write",
            serde_json::json!({"path": note.display().to_string(), "content": "file-content"}),
        )
        .await;
    assert_eq!(written["ok"], true, "fs_write: {written}");
    let read_file = harness
        .tool(
            &admin,
            session_ref,
            &protocol,
            "fs_read",
            serde_json::json!({"path": note.display().to_string()}),
        )
        .await;
    assert!(read_file["data"]["text"]
        .as_str()
        .unwrap()
        .contains("file-content"));
    let denied = harness
        .tool(
            &admin,
            session_ref,
            &protocol,
            "fs_read",
            serde_json::json!({"path": "/etc/passwd"}),
        )
        .await;
    assert_eq!(denied["ok"], false, "jail escape was allowed: {denied}");

    // Root requests create a pending approval and never execute.
    let root_token = harness
        .state
        .auth
        .issue_local_token(
            &ScopeSet::new([Scope::Root]),
            &harness.state.config.resource_url(),
            300,
        )
        .unwrap();
    let approval = harness
        .tool(
            &root_token,
            session_ref,
            &protocol,
            "root_exec",
            serde_json::json!({
                "command": "id",
                "cwd": harness.root.display().to_string(),
                "reason": "integration test"
            }),
        )
        .await;
    assert_eq!(approval["ok"], true, "root_exec: {approval}");
    assert_eq!(approval["data"]["state"], "pending");
    assert!(approval["data"]["command_hash"].as_str().unwrap().len() == 64);

    harness
        .tool(
            &access,
            session_ref,
            &protocol,
            "session_stop",
            serde_json::json!({"id": session_id}),
        )
        .await;

    // Lockdown drops scopes above read until an out-of-band reset.
    let locked = harness
        .tool(
            &admin,
            session_ref,
            &protocol,
            "lockdown",
            serde_json::json!({"enabled": true}),
        )
        .await;
    assert_eq!(locked["ok"], true, "lockdown: {locked}");
    let blocked = harness
        .tool(
            &access,
            session_ref,
            &protocol,
            "job_start",
            serde_json::json!({"command": "id"}),
        )
        .await;
    assert_eq!(blocked["ok"], false);
    assert_eq!(blocked["error"]["code"], "denied");
    let store = belay_core::store::Store::open(harness.state.config.state_db_path()).unwrap();
    store.set_meta("lockdown", "0").unwrap();
    drop(store);

    // Panic flag refuses HTTP before auth is evaluated.
    let flag = harness.state.config.paths.state_dir.join("panic.flag");
    std::fs::write(&flag, b"panic").unwrap();
    let (status, _, _) = harness
        .rpc(
            &access,
            session_ref,
            Some(&protocol),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": {"name": "ping", "arguments": {}}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    std::fs::remove_file(flag).unwrap();
}
