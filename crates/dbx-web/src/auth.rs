// Modified by Tiath for DBX Team Edition
use std::sync::Arc;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use dbx_core::team::{
    anonymous_principal, with_principal, AuditCategory, AuditDecision, AuditStatus, AuthFailure, Principal, TeamRole,
};
use serde::{Deserialize, Serialize};

use crate::captcha::CAPTCHA_TTL;
use crate::state::WebState;
use crate::team::route_gate::{classify_api_route, classify_route_data_policy};
use crate::team::{extract_client_ip, extract_client_ip_from_request, extract_user_agent};

#[derive(Deserialize)]
pub struct LoginRequest {
    #[serde(default)]
    pub username: Option<String>,
    pub password: String,
    /// Challenge id returned by `GET /auth/captcha`. Optional at the type level
    /// so `auth::setup` can reuse this body; `auth::login` rejects a missing or
    /// stale pair with `captcha_invalid`.
    #[serde(default)]
    pub captcha_id: Option<String>,
    #[serde(default)]
    pub captcha_code: Option<String>,
}

#[derive(Serialize)]
pub struct CaptchaResponse {
    pub id: String,
    /// `data:image/png;base64,...` so the client needs no second request and
    /// the challenge cannot be cached by an intermediary.
    pub image: String,
    pub expires_in: u64,
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub old_password: String,
    pub new_password: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthUserSummary {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: TeamRole,
    pub must_change_password: bool,
}

#[derive(Serialize)]
pub struct AuthCheckResponse {
    pub authenticated: bool,
    pub required: bool,
    pub setup_required: bool,
    #[serde(default)]
    pub team_mode: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<AuthUserSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_watermark: Option<dbx_core::team::TeamWatermarkSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login_branding: Option<LoginBranding>,
}

#[derive(Serialize)]
struct LoginBranding {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo: Option<String>,
}

fn login_branding() -> Option<LoginBranding> {
    let name = std::env::var("DBX_WEB_LOGIN_NAME").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    // Only expose a static asset filename. Never send a filesystem path or a remote URL to the login page.
    let logo = std::env::var("DBX_WEB_LOGIN_LOGO").ok().map(|s| s.trim().to_owned()).filter(|file| {
        let Some((stem, extension)) = file.rsplit_once('.') else { return false };
        !stem.is_empty()
            && stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && matches!(extension.to_ascii_lowercase().as_str(), "png" | "jpg" | "jpeg" | "webp")
    });
    (name.is_some() || logo.is_some()).then_some(LoginBranding { name, logo })
}

const MAX_ATTEMPTS: u32 = 5;
const LOCKOUT_SECS: u64 = 60;

fn session_cookie_path(state: &WebState) -> &str {
    state.public_base_path.as_str()
}

/// `Secure` is opt-in: LAN/HTTP deployments would otherwise never receive the
/// session cookie back. Reverse-proxy TLS deployments set DBX_WEB_COOKIE_SECURE=1.
fn cookie_secure_enabled() -> bool {
    static SECURE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SECURE.get_or_init(|| matches!(std::env::var("DBX_WEB_COOKIE_SECURE").ok().as_deref(), Some("1") | Some("true")))
}

pub(crate) fn session_cookie(state: &WebState, token: &str) -> String {
    let secure = if cookie_secure_enabled() { "; Secure" } else { "" };
    format!("dbx_session={token}; Path={}; HttpOnly; SameSite=Lax{secure}", session_cookie_path(state))
}

fn api_path_suffix<'a>(path: &'a str, public_base_path: &str) -> Option<&'a str> {
    if let Some(suffix) = path.strip_prefix("/api/") {
        return Some(suffix);
    }
    let base = public_base_path.trim_end_matches('/');
    if base.is_empty() || base == "/" {
        return None;
    }
    path.strip_prefix(base)?.strip_prefix("/api/")
}

pub(crate) fn middleware_api_path_suffix<'a>(path: &'a str, public_base_path: &str) -> Option<&'a str> {
    if let Some(suffix) = api_path_suffix(path, public_base_path) {
        return Some(suffix);
    }

    let base = public_base_path.trim_end_matches('/');
    if !base.is_empty() && base != "/" && path.strip_prefix(base).is_some() {
        return None;
    }

    path.strip_prefix('/').filter(|suffix| !suffix.is_empty())
}

/// Issue a login challenge. Unauthenticated by design (it is the pre-login
/// handshake), but bounded: `CaptchaStore` caps pending entries and expires
/// them, so this endpoint cannot be turned into a memory sink.
pub async fn captcha(State(state): State<Arc<WebState>>) -> Response {
    let failed_attempts = if let Some(cluster) = state.team_cluster() {
        cluster.get_login_fail_count("global_login").await
    } else {
        state.login_rate_limit.lock().await.fail_count
    };
    let mode = *state.captcha_mode.read().await;
    if !mode.requires_challenge(failed_attempts) {
        return StatusCode::NO_CONTENT.into_response();
    }
    let (id, code, png) = state.captchas.issue_with_code();
    if let Some(cluster) = state.team_cluster() {
        if let Err(err) = cluster.store_captcha(&id, &code, CAPTCHA_TTL).await {
            log::warn!("[team-cluster] Failed to persist cluster login captcha: {err}");
        }
    }
    let image = format!("data:image/png;base64,{}", BASE64.encode(&png));
    (
        StatusCode::OK,
        [("cache-control", "no-store")],
        Json(CaptchaResponse { id, image, expires_in: CAPTCHA_TTL.as_secs() }),
    )
        .into_response()
}

fn parse_team_mcp_password(value: &str) -> Option<(&str, &str)> {
    let credential = value.trim().strip_prefix("dbx-mcp-token:")?;
    let (username, token) = credential.split_once(':')?;
    let username = username.trim();
    let token = token.trim();
    if username.is_empty()
        || !token.starts_with("dbx_mcp_")
        || token.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b';')
    {
        return None;
    }
    Some((username, token))
}

fn is_allowed_mcp_token_route(method: &axum::http::Method, suffix: &str, is_read_only: bool) -> bool {
    let path = suffix.trim_matches('/');
    match *method {
        axum::http::Method::GET => {
            matches!(
                path,
                "app-settings/mcp-policy"
                    | "app-settings/mcp-access-policy"
                    | "connection/list"
                    | "layout/sidebar"
                    | "salesforce/current-user"
            ) || path.starts_with("schema/")
                || path.starts_with("transfer/progress/")
        }
        axum::http::Method::POST => {
            matches!(
                path,
                "connection/connect"
                    | "connection/connect-info"
                    | "history/save"
                    | "query/execute"
                    | "query/execute-multi"
                    | "query/plugin-estimated-plan"
                    | "query/close-client-session"
                    | "docs/annotations/load"
                    | "docs/snapshot"
                    | "redis/list-databases"
                    | "redis/execute-command"
                    | "mq/send-message"
                    | "mq/subscriptions/peek-messages"
                    | "transfer/start"
                    | "transfer/ownership-preview"
                    | "transfer/cancel"
                    | "transfer/sort-tables-by-fk"
            ) || (path.starts_with("mongo/")
                && !path.starts_with("mongo/dump")
                && !path.starts_with("mongo/import")
                && !path.starts_with("mongo/export"))
                || (!is_read_only
                    && matches!(
                        path,
                        "connection/mcp/add"
                            | "connection/mcp/update"
                            | "connection/mcp/duplicate"
                            | "connection/mcp/remove"
                    ))
        }
        _ => false,
    }
}

pub async fn login(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Result<Response, StatusCode> {
    if let Some(team) = state.app.team_runtime() {
        let has_users = team.iam.has_any_users().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if !has_users {
            return Ok((StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "setup_required"}))).into_response());
        }

        let username = body.username.as_deref().unwrap_or("").trim();
        let client_ip = extract_client_ip(&headers);
        let user_agent = extract_user_agent(&headers);

        // Authenticate high-entropy personal MCP tokens before the human Web UI
        // image challenge so a single mistyped Web password (CaptchaMode::Auto) or
        // DBX_WEB_CAPTCHA=always cannot lock out headless stdio MCP clients, and
        // never reset the Web `global_login` brute-force counter on token auth.
        if let Some((token_username, raw_token)) = parse_team_mcp_password(&body.password) {
            let record_failed_mcp_login = |reason: &str| {
                let anon = anonymous_principal(token_username, client_ip.clone(), user_agent.clone());
                let _ = team.audit.record_management_event(
                    &anon,
                    AuditCategory::Auth,
                    "AUTH:MCP_TOKEN_LOGIN_FAILED",
                    &format!("Invalid MCP token credentials for '{token_username}'"),
                    AuditDecision::Denied,
                    AuditStatus::Denied,
                    Some(reason),
                );
                Ok((StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "Invalid username or MCP token"})))
                    .into_response())
            };

            if !username.is_empty() && !username.eq_ignore_ascii_case(token_username) {
                return record_failed_mcp_login("Login username does not match MCP token username");
            }

            return match team.iam.resolve_mcp_token(raw_token) {
                Ok(Some((user, token_info))) if user.username.eq_ignore_ascii_case(token_username) => {
                    let principal = Principal {
                        user_id: user.id.clone(),
                        username: user.username.clone(),
                        display_name: user.display_name.clone(),
                        role: user.role,
                        session_id: format!("mcp:{}", token_info.id),
                        client_ip,
                        user_agent,
                        is_system: false,
                        mcp_mode: Some(user.effective_mcp_mode),
                    };
                    if let Err(err) = team.audit.record_management_event(
                        &principal,
                        AuditCategory::Auth,
                        "AUTH:MCP_TOKEN_LOGIN",
                        &format!("User '{}' authenticated an MCP stdio client", user.username),
                        AuditDecision::Allowed,
                        AuditStatus::Ok,
                        None,
                    ) {
                        return Ok((
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(serde_json::json!({"error": format!("Audit gateway unavailable: {err}")})),
                        )
                            .into_response());
                    }
                    let cookie = session_cookie(&state, raw_token);
                    let summary = AuthUserSummary {
                        id: user.id,
                        username: user.username,
                        display_name: user.display_name,
                        role: user.role,
                        must_change_password: user.must_change_password,
                    };
                    Ok((
                        StatusCode::OK,
                        [("set-cookie", cookie.as_str())],
                        Json(serde_json::json!({"ok": true, "user": summary})),
                    )
                        .into_response())
                }
                Ok(_) => record_failed_mcp_login("Invalid username or MCP token"),
                Err(err) => {
                    log::error!("[team][mcp] failed to resolve MCP token during stdio login: {err}");
                    Err(StatusCode::INTERNAL_SERVER_ERROR)
                }
            };
        }

        let failed_attempts = if let Some(ref cluster) = team.cluster {
            cluster.get_login_fail_count("global_login").await
        } else {
            state.login_rate_limit.lock().await.fail_count
        };
        if state.captcha_mode.read().await.requires_challenge(failed_attempts) {
            let cid = body.captcha_id.as_deref().unwrap_or_default();
            let ccode = body.captcha_code.as_deref().unwrap_or_default();
            let captcha_ok = if let Some(ref cluster) = team.cluster {
                // Consume local entry too if this Pod happened to issue it, while PG is authoritative.
                let _ = state.captchas.verify(cid, ccode);
                cluster.verify_and_consume_captcha(cid, ccode).await.unwrap_or(false)
            } else {
                state.captchas.verify(cid, ccode)
            };
            if !captcha_ok {
                return Ok(
                    (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "captcha_invalid"}))).into_response()
                );
            }
        }

        match team.iam.authenticate(
            username,
            &body.password,
            client_ip.as_deref(),
            user_agent.as_deref(),
            team.session_ttl_secs,
        ) {
            Ok((user, raw_token, session_id)) => {
                let principal = Principal {
                    user_id: user.id.clone(),
                    username: user.username.clone(),
                    display_name: user.display_name.clone(),
                    role: user.role,
                    session_id: session_id.clone(),
                    client_ip,
                    user_agent,
                    is_system: false,
                    mcp_mode: None,
                };
                if let Err(err) = team.audit.record_management_event(
                    &principal,
                    AuditCategory::Auth,
                    "AUTH:LOGIN",
                    &format!("User '{}' signed in", user.username),
                    AuditDecision::Allowed,
                    AuditStatus::Ok,
                    None,
                ) {
                    let _ = team.iam.revoke_session_by_token(&raw_token);
                    return Ok((
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(serde_json::json!({"error": format!("Audit gateway unavailable: {err}")})),
                    )
                        .into_response());
                }
                if let Some(ref cluster) = team.cluster {
                    cluster.reset_login_failures("global_login").await;
                } else {
                    state.login_rate_limit.lock().await.fail_count = 0;
                }
                let cookie = session_cookie(&state, &raw_token);
                let summary = AuthUserSummary {
                    id: user.id,
                    username: user.username,
                    display_name: user.display_name,
                    role: user.role,
                    must_change_password: user.must_change_password,
                };
                return Ok((
                    StatusCode::OK,
                    [("set-cookie", cookie.as_str())],
                    Json(serde_json::json!({"ok": true, "user": summary})),
                )
                    .into_response());
            }
            Err(failure) => {
                if let Some(ref cluster) = team.cluster {
                    cluster.record_login_failure("global_login", MAX_ATTEMPTS).await;
                } else {
                    let mut rl = state.login_rate_limit.lock().await;
                    rl.fail_count = rl.fail_count.saturating_add(1).min(MAX_ATTEMPTS);
                }
                let anon = anonymous_principal(username, client_ip, user_agent);
                match failure {
                    AuthFailure::SetupRequired => {
                        return Ok((StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "setup_required"})))
                            .into_response());
                    }
                    AuthFailure::Disabled => {
                        let _ = team.audit.record_management_event(
                            &anon,
                            AuditCategory::Auth,
                            "AUTH:LOGIN_DISABLED",
                            &format!("Disabled user '{username}' attempted login"),
                            AuditDecision::Denied,
                            AuditStatus::Denied,
                            Some("Account disabled"),
                        );
                        return Ok((StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "Account is disabled"})))
                            .into_response());
                    }
                    AuthFailure::Locked { retry_after_secs } => {
                        let _ = team.audit.record_management_event(
                            &anon,
                            AuditCategory::Auth,
                            "AUTH:LOGIN_LOCKED",
                            &format!("Locked user '{username}' attempted login"),
                            AuditDecision::Denied,
                            AuditStatus::Denied,
                            Some("Account temporarily locked"),
                        );
                        return Ok((
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(serde_json::json!({"error": format!("Please try again in {retry_after_secs}s")})),
                        )
                            .into_response());
                    }
                    AuthFailure::InvalidCredentials => {
                        let _ = team.audit.record_management_event(
                            &anon,
                            AuditCategory::Auth,
                            "AUTH:LOGIN_FAILED",
                            &format!("Invalid credentials for '{username}'"),
                            AuditDecision::Denied,
                            AuditStatus::Denied,
                            Some("Invalid username or password"),
                        );
                        return Ok((
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({"error": "Invalid username or password"})),
                        )
                            .into_response());
                    }
                    AuthFailure::Internal(_) => return Err(StatusCode::INTERNAL_SERVER_ERROR),
                }
            }
        }
    }

    let hash_guard = state.password_hash.read().await;
    let hash_str = match hash_guard.as_deref() {
        Some(h) => h.to_string(),
        None => {
            return Ok((StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "setup_required"}))).into_response());
        }
    };
    drop(hash_guard);

    let failed_attempts = state.login_rate_limit.lock().await.fail_count;
    if state.captcha_mode.read().await.requires_challenge(failed_attempts) {
        let captcha_ok = state
            .captchas
            .verify(body.captcha_id.as_deref().unwrap_or_default(), body.captcha_code.as_deref().unwrap_or_default());
        if !captcha_ok {
            return Ok((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "captcha_invalid"}))).into_response());
        }
    }

    {
        let rl = state.login_rate_limit.lock().await;
        if let Some(locked_until) = rl.locked_until {
            if locked_until > std::time::Instant::now() {
                let remaining = (locked_until - std::time::Instant::now()).as_secs();
                return Ok((
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({"error": format!("Please try again in {remaining}s")})),
                )
                    .into_response());
            }
        }
    }

    let parsed_hash = PasswordHash::new(&hash_str).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if Argon2::default().verify_password(body.password.as_bytes(), &parsed_hash).is_err() {
        let mut rl = state.login_rate_limit.lock().await;
        rl.fail_count += 1;
        if rl.fail_count >= MAX_ATTEMPTS {
            rl.locked_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(LOCKOUT_SECS));
            rl.fail_count = 0;
        }
        return Err(StatusCode::UNAUTHORIZED);
    }

    {
        let mut rl = state.login_rate_limit.lock().await;
        rl.fail_count = 0;
        rl.locked_until = None;
    }

    let token = uuid::Uuid::new_v4().to_string();
    state.sessions.write().await.insert(token.clone());

    let cookie = session_cookie(&state, &token);
    Ok((StatusCode::OK, [("set-cookie", cookie.as_str())], Json(serde_json::json!({"ok": true}))).into_response())
}

pub async fn setup(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Result<Response, StatusCode> {
    if let Some(team) = state.app.team_runtime() {
        if team.iam.has_any_users().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)? {
            return Err(StatusCode::FORBIDDEN);
        }
        if body.password.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let username = body.username.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("admin");
        let user = match team.iam.bootstrap_admin(username, &body.password) {
            Ok(u) => u,
            Err(err) => {
                return Ok((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": err}))).into_response());
            }
        };
        let client_ip = extract_client_ip(&headers);
        let user_agent = extract_user_agent(&headers);
        let (raw_token, session_id) = team
            .iam
            .create_session_for_user(&user.id, client_ip.as_deref(), user_agent.as_deref(), team.session_ttl_secs)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let principal = Principal {
            user_id: user.id.clone(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            role: user.role,
            session_id,
            client_ip,
            user_agent,
            is_system: false,
            mcp_mode: None,
        };
        let _ = team.audit.record_management_event(
            &principal,
            AuditCategory::Auth,
            "AUTH:BOOTSTRAP_ADMIN",
            &format!("Initialized team administrator '{}'", user.username),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        );
        let cookie = session_cookie(&state, &raw_token);
        let summary = AuthUserSummary {
            id: user.id,
            username: user.username,
            display_name: user.display_name,
            role: user.role,
            must_change_password: false,
        };
        return Ok((
            StatusCode::OK,
            [("set-cookie", cookie.as_str())],
            Json(serde_json::json!({"ok": true, "user": summary})),
        )
            .into_response());
    }

    if state.password_disabled {
        return Err(StatusCode::FORBIDDEN);
    }

    if state.password_hash.read().await.is_some() {
        return Err(StatusCode::FORBIDDEN);
    }

    if body.password.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(body.password.as_bytes(), &salt)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .to_string();

    state.app.storage.save_password_hash(&hash).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    *state.password_hash.write().await = Some(hash);
    if state.migration_ready.load(std::sync::atomic::Ordering::Acquire) {
        if let Err(error) = state.web_mcp.reload(&state.app.storage, true, None).await {
            log::error!("Web MCP remained disabled after password setup: {error}");
        }
    }

    let token = uuid::Uuid::new_v4().to_string();
    state.sessions.write().await.insert(token.clone());

    let cookie = session_cookie(&state, &token);
    Ok((StatusCode::OK, [("set-cookie", cookie.as_str())], Json(serde_json::json!({"ok": true}))).into_response())
}

pub async fn check(State(state): State<Arc<WebState>>, req: Request<axum::body::Body>) -> Json<AuthCheckResponse> {
    if let Some(team) = state.app.team_runtime() {
        let has_users = team.iam.has_any_users().unwrap_or(false);
        if !has_users {
            return Json(AuthCheckResponse {
                authenticated: false,
                required: true,
                setup_required: true,
                team_mode: true,
                user: None,
                client_ip: None,
                team_watermark: None,
                login_branding: login_branding(),
            });
        }
        let resolved = extract_session_token(&req)
            .and_then(|token| team.iam.resolve_session(&token, team.session_idle_secs).ok().flatten());
        return match resolved {
            Some((user, session)) => {
                let client_ip = extract_client_ip_from_request(&req).or(session.client_ip);
                let team_watermark = state.app.storage.load_team_watermark_settings().await.ok();
                Json(AuthCheckResponse {
                    authenticated: true,
                    required: true,
                    setup_required: false,
                    team_mode: true,
                    user: Some(AuthUserSummary {
                        id: user.id,
                        username: user.username,
                        display_name: user.display_name,
                        role: user.role,
                        must_change_password: user.must_change_password,
                    }),
                    client_ip,
                    team_watermark,
                    login_branding: login_branding(),
                })
            }
            None => Json(AuthCheckResponse {
                authenticated: false,
                required: true,
                setup_required: false,
                team_mode: true,
                user: None,
                client_ip: None,
                team_watermark: None,
                login_branding: login_branding(),
            }),
        };
    }

    if state.password_disabled {
        return Json(AuthCheckResponse {
            authenticated: true,
            required: false,
            setup_required: false,
            team_mode: false,
            user: None,
            client_ip: None,
            team_watermark: None,
            login_branding: None,
        });
    }
    let has_password = state.password_hash.read().await.is_some();
    if !has_password {
        return Json(AuthCheckResponse {
            authenticated: false,
            required: false,
            setup_required: true,
            team_mode: false,
            user: None,
            client_ip: None,
            team_watermark: None,
            login_branding: login_branding(),
        });
    }
    let authenticated = match extract_session_token(&req) {
        Some(token) => state.sessions.read().await.contains(&token),
        None => false,
    };
    Json(AuthCheckResponse {
        authenticated,
        required: true,
        setup_required: false,
        team_mode: false,
        user: None,
        client_ip: None,
        team_watermark: None,
        login_branding: login_branding(),
    })
}

pub async fn change_password(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Json(body): Json<ChangePasswordRequest>,
) -> Result<Response, StatusCode> {
    if let Some(team) = state.app.team_runtime() {
        let current_token = session_token_from_headers(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
        let (user, session) = team
            .iam
            .resolve_session(&current_token, team.session_idle_secs)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if body.new_password.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let revoked = match team.iam.change_own_password(
            &user.id,
            &body.old_password,
            &body.new_password,
            Some(&session.session_id),
        ) {
            Ok(revoked) => revoked,
            Err(_) => return Err(StatusCode::UNAUTHORIZED),
        };
        for sid in &revoked {
            dbx_core::query::pl_debug::pl_debug_revoke_web_owner_core(&state.app, sid);
            state.app.session_credentials.clear_owner(sid);
        }
        let principal = Principal {
            user_id: user.id,
            username: user.username.clone(),
            display_name: user.display_name,
            role: user.role,
            session_id: session.session_id,
            client_ip: extract_client_ip(&headers),
            user_agent: extract_user_agent(&headers),
            is_system: false,
            mcp_mode: None,
        };
        let _ = team.audit.record_management_event(
            &principal,
            AuditCategory::Auth,
            "AUTH:CHANGE_PASSWORD",
            &format!("User '{}' changed their password", user.username),
            AuditDecision::Allowed,
            AuditStatus::Ok,
            None,
        );
        return Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response());
    }

    let current_token = session_token_from_headers(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.sessions.read().await.contains(&current_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let hash_guard = state.password_hash.read().await;
    let hash_str = match hash_guard.as_deref() {
        Some(h) => h.to_string(),
        None => return Err(StatusCode::BAD_REQUEST),
    };
    drop(hash_guard);

    if body.new_password.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let parsed_hash = PasswordHash::new(&hash_str).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if Argon2::default().verify_password(body.old_password.as_bytes(), &parsed_hash).is_err() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let salt = SaltString::generate(&mut OsRng);
    let new_hash = Argon2::default()
        .hash_password(body.new_password.as_bytes(), &salt)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .to_string();

    state.app.storage.save_password_hash(&new_hash).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    *state.password_hash.write().await = Some(new_hash);

    {
        let mut sessions = state.sessions.write().await;
        for token in sessions.iter().filter(|token| **token != current_token) {
            dbx_core::query::pl_debug::pl_debug_revoke_web_owner_core(&state.app, token);
        }
        sessions.retain(|token| *token == current_token);
    }
    crate::routes::desktop_transactions::revoke_logged_out(&state).await;

    Ok((StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response())
}

pub async fn logout(State(state): State<Arc<WebState>>, req: Request<axum::body::Body>) -> Response {
    if let Some(team) = state.app.team_runtime() {
        if let Some(token) = extract_session_token(&req) {
            let resolved = team.iam.resolve_session(&token, team.session_idle_secs).ok().flatten();
            if let Ok(Some(session_id)) = team.iam.revoke_session_by_token(&token) {
                dbx_core::query::pl_debug::pl_debug_revoke_web_owner_core(&state.app, &session_id);
                state.app.session_credentials.clear_owner(&session_id);
                if let Some((user, _)) = resolved {
                    let principal = Principal {
                        user_id: user.id,
                        username: user.username.clone(),
                        display_name: user.display_name,
                        role: user.role,
                        session_id,
                        client_ip: extract_client_ip(req.headers()),
                        user_agent: extract_user_agent(req.headers()),
                        is_system: false,
                        mcp_mode: None,
                    };
                    let _ = team.audit.record_management_event(
                        &principal,
                        AuditCategory::Auth,
                        "AUTH:LOGOUT",
                        &format!("User '{}' signed out", user.username),
                        AuditDecision::Allowed,
                        AuditStatus::Ok,
                        None,
                    );
                }
            }
        }
        let cookie = format!("dbx_session=; Path={}; HttpOnly; Max-Age=0", session_cookie_path(&state));
        return (StatusCode::OK, [("set-cookie", cookie.as_str())], Json(serde_json::json!({"ok": true})))
            .into_response();
    }

    if let Some(token) = extract_session_token(&req) {
        {
            let mut sessions = state.sessions.write().await;
            sessions.remove(&token);
            dbx_core::query::pl_debug::pl_debug_revoke_web_owner_core(&state.app, &token);
        }
        crate::routes::desktop_transactions::revoke_logged_out(&state).await;
        // 登出只清除当前登录会话的临时密码，不影响其他会话与桌面端凭据。
        state.app.session_credentials.clear_owner(&token);
    }
    let cookie = format!("dbx_session=; Path={}; HttpOnly; Max-Age=0", session_cookie_path(&state));
    (StatusCode::OK, [("set-cookie", cookie.as_str())], Json(serde_json::json!({"ok": true}))).into_response()
}

pub fn session_token_from_headers(headers: &HeaderMap) -> Option<String> {
    let cookie_header = headers.get("cookie")?.to_str().ok()?;
    for pair in cookie_header.split(';') {
        let pair = pair.trim();
        if let Some(value) = pair.strip_prefix("dbx_session=") {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn extract_session_token<B>(req: &Request<B>) -> Option<String> {
    session_token_from_headers(req.headers())
}

pub async fn auth_middleware(
    State(state): State<Arc<WebState>>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let api_suffix = middleware_api_path_suffix(req.uri().path(), &state.public_base_path).map(str::to_string);
    if api_suffix.as_deref().is_some_and(|suffix| {
        matches!(suffix, "auth/login" | "auth/setup" | "auth/check" | "auth/captcha" | "healthz" | "readyz" | "ping")
    }) {
        return next.run(req).await;
    }

    // Non-API requests (static files) are always accessible.
    let Some(suffix) = api_suffix else {
        return next.run(req).await;
    };

    if let Some(team) = state.app.team_runtime().cloned() {
        let is_mcp_req = crate::routes::mcp_policy::is_mcp_request(req.headers());
        let bearer_token = if is_mcp_req {
            req.headers()
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        } else {
            None
        };
        let cookie_token = extract_session_token(&req);

        let (principal, owner_scope, is_mcp_token) = if let Some(raw_token) = bearer_token {
            if !raw_token.starts_with("dbx_mcp_") {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            let (user, token) = match team.iam.resolve_mcp_token(&raw_token) {
                Ok(Some(resolved)) => resolved,
                Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
                Err(err) => {
                    log::error!("[team][mcp] failed to resolve MCP bearer token: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };
            let client_ip = extract_client_ip_from_request(&req);
            let principal = Arc::new(Principal {
                user_id: user.id,
                username: user.username,
                display_name: user.display_name,
                role: user.role,
                session_id: format!("mcp:{}", token.id),
                client_ip,
                user_agent: extract_user_agent(req.headers()),
                is_system: false,
                mcp_mode: Some(user.effective_mcp_mode),
            });
            let owner_scope = principal.session_id.clone();
            (principal, owner_scope, true)
        } else if let Some(raw_token) = cookie_token.as_deref().map(str::trim).filter(|t| t.starts_with("dbx_mcp_")) {
            if !is_mcp_req {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            let (user, token) = match team.iam.resolve_mcp_token(raw_token) {
                Ok(Some(resolved)) => resolved,
                Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
                Err(err) => {
                    log::error!("[team][mcp] failed to resolve MCP session cookie: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };
            let client_ip = extract_client_ip_from_request(&req);
            let principal = Arc::new(Principal {
                user_id: user.id,
                username: user.username,
                display_name: user.display_name,
                role: user.role,
                session_id: format!("mcp:{}", token.id),
                client_ip,
                user_agent: extract_user_agent(req.headers()),
                is_system: false,
                mcp_mode: Some(user.effective_mcp_mode),
            });
            let owner_scope = principal.session_id.clone();
            (principal, owner_scope, true)
        } else {
            let Some(token) = cookie_token else {
                return StatusCode::UNAUTHORIZED.into_response();
            };
            let Some((user, session)) = team.iam.resolve_session(&token, team.session_idle_secs).ok().flatten() else {
                return StatusCode::UNAUTHORIZED.into_response();
            };

            let client_ip = extract_client_ip_from_request(&req).or_else(|| session.client_ip.clone());
            let user_agent = extract_user_agent(req.headers());
            let principal = Arc::new(Principal {
                user_id: user.id,
                username: user.username,
                display_name: user.display_name,
                role: user.role,
                session_id: session.session_id.clone(),
                client_ip,
                user_agent,
                is_system: false,
                mcp_mode: None,
            });
            (principal, session.session_id, false)
        };

        let capability = classify_api_route(req.method(), &suffix);
        let effective_capability = if is_mcp_token
            && *req.method() == axum::http::Method::GET
            && matches!(
                suffix.trim_matches('/'),
                "app-settings/mcp-policy" | "app-settings/mcp-access-policy" | "salesforce/current-user"
            ) {
            Some(crate::team::route_gate::RouteCapability::DatabaseMember)
        } else {
            capability
        };
        let mcp_token_route_allowed = !is_mcp_token
            || (is_mcp_req && is_allowed_mcp_token_route(req.method(), &suffix, principal.is_mcp_read_only()));
        let allowed_route = mcp_token_route_allowed
            && effective_capability.is_some_and(|cap| cap.allows_role(principal.role))
            && classify_route_data_policy(req.method(), &suffix).is_some();
        if !allowed_route {
            let reason =
                format!("Role '{}' is not allowed to call '{} {}'", principal.role.as_str(), req.method(), suffix);
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "code": "TEAM_PERMISSION_DENIED",
                    "error": reason,
                    "message": reason,
                })),
            )
                .into_response();
        }

        return dbx_core::session_credentials::with_credential_owner(
            Some(owner_scope),
            with_principal(principal, async move { next.run(req).await }),
        )
        .await;
    }

    if state.password_disabled {
        return next.run(req).await;
    }

    if state.password_hash.read().await.is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let token = extract_session_token(&req);
    if let Some(ref token) = token {
        if state.sessions.read().await.contains(token) {
            let owner = token.clone();
            return dbx_core::session_credentials::with_credential_owner(
                Some(owner),
                async move { next.run(req).await },
            )
            .await;
        }
    }

    StatusCode::UNAUTHORIZED.into_response()
}

#[cfg(test)]
mod tests {
    use super::{api_path_suffix, middleware_api_path_suffix};

    #[test]
    fn api_path_suffix_handles_root_api_paths() {
        assert_eq!(api_path_suffix("/api/auth/check", "/"), Some("auth/check"));
        assert_eq!(api_path_suffix("/api/query/execute", "/"), Some("query/execute"));
        assert_eq!(api_path_suffix("/dbx/api/auth/check", "/"), None);
    }

    #[test]
    fn api_path_suffix_handles_mounted_api_paths() {
        assert_eq!(api_path_suffix("/dbx/api/auth/check", "/"), Some("auth/check"));
        assert_eq!(api_path_suffix("/tools/dbx/api/query/execute", "/tools/dbx"), Some("query/execute"));
        assert_eq!(api_path_suffix("/dbx/login", "/dbx"), None);
    }

    #[test]
    pub(crate) fn middleware_api_path_suffix_handles_nested_router_paths() {
        assert_eq!(middleware_api_path_suffix("/auth/check", "/"), Some("auth/check"));
        assert_eq!(middleware_api_path_suffix("/connection/list", "/"), Some("connection/list"));
        assert_eq!(middleware_api_path_suffix("/api/connection/list", "/"), Some("connection/list"));
        assert_eq!(middleware_api_path_suffix("/dbx/api/connection/list", "/dbx"), Some("connection/list"));
        assert_eq!(middleware_api_path_suffix("/dbx/login", "/dbx"), None);
    }
}
