use std::{
    collections::HashSet,
    net::Ipv6Addr,
    sync::{Arc, RwLock},
};

use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
};
use url::Url;

/// Resolves a bearer token for multi-user Team mode into an authenticated
/// [`dbx_core::team::Principal`]. Returning `Ok(None)` rejects with `401
/// Unauthorized`; returning `Err(status)` rejects with `status`.
pub type HttpTokenResolver = Arc<
    dyn Fn(&str, &axum::http::HeaderMap) -> Result<Option<Arc<dbx_core::team::Principal>>, StatusCode> + Send + Sync,
>;

/// Authentication and browser-origin policy for the Streamable HTTP endpoint.
/// The token is intentionally not `Debug` and is never exposed by diagnostics.
#[derive(Clone)]
pub struct HttpAuth {
    config: Arc<RwLock<HttpAuthConfig>>,
}

#[derive(Clone, Copy)]
pub(crate) struct AuthenticatedGeneration(pub u64);

#[derive(Clone)]
struct HttpAuthConfig {
    token: Option<Arc<[u8]>>,
    token_generation: u64,
    team_enabled: bool,
    token_resolver: Option<HttpTokenResolver>,
    allowed_hosts: Vec<HostRule>,
    allowed_origins: HashSet<String>,
    allow_loopback_origins: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HostRule {
    host: String,
    port: Option<u16>,
}

impl HttpAuth {
    pub fn new(
        token: String,
        allowed_origins: impl IntoIterator<Item = String>,
        allow_loopback_origins: bool,
    ) -> Result<Self, String> {
        Self::new_with_hosts(Some(token), Vec::<String>::new(), allowed_origins, allow_loopback_origins)
    }

    pub fn new_with_hosts(
        token: Option<String>,
        allowed_hosts: impl IntoIterator<Item = String>,
        allowed_origins: impl IntoIterator<Item = String>,
        allow_loopback_origins: bool,
    ) -> Result<Self, String> {
        let config = HttpAuthConfig {
            token: validate_token(token)?.map(|token| Arc::from(token.into_bytes())),
            token_generation: 0,
            team_enabled: false,
            token_resolver: None,
            allowed_hosts: normalize_hosts(allowed_hosts)?,
            allowed_origins: normalize_origins(allowed_origins)?,
            allow_loopback_origins,
        };
        Ok(Self { config: Arc::new(RwLock::new(config)) })
    }

    pub fn new_team(
        enabled: bool,
        allowed_hosts: impl IntoIterator<Item = String>,
        allowed_origins: impl IntoIterator<Item = String>,
        allow_loopback_origins: bool,
        token_resolver: HttpTokenResolver,
    ) -> Result<Self, String> {
        let config = HttpAuthConfig {
            token: None,
            token_generation: 0,
            team_enabled: enabled,
            token_resolver: Some(token_resolver),
            allowed_hosts: normalize_hosts(allowed_hosts)?,
            allowed_origins: normalize_origins(allowed_origins)?,
            allow_loopback_origins,
        };
        Ok(Self { config: Arc::new(RwLock::new(config)) })
    }

    /// Replaces the live bearer token and request-origin/host policy. The
    /// shared lock lets embedded Web MCP rotate credentials without rebuilding
    /// the Axum router or dropping existing application state.
    pub fn reconfigure(
        &self,
        token: Option<String>,
        allowed_hosts: impl IntoIterator<Item = String>,
        allowed_origins: impl IntoIterator<Item = String>,
    ) -> Result<(), String> {
        let next_token = validate_token(token)?.map(|token| Arc::from(token.into_bytes()));
        let allowed_hosts = normalize_hosts(allowed_hosts)?;
        let allowed_origins = normalize_origins(allowed_origins)?;
        let mut guard = self.config.write().unwrap_or_else(|error| error.into_inner());
        let token_generation = if guard.token != next_token || guard.token_resolver.is_some() {
            guard.token_generation.wrapping_add(1)
        } else {
            guard.token_generation
        };
        *guard = HttpAuthConfig {
            token: next_token,
            token_generation,
            team_enabled: false,
            token_resolver: None,
            allowed_hosts,
            allowed_origins,
            allow_loopback_origins: guard.allow_loopback_origins,
        };
        Ok(())
    }

    pub fn reconfigure_team(
        &self,
        enabled: bool,
        allowed_hosts: impl IntoIterator<Item = String>,
        allowed_origins: impl IntoIterator<Item = String>,
        token_resolver: Option<HttpTokenResolver>,
    ) -> Result<(), String> {
        let allowed_hosts = normalize_hosts(allowed_hosts)?;
        let allowed_origins = normalize_origins(allowed_origins)?;
        let mut guard = self.config.write().unwrap_or_else(|error| error.into_inner());
        let token_generation = if !enabled || guard.team_enabled != enabled || token_resolver.is_some() {
            guard.token_generation.wrapping_add(1)
        } else {
            guard.token_generation
        };
        let allow_loopback_origins = guard.allow_loopback_origins;
        let next_resolver = token_resolver.or_else(|| guard.token_resolver.clone());
        *guard = HttpAuthConfig {
            token: None,
            token_generation,
            team_enabled: enabled,
            token_resolver: next_resolver,
            allowed_hosts,
            allowed_origins,
            allow_loopback_origins,
        };
        Ok(())
    }

    /// Monotonic counter incremented whenever the HTTP bearer token changes.
    /// Stateful MCP query cursors record this generation so rotating or
    /// revoking the token invalidates previously issued cursors immediately.
    pub fn token_generation(&self) -> u64 {
        self.config.read().unwrap_or_else(|error| error.into_inner()).token_generation
    }

    // 持有读锁直到游标写入或轮换完成，避免校验代次后令牌再次变化。
    pub(crate) fn guard_generation(&self, generation: Option<u64>) -> Option<impl Drop + '_> {
        let config = self.config.read().unwrap_or_else(|error| error.into_inner());
        let active = if config.token_resolver.is_some() { config.team_enabled } else { config.token.is_some() };
        (active && generation == Some(config.token_generation)).then_some(config)
    }

    pub fn set_allowed_hosts(&self, allowed_hosts: impl IntoIterator<Item = String>) -> Result<(), String> {
        let allowed_hosts = normalize_hosts(allowed_hosts)?;
        self.config.write().unwrap_or_else(|error| error.into_inner()).allowed_hosts = allowed_hosts;
        Ok(())
    }

    pub fn enabled(&self) -> bool {
        let config = self.config.read().unwrap_or_else(|error| error.into_inner());
        if config.token_resolver.is_some() {
            config.team_enabled
        } else {
            config.token.is_some()
        }
    }

    #[cfg(test)]
    fn token_matches(&self, candidate: &str) -> bool {
        let config = self.config.read().unwrap_or_else(|error| error.into_inner());
        token_matches(&config, candidate)
    }

    pub fn origin_is_allowed(&self, origin: &str) -> bool {
        let config = self.config.read().unwrap_or_else(|error| error.into_inner());
        origin_is_allowed(&config, origin)
    }

    #[cfg(test)]
    fn host_is_allowed(&self, uri: &Uri, headers: &axum::http::HeaderMap) -> bool {
        let config = self.config.read().unwrap_or_else(|error| error.into_inner());
        host_is_allowed(&config, uri, headers)
    }
}

fn token_matches(config: &HttpAuthConfig, candidate: &str) -> bool {
    let Some(token) = config.token.as_ref() else {
        return false;
    };
    let candidate = candidate.as_bytes();
    if candidate.len() != token.len() {
        return false;
    }

    // Keep comparison work independent of the first mismatching byte.
    let difference =
        token.iter().zip(candidate).fold(0_u8, |difference, (expected, actual)| difference | (expected ^ actual));
    difference == 0
}

fn origin_is_allowed(config: &HttpAuthConfig, origin: &str) -> bool {
    let Ok(origin) = normalize_origin(origin) else {
        return false;
    };
    config.allowed_origins.contains(&origin) || (config.allow_loopback_origins && origin_is_loopback(&origin))
}

fn host_is_allowed(config: &HttpAuthConfig, uri: &Uri, headers: &axum::http::HeaderMap) -> bool {
    let authority = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| uri.authority().map(|authority| authority.as_str()));
    let Some(authority) = authority.and_then(|value| parse_host_rule(value).ok()) else {
        return false;
    };
    config.allowed_hosts.is_empty()
        || config.allowed_hosts.iter().any(|allowed| {
            allowed.host == authority.host && allowed.port.is_none_or(|port| authority.port == Some(port))
        })
}

pub async fn authorize_request(State(auth): State<HttpAuth>, mut request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let (resolved_principal, token_generation) = {
        let (resolver_call, static_matched, token_generation) = {
            let config = auth.config.read().unwrap_or_else(|error| error.into_inner());
            let is_enabled = if config.token_resolver.is_some() { config.team_enabled } else { config.token.is_some() };
            if !is_enabled {
                log::warn!(target: "dbx_mcp::audit", "MCP HTTP request rejected: method={method} path={path} reason=server-disabled");
                return not_found();
            }

            if let Some(origin) = request.headers().get(header::ORIGIN) {
                let origin = match origin.to_str() {
                    Ok(origin) => origin,
                    Err(_) => {
                        log::warn!(target: "dbx_mcp::audit", "MCP HTTP request rejected: method={method} path={path} reason=invalid-origin");
                        return forbidden();
                    }
                };
                if !origin_is_allowed(&config, origin) {
                    log::warn!(target: "dbx_mcp::audit", "MCP HTTP request rejected: method={method} path={path} origin={origin} reason=origin-not-allowed");
                    return forbidden();
                }
            }

            if !host_is_allowed(&config, request.uri(), request.headers()) {
                log::warn!(target: "dbx_mcp::audit", "MCP HTTP request rejected: method={method} path={path} reason=host-not-allowed");
                return forbidden();
            }

            let Some(token) = bearer_token(request.headers().get(header::AUTHORIZATION)) else {
                log::warn!(target: "dbx_mcp::audit", "MCP HTTP request rejected: method={method} path={path} reason=missing-bearer-token");
                return unauthorized();
            };
            if let Some(resolver) = config.token_resolver.clone() {
                (Some((resolver, token.to_string())), false, config.token_generation)
            } else {
                (None, token_matches(&config, token), config.token_generation)
            }
        };

        let principal = if let Some((resolver, token)) = resolver_call {
            match resolver(&token, request.headers()) {
                Ok(Some(principal)) => Some(principal),
                Ok(None) => {
                    log::warn!(target: "dbx_mcp::audit", "MCP HTTP request rejected: method={method} path={path} reason=invalid-team-mcp-token");
                    return unauthorized();
                }
                Err(StatusCode::FORBIDDEN) => {
                    log::warn!(target: "dbx_mcp::audit", "MCP HTTP request rejected: method={method} path={path} reason=forbidden-team-mcp-token");
                    return forbidden();
                }
                Err(status) => {
                    log::warn!(target: "dbx_mcp::audit", "MCP HTTP request rejected: method={method} path={path} reason=resolver-error status={status}");
                    return (status, "MCP authentication error").into_response();
                }
            }
        } else {
            if !static_matched {
                log::warn!(target: "dbx_mcp::audit", "MCP HTTP request rejected: method={method} path={path} reason=invalid-bearer-token");
                return unauthorized();
            }
            None
        };
        (principal, token_generation)
    };
    request.extensions_mut().insert(AuthenticatedGeneration(token_generation));

    let response = if let Some(principal) = resolved_principal {
        let username = principal.username.clone();
        request.extensions_mut().insert(principal.clone());
        let owner_scope = Some(principal.session_id.clone());
        let response = dbx_core::session_credentials::with_credential_owner(
            owner_scope,
            dbx_core::team::with_principal(principal, next.run(request)),
        )
        .await;
        log::info!(target: "dbx_mcp::audit", "MCP HTTP request authenticated: method={method} path={path} user={username} status={}", response.status());
        response
    } else {
        let response = next.run(request).await;
        log::info!(target: "dbx_mcp::audit", "MCP HTTP request authenticated: method={method} path={path} status={}", response.status());
        response
    };
    response
}

fn bearer_token(value: Option<&HeaderValue>) -> Option<&str> {
    let value = value?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() && !token.contains(char::is_whitespace))
        .then_some(token)
}

fn normalize_origin(origin: &str) -> Result<String, String> {
    let url = Url::parse(origin).map_err(|_| format!("invalid allowed origin: {origin}"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!("allowed origin must be an HTTP(S) origin without a path: {origin}"));
    }
    Ok(url.origin().ascii_serialization())
}

fn origin_is_loopback(origin: &str) -> bool {
    let Ok(url) = Url::parse(origin) else {
        return false;
    };
    match url.host_str() {
        Some("localhost") => true,
        Some(host) => host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

fn unauthorized() -> Response {
    let mut response = (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, "Forbidden").into_response()
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Not Found").into_response()
}

fn validate_token(token: Option<String>) -> Result<Option<String>, String> {
    token
        .map(|token| {
            let token = token.trim().to_string();
            if token.is_empty() || token.contains(char::is_whitespace) {
                return Err("MCP HTTP bearer token must be non-empty and contain no whitespace".into());
            }
            Ok(token)
        })
        .transpose()
}

fn normalize_origins(origins: impl IntoIterator<Item = String>) -> Result<HashSet<String>, String> {
    origins.into_iter().map(|origin| normalize_origin(&origin)).collect()
}

fn normalize_hosts(hosts: impl IntoIterator<Item = String>) -> Result<Vec<HostRule>, String> {
    hosts.into_iter().map(|host| parse_host_rule(&host)).collect()
}

fn parse_host_rule(value: &str) -> Result<HostRule, String> {
    let value = value.trim();
    // `Authority` requires IPv6 literals to use URI brackets (`[::1]`), while
    // the loopback defaults and settings UI naturally expose the bare form
    // (`::1`). Normalize that form before parsing so loopback HTTP services do
    // not fail immediately during startup.
    let normalized = if value.parse::<Ipv6Addr>().is_ok() { format!("[{value}]") } else { value.to_string() };
    let authority = axum::http::uri::Authority::try_from(normalized.as_str())
        .map_err(|_| format!("invalid allowed host: {value}"))?;
    if value.contains('@') {
        return Err(format!("invalid allowed host: {value}"));
    }
    let host = authority.host().to_ascii_lowercase();
    if host.is_empty() {
        return Err(format!("invalid allowed host: {value}"));
    }
    Ok(HostRule { host, port: authority.port_u16() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_rotation_rejects_old_token_and_updates_hosts_and_origins() {
        let auth = HttpAuth::new_with_hosts(
            Some("old-token".to_string()),
            ["dbx.example.test:4224".to_string()],
            ["https://client.example.test".to_string()],
            false,
        )
        .unwrap();
        let route_auth = auth.clone();
        let uri: Uri = "/mcp".parse().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("dbx.example.test:4224"));
        assert!(route_auth.token_matches("old-token"));
        assert!(route_auth.host_is_allowed(&uri, &headers));
        assert!(route_auth.origin_is_allowed("https://client.example.test"));

        auth.reconfigure(
            Some("new-token".to_string()),
            ["new.example.test:443".to_string()],
            ["https://new-client.example.test".to_string()],
        )
        .unwrap();
        assert!(!route_auth.token_matches("old-token"));
        assert!(route_auth.token_matches("new-token"));
        assert!(!route_auth.host_is_allowed(&uri, &headers));
        assert!(!route_auth.origin_is_allowed("https://client.example.test"));

        auth.reconfigure(None, Vec::<String>::new(), Vec::<String>::new()).unwrap();
        assert!(!route_auth.enabled());
        assert!(!route_auth.token_matches("new-token"));
    }

    #[test]
    fn host_validation_requires_exact_port_when_configured() {
        let auth = HttpAuth::new_with_hosts(
            Some("token".to_string()),
            ["192.168.0.77:4224".to_string()],
            Vec::<String>::new(),
            false,
        )
        .unwrap();
        let uri: Uri = "/mcp".parse().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("192.168.0.77:4224"));
        assert!(auth.host_is_allowed(&uri, &headers));
        headers.insert(header::HOST, HeaderValue::from_static("192.168.0.77:5225"));
        assert!(!auth.host_is_allowed(&uri, &headers));
        assert!(parse_host_rule("https://dbx.example.test").is_err());
        assert!(parse_host_rule("user@dbx.example.test:4224").is_err());
        assert!(parse_host_rule("[::1]").is_ok());
    }

    #[test]
    fn bare_ipv6_loopback_host_is_normalized_for_uri_authority_parsing() {
        let auth = HttpAuth::new_with_hosts(Some("token".to_string()), ["::1".to_string()], Vec::<String>::new(), true)
            .unwrap();
        let uri: Uri = "/mcp".parse().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("[::1]"));
        assert!(auth.host_is_allowed(&uri, &headers));
    }
}
