use anyhow::Result;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{
    HeaderName, HeaderValue, ACCEPT, CONNECTION, COOKIE, HOST, LOCATION, RETRY_AFTER, SET_COOKIE,
    STRICT_TRANSPORT_SECURITY, UPGRADE,
};
use axum::http::{HeaderMap, Request, Response, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::Router;
use axum_login::AuthzBackend;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use crate::auth::routes::HSTS_HEADER_VALUE;
use crate::auth::{
    auth_router, maybe_slide_session_expiry, render_forbidden_page, AuthState, NisseAuthLayer,
    NisseAuthSession, SESSION_COOKIE_NAME,
};
use nisse_core::{AppAccess, Database};
use nisse_runtime::{MetricsRegistry, RouteState, RoutingTable};
use std::path::Path;
use tokio::net::UnixStream;
use tower::ServiceExt;
use tower_sessions::Session;
use tracing::{debug, warn};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostTarget {
    Auth,
    App(String),
    RedirectApex { location_host: String },
}

#[derive(Clone)]
pub struct ProxyState {
    pub db: Database,
    pub routes: RoutingTable,
    pub metrics: MetricsRegistry,
    pub base_domain: String,
    pub auth_router: Router,
}

impl ProxyState {
    /// Resolves the HTTP `Host` header:
    /// - `auth.<base_domain>` -> built-in authentication UI (`auth_router`)
    /// - `<base_domain>` -> app `www`
    /// - `www.<base_domain>` -> `308` redirect to `https://<base_domain>`
    /// - `<slug>.<base_domain>` -> app `<slug>`
    pub fn resolve_host(&self, host_header: &str) -> Option<HostTarget> {
        let host = host_header
            .split(':')
            .next()
            .unwrap_or(host_header)
            .trim()
            .to_ascii_lowercase();

        let base = self.base_domain.to_ascii_lowercase();
        if host == base {
            return Some(HostTarget::App("www".to_string()));
        }
        if host == format!("auth.{base}") {
            return Some(HostTarget::Auth);
        }
        if host == format!("www.{base}") {
            return Some(HostTarget::RedirectApex {
                location_host: base,
            });
        }
        let suffix = format!(".{base}");
        if let Some(prefix) = host.strip_suffix(&suffix) {
            if !prefix.is_empty() && !prefix.contains('.') {
                return Some(HostTarget::App(prefix.to_string()));
            }
        }

        None
    }
}

/// Builds the unified HTTPS Axum router wrapped by `tower-sessions` + `axum-login`.
pub fn build_https_router(
    db: Database,
    routes: RoutingTable,
    metrics: MetricsRegistry,
    base_domain: String,
    auth_state: AuthState,
    auth_layer: NisseAuthLayer,
) -> Router {
    let state = ProxyState {
        db,
        routes,
        metrics,
        base_domain,
        auth_router: auth_router(auth_state),
    };

    Router::new()
        .fallback(any(dispatch_https))
        .with_state(state)
        .layer(auth_layer)
}

async fn dispatch_https(
    State(state): State<ProxyState>,
    auth: NisseAuthSession,
    session: Session,
    req: Request<Body>,
) -> Response<Body> {
    let host = req
        .headers()
        .get(HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();

    let Some(target) = state.resolve_host(&host) else {
        return text_response(
            StatusCode::NOT_FOUND,
            "nisse: unknown host (expected <domain> or <slug>.<domain>)\n",
        );
    };

    let mut resp = match target {
        HostTarget::Auth => {
            if auth.user().await.is_some() {
                maybe_slide_session_expiry(&session);
            }
            match state.auth_router.clone().oneshot(req).await {
                Ok(resp) => resp,
                Err(never) => match never {},
            }
        }
        HostTarget::RedirectApex { location_host } => {
            let path_and_query = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            let location = format!("https://{location_host}{path_and_query}");
            redirect_response(StatusCode::PERMANENT_REDIRECT, &location)
        }
        HostTarget::App(slug) => handle_app_request(state, auth, session, slug, req).await,
    };

    if !resp.headers().contains_key(STRICT_TRANSPORT_SECURITY) {
        resp.headers_mut().insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS_HEADER_VALUE),
        );
    }
    resp
}

async fn handle_app_request(
    state: ProxyState,
    auth: NisseAuthSession,
    session: Session,
    slug: String,
    mut req: Request<Body>,
) -> Response<Body> {
    let user = auth.user().await;
    if user.is_some() {
        maybe_slide_session_expiry(&session);
    }

    let app_record = match state.db.get_app(&slug) {
        Ok(Some(app)) => app,
        Ok(None) => {
            return text_response(
                StatusCode::NOT_FOUND,
                &format!("nisse: app '{slug}' is not registered\n"),
            );
        }
        Err(err) => {
            warn!(slug = %slug, error = %err, "failed to load app record");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR, "nisse: internal error\n");
        }
    };

    // Enforce private-app authorization before touching the app sandbox
    if app_record.access == AppAccess::Private {
        match user.as_ref() {
            None => {
                if accepts_html(req.headers()) {
                    let host = req
                        .headers()
                        .get(HOST)
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or(&state.base_domain);
                    let pq = req
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str())
                        .unwrap_or("/");
                    let next = format!("https://{host}{pq}");
                    let login_url = format!(
                        "https://auth.{}/login?next={}",
                        state.base_domain,
                        urlencoding::encode(&next)
                    );
                    return redirect_response(StatusCode::FOUND, &login_url);
                }
                return text_response(StatusCode::UNAUTHORIZED, "nisse: authentication required\n");
            }
            Some(user) => {
                let allowed = auth
                    .backend()
                    .has_perm(user, slug.clone())
                    .await
                    .unwrap_or(false);
                if !allowed {
                    return render_forbidden_page(&state.base_domain, &slug, &user.username);
                }
            }
        }
    }

    let Some(route) = state.routes.lookup(&slug) else {
        return text_response(
            StatusCode::NOT_FOUND,
            &format!("nisse: app '{slug}' is not running\n"),
        );
    };

    if route.state == RouteState::Deploying {
        let mut resp = text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &format!("nisse: app '{slug}' is deploying, please retry shortly\n"),
        );
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        return resp;
    }

    // Security boundary: strip SSO session cookie and client-spoofed X-Nisse-* headers,
    // then inject verified user identity headers when signed in.
    sanitize_upstream_request_headers(req.headers_mut(), user.as_ref());

    match forward_to_uds(req, &route.socket_path).await {
        Ok(mut resp) => {
            sanitize_upstream_response_cookies(resp.headers_mut());
            let is_err = resp.status().is_server_error();
            state.metrics.record_request(&slug, is_err);
            resp
        }
        Err(err) => {
            warn!(slug = %slug, error = %err, "upstream UDS proxy error");
            state.metrics.record_request(&slug, true);
            text_response(
                StatusCode::BAD_GATEWAY,
                &format!("nisse: upstream error for '{slug}'\n"),
            )
        }
    }
}

fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("text/html"))
        .unwrap_or(false)
}

/// Removes `nisse_session` from inbound `Cookie` headers (leaving app cookies intact),
/// strips all client-supplied `X-Nisse-*` headers, and injects verified identity headers.
pub fn sanitize_upstream_request_headers(
    headers: &mut HeaderMap,
    user: Option<&crate::auth::AuthUser>,
) {
    // 1. Strip all client-sent X-Nisse-* headers to prevent identity spoofing
    let nisse_keys: Vec<HeaderName> = headers
        .keys()
        .filter(|k| k.as_str().to_ascii_lowercase().starts_with("x-nisse-"))
        .cloned()
        .collect();
    for k in nisse_keys {
        headers.remove(k);
    }

    // 2. Strip `nisse_session` from inbound `Cookie` header(s)
    let remaining_cookies: Vec<String> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .filter(|part| {
            let name = part.split('=').next().unwrap_or("").trim();
            !name.eq_ignore_ascii_case(SESSION_COOKIE_NAME)
        })
        .map(str::to_string)
        .collect();
    headers.remove(COOKIE);
    if !remaining_cookies.is_empty() {
        if let Ok(val) = HeaderValue::from_str(&remaining_cookies.join("; ")) {
            headers.insert(COOKIE, val);
        }
    }

    // 3. Inject verified identity headers for authenticated users
    if let Some(u) = user {
        if let Ok(val) = HeaderValue::from_str(&u.username) {
            headers.insert(HeaderName::from_static("x-nisse-user"), val);
        }
        if let Ok(val) = HeaderValue::from_str(&u.id) {
            headers.insert(HeaderName::from_static("x-nisse-user-id"), val);
        }
        let role = if u.is_admin { "admin" } else { "user" };
        headers.insert(
            HeaderName::from_static("x-nisse-role"),
            HeaderValue::from_static(role),
        );
    }
}

/// Drops any upstream `Set-Cookie` header attempting to overwrite `nisse_session`
/// or set a `Domain=` attribute (preventing cross-subdomain cookie tossing).
pub fn sanitize_upstream_response_cookies(headers: &mut HeaderMap) {
    let kept: Vec<HeaderValue> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter(|val| {
            let Ok(raw) = val.to_str() else {
                return false;
            };
            let mut parts = raw.split(';');
            let first = parts.next().unwrap_or("").trim();
            let name = first.split('=').next().unwrap_or("").trim();
            if name.eq_ignore_ascii_case(SESSION_COOKIE_NAME) {
                return false;
            }
            for attr in parts {
                let attr_name = attr.trim().split('=').next().unwrap_or("").trim();
                if attr_name.eq_ignore_ascii_case("domain") {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();

    headers.remove(SET_COOKIE);
    for val in kept {
        headers.append(SET_COOKIE, val);
    }
}

async fn forward_to_uds(mut req: Request<Body>, socket_path: &Path) -> Result<Response<Body>> {
    let stream = UnixStream::connect(socket_path).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;

    let is_upgrade = req
        .headers()
        .get(CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("upgrade"))
        .unwrap_or(false)
        && req.headers().contains_key(UPGRADE);

    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            debug!(error = %err, "upstream UDS connection closed");
        }
    });

    if is_upgrade {
        let client_upgrade = hyper::upgrade::on(&mut req);
        let mut upstream_resp = sender.send_request(req).await?;

        if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
            tokio::spawn(async move {
                if let (Ok(client_io), Ok(upstream_io)) =
                    (client_upgrade.await, upstream_upgrade.await)
                {
                    let mut c = TokioIo::new(client_io);
                    let mut u = TokioIo::new(upstream_io);
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                }
            });
        }

        let (parts, body) = upstream_resp.into_parts();
        return Ok(Response::from_parts(parts, Body::new(body.boxed())));
    }

    let resp = sender.send_request(req).await?;
    let (parts, body) = resp.into_parts();
    Ok(Response::from_parts(parts, Body::new(body.boxed())))
}

pub fn redirect_response(status: StatusCode, location: &str) -> Response<Body> {
    (status, [(LOCATION, location)]).into_response()
}

fn text_response(status: StatusCode, body: &str) -> Response<Body> {
    (
        status,
        [("content-type", "text/plain; charset=utf-8")],
        body.to_string(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        AuthKeys, AuthProtection, CsrfService, NisseAuthBackend, PasswordService,
        SqliteSessionStore,
    };
    use nisse_core::UserRecord;
    use std::sync::Arc;

    #[test]
    fn host_target_resolution_domain_auth_and_www() {
        let db = Database::open_in_memory().unwrap();
        let keys = AuthKeys::random_for_tests();
        let auth_state = AuthState {
            db: db.clone(),
            passwords: PasswordService::new(keys.pepper).unwrap(),
            protection: Arc::new(AuthProtection::new(&keys)),
            csrf: CsrfService::new(keys.csrf_hmac_key),
            base_domain: "example.com".to_string(),
        };
        let state = ProxyState {
            db,
            routes: RoutingTable::new(),
            metrics: MetricsRegistry::new(),
            base_domain: "example.com".to_string(),
            auth_router: auth_router(auth_state),
        };

        assert_eq!(state.resolve_host("auth.example.com"), Some(HostTarget::Auth));
        assert_eq!(
            state.resolve_host("example.com"),
            Some(HostTarget::App("www".into()))
        );
        assert_eq!(
            state.resolve_host("www.example.com"),
            Some(HostTarget::RedirectApex {
                location_host: "example.com".into()
            })
        );
        assert_eq!(
            state.resolve_host("notes.example.com"),
            Some(HostTarget::App("notes".into()))
        );
        assert_eq!(state.resolve_host("a.b.example.com"), None);
        assert_eq!(state.resolve_host("other.org"), None);
    }

    #[test]
    fn cookie_and_header_shield_blocks_spoofing_and_cookie_tossing() {
        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            HeaderName::from_static("x-nisse-user"),
            HeaderValue::from_static("forged-admin"),
        );
        req_headers.insert(
            HeaderName::from_static("x-nisse-role"),
            HeaderValue::from_static("admin"),
        );
        req_headers.insert(
            COOKIE,
            HeaderValue::from_static("theme=dark; nisse_session=SUPERSECRET; lang=en"),
        );

        let user = crate::auth::AuthUser::from(UserRecord {
            id: "usr_42".into(),
            username: "alice".into(),
            password_hash: "h".into(),
            is_admin: false,
            created_at: 1,
            updated_at: 1,
        });

        sanitize_upstream_request_headers(&mut req_headers, Some(&user));
        assert_eq!(req_headers["x-nisse-user"], "alice");
        assert_eq!(req_headers["x-nisse-user-id"], "usr_42");
        assert_eq!(req_headers["x-nisse-role"], "user");
        assert_eq!(req_headers[COOKIE], "theme=dark; lang=en");

        // Anonymous request strips forged headers completely
        let mut anon_headers = HeaderMap::new();
        anon_headers.insert(
            HeaderName::from_static("x-nisse-user"),
            HeaderValue::from_static("forged"),
        );
        sanitize_upstream_request_headers(&mut anon_headers, None);
        assert!(!anon_headers.contains_key("x-nisse-user"));

        // Response Set-Cookie shield drops nisse_session and parent-domain cookies, keeps host-only app cookies
        let mut resp_headers = HeaderMap::new();
        resp_headers.append(
            SET_COOKIE,
            HeaderValue::from_static("app_pref=1; Path=/; HttpOnly"),
        );
        resp_headers.append(
            SET_COOKIE,
            HeaderValue::from_static("nisse_session=evil; Path=/"),
        );
        resp_headers.append(
            SET_COOKIE,
            HeaderValue::from_static("tossed=1; Domain=.example.com; Path=/"),
        );
        sanitize_upstream_response_cookies(&mut resp_headers);
        let kept: Vec<&str> = resp_headers
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(kept, vec!["app_pref=1; Path=/; HttpOnly"]);
    }

    #[tokio::test]
    async fn private_app_redirects_anon_forbids_ungranted_allows_granted_and_admin() {
        use axum::extract::ConnectInfo;
        use crate::auth::{build_auth_layer, generate_secret_token};
        use nisse_core::sha256_hex;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let db = Database::open_in_memory().unwrap();
        db.create_app("notes").unwrap(); // private by default!

        let keys = AuthKeys::random_for_tests();
        let params = argon2::Params::new(4096, 1, 1, Some(32)).unwrap();
        let passwords = PasswordService::with_params(keys.pepper, params).unwrap();
        let protection = Arc::new(AuthProtection::new(&keys));
        let store = SqliteSessionStore::new(db.clone());
        let backend = NisseAuthBackend::new(db.clone(), passwords.clone());
        let auth_layer = build_auth_layer(store, backend, "example.com");

        let auth_state = AuthState {
            db: db.clone(),
            passwords: passwords.clone(),
            protection: protection.clone(),
            csrf: CsrfService::new(keys.csrf_hmac_key),
            base_domain: "example.com".to_string(),
        };

        let app = build_https_router(
            db.clone(),
            RoutingTable::new(),
            MetricsRegistry::new(),
            "example.com".to_string(),
            auth_state,
            auth_layer,
        );
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 12345);

        // 1. Anonymous browser request to private app -> 302 redirect to auth.example.com/login
        let mut req = Request::builder()
            .uri("/dashboard")
            .header(HOST, "notes.example.com")
            .header(ACCEPT, "text/html")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert!(resp.headers()[LOCATION]
            .to_str()
            .unwrap()
            .starts_with("https://auth.example.com/login?next="));

        // 2. Anonymous non-HTML request -> 401 Unauthorized
        let mut api_req = Request::builder()
            .uri("/api/notes")
            .header(HOST, "notes.example.com")
            .body(Body::empty())
            .unwrap();
        api_req.extensions_mut().insert(ConnectInfo(peer));
        let api_resp = app.clone().oneshot(api_req).await.unwrap();
        assert_eq!(api_resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Create non-admin user `bob` and sign in via invite link (with CSRF token)
        let raw_token = generate_secret_token().unwrap();
        db.create_invite_token(&sha256_hex(raw_token.as_bytes()), false, 3600)
            .unwrap();
        let mut get_inv = Request::builder()
            .uri(format!("/invite/{raw_token}"))
            .header(HOST, "auth.example.com")
            .body(Body::empty())
            .unwrap();
        get_inv.extensions_mut().insert(ConnectInfo(peer));
        let get_inv_resp = app.clone().oneshot(get_inv).await.unwrap();
        let csrf_pair = get_inv_resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|s| s.starts_with("__Host-nisse_csrf="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf_val = csrf_pair.strip_prefix("__Host-nisse_csrf=").unwrap();

        let ch = protection.create_pow_challenge(peer.ip()).unwrap();
        let sol = altcha::solve_challenge(altcha::SolveChallengeOptions::new(&ch))
            .unwrap()
            .unwrap();
        let pow = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&altcha::Payload {
                challenge: ch,
                solution: sol,
            })
            .unwrap(),
        );
        let form = format!(
            "csrf_token={}&username=bob&password=long-enough-password-123&confirm=long-enough-password-123&altcha={}",
            urlencoding::encode(csrf_val),
            urlencoding::encode(&pow)
        );
        let mut inv_req = Request::builder()
            .method("POST")
            .uri(format!("/invite/{raw_token}"))
            .header(HOST, "auth.example.com")
            .header("origin", "https://auth.example.com")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, &csrf_pair)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap();
        inv_req.extensions_mut().insert(ConnectInfo(peer));
        let inv_resp = app.clone().oneshot(inv_req).await.unwrap();
        assert_eq!(inv_resp.status(), StatusCode::SEE_OTHER);
        let cookie_pair = inv_resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|s| s.starts_with("nisse_session="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // Ungranted `bob` gets 403 Forbidden with HSTS, script-src 'none', and SHA-256 style hash
        let mut bob_req = Request::builder()
            .uri("/")
            .header(HOST, "notes.example.com")
            .header(COOKIE, &cookie_pair)
            .body(Body::empty())
            .unwrap();
        bob_req.extensions_mut().insert(ConnectInfo(peer));
        let bob_resp = app.clone().oneshot(bob_req).await.unwrap();
        assert_eq!(bob_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(bob_resp.headers()[STRICT_TRANSPORT_SECURITY], HSTS_HEADER_VALUE);
        let forb_csp = bob_resp.headers()["content-security-policy"].to_str().unwrap();
        assert!(!forb_csp.contains("unsafe-inline"));
        assert!(forb_csp.contains("script-src 'none'"));
        assert!(forb_csp.contains("'sha256-"));

        // Grant `bob` access -> passes auth (reaches 404 "not running" since no sandbox started)
        db.grant_app_access("notes", "bob").unwrap();
        let mut bob_req2 = Request::builder()
            .uri("/")
            .header(HOST, "notes.example.com")
            .header(COOKIE, &cookie_pair)
            .body(Body::empty())
            .unwrap();
        bob_req2.extensions_mut().insert(ConnectInfo(peer));
        let bob_resp2 = app.clone().oneshot(bob_req2).await.unwrap();
        assert_eq!(bob_resp2.status(), StatusCode::NOT_FOUND);

        // Revoke grant & promote `bob` to admin -> passes auth automatically!
        db.revoke_app_access("notes", "bob").unwrap();
        db.set_user_admin("bob", true).unwrap();
        let mut admin_req = Request::builder()
            .uri("/")
            .header(HOST, "notes.example.com")
            .header(COOKIE, &cookie_pair)
            .body(Body::empty())
            .unwrap();
        admin_req.extensions_mut().insert(ConnectInfo(peer));
        let admin_resp = app.oneshot(admin_req).await.unwrap();
        assert_eq!(admin_resp.status(), StatusCode::NOT_FOUND);
    }
}
