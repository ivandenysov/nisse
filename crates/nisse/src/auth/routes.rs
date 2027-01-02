use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, PRAGMA, REFERRER_POLICY,
    RETRY_AFTER, SET_COOKIE, STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use nisse_core::{sha256_hex, validate_password, validate_username, AuthTokenKind, Database};
use rand::RngCore;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use tower_sessions::{Expiry, Session};
use tracing::{info, warn};

use super::backend::{AuthUser, Credentials};
use super::csrf::{verify_strict_same_origin, CsrfService};
use super::password::PasswordService;
use super::protection::AuthProtection;
use super::templates;
use super::NisseAuthSession;

pub const SESSION_COOKIE_NAME: &str = "nisse_session";
pub const SESSION_INACTIVITY_DAYS: i64 = 30;
const SESSION_SLIDE_THRESHOLD_DAYS: i64 = 29;
const AUTH_MAX_BODY_BYTES: usize = 16 * 1024; // 16 KiB

pub const HSTS_HEADER_VALUE: &str = "max-age=31536000; includeSubDomains";
const PERMISSIONS_POLICY_VALUE: &str =
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()";
const NOSCRIPT_CSP: &str =
    "default-src 'none'; style-src 'self'; script-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";

#[derive(Clone)]
pub struct AuthState {
    pub db: Database,
    pub passwords: PasswordService,
    pub protection: Arc<AuthProtection>,
    pub csrf: CsrfService,
    pub base_domain: String,
}

#[derive(Deserialize)]
struct LoginQuery {
    next: Option<String>,
    notice: Option<String>,
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    next: String,
    #[serde(default)]
    altcha: String,
    #[serde(default)]
    csrf_token: String,
}

#[derive(Deserialize)]
struct InviteForm {
    username: String,
    password: String,
    confirm: String,
    #[serde(default)]
    altcha: String,
    #[serde(default)]
    csrf_token: String,
}

#[derive(Deserialize)]
struct ResetForm {
    password: String,
    confirm: String,
    #[serde(default)]
    altcha: String,
    #[serde(default)]
    csrf_token: String,
}

#[derive(Deserialize)]
struct LogoutForm {
    #[serde(default)]
    csrf_token: String,
}

/// Builds the hardened Axum router mounted on `Host: auth.<base_domain>`.
pub fn auth_router(state: AuthState) -> Router {
    Router::new()
        .route("/", get(get_root))
        .route("/login", get(get_login).post(post_login))
        .route("/logout", post(post_logout))
        .route("/invite/{token}", get(get_invite).post(post_invite))
        .route("/reset/{token}", get(get_reset).post(post_reset))
        .route("/challenge", get(get_challenge))
        .route("/static/{file}", get(get_static))
        .with_state(state)
        .layer(DefaultBodyLimit::max(AUTH_MAX_BODY_BYTES))
        .layer(middleware::from_fn(apply_auth_security_headers))
}

/// Attaches the baseline security headers to every response from `auth.<domain>`
/// (HTML pages, JSON `/challenge`, static assets, `404`s, `413`s, and `303` redirects).
async fn apply_auth_security_headers(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    insert_baseline_security_headers(resp.headers_mut());
    resp
}

fn insert_baseline_security_headers(h: &mut HeaderMap) {
    h.insert(
        STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static(HSTS_HEADER_VALUE),
    );
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY_VALUE),
    );
    h.insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow"),
    );
    if !h.contains_key(CACHE_CONTROL) {
        h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    }
}

/// Refreshes a signed-in session's 30-day inactivity timer at most once per 24 hours
/// so normal browsing slides the session forward without writing SQLite on every asset.
pub fn maybe_slide_session_expiry(session: &Session) {
    let threshold = OffsetDateTime::now_utc() + Duration::days(SESSION_SLIDE_THRESHOLD_DAYS);
    if session.expiry_date() < threshold {
        session.set_expiry(Some(Expiry::OnInactivity(Duration::days(
            SESSION_INACTIVITY_DAYS,
        ))));
    }
}

/// Validates `?next=` redirect targets so `auth.<domain>` never redirects off-site.
/// Accepts only `https://<base_domain>[/...]` or `https://<slug>.<base_domain>[/...]`.
pub fn is_safe_next_url(next: &str, base_domain: &str) -> bool {
    let trimmed = next.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return false;
    };
    if rest.contains('@') || rest.contains('\\') || rest.contains('\r') || rest.contains('\n') {
        return false;
    }
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let base = base_domain.trim().to_ascii_lowercase();
    if host == base {
        return true;
    }
    let suffix = format!(".{base}");
    if let Some(sub) = host.strip_suffix(&suffix) {
        return !sub.is_empty() && !sub.contains('.') && sub != "auth";
    }
    false
}

/// Renders the `403 Forbidden` page served on `<slug>.<domain>` for signed-in users
/// without access. Uses a compile-time SHA-256 CSP hash for its inline `<style>` and
/// `script-src 'none'` (zero `'unsafe-inline'`, no `/static/*` route hijacking on apps).
pub fn render_forbidden_page(domain: &str, slug: &str, username: &str) -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        Html(templates::render_forbidden(domain, slug, username)),
    )
        .into_response();
    let h = resp.headers_mut();
    insert_baseline_security_headers(h);
    let csp = format!(
        "default-src 'none'; style-src {}; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
        templates::css_csp_hash()
    );
    if let Ok(val) = HeaderValue::from_str(&csp) {
        h.insert(CONTENT_SECURITY_POLICY, val);
    }
    resp
}

fn pow_csp_header(base_domain: &str) -> HeaderValue {
    let base = base_domain.trim().to_ascii_lowercase();
    let csp = format!(
        "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self' https://{base} https://*.{base}; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
    );
    HeaderValue::from_str(&csp).expect("ASCII domain produces valid CSP header")
}

fn pow_html_response(
    status: StatusCode,
    base_domain: &str,
    csrf_cookie: HeaderValue,
    body: String,
) -> Response {
    let mut resp = (status, Html(body)).into_response();
    let h = resp.headers_mut();
    h.insert(CONTENT_SECURITY_POLICY, pow_csp_header(base_domain));
    h.append(SET_COOKIE, csrf_cookie);
    resp
}

fn noscript_html_response(
    status: StatusCode,
    csrf_cookie: Option<HeaderValue>,
    body: String,
) -> Response {
    let mut resp = (status, Html(body)).into_response();
    let h = resp.headers_mut();
    h.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(NOSCRIPT_CSP),
    );
    if let Some(cookie) = csrf_cookie {
        h.append(SET_COOKIE, cookie);
    }
    resp
}

fn csrf_rejected_response(reason: &str) -> Response {
    warn!(reason = %reason, "rejected auth POST due to CSRF check");
    noscript_html_response(
        StatusCode::FORBIDDEN,
        None,
        templates::render_message(
            "Forbidden",
            "Request blocked",
            "Invalid or expired form token. Go back, reload the page, and try again.",
        ),
    )
}

fn rate_limited_response(retry_after_secs: u64) -> Response {
    let mut resp = noscript_html_response(
        StatusCode::TOO_MANY_REQUESTS,
        None,
        templates::render_message(
            "Too many requests",
            "Too many attempts",
            &format!("Please wait {retry_after_secs} seconds and try again."),
        ),
    );
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(RETRY_AFTER, val);
    }
    resp
}

async fn get_static(Path(file): Path<String>) -> Response {
    if file == templates::css_filename() {
        let mut resp = (StatusCode::OK, templates::AUTH_CSS).into_response();
        let h = resp.headers_mut();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/css; charset=utf-8"),
        );
        h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
        return resp;
    }
    if file == templates::js_filename() {
        let mut resp = (StatusCode::OK, templates::ALTCHA_JS).into_response();
        let h = resp.headers_mut();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        );
        h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
        return resp;
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn get_root(
    State(state): State<AuthState>,
    headers: HeaderMap,
    auth: NisseAuthSession,
) -> Response {
    if let Some(user) = auth.user().await {
        let (csrf_token, csrf_cookie) = state.csrf.issue_or_reuse(&headers, "logout", &user.id);
        noscript_html_response(
            StatusCode::OK,
            Some(csrf_cookie),
            templates::render_signed_in_home(
                &state.base_domain,
                &user.username,
                user.is_admin,
                &csrf_token,
            ),
        )
    } else {
        Redirect::to("/login").into_response()
    }
}

async fn get_challenge(
    State(state): State<AuthState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if let Err(wait) = state.protection.check_challenge_rate_limit(peer.ip()) {
        return rate_limited_response(wait);
    }
    match state.protection.create_pow_challenge(peer.ip()) {
        Ok(challenge) => (StatusCode::OK, Json(challenge)).into_response(),
        Err(err) => {
            warn!(error = %err, "failed to create ALTCHA challenge");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn get_login(
    State(state): State<AuthState>,
    headers: HeaderMap,
    auth: NisseAuthSession,
    Query(query): Query<LoginQuery>,
) -> Response {
    let safe_next = query
        .next
        .as_deref()
        .filter(|n| is_safe_next_url(n, &state.base_domain))
        .unwrap_or("");

    if auth.user().await.is_some() {
        let dest = if safe_next.is_empty() { "/" } else { safe_next };
        return Redirect::to(dest).into_response();
    }

    let notice = match query.notice.as_deref() {
        Some("reset_ok") => Some("Password updated. Sign in with your new password."),
        Some("logged_out") => Some("You have been signed out."),
        _ => None,
    };

    let (csrf_token, csrf_cookie) = state.csrf.issue_or_reuse(&headers, "login", "anon");
    pow_html_response(
        StatusCode::OK,
        &state.base_domain,
        csrf_cookie,
        templates::render_login(&state.base_domain, safe_next, &csrf_token, None, notice),
    )
}

async fn post_login(
    State(state): State<AuthState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    auth: NisseAuthSession,
    Form(form): Form<LoginForm>,
) -> Response {
    let expected_origin = format!("https://auth.{}", state.base_domain);
    if let Err(reason) =
        state
            .csrf
            .verify(&headers, &expected_origin, &form.csrf_token, "login", "anon")
    {
        return csrf_rejected_response(reason);
    }

    let safe_next = if is_safe_next_url(&form.next, &state.base_domain) {
        form.next.as_str()
    } else {
        ""
    };

    if let Err(wait) = state.protection.check_ip_rate_limit(peer.ip()) {
        return rate_limited_response(wait);
    }

    let (csrf_token, csrf_cookie) = state.csrf.issue_or_reuse(&headers, "login", "anon");

    if let Err(err) = state.protection.verify_pow_payload(&form.altcha) {
        state.protection.record_auth_failure(peer.ip(), None);
        return pow_html_response(
            StatusCode::BAD_REQUEST,
            &state.base_domain,
            csrf_cookie,
            templates::render_login(
                &state.base_domain,
                safe_next,
                &csrf_token,
                Some(&err.to_string()),
                None,
            ),
        );
    }

    if state.protection.is_username_throttled(&form.username) {
        state
            .protection
            .record_auth_failure(peer.ip(), Some(&form.username));
        return pow_html_response(
            StatusCode::TOO_MANY_REQUESTS,
            &state.base_domain,
            csrf_cookie,
            templates::render_login(
                &state.base_domain,
                safe_next,
                &csrf_token,
                Some("Too many failed attempts. Please wait a moment and try again."),
                None,
            ),
        );
    }

    let creds = Credentials {
        username: form.username.clone(),
        password: form.password,
    };

    match auth.authenticate(creds).await {
        Ok(Some(user)) => {
            if let Err(err) = auth.login(&user).await {
                warn!(error = %err, "failed to create session on login");
                return pow_html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &state.base_domain,
                    csrf_cookie,
                    templates::render_login(
                        &state.base_domain,
                        safe_next,
                        &csrf_token,
                        Some("Internal session error; please try again."),
                        None,
                    ),
                );
            }
            state
                .protection
                .record_auth_success(peer.ip(), &user.username);
            info!(username = %user.username, "user signed in");
            let dest = if safe_next.is_empty() { "/" } else { safe_next };
            Redirect::to(dest).into_response()
        }
        Ok(None) => {
            state
                .protection
                .record_auth_failure(peer.ip(), Some(&form.username));
            pow_html_response(
                StatusCode::UNAUTHORIZED,
                &state.base_domain,
                csrf_cookie,
                templates::render_login(
                    &state.base_domain,
                    safe_next,
                    &csrf_token,
                    Some("Invalid username or password."),
                    None,
                ),
            )
        }
        Err(err) => {
            warn!(error = %err, "authentication backend error");
            pow_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &state.base_domain,
                csrf_cookie,
                templates::render_login(
                    &state.base_domain,
                    safe_next,
                    &csrf_token,
                    Some("Authentication error; please try again."),
                    None,
                ),
            )
        }
    }
}

async fn post_logout(
    State(state): State<AuthState>,
    headers: HeaderMap,
    auth: NisseAuthSession,
    Form(form): Form<LogoutForm>,
) -> Response {
    let expected_origin = format!("https://auth.{}", state.base_domain);
    match auth.user().await {
        Some(user) => {
            if let Err(reason) = state.csrf.verify(
                &headers,
                &expected_origin,
                &form.csrf_token,
                "logout",
                &user.id,
            ) {
                return csrf_rejected_response(reason);
            }
        }
        None => {
            if let Err(reason) = verify_strict_same_origin(&headers, &expected_origin) {
                return csrf_rejected_response(reason);
            }
        }
    }

    let _ = auth.logout().await;
    let mut resp = (StatusCode::SEE_OTHER, [(LOCATION, "/login?notice=logged_out")]).into_response();
    let h = resp.headers_mut();
    h.insert(
        HeaderName::from_static("clear-site-data"),
        HeaderValue::from_static("\"cache\""),
    );
    h.append(
        SET_COOKIE,
        HeaderValue::from_static(
            "__Host-nisse_csrf=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
        ),
    );
    resp
}

async fn get_invite(
    State(state): State<AuthState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Response {
    if let Err(wait) = state.protection.check_challenge_rate_limit(peer.ip()) {
        return rate_limited_response(wait);
    }

    let token_hash = sha256_hex(token.as_bytes());
    match state.db.get_valid_token(&token_hash, AuthTokenKind::Invite) {
        Ok(Some(rec)) => {
            let purpose = format!("invite:{token_hash}");
            let (csrf_token, csrf_cookie) = state.csrf.issue_or_reuse(&headers, &purpose, "anon");
            pow_html_response(
                StatusCode::OK,
                &state.base_domain,
                csrf_cookie,
                templates::render_invite(&state.base_domain, &token, &csrf_token, rec.is_admin, None),
            )
        }
        _ => noscript_html_response(
            StatusCode::NOT_FOUND,
            None,
            templates::render_message(
                "Invalid invite link",
                "Invite link invalid or expired",
                "Ask an administrator to generate a new link with `nisse user create`.",
            ),
        ),
    }
}

async fn post_invite(
    State(state): State<AuthState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
    auth: NisseAuthSession,
    session: Session,
    Form(form): Form<InviteForm>,
) -> Response {
    let token_hash = sha256_hex(token.as_bytes());
    let purpose = format!("invite:{token_hash}");
    let expected_origin = format!("https://auth.{}", state.base_domain);

    if let Err(reason) =
        state
            .csrf
            .verify(&headers, &expected_origin, &form.csrf_token, &purpose, "anon")
    {
        return csrf_rejected_response(reason);
    }

    if let Err(wait) = state.protection.check_ip_rate_limit(peer.ip()) {
        return rate_limited_response(wait);
    }

    let rec = match state.db.get_valid_token(&token_hash, AuthTokenKind::Invite) {
        Ok(Some(r)) => r,
        _ => {
            return noscript_html_response(
                StatusCode::NOT_FOUND,
                None,
                templates::render_message(
                    "Invalid invite link",
                    "Invite link invalid or expired",
                    "Ask an administrator to generate a new link with `nisse user create`.",
                ),
            );
        }
    };

    let (csrf_token, csrf_cookie) = state.csrf.issue_or_reuse(&headers, &purpose, "anon");

    if let Err(err) = state.protection.verify_pow_payload(&form.altcha) {
        state.protection.record_auth_failure(peer.ip(), None);
        return pow_html_response(
            StatusCode::BAD_REQUEST,
            &state.base_domain,
            csrf_cookie,
            templates::render_invite(
                &state.base_domain,
                &token,
                &csrf_token,
                rec.is_admin,
                Some(&err.to_string()),
            ),
        );
    }

    let username = match validate_username(&form.username) {
        Ok(u) => u,
        Err(err) => {
            return pow_html_response(
                StatusCode::BAD_REQUEST,
                &state.base_domain,
                csrf_cookie,
                templates::render_invite(
                    &state.base_domain,
                    &token,
                    &csrf_token,
                    rec.is_admin,
                    Some(&err.to_string()),
                ),
            );
        }
    };

    if form.password != form.confirm {
        return pow_html_response(
            StatusCode::BAD_REQUEST,
            &state.base_domain,
            csrf_cookie,
            templates::render_invite(
                &state.base_domain,
                &token,
                &csrf_token,
                rec.is_admin,
                Some("Passwords do not match."),
            ),
        );
    }

    if let Err(err) = validate_password(&form.password) {
        return pow_html_response(
            StatusCode::BAD_REQUEST,
            &state.base_domain,
            csrf_cookie,
            templates::render_invite(
                &state.base_domain,
                &token,
                &csrf_token,
                rec.is_admin,
                Some(&err.to_string()),
            ),
        );
    }

    let pw_hash = match state.passwords.hash_password(form.password).await {
        Ok(h) => h,
        Err(err) => {
            warn!(error = %err, "failed to hash password during invite");
            return pow_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &state.base_domain,
                csrf_cookie,
                templates::render_invite(
                    &state.base_domain,
                    &token,
                    &csrf_token,
                    rec.is_admin,
                    Some("Internal error; please try again."),
                ),
            );
        }
    };

    let user_id = new_user_id();
    let user_rec = match state
        .db
        .consume_invite_and_create_user(&token_hash, &user_id, &username, &pw_hash)
    {
        Ok(u) => u,
        Err(err) => {
            let msg = err.to_string();
            let safe_msg = if msg.contains("already taken") || msg.contains("already exists") {
                "That username is already taken."
            } else if msg.contains("invalid") || msg.contains("expired") {
                "Invite link invalid or expired."
            } else {
                warn!(error = %err, "unexpected error creating user from invite");
                "Could not create account; please try again."
            };
            return pow_html_response(
                StatusCode::BAD_REQUEST,
                &state.base_domain,
                csrf_cookie,
                templates::render_invite(
                    &state.base_domain,
                    &token,
                    &csrf_token,
                    rec.is_admin,
                    Some(safe_msg),
                ),
            );
        }
    };

    // Always rotate session ID when signing in a newly created account
    if auth.user().await.is_some() {
        let _ = auth.logout().await;
    }
    let _ = session.cycle_id().await;
    let user = AuthUser::from(user_rec);
    let _ = auth.login(&user).await;
    info!(username = %user.username, is_admin = user.is_admin, "user account created via invite");
    Redirect::to("/").into_response()
}

async fn get_reset(
    State(state): State<AuthState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Response {
    if let Err(wait) = state.protection.check_challenge_rate_limit(peer.ip()) {
        return rate_limited_response(wait);
    }

    let token_hash = sha256_hex(token.as_bytes());
    let rec = match state.db.get_valid_token(&token_hash, AuthTokenKind::Reset) {
        Ok(Some(r)) => r,
        _ => {
            return noscript_html_response(
                StatusCode::NOT_FOUND,
                None,
                templates::render_message(
                    "Invalid reset link",
                    "Reset link invalid or expired",
                    "Ask an administrator to run `nisse user reset-password <username>`.",
                ),
            );
        }
    };

    let username = rec
        .user_id
        .as_deref()
        .and_then(|id| state.db.get_user_by_id(id).ok().flatten())
        .map(|u| u.username)
        .unwrap_or_else(|| "your account".to_string());

    let purpose = format!("reset:{token_hash}");
    let (csrf_token, csrf_cookie) = state.csrf.issue_or_reuse(&headers, &purpose, "anon");
    pow_html_response(
        StatusCode::OK,
        &state.base_domain,
        csrf_cookie,
        templates::render_reset(&state.base_domain, &token, &csrf_token, &username, None),
    )
}

async fn post_reset(
    State(state): State<AuthState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
    Form(form): Form<ResetForm>,
) -> Response {
    let token_hash = sha256_hex(token.as_bytes());
    let purpose = format!("reset:{token_hash}");
    let expected_origin = format!("https://auth.{}", state.base_domain);

    if let Err(reason) =
        state
            .csrf
            .verify(&headers, &expected_origin, &form.csrf_token, &purpose, "anon")
    {
        return csrf_rejected_response(reason);
    }

    if let Err(wait) = state.protection.check_ip_rate_limit(peer.ip()) {
        return rate_limited_response(wait);
    }

    let rec = match state.db.get_valid_token(&token_hash, AuthTokenKind::Reset) {
        Ok(Some(r)) => r,
        _ => {
            return noscript_html_response(
                StatusCode::NOT_FOUND,
                None,
                templates::render_message(
                    "Invalid reset link",
                    "Reset link invalid or expired",
                    "Ask an administrator to run `nisse user reset-password <username>`.",
                ),
            );
        }
    };

    let username = rec
        .user_id
        .as_deref()
        .and_then(|id| state.db.get_user_by_id(id).ok().flatten())
        .map(|u| u.username)
        .unwrap_or_else(|| "your account".to_string());

    let (csrf_token, csrf_cookie) = state.csrf.issue_or_reuse(&headers, &purpose, "anon");

    if let Err(err) = state.protection.verify_pow_payload(&form.altcha) {
        state.protection.record_auth_failure(peer.ip(), None);
        return pow_html_response(
            StatusCode::BAD_REQUEST,
            &state.base_domain,
            csrf_cookie,
            templates::render_reset(
                &state.base_domain,
                &token,
                &csrf_token,
                &username,
                Some(&err.to_string()),
            ),
        );
    }

    if form.password != form.confirm {
        return pow_html_response(
            StatusCode::BAD_REQUEST,
            &state.base_domain,
            csrf_cookie,
            templates::render_reset(
                &state.base_domain,
                &token,
                &csrf_token,
                &username,
                Some("Passwords do not match."),
            ),
        );
    }

    if let Err(err) = validate_password(&form.password) {
        return pow_html_response(
            StatusCode::BAD_REQUEST,
            &state.base_domain,
            csrf_cookie,
            templates::render_reset(
                &state.base_domain,
                &token,
                &csrf_token,
                &username,
                Some(&err.to_string()),
            ),
        );
    }

    let pw_hash = match state.passwords.hash_password(form.password).await {
        Ok(h) => h,
        Err(err) => {
            warn!(error = %err, "failed to hash password during reset");
            return pow_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &state.base_domain,
                csrf_cookie,
                templates::render_reset(
                    &state.base_domain,
                    &token,
                    &csrf_token,
                    &username,
                    Some("Internal error; please try again."),
                ),
            );
        }
    };

    match state
        .db
        .consume_reset_and_update_password(&token_hash, &pw_hash)
    {
        Ok(user) => {
            state.protection.clear_username_cooldown(&user.username);
            info!(username = %user.username, "password reset completed");
            Redirect::to("/login?notice=reset_ok").into_response()
        }
        Err(err) => {
            warn!(error = %err, "failed to complete password reset");
            pow_html_response(
                StatusCode::BAD_REQUEST,
                &state.base_domain,
                csrf_cookie,
                templates::render_reset(
                    &state.base_domain,
                    &token,
                    &csrf_token,
                    &username,
                    Some("Reset link invalid or expired."),
                ),
            )
        }
    }
}

fn new_user_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("usr_{hex}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::csrf::CSRF_COOKIE_NAME;
    use super::super::{
        build_auth_layer, generate_secret_token, AuthKeys, NisseAuthBackend, SqliteSessionStore,
    };
    use altcha::{solve_challenge, Payload, SolveChallengeOptions};
    use axum::http::header::{COOKIE, HOST, ORIGIN};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use http_body_util::BodyExt;
    use std::net::{IpAddr, Ipv4Addr};
    use tower::ServiceExt;

    fn extract_set_cookie_pair(resp: &Response, name: &str) -> Option<(String, String)> {
        let prefix = format!("{name}=");
        for val in resp.headers().get_all(SET_COOKIE) {
            let s = val.to_str().ok()?;
            let pair = s.split(';').next()?.trim();
            if let Some(v) = pair.strip_prefix(&prefix) {
                return Some((pair.to_string(), v.to_string()));
            }
        }
        None
    }

    #[test]
    fn open_redirect_protection_for_next_param() {
        assert!(is_safe_next_url("https://example.com/", "example.com"));
        assert!(is_safe_next_url("https://notes.example.com/a?b=1", "example.com"));
        assert!(!is_safe_next_url("https://auth.example.com/login", "example.com"));
        assert!(!is_safe_next_url("http://example.com/", "example.com"));
        assert!(!is_safe_next_url("https://evil.com/", "example.com"));
        assert!(!is_safe_next_url("https://example.com.evil.com/", "example.com"));
        assert!(!is_safe_next_url("https://example.com@evil.com/", "example.com"));
        assert!(!is_safe_next_url("//evil.com", "example.com"));
    }

    #[tokio::test]
    async fn full_invite_login_logout_reset_and_csrf_hardening_flow() {
        let db = Database::open_in_memory().unwrap();
        let keys = AuthKeys::random_for_tests();
        let passwords = PasswordService::fast_for_tests(keys.pepper);
        let protection = Arc::new(AuthProtection::new(&keys));
        let store = SqliteSessionStore::new(db.clone());
        let backend = NisseAuthBackend::new(db.clone(), passwords.clone());
        let layer = build_auth_layer(store, backend, "example.com");

        let state = AuthState {
            db: db.clone(),
            passwords,
            protection: protection.clone(),
            csrf: CsrfService::new(keys.csrf_hmac_key),
            base_domain: "example.com".to_string(),
        };
        let app = auth_router(state).layer(layer);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 54321);

        let solve_pow = || {
            let ch = protection.create_pow_challenge(peer.ip()).unwrap();
            let sol = solve_challenge(SolveChallengeOptions::new(&ch))
                .unwrap()
                .unwrap();
            STANDARD.encode(serde_json::to_vec(&Payload { challenge: ch, solution: sol }).unwrap())
        };

        // 0. Static assets served with immutable caching & nosniff, unknown path -> 404
        let mut css_req = Request::builder()
            .uri(templates::css_href())
            .header(HOST, "auth.example.com")
            .body(Body::empty())
            .unwrap();
        css_req.extensions_mut().insert(ConnectInfo(peer));
        let css_resp = app.clone().oneshot(css_req).await.unwrap();
        assert_eq!(css_resp.status(), StatusCode::OK);
        assert_eq!(css_resp.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(css_resp.headers()[CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("immutable"));

        let mut js_req = Request::builder()
            .uri(templates::js_src())
            .header(HOST, "auth.example.com")
            .body(Body::empty())
            .unwrap();
        js_req.extensions_mut().insert(ConnectInfo(peer));
        let js_resp = app.clone().oneshot(js_req).await.unwrap();
        assert_eq!(js_resp.status(), StatusCode::OK);

        let mut bad_static = Request::builder()
            .uri("/static/nope.js")
            .header(HOST, "auth.example.com")
            .body(Body::empty())
            .unwrap();
        bad_static.extensions_mut().insert(ConnectInfo(peer));
        assert_eq!(app.clone().oneshot(bad_static).await.unwrap().status(), StatusCode::NOT_FOUND);

        // 1. CLI generates invite token; GET /invite/{token} issues __Host-nisse_csrf & strict CSP
        let raw_invite = generate_secret_token().unwrap();
        db.create_invite_token(&sha256_hex(raw_invite.as_bytes()), true, 3600)
            .unwrap();

        let mut get_inv = Request::builder()
            .uri(format!("/invite/{raw_invite}"))
            .header(HOST, "auth.example.com")
            .body(Body::empty())
            .unwrap();
        get_inv.extensions_mut().insert(ConnectInfo(peer));
        let get_inv_resp = app.clone().oneshot(get_inv).await.unwrap();
        assert_eq!(get_inv_resp.status(), StatusCode::OK);

        // Verify hardening headers & zero unsafe-inline CSP
        let csp = get_inv_resp.headers()[CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(!csp.contains("unsafe-inline"));
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("style-src 'self'"));
        assert!(csp.contains("form-action 'self' https://example.com https://*.example.com"));
        assert_eq!(get_inv_resp.headers()[STRICT_TRANSPORT_SECURITY], HSTS_HEADER_VALUE);
        assert_eq!(get_inv_resp.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(get_inv_resp.headers()["cross-origin-opener-policy"], "same-origin");
        assert_eq!(get_inv_resp.headers()["cross-origin-resource-policy"], "same-origin");
        assert_eq!(get_inv_resp.headers()["x-robots-tag"], "noindex, nofollow");

        let (inv_csrf_cookie, inv_csrf_val) =
            extract_set_cookie_pair(&get_inv_resp, CSRF_COOKIE_NAME).expect("CSRF cookie set");

        // 1b. POST without CSRF token is rejected with 403
        let mut bad_csrf = Request::builder()
            .method("POST")
            .uri(format!("/invite/{raw_invite}"))
            .header(HOST, "auth.example.com")
            .header(ORIGIN, "https://auth.example.com")
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from("username=ivan&password=super-secret-password-1&confirm=super-secret-password-1"))
            .unwrap();
        bad_csrf.extensions_mut().insert(ConnectInfo(peer));
        assert_eq!(app.clone().oneshot(bad_csrf).await.unwrap().status(), StatusCode::FORBIDDEN);

        // 1c. POST from compromised sibling app (`Sec-Fetch-Site: same-site`) is rejected with 403
        let mut same_site_req = Request::builder()
            .method("POST")
            .uri(format!("/invite/{raw_invite}"))
            .header(HOST, "auth.example.com")
            .header(ORIGIN, "https://auth.example.com")
            .header("sec-fetch-site", "same-site")
            .header(COOKIE, &inv_csrf_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf_token={}&username=ivan&password=x&confirm=x", urlencoding::encode(&inv_csrf_val))))
            .unwrap();
        same_site_req.extensions_mut().insert(ConnectInfo(peer));
        assert_eq!(app.clone().oneshot(same_site_req).await.unwrap().status(), StatusCode::FORBIDDEN);

        // 2. Valid POST /invite/{token} creates account and sets nisse_session
        let pow = solve_pow();
        let body = format!(
            "csrf_token={}&username=ivan&password=super-secret-password-1&confirm=super-secret-password-1&altcha={}",
            urlencoding::encode(&inv_csrf_val),
            urlencoding::encode(&pow)
        );
        let mut req = Request::builder()
            .method("POST")
            .uri(format!("/invite/{raw_invite}"))
            .header(HOST, "auth.example.com")
            .header(ORIGIN, "https://auth.example.com")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, &inv_csrf_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));

        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let (session_pair, first_session_id) =
            extract_set_cookie_pair(&resp, SESSION_COOKIE_NAME).expect("session cookie set");
        let full_sess_hdr = resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|s| s.starts_with("nisse_session="))
            .unwrap();
        assert!(full_sess_hdr.contains("HttpOnly"));
        assert!(full_sess_hdr.contains("Secure"));
        assert!(full_sess_hdr.contains("SameSite=Lax"));
        assert!(full_sess_hdr.contains("Domain=example.com"));

        // 3. Replaying invite token returns 404 with script-src 'none'
        let mut replay_req = Request::builder()
            .method("GET")
            .uri(format!("/invite/{raw_invite}"))
            .header(HOST, "auth.example.com")
            .body(Body::empty())
            .unwrap();
        replay_req.extensions_mut().insert(ConnectInfo(peer));
        let replay_resp = app.clone().oneshot(replay_req).await.unwrap();
        assert_eq!(replay_resp.status(), StatusCode::NOT_FOUND);
        assert!(replay_resp.headers()[CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("script-src 'none'"));

        // 4. Signed-in GET / shows account page with script-src 'none' and CSRF-protected logout
        let mut home_req = Request::builder()
            .method("GET")
            .uri("/")
            .header(HOST, "auth.example.com")
            .header(COOKIE, &session_pair)
            .body(Body::empty())
            .unwrap();
        home_req.extensions_mut().insert(ConnectInfo(peer));
        let home_resp = app.clone().oneshot(home_req).await.unwrap();
        assert_eq!(home_resp.status(), StatusCode::OK);
        assert!(home_resp.headers()[CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("script-src 'none'"));
        let (logout_csrf_cookie, logout_csrf_val) =
            extract_set_cookie_pair(&home_resp, CSRF_COOKIE_NAME).expect("logout CSRF cookie");
        let html = String::from_utf8(home_resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(html.contains("ivan"));

        // 4b. Cross-origin logout attempt from sibling app is rejected with 403
        let mut bad_logout = Request::builder()
            .method("POST")
            .uri("/logout")
            .header(HOST, "auth.example.com")
            .header(ORIGIN, "https://notes.example.com")
            .header("sec-fetch-site", "same-site")
            .header(COOKIE, format!("{session_pair}; {logout_csrf_cookie}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf_token={}", urlencoding::encode(&logout_csrf_val))))
            .unwrap();
        bad_logout.extensions_mut().insert(ConnectInfo(peer));
        assert_eq!(app.clone().oneshot(bad_logout).await.unwrap().status(), StatusCode::FORBIDDEN);

        // 4c. Creating a second account via invite while signed in rotates session ID!
        let raw_invite2 = generate_secret_token().unwrap();
        db.create_invite_token(&sha256_hex(raw_invite2.as_bytes()), false, 3600)
            .unwrap();
        let mut get_inv2 = Request::builder()
            .uri(format!("/invite/{raw_invite2}"))
            .header(HOST, "auth.example.com")
            .header(COOKIE, &session_pair)
            .body(Body::empty())
            .unwrap();
        get_inv2.extensions_mut().insert(ConnectInfo(peer));
        let get_inv2_resp = app.clone().oneshot(get_inv2).await.unwrap();
        let (inv2_csrf_cookie, inv2_csrf_val) =
            extract_set_cookie_pair(&get_inv2_resp, CSRF_COOKIE_NAME).unwrap();

        let pow_inv2 = solve_pow();
        let mut post_inv2 = Request::builder()
            .method("POST")
            .uri(format!("/invite/{raw_invite2}"))
            .header(HOST, "auth.example.com")
            .header(ORIGIN, "https://auth.example.com")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, format!("{session_pair}; {inv2_csrf_cookie}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "csrf_token={}&username=bob&password=second-secret-password-9&confirm=second-secret-password-9&altcha={}",
                urlencoding::encode(&inv2_csrf_val),
                urlencoding::encode(&pow_inv2)
            )))
            .unwrap();
        post_inv2.extensions_mut().insert(ConnectInfo(peer));
        let post_inv2_resp = app.clone().oneshot(post_inv2).await.unwrap();
        assert_eq!(post_inv2_resp.status(), StatusCode::SEE_OTHER);
        let (bob_session_pair, bob_session_id) =
            extract_set_cookie_pair(&post_inv2_resp, SESSION_COOKIE_NAME).unwrap();
        assert_ne!(bob_session_id, first_session_id, "session ID must rotate on invite");

        // Valid same-origin logout clears cache and signs out bob
        let mut bob_home = Request::builder()
            .uri("/")
            .header(HOST, "auth.example.com")
            .header(COOKIE, &bob_session_pair)
            .body(Body::empty())
            .unwrap();
        bob_home.extensions_mut().insert(ConnectInfo(peer));
        let bob_home_resp = app.clone().oneshot(bob_home).await.unwrap();
        let (bob_logout_cookie, bob_logout_val) =
            extract_set_cookie_pair(&bob_home_resp, CSRF_COOKIE_NAME).unwrap();
        let mut ok_logout = Request::builder()
            .method("POST")
            .uri("/logout")
            .header(HOST, "auth.example.com")
            .header(ORIGIN, "https://auth.example.com")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, format!("{bob_session_pair}; {bob_logout_cookie}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf_token={}", urlencoding::encode(&bob_logout_val))))
            .unwrap();
        ok_logout.extensions_mut().insert(ConnectInfo(peer));
        let logout_resp = app.clone().oneshot(ok_logout).await.unwrap();
        assert_eq!(logout_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(logout_resp.headers()["clear-site-data"], "\"cache\"");

        // 5. CLI password reset revokes active session immediately & completes with CSRF
        let raw_reset = generate_secret_token().unwrap();
        db.create_reset_token("ivan", &sha256_hex(raw_reset.as_bytes()), 3600)
            .unwrap();

        let mut get_rst = Request::builder()
            .uri(format!("/reset/{raw_reset}"))
            .header(HOST, "auth.example.com")
            .body(Body::empty())
            .unwrap();
        get_rst.extensions_mut().insert(ConnectInfo(peer));
        let get_rst_resp = app.clone().oneshot(get_rst).await.unwrap();
        assert_eq!(get_rst_resp.status(), StatusCode::OK);
        let (rst_csrf_cookie, rst_csrf_val) =
            extract_set_cookie_pair(&get_rst_resp, CSRF_COOKIE_NAME).unwrap();

        let pow2 = solve_pow();
        let reset_body = format!(
            "csrf_token={}&password=brand-new-secret-password-2&confirm=brand-new-secret-password-2&altcha={}",
            urlencoding::encode(&rst_csrf_val),
            urlencoding::encode(&pow2)
        );
        let mut reset_req = Request::builder()
            .method("POST")
            .uri(format!("/reset/{raw_reset}"))
            .header(HOST, "auth.example.com")
            .header(ORIGIN, "https://auth.example.com")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, &rst_csrf_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(reset_body))
            .unwrap();
        reset_req.extensions_mut().insert(ConnectInfo(peer));
        let reset_resp = app.clone().oneshot(reset_req).await.unwrap();
        assert_eq!(reset_resp.status(), StatusCode::SEE_OTHER);

        // 6. Sign in with new password (GET /login -> CSRF -> POST /login)
        let mut get_login = Request::builder()
            .uri("/login?next=https%3A%2F%2Fnotes.example.com%2F")
            .header(HOST, "auth.example.com")
            .body(Body::empty())
            .unwrap();
        get_login.extensions_mut().insert(ConnectInfo(peer));
        let get_login_resp = app.clone().oneshot(get_login).await.unwrap();
        let (login_csrf_cookie, login_csrf_val) =
            extract_set_cookie_pair(&get_login_resp, CSRF_COOKIE_NAME).unwrap();

        let pow3 = solve_pow();
        let login_body = format!(
            "csrf_token={}&username=ivan&password=brand-new-secret-password-2&next=https%3A%2F%2Fnotes.example.com%2F&altcha={}",
            urlencoding::encode(&login_csrf_val),
            urlencoding::encode(&pow3)
        );
        let mut login_req = Request::builder()
            .method("POST")
            .uri("/login")
            .header(HOST, "auth.example.com")
            .header(ORIGIN, "https://auth.example.com")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, &login_csrf_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(login_body))
            .unwrap();
        login_req.extensions_mut().insert(ConnectInfo(peer));
        let login_resp = app.clone().oneshot(login_req).await.unwrap();
        assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(login_resp.headers()[LOCATION], "https://notes.example.com/");

        // 7. Oversized POST (> 16 KiB) rejected with 413 Payload Too Large
        let huge = "a".repeat(20 * 1024);
        let mut big_req = Request::builder()
            .method("POST")
            .uri("/login")
            .header(HOST, "auth.example.com")
            .header(ORIGIN, "https://auth.example.com")
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("username={huge}&password=x")))
            .unwrap();
        big_req.extensions_mut().insert(ConnectInfo(peer));
        let big_resp = app.oneshot(big_req).await.unwrap();
        assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
