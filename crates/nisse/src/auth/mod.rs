pub mod backend;
pub mod csrf;
pub mod key;
pub mod password;
pub mod protection;
pub mod routes;
pub mod session_store;
pub mod templates;

pub use backend::{AuthUser, NisseAuthBackend};
pub use csrf::CsrfService;
pub use key::{generate_secret_token, AuthKeys};
pub use password::PasswordService;
pub use protection::AuthProtection;
pub use routes::{
    auth_router, maybe_slide_session_expiry, render_forbidden_page, AuthState,
    SESSION_COOKIE_NAME, SESSION_INACTIVITY_DAYS,
};
pub use session_store::SqliteSessionStore;

use axum_login::AuthManagerLayerBuilder;
use std::sync::Arc;
use time::Duration;
use tower_sessions::cookie::SameSite;
use tower_sessions::{Expiry, SessionManagerLayer};

pub type NisseAuthSession = axum_login::AuthSession<NisseAuthBackend>;
pub type NisseAuthLayer = axum_login::AuthManagerLayer<NisseAuthBackend, SqliteSessionStore>;

/// Builds the combined `tower-sessions` + `axum-login` middleware layer configured with
/// a cross-subdomain `Secure; HttpOnly; SameSite=Lax` cookie and 30-day sliding inactivity.
pub fn build_auth_layer(
    store: SqliteSessionStore,
    backend: NisseAuthBackend,
    base_domain: &str,
) -> NisseAuthLayer {
    let cookie_domain = base_domain.trim().to_ascii_lowercase();
    let session_layer = SessionManagerLayer::new(store)
        .with_name(SESSION_COOKIE_NAME)
        .with_domain(cookie_domain)
        .with_path("/")
        .with_http_only(true)
        .with_secure(true)
        .with_same_site(SameSite::Lax)
        .with_expiry(Expiry::OnInactivity(Duration::days(SESSION_INACTIVITY_DAYS)));

    AuthManagerLayerBuilder::new(backend, session_layer).build()
}

/// Spawns an hourly background task pruning expired sessions and one-time auth tokens.
pub fn spawn_auth_cleanup(db: nisse_core::Database, protection: Arc<AuthProtection>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tick.tick().await;
            if let Err(err) = db.prune_expired_sessions() {
                tracing::warn!(error = %err, "failed to prune expired sessions/tokens");
            }
            protection.prune_stale();
        }
    });
}
