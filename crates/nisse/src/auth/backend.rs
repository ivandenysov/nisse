use axum_login::{AuthnBackend, AuthzBackend, UserId};
use nisse_core::{Database, UserRecord};
use std::collections::HashSet;
use std::fmt;

use super::password::PasswordService;

#[derive(Clone)]
pub struct AuthUser {
    pub id: String,
    pub username: String,
    password_hash: String,
    pub is_admin: bool,
}

impl fmt::Debug for AuthUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthUser")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("is_admin", &self.is_admin)
            .finish_non_exhaustive()
    }
}

impl From<UserRecord> for AuthUser {
    fn from(r: UserRecord) -> Self {
        Self {
            id: r.id,
            username: r.username,
            password_hash: r.password_hash,
            is_admin: r.is_admin,
        }
    }
}

impl axum_login::AuthUser for AuthUser {
    type Id = String;

    fn id(&self) -> Self::Id {
        self.id.clone()
    }

    /// Binding the session hash to the Argon2id PHC string ensures any password reset
    /// automatically invalidates stale sessions even as a second line of defense.
    fn session_auth_hash(&self) -> &[u8] {
        self.password_hash.as_bytes()
    }
}

#[derive(Debug, Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct AuthBackendError(pub String);

#[derive(Clone)]
pub struct NisseAuthBackend {
    db: Database,
    passwords: PasswordService,
}

impl NisseAuthBackend {
    pub fn new(db: Database, passwords: PasswordService) -> Self {
        Self { db, passwords }
    }
}

impl AuthnBackend for NisseAuthBackend {
    type User = AuthUser;
    type Credentials = Credentials;
    type Error = AuthBackendError;

    async fn authenticate(
        &self,
        creds: Self::Credentials,
    ) -> Result<Option<Self::User>, Self::Error> {
        let user_opt = self
            .db
            .get_user_by_username(&creds.username)
            .map_err(|e| AuthBackendError(e.to_string()))?;

        let stored_hash = user_opt.as_ref().map(|u| u.password_hash.clone());
        let valid = self
            .passwords
            .verify_password(creds.password, stored_hash)
            .await
            .map_err(|e| AuthBackendError(e.to_string()))?;

        if valid {
            Ok(user_opt.map(AuthUser::from))
        } else {
            Ok(None)
        }
    }

    async fn get_user(&self, user_id: &UserId<Self>) -> Result<Option<Self::User>, Self::Error> {
        let rec = self
            .db
            .get_user_by_id(user_id)
            .map_err(|e| AuthBackendError(e.to_string()))?;
        Ok(rec.map(AuthUser::from))
    }
}

impl AuthzBackend for NisseAuthBackend {
    type Permission = String; // App slug

    async fn get_user_permissions(
        &self,
        user: &Self::User,
    ) -> Result<HashSet<Self::Permission>, Self::Error> {
        let slugs = self
            .db
            .list_user_granted_slugs(&user.id)
            .map_err(|e| AuthBackendError(e.to_string()))?;
        Ok(slugs.into_iter().collect())
    }

    async fn has_perm(
        &self,
        user: &Self::User,
        perm: Self::Permission,
    ) -> Result<bool, Self::Error> {
        if user.is_admin {
            return Ok(true);
        }
        self.db
            .user_has_app_access(&user.id, &perm)
            .map_err(|e| AuthBackendError(e.to_string()))
    }
}
