use anyhow::{anyhow, Result};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use nisse_core::validate_password;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Production Argon2id parameters:
/// - 64 MiB memory-hard (`65536 KiB`)
/// - 3 iterations
/// - 1 lane (caps per-hash memory strictly to 64 MiB)
/// - 32-byte (256-bit) output on BLAKE2b-512 core (128-bit post-quantum security)
pub const PROD_MEMORY_KIB: u32 = 65_536;
pub const PROD_ITERATIONS: u32 = 3;
pub const PROD_PARALLELISM: u32 = 1;
pub const PROD_OUTPUT_LEN: usize = 32;
const MAX_CONCURRENT_HASHES: usize = 4;

#[derive(Clone)]
pub struct PasswordService {
    pepper: Arc<[u8; 32]>,
    params: Params,
    dummy_hash: Arc<String>,
    semaphore: Arc<Semaphore>,
}

impl PasswordService {
    pub fn new(pepper: [u8; 32]) -> Result<Self> {
        let params = Params::new(
            PROD_MEMORY_KIB,
            PROD_ITERATIONS,
            PROD_PARALLELISM,
            Some(PROD_OUTPUT_LEN),
        )
        .map_err(|e| anyhow!("invalid Argon2id params: {e}"))?;
        Self::with_params(pepper, params)
    }

    pub fn with_params(pepper: [u8; 32], params: Params) -> Result<Self> {
        let argon = Argon2::new_with_secret(&pepper, Algorithm::Argon2id, Version::V0x13, params.clone())
            .map_err(|e| anyhow!("failed to initialize Argon2id: {e}"))?;
        let dummy = argon
            .hash_password(b"nisse-constant-time-dummy-password")
            .map_err(|e| anyhow!("failed to compute dummy Argon2id hash: {e}"))?
            .to_string();
        Ok(Self {
            pepper: Arc::new(pepper),
            params,
            dummy_hash: Arc::new(dummy),
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_HASHES)),
        })
    }

    /// Light-weight params for fast unit tests (production always uses `new()`).
    #[cfg(test)]
    pub fn fast_for_tests(pepper: [u8; 32]) -> Self {
        let params = Params::new(4096, 1, 1, Some(32)).unwrap();
        Self::with_params(pepper, params).unwrap()
    }

    pub async fn hash_password(&self, password: String) -> Result<String> {
        validate_password(&password)?;
        let _permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("password hasher closed"))?;
        let pepper = self.pepper.clone();
        let params = self.params.clone();

        tokio::task::spawn_blocking(move || {
            let argon =
                Argon2::new_with_secret(&*pepper, Algorithm::Argon2id, Version::V0x13, params)
                    .map_err(|e| anyhow!("Argon2id init error: {e}"))?;
            argon
                .hash_password(password.as_bytes())
                .map(|h| h.to_string())
                .map_err(|e| anyhow!("Argon2id hash error: {e}"))
        })
        .await?
    }

    /// Constant-time verification: even when `stored_hash` is `None` (unknown username),
    /// runs a full Argon2id verification against `dummy_hash` so timing never leaks
    /// whether a username exists.
    pub async fn verify_password(
        &self,
        password: String,
        stored_hash: Option<String>,
    ) -> Result<bool> {
        let _permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("password verifier closed"))?;
        let pepper = self.pepper.clone();
        let params = self.params.clone();
        let has_real = stored_hash.is_some();
        let target_hash = stored_hash.unwrap_or_else(|| (*self.dummy_hash).clone());

        tokio::task::spawn_blocking(move || {
            let parsed = match PasswordHash::new(&target_hash) {
                Ok(p) => p,
                Err(_) => return Ok(false),
            };
            let argon =
                Argon2::new_with_secret(&*pepper, Algorithm::Argon2id, Version::V0x13, params)
                    .map_err(|e| anyhow!("Argon2id init error: {e}"))?;
            let ok = argon.verify_password(password.as_bytes(), &parsed).is_ok();
            Ok(has_real && ok)
        })
        .await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn production_argon2id_with_pepper_verifies_and_rejects_wrong_pepper() {
        let pepper_a = [0x11u8; 32];
        let pepper_b = [0x22u8; 32];
        let svc_a = PasswordService::new(pepper_a).unwrap();
        let svc_b = PasswordService::new(pepper_b).unwrap();

        let pw = "correct-horse-battery-staple".to_string();
        let hash = svc_a.hash_password(pw.clone()).await.unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));

        assert!(svc_a.verify_password(pw.clone(), Some(hash.clone())).await.unwrap());
        assert!(!svc_a.verify_password("wrong-password-123".into(), Some(hash.clone())).await.unwrap());
        // Stolen DB hash cannot verify with a different server pepper
        assert!(!svc_b.verify_password(pw.clone(), Some(hash)).await.unwrap());
        // Unknown user still runs dummy verification and returns false
        assert!(!svc_a.verify_password(pw, None).await.unwrap());
    }
}
