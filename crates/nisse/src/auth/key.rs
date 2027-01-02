use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

const KEY_FILE_BYTES: usize = 96; // 32B Argon2 pepper + 32B ALTCHA HMAC + 32B ALTCHA key HMAC

/// Host-local cryptographic secrets stored in `<data_root>/auth.key` (`0600`).
#[derive(Clone)]
pub struct AuthKeys {
    pub pepper: [u8; 32],
    pub altcha_hmac_secret: String,
    pub altcha_key_hmac_secret: String,
    pub csrf_hmac_key: [u8; 32],
}

impl AuthKeys {
    /// Loads `<data_root>/auth.key` or creates it atomically with `0600` permissions.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let raw = if path.is_file() {
            let bytes = fs::read(path)
                .with_context(|| format!("failed to read auth key file '{}'", path.display()))?;
            if bytes.len() != KEY_FILE_BYTES {
                bail!(
                    "corrupted auth key file '{}' (expected {} bytes, got {})",
                    path.display(),
                    KEY_FILE_BYTES,
                    bytes.len()
                );
            }
            bytes
        } else {
            let mut bytes = vec![0u8; KEY_FILE_BYTES];
            fill_os_random(&mut bytes)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("failed to create auth key file '{}'", path.display()))?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            bytes
        };

        Ok(Self::from_raw(&raw))
    }

    #[cfg(test)]
    pub fn random_for_tests() -> Self {
        let mut bytes = [0u8; KEY_FILE_BYTES];
        fill_os_random(&mut bytes).expect("OS RNG failed");
        Self::from_raw(&bytes)
    }

    fn from_raw(raw: &[u8]) -> Self {
        let mut pepper = [0u8; 32];
        pepper.copy_from_slice(&raw[0..32]);
        let altcha_hmac_secret = URL_SAFE_NO_PAD.encode(&raw[32..64]);
        let altcha_key_hmac_secret = URL_SAFE_NO_PAD.encode(&raw[64..96]);
        let mut hasher = Sha256::new();
        hasher.update(b"nisse-csrf-key-v1:");
        hasher.update(raw);
        let csrf_hmac_key: [u8; 32] = hasher.finalize().into();
        Self {
            pepper,
            altcha_hmac_secret,
            altcha_key_hmac_secret,
            csrf_hmac_key,
        }
    }
}

/// Generates a 256-bit cryptographically random URL-safe secret token (43 chars).
pub fn generate_secret_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    fill_os_random(&mut bytes)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn fill_os_random(dst: &mut [u8]) -> Result<()> {
    // Use rand's OsRng / ThreadRng backed by OS getrandom syscall
    rand::rng().fill_bytes(dst);
    Ok(())
}
