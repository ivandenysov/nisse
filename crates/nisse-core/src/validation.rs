use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const RESERVED_SLUGS: &[&str] = &["nisse", "admin", "api", "auth", "localhost"];

/// Validates an app slug: 2..=40 chars, lowercase ASCII alphanumeric and hyphens,
/// starting and ending with an alphanumeric character.
pub fn validate_slug(slug: &str) -> Result<()> {
    if slug.len() < 2 || slug.len() > 40 {
        bail!("slug '{slug}' must be between 2 and 40 characters");
    }
    if RESERVED_SLUGS.contains(&slug) {
        bail!("slug '{slug}' is reserved");
    }
    let bytes = slug.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        bail!("slug '{slug}' must start with a lowercase letter or digit");
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        bail!("slug '{slug}' must end with a lowercase letter or digit");
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            bail!("slug '{slug}' may only contain lowercase letters, digits, and hyphens");
        }
    }
    Ok(())
}

/// Verifies that `path` points to a 64-bit little-endian Linux ELF binary matching
/// the current host CPU architecture (`aarch64` or `x86_64`).
pub fn validate_elf_for_host(path: &Path) -> Result<()> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open binary '{}'", path.display()))?;
    let mut header = [0u8; 20];
    file.read_exact(&mut header).with_context(|| {
        format!(
            "binary '{}' is too small to be a valid ELF executable",
            path.display()
        )
    })?;

    if &header[0..4] != b"\x7fELF" {
        bail!(
            "'{}' is not a Linux ELF binary (magic bytes mismatch)",
            path.display()
        );
    }
    if header[4] != 2 {
        bail!("'{}' is not a 64-bit ELF binary", path.display());
    }
    if header[5] != 1 {
        bail!("'{}' is not a little-endian ELF binary", path.display());
    }

    let e_type = u16::from_le_bytes([header[16], header[17]]);
    // ET_EXEC (2) or ET_DYN (3, PIE executable)
    if e_type != 2 && e_type != 3 {
        bail!(
            "'{}' is not an executable ELF file (e_type={})",
            path.display(),
            e_type
        );
    }

    let e_machine = u16::from_le_bytes([header[18], header[19]]);
    let expected_machine: u16 = match std::env::consts::ARCH {
        "aarch64" => 183, // EM_AARCH64
        "x86_64" => 62,   // EM_X86_64
        other => bail!("unsupported host architecture '{other}'"),
    };

    if e_machine != expected_machine {
        let actual_name = match e_machine {
            183 => "aarch64",
            62 => "x86_64",
            _ => "unknown",
        };
        bail!(
            "binary '{}' architecture mismatch: binary is {} (e_machine={}), host is {}",
            path.display(),
            actual_name,
            e_machine,
            std::env::consts::ARCH
        );
    }

    Ok(())
}

/// Validates and normalizes a username: 3..=32 chars, ASCII lowercase letters,
/// digits, hyphens, and underscores, starting with an alphanumeric character.
pub fn validate_username(raw: &str) -> Result<String> {
    let username = raw.trim().to_ascii_lowercase();
    if username.len() < 3 || username.len() > 32 {
        bail!("username must be between 3 and 32 characters");
    }
    let bytes = username.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        bail!("username must start with a letter or digit");
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
            bail!("username may only contain letters, digits, hyphens, and underscores");
        }
    }
    Ok(username)
}

/// Enforces minimum/maximum password length (12..=128 characters).
pub fn validate_password(password: &str) -> Result<()> {
    let len = password.chars().count();
    if len < 12 {
        bail!("password must be at least 12 characters long");
    }
    if len > 128 {
        bail!("password must be at most 128 characters long");
    }
    Ok(())
}

/// Computes the lowercase hex SHA-256 digest of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Computes the lowercase hex SHA-256 digest of a file.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open '{}'", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn slug_validation_rules() {
        assert!(validate_slug("notes").is_ok());
        assert!(validate_slug("www").is_ok());
        assert!(validate_slug("my-app-2").is_ok());
        assert!(validate_slug("a").is_err());
        assert!(validate_slug("-bad").is_err());
        assert!(validate_slug("bad-").is_err());
        assert!(validate_slug("BadCase").is_err());
        assert!(validate_slug("bad_under").is_err());
        assert!(validate_slug("nisse").is_err());
        assert!(validate_slug("auth").is_err());
    }

    #[test]
    fn username_and_password_validation() {
        assert_eq!(validate_username("Alice_1").unwrap(), "alice_1");
        assert_eq!(validate_username("bob-2").unwrap(), "bob-2");
        assert!(validate_username("ab").is_err());
        assert!(validate_username("-bad").is_err());
        assert!(validate_username("bad@mail.com").is_err());

        assert!(validate_password("short").is_err());
        assert!(validate_password("correct-horse-battery-staple").is_ok());
        assert!(validate_password(&"a".repeat(129)).is_err());
    }

    #[test]
    fn elf_validation_accepts_current_binary_and_rejects_garbage() {
        let current_exe = std::env::current_exe().unwrap();
        assert!(validate_elf_for_host(&current_exe).is_ok());

        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"#!/bin/sh\necho hi\n").unwrap();
        assert!(validate_elf_for_host(tmp.path()).is_err());
    }
}
