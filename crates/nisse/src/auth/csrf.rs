use axum::http::header::{COOKIE, ORIGIN};
use axum::http::{HeaderMap, HeaderValue};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Host-locked CSRF cookie (`__Host-` enforces `Secure`, `Path=/`, and NO `Domain=`,
/// preventing compromised `<slug>.<domain>` apps from reading or overwriting it).
pub const CSRF_COOKIE_NAME: &str = "__Host-nisse_csrf";
const CSRF_TTL_SECS: i64 = 3600;
const CSRF_REUSE_MIN_REMAINING_SECS: i64 = 900;
const CSRF_MAX_FUTURE_SKEW_SECS: i64 = 60;

#[derive(Clone)]
pub struct CsrfService {
    key: [u8; 32],
}

impl CsrfService {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// Reuses an existing valid CSRF cookie for `(purpose, subject)` if it has >=15m left
    /// (so concurrent tabs don't clobber each other), otherwise issues a fresh token.
    pub fn issue_or_reuse(
        &self,
        headers: &HeaderMap,
        purpose: &str,
        subject: &str,
    ) -> (String, HeaderValue) {
        if let Some(existing) = extract_csrf_cookie(headers) {
            if self.verify_token_with_min_remaining(
                existing,
                purpose,
                subject,
                CSRF_REUSE_MIN_REMAINING_SECS,
            ) {
                return (existing.to_string(), Self::cookie_header(existing));
            }
        }
        let token = self.issue(purpose, subject);
        let cookie = Self::cookie_header(&token);
        (token, cookie)
    }

    /// Issues a brand-new signed CSRF token bound to `(purpose, subject)`.
    pub fn issue(&self, purpose: &str, subject: &str) -> String {
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
        let issued = Utc::now().timestamp();
        let tag = self.compute_tag(purpose, subject, &nonce_b64, issued);
        let tag_b64 = URL_SAFE_NO_PAD.encode(tag);
        format!("{nonce_b64}.{issued}.{tag_b64}")
    }

    pub fn cookie_header(token: &str) -> HeaderValue {
        HeaderValue::from_str(&format!(
            "{CSRF_COOKIE_NAME}={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={CSRF_TTL_SECS}"
        ))
        .expect("CSRF cookie value is strictly ASCII")
    }

    /// Verifies BOTH strict same-origin Fetch Metadata / `Origin` headers AND the
    /// signed double-submit `__Host-nisse_csrf` cookie + form token.
    pub fn verify(
        &self,
        headers: &HeaderMap,
        expected_origin: &str,
        form_token: &str,
        purpose: &str,
        subject: &str,
    ) -> Result<(), &'static str> {
        verify_strict_same_origin(headers, expected_origin)?;

        let cookie_val = extract_csrf_cookie(headers).ok_or("missing CSRF cookie")?;
        let trimmed_form = form_token.trim();
        if trimmed_form.is_empty() {
            return Err("missing CSRF token");
        }
        if !bool::from(cookie_val.as_bytes().ct_eq(trimmed_form.as_bytes())) {
            return Err("CSRF token mismatch");
        }

        if !self.verify_token_with_min_remaining(trimmed_form, purpose, subject, 0) {
            return Err("invalid or expired CSRF token");
        }

        Ok(())
    }

    fn verify_token_with_min_remaining(
        &self,
        token: &str,
        purpose: &str,
        subject: &str,
        min_remaining_secs: i64,
    ) -> bool {
        let mut parts = token.split('.');
        let (Some(nonce_b64), Some(issued_str), Some(tag_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };

        let Ok(issued) = issued_str.parse::<i64>() else {
            return false;
        };
        let now = Utc::now().timestamp();
        if issued > now + CSRF_MAX_FUTURE_SKEW_SECS {
            return false;
        }
        let remaining = (issued + CSRF_TTL_SECS) - now;
        if remaining < min_remaining_secs {
            return false;
        }

        let Ok(provided_tag) = URL_SAFE_NO_PAD.decode(tag_b64) else {
            return false;
        };
        if provided_tag.len() != 32 {
            return false;
        }

        let expected_tag = self.compute_tag(purpose, subject, nonce_b64, issued);
        bool::from(expected_tag.as_slice().ct_eq(&provided_tag))
    }

    fn compute_tag(&self, purpose: &str, subject: &str, nonce_b64: &str, issued: i64) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key size");
        mac.update(purpose.as_bytes());
        mac.update(b"\0");
        mac.update(subject.as_bytes());
        mac.update(b"\0");
        mac.update(nonce_b64.as_bytes());
        mac.update(b"\0");
        mac.update(issued.to_string().as_bytes());
        mac.finalize().into_bytes().into()
    }
}

/// Strict same-origin check:
/// - At least one of `Origin` or `Sec-Fetch-Site` MUST be present.
/// - If `Origin` is present, it MUST match `expected_origin` exactly (case-insensitive).
/// - If `Sec-Fetch-Site` is present, it MUST be `"same-origin"` (rejects `"same-site"` from
///   untrusted `<slug>.<domain>` apps as well as `"cross-site"`).
pub fn verify_strict_same_origin(
    headers: &HeaderMap,
    expected_origin: &str,
) -> Result<(), &'static str> {
    let origin = headers.get(ORIGIN).and_then(|v| v.to_str().ok());
    let fetch_site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());

    if origin.is_none() && fetch_site.is_none() {
        return Err("missing Origin and Sec-Fetch-Site headers");
    }
    if let Some(o) = origin {
        if !o.eq_ignore_ascii_case(expected_origin) {
            return Err("Origin header mismatch");
        }
    }
    if let Some(s) = fetch_site {
        if s != "same-origin" {
            return Err("Sec-Fetch-Site must be same-origin");
        }
    }
    Ok(())
}

pub fn extract_csrf_cookie(headers: &HeaderMap) -> Option<&str> {
    for raw in headers.get_all(COOKIE).iter().filter_map(|v| v.to_str().ok()) {
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((name, val)) = trimmed.split_once('=') {
                if name.trim() == CSRF_COOKIE_NAME {
                    return Some(val.trim());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with(origin: Option<&str>, fetch_site: Option<&str>, cookie: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(o) = origin {
            h.insert(ORIGIN, HeaderValue::from_str(o).unwrap());
        }
        if let Some(s) = fetch_site {
            h.insert("sec-fetch-site", HeaderValue::from_str(s).unwrap());
        }
        if let Some(c) = cookie {
            h.insert(
                COOKIE,
                HeaderValue::from_str(&format!("{CSRF_COOKIE_NAME}={c}")).unwrap(),
            );
        }
        h
    }

    #[test]
    fn csrf_double_submit_and_strict_origin_checks() {
        let svc = CsrfService::new([7u8; 32]);
        let token = svc.issue("login", "anon");
        let cookie_hdr = CsrfService::cookie_header(&token).to_str().unwrap().to_string();
        assert!(cookie_hdr.starts_with("__Host-nisse_csrf="));
        assert!(cookie_hdr.contains("HttpOnly"));
        assert!(cookie_hdr.contains("Secure"));
        assert!(cookie_hdr.contains("SameSite=Strict"));
        assert!(cookie_hdr.contains("Path=/"));
        assert!(!cookie_hdr.contains("Domain="));

        // Valid request succeeds
        let ok_hdrs = headers_with(
            Some("https://auth.example.com"),
            Some("same-origin"),
            Some(&token),
        );
        assert!(svc
            .verify(&ok_hdrs, "https://auth.example.com", &token, "login", "anon")
            .is_ok());

        // Compromised sibling app (`same-site`) is rejected even with valid token
        let same_site = headers_with(
            Some("https://auth.example.com"),
            Some("same-site"),
            Some(&token),
        );
        assert!(svc
            .verify(&same_site, "https://auth.example.com", &token, "login", "anon")
            .is_err());

        // Missing both Origin and Sec-Fetch-Site is rejected
        let no_meta = headers_with(None, None, Some(&token));
        assert!(svc
            .verify(&no_meta, "https://auth.example.com", &token, "login", "anon")
            .is_err());

        // Cross-purpose replay (login token used on logout) is rejected
        assert!(svc
            .verify(&ok_hdrs, "https://auth.example.com", &token, "logout", "anon")
            .is_err());

        // Cross-subject replay is rejected
        assert!(svc
            .verify(&ok_hdrs, "https://auth.example.com", &token, "login", "usr_1")
            .is_err());

        // Tampered token or mismatched cookie/form is rejected
        let other = svc.issue("login", "anon");
        assert!(svc
            .verify(&ok_hdrs, "https://auth.example.com", &other, "login", "anon")
            .is_err());

        // Expired token is rejected
        let old_ts = Utc::now().timestamp() - CSRF_TTL_SECS - 10;
        let old_tag = URL_SAFE_NO_PAD.encode(svc.compute_tag("login", "anon", "abc", old_ts));
        let expired = format!("abc.{old_ts}.{old_tag}");
        let exp_hdrs = headers_with(
            Some("https://auth.example.com"),
            Some("same-origin"),
            Some(&expired),
        );
        assert!(svc
            .verify(&exp_hdrs, "https://auth.example.com", &expired, "login", "anon")
            .is_err());
    }
}
