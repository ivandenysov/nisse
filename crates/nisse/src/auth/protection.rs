use altcha::{
    create_challenge, verify_solution, Challenge, CreateChallengeOptions, Payload,
    VerifySolutionOptions,
};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use rand::Rng;
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::key::AuthKeys;

const CHALLENGE_TTL_SECS: i64 = 300; // 5 minutes
const BASE_POW_COST: u32 = 5_000;
const BASE_POW_MAX_COUNTER: u32 = 12;
const ELEVATED_POW_COST: u32 = 20_000;
const ELEVATED_POW_MIN_COUNTER: u32 = 10;
const ELEVATED_POW_MAX_COUNTER: u32 = 40;

/// Rate-limiting key: exact IPv4 `/32` or IPv6 `/64` subnet prefix
/// (so attackers cannot bypass limits by rotating addresses within a single `/64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpNetKey {
    V4([u8; 4]),
    V6Prefix([u8; 8]),
}

impl From<IpAddr> for IpNetKey {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => {
                // Handle IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) as IPv4 /32
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return Self::V4(v4.octets());
                }
                let octets = v6.octets();
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&octets[0..8]);
                Self::V6Prefix(prefix)
            }
        }
    }
}

struct FailureWindow {
    count: u32,
    last_failure: Instant,
}

struct UserCooldown {
    failures: u32,
    blocked_until: Option<Instant>,
    last_failure: Instant,
}

/// Brute-force & bot defense engine combining:
/// 1. `governor` GCRA IP rate limiting (IPv4 `/32`, IPv6 `/64` prefix)
/// 2. Per-username progressive cooldown after repeated failed logins
/// 3. Self-hosted adaptive `altcha` Proof-of-Work (`PBKDF2/SHA-256`) with single-use replay cache
pub struct AuthProtection {
    ip_limiter: RateLimiter<IpNetKey, DashMapStateStore<IpNetKey>, DefaultClock>,
    challenge_limiter: RateLimiter<IpNetKey, DashMapStateStore<IpNetKey>, DefaultClock>,
    ip_failures: Mutex<HashMap<IpNetKey, FailureWindow>>,
    user_cooldowns: Mutex<HashMap<String, UserCooldown>>,
    spent_challenges: Mutex<HashMap<String, i64>>,
    hmac_secret: String,
    key_hmac_secret: String,
}

impl AuthProtection {
    pub fn new(keys: &AuthKeys) -> Self {
        // Burst 5 auth POSTs, replenish 1 every 15 seconds per IPv4 /32 or IPv6 /64
        let quota = Quota::with_period(Duration::from_secs(15))
            .expect("non-zero period")
            .allow_burst(NonZeroU32::new(5).expect("non-zero burst"));
        // Burst 20 challenge GETs, replenish 1/sec per IPv4 /32 or IPv6 /64
        let challenge_quota = Quota::per_second(NonZeroU32::new(1).expect("non-zero rate"))
            .allow_burst(NonZeroU32::new(20).expect("non-zero burst"));
        Self {
            ip_limiter: RateLimiter::keyed(quota),
            challenge_limiter: RateLimiter::keyed(challenge_quota),
            ip_failures: Mutex::new(HashMap::new()),
            user_cooldowns: Mutex::new(HashMap::new()),
            spent_challenges: Mutex::new(HashMap::new()),
            hmac_secret: keys.altcha_hmac_secret.clone(),
            key_hmac_secret: keys.altcha_key_hmac_secret.clone(),
        }
    }

    /// Checks IP rate limit for `GET /challenge`. Returns `Ok(())` or `Err(retry_after_secs)`.
    pub fn check_challenge_rate_limit(&self, ip: IpAddr) -> std::result::Result<(), u64> {
        let key = IpNetKey::from(ip);
        match self.challenge_limiter.check_key(&key) {
            Ok(()) => Ok(()),
            Err(not_until) => {
                let wait = not_until
                    .wait_time_from(DefaultClock::default().now())
                    .as_secs()
                    .max(1);
                Err(wait)
            }
        }
    }

    /// Checks IP rate limit. Returns `Ok(())` or `Err(retry_after_secs)`.
    pub fn check_ip_rate_limit(&self, ip: IpAddr) -> std::result::Result<(), u64> {
        let key = IpNetKey::from(ip);
        match self.ip_limiter.check_key(&key) {
            Ok(()) => Ok(()),
            Err(not_until) => {
                let wait = not_until
                    .wait_time_from(DefaultClock::default().now())
                    .as_secs()
                    .max(1);
                Err(wait)
            }
        }
    }

    /// Checks whether a username is currently in progressive cooldown.
    pub fn is_username_throttled(&self, username: &str) -> bool {
        let norm = username.trim().to_ascii_lowercase();
        let guard = self.user_cooldowns.lock().unwrap();
        if let Some(state) = guard.get(&norm) {
            if let Some(until) = state.blocked_until {
                return Instant::now() < until;
            }
        }
        false
    }

    /// Records a failed login attempt for both the peer IP subnet and username.
    pub fn record_auth_failure(&self, ip: IpAddr, username: Option<&str>) {
        let now = Instant::now();
        let key = IpNetKey::from(ip);
        {
            let mut map = self.ip_failures.lock().unwrap();
            let entry = map.entry(key).or_insert(FailureWindow {
                count: 0,
                last_failure: now,
            });
            if now.duration_since(entry.last_failure) > Duration::from_secs(900) {
                entry.count = 0;
            }
            entry.count = entry.count.saturating_add(1);
            entry.last_failure = now;
        }

        if let Some(u) = username {
            let norm = u.trim().to_ascii_lowercase();
            let mut map = self.user_cooldowns.lock().unwrap();
            let entry = map.entry(norm).or_insert(UserCooldown {
                failures: 0,
                blocked_until: None,
                last_failure: now,
            });
            if now.duration_since(entry.last_failure) > Duration::from_secs(1800) {
                entry.failures = 0;
            }
            entry.failures = entry.failures.saturating_add(1);
            entry.last_failure = now;
            if entry.failures >= 5 {
                let backoff_secs = match entry.failures {
                    5 => 30,
                    6 => 60,
                    7 => 300,
                    _ => 900,
                };
                entry.blocked_until = Some(now + Duration::from_secs(backoff_secs));
            }
        }
    }

    /// Clears failure counters after a successful login.
    pub fn record_auth_success(&self, ip: IpAddr, username: &str) {
        let key = IpNetKey::from(ip);
        self.ip_failures.lock().unwrap().remove(&key);
        let norm = username.trim().to_ascii_lowercase();
        self.user_cooldowns.lock().unwrap().remove(&norm);
    }

    /// Clears username cooldown (called on CLI password reset).
    pub fn clear_username_cooldown(&self, username: &str) {
        let norm = username.trim().to_ascii_lowercase();
        self.user_cooldowns.lock().unwrap().remove(&norm);
    }

    /// Creates a signed ALTCHA PoW v2 challenge (`PBKDF2/SHA-256`), raising difficulty
    /// automatically when `ip`'s subnet has 2+ recent auth failures.
    pub fn create_pow_challenge(&self, ip: IpAddr) -> Result<Challenge> {
        let elevated = self.is_ip_elevated(ip);
        let (cost, counter) = if elevated {
            let c = rand::rng().random_range(ELEVATED_POW_MIN_COUNTER..=ELEVATED_POW_MAX_COUNTER);
            (ELEVATED_POW_COST, c)
        } else {
            let c = rand::rng().random_range(1..=BASE_POW_MAX_COUNTER);
            (BASE_POW_COST, c)
        };

        let expires_at = Utc::now().timestamp() + CHALLENGE_TTL_SECS;
        let challenge = create_challenge(CreateChallengeOptions {
            algorithm: "PBKDF2/SHA-256".to_string(),
            cost,
            counter: Some(counter),
            key_length: 32,
            key_prefix_length: Some(8),
            expires_at: Some(expires_at),
            hmac_signature_secret: Some(self.hmac_secret.clone()),
            hmac_key_signature_secret: Some(self.key_hmac_secret.clone()),
            ..Default::default()
        })
        .map_err(|e| anyhow::anyhow!("failed to create ALTCHA challenge: {e}"))?;

        Ok(challenge)
    }

    /// Verifies a base64-encoded JSON ALTCHA `Payload`, rejecting invalid signatures,
    /// expired challenges, wrong solutions, and replayed challenge signatures.
    pub fn verify_pow_payload(&self, payload_b64: &str) -> Result<()> {
        if payload_b64.trim().is_empty() {
            bail!("missing proof-of-work verification payload");
        }
        let raw = STANDARD
            .decode(payload_b64.trim())
            .context("invalid base64 proof-of-work payload")?;
        let payload: Payload =
            serde_json::from_slice(&raw).context("malformed JSON proof-of-work payload")?;

        let sig = payload
            .challenge
            .signature
            .clone()
            .context("proof-of-work challenge missing signature")?;

        let mut opts = VerifySolutionOptions::new(
            &payload.challenge,
            &payload.solution,
            &self.hmac_secret,
        );
        opts.hmac_key_signature_secret = Some(self.key_hmac_secret.clone());

        let res = verify_solution(opts)
            .map_err(|e| anyhow::anyhow!("proof-of-work verification error: {e}"))?;
        if res.expired {
            bail!("verification challenge expired; please try again");
        }
        if !res.verified {
            bail!("invalid verification challenge; please try again");
        }

        // Single-use replay check
        let now = Utc::now().timestamp();
        let expires_at = payload
            .challenge
            .parameters
            .expires_at
            .unwrap_or(now + CHALLENGE_TTL_SECS);
        let mut spent = self.spent_challenges.lock().unwrap();
        if spent.contains_key(&sig) {
            bail!("verification challenge already used; please try again");
        }
        spent.insert(sig, expires_at);
        Ok(())
    }

    pub fn prune_stale(&self) {
        let now_inst = Instant::now();
        self.ip_failures
            .lock()
            .unwrap()
            .retain(|_, w| now_inst.duration_since(w.last_failure) <= Duration::from_secs(1800));
        self.user_cooldowns
            .lock()
            .unwrap()
            .retain(|_, u| now_inst.duration_since(u.last_failure) <= Duration::from_secs(3600));
        let now_ts = Utc::now().timestamp();
        self.spent_challenges
            .lock()
            .unwrap()
            .retain(|_, exp| *exp > now_ts);
        self.ip_limiter.retain_recent();
    }

    fn is_ip_elevated(&self, ip: IpAddr) -> bool {
        let key = IpNetKey::from(ip);
        let guard = self.ip_failures.lock().unwrap();
        guard.get(&key).is_some_and(|w| {
            w.count >= 2 && Instant::now().duration_since(w.last_failure) <= Duration::from_secs(900)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use altcha::{solve_challenge, SolveChallengeOptions};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ipv6_addresses_in_same_64_share_rate_limit_bucket() {
        let keys = AuthKeys::random_for_tests();
        let prot = AuthProtection::new(&keys);

        let ip1 = IpAddr::V6("2001:db8:abcd:1234::1".parse::<Ipv6Addr>().unwrap());
        let ip2 = IpAddr::V6("2001:db8:abcd:1234::ffff:99".parse::<Ipv6Addr>().unwrap());
        let ip_other = IpAddr::V6("2001:db8:abcd:5678::1".parse::<Ipv6Addr>().unwrap());

        assert_eq!(IpNetKey::from(ip1), IpNetKey::from(ip2));
        assert_ne!(IpNetKey::from(ip1), IpNetKey::from(ip_other));

        // Exhaust burst of 5 across ip1 & ip2 in the same /64
        for i in 0..5 {
            let ip = if i % 2 == 0 { ip1 } else { ip2 };
            assert!(prot.check_ip_rate_limit(ip).is_ok());
        }
        // 6th attempt from another address in the same /64 is rejected!
        assert!(prot.check_ip_rate_limit(ip2).is_err());
        // Separate /64 is unaffected
        assert!(prot.check_ip_rate_limit(ip_other).is_ok());
    }

    #[test]
    fn username_progressive_cooldown_and_reset() {
        let keys = AuthKeys::random_for_tests();
        let prot = AuthProtection::new(&keys);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

        for _ in 0..4 {
            prot.record_auth_failure(ip, Some("alice"));
            assert!(!prot.is_username_throttled("alice"));
        }
        // 5th consecutive failure triggers cooldown
        prot.record_auth_failure(ip, Some("alice"));
        assert!(prot.is_username_throttled("alice"));

        prot.clear_username_cooldown("alice");
        assert!(!prot.is_username_throttled("alice"));
    }

    #[test]
    fn altcha_pow_roundtrip_adaptive_difficulty_and_replay_rejection() {
        let keys = AuthKeys::random_for_tests();
        let prot = AuthProtection::new(&keys);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

        let ch = prot.create_pow_challenge(ip).unwrap();
        assert_eq!(ch.parameters.cost, BASE_POW_COST);

        let sol = solve_challenge(SolveChallengeOptions::new(&ch))
            .unwrap()
            .expect("solution should be found");
        let payload = Payload {
            challenge: ch,
            solution: sol,
        };
        let encoded = STANDARD.encode(serde_json::to_vec(&payload).unwrap());

        // First verification passes
        assert!(prot.verify_pow_payload(&encoded).is_ok());
        // Replay of exact same payload is rejected
        assert!(prot.verify_pow_payload(&encoded).is_err());

        // After 2 failures from IP, PoW difficulty escalates
        prot.record_auth_failure(ip, None);
        prot.record_auth_failure(ip, None);
        let harder = prot.create_pow_challenge(ip).unwrap();
        assert_eq!(harder.parameters.cost, ELEVATED_POW_COST);
    }
}
