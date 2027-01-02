use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;

const WILDCARD_PROBE_LABEL: &str = "nisse-dns-probe-7f3a";
const PUBLIC_IP_TIMEOUT: Duration = Duration::from_millis(1500);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ServerIps {
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResolvedHost {
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DnsSnapshot {
    pub apex: ResolvedHost,
    pub auth: ResolvedHost,
    pub wildcard: ResolvedHost,
}

/// Checks whether DNS for `domain` (apex `@`, `auth`, and wildcard `*`) points to this server.
///
/// Returns `Some(warning_text)` when records are missing or point elsewhere, or `None` when
/// everything matches (or when `--bind` is loopback). Never returns an error or blocks setup.
pub async fn check_domain_dns(domain: &str, bind: IpAddr) -> Option<String> {
    if bind.is_loopback() {
        return None;
    }

    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let (server, snapshot) = tokio::join!(detect_server_ips(bind), resolve_domain_snapshot(&domain));

    let issues = evaluate_dns(&domain, &server, &snapshot);
    if issues.is_empty() {
        None
    } else {
        Some(format_dns_warning(&domain, &server, &issues))
    }
}

/// Detects this server's public IPv4 and IPv6 addresses.
///
/// Uses `--bind` if a specific global IP was given; otherwise inspects local interfaces via
/// `getifaddrs` first (0 ms on direct-IP VPSes) and falls back to lightweight public IP echo
/// lookups for NATed cloud hosts (e.g. EC2/GCP) when a family has no local global address.
async fn detect_server_ips(bind: IpAddr) -> ServerIps {
    if !bind.is_unspecified() {
        let mut ips = ServerIps::default();
        match bind {
            IpAddr::V4(v4) if is_global_v4(v4) => ips.v4.push(v4),
            IpAddr::V6(v6) if is_global_v6(v6) => ips.v6.push(v6),
            _ => {}
        }
        return ips;
    }

    let mut ips = detect_local_public_ips();

    let need_v4 = ips.v4.is_empty();
    let need_v6 = ips.v6.is_empty();
    if need_v4 || need_v6 {
        let (ext_v4, ext_v6) = tokio::join!(
            async {
                if need_v4 {
                    fetch_public_v4().await
                } else {
                    None
                }
            },
            async {
                if need_v6 {
                    fetch_public_v6().await
                } else {
                    None
                }
            }
        );
        if let Some(v4) = ext_v4 {
            ips.v4.push(v4);
        }
        if let Some(v6) = ext_v6 {
            ips.v6.push(v6);
        }
    }

    ips
}

/// Reads global (non-private, non-loopback, non-link-local) IPs directly from OS interfaces.
pub fn detect_local_public_ips() -> ServerIps {
    let mut ips = ServerIps::default();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();

    // SAFETY: `getifaddrs` populates `head` with a linked list of `ifaddrs` freed below.
    let rc = unsafe { libc::getifaddrs(&mut head) };
    if rc != 0 || head.is_null() {
        return ips;
    }

    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node in the list returned by `getifaddrs`.
        let ifa = unsafe { &*cur };
        let flags = ifa.ifa_flags;
        let is_up = (flags & libc::IFF_UP as u32) != 0;
        let is_loopback = (flags & libc::IFF_LOOPBACK as u32) != 0;

        if is_up && !is_loopback && !ifa.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` is non-null; `sa_family` determines concrete sockaddr layout.
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if family == libc::AF_INET {
                let sin = ifa.ifa_addr as *const libc::sockaddr_in;
                // SAFETY: family == AF_INET guarantees `sockaddr_in` layout.
                let addr = Ipv4Addr::from(unsafe { (*sin).sin_addr.s_addr }.to_ne_bytes());
                if is_global_v4(addr) && !ips.v4.contains(&addr) {
                    ips.v4.push(addr);
                }
            } else if family == libc::AF_INET6 {
                let sin6 = ifa.ifa_addr as *const libc::sockaddr_in6;
                // SAFETY: family == AF_INET6 guarantees `sockaddr_in6` layout.
                let addr = Ipv6Addr::from(unsafe { (*sin6).sin6_addr.s6_addr });
                if is_global_v6(addr) && !ips.v6.contains(&addr) {
                    ips.v6.push(addr);
                }
            }
        }
        cur = ifa.ifa_next;
    }

    // SAFETY: `head` was returned by a successful `getifaddrs` call.
    unsafe { libc::freeifaddrs(head) };
    ips
}

async fn fetch_public_v4() -> Option<Ipv4Addr> {
    let body = fetch_plain_http("api4.ipify.org", true).await?;
    let ip: Ipv4Addr = body.trim().parse().ok()?;
    is_global_v4(ip).then_some(ip)
}

async fn fetch_public_v6() -> Option<Ipv6Addr> {
    let body = fetch_plain_http("api6.ipify.org", false).await?;
    let ip: Ipv6Addr = body.trim().parse().ok()?;
    is_global_v6(ip).then_some(ip)
}

async fn fetch_plain_http(host: &str, want_v4: bool) -> Option<String> {
    timeout(PUBLIC_IP_TIMEOUT, async {
        let addrs = lookup_host((host, 80)).await.ok()?;
        let target: SocketAddr = addrs.into_iter().find(|a| a.is_ipv4() == want_v4)?;
        let mut stream = TcpStream::connect(target).await.ok()?;
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: nisse\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.ok()?;

        let mut buf = Vec::with_capacity(512);
        let mut limited = stream.take(1024);
        limited.read_to_end(&mut buf).await.ok()?;

        let text = String::from_utf8_lossy(&buf);
        let (_, body) = text.split_once("\r\n\r\n")?;
        Some(body.trim().to_string())
    })
    .await
    .ok()
    .flatten()
}

async fn resolve_domain_snapshot(domain: &str) -> DnsSnapshot {
    let auth_host = format!("auth.{domain}");
    let wildcard_host = format!("{WILDCARD_PROBE_LABEL}.{domain}");

    let (apex, auth, wildcard) = tokio::join!(
        resolve_one(domain),
        resolve_one(&auth_host),
        resolve_one(&wildcard_host),
    );

    DnsSnapshot {
        apex,
        auth,
        wildcard,
    }
}

async fn resolve_one(host: &str) -> ResolvedHost {
    let mut out = ResolvedHost::default();
    let Ok(Ok(addrs)) = timeout(DNS_LOOKUP_TIMEOUT, lookup_host((host, 443))).await else {
        return out;
    };

    for sa in addrs {
        match sa.ip() {
            IpAddr::V4(v4) if !out.v4.contains(&v4) => out.v4.push(v4),
            IpAddr::V6(v6) if !out.v6.contains(&v6) => out.v6.push(v6),
            _ => {}
        }
    }
    out
}

/// Returns true for globally routable unicast IPv4 addresses.
pub fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b); // 100.64.0.0/10
    let is_benchmark = a == 198 && (b == 18 || b == 19); // 198.18.0.0/15
    let is_ietf_proto = a == 192 && b == 0 && c == 0; // 192.0.0.0/24
    let is_reserved = a >= 240; // 240.0.0.0/4

    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && !is_cgnat
        && !is_benchmark
        && !is_ietf_proto
        && !is_reserved
}

/// Returns true for globally routable unicast IPv6 addresses.
pub fn is_global_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let is_ula = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
    let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32
    let is_v4_mapped = ip.to_ipv4_mapped().is_some();

    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_ula
        && !is_link_local
        && !is_doc
        && !is_v4_mapped
}

/// Compares resolved DNS records against this server's public IPs and returns human-readable issues.
pub fn evaluate_dns(domain: &str, server: &ServerIps, dns: &DnsSnapshot) -> Vec<String> {
    let mut issues = Vec::new();
    let auth_host = format!("auth.{domain}");
    let wildcard_label = format!("*.{domain}");

    if !server.v4.is_empty() {
        check_v4(&mut issues, domain, &dns.apex.v4, &server.v4);
        check_v4(&mut issues, &wildcard_label, &dns.wildcard.v4, &server.v4);
        // Only call out `auth.<domain>` separately if wildcard succeeded but `auth` specifically overrides it
        if dns.wildcard.v4.iter().any(|ip| server.v4.contains(ip))
            && !dns.auth.v4.iter().any(|ip| server.v4.contains(ip))
        {
            check_v4(&mut issues, &auth_host, &dns.auth.v4, &server.v4);
        }
    } else if !server.v6.is_empty() {
        // IPv6-only server: warn about stale A records that would misroute IPv4 clients
        warn_stale_v4(&mut issues, domain, &dns.apex.v4);
        warn_stale_v4(&mut issues, &wildcard_label, &dns.wildcard.v4);
    }

    if !server.v6.is_empty() {
        check_v6(&mut issues, domain, &dns.apex.v6, &server.v6);
        check_v6(&mut issues, &wildcard_label, &dns.wildcard.v6, &server.v6);
        if dns.wildcard.v6.iter().any(|ip| server.v6.contains(ip))
            && !dns.auth.v6.iter().any(|ip| server.v6.contains(ip))
        {
            check_v6(&mut issues, &auth_host, &dns.auth.v6, &server.v6);
        }
    } else if !server.v4.is_empty() {
        // IPv4-only server: warn about stale AAAA records (Let's Encrypt prefers IPv6)
        warn_stale_v6(&mut issues, domain, &dns.apex.v6);
        warn_stale_v6(&mut issues, &wildcard_label, &dns.wildcard.v6);
    }

    // If neither public IPv4 nor IPv6 could be detected (e.g. offline/firewalled host),
    // still warn if the domain does not resolve at all.
    if server.v4.is_empty() && server.v6.is_empty() {
        if dns.apex.v4.is_empty() && dns.apex.v6.is_empty() {
            issues.push(format!("{domain}: no A or AAAA records found"));
        }
        if dns.wildcard.v4.is_empty() && dns.wildcard.v6.is_empty() {
            issues.push(format!("{wildcard_label}: no wildcard A or AAAA records found"));
        }
    }

    issues
}

fn check_v4(issues: &mut Vec<String>, label: &str, resolved: &[Ipv4Addr], expected: &[Ipv4Addr]) {
    let expected_str = expected
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" or ");
    if resolved.is_empty() {
        issues.push(format!("{label} (A): not resolved (expected {expected_str})"));
    } else if !resolved.iter().all(|ip| expected.contains(ip)) {
        let got = resolved
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(format!("{label} (A): points to {got} (expected {expected_str})"));
    }
}

fn check_v6(issues: &mut Vec<String>, label: &str, resolved: &[Ipv6Addr], expected: &[Ipv6Addr]) {
    let expected_str = expected
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" or ");
    if resolved.is_empty() {
        issues.push(format!(
            "{label} (AAAA): not resolved (expected {expected_str})"
        ));
    } else if !resolved.iter().all(|ip| expected.contains(ip)) {
        let got = resolved
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(format!(
            "{label} (AAAA): points to {got} (expected {expected_str})"
        ));
    }
}

fn warn_stale_v4(issues: &mut Vec<String>, label: &str, resolved: &[Ipv4Addr]) {
    if !resolved.is_empty() {
        let got = resolved
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(format!(
            "{label} (A): points to {got} (this server has no public IPv4; remove stale A record)"
        ));
    }
}

fn warn_stale_v6(issues: &mut Vec<String>, label: &str, resolved: &[Ipv6Addr]) {
    if !resolved.is_empty() {
        let got = resolved
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(format!(
            "{label} (AAAA): points to {got} (this server has no public IPv6; remove stale AAAA record)"
        ));
    }
}

/// Formats a non-blocking DNS warning with copy-pasteable records pre-filled with this server's IPs.
pub fn format_dns_warning(domain: &str, server: &ServerIps, issues: &[String]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\nWarning: DNS for '{domain}' does not fully point to this server yet:\n"
    ));
    for issue in issues {
        out.push_str(&format!("  - {issue}\n"));
    }

    let v4_val = server
        .v4
        .first()
        .map(ToString::to_string)
        .unwrap_or_else(|| "<VPS IPv4>".to_string());
    let v6_val = server
        .v6
        .first()
        .map(ToString::to_string)
        .unwrap_or_else(|| "<VPS IPv6>".to_string());

    out.push_str(&format!("\nConfigure these DNS records for {domain}:\n\n"));
    out.push_str("  TYPE   NAME   VALUE\n");
    if !server.v4.is_empty() || server.v6.is_empty() {
        out.push_str(&format!("  A      @      {v4_val}\n"));
        out.push_str(&format!("  A      *      {v4_val}\n"));
    }
    if !server.v6.is_empty() || server.v4.is_empty() {
        out.push_str(&format!("  AAAA   @      {v6_val}\n"));
        out.push_str(&format!("  AAAA   *      {v6_val}\n"));
    }

    out.push_str(
        "\nIf using Cloudflare or another DNS proxy, use DNS-only (proxy disabled) so\n\
         Let's Encrypt TLS-ALPN-01 can reach nisse directly on port 443.\n\n\
         Continuing anyway — you can finish setting up users and apps while DNS propagates.\n",
    );
    out.push_str(&format!(
        "Verify propagation with: dig +short {domain} auth.{domain} test.{domain}\n"
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_ip_filters_private_and_special_ranges() {
        // IPv4
        assert!(is_global_v4("203.0.113.10".parse::<Ipv4Addr>().unwrap()) == false); // TEST-NET-3 documentation
        assert!(is_global_v4("1.1.1.1".parse().unwrap()));
        assert!(is_global_v4("95.216.10.20".parse().unwrap()));
        assert!(!is_global_v4("127.0.0.1".parse().unwrap()));
        assert!(!is_global_v4("10.0.0.1".parse().unwrap()));
        assert!(!is_global_v4("172.16.5.1".parse().unwrap()));
        assert!(!is_global_v4("192.168.1.1".parse().unwrap()));
        assert!(!is_global_v4("100.64.0.1".parse().unwrap()));
        assert!(!is_global_v4("169.254.1.1".parse().unwrap()));

        // IPv6
        assert!(is_global_v6("2a01:4f8:c010:1234::1".parse().unwrap()));
        assert!(!is_global_v6("::1".parse().unwrap()));
        assert!(!is_global_v6("::".parse().unwrap()));
        assert!(!is_global_v6("fe80::1".parse().unwrap()));
        assert!(!is_global_v6("fd12:3456:789a::1".parse().unwrap()));
        assert!(!is_global_v6("2001:db8::1".parse().unwrap()));
        assert!(!is_global_v6("::ffff:95.216.10.20".parse().unwrap()));
    }

    #[test]
    fn evaluate_dns_passes_when_dual_stack_apex_auth_and_wildcard_match() {
        let v4: Ipv4Addr = "95.216.10.20".parse().unwrap();
        let v6: Ipv6Addr = "2a01:4f8:c010:1234::1".parse().unwrap();
        let server = ServerIps {
            v4: vec![v4],
            v6: vec![v6],
        };
        let host = ResolvedHost {
            v4: vec![v4],
            v6: vec![v6],
        };
        let dns = DnsSnapshot {
            apex: host.clone(),
            auth: host.clone(),
            wildcard: host,
        };
        assert!(evaluate_dns("example.com", &server, &dns).is_empty());
    }

    #[test]
    fn evaluate_dns_warns_on_missing_or_mismatched_records_and_formats_table() {
        let v4: Ipv4Addr = "95.216.10.20".parse().unwrap();
        let wrong_v4: Ipv4Addr = "104.21.1.2".parse().unwrap();
        let v6: Ipv6Addr = "2a01:4f8:c010:1234::1".parse().unwrap();
        let server = ServerIps {
            v4: vec![v4],
            v6: vec![v6],
        };
        let dns = DnsSnapshot {
            apex: ResolvedHost {
                v4: vec![wrong_v4],
                v6: vec![],
            },
            auth: ResolvedHost::default(),
            wildcard: ResolvedHost::default(),
        };

        let issues = evaluate_dns("example.com", &server, &dns);
        assert_eq!(issues.len(), 4);
        assert!(issues[0].contains("points to 104.21.1.2"));
        assert!(issues[1].contains("*.example.com (A): not resolved"));
        assert!(issues[2].contains("example.com (AAAA): not resolved"));
        assert!(issues[3].contains("*.example.com (AAAA): not resolved"));

        let msg = format_dns_warning("example.com", &server, &issues);
        assert!(msg.contains("A      @      95.216.10.20"));
        assert!(msg.contains("A      *      95.216.10.20"));
        assert!(msg.contains("AAAA   @      2a01:4f8:c010:1234::1"));
        assert!(msg.contains("AAAA   *      2a01:4f8:c010:1234::1"));
        assert!(msg.contains("DNS-only"));
        assert!(msg.contains("Continuing anyway"));
    }

    #[test]
    fn evaluate_dns_catches_explicit_auth_override_mismatch() {
        let v4: Ipv4Addr = "95.216.10.20".parse().unwrap();
        let stale: Ipv4Addr = "1.2.3.4".parse().unwrap();
        let server = ServerIps {
            v4: vec![v4],
            v6: vec![],
        };
        let dns = DnsSnapshot {
            apex: ResolvedHost { v4: vec![v4], v6: vec![] },
            auth: ResolvedHost { v4: vec![stale], v6: vec![] },
            wildcard: ResolvedHost { v4: vec![v4], v6: vec![] },
        };

        let issues = evaluate_dns("example.com", &server, &dns);
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("auth.example.com (A): points to 1.2.3.4"));
    }

    #[test]
    fn evaluate_dns_warns_about_stale_aaaa_on_ipv4_only_server() {
        let v4: Ipv4Addr = "95.216.10.20".parse().unwrap();
        let old_v6: Ipv6Addr = "2a01:4f8:c010:9999::1".parse().unwrap();
        let server = ServerIps {
            v4: vec![v4],
            v6: vec![],
        };
        let dns = DnsSnapshot {
            apex: ResolvedHost {
                v4: vec![v4],
                v6: vec![old_v6],
            },
            auth: ResolvedHost {
                v4: vec![v4],
                v6: vec![],
            },
            wildcard: ResolvedHost {
                v4: vec![v4],
                v6: vec![],
            },
        };

        let issues = evaluate_dns("example.com", &server, &dns);
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("remove stale AAAA record"));
    }
}
