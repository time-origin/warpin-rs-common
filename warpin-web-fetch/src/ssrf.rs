use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(test)]
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::Url;

use crate::WebFetchError;

const BLOCKED_EXACT_HOSTS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
];

const BLOCKED_HOST_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".svc.cluster.local",
    ".cluster.local",
];

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback() // 127.0.0.0/8
        || ip.is_private() // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local() // 169.254.0.0/16 (incl. 169.254.169.254 cloud metadata)
        || ip.is_unspecified() // 0.0.0.0
        || ip.is_broadcast() // 255.255.255.255
        || ip.is_multicast() // 224.0.0.0/4
        || a == 0 // 0.0.0.0/8 "this network"
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT / shared
        || (a == 192 && b == 0 && (c == 0 || c == 2)) // 192.0.0.0/24, 192.0.2.0/24
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // TEST-NET-3
        || a >= 240 // 240.0.0.0/4 reserved
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let segs = ip.segments();
    // IPv4-compatible legacy ::w.x.y.z
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && (segs[7] == 0 || segs[7] == 1)) {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(v4);
    }
    // SIIT IPv4-translated ::ffff:0:0:0/96
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return true;
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2] == 0x0001 || segs[2..6] == [0, 0, 0, 0]) {
        return true;
    }
    // Discard-only 100::/64
    if segs[0] == 0x0100 && segs[1..4] == [0, 0, 0] {
        return true;
    }
    // Teredo 2001::/32
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // Benchmarking 2001:2::/48
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return true;
    }
    // ORCHID / ORCHIDv2 2001:10::/28, 2001:20::/28
    if segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020) {
        return true;
    }
    // 6to4 2002::/16 (embeds arbitrary IPv4, e.g. 2002:7f00:0001::)
    if segs[0] == 0x2002 {
        return true;
    }
    ip.is_loopback() // ::1
        || ip.is_unspecified() // ::
        || ip.is_multicast() // ff00::/8
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // documentation
}

/// Returns true if an IP address belongs to loopback, private, link-local, cloud-metadata,
/// multicast, unspecified, or reserved ranges (including IPv4-mapped IPv6).
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

/// Returns true if a hostname targets local/internal infrastructure or is a blocked IP literal.
pub fn is_blocked_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return true;
    }
    // Strip IPv6 brackets if passed as "[::1]"
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&trimmed);

    // Reject IPv6 zone IDs (e.g. fe80::1%eth0, [fe80::1%25eth0]) and percent-encoded hosts
    if unbracketed.contains('%') {
        return true;
    }

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return is_blocked_ip(ip);
    }

    // Reject single-integer, 2/3-part shorthand IPv4 (e.g. 127.1, 10.1, 169.254.43518),
    // octal (0177.0.0.1), or hex (0x7f.1, 0x7f000001) IPv4 encodings.
    let parts: Vec<&str> = unbracketed.split('.').collect();
    let is_numeric_ipv4_label = |part: &str| -> bool {
        if part.is_empty() {
            return false;
        }
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            part.bytes().all(|b| b.is_ascii_digit())
        }
    };
    if !parts.is_empty() && parts.iter().all(|p| is_numeric_ipv4_label(p)) {
        return true;
    }

    if BLOCKED_EXACT_HOSTS.contains(&unbracketed) {
        return true;
    }
    if BLOCKED_HOST_SUFFIXES
        .iter()
        .any(|suffix| unbracketed.ends_with(suffix))
    {
        return true;
    }
    false
}

#[cfg(test)]
pub(crate) trait TestDnsHook: Send + Sync {
    fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, String>;
}

/// Returns true if an IP address belongs to RFC 2544 benchmarking range (`198.18.0.0/15`
/// or IPv4-mapped `::ffff:198.18.0.0/111`), commonly used by desktop TUN proxies (Clash/Mihomo/Surge)
/// as Fake-IP addresses for public DNS hostnames.
pub fn is_rfc2544_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b & 0xfe) == 18
        }
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b & 0xfe) == 18
        }),
    }
}

fn is_ip_literal_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.parse::<IpAddr>().is_ok()
}

/// Validates URLs and enforces connection-layer SSRF checks.
#[derive(Clone, Default)]
pub struct SsrfGuard {
    allow_desktop_tun_fake_ip: bool,
    #[cfg(test)]
    pub(crate) loopback_overrides: Vec<(String, SocketAddr)>,
    #[cfg(test)]
    pub(crate) test_dns_hook: Option<Arc<dyn TestDnsHook>>,
}

impl std::fmt::Debug for SsrfGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsrfGuard")
            .field("allow_desktop_tun_fake_ip", &self.allow_desktop_tun_fake_ip)
            .finish()
    }
}

impl SsrfGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opt-in support for desktop TUN Fake-IP (`198.18.0.0/15`) when resolving validated non-IP
    /// public DNS hostnames. Strictly `false` by default (and MUST remain `false` on cloud servers).
    pub fn with_allow_desktop_tun_fake_ip(mut self, allow: bool) -> Self {
        self.allow_desktop_tun_fake_ip = allow;
        self
    }

    pub fn allows_desktop_tun_fake_ip(&self) -> bool {
        self.allow_desktop_tun_fake_ip
    }

    #[cfg(test)]
    pub(crate) fn with_loopback_override(host: impl Into<String>, target: SocketAddr) -> Self {
        Self {
            allow_desktop_tun_fake_ip: false,
            loopback_overrides: vec![(host.into().to_ascii_lowercase(), target)],
            test_dns_hook: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_loopback_overrides(entries: Vec<(String, SocketAddr)>) -> Self {
        Self {
            allow_desktop_tun_fake_ip: false,
            loopback_overrides: entries
                .into_iter()
                .map(|(h, addr)| (h.to_ascii_lowercase(), addr))
                .collect(),
            test_dns_hook: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_dns_hook(hook: Arc<dyn TestDnsHook>) -> Self {
        Self {
            allow_desktop_tun_fake_ip: false,
            loopback_overrides: Vec::new(),
            test_dns_hook: Some(hook),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_dns_hook_and_fake_ip(
        hook: Arc<dyn TestDnsHook>,
        allow_desktop_tun_fake_ip: bool,
    ) -> Self {
        Self {
            allow_desktop_tun_fake_ip,
            loopback_overrides: Vec::new(),
            test_dns_hook: Some(hook),
        }
    }

    pub fn validate_url(&self, url: &Url) -> Result<(), WebFetchError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(WebFetchError::SsrfBlocked {
                target: url.to_string(),
                reason: format!("disallowed URL scheme '{}'", url.scheme()),
            });
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(WebFetchError::SsrfBlocked {
                target: url.to_string(),
                reason: "embedded credentials in URL are not allowed".into(),
            });
        }
        let host = url
            .host_str()
            .ok_or_else(|| WebFetchError::InvalidUrl("URL is missing host".into()))?;
        if is_blocked_host(host) {
            return Err(WebFetchError::SsrfBlocked {
                target: host.to_owned(),
                reason: "host targets blocked loopback, private, metadata, or internal address"
                    .into(),
            });
        }
        Ok(())
    }

    pub fn validate_socket_addr(&self, addr: SocketAddr) -> Result<(), WebFetchError> {
        if is_blocked_ip(addr.ip()) {
            return Err(WebFetchError::SsrfBlocked {
                target: addr.ip().to_string(),
                reason:
                    "resolved IP is in a blocked private, loopback, link-local, or metadata range"
                        .into(),
            });
        }
        Ok(())
    }

    /// Validates a DNS-resolved socket address for a specific target hostname.
    ///
    /// Only when `allow_desktop_tun_fake_ip` is explicitly enabled AND `host` is a validated
    /// non-IP public DNS hostname will RFC 2544 Fake-IP (`198.18.0.0/15`) be permitted.
    pub fn validate_resolved_addr_for_host(
        &self,
        host: &str,
        addr: SocketAddr,
    ) -> Result<(), WebFetchError> {
        if self.allow_desktop_tun_fake_ip
            && !is_blocked_host(host)
            && !is_ip_literal_host(host)
            && is_rfc2544_fake_ip(addr.ip())
        {
            return Ok(());
        }
        self.validate_socket_addr(addr)
    }
}

/// Custom `reqwest::dns::Resolve` that blocks private/internal IPs at TCP connection time.
#[derive(Clone, Debug, Default)]
pub struct SsrfDnsResolver {
    guard: SsrfGuard,
}

impl SsrfDnsResolver {
    pub fn new(guard: SsrfGuard) -> Self {
        Self { guard }
    }

    pub fn guard(&self) -> &SsrfGuard {
        &self.guard
    }
}

impl Resolve for SsrfDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let guard = self.guard.clone();
        Box::pin(async move {
            if is_blocked_host(&host) {
                return Err(Box::new(WebFetchError::SsrfBlocked {
                    target: host,
                    reason: "DNS lookup blocked for internal/private/loopback host".into(),
                })
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            #[cfg(test)]
            if let Some((_, target_addr)) = guard
                .loopback_overrides
                .iter()
                .find(|(allowed_host, _)| host.eq_ignore_ascii_case(allowed_host))
            {
                let addrs: Addrs = Box::new(std::iter::once(*target_addr));
                return Ok(addrs);
            }

            #[cfg(test)]
            if let Some(hook) = &guard.test_dns_hook {
                let ips = hook.resolve_host(&host).map_err(|msg| {
                    Box::new(WebFetchError::Http(msg)) as Box<dyn std::error::Error + Send + Sync>
                })?;
                let mut safe = Vec::with_capacity(ips.len());
                for ip in ips {
                    let addr = SocketAddr::new(ip, 0);
                    guard
                        .validate_resolved_addr_for_host(&host, addr)
                        .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
                    safe.push(addr);
                }
                if safe.is_empty() {
                    return Err(Box::new(WebFetchError::SsrfBlocked {
                        target: host,
                        reason: "DNS returned no permitted IP addresses".into(),
                    })
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: Addrs = Box::new(safe.into_iter());
                return Ok(addrs);
            }

            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| {
                    Box::new(WebFetchError::Http(format!("DNS resolution failed: {e}")))
                        as Box<dyn std::error::Error + Send + Sync>
                })?;

            let mut safe = Vec::new();
            for addr in resolved {
                guard
                    .validate_resolved_addr_for_host(&host, addr)
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
                safe.push(addr);
            }

            if safe.is_empty() {
                return Err(Box::new(WebFetchError::SsrfBlocked {
                    target: host,
                    reason: "DNS returned no permitted IP addresses".into(),
                })
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let addrs: Addrs = Box::new(safe.into_iter());
            Ok(addrs)
        })
    }
}
