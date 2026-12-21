use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use async_trait::async_trait;
use thiserror::Error;
use url::Url;

pub const MAX_REDIRECT_HOPS: usize = 3;
pub const MAX_ICON_BYTES: usize = 128 * 1024; // 128 KiB

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SsrfError {
    #[error("invalid domain name: {0}")]
    InvalidDomain(String),

    #[error("blocked non-public IP address: {0}")]
    BlockedIp(IpAddr),

    #[error("DNS resolution returned no addresses for {0}")]
    UnresolvedHost(String),

    #[error("DNS resolution failed for {host}: {reason}")]
    DnsFailure { host: String, reason: String },

    #[error("disallowed URL scheme: {0}")]
    DisallowedScheme(String),

    #[error("too many redirects (max {MAX_REDIRECT_HOPS})")]
    TooManyRedirects,

    #[error("missing or invalid redirect Location header")]
    InvalidRedirect,

    #[error("upstream response exceeded {MAX_ICON_BYTES} byte limit")]
    BodyTooLarge,

    #[error("upstream payload is not a supported raster image")]
    UnsupportedImageFormat,

    #[error("upstream HTTP error: {0}")]
    Upstream(String),
}

/// Pluggable async DNS resolver for deterministic SSRF testing.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, SsrfError>;
}

/// Default system DNS resolver using `tokio::net::lookup_host`.
#[derive(Debug, Default, Clone)]
pub struct SystemDnsResolver;

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, SsrfError> {
        let addrs =
            tokio::net::lookup_host((host, port))
                .await
                .map_err(|err| SsrfError::DnsFailure {
                    host: host.to_owned(),
                    reason: err.to_string(),
                })?;
        Ok(addrs.collect())
    }
}

/// Strictly validate and normalize a domain name for outbound icon lookup.
/// Rejects IP literals, localhost/local/internal domains, ports, paths, and invalid DNS syntax.
pub fn validate_domain(raw: &str) -> Result<String, SsrfError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(SsrfError::InvalidDomain(
            "domain length must be 1..=253".to_owned(),
        ));
    }

    // Reject IP literals directly (including bracketed IPv6 or decimal/hex IPv4).
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return Err(SsrfError::InvalidDomain(
            "raw IP addresses are not permitted".to_owned(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('.') || lower.ends_with('.') {
        return Err(SsrfError::InvalidDomain(
            "leading or trailing dots are not permitted".to_owned(),
        ));
    }

    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".localdomain")
    {
        return Err(SsrfError::InvalidDomain(
            "local or internal hostnames are blocked".to_owned(),
        ));
    }

    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(SsrfError::InvalidDomain(
            "domain must contain at least two labels".to_owned(),
        ));
    }

    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(SsrfError::InvalidDomain(
                "invalid DNS label length".to_owned(),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(SsrfError::InvalidDomain(
                "DNS label cannot start or end with hyphen".to_owned(),
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(SsrfError::InvalidDomain(
                "DNS label contains disallowed characters".to_owned(),
            ));
        }
    }

    // Reject all-numeric TLD (blocks dotted-quad or numeric IP tricks).
    if let Some(tld) = labels.last()
        && tld.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(SsrfError::InvalidDomain(
            "numeric TLDs are not permitted".to_owned(),
        ));
    }

    Ok(lower)
}

/// Returns `true` ONLY for globally routable public IP addresses.
/// Blocks loopback, RFC 1918, CGNAT, link-local/metadata, ULA, multicast, reserved,
/// documentation, benchmarking, and IPv4-mapped/compatible/NAT64 IPv6 wrappers.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    let blocked = a == 0                                      // 0.0.0.0/8 (unspecified / current network)
        || a == 10                                            // 10.0.0.0/8 (RFC 1918)
        || (a == 100 && (64..=127).contains(&b))              // 100.64.0.0/10 (RFC 6598 CGNAT)
        || a == 127                                           // 127.0.0.0/8 (loopback)
        || (a == 169 && b == 254)                             // 169.254.0.0/16 (link-local / cloud metadata)
        || (a == 172 && (16..=31).contains(&b))               // 172.16.0.0/12 (RFC 1918)
        || (a == 192 && b == 0 && c == 0)                     // 192.0.0.0/24 (IETF protocol)
        || (a == 192 && b == 0 && c == 2)                     // 192.0.2.0/24 (TEST-NET-1)
        || (a == 192 && b == 88 && c == 99)                   // 192.88.99.0/24 (6to4 relay anycast)
        || (a == 192 && b == 168)                             // 192.168.0.0/16 (RFC 1918)
        || (a == 198 && (18..=19).contains(&b))               // 198.18.0.0/15 (benchmarking)
        || (a == 198 && b == 51 && c == 100)                  // 198.51.100.0/24 (TEST-NET-2)
        || (a == 203 && b == 0 && c == 113)                   // 203.0.113.0/24 (TEST-NET-3)
        || a >= 224; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255 broadcast
    !blocked
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }

    // Check IPv4-mapped (::ffff:a.b.c.d) and deprecated IPv4-compatible (::a.b.c.d).
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segs = ip.segments();
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        // Covers ::/96 IPv4-compatible range
        return false;
    }

    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48.
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        if segs[2..6] == [0, 0, 0, 0] {
            let embedded = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            return is_public_ipv4(embedded);
        }
        return false;
    }

    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }

    // Link-local fe80::/10 and site-local fec0::/10
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }

    // Discard-only 100::/64
    if segs[0..4] == [0x0100, 0, 0, 0] {
        return false;
    }

    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }

    // Only allow global unicast space 2000::/3 (fail-closed on reserved space).
    (segs[0] & 0xe000) == 0x2000
}

/// Resolve and validate EVERY returned IP address for `(host, port)`, returning the first
/// validated `SocketAddr` to pin into the HTTP client (preventing DNS rebinding).
pub async fn resolve_and_validate_host(
    resolver: &dyn DnsResolver,
    host: &str,
    port: u16,
    allow_non_public_for_tests: bool,
) -> Result<SocketAddr, SsrfError> {
    let addrs = resolver.resolve(host, port).await?;
    if addrs.is_empty() {
        return Err(SsrfError::UnresolvedHost(host.to_owned()));
    }

    if !allow_non_public_for_tests {
        for addr in &addrs {
            if !is_public_ip(addr.ip()) {
                return Err(SsrfError::BlockedIp(addr.ip()));
            }
        }
    }

    addrs
        .into_iter()
        .next()
        .ok_or_else(|| SsrfError::UnresolvedHost(host.to_owned()))
}

/// Validate a redirect URL's scheme and host before resolving its next hop.
pub fn validate_outbound_url(url: &Url) -> Result<(String, u16), SsrfError> {
    let scheme = url.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(SsrfError::DisallowedScheme(scheme.to_owned()));
    }
    let host = url
        .host_str()
        .ok_or_else(|| SsrfError::InvalidDomain("URL missing host".to_owned()))?;
    let normalized = validate_domain(host)?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| SsrfError::InvalidDomain("URL missing port".to_owned()))?;
    Ok((normalized, port))
}

/// Verify magic bytes for safe raster favicon formats only (rejects HTML/SVG/scripts).
pub fn detect_image_content_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.len() >= 4 && bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return Some("image/x-icon");
    }
    if bytes.len() >= 3 && bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some("image/jpeg");
    }
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_all_private_and_metadata_ips() {
        let blocked = [
            "0.0.0.1",
            "10.0.0.5",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::10.0.0.1",
            "2001:db8::1",
        ];
        for addr in blocked {
            let ip: IpAddr = match addr.parse() {
                Ok(ip) => ip,
                Err(_) => panic!("test IP literal must parse: {addr}"),
            };
            assert!(!is_public_ip(ip), "expected {addr} to be blocked");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ];
        for addr in allowed {
            let ip: IpAddr = match addr.parse() {
                Ok(ip) => ip,
                Err(_) => panic!("test IP literal must parse: {addr}"),
            };
            assert!(is_public_ip(ip), "expected {addr} to be public");
        }
    }

    #[test]
    fn validates_domains_and_rejects_ips_and_local_hosts() {
        assert_eq!(
            validate_domain("Example.COM").ok().as_deref(),
            Some("example.com")
        );
        assert!(validate_domain("169.254.169.254").is_err());
        assert!(validate_domain("127.0.0.1").is_err());
        assert!(validate_domain("[::1]").is_err());
        assert!(validate_domain("localhost").is_err());
        assert!(validate_domain("db.internal").is_err());
        assert!(validate_domain("printer.local").is_err());
        assert!(validate_domain("evil.com/path").is_err());
        assert!(validate_domain("evil.com:8080").is_err());
        assert!(validate_domain("user@evil.com").is_err());
    }

    #[test]
    fn magic_bytes_accept_raster_and_reject_svg_html() {
        assert_eq!(
            detect_image_content_type(b"\x89PNG\r\n\x1a\n\x00\x00"),
            Some("image/png")
        );
        assert_eq!(
            detect_image_content_type(&[0x00, 0x00, 0x01, 0x00, 0x01]),
            Some("image/x-icon")
        );
        assert_eq!(detect_image_content_type(b"<svg onload=alert(1)>"), None);
        assert_eq!(detect_image_content_type(b"<html>not an icon</html>"), None);
    }
}
