//! Protocol-invariant SSRF and endpoint validation guard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

use crate::CastError;

/// Address-scope policy enforced by [`UrlGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UrlPolicy {
    /// Permit both public routable addresses and private LAN addresses.
    PublicOrLan,
    /// Permit only private LAN (and optionally loopback) addresses.
    LanOnly,
    /// Permit only public routable addresses (rejects LAN, loopback, and local hostnames).
    PublicOnly,
}

/// Validates outbound HTTP(S) / WS(S) URLs and resolved IP addresses against SSRF hazards.
///
/// Always blocks:
/// - Schemes outside the configured allowlist (default: `http`, `https`, `ws`, `wss`),
/// - Embedded userinfo (`user:pass@`),
/// - Unspecified (`0.0.0.0`, `::`), multicast, broadcast, and `0.0.0.0/8` addresses,
/// - IPv4 link-local `169.254.0.0/16` (including cloud IMDS `169.254.169.254`),
/// - IPv6 link-local `fe80::/10` and AWS IPv6 IMDS `fd00:ec2::254`,
/// - IPv4-mapped IPv6 equivalents (`::ffff:169.254.169.254`, `::ffff:127.0.0.1`, etc.),
/// - Well-known cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlGuard {
    policy: UrlPolicy,
    allowed_schemes: Vec<String>,
    blocked_self_ports: Vec<u16>,
    blocked_self_ips: Vec<IpAddr>,
    block_loopback: bool,
}

impl UrlGuard {
    /// Create a guard with the given [`UrlPolicy`] and default schemes (`http`, `https`, `ws`, `wss`).
    #[must_use]
    pub fn new(policy: UrlPolicy) -> Self {
        Self {
            policy,
            allowed_schemes: vec![
                "http".to_owned(),
                "https".to_owned(),
                "ws".to_owned(),
                "wss".to_owned(),
            ],
            blocked_self_ports: Vec::new(),
            blocked_self_ips: Vec::new(),
            block_loopback: matches!(policy, UrlPolicy::PublicOnly),
        }
    }

    /// Restrict allowed URI schemes (lowercased automatically).
    #[must_use]
    pub fn with_schemes(mut self, schemes: &[&str]) -> Self {
        self.allowed_schemes = schemes.iter().map(|s| s.to_ascii_lowercase()).collect();
        self
    }

    /// Block loopback and configured self-IP connections targeting a specific local port.
    #[must_use]
    pub fn block_self_port(mut self, port: u16) -> Self {
        if !self.blocked_self_ports.contains(&port) {
            self.blocked_self_ports.push(port);
        }
        self
    }

    /// Block loopback and configured self-IP connections targeting any of the given local ports.
    #[must_use]
    pub fn with_blocked_self_ports(mut self, ports: &[u16]) -> Self {
        for &p in ports {
            self = self.block_self_port(p);
        }
        self
    }

    /// Register one of this host's own interface/advertise IP addresses so connections targeting
    /// any [`Self::block_self_port`] on that IP are also rejected (not only loopback).
    #[must_use]
    pub fn with_self_ip(mut self, ip: IpAddr) -> Self {
        let normalized = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        if !normalized.is_unspecified() && !self.blocked_self_ips.contains(&normalized) {
            self.blocked_self_ips.push(normalized);
        }
        self
    }

    /// Register multiple host interface/advertise IP addresses for self-port blocking.
    #[must_use]
    pub fn with_self_ips(mut self, ips: &[IpAddr]) -> Self {
        for &ip in ips {
            self = self.with_self_ip(ip);
        }
        self
    }

    /// Registered host self-IPs subject to [`Self::block_self_port`] enforcement.
    #[must_use]
    pub fn blocked_self_ips(&self) -> &[IpAddr] {
        &self.blocked_self_ips
    }

    /// Explicitly reject all loopback addresses (`127.0.0.0/8`, `::1`, `localhost`), e.g. for
    /// mDNS-discovered endpoints per Sendspin `connection.md`.
    #[must_use]
    pub fn with_block_loopback(mut self, block: bool) -> Self {
        self.block_loopback = block;
        self
    }

    /// Active address policy.
    #[must_use]
    pub fn policy(&self) -> UrlPolicy {
        self.policy
    }

    /// Validate a URL string and return the parsed [`Url`] if permitted.
    pub fn validate(&self, raw: &str) -> Result<Url, CastError> {
        let parsed =
            Url::parse(raw).map_err(|e| CastError::InvalidUrl(format!("malformed url: {e}")))?;
        self.validate_url(&parsed)?;
        Ok(parsed)
    }

    /// Validate an already-parsed [`Url`].
    pub fn validate_url(&self, url: &Url) -> Result<(), CastError> {
        let scheme = url.scheme().to_ascii_lowercase();
        if !self.allowed_schemes.iter().any(|s| s == &scheme) {
            return Err(CastError::InvalidUrl(format!(
                "disallowed scheme '{scheme}'"
            )));
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(CastError::InvalidUrl(
                "embedded userinfo credentials are forbidden".to_owned(),
            ));
        }

        let port = url.port_or_known_default();
        let host = url
            .host()
            .ok_or_else(|| CastError::InvalidUrl("missing host".to_owned()))?;

        match host {
            Host::Ipv4(v4) => self.validate_ip(IpAddr::V4(v4), port),
            Host::Ipv6(v6) => self.validate_ip(IpAddr::V6(v6), port),
            Host::Domain(domain) => self.validate_domain(domain, port),
        }
    }

    /// Validate a resolved or literal IP address (and optional port).
    pub fn validate_ip(&self, ip: IpAddr, port: Option<u16>) -> Result<(), CastError> {
        match ip {
            IpAddr::V4(v4) => self.validate_ipv4(v4, port),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.validate_ipv4(mapped, port);
                }
                self.validate_ipv6(v6, port)
            }
        }
    }

    fn validate_ipv4(&self, ip: Ipv4Addr, port: Option<u16>) -> Result<(), CastError> {
        let octets = ip.octets();
        if ip.is_unspecified() || octets[0] == 0 {
            return Err(CastError::InvalidUrl(format!(
                "unspecified/zero-network IPv4 address {ip} is blocked"
            )));
        }
        if ip.is_link_local() {
            return Err(CastError::InvalidUrl(format!(
                "link-local/metadata IPv4 address {ip} is blocked"
            )));
        }
        if ip.is_multicast() || ip.is_broadcast() {
            return Err(CastError::InvalidUrl(format!(
                "multicast/broadcast IPv4 address {ip} is blocked"
            )));
        }
        if ip.is_loopback() {
            return self.check_loopback(port, &ip.to_string());
        }
        self.check_self_ip_port(IpAddr::V4(ip), port)?;

        let is_lan = is_ipv4_lan(ip);
        match self.policy {
            UrlPolicy::PublicOrLan => Ok(()),
            UrlPolicy::LanOnly if is_lan => Ok(()),
            UrlPolicy::LanOnly => Err(CastError::InvalidUrl(format!(
                "public IPv4 address {ip} rejected by LanOnly policy"
            ))),
            UrlPolicy::PublicOnly if !is_lan => Ok(()),
            UrlPolicy::PublicOnly => Err(CastError::InvalidUrl(format!(
                "private/LAN IPv4 address {ip} rejected by PublicOnly policy"
            ))),
        }
    }

    fn validate_ipv6(&self, ip: Ipv6Addr, port: Option<u16>) -> Result<(), CastError> {
        if ip.is_unspecified() {
            return Err(CastError::InvalidUrl(format!(
                "unspecified IPv6 address {ip} is blocked"
            )));
        }
        if is_ipv6_link_local(ip) {
            return Err(CastError::InvalidUrl(format!(
                "link-local IPv6 address {ip} is blocked"
            )));
        }
        if is_aws_ipv6_imds(ip) {
            return Err(CastError::InvalidUrl(format!(
                "cloud metadata IPv6 address {ip} is blocked"
            )));
        }
        if ip.is_multicast() {
            return Err(CastError::InvalidUrl(format!(
                "multicast IPv6 address {ip} is blocked"
            )));
        }
        if ip.is_loopback() {
            return self.check_loopback(port, &ip.to_string());
        }
        self.check_self_ip_port(IpAddr::V6(ip), port)?;

        let is_ula = is_ipv6_ula(ip);
        match self.policy {
            UrlPolicy::PublicOrLan => Ok(()),
            UrlPolicy::LanOnly if is_ula => Ok(()),
            UrlPolicy::LanOnly => Err(CastError::InvalidUrl(format!(
                "public IPv6 address {ip} rejected by LanOnly policy"
            ))),
            UrlPolicy::PublicOnly if !is_ula => Ok(()),
            UrlPolicy::PublicOnly => Err(CastError::InvalidUrl(format!(
                "ULA IPv6 address {ip} rejected by PublicOnly policy"
            ))),
        }
    }

    fn validate_domain(&self, raw_domain: &str, port: Option<u16>) -> Result<(), CastError> {
        let domain = raw_domain.trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return Err(CastError::InvalidUrl("empty host".to_owned()));
        }

        // Cloud metadata hostnames are always blocked.
        if matches!(
            domain.as_str(),
            "metadata.google.internal" | "metadata.goog" | "instance-data" | "metadata"
        ) || domain.ends_with(".metadata.google.internal")
        {
            return Err(CastError::InvalidUrl(format!(
                "cloud metadata hostname '{domain}' is blocked"
            )));
        }

        if domain == "localhost" || domain.ends_with(".localhost") {
            return self.check_loopback(port, &domain);
        }

        let is_local_name = !domain.contains('.')
            || domain.ends_with(".local")
            || domain.ends_with(".lan")
            || domain.ends_with(".home.arpa")
            || domain.ends_with(".internal");

        match self.policy {
            UrlPolicy::PublicOrLan => Ok(()),
            UrlPolicy::LanOnly if is_local_name => Ok(()),
            UrlPolicy::LanOnly => Err(CastError::InvalidUrl(format!(
                "public domain '{domain}' rejected by LanOnly policy"
            ))),
            UrlPolicy::PublicOnly if !is_local_name => Ok(()),
            UrlPolicy::PublicOnly => Err(CastError::InvalidUrl(format!(
                "local hostname '{domain}' rejected by PublicOnly policy"
            ))),
        }
    }

    fn check_loopback(&self, port: Option<u16>, label: &str) -> Result<(), CastError> {
        if self.block_loopback || matches!(self.policy, UrlPolicy::PublicOnly) {
            return Err(CastError::InvalidUrl(format!(
                "loopback host '{label}' is blocked"
            )));
        }
        if let Some(p) = port {
            if self.blocked_self_ports.contains(&p) {
                return Err(CastError::InvalidUrl(format!(
                    "self-loopback to port {p} on '{label}' is blocked"
                )));
            }
        }
        Ok(())
    }

    fn check_self_ip_port(&self, ip: IpAddr, port: Option<u16>) -> Result<(), CastError> {
        if let Some(p) = port {
            if self.blocked_self_ports.contains(&p) && self.blocked_self_ips.contains(&ip) {
                return Err(CastError::InvalidUrl(format!(
                    "self-target to port {p} on '{ip}' is blocked"
                )));
            }
        }
        Ok(())
    }
}

/// Validates RFC 3986 `path-absolute` (used for mDNS-advertised Sendspin paths).
#[must_use]
pub fn is_rfc3986_path_absolute(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    if path.contains('?') || path.contains('#') {
        return false;
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
            continue;
        }
        let ok = b == b'/'
            || b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
            );
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

fn is_ipv4_lan(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private() || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // RFC 6598 CGNAT 100.64.0.0/10
}

fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_ipv6_ula(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_aws_ipv6_imds(ip: Ipv6Addr) -> bool {
    ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
}
