//! Public IP address classification and pinned DNS resolution.
//!
//! DNS is resolved once inside the connector, non-public addresses are filtered out,
//! and TCP connects directly to the validated `SocketAddr` without re-resolving.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;

use crate::error::TransportError;

/// Returns `true` only if `ip` is a globally routable public unicast address.
///
/// Rejects loopback, link-local, RFC 1918 private ranges, unspecified (`0.0.0.0/8`, `::`),
/// multicast, broadcast, documentation, benchmarking, Carrier-Grade NAT (`100.64.0.0/10`),
/// unique-local IPv6 (`fc00::/7`), deprecated site-local/6to4/Teredo/IPv4-compatible IPv6,
/// and non-public IPv4-mapped IPv6 (`::ffff:0:0/96`) or NAT64 (`64:ff9b::/96`) variants.
pub const fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

/// Returns `true` only if `v4` is a globally routable public IPv4 address.
pub const fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    // 0.0.0.0/8 ("this network", includes unspecified 0.0.0.0)
    if a == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC 1918 private)
    if a == 10 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 Carrier-Grade NAT / Shared Address Space)
    if a == 100 && (b & 0b1100_0000) == 64 {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return false;
    }
    // 169.254.0.0/16 (RFC 3927 link-local)
    if a == 169 && b == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC 1918 private)
    if a == 172 && (b & 0b1111_0000) == 16 {
        return false;
    }
    // 192.0.0.0/24 (RFC 6890 IETF protocol assignments)
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    // 192.0.2.0/24 (TEST-NET-1 documentation)
    if a == 192 && b == 0 && c == 2 {
        return false;
    }
    // 192.88.99.0/24 (deprecated 6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return false;
    }
    // 192.168.0.0/16 (RFC 1918 private)
    if a == 192 && b == 168 {
        return false;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking)
    if a == 198 && (b & 0b1111_1110) == 18 {
        return false;
    }
    // 198.51.100.0/24 (TEST-NET-2 documentation)
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3 documentation)
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast 255.255.255.255)
    if a >= 224 {
        return false;
    }
    true
}

/// Returns `true` only if `v6` is a globally routable public IPv6 address.
pub const fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();

    // IPv4-mapped IPv6 (::ffff:0:0/96): classify the embedded IPv4 address.
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0xffff {
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }

    // Well-known NAT64 prefix (64:ff9b::/96, RFC 6052): classify the embedded IPv4 address.
    // Needed on IPv6-only mobile networks while still blocking NAT64 SSRF to private IPv4.
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }

    // Only Global Unicast (2000::/3) is permitted beyond well-known NAT64 and IPv4-mapped.
    // This automatically rejects :: (unspecified), ::1 (loopback), deprecated ::/96,
    // fc00::/7 (ULA), fe80::/10 (link-local), fec0::/10 (site-local), ff00::/8 (multicast),
    // 100::/64 (discard-only), 64:ff9b:1::/48 (local-use NAT64), and unallocated ranges.
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }

    // 2001:0000::/32 (Teredo)
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return false;
    }
    // 2001:0002::/48 (benchmarking)
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000 {
        return false;
    }
    // 2001:0010::/28 and 2001:0020::/28 (ORCHID / ORCHIDv2)
    if seg[0] == 0x2001 && (seg[1] & 0xffe0) == 0x0020 {
        return false;
    }
    if seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010 {
        return false;
    }
    // 2001:db8::/32 (documentation)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // 2002::/16 (deprecated 6to4, can embed private IPv4)
    if seg[0] == 0x2002 {
        return false;
    }

    true
}

/// Filters resolved socket addresses to only globally routable public destinations.
///
/// - Empty DNS result -> [`TransportError::DnsResolutionFailed`]
/// - All answers non-public -> [`TransportError::BlockedAddress`]
/// - Mixed answers -> retains only public addresses so non-public targets are never dialed
pub fn filter_public_addrs(addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, TransportError> {
    if addrs.is_empty() {
        return Err(TransportError::DnsResolutionFailed);
    }
    let public: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|addr| is_public_ip(addr.ip()))
        .collect();
    if public.is_empty() {
        return Err(TransportError::BlockedAddress);
    }
    Ok(public)
}

pub(crate) type ResolveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, TransportError>> + Send + 'a>>;

pub(crate) trait DnsResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a>;
}

pub(crate) struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a> {
        Box::pin(async move {
            let iter = tokio::net::lookup_host((host, port))
                .await
                .map_err(|_| TransportError::DnsResolutionFailed)?;
            let addrs: Vec<SocketAddr> = iter.collect();
            filter_public_addrs(addrs)
        })
    }
}
