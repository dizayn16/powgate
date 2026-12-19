//! Client identification: real client IP behind trusted proxies, effective host and
//! scheme, [`IpBlock`], and the [`ClientContext`] that challenges and tokens are
//! bound to.
//!
//! The rules are specified in `docs/PROTOCOL.md` §3 and pinned by the
//! `client_ip_cases`, `effective_host_cases`, `effective_scheme_cases`,
//! `ip_blocks` and `contexts` entries of `docs/vectors/vectors.json`.
//!
//! [`normalize_ip`] and [`IpSet`] are implemented already because both Phase 2
//! workstreams use them (`clientip` for trusted proxies, `policy` for the allowlist).
//!
//! Header values are passed as `&[&[u8]]`: one slice per header field line, in the
//! order the lines appeared in the request.

use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net};

/// Converts an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to the IPv4 address
/// `a.b.c.d`. Every other address is returned unchanged (including the deprecated
/// IPv4-compatible form `::a.b.c.d`).
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(_) => ip,
    }
}

/// A set of networks (trusted proxies, allowlist) that matches addresses after
/// [`normalize_ip`].
///
/// Networks are stored canonically (host bits cleared). IPv4-mapped IPv6 networks
/// with a prefix of at least 96 are converted to the equivalent IPv4 network, so
/// that `::ffff:10.0.0.0/104` and `10.0.0.0/8` behave the same. (The config parser
/// rejects such entries anyway; this keeps the type correct on its own.)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpSet {
    nets: Vec<IpNet>,
}

impl IpSet {
    /// Builds a set from networks.
    pub fn new(nets: impl IntoIterator<Item = IpNet>) -> IpSet {
        let nets = nets
            .into_iter()
            .map(|net| {
                let net = net.trunc();
                if let IpNet::V6(v6) = net
                    && let Some(v4) = v6.network().to_ipv4_mapped()
                    && v6.prefix_len() >= 96
                    && let Ok(v4net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
                {
                    return IpNet::V4(v4net.trunc());
                }
                net
            })
            .collect();
        IpSet { nets }
    }

    /// Whether `ip` (after [`normalize_ip`]) lies in any network of the set.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        self.nets.iter().any(|net| net.contains(&ip))
    }

    /// Number of networks.
    pub fn len(&self) -> usize {
        self.nets.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    /// The (canonical) networks of the set.
    pub fn nets(&self) -> &[IpNet] {
        &self.nets
    }
}

/// Resolves the real client IP (PROTOCOL.md §3.1).
///
/// * `peer` is the TCP peer address; it is normalized with [`normalize_ip`].
/// * If the normalized peer is not in `trusted`, the result is the peer.
/// * Otherwise `x_forwarded_for` (all field lines, in order) is treated as one
///   comma-separated list. Walk it from right to left: trim SP/HTAB around each
///   element, parse it as a bare IPv4 or IPv6 address (no port, no brackets, no zone
///   id) and normalize it. The first element that is **not** in `trusted` is the
///   client. If every element is trusted, the leftmost one is the client.
/// * If an element that the walk reaches is malformed (empty, not an IP address),
///   the result is the peer. Elements to the left of the client are never inspected,
///   so a client cannot force this fallback by sending garbage of its own.
/// * No `X-Forwarded-For` line at all means the peer.
///
/// Never panics; allocation-free walking (`rsplit`) is recommended.
pub fn client_ip(peer: IpAddr, x_forwarded_for: &[&[u8]], trusted: &IpSet) -> IpAddr {
    let _ = (peer, x_forwarded_for, trusted);
    todo!("Phase 2")
}

/// The scheme the client used, as far as powgate can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// Plain HTTP.
    Http,
    /// HTTPS (terminated by the trusted front proxy).
    Https,
}

impl Scheme {
    /// `"http"` or `"https"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

/// Effective scheme (PROTOCOL.md §3.2): [`Scheme::Https`] iff `peer_trusted` and the
/// last comma-separated element of the last `X-Forwarded-Proto` field line, trimmed
/// of SP/HTAB, equals `https` ASCII-case-insensitively. Otherwise [`Scheme::Http`].
pub fn effective_scheme(peer_trusted: bool, x_forwarded_proto: &[&[u8]]) -> Scheme {
    let _ = (peer_trusted, x_forwarded_proto);
    todo!("Phase 2")
}

/// Effective host as received, before lowercasing (PROTOCOL.md §3.2).
///
/// * If `peer_trusted` and there is at least one `X-Forwarded-Host` line: take the
///   last comma-separated element of the last line and trim SP/HTAB. If that is
///   non-empty, it is the result.
/// * Otherwise `host`, which the caller sets to the `Host` header value (first field
///   line) or, if there is none, the authority of an absolute-form request target.
/// * Otherwise the empty slice.
///
/// The port, if any, is kept. Lowercasing happens in [`ClientContext::new`].
pub fn effective_host<'a>(
    peer_trusted: bool,
    x_forwarded_host: &[&'a [u8]],
    host: Option<&'a [u8]>,
) -> &'a [u8] {
    let _ = (peer_trusted, x_forwarded_host, host);
    todo!("Phase 2")
}

/// The network a client address is bound to: IPv4 /24 and IPv6 /64 by default.
///
/// Invariants (upheld by [`IpBlock::new`], the only constructor): the address is
/// never IPv4-mapped IPv6, the prefix is at most the address width, and all host
/// bits are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpBlock {
    network: IpAddr,
    prefix: u8,
}

impl IpBlock {
    /// Family tag of an IPv4 block in the canonical encoding.
    pub const TAG_V4: u8 = 0x04;
    /// Family tag of an IPv6 block in the canonical encoding.
    pub const TAG_V6: u8 = 0x06;

    /// The block of `ip`: normalize with [`normalize_ip`], then keep the first
    /// `ipv4_prefix` (IPv4) or `ipv6_prefix` (IPv6) bits and clear the rest.
    /// Prefix values above 32 / 128 are clamped to 32 / 128.
    pub fn new(ip: IpAddr, ipv4_prefix: u8, ipv6_prefix: u8) -> IpBlock {
        let _ = (ip, ipv4_prefix, ipv6_prefix);
        todo!("Phase 2")
    }

    /// The masked network address.
    pub fn network(&self) -> IpAddr {
        self.network
    }

    /// The prefix length.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Canonical encoding (PROTOCOL.md §3.3): family tag ([`IpBlock::TAG_V4`] or
    /// [`IpBlock::TAG_V6`]), prefix length (1 byte), then the full masked address
    /// (4 or 16 bytes). Always 6 or 18 bytes.
    pub fn encode(&self) -> Vec<u8> {
        todo!("Phase 2")
    }

    /// Compact key for rate-limit maps.
    ///
    /// IPv4 blocks map to the `u128` value of the IPv4-mapped IPv6 address
    /// (`::ffff:a.b.c.d`) of their network, IPv6 blocks to the `u128` value of
    /// their network. Because IPv4-mapped addresses are always normalized to IPv4
    /// before masking, two blocks built with the same prefix settings have equal
    /// keys if and only if they are equal.
    pub fn key(&self) -> u128 {
        todo!("Phase 2")
    }
}

/// SHA-256 of the raw `User-Agent` header value (first field line, bytes as
/// received); the SHA-256 of the empty string when the header is absent.
pub fn ua_digest(user_agent: Option<&[u8]>) -> [u8; 32] {
    let _ = user_agent;
    todo!("Phase 2")
}

/// The client facts that challenge seeds and tokens are bound to
/// (PROTOCOL.md §3.3): effective host (lowercased), IP block, UA digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientContext {
    host: Vec<u8>,
    ip_block: IpBlock,
    ua_digest: [u8; 32],
}

impl ClientContext {
    /// Longest effective host accepted, in bytes.
    pub const MAX_HOST_LEN: usize = 1024;

    /// Builds a context. `host` is the value returned by [`effective_host`]; it is
    /// lowercased here (ASCII `A`-`Z` only; other bytes are kept as they are).
    /// `user_agent` is the raw `User-Agent` value, `None` if absent.
    ///
    /// Fails if `host` is longer than [`ClientContext::MAX_HOST_LEN`] bytes; the
    /// server then answers `400` wherever it needs a context.
    pub fn new(
        host: &[u8],
        ip_block: IpBlock,
        user_agent: Option<&[u8]>,
    ) -> Result<ClientContext, ContextError> {
        let _ = (host, ip_block, user_agent);
        todo!("Phase 2")
    }

    /// The lowercased effective host.
    pub fn host(&self) -> &[u8] {
        &self.host
    }

    /// The client's IP block.
    pub fn ip_block(&self) -> IpBlock {
        self.ip_block
    }

    /// SHA-256 of the `User-Agent` value.
    pub fn ua_digest(&self) -> &[u8; 32] {
        &self.ua_digest
    }

    /// Appends the context part shared by every MAC input (PROTOCOL.md §3.3):
    /// `lp(host) ‖ lp(ip_block.encode()) ‖ ua_digest`, where `lp(x)` is the length
    /// of `x` as u16 big-endian followed by `x`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let _ = out;
        todo!("Phase 2")
    }
}

/// Error from [`ClientContext::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ContextError {
    /// The effective host is longer than [`ClientContext::MAX_HOST_LEN`] bytes.
    #[error("effective host is {0} bytes long (limit 1024)")]
    HostTooLong(usize),
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::net::Ipv4Addr;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn normalize_maps_only_ipv4_mapped() {
        assert_eq!(normalize_ip(ip("::ffff:198.51.100.7")), ip("198.51.100.7"));
        assert_eq!(normalize_ip(ip("198.51.100.7")), ip("198.51.100.7"));
        assert_eq!(normalize_ip(ip("2001:db8::1")), ip("2001:db8::1"));
        // IPv4-compatible (deprecated) and loopback stay IPv6.
        assert_eq!(normalize_ip(ip("::198.51.100.7")), ip("::198.51.100.7"));
        assert_eq!(normalize_ip(ip("::1")), ip("::1"));
    }

    #[test]
    fn ipset_matches_normalized_addresses() {
        let set = IpSet::new([net("127.0.0.1/32"), net("::1/128"), net("10.0.0.0/8")]);
        assert!(set.contains(ip("127.0.0.1")));
        assert!(set.contains(ip("::ffff:127.0.0.1")));
        assert!(set.contains(ip("::1")));
        assert!(set.contains(ip("10.200.0.1")));
        assert!(set.contains(ip("::ffff:10.200.0.1")));
        assert!(!set.contains(ip("127.0.0.2")));
        assert!(!set.contains(ip("::2")));
        assert!(!set.contains(ip("11.0.0.1")));
        assert_eq!(set.len(), 3);
        assert!(!set.is_empty());
        assert!(IpSet::default().is_empty());
        assert!(!IpSet::default().contains(ip("127.0.0.1")));
    }

    #[test]
    fn ipset_canonicalizes_networks() {
        let set = IpSet::new([net("10.1.2.3/8"), net("::ffff:192.0.2.0/120")]);
        assert_eq!(set.nets(), &[net("10.0.0.0/8"), net("192.0.2.0/24")]);
        assert!(set.contains(ip("192.0.2.77")));
        assert!(set.contains(ip("::ffff:192.0.2.77")));
        assert!(!set.contains(ip("192.0.3.1")));
    }

    proptest! {
        #[test]
        fn ipset_ignores_ipv4_mapping(a in any::<u32>(), n in any::<u32>(), len in 0u8..=32) {
            let v4 = Ipv4Addr::from(a);
            let set = IpSet::new([IpNet::V4(Ipv4Net::new(Ipv4Addr::from(n), len).unwrap())]);
            prop_assert_eq!(
                set.contains(IpAddr::V4(v4)),
                set.contains(IpAddr::V6(v4.to_ipv6_mapped()))
            );
        }
    }

    #[test]
    fn scheme_strings() {
        assert_eq!(Scheme::Http.as_str(), "http");
        assert_eq!(Scheme::Https.as_str(), "https");
    }

    #[test]
    fn shared_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<IpSet>();
        assert_send_sync::<IpBlock>();
        assert_send_sync::<ClientContext>();
    }
}
