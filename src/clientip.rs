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

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net};
use sha2::{Digest, Sha256};

/// Removes SP (`0x20`) and HTAB (`0x09`), and nothing else, from both ends of
/// `bytes` ("trim" in PROTOCOL.md §2.1).
///
/// Unlike `<[u8]>::trim_ascii`, CR, LF and FF are kept.
pub(crate) fn trim_sp_htab(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

/// The part after the last comma of a header field line, or the whole line if it
/// has none, trimmed of SP/HTAB.
fn last_element(line: &[u8]) -> &[u8] {
    trim_sp_htab(line.rsplit(|&b| b == b',').next().unwrap_or(line))
}

/// Length of the longest textual IP address `IpAddr::from_str` accepts:
/// `ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255`.
const MAX_IP_TEXT_LEN: usize = 45;

/// Parses a bare IP address (PROTOCOL.md §3.1 step 3.1): dotted-quad IPv4 without
/// leading zeros, or IPv6 text form. Ports, brackets, zone identifiers, whitespace
/// and empty input are rejected (std's parser accepts none of them).
fn parse_bare_ip(bytes: &[u8]) -> Option<IpAddr> {
    if bytes.len() > MAX_IP_TEXT_LEN {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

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

/// The network with its host bits cleared; an IPv4-mapped IPv6 network with a prefix of
/// at least 96 becomes the equivalent IPv4 network (`::ffff:10.0.0.0/104` is
/// `10.0.0.0/8`), as [`normalize_ip`] does it with addresses.
pub(crate) fn normalize_net(net: IpNet) -> IpNet {
    let net = net.trunc();
    if let IpNet::V6(v6) = net
        && let Some(v4) = v6.network().to_ipv4_mapped()
        && v6.prefix_len() >= 96
        && let Ok(v4net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
    {
        return IpNet::V4(v4net.trunc());
    }
    net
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
        let nets = nets.into_iter().map(normalize_net).collect();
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
    let peer = normalize_ip(peer);
    if !trusted.contains(peer) {
        return peer;
    }
    // Without any field line the loop does not run and the peer is the client.
    let mut leftmost = peer;
    for line in x_forwarded_for.iter().rev() {
        for element in line.rsplit(|&b| b == b',') {
            let Some(ip) = parse_bare_ip(trim_sp_htab(element)) else {
                return peer;
            };
            let ip = normalize_ip(ip);
            if !trusted.contains(ip) {
                return ip;
            }
            leftmost = ip;
        }
    }
    leftmost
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
    match x_forwarded_proto.last() {
        Some(line) if peer_trusted && last_element(line).eq_ignore_ascii_case(b"https") => {
            Scheme::Https
        }
        _ => Scheme::Http,
    }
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
    if peer_trusted && let Some(line) = x_forwarded_host.last().copied() {
        let forwarded = last_element(line);
        if !forwarded.is_empty() {
            return forwarded;
        }
    }
    host.unwrap_or_default()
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
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let prefix = ipv4_prefix.min(32);
                // `checked_shl` is `None` for a shift of 32 (prefix 0): no bit is kept.
                let mask = u32::MAX
                    .checked_shl(32u32.saturating_sub(prefix.into()))
                    .unwrap_or(0);
                IpBlock {
                    network: IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)),
                    prefix,
                }
            }
            IpAddr::V6(v6) => {
                let prefix = ipv6_prefix.min(128);
                let mask = u128::MAX
                    .checked_shl(128u32.saturating_sub(prefix.into()))
                    .unwrap_or(0);
                IpBlock {
                    network: IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)),
                    prefix,
                }
            }
        }
    }

    /// The block that has the given [`IpBlock::key`] among those built with the same
    /// prefix lengths: `IpBlock::from_key(block.key(), ipv4_prefix, ipv6_prefix)` is
    /// `block` again if `block` came from [`IpBlock::new`] with these lengths.
    pub fn from_key(key: u128, ipv4_prefix: u8, ipv6_prefix: u8) -> IpBlock {
        // An IPv4 block's key is an IPv4-mapped address, which `new` turns back into
        // the IPv4 one; an IPv6 block's never is.
        IpBlock::new(IpAddr::V6(Ipv6Addr::from(key)), ipv4_prefix, ipv6_prefix)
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
        let mut out = Vec::with_capacity(18);
        self.write(&mut |part| out.extend_from_slice(part));
        out
    }

    /// Length of [`IpBlock::encode`]: 6 (IPv4) or 18 (IPv6).
    fn encoded_len(&self) -> u16 {
        match self.network {
            IpAddr::V4(_) => 6,
            IpAddr::V6(_) => 18,
        }
    }

    /// Passes the canonical encoding to `sink`, in pieces.
    fn write(&self, sink: &mut impl FnMut(&[u8])) {
        match self.network {
            IpAddr::V4(v4) => {
                sink(&[Self::TAG_V4, self.prefix]);
                sink(&v4.octets());
            }
            IpAddr::V6(v6) => {
                sink(&[Self::TAG_V6, self.prefix]);
                sink(&v6.octets());
            }
        }
    }

    /// Compact key for rate-limit maps.
    ///
    /// IPv4 blocks map to the `u128` value of the IPv4-mapped IPv6 address
    /// (`::ffff:a.b.c.d`) of their network, IPv6 blocks to the `u128` value of
    /// their network. Because IPv4-mapped addresses are always normalized to IPv4
    /// before masking, two blocks built with the same prefix settings have equal
    /// keys if and only if they are equal.
    pub fn key(&self) -> u128 {
        match self.network {
            IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
            IpAddr::V6(v6) => u128::from(v6),
        }
    }
}

/// The block as a network, for example `203.0.113.0/24` or `2001:db8:1::/48`.
impl fmt::Display for IpBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// SHA-256 of the raw `User-Agent` header value (first field line, bytes as
/// received); the SHA-256 of the empty string when the header is absent.
pub fn ua_digest(user_agent: Option<&[u8]>) -> [u8; 32] {
    Sha256::digest(user_agent.unwrap_or_default()).into()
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
        if host.len() > Self::MAX_HOST_LEN {
            return Err(ContextError::HostTooLong(host.len()));
        }
        Ok(ClientContext {
            host: host.to_ascii_lowercase(),
            ip_block,
            ua_digest: ua_digest(user_agent),
        })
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
        // lp(host): 2 + host; lp(ipblock): 2 + at most 18; ua_digest: 32.
        out.reserve(self.host.len().saturating_add(2 + 2 + 18 + 32));
        self.write(&mut |part| out.extend_from_slice(part));
    }

    /// Passes the context encoding of [`ClientContext::encode_into`] to `sink`, in
    /// pieces, so that a MAC can absorb it without building a buffer first.
    pub(crate) fn write(&self, sink: &mut impl FnMut(&[u8])) {
        // `new` caps the host at MAX_HOST_LEN (1024) bytes, so the length always
        // fits; the fallback only exists to avoid a panic path.
        let host_len = u16::try_from(self.host.len()).unwrap_or(u16::MAX);
        sink(&host_len.to_be_bytes());
        sink(&self.host);
        sink(&self.ip_block.encoded_len().to_be_bytes());
        self.ip_block.write(sink);
        sink(&self.ua_digest);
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
    fn blocks_are_found_again_by_their_key_and_print_as_networks() {
        for (address, v4, v6, network) in [
            ("203.0.113.7", 24, 48, "203.0.113.0/24"),
            ("203.0.113.7", 32, 48, "203.0.113.7/32"),
            ("10.200.3.4", 8, 48, "10.0.0.0/8"),
            ("::ffff:203.0.113.7", 24, 48, "203.0.113.0/24"),
            ("2001:db8:1:2::3", 24, 48, "2001:db8:1::/48"),
            ("2001:db8:1:2::3", 24, 64, "2001:db8:1:2::/64"),
            ("::1", 24, 48, "::/48"),
        ] {
            let block = IpBlock::new(ip(address), v4, v6);
            assert_eq!(IpBlock::from_key(block.key(), v4, v6), block);
            assert_eq!(block.to_string(), network);
        }
    }

    proptest! {
        #[test]
        fn from_key_inverts_key(v4: u32, v6: u128, p4 in 0u8..=32, p6 in 0u8..=128) {
            for ip in [IpAddr::V4(Ipv4Addr::from(v4)), IpAddr::V6(Ipv6Addr::from(v6))] {
                let block = IpBlock::new(ip, p4, p6);
                prop_assert_eq!(IpBlock::from_key(block.key(), p4, p6), block);
            }
        }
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

    #[test]
    fn trim_removes_only_sp_and_htab() {
        assert_eq!(trim_sp_htab(b" \t a b \t "), b"a b");
        assert_eq!(trim_sp_htab(b"\r\nx\n"), b"\r\nx\n");
        assert_eq!(trim_sp_htab(b"\x0bx\x0c"), b"\x0bx\x0c");
        assert_eq!(trim_sp_htab(b" \t "), b"");
        assert_eq!(trim_sp_htab(b""), b"");
    }

    /// `127.0.0.1/32`, `::1/128` and `10.0.0.0/8`, as in the vectors.
    fn trusted() -> IpSet {
        IpSet::new([net("127.0.0.1/32"), net("::1/128"), net("10.0.0.0/8")])
    }

    fn resolve(peer: &str, xff: &[&str]) -> IpAddr {
        let lines: Vec<&[u8]> = xff.iter().map(|l| l.as_bytes()).collect();
        client_ip(ip(peer), &lines, &trusted())
    }

    #[test]
    fn client_ip_trusts_forwarded_headers_only_from_trusted_peers() {
        assert_eq!(
            resolve("198.51.100.1", &["203.0.113.9"]),
            ip("198.51.100.1")
        );
        assert_eq!(resolve("::ffff:198.51.100.1", &[]), ip("198.51.100.1"));
        assert_eq!(resolve("127.0.0.1", &[]), ip("127.0.0.1"));
        assert_eq!(resolve("127.0.0.1", &["203.0.113.9"]), ip("203.0.113.9"));
        assert_eq!(
            resolve("::ffff:127.0.0.1", &["203.0.113.9"]),
            ip("203.0.113.9")
        );
        // An empty trusted set never believes the header.
        let lines: [&[u8]; 1] = [b"203.0.113.9"];
        assert_eq!(
            client_ip(ip("127.0.0.1"), &lines, &IpSet::default()),
            ip("127.0.0.1")
        );
    }

    #[test]
    fn client_ip_walks_right_to_left() {
        // Trusted hops are skipped; the first untrusted element is the client.
        assert_eq!(
            resolve("127.0.0.1", &["192.0.2.1, 203.0.113.9, 10.0.0.2, 10.9.9.9"]),
            ip("203.0.113.9")
        );
        // Elements left of the client are never inspected.
        assert_eq!(
            resolve("127.0.0.1", &["garbage, ,203.0.113.9"]),
            ip("203.0.113.9")
        );
        assert_eq!(
            resolve("127.0.0.1", &["127.0.0.1, 203.0.113.9"]),
            ip("203.0.113.9")
        );
        // Several lines form one list, in order.
        assert_eq!(
            resolve(
                "127.0.0.1",
                &["192.0.2.1", "203.0.113.9, 10.0.0.2", "10.0.0.3"]
            ),
            ip("203.0.113.9")
        );
        // All trusted: the leftmost element.
        assert_eq!(
            resolve("127.0.0.1", &["10.0.0.5", "10.0.0.2"]),
            ip("10.0.0.5")
        );
        // Elements are normalized before the membership test and in the result.
        assert_eq!(
            resolve("127.0.0.1", &["::ffff:203.0.113.9, ::ffff:10.0.0.1"]),
            ip("203.0.113.9")
        );
        assert_eq!(resolve("::1", &["2001:db8::7"]), ip("2001:db8::7"));
        assert_eq!(
            resolve("127.0.0.1", &["\t203.0.113.9  "]),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn malformed_element_on_the_walk_falls_back_to_the_peer() {
        for element in [
            "",
            " ",
            "garbage",
            "unknown",
            "203.0.113.9:4711",
            "[2001:db8::7]",
            "[2001:db8::7]:443",
            "fe80::1%eth0",
            "203.0.113.09",
            "203.0.113",
            "203.0.113.9.1",
            "256.0.0.1",
            "0x7f.0.0.1",
            "::ffff:1.2.3.04",
            "1:2:3:4:5:6:7:8:9",
            "2001:db8::/32",
            "203.0.113.9\r",
            "203.0.113.9\n",
            "\u{663}.0.0.1",
            "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.2555",
        ] {
            assert_eq!(
                resolve("127.0.0.1", &[element]),
                ip("127.0.0.1"),
                "{element:?}"
            );
            // Also when the walk reaches it after a trusted hop.
            let line = format!("{element}, 10.0.0.2");
            assert_eq!(resolve("127.0.0.1", &[&line]), ip("127.0.0.1"), "{line:?}");
        }
        assert_eq!(resolve("127.0.0.1", &["203.0.113.9,"]), ip("127.0.0.1"));
        assert_eq!(resolve("127.0.0.1", &["203.0.113.9", ""]), ip("127.0.0.1"));
        // The longest valid textual form is accepted.
        let longest = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
        assert_eq!(longest.len(), MAX_IP_TEXT_LEN);
        assert_eq!(resolve("127.0.0.1", &[longest]), ip(longest));
        let padded = "0000:0000:0000:0000:0000:0000:198.51.100.200";
        assert_eq!(resolve("127.0.0.1", &[padded]), ip("::198.51.100.200"));
    }

    fn lines(list: &[&'static str]) -> Vec<&'static [u8]> {
        list.iter().map(|l| l.as_bytes()).collect()
    }

    #[test]
    fn effective_scheme_rules() {
        let https = |trusted: bool, list: &[&'static str]| {
            effective_scheme(trusted, &lines(list)) == Scheme::Https
        };
        assert!(https(true, &["https"]));
        assert!(https(true, &["HTTPS"]));
        assert!(https(true, &[" \thttps \t"]));
        assert!(https(true, &["http, https"]));
        assert!(https(true, &["http", "ws, https"]));
        assert!(!https(true, &["https, http"]));
        assert!(!https(true, &["https", "http"]));
        assert!(!https(true, &["https", ""]));
        assert!(!https(true, &["https,"]));
        assert!(!https(true, &["https\r"]));
        assert!(!https(true, &["wss"]));
        assert!(!https(true, &[]));
        assert!(!https(false, &["https"]));
    }

    #[test]
    fn effective_host_rules() {
        let host = |trusted: bool, xfh: &[&'static str], host: Option<&'static str>| {
            effective_host(trusted, &lines(xfh), host.map(str::as_bytes))
        };
        assert_eq!(
            host(false, &["evil.example"], Some("example.com")),
            b"example.com"
        );
        assert_eq!(
            host(true, &["Example.COM"], Some("internal")),
            b"Example.COM"
        );
        assert_eq!(
            host(true, &["a, b.example"], Some("internal")),
            b"b.example"
        );
        assert_eq!(
            host(true, &["a", "b, c.example"], Some("internal")),
            b"c.example"
        );
        assert_eq!(host(true, &["a", ""], Some("example.com")), b"example.com");
        assert_eq!(
            host(true, &["a.example, "], Some("example.com")),
            b"example.com"
        );
        assert_eq!(
            host(true, &[" \tb.example \t"], Some("internal")),
            b"b.example"
        );
        assert_eq!(
            host(true, &[], Some("example.com:8443")),
            b"example.com:8443"
        );
        assert_eq!(host(true, &[""], None), b"");
        assert_eq!(host(false, &[], None), b"");
        // Only SP/HTAB are trimmed.
        assert_eq!(host(true, &["x.example\r"], None), b"x.example\r");
    }

    #[test]
    fn ip_blocks_mask_and_normalize() {
        let block = |addr: &str, v4: u8, v6: u8| IpBlock::new(ip(addr), v4, v6);
        let b = block("203.0.113.77", 24, 64);
        assert_eq!((b.network(), b.prefix()), (ip("203.0.113.0"), 24));
        assert_eq!(b.encode(), [0x04, 24, 203, 0, 113, 0]);
        assert_eq!(block("203.0.113.200", 24, 64), b);
        assert_eq!(block("::ffff:203.0.113.5", 24, 64), b);
        // Prefix 0 keeps no bit; prefixes above the width are clamped.
        let all = block("203.0.113.77", 0, 0);
        assert_eq!((all.network(), all.prefix()), (ip("0.0.0.0"), 0));
        assert_eq!(all.encode(), [0x04, 0, 0, 0, 0, 0]);
        let host = block("203.0.113.77", 200, 0);
        assert_eq!((host.network(), host.prefix()), (ip("203.0.113.77"), 32));
        let v6 = block("2001:db8:abcd:12:3456:789a:bcde:f012", 24, 64);
        assert_eq!((v6.network(), v6.prefix()), (ip("2001:db8:abcd:12::"), 64));
        assert_eq!(v6.encode().len(), 18);
        assert_eq!(v6.encode()[..2], [0x06, 64]);
        let v6_all = block("2001:db8::1", 24, 0);
        assert_eq!((v6_all.network(), v6_all.prefix()), (ip("::"), 0));
        let v6_host = block("2001:db8::1", 24, 255);
        assert_eq!(
            (v6_host.network(), v6_host.prefix()),
            (ip("2001:db8::1"), 128)
        );
        // IPv4-compatible addresses stay IPv6.
        assert_eq!(block("::198.51.100.200", 24, 96).network(), ip("::"));
    }

    #[test]
    fn ip_block_keys() {
        let v4 = IpBlock::new(ip("203.0.113.77"), 24, 64);
        assert_eq!(v4.key(), u128::from(ip_v6("::ffff:203.0.113.0")));
        let v6 = IpBlock::new(ip("2001:db8::1"), 24, 64);
        assert_eq!(v6.key(), u128::from(ip_v6("2001:db8::")));
        // An IPv6 block never collides with an IPv4 block.
        let zero_v4 = IpBlock::new(ip("0.0.0.1"), 8, 64);
        let zero_v6 = IpBlock::new(ip("::1"), 24, 64);
        assert_ne!(zero_v4.key(), zero_v6.key());
    }

    fn ip_v6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn ua_digest_of_absent_header_is_digest_of_empty_string() {
        assert_eq!(ua_digest(None), ua_digest(Some(b"")));
        assert_ne!(ua_digest(Some(b"a")), ua_digest(Some(b"A")));
        assert_eq!(
            ua_digest(None)[..4],
            [0xe3, 0xb0, 0xc4, 0x42],
            "SHA-256 of the empty string"
        );
    }

    #[test]
    fn contexts_lowercase_ascii_only_and_cap_the_host() {
        let block = IpBlock::new(ip("203.0.113.77"), 24, 64);
        let ctx = ClientContext::new(b"EXAMPLE.com:8443", block, Some(b"UA")).unwrap();
        assert_eq!(ctx.host(), b"example.com:8443");
        assert_eq!(ctx.ip_block(), block);
        assert_eq!(ctx.ua_digest(), &ua_digest(Some(b"UA")));
        // Only A-Z are lowercased; other bytes are kept.
        let ctx = ClientContext::new(b"\xc3\x84B.\xff", block, None).unwrap();
        assert_eq!(ctx.host(), b"\xc3\x84b.\xff");
        assert!(ClientContext::new(b"", block, None).is_ok());
        let host_1024 = vec![b'a'; ClientContext::MAX_HOST_LEN];
        assert!(ClientContext::new(&host_1024, block, None).is_ok());
        let host_1025 = vec![b'a'; ClientContext::MAX_HOST_LEN + 1];
        assert_eq!(
            ClientContext::new(&host_1025, block, None),
            Err(ContextError::HostTooLong(1025))
        );
    }

    #[test]
    fn context_encoding_layout() {
        let block = IpBlock::new(ip("2001:db8::1"), 24, 64);
        let ctx = ClientContext::new(b"Host", block, Some(b"ua")).unwrap();
        let mut out = Vec::new();
        ctx.encode_into(&mut out);
        let mut expected = vec![0, 4];
        expected.extend_from_slice(b"host");
        expected.extend_from_slice(&[0, 18]);
        expected.extend_from_slice(&block.encode());
        expected.extend_from_slice(&ua_digest(Some(b"ua")));
        assert_eq!(out, expected);
        // `write` feeds exactly the same bytes.
        let mut pieces = Vec::new();
        ctx.write(&mut |part| pieces.extend_from_slice(part));
        assert_eq!(pieces, expected);
    }

    proptest! {
        #[test]
        fn header_parsing_never_panics(
            peer in any::<[u8; 16]>(),
            v4_peer in any::<bool>(),
            lines in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 0..4),
            host in prop::option::of(prop::collection::vec(any::<u8>(), 0..64)),
            trusted in any::<bool>(),
        ) {
            let peer = if v4_peer {
                IpAddr::V4(Ipv4Addr::new(peer[0], peer[1], peer[2], peer[3]))
            } else {
                IpAddr::V6(Ipv6Addr::from(peer))
            };
            let lines: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
            let set = if trusted {
                IpSet::new([net("0.0.0.0/0"), net("::/0")])
            } else {
                IpSet::default()
            };
            let client = client_ip(peer, &lines, &set);
            // The result is the peer or one of the listed addresses, normalized.
            prop_assert_eq!(normalize_ip(client), client);
            let _ = effective_scheme(trusted, &lines);
            let effective = effective_host(trusted, &lines, host.as_deref());
            let _ = ClientContext::new(effective, IpBlock::new(client, 24, 64), host.as_deref());
        }

        #[test]
        fn forwarded_text_ips_round_trip(addr in any::<[u8; 16]>(), v4 in any::<bool>()) {
            let addr = if v4 {
                IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))
            } else {
                IpAddr::V6(Ipv6Addr::from(addr))
            };
            // Every address std prints is a valid element. With a single element
            // the result is that element, trusted (leftmost) or not.
            let text = addr.to_string();
            let lines: [&[u8]; 1] = [text.as_bytes()];
            let set = IpSet::new([net("127.0.0.1/32")]);
            prop_assert_eq!(client_ip(ip("127.0.0.1"), &lines, &set), normalize_ip(addr));
        }

        #[test]
        fn ip_blocks_clear_host_bits(addr in any::<u128>(), v4 in any::<u32>(), p4 in any::<u8>(), p6 in any::<u8>()) {
            for input in [IpAddr::V6(Ipv6Addr::from(addr)), IpAddr::V4(Ipv4Addr::from(v4))] {
                let block = IpBlock::new(input, p4, p6);
                let net = IpNet::new(block.network(), block.prefix()).unwrap();
                prop_assert_eq!(net.trunc(), net);
                prop_assert!(net.contains(&normalize_ip(input)));
                prop_assert_eq!(IpBlock::new(block.network(), p4, p6), block);
                // Equal keys iff equal blocks (same prefix settings).
                let other = IpBlock::new(IpAddr::V4(Ipv4Addr::from(v4)), p4, p6);
                prop_assert_eq!(block.key() == other.key(), block == other);
            }
        }
    }
}
