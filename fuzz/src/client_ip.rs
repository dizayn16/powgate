//! Target `client_ip`: the client's address behind trusted proxies, the effective host
//! and scheme, and the IP block (PROTOCOL.md §3).
//!
//! Lines describe a request and the configuration; other lines are ignored. Header
//! lines may be repeated:
//!
//! ```text
//! peer 127.0.0.1
//! trust 127.0.0.1/32
//! trust 10.0.0.0/8
//! xff 198.51.100.7, 10.0.0.5
//! xff 10.0.0.6
//! host app.example
//! xfh evil.example, App.Example
//! xfp http, https
//! ```
//!
//! Properties:
//!
//! * the client IP is what the walk of §3.1 gives: the nearest hop that is not
//!   trusted, or the peer;
//! * the forwarding headers of a peer that is not trusted change nothing;
//! * what a client puts in front of the list never changes a client IP that is not
//!   itself a trusted proxy;
//! * several field lines mean the same as one line with their elements;
//! * effective host and scheme follow §3.2, and the IP block §3.3.

use std::net::IpAddr;

use powgate::clientip::{
    IpBlock, IpSet, Scheme, client_ip, effective_host, effective_scheme, normalize_ip,
};
use powgate::config::parse_net;

use crate::Reached;
use crate::input;

/// Most networks and most field lines of one header read from an input.
const MAX_ENTRIES: usize = 16;

struct Input<'a> {
    peer: IpAddr,
    trusted: Vec<&'a str>,
    forwarded_for: Vec<&'a [u8]>,
    host: Option<&'a [u8]>,
    forwarded_host: Vec<&'a [u8]>,
    forwarded_proto: Vec<&'a [u8]>,
}

impl<'a> Input<'a> {
    fn parse(data: &'a [u8]) -> Input<'a> {
        let mut input = Input {
            peer: IpAddr::from([127, 0, 0, 1]),
            trusted: Vec::new(),
            forwarded_for: Vec::new(),
            host: None,
            forwarded_host: Vec::new(),
            forwarded_proto: Vec::new(),
        };
        for line in input::lines(data) {
            let (keyword, value) = input::keyword(line);
            let list = match keyword {
                b"peer" => {
                    input.peer = input::number(value).unwrap_or(input.peer);
                    continue;
                }
                b"trust" => {
                    // Only networks that the configuration accepts.
                    if let Some(net) = input::text(value).filter(|net| parse_net(net).is_ok())
                        && input.trusted.len() < MAX_ENTRIES
                    {
                        input.trusted.push(net);
                    }
                    continue;
                }
                b"host" => {
                    input.host = Some(value);
                    continue;
                }
                b"xff" => &mut input.forwarded_for,
                b"xfh" => &mut input.forwarded_host,
                b"xfp" => &mut input.forwarded_proto,
                _ => continue,
            };
            if list.len() < MAX_ENTRIES {
                list.push(value);
            }
        }
        input
    }
}

/// Runs one input.
pub fn check(data: &[u8], reached: Reached) {
    let input = Input::parse(data);
    let trusted = IpSet::new(input.trusted.iter().filter_map(|net| parse_net(net).ok()));
    let networks: Vec<Network> = input
        .trusted
        .iter()
        .filter_map(|net| network(net))
        .collect();
    assert_eq!(networks.len(), input.trusted.len());
    let xff = &input.forwarded_for[..];

    let peer = plain(input.peer);
    let result = client_ip(input.peer, xff, &trusted);
    let (expected, end) = walk(peer, xff, &networks);
    let shown = || String::from_utf8_lossy(data).into_owned();
    assert_eq!(result, expected, "{end:?}\n{}", shown());
    assert_eq!(result, normalize_ip(result), "\n{}", shown());
    assert_eq!(
        trusted.contains(result),
        is_trusted(result, &networks),
        "\n{}",
        shown()
    );
    reached(match end {
        End::UntrustedPeer => "walk: the peer is not trusted",
        End::NoHeader => "walk: no X-Forwarded-For",
        End::Malformed => "walk: a malformed element",
        End::Client => "walk: found the client",
        End::AllTrusted => "walk: every element is trusted",
    });

    // These follow from the walk, but are what callers rely on.
    if end == End::UntrustedPeer {
        assert_eq!(result, peer);
        assert_eq!(result, client_ip(input.peer, &[], &trusted));
    }
    let joined = xff.join(&b","[..]);
    if !xff.is_empty() {
        assert_eq!(
            result,
            client_ip(input.peer, &[&joined], &trusted),
            "one line\n{}",
            shown()
        );
    }
    if end == End::Client {
        assert!(!trusted.contains(result));
        for forged in [&b"192.0.2.1"[..], b"127.0.0.1", b"", b"garbage", b" , ,"] {
            let mut lines = vec![forged];
            lines.extend_from_slice(xff);
            assert_eq!(
                result,
                client_ip(input.peer, &lines, &trusted),
                "{}",
                shown()
            );
            let line = [forged, &joined].join(&b", "[..]);
            assert_eq!(
                result,
                client_ip(input.peer, &[&line], &trusted),
                "{}",
                shown()
            );
        }
    }

    let peer_trusted = trusted.contains(input.peer);
    assert_eq!(peer_trusted, end != End::UntrustedPeer);
    host_and_scheme(&input, peer_trusted, reached);
    for ip in [result, peer] {
        ip_blocks(ip, data);
    }
}

// ---------------------------------------------------------------------------
// §3, transcribed
// ---------------------------------------------------------------------------

/// How the walk over `X-Forwarded-For` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    UntrustedPeer,
    NoHeader,
    Malformed,
    Client,
    AllTrusted,
}

/// §3.1 for a normalized peer.
fn walk(peer: IpAddr, xff: &[&[u8]], trusted: &[Network]) -> (IpAddr, End) {
    if !is_trusted(peer, trusted) {
        return (peer, End::UntrustedPeer);
    }
    if xff.is_empty() {
        return (peer, End::NoHeader);
    }
    let mut elements: Vec<&[u8]> = xff
        .iter()
        .flat_map(|line| line.split(|&b| b == b','))
        .map(input::trim)
        .collect();
    let mut last = peer;
    while let Some(element) = elements.pop() {
        let Some(ip) = input::text(element).and_then(|text| text.parse().ok()) else {
            return (peer, End::Malformed);
        };
        last = plain(ip);
        if !is_trusted(last, trusted) {
            return (last, End::Client);
        }
    }
    (last, End::AllTrusted)
}

/// "Normalize": an IPv4-mapped IPv6 address becomes the IPv4 address.
fn plain(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.octets() {
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d] => IpAddr::from([a, b, c, d]),
            _ => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

/// Address family, address bits and prefix length of a trusted network.
type Network = (bool, u128, u32);

/// `address` or `address/prefix`.
fn network(text: &str) -> Option<Network> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let (v4, bits, width) = bits(address.parse().ok()?);
    Some((v4, bits, prefix.map_or(Some(width), |p| p.parse().ok())?))
}

/// The address as a number, and its width in bits.
fn bits(ip: IpAddr) -> (bool, u128, u32) {
    match ip {
        IpAddr::V4(v4) => (true, u32::from(v4).into(), 32),
        IpAddr::V6(v6) => (false, v6.into(), 128),
    }
}

/// Whether the first `prefix` bits of the address are those of a trusted network.
fn is_trusted(ip: IpAddr, trusted: &[Network]) -> bool {
    let (v4, address, width) = bits(ip);
    trusted.iter().any(|&(net_v4, net, prefix)| {
        net_v4 == v4 && (prefix == 0 || address >> (width - prefix) == net >> (width - prefix))
    })
}

/// §3.2.
fn host_and_scheme(input: &Input, peer_trusted: bool, reached: Reached) {
    // The part after the last comma of the last line, trimmed.
    let last = |lines: &[&[u8]]| {
        let line = lines.last()?;
        let start = line.iter().rposition(|&b| b == b',').map_or(0, |at| at + 1);
        Some(input::trim(&line[start..]).to_vec())
    };
    let own = input.host.unwrap_or_default().to_vec();
    let forwarded = last(&input.forwarded_host).filter(|host| peer_trusted && !host.is_empty());
    if forwarded.is_some() {
        reached("host: from X-Forwarded-Host");
    }
    assert_eq!(
        effective_host(peer_trusted, &input.forwarded_host, input.host),
        forwarded.unwrap_or(own)
    );

    let https = peer_trusted
        && last(&input.forwarded_proto).is_some_and(|p| p.eq_ignore_ascii_case(b"https"));
    if https {
        reached("scheme: https");
    }
    let scheme = effective_scheme(peer_trusted, &input.forwarded_proto);
    assert_eq!(scheme == Scheme::Https, https);
    // Without a trusted peer, only the `Host` header counts.
    assert_eq!(
        effective_host(false, &input.forwarded_host, input.host),
        input.host.unwrap_or_default()
    );
    assert_eq!(
        effective_scheme(false, &input.forwarded_proto),
        Scheme::Http
    );
}

/// §3.3: the first `p` bits are kept, the rest is zero, and the encoding is the
/// family tag, the prefix length and the masked address.
fn ip_blocks(ip: IpAddr, data: &[u8]) {
    // Any prefix lengths do: the defaults, the shortest, the longest, and some that
    // depend on the input.
    let byte = |at: usize| data.get(at).copied().unwrap_or(24);
    let any = (byte(5) % 33, byte(6) % 129);
    for (v4_prefix, v6_prefix) in [(24, 64), (0, 0), (32, 128), any] {
        let block = IpBlock::new(ip, v4_prefix, v6_prefix);
        let (v4, address, width) = bits(ip);
        let prefix = if v4 { v4_prefix } else { v6_prefix };
        let host_bits = width - u32::from(prefix);
        let masked = address
            .checked_shr(host_bits)
            .and_then(|network| network.checked_shl(host_bits))
            .unwrap_or(0);
        assert_eq!(bits(block.network()), (v4, masked, width));
        assert_eq!(block.prefix(), prefix);
        let mut expected = vec![if v4 { 0x04 } else { 0x06 }, prefix];
        if v4 {
            expected.extend_from_slice(&masked.to_be_bytes()[12..]);
        } else {
            expected.extend_from_slice(&masked.to_be_bytes());
        }
        assert_eq!(block.encode(), expected);
        // Every address of the block has the same block and key.
        let other = IpBlock::new(block.network(), v4_prefix, v6_prefix);
        assert_eq!((other, other.key()), (block, block.key()));
    }
}
