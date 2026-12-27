//! Who sent a request (PROTOCOL.md §3): TCP peer, resolved client IP, IP block,
//! effective host and scheme, client context.

use std::net::{IpAddr, SocketAddr};

use http::header::{HOST, USER_AGENT};
use http::{HeaderMap, Uri};

use super::headers::{X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PROTO, first, lines};
use super::state::State;
use crate::clientip::{
    self, ClientContext, ContextError, IpBlock, Scheme, client_ip, normalize_ip,
};
use crate::config::Config;

/// The client of one request.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Visitor {
    /// The normalized TCP peer address.
    pub(crate) peer: IpAddr,
    /// Whether the peer is in `trusted_proxies`.
    pub(crate) peer_trusted: bool,
    /// The resolved client IP (§3.1).
    pub(crate) ip: IpAddr,
    /// The client's IP block (cookie prefixes).
    pub(crate) block: IpBlock,
    /// The client group, whose places `limits.per_block_in_flight` and
    /// `limits.per_block_tunnels` count, and which the adaptive engines measure as one
    /// source: the IPv4 block of `cookie.ipv4_prefix`, or the IPv6 block of
    /// `limits.ipv6_concurrency_prefix` (wider than a /64, which a single allocation
    /// holds by the thousands). [`client_group`] turns the key back into the network.
    pub(crate) concurrency_key: u128,
}

impl Visitor {
    pub(crate) fn identify(state: &State, peer: SocketAddr, headers: &HeaderMap) -> Visitor {
        let peer = normalize_ip(peer.ip());
        let peer_trusted = state.trusted.contains(peer);
        // `client_ip` only reads `X-Forwarded-For` behind a trusted peer.
        let forwarded_for = if peer_trusted {
            lines(headers, &X_FORWARDED_FOR)
        } else {
            Vec::new()
        };
        let ip = client_ip(peer, &forwarded_for, &state.trusted);
        let cookie = &state.config.cookie;
        let ipv6_concurrency_prefix = state.config.limits.ipv6_concurrency_prefix;
        Visitor {
            peer,
            peer_trusted,
            ip,
            block: IpBlock::new(ip, cookie.ipv4_prefix, cookie.ipv6_prefix),
            concurrency_key: IpBlock::new(ip, cookie.ipv4_prefix, ipv6_concurrency_prefix).key(),
        }
    }

    /// The effective host as received (§3.2): a trusted `X-Forwarded-Host`, else the
    /// first `Host` line, else the host of an absolute-form target, else empty.
    pub(crate) fn host<'a>(&self, headers: &'a HeaderMap, uri: &'a Uri) -> &'a [u8] {
        let host = first(headers, &HOST).or_else(|| target_host(uri).map(str::as_bytes));
        clientip::effective_host(self.peer_trusted, &lines(headers, &X_FORWARDED_HOST), host)
    }

    /// The effective scheme (§3.2).
    pub(crate) fn scheme(&self, headers: &HeaderMap) -> Scheme {
        clientip::effective_scheme(self.peer_trusted, &lines(headers, &X_FORWARDED_PROTO))
    }

    /// Whether the peer looks like a front proxy that `trusted_proxies` misses: it is
    /// not trusted, but sends `X-Forwarded-For` and has an address that is not public.
    /// Never true for a public peer: any client can send the header, and the hint names
    /// the peer in the log ([`missed_proxy_hint`]).
    pub(crate) fn may_be_missed_proxy(&self, headers: &HeaderMap) -> bool {
        self.may_be_missed_asker() && headers.contains_key(&X_FORWARDED_FOR)
    }

    /// The same for a peer that asks for a check, which nobody but a front proxy has a
    /// reason to do, whatever it sends ([`missed_asker_hint`]).
    pub(crate) fn may_be_missed_asker(&self) -> bool {
        !self.peer_trusted && !is_public(self.peer)
    }

    /// The client context (§3.3); fails for an effective host over 1024 bytes.
    pub(crate) fn context(
        &self,
        headers: &HeaderMap,
        uri: &Uri,
    ) -> Result<ClientContext, ContextError> {
        ClientContext::new(
            self.host(headers, uri),
            self.block,
            first(headers, &USER_AGENT),
        )
    }
}

/// The network of the client group with the given [`Visitor::concurrency_key`].
pub(crate) fn client_group(config: &Config, concurrency_key: u128) -> IpBlock {
    IpBlock::from_key(
        concurrency_key,
        config.cookie.ipv4_prefix,
        config.limits.ipv6_concurrency_prefix,
    )
}

/// Whether `ip` may be the address of a client on the internet: everything but
/// loopback, private (RFC 1918), shared (100.64.0.0/10, RFC 6598), link-local and unique
/// local addresses.
pub(crate) fn is_public(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            let shared = a == 100 && (64..128).contains(&b);
            !(ip.is_loopback() || ip.is_private() || ip.is_link_local() || shared)
        }
        IpAddr::V6(ip) => !(ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()),
    }
}

/// The log text about a peer for which [`Visitor::may_be_missed_proxy`] holds. It says
/// nothing of what the request contains.
pub(crate) fn missed_proxy_hint(peer: IpAddr) -> String {
    format!(
        "{peer} sends X-Forwarded-For but is not in trusted_proxies, so the header is \
         ignored. If this is your front proxy, add its address to trusted_proxies: until \
         then all visitors count as one client, share its limits and are challenged together"
    )
}

/// The log text about a peer for which [`Visitor::may_be_missed_asker`] holds.
pub(crate) fn missed_asker_hint(peer: IpAddr) -> String {
    format!(
        "{peer} asks for a check (forward_auth.listen) but is not in trusted_proxies, so it \
         gets 403. If this is your front proxy, add its address to trusted_proxies: until then \
         no request gets to an application behind it"
    )
}

/// The authority of an absolute-form target without its user information
/// (`host[:port]`, what a `Host` header carries); `None` for other target forms.
pub(crate) fn target_host(uri: &Uri) -> Option<&str> {
    uri.authority().map(|authority| {
        let authority = authority.as_str();
        // User information cannot contain an unescaped `@`, a host cannot either.
        authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn public_addresses() {
        for ip in [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "169.254.0.1",
            "169.254.255.255",
            "::1",
            "fc00::",
            "fdff:ffff::1",
            "fe80::1",
            "febf::1",
            // The same in the form that a dual-stack listener reports.
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            "::ffff:100.64.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "9.255.255.255",
            "11.0.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "101.64.0.1",
            "169.253.255.255",
            "169.255.0.0",
            "203.0.113.7",
            "::",
            "::2",
            "fbff::1",
            "fe00::1",
            "fe7f::1",
            "fec0::1",
            "2001:db8::1",
            "::ffff:203.0.113.7",
            // Not IPv4-mapped: other forms that carry an IPv4 address.
            "::10.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn only_untrusted_local_peers_that_forward_look_like_a_missed_proxy() {
        let visitor = |peer: &str, peer_trusted| {
            let peer: IpAddr = peer.parse().unwrap();
            let block = IpBlock::new(peer, 24, 64);
            Visitor {
                peer,
                peer_trusted,
                ip: peer,
                block,
                concurrency_key: block.key(),
            }
        };
        let mut forwarded = HeaderMap::new();
        forwarded.insert(X_FORWARDED_FOR, HeaderValue::from_static("203.0.113.7"));
        assert!(visitor("172.18.0.1", false).may_be_missed_proxy(&forwarded));
        assert!(visitor("fd00::1", false).may_be_missed_proxy(&forwarded));
        // Trusted, without the header, and public.
        assert!(!visitor("172.18.0.1", true).may_be_missed_proxy(&forwarded));
        assert!(!visitor("172.18.0.1", false).may_be_missed_proxy(&HeaderMap::new()));
        for public in ["198.51.100.7", "2001:db8::7", "::ffff:198.51.100.7"] {
            assert!(!visitor(public, false).may_be_missed_proxy(&forwarded));
        }

        // Whoever asks for a check needs no header to look like one.
        assert!(visitor("172.18.0.1", false).may_be_missed_asker());
        assert!(!visitor("172.18.0.1", true).may_be_missed_asker());
        assert!(!visitor("198.51.100.7", false).may_be_missed_asker());

        let hint = missed_proxy_hint("172.18.0.1".parse().unwrap());
        assert!(
            hint.starts_with("172.18.0.1 sends X-Forwarded-For but is not in trusted_proxies"),
            "{hint}"
        );
    }

    #[test]
    fn target_hosts() {
        let host = |uri: &str| target_host(&uri.parse().unwrap()).map(str::to_owned);
        assert_eq!(host("/path").as_deref(), None);
        assert_eq!(host("http://app.example/x").as_deref(), Some("app.example"));
        assert_eq!(
            host("http://app.example:8443").as_deref(),
            Some("app.example:8443")
        );
        assert_eq!(
            host("http://user:pw@app.example/x").as_deref(),
            Some("app.example")
        );
        assert_eq!(host("http://[::1]:8080/").as_deref(), Some("[::1]:8080"));
    }
}
