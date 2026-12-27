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
