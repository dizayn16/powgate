//! Constant-time membership tests for large network lists (the allowlist and the lists of
//! suspects).
//!
//! [`IpSet::contains`] scans every network, and `allowlist` may hold 10 000 of them, a list of
//! suspects a million. [`PrefixSet`] groups the networks by prefix length and keeps one hash set of
//! network addresses per length, so a lookup costs one hash probe per distinct
//! prefix length (at most 33 for IPv4 and 129 for IPv6), whatever the list size.
//! Its answers are those of [`IpSet::contains`], which the tests check.

use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::clientip::{IpSet, normalize_ip};

/// The networks of an [`IpSet`], indexed by prefix length.
#[derive(Clone, Debug, Default)]
pub(crate) struct PrefixSet {
    /// `(prefix length, network addresses)`, one entry per distinct length.
    v4: Vec<(u8, HashSet<u32>)>,
    v6: Vec<(u8, HashSet<u128>)>,
}

impl PrefixSet {
    /// Indexes the (canonical) networks of `set`.
    pub(crate) fn new(set: &IpSet) -> PrefixSet {
        let mut index = PrefixSet::default();
        for net in set.nets() {
            match net {
                IpNet::V4(net) => insert(&mut index.v4, net.prefix_len(), net.network().into()),
                IpNet::V6(net) => insert(&mut index.v6, net.prefix_len(), net.network().into()),
            }
        }
        index
    }

    /// Whether `ip` (after [`normalize_ip`]) lies in one of the networks; the same
    /// answer as [`IpSet::contains`].
    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(ip) => {
                let ip = u32::from(ip);
                self.v4
                    .iter()
                    .any(|(prefix, nets)| nets.contains(&(ip & mask_u32(*prefix))))
            }
            IpAddr::V6(ip) => {
                let ip = u128::from(ip);
                self.v6
                    .iter()
                    .any(|(prefix, nets)| nets.contains(&(ip & mask_u128(*prefix))))
            }
        }
    }
}

fn insert<T: Eq + std::hash::Hash>(index: &mut Vec<(u8, HashSet<T>)>, prefix: u8, network: T) {
    match index.iter_mut().find(|(len, _)| *len == prefix) {
        Some((_, nets)) => {
            nets.insert(network);
        }
        None => index.push((prefix, HashSet::from([network]))),
    }
}

/// The netmask of an IPv4 prefix length (0 to 32; longer ones keep every bit).
fn mask_u32(prefix: u8) -> u32 {
    u32::MAX
        .checked_shl(32u32.saturating_sub(prefix.into()))
        .unwrap_or(0)
}

/// The netmask of an IPv6 prefix length (0 to 128; longer ones keep every bit).
fn mask_u128(prefix: u8) -> u128 {
    u128::MAX
        .checked_shl(128u32.saturating_sub(prefix.into()))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use ipnet::{Ipv4Net, Ipv6Net};
    use proptest::prelude::*;

    use super::*;

    fn set(nets: &[&str]) -> (IpSet, PrefixSet) {
        let set = IpSet::new(nets.iter().map(|net| net.parse::<IpNet>().unwrap()));
        let index = PrefixSet::new(&set);
        (set, index)
    }

    #[test]
    fn masks() {
        assert_eq!(mask_u32(0), 0);
        assert_eq!(mask_u32(8), 0xff00_0000);
        assert_eq!(mask_u32(32), u32::MAX);
        assert_eq!(mask_u128(0), 0);
        assert_eq!(mask_u128(64), u128::MAX << 64);
        assert_eq!(mask_u128(128), u128::MAX);
    }

    #[test]
    fn examples() {
        let (_, index) = set(&["10.0.0.0/8", "192.0.2.7/32", "2001:db8::/32", "::1/128"]);
        for (ip, expected) in [
            ("10.200.3.4", true),
            ("11.0.0.1", false),
            ("192.0.2.7", true),
            ("192.0.2.8", false),
            ("::ffff:10.1.2.3", true),
            ("2001:db8:ffff::1", true),
            ("2001:db9::1", false),
            ("::1", true),
            ("::2", false),
        ] {
            assert_eq!(index.contains(ip.parse().unwrap()), expected, "{ip}");
        }
    }

    #[test]
    fn everything_and_nothing() {
        let (_, all) = set(&["0.0.0.0/0", "::/0"]);
        assert!(all.contains("203.0.113.9".parse().unwrap()));
        assert!(all.contains("2001:db8::9".parse().unwrap()));
        let (_, none) = set(&[]);
        assert!(!none.contains("203.0.113.9".parse().unwrap()));
    }

    fn arb_net() -> impl Strategy<Value = IpNet> {
        prop_oneof![
            (any::<u32>(), 0u8..=32).prop_map(|(addr, len)| {
                IpNet::V4(Ipv4Net::new(Ipv4Addr::from(addr), len).unwrap().trunc())
            }),
            (any::<u128>(), 0u8..=128).prop_map(|(addr, len)| {
                IpNet::V6(Ipv6Net::new(Ipv6Addr::from(addr), len).unwrap().trunc())
            }),
            // IPv4-mapped IPv6 networks, which `IpSet` converts to IPv4.
            (any::<u32>(), 96u8..=128).prop_map(|(addr, len)| {
                let mapped = Ipv4Addr::from(addr).to_ipv6_mapped();
                IpNet::V6(Ipv6Net::new(mapped, len).unwrap().trunc())
            }),
        ]
    }

    /// Addresses near the networks (so that hits are likely) and random ones.
    fn arb_ip(nets: Vec<IpNet>) -> impl Strategy<Value = (Vec<IpNet>, IpAddr)> {
        let near: Vec<IpAddr> = nets.iter().map(IpNet::network).collect();
        let pick = if near.is_empty() {
            Just(IpAddr::V4(Ipv4Addr::UNSPECIFIED)).boxed()
        } else {
            proptest::sample::select(near).boxed()
        };
        let ip = prop_oneof![
            (pick, any::<u32>()).prop_map(|(base, noise)| match base {
                IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) ^ (noise & 0xff))),
                IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) ^ u128::from(noise))),
            }),
            any::<u32>().prop_map(|addr| IpAddr::V4(Ipv4Addr::from(addr))),
            any::<u32>().prop_map(|addr| IpAddr::V6(Ipv4Addr::from(addr).to_ipv6_mapped())),
            any::<u128>().prop_map(|addr| IpAddr::V6(Ipv6Addr::from(addr))),
        ];
        (Just(nets), ip)
    }

    proptest! {
        #[test]
        fn same_answers_as_ipset(
            (nets, ip) in proptest::collection::vec(arb_net(), 0..12).prop_flat_map(arb_ip)
        ) {
            let set = IpSet::new(nets);
            prop_assert_eq!(PrefixSet::new(&set).contains(ip), set.contains(ip));
        }
    }
}
