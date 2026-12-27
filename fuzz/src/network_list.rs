//! Target `network_list`: the files with lists of suspects (docs/CONFIG.md, `suspects`).
//!
//! An input is the file itself.
//!
//! Properties:
//!
//! * a file is accepted if and only if a plain reading of the rules accepts it, with the same
//!   networks and as many that are too wide; otherwise the first bad line is named;
//! * an address that stands in an accepted list is on it, unless its network was left out or
//!   is wider than all of IPv4 (`::ffff:192.0.2.1/95`, on which no IPv4 address is);
//! * the order of the lines means nothing, and neither do repeated ones;
//! * a file that is as large as allowed is read like any other, and one that is larger is
//!   refused, in bytes and in entries;
//! * it does not matter in which pieces a file arrives.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::net::IpAddr;

use powgate::clientip::IpSet;
use powgate::network_list::{Limits, ListError, NetworkList, read};

use crate::Reached;
use crate::input;

/// Runs one input.
pub fn check(data: &[u8], reached: Reached) {
    let shown = || String::from_utf8_lossy(data).into_owned();
    let expected = plainly(data);
    let limits = Limits::default();
    let result = read(data, &limits);
    assert_eq!(outcome(&result), expected.outcome(), "\n{}", shown());
    reached(match &result {
        Ok(_) => "list: accepted",
        Err(ListError::Line(_)) => "list: a bad line",
        Err(ListError::Empty { too_wide: 0 }) => "list: nothing in it",
        Err(ListError::Empty { .. }) => "list: only networks that are too wide",
        Err(error) => panic!("no input is that large: {error}\n{}", shown()),
    });

    // The bad line has one, too, although it is none.
    let entries = expected.entries.len() + usize::from(expected.bad_line.is_some());
    let bytes = u64::try_from(data.len()).unwrap();
    for limits in [Limits { bytes, ..limits }, Limits { entries, ..limits }] {
        let at_the_limit = read(data, &limits);
        assert_eq!(
            outcome(&at_the_limit),
            outcome(&result),
            "{limits:?}\n{}",
            shown()
        );
    }
    // One less is too little, unless a line is bad before that is noticed.
    if let Some(bytes) = bytes.checked_sub(1) {
        match read(data, &Limits { bytes, ..limits }) {
            Err(ListError::TooLarge(n)) => assert_eq!(n, bytes),
            other => assert_eq!(
                outcome(&other),
                Outcome::BadLine(expected.bad_line.unwrap())
            ),
        }
    }
    if let Some(entries) = entries.checked_sub(1) {
        match read(data, &Limits { entries, ..limits }) {
            Err(ListError::TooManyEntries(n)) => assert_eq!(n, entries),
            other => panic!("{:?} with {entries} entries\n{}", outcome(&other), shown()),
        }
    }
    let in_pieces = Pieces {
        rest: data,
        interrupted: false,
    };
    let in_pieces = read(in_pieces, &limits);
    assert_eq!(
        outcome(&in_pieces),
        outcome(&result),
        "in pieces\n{}",
        shown()
    );

    let Ok(list) = result else { return };
    if list.too_wide > 0 {
        reached("list: some networks are too wide");
    }
    assert_eq!(list.warning().is_some(), list.too_wide > 0);
    let set = IpSet::new(list.networks.iter().copied());
    // Canonical already.
    assert_eq!(set.nets(), list.networks);
    let mut networks = BTreeSet::new();
    for &(address, (v4, first, prefix)) in &expected.entries {
        if prefix < shortest(v4) {
            continue;
        }
        let (is_v4, written) = bits(address);
        if is_v4 == v4 {
            assert!(set.contains(address), "{address}\n{}", shown());
            if written != first {
                reached("entry: host bits are set");
            }
        }
        if v4 && address.is_ipv6() {
            reached("entry: IPv4-mapped IPv6");
        }
        if prefix == shortest(v4) {
            reached("entry: as wide as allowed");
        }
        if !networks.insert((v4, first, prefix)) {
            reached("entry: repeated");
        }
    }

    let mut lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    lines.reverse();
    let reversed = read(&lines.join(&b'\n')[..], &limits).unwrap();
    assert_eq!(
        reversed,
        list,
        "from the last line to the first\n{}",
        shown()
    );
    let twice = read(&[data, b"\n", data].concat()[..], &limits).unwrap();
    assert_eq!(twice.networks, list.networks, "twice\n{}", shown());
    assert_eq!(twice.too_wide, 2 * list.too_wide);
}

/// One byte at a time, and an interruption before each of them.
struct Pieces<'a> {
    rest: &'a [u8],
    interrupted: bool,
}

impl Read for Pieces<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let (Some((first, rest)), Some(place)) = (self.rest.split_first(), buffer.first_mut())
        else {
            return Ok(0);
        };
        self.rest = rest;
        *place = *first;
        Ok(1)
    }
}

/// Address family, first address and prefix length.
type Network = (bool, u128, u32);

/// What becomes of a file.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Networks, in ascending order, and how many are too wide.
    List(Vec<Network>, usize),
    /// No networks, but so many that are too wide.
    Nothing(usize),
    BadLine(usize),
    Other,
}

fn outcome(result: &Result<NetworkList, ListError>) -> Outcome {
    match result {
        Ok(list) => {
            let networks = list.networks.iter().map(|network| {
                let (v4, first) = bits(network.addr());
                (v4, first, u32::from(network.prefix_len()))
            });
            let mut networks: Vec<Network> = networks.collect();
            networks.sort_unstable();
            Outcome::List(networks, list.too_wide)
        }
        Err(ListError::Empty { too_wide }) => Outcome::Nothing(*too_wide),
        Err(ListError::Line(line)) => Outcome::BadLine(*line),
        Err(_) => Outcome::Other,
    }
}

// ---------------------------------------------------------------------------
// "Lists of suspects" in CONFIG.md, transcribed
// ---------------------------------------------------------------------------

/// What a file contains up to its first bad line.
#[derive(Default)]
struct Plain {
    /// The address as it is written, and the network that the entry stands for.
    entries: Vec<(IpAddr, Network)>,
    bad_line: Option<usize>,
}

impl Plain {
    fn outcome(&self) -> Outcome {
        if let Some(line) = self.bad_line {
            return Outcome::BadLine(line);
        }
        let networks = self.entries.iter().map(|(_, network)| *network);
        let (taken, too_wide): (Vec<Network>, Vec<Network>) =
            networks.partition(|&(v4, _, prefix)| prefix >= shortest(v4));
        // In ascending order, and each of them once.
        let taken: BTreeSet<Network> = taken.into_iter().collect();
        if taken.is_empty() {
            Outcome::Nothing(too_wide.len())
        } else {
            Outcome::List(taken.into_iter().collect(), too_wide.len())
        }
    }
}

/// The shortest prefix that is not too wide.
fn shortest(v4: bool) -> u32 {
    if v4 { 8 } else { 16 }
}

fn plainly(data: &[u8]) -> Plain {
    let mut plain = Plain::default();
    for (index, line) in data.split(|&b| b == b'\n').enumerate() {
        let comment = line.iter().position(|b| b"#;".contains(b));
        let before = &line[..comment.unwrap_or(line.len())];
        let blank = |b: &u8| b" \t\r".contains(b);
        let Some(start) = before.iter().position(|b| !blank(b)) else {
            continue;
        };
        let end = before.iter().rposition(|b| !blank(b)).unwrap();
        match input::text(&before[start..=end]).and_then(entry) {
            Some(entry) => plain.entries.push(entry),
            None => {
                plain.bad_line = Some(index + 1);
                break;
            }
        }
    }
    plain
}

/// `address` or `address/prefix`.
fn entry(text: &str) -> Option<(IpAddr, Network)> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let width = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        // Every number has one spelling.
        Some(text) => (0..=width).find(|n: &u32| n.to_string() == text)?,
        None => width,
    };
    // The prefix of an IPv4 network that is written as IPv6 is 96 longer.
    let (v4, bits) = bits(address);
    let (width, prefix) = match (v4, address.is_ipv6()) {
        (true, true) if prefix >= 96 => (32, prefix - 96),
        (true, true) => {
            let IpAddr::V6(v6) = address else { return None };
            return Some((address, (false, cleared(v6.into(), 128 - prefix), prefix)));
        }
        _ => (width, prefix),
    };
    Some((address, (v4, cleared(bits, width - prefix), prefix)))
}

/// The address as a number; an IPv4-mapped IPv6 address as the IPv4 address that it is.
fn bits(address: IpAddr) -> (bool, u128) {
    match address {
        IpAddr::V4(v4) => (true, u32::from(v4).into()),
        IpAddr::V6(v6) => match u128::from(v6) {
            bits if bits >> 32 == 0xffff => (true, bits & 0xffff_ffff),
            bits => (false, bits),
        },
    }
}

/// `bits` without the last `host_bits`.
fn cleared(bits: u128, host_bits: u32) -> u128 {
    let network = bits.checked_shr(host_bits).unwrap_or(0);
    network.checked_shl(host_bits).unwrap_or(0)
}
