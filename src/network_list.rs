//! Lists of networks in text files, such as the public ones of addresses that are known for
//! scanning websites or for guessing passwords (docs/CONFIG.md, `suspects`).
//!
//! ```text
//! ; One IPv4 or IPv6 address or CIDR network per line. What follows a ; or a # is a comment.
//! 192.0.2.0/24 ; EXAMPLE1
//! 198.51.100.7     # AS64496
//! 2001:db8::/32
//! ```
//!
//! Such a file is somebody else's, and a cron job has fetched it. So this module is generous
//! about how an entry is written, because lists differ in that, and strict about everything
//! else: an HTML page with an error message, or a download without content, must not take the
//! place of a list.

use std::fs::File;
use std::io::{self, BufRead as _, BufReader, Read};
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;

use crate::clientip::normalize_net;
use crate::token::parse_canonical_decimal;

/// Shortest prefix of an IPv4 network that is taken from a list.
const MIN_IPV4_PREFIX: u8 = 8;
/// Shortest prefix of an IPv6 network that is taken from a list.
const MIN_IPV6_PREFIX: u8 = 16;

/// What the file of a list may contain at most. A larger one is no list.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Bytes.
    pub bytes: u64,
    /// Lines with an entry, whether it is taken or left out.
    pub entries: usize,
}

impl Default for Limits {
    /// 64 MB and 1 000 000 entries.
    fn default() -> Self {
        Limits {
            bytes: 64_000_000,
            entries: 1_000_000,
        }
    }
}

/// The networks of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkList {
    /// At least one. In ascending order, and each of them once; without host bits, and never
    /// IPv4-mapped IPv6.
    pub networks: Vec<IpNet>,
    /// How many entries have been left out, because they are wider than /8 (IPv4) or /16
    /// (IPv6): a list with a mistake in it must not hit half of the internet.
    pub too_wide: usize,
}

impl NetworkList {
    /// What there is to say about entries that have been left out, if there are any: for the
    /// log and for `--check-config`.
    pub fn warning(&self) -> Option<String> {
        (self.too_wide > 0).then(|| {
            format!(
                "networks left out because they are wider than /{MIN_IPV4_PREFIX} (IPv4) or \
                 /{MIN_IPV6_PREFIX} (IPv6): {}",
                self.too_wide
            )
        })
    }
}

/// Why a file is not taken for a list. The text belongs behind the name of the file, and
/// says nothing of what the file contains.
#[derive(Debug, thiserror::Error)]
pub enum ListError {
    /// It cannot be opened or read.
    #[error("cannot be read: {0}")]
    Io(#[from] io::Error),
    /// It is a directory, a pipe or a device.
    #[error("is not a regular file")]
    NotAFile,
    /// The line with this number (the first one is 1) has an entry that is none.
    #[error("line {0} is neither an IP address nor a network in CIDR notation")]
    Line(usize),
    /// It has more than [`Limits::bytes`], which are named here.
    #[error("is larger than {0} bytes")]
    TooLarge(u64),
    /// It has more than [`Limits::entries`], which are named here.
    #[error("has more than {0} entries")]
    TooManyEntries(usize),
    /// Nothing is left of it, as after a failed download.
    #[error(
        "contains no network{}",
        if *too_wide > 0 { ", only ones that are too wide" } else { "" }
    )]
    Empty {
        /// See [`NetworkList::too_wide`].
        too_wide: usize,
    },
}

/// So many networks, in words: for the log and for `--check-config`.
pub fn networks(count: usize) -> String {
    format!("{count} network{}", if count == 1 { "" } else { "s" })
}

/// Opens the file at `path` and reads the list in it.
pub fn load(path: &Path) -> Result<NetworkList, ListError> {
    read_file(&File::open(path)?)
}

/// Reads the list in `file`, with the default [`Limits`].
pub fn read_file(file: &File) -> Result<NetworkList, ListError> {
    // Nobody knows when a pipe or a terminal ends.
    if !file.metadata()?.is_file() {
        return Err(ListError::NotAFile);
    }
    read(file, &Limits::default())
}

/// Reads a list, but never more than one byte beyond `limits`, however long `text` is.
///
/// * `#` and `;` begin a comment, at the start of a line or behind an entry. It may contain
///   any bytes, and need not be UTF-8.
/// * Spaces, tabs and CRs around an entry mean nothing, and neither do lines without one.
/// * An entry is an IPv4 or IPv6 address, or `address/prefix`. Host bits may be set: the
///   entry stands for the network. An IPv4-mapped IPv6 address is the IPv4 address.
/// * Networks wider than /8 (IPv4) or /16 (IPv6) are left out and counted.
/// * Anything else is an error, and so is a list without a single network.
pub fn read(text: impl Read, limits: &Limits) -> Result<NetworkList, ListError> {
    let mut text = BufReader::with_capacity(64 * 1024, text.take(limits.bytes.saturating_add(1)));
    let mut networks = Vec::new();
    let mut too_wide: usize = 0;
    let mut bytes: u64 = 0;
    let mut line = Vec::new();
    for number in 1.. {
        line.clear();
        let length = text.read_until(b'\n', &mut line)?;
        if length == 0 {
            break;
        }
        bytes = bytes.saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
        // Before the line is looked at, because the limit may have cut it off.
        if bytes > limits.bytes {
            return Err(ListError::TooLarge(limits.bytes));
        }
        let Some(entry) = entry(&line) else {
            continue;
        };
        if networks.len().saturating_add(too_wide) >= limits.entries {
            return Err(ListError::TooManyEntries(limits.entries));
        }
        let network = parse_network(entry).ok_or(ListError::Line(number))?;
        if is_too_wide(&network) {
            too_wide = too_wide.saturating_add(1);
        } else {
            networks.push(network);
        }
    }
    if networks.is_empty() {
        return Err(ListError::Empty { too_wide });
    }
    networks.sort_unstable();
    networks.dedup();
    Ok(NetworkList { networks, too_wide })
}

/// What a line has before its comment, without the blanks around it; `None` if that is
/// nothing.
fn entry(line: &[u8]) -> Option<&[u8]> {
    let mut entry = line.split(|b| matches!(b, b'#' | b';')).next()?;
    while let [b' ' | b'\t' | b'\r' | b'\n', rest @ ..] = entry {
        entry = rest;
    }
    while let [rest @ .., b' ' | b'\t' | b'\r' | b'\n'] = entry {
        entry = rest;
    }
    (!entry.is_empty()).then_some(entry)
}

/// The network that an entry stands for; `None` if it is no entry.
fn parse_network(entry: &[u8]) -> Option<IpNet> {
    let entry = std::str::from_utf8(entry).ok()?;
    let (address, prefix) = match entry.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (entry, None),
    };
    // std's parser rejects blanks, zone ids, brackets and IPv4 octets with leading zeros.
    let address: IpAddr = address.parse().ok()?;
    let network = match prefix {
        Some(prefix) => {
            let prefix = parse_canonical_decimal(prefix.as_bytes())?;
            // Fails if the prefix is longer than an address.
            IpNet::new(address, u8::try_from(prefix).ok()?).ok()?
        }
        None => IpNet::from(address),
    };
    Some(normalize_net(network))
}

/// Whether a network, as [`normalize_net`] writes it, is too wide for a list.
fn is_too_wide(network: &IpNet) -> bool {
    let shortest = match network {
        IpNet::V4(_) => MIN_IPV4_PREFIX,
        IpNet::V6(_) => MIN_IPV6_PREFIX,
    };
    network.prefix_len() < shortest
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    fn read_all(text: impl AsRef<[u8]>) -> Result<NetworkList, ListError> {
        read(text.as_ref(), &Limits::default())
    }

    /// The networks of `text`, and how many entries were too wide.
    #[track_caller]
    fn list(text: impl AsRef<[u8]>) -> (Vec<String>, usize) {
        let text = text.as_ref();
        let list = read_all(text)
            .unwrap_or_else(|error| panic!("{:?}: {error}", String::from_utf8_lossy(text)));
        let networks = list.networks.iter().map(ToString::to_string).collect();
        (networks, list.too_wide)
    }

    #[track_caller]
    fn error(text: impl AsRef<[u8]>) -> String {
        let text = text.as_ref();
        match read_all(text) {
            Err(error) => error.to_string(),
            Ok(list) => panic!("{:?}: {list:?}", String::from_utf8_lossy(text)),
        }
    }

    #[test]
    fn entries_with_comments_and_blanks() {
        // The two styles of the lists that are out there, in one file.
        let text = "; A list of examples - (c) nobody\n\
                    ;\n\
                    192.0.2.0/24 ; EXAMPLE1\n\
                    198.51.100.7      # TH  AS64496   Example Public Company Limited\n\
                    \n\
                    #203.0.113.9\n\
                    \t 203.0.113.0/28\t;no blank behind it\r\n\
                    2001:db8::/32#nor in front of it\n\
                    \r\n\
                    2001:DB8:1::1 \t \r\n\
                    203.0.113.77 ; a # b ; c";
        let networks = [
            "192.0.2.0/24",
            "198.51.100.7/32",
            "203.0.113.0/28",
            "203.0.113.77/32",
            "2001:db8::/32",
            "2001:db8:1::1/128",
        ];
        assert_eq!(list(text), (networks.map(str::to_owned).to_vec(), 0));
        // Comments are not looked at, whatever bytes they have.
        let latin1 = b"192.0.2.1 # Soci\xe9t\xe9\n\xff";
        assert_eq!(error(latin1), error("\n?"));
        assert_eq!(list(&latin1[..latin1.len() - 1]).0, ["192.0.2.1/32"]);
    }

    #[test]
    fn an_entry_stands_for_its_network() {
        for (entry, network) in [
            ("192.0.2.77/24", "192.0.2.0/24"),
            ("192.0.2.77/32", "192.0.2.77/32"),
            ("10.255.255.255/8", "10.0.0.0/8"),
            ("2001:db8::ffff/64", "2001:db8::/64"),
            // IPv4-mapped IPv6 is IPv4, which is how powgate compares addresses.
            ("::ffff:192.0.2.77", "192.0.2.77/32"),
            ("::ffff:c000:24d/120", "192.0.2.0/24"),
            ("::ffff:192.0.2.77/104", "192.0.0.0/8"),
            // Other forms that carry an IPv4 address are not.
            ("::192.0.2.77", "::c000:24d/128"),
            ("64:ff9b::c000:24d", "64:ff9b::c000:24d/128"),
        ] {
            assert_eq!(list(entry), (vec![network.to_owned()], 0), "{entry}");
        }
        // Each network once, however often and in whatever form it is there.
        let same = "192.0.2.1/24\n192.0.2.0/24\n::ffff:192.0.2.9/120\n192.0.2.200/24\n";
        assert_eq!(list(same), (vec!["192.0.2.0/24".to_owned()], 0));
    }

    #[test]
    fn networks_that_are_too_wide_are_left_out_and_counted() {
        for (entry, taken) in [
            ("10.0.0.0/8", true),
            ("10.0.0.0/7", false),
            ("0.0.0.0/0", false),
            ("2001::/16", true),
            ("2000::/15", false),
            ("::/0", false),
            // /8 and /7 of IPv4, not /104 and /103 of IPv6.
            ("::ffff:10.0.0.0/104", true),
            ("::ffff:10.0.0.0/103", false),
            ("::ffff:0:0/96", false),
        ] {
            let (networks, too_wide) = list(format!("192.0.2.1\n{entry}\n"));
            let expected = if taken { (2, 0) } else { (1, 1) };
            assert_eq!((networks.len(), too_wide), expected, "{entry}");
        }
        let some = read_all("0.0.0.0/0\n192.0.2.1\n::/0\n").unwrap();
        assert_eq!(
            some.warning().unwrap(),
            "networks left out because they are wider than /8 (IPv4) or /16 (IPv6): 2"
        );
        assert_eq!(read_all("192.0.2.1").unwrap().warning(), None);
    }

    #[test]
    fn anything_else_makes_the_file_invalid() {
        for entry in [
            "x",
            "192.0.2",
            "192.0.2.1.1",
            "192.0.2.01",
            "192.0.2.256",
            "192.0.2.0/33",
            "192.0.2.0/024",
            "192.0.2.0/+24",
            "192.0.2.0/-1",
            "192.0.2.0/",
            "192.0.2.0/24/24",
            "192.0.2.0/ 24",
            "192.0.2.0 /24",
            "192.0.2.0/255.255.255.0",
            "192.0.2.0/18446744073709551640",
            "/24",
            "192.0.2.1:80",
            "192.0.2.1 192.0.2.2",
            "192.0.2.1,192.0.2.2",
            "192.0.2.1-192.0.2.9",
            "192.0.2.1\r192.0.2.2",
            "\"192.0.2.1\"",
            "2001:db8::/129",
            "2001:db8:::1",
            "[2001:db8::1]",
            "fe80::1%eth0",
            "example.com",
            "// a comment of another kind",
            // Blanks that are none here.
            "192.0.2.1\u{a0}",
            "192.0.2.1\u{b}",
            "192.0.2.1\0",
            "\u{feff}192.0.2.1",
        ] {
            let text = format!("# the first line\n192.0.2.1\n\n {entry} ; comment\n?\n");
            // The number of the line, and nothing of what is in it.
            assert_eq!(
                error(text),
                "line 4 is neither an IP address nor a network in CIDR notation",
                "{entry:?}"
            );
        }
        // What a failed download leaves behind.
        let page = "<!DOCTYPE html>\n<html><head><title>429</title></head></html>\n";
        assert!(error(page).starts_with("line 1 is neither "));
        assert!(error([0x1f, 0x8b, 8, 0, 0, 10, 0xff]).starts_with("line 1 is neither "));
    }

    #[test]
    fn a_list_has_at_least_one_network() {
        for text in [
            "",
            "\n",
            " \r\n\t\n",
            "# only\n; comments",
            "#192.0.2.1\n;192.0.2.2",
        ] {
            assert_eq!(error(text), "contains no network", "{text:?}");
        }
        assert_eq!(
            error("0.0.0.0/0\n::/1 # nearly all\n"),
            "contains no network, only ones that are too wide"
        );
    }

    #[test]
    fn a_file_is_only_read_up_to_the_limits() {
        let text = "192.0.2.1\n# 7 more\n0.0.0.0/0\n192.0.2.2\n192.0.2.2";
        let bytes = u64::try_from(text.len()).unwrap();
        let read = |bytes, entries| read(text.as_bytes(), &Limits { bytes, entries });
        // Entries count whether or not they are new, or are taken at all; comments do not.
        assert_eq!(read(bytes, 4).unwrap().networks.len(), 2);
        assert_eq!(
            read(bytes, 3).unwrap_err().to_string(),
            "has more than 3 entries"
        );
        // A line that the limit cuts off is not what is wrong.
        for bytes in [0, 1, 5, bytes - 1] {
            assert_eq!(
                read(bytes, 4).unwrap_err().to_string(),
                format!("is larger than {bytes} bytes")
            );
        }

        /// A file without an end, which counts what is read of it.
        struct Endless(u64);
        impl Read for Endless {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                buffer.fill(b'#');
                self.0 += u64::try_from(buffer.len()).unwrap();
                Ok(buffer.len())
            }
        }
        let limits = Limits {
            bytes: 1_000_000,
            entries: 1,
        };
        let mut endless = Endless(0);
        let error = super::read(&mut endless, &limits).unwrap_err();
        assert!(matches!(error, ListError::TooLarge(1_000_000)), "{error}");
        assert_eq!(endless.0, 1_000_001);
    }

    #[test]
    fn the_default_limits_are_the_documented_ones() {
        let limits = Limits::default();
        assert_eq!((limits.bytes, limits.entries), (64_000_000, 1_000_000));
        // As many entries as allowed, and one more.
        let mut text = "2001:db8::1\n".repeat(limits.entries);
        assert_eq!(list(&text).0, ["2001:db8::1/128"]);
        text.push_str("2001:db8::1");
        assert_eq!(error(&text), "has more than 1000000 entries");
    }

    #[test]
    fn only_regular_files_are_read() {
        let missing = Path::new("/nonexistent/powgate/list.txt");
        let error = load(missing).unwrap_err().to_string();
        assert!(error.starts_with("cannot be read: "), "{error}");
        // On some systems a directory cannot even be opened.
        let error = load(&std::env::temp_dir()).unwrap_err();
        assert!(matches!(error, ListError::NotAFile | ListError::Io(_)));
        #[cfg(unix)]
        assert!(matches!(error, ListError::NotAFile), "{error}");

        let path = std::env::temp_dir().join(format!("powgate-list-{}", std::process::id()));
        std::fs::write(&path, "192.0.2.1\n").unwrap();
        let read = load(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read.unwrap().networks.len(), 1);
    }

    /// A network as address family, first address and prefix length.
    type Plain = (bool, u128, u32);

    /// The rules once more, as plainly as possible: networks and entries that are too wide, or
    /// the number of the first bad line.
    fn plainly(text: &[u8]) -> Result<(BTreeSet<Plain>, usize), usize> {
        let (mut networks, mut too_wide) = (BTreeSet::new(), 0);
        for (index, line) in text.split(|&b| b == b'\n').enumerate() {
            let line: String = line.iter().map(|&b| char::from(b)).collect();
            let end = line.find(['#', ';']).unwrap_or(line.len());
            let entry = line[..end].trim_matches([' ', '\t', '\r']);
            if entry.is_empty() {
                continue;
            }
            match plain_network(entry) {
                None => return Err(index + 1),
                Some((v4, _, prefix)) if prefix < if v4 { 8 } else { 16 } => too_wide += 1,
                Some(network) => {
                    networks.insert(network);
                }
            }
        }
        Ok((networks, too_wide))
    }

    fn plain_network(entry: &str) -> Option<Plain> {
        let parts: Vec<&str> = entry.split('/').collect();
        let (v4, address, width) = match parts[0].parse().ok()? {
            IpAddr::V4(ip) => (true, u128::from(u32::from(ip)), 32),
            IpAddr::V6(ip) => (false, u128::from(ip), 128),
        };
        let prefix = match parts[1..] {
            [] => width,
            // Numbers have one spelling here.
            [text] => (0..=width).find(|n| n.to_string() == text)?,
            _ => return None,
        };
        let cleared = |address: u128, host_bits: u32| {
            let network = address.checked_shr(host_bits).unwrap_or(0);
            network.checked_shl(host_bits).unwrap_or(0)
        };
        let network = cleared(address, width - prefix);
        if !v4 && prefix >= 96 && network >> 32 == 0xffff {
            return Some((true, network & 0xffff_ffff, prefix - 96));
        }
        Some((v4, network, prefix))
    }

    fn plain(network: &IpNet) -> Plain {
        let address = match network.addr() {
            IpAddr::V4(ip) => u128::from(u32::from(ip)),
            IpAddr::V6(ip) => u128::from(ip),
        };
        let v4 = matches!(network, IpNet::V4(_));
        (v4, address, network.prefix_len().into())
    }

    /// Lines of a list, and now and then what is nearly one.
    fn arb_text() -> impl Strategy<Value = Vec<u8>> {
        let address = prop_oneof![
            4 => any::<u32>().prop_map(|ip| std::net::Ipv4Addr::from(ip).to_string()),
            2 => any::<u128>().prop_map(|ip| std::net::Ipv6Addr::from(ip).to_string()),
            1 => any::<u32>()
                .prop_map(|ip| std::net::Ipv4Addr::from(ip).to_ipv6_mapped().to_string()),
            2 => (0u8..4).prop_map(|n| format!("192.0.2.{n}")),
        ];
        let prefix = prop_oneof![
            4 => Just(String::new()),
            3 => (0u8..=33).prop_map(|n| format!("/{n}")),
            2 => (0u8..=129).prop_map(|n| format!("/{n}")),
        ];
        let blank = || "[ \t\r]{0,2}";
        let comment = prop_oneof![
            3 => Just(Vec::new()),
            2 => ("[;#]", proptest::collection::vec(any::<u8>(), 0..12))
                .prop_map(|(start, text)| [start.as_bytes(), &text].concat()),
        ];
        let entry = prop_oneof![
            30 => (address, prefix).prop_map(|(address, prefix)| address + &prefix),
            5 => Just(String::new()),
            1 => "[0-9a-f:./ ]{1,12}",
        ];
        let line =
            (blank(), entry, blank(), comment).prop_map(|(before, entry, after, comment)| {
                [
                    before.as_bytes(),
                    entry.as_bytes(),
                    after.as_bytes(),
                    &comment,
                ]
                .concat()
            });
        let text = proptest::collection::vec(line, 0..12).prop_map(|lines| lines.join(&b'\n'));
        prop_oneof![
            9 => text,
            1 => proptest::collection::vec(any::<u8>(), 0..80),
        ]
    }

    proptest! {
        #[test]
        fn the_same_as_a_plain_reading_of_the_rules(text in arb_text()) {
            match (read_all(&text), plainly(&text)) {
                (Err(ListError::Line(line)), Err(expected)) => prop_assert_eq!(line, expected),
                (Err(ListError::Empty { too_wide }), Ok((networks, expected))) => {
                    prop_assert_eq!((networks.len(), too_wide), (0, expected));
                }
                (Ok(list), Ok((networks, too_wide))) => {
                    let ours: Vec<Plain> = list.networks.iter().map(plain).collect();
                    prop_assert_eq!(&ours.iter().copied().collect::<BTreeSet<_>>(), &networks);
                    prop_assert_eq!(ours.len(), networks.len(), "each network once");
                    prop_assert!(list.networks.is_sorted());
                    prop_assert_eq!(list.too_wide, too_wide);
                }
                (ours, expected) => prop_assert!(false, "{ours:?} instead of {expected:?}"),
            }
        }
    }
}
