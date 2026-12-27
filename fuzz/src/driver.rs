//! Runs the targets without libFuzzer: over the seeds, over every single small step away
//! from them, and over pseudo-random changes of them that use the words of the target's
//! dictionary.
//!
//! Where the documentation sets a limit, a seed should be exactly at it: the steps then
//! lead to both of its sides in every run, which random changes rarely do.
//!
//! The changes are the same in every run. `FUZZ_INPUTS` sets their number per target
//! (default [`DEFAULT_INPUTS`]); with `cargo test --release`, a million take a few
//! seconds to a minute. A failing input is written to `artifacts/<target>/`, like
//! libFuzzer's, so that it can be kept and run again.

use std::collections::BTreeMap;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::{env, fs};

use powgate::pow::VerifyError;

use crate::Reached;
use crate::input::{self, Rng};

const DEFAULT_INPUTS: usize = 20_000;

/// Longest input, as libFuzzer's default for small seeds.
const MAX_LEN: usize = 4096;

/// Branches that a target must reach, with how often it did.
type Counts = BTreeMap<&'static str, u64>;

#[test]
fn path() {
    run(
        "path",
        crate::path::check,
        &[
            "path: encoded exactly four times",
            "path: encoded more than four times",
            "path: respelled with several encodings",
            "path: suspicious",
            "route: a pass route matched",
            "route: a protecting route matched",
            "route: a protecting route matched another spelling",
            "route: none matched",
            "route: suspicious path under a pass prefix, no route",
            "table: accepted with several routes",
            "table: pass route inside a broader protecting route",
            "table: rejected",
        ],
    );
}

#[test]
fn token() {
    run(
        "token",
        crate::token::check,
        &[
            "cookies: a valid token",
            "cookies: an expired token",
            "cookies: more tokens than are checked",
            "cookies: no token",
            "cookies: only the eighth token is valid",
            "cookies: only the ninth token is valid",
            "cookies: only invalid tokens",
            "cookies: some remain for the upstream",
            "token: bad MAC",
            "token: expired",
            "token: malformed",
            "token: unknown key id",
            "token: valid",
            "token: valid for one more second",
        ],
    );
}

#[test]
fn verify() {
    run(
        "verify",
        crate::verify::check,
        &[
            "body: accepted, canonical",
            "body: accepted, written differently",
            "body: rejected",
            "solution: a puzzle is not solved",
            "solution: accepted",
            "solution: accepted 30 seconds ahead",
            "solution: accepted at the end of the ttl",
            "solution: accepted with max-bits",
            "solution: expired or out of range",
            "solution: not issued to this client",
            "solution: puzzle 0 is one bit short",
            "solution: puzzle 1 is one bit short",
            "solution: puzzle 2 is one bit short",
            "solution: puzzle 3 is one bit short",
        ],
    );
}

#[test]
fn client_ip() {
    run(
        "client_ip",
        crate::client_ip::check,
        &[
            "host: from X-Forwarded-Host",
            "scheme: https",
            "walk: a malformed element",
            "walk: every element is trusted",
            "walk: found the client",
            "walk: no X-Forwarded-For",
            "walk: the peer is not trusted",
        ],
    );
}

#[test]
fn config() {
    run(
        "config",
        crate::config::check,
        &[
            "document: a pass route",
            "document: a ratelimit route",
            "document: a route with its own engine",
            "document: accepted",
            "document: an invalid value",
            "document: beside a front proxy",
            "document: lists of suspects",
            "document: every value at its highest",
            "document: every value at its lowest",
            "document: not YAML or not the schema",
            "word: a duration",
            "word: a network",
        ],
    );
}

#[test]
fn answer_header() {
    run(
        "answer_header",
        crate::answer_header::check,
        &[
            "value: a challenge",
            "value: a challenge that no level asks for",
            "value: challenge_required",
            "value: rate_limited",
            "value: rejected",
            "value: the longest wait",
        ],
    );
}

#[test]
fn network_list() {
    run(
        "network_list",
        crate::network_list::check,
        &[
            "entry: IPv4-mapped IPv6",
            "entry: as wide as allowed",
            "entry: host bits are set",
            "entry: repeated",
            "list: a bad line",
            "list: accepted",
            "list: nothing in it",
            "list: only networks that are too wide",
            "list: some networks are too wide",
        ],
    );
}

/// libFuzzer replaces a wrong token by the right one that it was compared with. In the
/// input that results from it, that one is wrong again.
#[test]
fn token_learned_from_a_comparison() {
    let mut token = "v1.k1.1767227400.12.AAAAAAAAAAAAAAAAAAAAAA".to_owned();
    for _ in 0..100 {
        let input = format!("now 1767226000\ncookie powgate={token}\n");
        crate::token::check(input.as_bytes(), &mut |_| {});
        token = crate::token::right_token(input.as_bytes(), 1_767_227_400, 12);
    }
}

/// The reference cannot tell the right seed of a challenge that was never issued, so there
/// is no comparison that libFuzzer could learn it from. (If an input ever contains one, the
/// two disagree, which is a finding.)
#[test]
fn verify_learns_no_seed_from_the_reference() {
    let [powgate, reference] = crate::verify::never_issued();
    assert!(powgate.is_ok(), "{powgate:?}");
    assert_eq!(reference, Err(VerifyError::ContextMismatch));
}

/// Runs `check` over the seeds of `target` and over changes of them, and requires that
/// every branch of `expected` is reached, by the seeds already.
fn run(target: &str, check: fn(&[u8], Reached), expected: &[&str]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let seeds = seeds(&root.join("seeds").join(target));
    let words = dictionary(&root.join("dictionaries").join(format!("{target}.dict")));
    let artifacts = root.join("artifacts").join(target);
    let mut counts = Counts::new();
    for seed in &seeds {
        one(check, seed, &mut counts, &artifacts);
    }
    for branch in expected {
        assert!(counts.contains_key(branch), "no seed reaches {branch:?}");
    }
    for branch in counts.keys() {
        assert!(expected.contains(branch), "{branch:?} is not listed");
    }

    for input in seeds.iter().flat_map(|seed| steps(seed)) {
        one(check, &input, &mut Counts::new(), &artifacts);
    }

    let inputs = env::var("FUZZ_INPUTS").map_or(DEFAULT_INPUTS, |n| {
        n.parse().expect("FUZZ_INPUTS must be a number")
    });
    let mut rng = Rng::from_bytes(target.as_bytes());
    let mut counts = Counts::new();
    for _ in 0..inputs {
        let input = change(&seeds, &words, &mut rng);
        one(check, &input, &mut counts, &artifacts);
    }
    println!("{target}: {} seeds, {inputs} changed inputs", seeds.len());
    for branch in expected {
        let count = counts.get(branch).copied().unwrap_or(0);
        println!("  {count:>9}  {branch}");
        assert!(
            count > 0 || inputs < DEFAULT_INPUTS,
            "no changed input reaches {branch:?}"
        );
    }
}

fn one(check: fn(&[u8], Reached), input: &[u8], counts: &mut Counts, artifacts: &Path) {
    let result = catch_unwind(AssertUnwindSafe(|| {
        check(input, &mut |branch| *counts.entry(branch).or_default() += 1);
    }));
    if let Err(panic) = result {
        let name = format!("crash-{:016x}", Rng::from_bytes(input).next());
        let file = artifacts.join(name);
        let saved = fs::create_dir_all(artifacts).and_then(|()| fs::write(&file, input));
        eprintln!("the input is in {} ({saved:?})", file.display());
        eprintln!("{}", String::from_utf8_lossy(input));
        resume_unwind(panic);
    }
}

/// The files of `dir`, in a fixed order.
fn seeds(dir: &Path) -> Vec<Vec<u8>> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no seeds in {}", dir.display());
    files.iter().map(|file| fs::read(file).unwrap()).collect()
}

/// The words of a libFuzzer dictionary: lines of the form `"word"`, in which `\\`,
/// `\"` and `\xAB` are escapes; comments start with `#`.
fn dictionary(file: &Path) -> Vec<Vec<u8>> {
    let text = fs::read_to_string(file).unwrap();
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let word = line
                .strip_prefix('"')
                .and_then(|line| line.strip_suffix('"'))
                .unwrap_or_else(|| panic!("{}: {line}", file.display()));
            unescape(word.as_bytes()).unwrap_or_else(|| panic!("{}: {line}", file.display()))
        })
        .collect()
}

fn unescape(mut word: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        word = match word {
            [] => return (!out.is_empty()).then_some(out),
            [b'\\', c @ (b'\\' | b'"'), rest @ ..] => {
                out.push(*c);
                rest
            }
            [b'\\', b'x', high, low, rest @ ..] => {
                let digits = [*high, *low];
                let digits = std::str::from_utf8(&digits).ok()?;
                out.push(u8::from_str_radix(digits, 16).ok()?);
                rest
            }
            [b'\\' | b'"', ..] => return None,
            [byte, rest @ ..] => {
                out.push(*byte);
                rest
            }
        };
    }
}

/// Every single small step away from `seed`: each number one lower and one higher, each
/// word one character shorter and longer, each line left out and repeated.
fn steps(seed: &[u8]) -> Vec<Vec<u8>> {
    let mut steps = Vec::new();
    let mut put = |at: Range<usize>, text: &[u8]| {
        steps.push([&seed[..at.start], text, &seed[at.end..]].concat());
    };
    for at in runs(seed, u8::is_ascii_digit) {
        if let Some(number) = input::number::<i128>(&seed[at.clone()]) {
            put(at.clone(), (number - 1).to_string().as_bytes());
            put(at, (number + 1).to_string().as_bytes());
        }
    }
    for at in runs(seed, |b| b.is_ascii_alphanumeric() || b"-_".contains(b)) {
        let word = &seed[at.clone()];
        put(at.clone(), &word[1..]);
        put(at.clone(), &[&word[..1], word].concat());
        put(at, &[word, &word[word.len() - 1..]].concat());
    }
    for at in runs(seed, |&b| b != b'\n') {
        let line = &seed[at.clone()];
        put(at.clone(), b"");
        put(at, &[line, b"\n", line].concat());
    }
    steps
}

/// Where the longest runs of bytes are that `part` accepts.
fn runs(data: &[u8], part: impl Fn(&u8) -> bool) -> Vec<Range<usize>> {
    let mut end = 0;
    data.chunk_by(|a, b| part(a) == part(b))
        .map(|run| {
            end += run.len();
            end - run.len()..end
        })
        .filter(|run| part(&data[run.start]))
        .collect()
}

/// A seed with one to eight small changes.
fn change(seeds: &[Vec<u8>], words: &[Vec<u8>], rng: &mut Rng) -> Vec<u8> {
    let mut input = seeds[rng.below(seeds.len())].clone();
    // Mostly few: many changes at once rarely leave a document that is accepted.
    let changes = 1 + rng.below(8);
    for _ in 0..1 + rng.below(changes) {
        let at = rng.below(input.len() + 1);
        let end = (at + rng.below(9)).min(input.len());
        match rng.below(12) {
            0..=2 => {
                let word = &words[rng.below(words.len())];
                input.splice(at..at, word.iter().copied());
            }
            3 => {
                let word = &words[rng.below(words.len())];
                input.splice(at..end, word.iter().copied());
            }
            4 => {
                input.drain(at..end);
            }
            5 => {
                let copy = input[at..end].to_vec();
                let to = rng.below(input.len() + 1);
                input.splice(to..to, copy);
            }
            6 => {
                if let Some(byte) = input.get_mut(at) {
                    *byte = rng.next() as u8;
                }
            }
            7 => {
                // Another digit keeps numbers numbers.
                let digits: Vec<usize> = (0..input.len())
                    .filter(|&at| input[at].is_ascii_digit())
                    .collect();
                if !digits.is_empty() {
                    input[digits[rng.below(digits.len())]] = b'0' + rng.below(10) as u8;
                }
            }
            // A whole word or value, such as one number for another.
            8..=9 => {
                let part = |b: &u8| b.is_ascii_alphanumeric() || b"._-$".contains(b);
                let start = input[..at]
                    .iter()
                    .rposition(|b| !part(b))
                    .map_or(0, |i| i + 1);
                let len = input[start..].iter().take_while(|b| part(b)).count();
                let word = &words[rng.below(words.len())];
                input.splice(start..start + len, word.iter().copied());
            }
            // Whole lines, the units of most formats: one is taken over from another
            // seed, repeated or dropped.
            10 => {
                let other = &seeds[rng.below(seeds.len())];
                let line = other[line_at(other, rng.below(other.len() + 1))].to_vec();
                let to = line_at(&input, at).start;
                input.splice(to..to, line);
            }
            _ => {
                let line = line_at(&input, at);
                if rng.one_in(2) {
                    let copy = input[line.clone()].to_vec();
                    input.splice(line.start..line.start, copy);
                } else {
                    input.drain(line);
                }
            }
        }
    }
    input.truncate(MAX_LEN);
    input
}

/// The place of the line that contains `at`, with its line feed.
fn line_at(input: &[u8], at: usize) -> Range<usize> {
    let feed = |&b: &u8| b == b'\n';
    let start = input[..at].iter().rposition(feed).map_or(0, |i| i + 1);
    let end = input[at..]
        .iter()
        .position(feed)
        .map_or(input.len(), |i| at + i + 1);
    start..end
}
