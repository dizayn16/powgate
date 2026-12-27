//! Target `verify`: the body of `POST /.powgate/verify` and the check of a solution
//! (PROTOCOL.md §4, §5.2, §5.3).
//!
//! An input looks like a request: lines that describe the server and the client, an
//! empty line, and the body. The body can use the values of a challenge that was
//! really issued for this client and solved, so that inputs get past the MAC:
//!
//! ```text
//! now 1767225700
//! ttl 300
//! max-bits 22
//! challenge 8
//! content-type application/json
//!
//! {"v":1,"ts":$ts,"bits":$bits,"rand":"$rand","seed":"$seed","nonces":["$n0","$n1","$n2","$n3"]}
//! ```
//!
//! `challenge` is the difficulty of the challenge: 7 (below the minimum), 8, 9 or 12.
//! `$short0` to `$short3` are nonces whose hash has exactly one leading zero bit too
//! few. `stray` as a further line makes the request come from another client.
//!
//! Properties:
//!
//! * a body is accepted exactly if it follows the grammar of §5.2, judged by a small
//!   JSON reader that shares nothing with the server's, and gives the same values;
//! * writing an accepted request as canonical JSON and parsing it gives it again;
//! * [`pow::verify`] gives the result of the first failing step of §5.3; in particular
//!   it accepts nothing but a fresh challenge that this server issued to this client
//!   and whose four puzzles are solved;
//! * the `Content-Type` rule of §5.3.

use std::sync::OnceLock;

use powgate::clientip::{ClientContext, IpBlock};
use powgate::config::Secret;
use powgate::pow::{self, Challenge, Solved, VerifyError, VerifyParams, VerifyRequest};

use crate::Reached;
use crate::input::{self, Rng};

/// The issue time of the challenges.
const ISSUED: u64 = 1_767_225_600;

struct Input<'a> {
    now: u64,
    ttl: u64,
    max_bits: u8,
    challenge: u8,
    stray: bool,
    content_type: Option<&'a [u8]>,
    body: &'a [u8],
}

impl<'a> Input<'a> {
    fn parse(data: &'a [u8]) -> Input<'a> {
        let mut input = Input {
            now: ISSUED,
            ttl: 300,
            max_bits: 22,
            challenge: 8,
            stray: false,
            content_type: None,
            body: b"",
        };
        // A final line feed belongs to the file, not to the body.
        let mut rest = data.strip_suffix(b"\n").unwrap_or(data);
        loop {
            let (line, after) = match rest.iter().position(|&b| b == b'\n') {
                Some(end) => (&rest[..end], &rest[end + 1..]),
                None => (rest, &rest[rest.len()..]),
            };
            let (keyword, value) = input::keyword(line);
            match keyword {
                b"now" => input.now = input::number(value).unwrap_or(input.now),
                b"ttl" => input.ttl = input::number(value).unwrap_or(input.ttl),
                b"max-bits" => input.max_bits = input::number(value).unwrap_or(input.max_bits),
                b"challenge" => input.challenge = input::number(value).unwrap_or(input.challenge),
                b"stray" => input.stray = true,
                b"content-type" => input.content_type = Some(value),
                _ => {}
            }
            rest = after;
            if line.is_empty() || rest.is_empty() {
                input.body = rest;
                return input;
            }
        }
    }
}

/// The server's secret, two clients, and the solved challenges of the first one.
struct Fixture {
    secret: Secret,
    client: ClientContext,
    stranger: ClientContext,
    solved: [Genuine; 4],
}

impl Fixture {
    /// Whether the challenge of `request` is one that the server issued.
    fn issued(&self, request: &VerifyRequest) -> bool {
        let challenge = |r: &VerifyRequest| (r.ts, r.bits, r.rand, r.seed);
        let mut issued = self.solved.iter().map(|g| challenge(&g.request));
        issued.any(|issued| issued == challenge(request))
    }
}

/// A challenge that the server issued.
struct Genuine {
    /// Its solution.
    request: VerifyRequest,
    /// For every puzzle, a nonce that lacks a single leading zero bit.
    short: [u64; pow::K],
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let secret = Secret::from_bytes(vec![0x11; 32]).expect("32 bytes are enough");
        let client = |ip: [u8; 4]| {
            ClientContext::new(b"app.example", IpBlock::new(ip.into(), 24, 64), Some(b"UA"))
                .expect("a short host")
        };
        let solved = [7, 8, 9, 12].map(|bits| {
            let rand = [bits; pow::RAND_LEN];
            let ctx = client([203, 0, 113, 77]);
            let challenge = Challenge::new(&secret, &ctx, bits, ISSUED, rand);
            let short = [0, 1, 2, 3].map(|j| {
                let mut nonces = 0..u64::MAX;
                let short = nonces.find(|&n| missing_bits(&challenge.seed, bits, j, n) == 1);
                short.expect("one nonce in 2^(bits - 2) is short of one bit")
            });
            Genuine {
                request: VerifyRequest {
                    ts: challenge.ts,
                    bits,
                    rand,
                    seed: challenge.seed,
                    nonces: pow::solve(&challenge.seed, bits),
                },
                short,
            }
        });
        Fixture {
            client: client([203, 0, 113, 77]),
            stranger: client([203, 0, 114, 77]),
            secret,
            solved,
        }
    })
}

/// What powgate and the reference say about a challenge that was never issued, but has the
/// right seed and is solved.
#[cfg(test)]
pub(crate) fn never_issued() -> [Result<Solved, VerifyError>; 2] {
    let Fixture { secret, client, .. } = fixture();
    let (ts, bits, rand) = (ISSUED + 1, 8, [8; pow::RAND_LEN]);
    let seed = pow::compute_seed(secret, client, ts, bits, &rand);
    let request = VerifyRequest {
        ts,
        bits,
        rand,
        seed,
        nonces: pow::solve(&seed, bits),
    };
    let params = VerifyParams {
        challenge_ttl: 300,
        max_bits: 22,
    };
    [
        pow::verify(secret, client, &request, ts, &params),
        verify(fixture().issued(&request), &request, ts, &params),
    ]
}

/// Reached when all puzzles but this one are solved, and this one but for one bit.
const ONE_BIT_SHORT: [&str; pow::K] = [
    "solution: puzzle 0 is one bit short",
    "solution: puzzle 1 is one bit short",
    "solution: puzzle 2 is one bit short",
    "solution: puzzle 3 is one bit short",
];

/// Runs one input.
pub fn check(data: &[u8], reached: Reached) {
    let input = Input::parse(data);
    let fixture = fixture();
    let genuine = fixture
        .solved
        .iter()
        .find(|solved| solved.request.bits == input.challenge)
        .unwrap_or(&fixture.solved[1]);
    let body = insert_values(input.body, genuine);

    let media_type = input.content_type.map(|value| {
        let end = value.iter().position(|&b| b == b';').unwrap_or(value.len());
        input::trim(&value[..end]).to_ascii_lowercase()
    });
    assert_eq!(
        pow::is_json_content_type(input.content_type),
        media_type.as_deref() == Some(b"application/json")
    );

    let result = VerifyRequest::parse(&body);
    let shown = || String::from_utf8_lossy(&body).into_owned();
    assert_eq!(result.ok(), body::read(&body), "{}", shown());
    let request = match result {
        Ok(request) => request,
        Err(error) => {
            assert_eq!(error, VerifyError::BadRequest);
            reached("body: rejected");
            return;
        }
    };
    // White space after the object changes nothing, up to the size limit.
    let mut padded = body.clone();
    padded.resize(2048, b' ');
    assert_eq!(VerifyRequest::parse(&padded), Ok(request));
    padded.push(b' ');
    assert_eq!(VerifyRequest::parse(&padded), Err(VerifyError::BadRequest));
    let canonical = request.to_json();
    assert_eq!(VerifyRequest::parse(canonical.as_bytes()), Ok(request));
    if canonical.as_bytes() == body {
        reached("body: accepted, canonical");
    } else {
        reached("body: accepted, written differently");
    }

    let ctx = if input.stray {
        &fixture.stranger
    } else {
        &fixture.client
    };
    let params = VerifyParams {
        challenge_ttl: input.ttl,
        max_bits: input.max_bits,
    };
    // Only the first client got challenges, and all of them are known. No other seed is
    // authentic, and no field of a challenge can be exchanged.
    let issued = !input.stray && fixture.issued(&request);
    let result = pow::verify(&fixture.secret, ctx, &request, input.now, &params);
    let expected = verify(issued, &request, input.now, &params);
    assert_eq!(
        result,
        expected,
        "at {} with {params:?}: {}",
        input.now,
        shown()
    );
    if issued {
        // All of the seed counts, which has to be tried here: hardly any input comes close
        // to a right one.
        let mut close = request;
        let bit = Rng::from_bytes(data).below(8 * pow::SEED_LEN);
        close.seed[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            pow::verify(&fixture.secret, ctx, &close, input.now, &params),
            verify(false, &close, input.now, &params),
            "with bit {bit} of the seed changed: {}",
            shown()
        );
    }
    reached(match result {
        Ok(_) => "solution: accepted",
        Err(VerifyError::Expired) => "solution: expired or out of range",
        Err(VerifyError::ContextMismatch) => "solution: not issued to this client",
        Err(VerifyError::InvalidSolution) => "solution: a puzzle is not solved",
        Err(VerifyError::BadRequest) => unreachable!("a parsed request is not malformed"),
    });

    if result == Err(VerifyError::InvalidSolution) {
        let missing = |j| missing_bits(&request.seed, request.bits, j, request.nonces[j as usize]);
        let missing = [0, 1, 2, 3].map(missing);
        if let Some(j) = missing.iter().position(|&bits| bits == 1)
            && missing.iter().sum::<u32>() == 1
        {
            reached(ONE_BIT_SHORT[j]);
        }
    }
    if let Ok(solved) = result {
        assert_eq!((solved.ts, solved.bits), (request.ts, request.bits));
        if input.now.checked_add(30) == Some(solved.ts) {
            reached("solution: accepted 30 seconds ahead");
        }
        if solved.ts.checked_add(input.ttl) == Some(input.now) {
            reached("solution: accepted at the end of the ttl");
        }
        if solved.bits == input.max_bits {
            reached("solution: accepted with max-bits");
        }
    }
}

/// `$ts`, `$bits`, `$rand`, `$seed`, `$n0` to `$n3` and `$short0` to `$short3` replaced
/// by the values of the challenge.
fn insert_values(body: &[u8], genuine: &Genuine) -> Vec<u8> {
    // The canonical JSON has every value in its text form.
    let json = genuine.request.to_json();
    let strings: Vec<&str> = json.split('"').collect();
    let after = |key: &str| {
        let at = strings.iter().position(|text| *text == key);
        at.and_then(|at| strings.get(at + 2)).copied().unwrap_or("")
    };
    let mut values = vec![
        ("$ts", genuine.request.ts.to_string()),
        ("$bits", genuine.request.bits.to_string()),
        ("$rand", after("rand").to_owned()),
        ("$seed", after("seed").to_owned()),
    ];
    let solved = ["$n0", "$n1", "$n2", "$n3"]
        .into_iter()
        .zip(genuine.request.nonces);
    let short = ["$short0", "$short1", "$short2", "$short3"];
    for (name, nonce) in solved.chain(short.into_iter().zip(genuine.short)) {
        values.push((name, format!("{nonce:016x}")));
    }

    let mut out = Vec::new();
    let mut rest = body;
    while let [first, tail @ ..] = rest {
        let value = values
            .iter()
            .find_map(|(name, value)| Some((value, rest.strip_prefix(name.as_bytes())?)));
        if let Some((value, after)) = value {
            out.extend_from_slice(value.as_bytes());
            rest = after;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    out
}

/// §5.3, steps 7 to 10, in wider integers instead of saturating ones. `issued` says whether
/// the server issued this challenge to this client. The seed that any other challenge would
/// need is not computed here on purpose (see the module `lib`).
fn verify(
    issued: bool,
    request: &VerifyRequest,
    now: u64,
    params: &VerifyParams,
) -> Result<Solved, VerifyError> {
    let (ts, now) = (i128::from(request.ts), i128::from(now));
    if ts > now + 30 || now - ts > i128::from(params.challenge_ttl) {
        return Err(VerifyError::Expired);
    }
    if !issued {
        return Err(VerifyError::ContextMismatch);
    }
    if request.bits < 8 || request.bits > params.max_bits {
        return Err(VerifyError::Expired);
    }
    for (j, nonce) in (0..).zip(request.nonces) {
        if missing_bits(&request.seed, request.bits, j, nonce) > 0 {
            return Err(VerifyError::InvalidSolution);
        }
    }
    Ok(Solved {
        ts: request.ts,
        bits: request.bits,
    })
}

/// How many leading zero bits the hash of a nonce lacks for a puzzle of a challenge with
/// `bits` (§4.3, §4.4). Reads the first 128 bits as a number, which is enough for every
/// difficulty that a server issues.
fn missing_bits(seed: &[u8; pow::SEED_LEN], bits: u8, j: u32, nonce: u64) -> u32 {
    let hash = pow::puzzle_hash(seed, j, nonce);
    let first = hash[..16].iter().fold(0, |n, &b| (n << 8) | u128::from(b));
    (u32::from(bits) - 2).saturating_sub(first.leading_zeros())
}

/// The strict body grammar of §5.2.
mod body {
    use powgate::pow::VerifyRequest;

    /// A JSON value as far as a valid body can contain it.
    enum Value {
        Integer(u64),
        String(String),
        Strings(Vec<String>),
    }

    /// The request in `body`, or `None` if the body is bad.
    pub(super) fn read(body: &[u8]) -> Option<VerifyRequest> {
        if body.len() > 2048 {
            return None;
        }
        let mut reader = Reader {
            rest: std::str::from_utf8(body).ok()?,
        };
        let mut members = Vec::new();
        reader.token('{')?;
        loop {
            reader.space();
            let key = reader.string()?;
            reader.token(':')?;
            members.push((key, reader.value()?));
            if reader.token(',').is_none() {
                break;
            }
        }
        reader.token('}')?;
        reader.space();
        if !reader.rest.is_empty() || members.len() != 6 {
            return None;
        }

        // Six members and each of the six keys found: none twice, none unknown.
        let member = |key: &str| {
            let found = members.iter().find(|(name, _)| name == key);
            found.map(|(_, value)| value)
        };
        let integer = |key: &str, max: u64| match member(key)? {
            Value::Integer(n) if *n <= max => Some(*n),
            _ => None,
        };
        let bytes = |key: &str, len: usize| match member(key)? {
            Value::String(text) => base64url(text, len),
            _ => None,
        };
        let Value::Strings(nonces) = member("nonces")? else {
            return None;
        };
        let nonces: Option<Vec<u64>> = nonces.iter().map(|text| nonce(text)).collect();
        if integer("v", 1)? != 1 {
            return None;
        }
        Some(VerifyRequest {
            ts: integer("ts", (1 << 53) - 1)?,
            bits: u8::try_from(integer("bits", 255)?).ok()?,
            rand: bytes("rand", 16)?.try_into().ok()?,
            seed: bytes("seed", 32)?.try_into().ok()?,
            nonces: nonces?.try_into().ok()?,
        })
    }

    /// Exactly 16 characters `0`-`9`, `a`-`f`.
    fn nonce(text: &str) -> Option<u64> {
        let digits = text.len() == 16
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        digits.then(|| u64::from_str_radix(text, 16).ok())?
    }

    /// Canonical unpadded base64url of `len` bytes (§2.3).
    fn base64url(text: &str, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let (mut buffer, mut bits) = (0u32, 0);
        for byte in text.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return None,
            };
            buffer = (buffer << 6) | u32::from(value);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buffer >> bits) as u8);
                buffer &= (1 << bits) - 1;
            }
        }
        // No unused character and no unused bit that is set.
        (out.len() == len && text.len() == (len * 8).div_ceil(6) && buffer == 0).then_some(out)
    }

    /// Reads JSON (RFC 8259) from the front of `rest`.
    struct Reader<'a> {
        rest: &'a str,
    }

    impl Reader<'_> {
        fn space(&mut self) {
            self.rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
        }

        /// `char` after optional white space.
        fn token(&mut self, char: char) -> Option<()> {
            let rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
            self.rest = rest.strip_prefix(char)?;
            Some(())
        }

        fn value(&mut self) -> Option<Value> {
            self.space();
            if self.rest.starts_with('"') {
                return self.string().map(Value::String);
            }
            if self.token('[').is_some() {
                let mut strings = Vec::new();
                loop {
                    self.space();
                    strings.push(self.string()?);
                    if self.token(',').is_none() {
                        break;
                    }
                }
                self.token(']')?;
                return Some(Value::Strings(strings));
            }
            // An integer without sign, fraction or exponent: what follows the digits
            // must be the end of the member, which the caller checks.
            let digits = self.rest.len()
                - self
                    .rest
                    .trim_start_matches(|c: char| c.is_ascii_digit())
                    .len();
            let (number, rest) = self.rest.split_at(digits);
            if number.len() > 1 && number.starts_with('0') {
                return None;
            }
            self.rest = rest;
            number.parse().ok().map(Value::Integer)
        }

        fn string(&mut self) -> Option<String> {
            let mut chars = self.rest.strip_prefix('"')?.chars();
            let mut out = String::new();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => {
                        let char = match chars.next()? {
                            'b' => '\u{8}',
                            'f' => '\u{c}',
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            c @ ('"' | '\\' | '/') => c,
                            'u' => {
                                let digits: String = chars.by_ref().take(4).collect();
                                if digits.len() != 4
                                    || !digits.bytes().all(|b| b.is_ascii_hexdigit())
                                {
                                    return None;
                                }
                                // No key or value contains a character that needs a
                                // surrogate pair, so a pair is as bad as half of one.
                                char::from_u32(u32::from_str_radix(&digits, 16).ok()?)?
                            }
                            _ => return None,
                        };
                        out.push(char);
                    }
                    '\0'..='\x1F' => return None,
                    char => out.push(char),
                }
            }
            self.rest = chars.as_str();
            Some(out)
        }
    }
}
