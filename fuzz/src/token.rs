//! Target `token`: cookie scanning, token parsing and evaluation, and the removal of
//! the token cookie (PROTOCOL.md §2.3, §2.4, §6, §7.8).
//!
//! Lines describe the request and the tokens that its cookies may contain; other
//! lines are ignored. `$1`, `$2`, ... in a `cookie` line stand for the tokens in the
//! order of their lines:
//!
//! ```text
//! now 1767226000
//! name powgate
//! host App.Example:8443
//! agent Mozilla/5.0
//! ip 203.0.113.77
//! mint 1767227400 16
//! forge 1767227400 20
//! cookie theme=dark; powgate=$1
//! cookie powgate=$2
//! ```
//!
//! `mint` issues a token for the client of the request. The other kinds must never be
//! valid: `forge` uses another secret, `rekey` another key id, `stray` another IP
//! block, `rehost` another host and `reagent` another User-Agent.
//!
//! Properties:
//!
//! * [`token::verify`] gives exactly the result of the documented order of checks; the
//!   only valid spelling of a token is the one that [`token::issue`] writes with the
//!   server's key for this client. Nothing else is ever valid, a token whose expiry,
//!   difficulty or MAC was edited included;
//! * [`token::evaluate`] looks at the first 8 token cookies, prefers the highest
//!   `bits` and then the first, and tells expired, invalid and missing apart;
//! * [`token::strip_cookie`] removes every token cookie and nothing else;
//! * a `Set-Cookie` value sent back as a cookie is accepted until the token expires.

use std::net::IpAddr;

use powgate::clientip::{ClientContext, IpBlock, normalize_ip};
use powgate::config::Secret;
use powgate::token::{self, Kid, TokenError, TokenKey, TokenStatus, VerifiedToken};

use crate::Reached;
use crate::input::{self, Rng};

/// Most tokens and most `Cookie` lines read from an input. Nine tokens can be named
/// in a cookie, one more than a server checks.
const MAX_TOKENS: usize = 9;
const MAX_LINES: usize = 8;

struct Input<'a> {
    now: u64,
    name: &'a str,
    host: &'a [u8],
    agent: Option<&'a [u8]>,
    ip: IpAddr,
    tokens: Vec<(&'a [u8], u64, u8)>,
    cookies: Vec<&'a [u8]>,
}

impl<'a> Input<'a> {
    fn parse(data: &'a [u8]) -> Input<'a> {
        let mut input = Input {
            now: 0,
            name: "powgate",
            host: b"",
            agent: None,
            ip: IpAddr::from([203, 0, 113, 77]),
            tokens: Vec::new(),
            cookies: Vec::new(),
        };
        for line in input::lines(data) {
            let (keyword, value) = input::keyword(line);
            match keyword {
                b"now" => input.now = input::number(value).unwrap_or(input.now),
                b"name" => {
                    // Only names that the configuration accepts.
                    if let Some(name) = input::text(value).filter(|name| is_cookie_name(name)) {
                        input.name = name;
                    }
                }
                b"host" if value.len() <= ClientContext::MAX_HOST_LEN => input.host = value,
                b"agent" => input.agent = Some(value),
                b"ip" => input.ip = input::number(value).unwrap_or(input.ip),
                b"cookie" if input.cookies.len() < MAX_LINES => input.cookies.push(value),
                b"mint" | b"forge" | b"rekey" | b"stray" | b"rehost" | b"reagent"
                    if input.tokens.len() < MAX_TOKENS =>
                {
                    let (exp, bits) = input::keyword(value);
                    if let (Some(exp), Some(bits)) = (input::number(exp), input::number(bits)) {
                        input.tokens.push((keyword, exp, bits));
                    }
                }
                _ => {}
            }
        }
        input
    }
}

/// CONFIG.md, `cookie.name`.
pub(crate) fn is_cookie_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

struct Keys {
    server: TokenKey,
    other_secret: TokenKey,
    other_kid: TokenKey,
}

/// The keys for one input. They depend on every byte of it, so that nothing the fuzzer
/// learns here is a valid token in another input (see the module `lib`): whoever puts it
/// there changes the keys as well.
fn keys(data: &[u8]) -> Keys {
    let mut rng = Rng::from_bytes(data);
    let mut secret = || {
        let bytes: Vec<u8> = (0..4).flat_map(|_| rng.next().to_be_bytes()).collect();
        Secret::from_bytes(bytes).expect("32 bytes are enough")
    };
    let key = |kid: &str, secret: &Secret| TokenKey {
        kid: Kid::new(kid).expect("a valid key id"),
        secret: secret.clone(),
    };
    let (server, other) = (secret(), secret());
    Keys {
        server: key("k1", &server),
        other_secret: key("k1", &other),
        other_kid: key("k2", &server),
    }
}

fn context(host: &[u8], ip: IpAddr, agent: Option<&[u8]>) -> ClientContext {
    ClientContext::new(host, IpBlock::new(ip, 24, 64), agent).expect("the host is not too long")
}

/// Another address of the same /24 or /64, or (with `stray`) one of another block.
fn neighbour(ip: IpAddr, stray: bool) -> IpAddr {
    let ipv4 = normalize_ip(ip).is_ipv4();
    let flipped: u128 = match (stray, ipv4) {
        (false, _) => 1,
        (true, true) => 1 << 8,
        (true, false) => 1 << 64,
    };
    match ip {
        IpAddr::V4(ip) => IpAddr::from((u32::from(ip) ^ flipped as u32).to_be_bytes()),
        IpAddr::V6(ip) => IpAddr::from((u128::from(ip) ^ flipped).to_be_bytes()),
    }
}

/// The token that would be valid for the client of an input: what [`check`] compares a
/// wrong one with.
#[cfg(test)]
pub(crate) fn right_token(data: &[u8], exp: u64, bits: u8) -> String {
    let input = Input::parse(data);
    let ctx = context(input.host, input.ip, input.agent);
    token::issue(&keys(data).server, exp, bits, &ctx)
}

/// Runs one input.
pub fn check(data: &[u8], reached: Reached) {
    let input = Input::parse(data);
    let keys = keys(data);
    let ctx = context(input.host, input.ip, input.agent);

    let tokens: Vec<String> = input
        .tokens
        .iter()
        .map(|&(kind, exp, bits)| {
            // The same client as the server may have seen it when it issued the token:
            // the host in capitals and another address of the block.
            let shouted = input.host.to_ascii_uppercase();
            let same = context(&shouted, neighbour(input.ip, false), input.agent);
            assert_eq!(same, ctx);
            let (key, client) = match kind {
                b"forge" => (&keys.other_secret, ctx.clone()),
                b"rekey" => (&keys.other_kid, ctx.clone()),
                b"stray" => (
                    &keys.server,
                    context(input.host, neighbour(input.ip, true), input.agent),
                ),
                b"rehost" => {
                    // Never the same: another last byte, or a first one.
                    let mut host = input.host.to_vec();
                    match host.last_mut() {
                        Some(last) => *last = if *last == b'0' { b'1' } else { b'0' },
                        None => host.push(b'0'),
                    }
                    (&keys.server, context(&host, input.ip, input.agent))
                }
                b"reagent" => {
                    let mut agent = input.agent.unwrap_or_default().to_vec();
                    agent.push(b' ');
                    (&keys.server, context(input.host, input.ip, Some(&agent)))
                }
                _ => (&keys.server, same),
            };
            let token = token::issue(key, exp, bits, &client);
            let result = token::verify(&keys.server, token.as_bytes(), &ctx, input.now);
            let expected = match kind {
                b"mint" if input.now < exp => Ok(()),
                b"mint" => Err(TokenError::Expired),
                b"rekey" => Err(TokenError::UnknownKid),
                _ => Err(TokenError::BadMac),
            };
            assert_eq!(result.map(drop), expected, "{token} at {}", input.now);
            fields_are_signed(&keys.server, &token, exp, bits, &ctx, input.now);
            token
        })
        .collect();

    let cookies: Vec<Vec<u8>> = input
        .cookies
        .iter()
        .map(|line| insert_tokens(line, &tokens))
        .collect();
    let cookies: Vec<&[u8]> = cookies.iter().map(Vec::as_slice).collect();

    let values = scan(&cookies, input.name);
    assert_eq!(token::cookie_values(&cookies, input.name), values);
    let results: Vec<_> = values
        .iter()
        .map(|value| {
            let expected = verify(&keys.server, value, &ctx, input.now);
            let result = token::verify(&keys.server, value, &ctx, input.now);
            assert_eq!(result, expected, "\"{}\"", value.escape_ascii());
            expected
        })
        .collect();

    let status = token::evaluate(&keys.server, &cookies, input.name, &ctx, input.now);
    assert_eq!(status, evaluate(&results), "{results:?}");
    reached(match status {
        TokenStatus::Missing => "cookies: no token",
        TokenStatus::Invalid => "cookies: only invalid tokens",
        TokenStatus::Expired => "cookies: an expired token",
        TokenStatus::Valid(_) => "cookies: a valid token",
    });
    if results.len() > token::MAX_COOKIES_CHECKED {
        reached("cookies: more tokens than are checked");
    }
    match results.iter().position(Result::is_ok) {
        Some(7) => reached("cookies: only the eighth token is valid"),
        Some(8) => reached("cookies: only the ninth token is valid"),
        _ => {}
    }
    for result in &results {
        reached(match result {
            Ok(_) => "token: valid",
            Err(TokenError::Malformed) => "token: malformed",
            Err(TokenError::UnknownKid) => "token: unknown key id",
            Err(TokenError::BadMac) => "token: bad MAC",
            Err(TokenError::Expired) => "token: expired",
        });
    }

    // A longer host cannot form a context (§3.2).
    for len in [1024, 1025] {
        let mut host = input.host.to_vec();
        host.resize(len, b'x');
        let result = ClientContext::new(&host, ctx.ip_block(), input.agent);
        assert_eq!(result.is_ok(), len == 1024);
    }

    strip(&keys.server, &cookies, input.name, &ctx, input.now, reached);
    if let TokenStatus::Valid(best) = status {
        if best.exp - input.now == 1 {
            reached("token: valid for one more second");
        }
        // Whatever the cookies contain, only a token that was minted can be valid.
        assert!(
            input.tokens.contains(&(b"mint", best.exp, best.bits)),
            "{best:?} was not minted"
        );
        round_trip(&keys.server, input.name, best, &ctx, input.now);
    }
}

/// The MAC covers `exp` and `bits`: nobody can prolong a token or claim more work. And all
/// of it counts, which has to be tried here: no input ever comes close to a right MAC.
fn fields_are_signed(
    key: &TokenKey,
    token: &str,
    exp: u64,
    bits: u8,
    ctx: &ClientContext,
    now: u64,
) {
    let mac = token.rsplit('.').next().unwrap_or_default();
    // Another character for (almost) every token, because the MACs differ.
    let at = mac.bytes().map(usize::from).sum::<usize>() % mac.len();
    let edit = |(i, c)| match c {
        _ if i != at => c,
        'A' => 'Q',
        _ => 'A',
    };
    let other_mac: String = mac.chars().enumerate().map(edit).collect();
    for (exp, bits, mac) in [
        (exp ^ 1, bits, mac),
        (exp ^ (1 << 40), bits, mac),
        (exp, bits ^ 1, mac),
        (exp, bits ^ 0x40, mac),
        (exp, bits, &other_mac),
    ] {
        let edited = format!("v1.k1.{exp}.{bits}.{mac}");
        let result = token::verify(key, edited.as_bytes(), ctx, now);
        assert_eq!(result, Err(TokenError::BadMac), "{token} as {edited}");
    }
}

/// `$1` to `$9` replaced by the tokens of that number, if there are so many.
fn insert_tokens(line: &[u8], tokens: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = line;
    while let [first, tail @ ..] = rest {
        if *first == b'$'
            && let [digit @ b'1'..=b'9', after @ ..] = tail
            && let Some(token) = tokens.get(usize::from(digit - b'1'))
        {
            out.extend_from_slice(token.as_bytes());
            rest = after;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// §6, transcribed
// ---------------------------------------------------------------------------

/// The pieces of all `Cookie` lines (§6.4): split on `;`, trimmed of SP/HTAB.
fn pieces<'a>(cookies: &[&'a [u8]]) -> Vec<&'a [u8]> {
    cookies
        .iter()
        .flat_map(|line| line.split(|&b| b == b';'))
        .map(input::trim)
        .collect()
}

/// The values of the token cookies, in order.
fn scan<'a>(cookies: &[&'a [u8]], name: &str) -> Vec<&'a [u8]> {
    let start = format!("{name}=");
    pieces(cookies)
        .into_iter()
        .filter(|piece| piece.starts_with(start.as_bytes()))
        .map(|piece| &piece[start.len()..])
        .collect()
}

/// §6.3: grammar, key id, MAC, expiry. The MAC is judged by writing the token again.
fn verify(
    key: &TokenKey,
    value: &[u8],
    ctx: &ClientContext,
    now: u64,
) -> Result<VerifiedToken, TokenError> {
    let (kid, exp, bits) = grammar(value).ok_or(TokenError::Malformed)?;
    if kid != "k1" {
        return Err(TokenError::UnknownKid);
    }
    if token::issue(key, exp, bits, ctx).as_bytes() != value {
        return Err(TokenError::BadMac);
    }
    if now >= exp {
        return Err(TokenError::Expired);
    }
    let mac = token::compute_mac(key, exp, bits, ctx);
    let id = mac[..8].iter().fold(0, |id, &b| (id << 8) | u64::from(b));
    Ok(VerifiedToken { exp, bits, id })
}

/// The grammar of §6.1, with the canonical forms of §2.3 and §2.4.
fn grammar(value: &[u8]) -> Option<(&str, u64, u8)> {
    let text = input::text(value)?;
    let fields: Vec<&str> = text.split('.').collect();
    let ["v1", kid, exp, bits, mac] = fields[..] else {
        return None;
    };
    let kid_ok = (1..=8).contains(&kid.len())
        && kid
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let mac_ok = mac.len() == 22
        && mac
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && mac.ends_with(['A', 'Q', 'g', 'w']);
    let exp_value: u64 = exp.parse().ok()?;
    let bits_value: u8 = bits.parse().ok()?;
    // Canonical decimal: writing the number again gives the same text.
    let canonical = exp_value.to_string() == exp && bits_value.to_string() == bits;
    (kid_ok && mac_ok && canonical).then_some((kid, exp_value, bits_value))
}

/// §6.4, from the results of every token cookie.
fn evaluate(results: &[Result<VerifiedToken, TokenError>]) -> TokenStatus {
    let checked = &results[..results.len().min(8)];
    let valid = || checked.iter().filter_map(|result| result.ok());
    if let Some(most) = valid().map(|token| token.bits).max() {
        let first = valid().find(|token| token.bits == most);
        return first.map_or(TokenStatus::Missing, TokenStatus::Valid);
    }
    if checked.contains(&Err(TokenError::Expired)) {
        TokenStatus::Expired
    } else if checked.is_empty() {
        TokenStatus::Missing
    } else {
        TokenStatus::Invalid
    }
}

/// §7.8: every token cookie is removed, the other pieces are joined with `; `.
fn strip(
    key: &TokenKey,
    cookies: &[&[u8]],
    name: &str,
    ctx: &ClientContext,
    now: u64,
    reached: Reached,
) {
    let start = format!("{name}=");
    let kept: Vec<&[u8]> = pieces(cookies)
        .into_iter()
        .filter(|piece| !piece.is_empty() && !piece.starts_with(start.as_bytes()))
        .collect();
    let stripped = token::strip_cookie(cookies, name);
    let expected = (!kept.is_empty()).then(|| kept.join(&b"; "[..]));
    assert_eq!(stripped, expected);

    let Some(stripped) = stripped else { return };
    reached("cookies: some remain for the upstream");
    let line = [stripped.as_slice()];
    assert_eq!(
        token::evaluate(key, &line, name, ctx, now),
        TokenStatus::Missing
    );
    assert_eq!(
        token::strip_cookie(&line, name).as_deref(),
        Some(&stripped[..])
    );
}

/// §6.5: what the browser sends back for a `Set-Cookie` value is the token.
fn round_trip(key: &TokenKey, name: &str, token: VerifiedToken, ctx: &ClientContext, now: u64) {
    let text = token::issue(key, token.exp, token.bits, ctx);
    assert!(text.len() <= token::MAX_TOKEN_LEN);
    let max_age = token::max_age(token.exp, now);
    assert_eq!(Some(max_age), token.exp.checked_sub(now));
    for secure in [false, true] {
        let set_cookie = token::set_cookie_header(name, &text, max_age, secure);
        let pair = set_cookie.split(';').next().unwrap_or_default();
        let status = token::evaluate(key, &[pair.as_bytes()], name, ctx, now);
        assert_eq!(status, TokenStatus::Valid(token), "{set_cookie}");
        assert_eq!(set_cookie.ends_with("; Secure"), secure, "{set_cookie}");
    }
}
