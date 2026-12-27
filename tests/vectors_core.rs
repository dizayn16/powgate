//! Checks every section of `docs/vectors/vectors.json` that belongs to the `config`,
//! `clientip`, `token`, `pow` and `answer_header` modules against the real implementations.
//!
//! `tests/protocol_vectors.rs` cross-checks the same file against a second, minimal
//! implementation of the byte layouts; this file drives the public API of the
//! crate instead (parsing, verification, issuing, cookie handling).

use std::collections::BTreeSet;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use powgate::answer_header::{self, AnswerHeader, Reason};
use powgate::clientip::{self, ClientContext, IpBlock, IpSet, Scheme};
use powgate::config::{self, Secret};
use powgate::pow::{self, Challenge, Lang, Solved, VerifyError, VerifyParams, VerifyRequest};
use powgate::token::{self, Kid, TokenError, TokenKey, TokenStatus, VerifiedToken};
use serde_json::Value;

const VECTORS: &str = include_str!("../docs/vectors/vectors.json");

/// Sections checked here. The others belong to the `policy` module.
const CORE_SECTIONS: &[&str] = &[
    "_comment",
    "version",
    "parameters",
    "ip_blocks",
    "ua_digests",
    "contexts",
    "challenge_seed",
    "leading_zero_bits",
    "puzzle_hashes",
    "solved_challenge",
    "token",
    "token_verification_cases",
    "verify_cases",
    "valid_verify_bodies",
    "invalid_verify_bodies",
    "content_type_cases",
    "cookie_header_cases",
    "strip_cookie_cases",
    "client_ip_cases",
    "effective_host_cases",
    "effective_scheme_cases",
    "lang_cases",
    "answer_header_cases",
];

/// Sections that `policy` (path normal form, route matching, navigation, admin
/// host, decisions) checks.
const POLICY_SECTIONS: &[&str] = &[
    "normalized_path_cases",
    "path_variant_cases",
    "suspicious_path_cases",
    "route_match_cases",
    "navigation_cases",
    "admin_host_cases",
    "decision_cases",
];

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vectors.json is valid JSON")
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn hex_array<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().expect("hex value of the expected length")
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string in {v}"))
}

fn u64_of(v: &Value, key: &str) -> u64 {
    v[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} is an integer in {v}"))
}

fn u8_of(v: &Value, key: &str) -> u8 {
    u8::try_from(u64_of(v, key)).expect("fits a u8")
}

fn array<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is an array"))
}

/// A byte string written as text, or as `{"hex": ...}` when it is not ASCII.
fn bytes_of(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Object(o) => hex(o["hex"].as_str().expect("hex string")),
        other => panic!("not a byte string: {other}"),
    }
}

/// Header field lines given as an array of byte strings.
fn lines_of(v: &Value) -> Vec<Vec<u8>> {
    v.as_array()
        .expect("array of field lines")
        .iter()
        .map(bytes_of)
        .collect()
}

fn as_slices(lines: &[Vec<u8>]) -> Vec<&[u8]> {
    lines.iter().map(Vec::as_slice).collect()
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("IP address")
}

fn config_of(v: &Value) -> &Value {
    &v["parameters"]["config"]
}

fn secret(v: &Value) -> Secret {
    let bytes = hex(str_of(&v["parameters"], "secret_hex"));
    assert_eq!(bytes, str_of(&v["parameters"], "secret_utf8").as_bytes());
    Secret::from_bytes(bytes).expect("vector secret is long enough")
}

fn token_key(v: &Value) -> TokenKey {
    TokenKey {
        kid: Kid::new(str_of(config_of(v), "kid")).expect("valid kid"),
        secret: secret(v),
    }
}

fn verify_params(v: &Value) -> VerifyParams {
    VerifyParams {
        challenge_ttl: u64_of(config_of(v), "challenge_ttl_secs"),
        max_bits: u8_of(config_of(v), "max_bits"),
    }
}

/// The named entry of `contexts`, built through the real API.
fn context(v: &Value, name: &str) -> ClientContext {
    let entry = array(v, "contexts")
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("context {name}"));
    let block = IpBlock::new(
        ip(str_of(entry, "ip")),
        u8_of(config_of(v), "ipv4_prefix"),
        u8_of(config_of(v), "ipv6_prefix"),
    );
    let ua = entry["user_agent"].as_str().map(str::as_bytes);
    ClientContext::new(&bytes_of(&entry["host_raw"]), block, ua).expect("context")
}

#[test]
fn every_section_is_covered() {
    let v = vectors();
    let present: BTreeSet<&str> = v
        .as_object()
        .expect("top-level object")
        .keys()
        .map(String::as_str)
        .collect();
    let covered: BTreeSet<&str> = CORE_SECTIONS
        .iter()
        .chain(POLICY_SECTIONS)
        .copied()
        .collect();
    assert_eq!(
        present, covered,
        "a vector section is not assigned to a test file"
    );
    assert_eq!(u64_of(&v, "version"), 1);
}

#[test]
fn parameters_match_the_constants() {
    let v = vectors();
    let p = &v["parameters"];
    assert_eq!(str_of(p, "challenge_label").as_bytes(), pow::LABEL);
    assert_eq!(str_of(p, "token_label").as_bytes(), token::LABEL);
    assert_eq!(u64_of(p, "k"), pow::K as u64);
    assert_eq!(u8_of(p, "min_bits"), pow::MIN_BITS);
    assert_eq!(u8_of(p, "max_bits_protocol"), pow::MAX_BITS);
    assert_eq!(u64_of(p, "max_future_skew_secs"), pow::MAX_FUTURE_SKEW_SECS);
    assert_eq!(
        u64_of(p, "max_verify_body_len"),
        pow::MAX_VERIFY_BODY_LEN as u64
    );
    assert_eq!(u64_of(p, "max_json_int"), pow::MAX_JSON_INT);
    assert_eq!(u64_of(p, "max_token_len"), token::MAX_TOKEN_LEN as u64);
    assert_eq!(
        u64_of(p, "max_cookies_checked"),
        token::MAX_COOKIES_CHECKED as u64
    );
    assert_eq!(
        u64_of(p, "max_retry_after_secs"),
        answer_header::MAX_RETRY_AFTER_SECS
    );

    // The vectors assume the documented defaults.
    let c = config_of(&v);
    let defaults = config::Config::from_yaml_str("upstream: http://127.0.0.1:3000")
        .expect("minimal configuration");
    assert_eq!(
        u64_of(c, "challenge_ttl_secs"),
        defaults.challenge.ttl.as_secs()
    );
    assert_eq!(u8_of(c, "max_bits"), defaults.adaptive.max_bits);
    assert_eq!(u64_of(c, "cookie_ttl_secs"), defaults.cookie.ttl.as_secs());
    assert_eq!(str_of(c, "cookie_name"), defaults.cookie.name);
    assert_eq!(str_of(c, "kid"), token::DEFAULT_KID);
    assert_eq!(Kid::default().as_str(), token::DEFAULT_KID);
    assert_eq!(u8_of(c, "ipv4_prefix"), defaults.cookie.ipv4_prefix);
    assert_eq!(u8_of(c, "ipv6_prefix"), defaults.cookie.ipv6_prefix);
    let level_bits: Vec<u8> = defaults.adaptive.levels.iter().map(|l| l.bits).collect();
    assert_eq!(c["level_bits"], serde_json::json!(level_bits));
}

#[test]
fn ip_blocks() {
    let v = vectors();
    for case in array(&v, "ip_blocks") {
        let block = IpBlock::new(
            ip(str_of(case, "ip")),
            u8_of(case, "ipv4_prefix"),
            u8_of(case, "ipv6_prefix"),
        );
        let encoding = block.encode();
        assert_eq!(to_hex(&encoding), str_of(case, "encoding_hex"), "{case}");
        // The encoding is tag, prefix, masked network address.
        assert_eq!(encoding[1], block.prefix(), "{case}");
        let network = match block.network() {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        assert_eq!(&encoding[2..], network.as_slice(), "{case}");
    }
}

#[test]
fn ua_digests() {
    let v = vectors();
    for case in array(&v, "ua_digests") {
        let ua = case["user_agent"].as_str().map(str::as_bytes);
        assert_eq!(
            to_hex(&clientip::ua_digest(ua)),
            str_of(case, "digest_hex"),
            "{case}"
        );
    }
}

#[test]
fn contexts() {
    let v = vectors();
    for entry in array(&v, "contexts") {
        let ctx = context(&v, str_of(entry, "name"));
        assert_eq!(to_hex(ctx.host()), str_of(entry, "host_hex"), "{entry}");
        assert_eq!(ctx.host(), str_of(entry, "host").as_bytes(), "{entry}");
        assert_eq!(
            to_hex(&ctx.ip_block().encode()),
            str_of(entry, "ip_block_hex"),
            "{entry}"
        );
        assert_eq!(
            to_hex(ctx.ua_digest()),
            str_of(entry, "ua_digest_hex"),
            "{entry}"
        );
        let mut encoding = vec![0xAA];
        ctx.encode_into(&mut encoding);
        assert_eq!(encoding[0], 0xAA, "encode_into appends");
        assert_eq!(
            to_hex(&encoding[1..]),
            str_of(entry, "encoding_hex"),
            "{entry}"
        );
    }
}

#[test]
fn challenge_seed() {
    let v = vectors();
    let secret = secret(&v);
    let c = &v["challenge_seed"];
    let ctx = context(&v, str_of(c, "context"));
    let (ts, bits) = (u64_of(c, "ts"), u8_of(c, "bits"));
    let rand: [u8; 16] = hex_array(str_of(c, "rand_hex"));
    let seed = pow::compute_seed(&secret, &ctx, ts, bits, &rand);
    assert_eq!(to_hex(&seed), str_of(c, "seed_hex"));

    let challenge = Challenge::new(&secret, &ctx, bits, ts, rand);
    assert_eq!(
        challenge,
        Challenge {
            ts,
            bits,
            rand,
            seed
        }
    );
    assert_eq!(challenge.to_json(Lang::En), str_of(c, "challenge_json_en"));
    assert_eq!(challenge.to_json(Lang::Tr), str_of(c, "challenge_json_tr"));

    for other in array(c, "other_contexts") {
        let octx = context(&v, str_of(other, "context"));
        let oseed = pow::compute_seed(&secret, &octx, ts, bits, &rand);
        assert_eq!(to_hex(&oseed), str_of(other, "seed_hex"), "{other}");
        assert_eq!(oseed == seed, other["equals_main"] == true, "{other}");
    }
    for other in array(c, "other_parameters") {
        let orand: [u8; 16] = hex_array(str_of(other, "rand_hex"));
        let oseed = pow::compute_seed(
            &secret,
            &ctx,
            u64_of(other, "ts"),
            u8_of(other, "bits"),
            &orand,
        );
        assert_eq!(to_hex(&oseed), str_of(other, "seed_hex"), "{other}");
        assert_ne!(oseed, seed, "{other}");
    }
}

#[test]
fn leading_zero_bits() {
    let v = vectors();
    for case in array(&v, "leading_zero_bits") {
        let hash: [u8; 32] = hex_array(str_of(case, "hash_hex"));
        assert_eq!(
            u64::from(pow::leading_zero_bits(&hash)),
            u64_of(case, "leading_zero_bits"),
            "{case}"
        );
    }
}

#[test]
fn puzzle_hashes() {
    let v = vectors();
    for case in array(&v, "puzzle_hashes") {
        let seed: [u8; 32] = URL_SAFE_NO_PAD
            .decode(str_of(case, "seed_b64"))
            .expect("seed b64")
            .try_into()
            .expect("32 bytes");
        let j = u32::try_from(u64_of(case, "j")).expect("u32");
        let nonce = u64::from_str_radix(str_of(case, "nonce_hex"), 16).expect("nonce hex");
        assert_eq!(
            to_hex(&pow::puzzle_message(&seed, j, nonce)),
            str_of(case, "message_hex"),
            "{case}"
        );
        let hash = pow::puzzle_hash(&seed, j, nonce);
        assert_eq!(to_hex(&hash), str_of(case, "hash_hex"), "{case}");
        assert_eq!(
            u64::from(pow::leading_zero_bits(&hash)),
            u64_of(case, "leading_zero_bits"),
            "{case}"
        );
    }
}

#[test]
fn solved_challenge_end_to_end() {
    let v = vectors();
    let secret = secret(&v);
    let key = token_key(&v);
    let s = &v["solved_challenge"];
    let ctx = context(&v, str_of(s, "context"));
    let (ts, bits) = (u64_of(s, "ts"), u8_of(s, "bits"));
    let rand: [u8; 16] = hex_array(str_of(s, "rand_hex"));

    // Challenge issued by the server.
    let challenge = Challenge::new(&secret, &ctx, bits, ts, rand);
    assert_eq!(to_hex(&challenge.seed), str_of(s, "seed_hex"));
    assert_eq!(challenge.to_json(Lang::En), str_of(s, "challenge_json"));
    assert_eq!(u64::from(pow::puzzle_bits(bits)), u64_of(s, "puzzle_bits"));

    // The reference solver finds the smallest nonces, like the generator.
    let nonces = pow::solve(&challenge.seed, bits);
    let expected: Vec<u64> = array(s, "nonces")
        .iter()
        .map(|n| u64::from_str_radix(n.as_str().expect("nonce"), 16).expect("hex"))
        .collect();
    assert_eq!(nonces.to_vec(), expected);
    for (h, &nonce) in array(s, "hashes").iter().zip(&nonces) {
        let j = u32::try_from(u64_of(h, "j")).expect("u32");
        let hash = pow::puzzle_hash(&challenge.seed, j, nonce);
        assert_eq!(to_hex(&hash), str_of(h, "hash_hex"));
        assert_eq!(
            u64::from(pow::leading_zero_bits(&hash)),
            u64_of(h, "leading_zero_bits")
        );
    }

    // The client submits the canonical body; the server parses and verifies it.
    let body = str_of(s, "verify_body");
    let req = VerifyRequest::parse(body.as_bytes()).expect("canonical body parses");
    assert_eq!(
        req,
        VerifyRequest {
            ts,
            bits,
            rand,
            seed: challenge.seed,
            nonces
        }
    );
    assert_eq!(req.to_json(), body);
    let now = u64_of(s, "verified_at");
    let solved = pow::verify(&secret, &ctx, &req, now, &verify_params(&v));
    assert_eq!(solved, Ok(Solved { ts, bits }));

    // Token and both Set-Cookie forms.
    let t = &s["token"];
    let cookie_ttl = u64_of(config_of(&v), "cookie_ttl_secs");
    let exp = token::expiry(ts, cookie_ttl);
    assert_eq!(exp, u64_of(t, "exp"));
    assert_eq!(u8_of(t, "bits"), bits);
    assert_eq!(str_of(t, "kid"), key.kid.as_str());
    let mac = token::compute_mac(&key, exp, bits, &ctx);
    assert_eq!(to_hex(&mac), str_of(t, "mac_hex"));
    assert_eq!(
        format!("{:016x}", token::token_id(&mac)),
        str_of(t, "id_hex")
    );
    let value = token::issue(&key, exp, bits, &ctx);
    assert_eq!(value, str_of(t, "value"));
    assert!(value.ends_with(str_of(t, "mac_b64")));
    let max_age = token::max_age(exp, now);
    assert_eq!(max_age, u64_of(t, "max_age"));
    let name = str_of(config_of(&v), "cookie_name");
    assert_eq!(
        token::set_cookie_header(name, &value, max_age, false),
        str_of(t, "set_cookie_http")
    );
    assert_eq!(
        token::set_cookie_header(name, &value, max_age, true),
        str_of(t, "set_cookie_https")
    );

    // The issued cookie satisfies the gate on the next request.
    let header = format!("{name}={value}");
    let status = token::evaluate(&key, &[header.as_bytes()], name, &ctx, now);
    assert_eq!(
        status,
        TokenStatus::Valid(VerifiedToken {
            exp,
            bits,
            id: token::token_id(&mac)
        })
    );
}

#[test]
fn token_macs_per_context() {
    let v = vectors();
    let key = token_key(&v);
    let t = &v["token"];
    let ctx = context(&v, str_of(t, "context"));
    let (exp, bits) = (u64_of(t, "exp"), u8_of(t, "bits"));
    assert_eq!(str_of(t, "kid"), key.kid.as_str());
    let mac = token::compute_mac(&key, exp, bits, &ctx);
    assert_eq!(to_hex(&mac), str_of(t, "mac_hex"));
    assert_eq!(
        format!("{:016x}", token::token_id(&mac)),
        str_of(t, "id_hex")
    );
    let value = token::issue(&key, exp, bits, &ctx);
    assert_eq!(value, str_of(t, "value"));
    assert!(value.ends_with(str_of(t, "mac_b64")));
    for other in array(t, "other_contexts") {
        let octx = context(&v, str_of(other, "context"));
        let ovalue = token::issue(&key, exp, bits, &octx);
        let omac_b64 = ovalue.rsplit('.').next().expect("mac part");
        assert_eq!(omac_b64, str_of(other, "mac_b64"), "{other}");
        let omac = token::compute_mac(&key, exp, bits, &octx);
        assert_eq!(omac == mac, other["equals_main"] == true, "{other}");
    }
}

fn token_result_name(result: &Result<VerifiedToken, TokenError>) -> &'static str {
    match result {
        Ok(_) => "valid",
        Err(TokenError::Malformed) => "malformed",
        Err(TokenError::UnknownKid) => "unknown_kid",
        Err(TokenError::BadMac) => "bad_mac",
        Err(TokenError::Expired) => "expired",
    }
}

#[test]
fn token_verification_cases() {
    let v = vectors();
    let key = token_key(&v);
    for case in array(&v, "token_verification_cases") {
        let ctx = context(&v, str_of(case, "context"));
        let result = token::verify(
            &key,
            str_of(case, "value").as_bytes(),
            &ctx,
            u64_of(case, "now"),
        );
        assert_eq!(
            token_result_name(&result),
            str_of(case, "expected"),
            "{case}"
        );
        if let Ok(token) = result {
            assert_eq!(token.exp, u64_of(case, "exp"), "{case}");
            assert_eq!(token.bits, u8_of(case, "bits"), "{case}");
            assert_eq!(
                format!("{:016x}", token.id),
                str_of(case, "id_hex"),
                "{case}"
            );
            // A valid token is exactly what `issue` produces (canonical form).
            assert_eq!(
                token::issue(&key, token.exp, token.bits, &ctx),
                str_of(case, "value"),
                "{case}"
            );
        }
    }
}

fn verify_result_name(result: &Result<Solved, VerifyError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

#[test]
fn verify_cases() {
    let v = vectors();
    let secret = secret(&v);
    let params = verify_params(&v);
    for case in array(&v, "verify_cases") {
        let ctx = context(&v, str_of(case, "context"));
        let result = VerifyRequest::parse(str_of(case, "body").as_bytes())
            .and_then(|req| pow::verify(&secret, &ctx, &req, u64_of(case, "now"), &params));
        assert_eq!(
            verify_result_name(&result),
            str_of(case, "expected"),
            "{case}"
        );
        if let Ok(solved) = result {
            assert_eq!(solved.ts, u64_of(case, "ts"), "{case}");
            assert_eq!(solved.bits, u8_of(case, "bits"), "{case}");
        }
    }
}

#[test]
fn verify_bodies() {
    let v = vectors();
    let canonical = VerifyRequest::parse(str_of(&v["solved_challenge"], "verify_body").as_bytes())
        .expect("canonical body");
    for case in array(&v, "valid_verify_bodies") {
        let parsed = VerifyRequest::parse(str_of(case, "body").as_bytes());
        assert_eq!(parsed, Ok(canonical), "{case}");
    }
    for case in array(&v, "invalid_verify_bodies") {
        let parsed = VerifyRequest::parse(str_of(case, "body").as_bytes());
        assert_eq!(parsed, Err(VerifyError::BadRequest), "{case}");
    }
}

#[test]
fn content_type_cases() {
    let v = vectors();
    for case in array(&v, "content_type_cases") {
        let value = case["content_type"].as_str().map(str::as_bytes);
        assert_eq!(
            pow::is_json_content_type(value),
            case["expected"].as_bool().expect("bool"),
            "{case}"
        );
    }
}

#[test]
fn cookie_header_cases() {
    let v = vectors();
    let key = token_key(&v);
    let name = str_of(config_of(&v), "cookie_name");
    for case in array(&v, "cookie_header_cases") {
        let ctx = context(&v, str_of(case, "context"));
        let lines = lines_of(&case["cookie_headers"]);
        let lines = as_slices(&lines);
        let status = token::evaluate(&key, &lines, name, &ctx, u64_of(case, "now"));
        let expected = &case["expected"];
        match str_of(expected, "status") {
            "missing" => assert_eq!(status, TokenStatus::Missing, "{case}"),
            "invalid" => assert_eq!(status, TokenStatus::Invalid, "{case}"),
            "expired" => assert_eq!(status, TokenStatus::Expired, "{case}"),
            "valid" => {
                let TokenStatus::Valid(token) = status else {
                    panic!("{case}: got {status:?}");
                };
                assert_eq!(token.exp, u64_of(expected, "exp"), "{case}");
                assert_eq!(token.bits, u8_of(expected, "bits"), "{case}");
                assert_eq!(
                    format!("{:016x}", token.id),
                    str_of(expected, "id_hex"),
                    "{case}"
                );
            }
            other => panic!("unknown status {other}"),
        }
        // `Missing` exactly when no cookie has the name.
        assert_eq!(
            token::cookie_values(&lines, name).is_empty(),
            status == TokenStatus::Missing,
            "{case}"
        );
    }
}

#[test]
fn strip_cookie_cases() {
    let v = vectors();
    let name = str_of(config_of(&v), "cookie_name");
    for case in array(&v, "strip_cookie_cases") {
        let lines = lines_of(&case["cookie_headers"]);
        let stripped = token::strip_cookie(&as_slices(&lines), name);
        let expected = case["expected"].as_str().map(|s| s.as_bytes().to_vec());
        assert_eq!(stripped, expected, "{case}");
    }
}

#[test]
fn client_ip_cases() {
    let v = vectors();
    let section = &v["client_ip_cases"];
    let trusted = IpSet::new(
        array(section, "trusted_proxies")
            .iter()
            .map(|n| config::parse_net(n.as_str().expect("network")).expect("valid network")),
    );
    for case in array(section, "cases") {
        let lines = lines_of(&case["x_forwarded_for"]);
        let got = clientip::client_ip(ip(str_of(case, "peer")), &as_slices(&lines), &trusted);
        assert_eq!(got, ip(str_of(case, "expected")), "{case}");
    }
}

#[test]
fn effective_host_cases() {
    let v = vectors();
    for case in array(&v, "effective_host_cases") {
        let lines = lines_of(&case["x_forwarded_host"]);
        let host = (!case["host"].is_null()).then(|| bytes_of(&case["host"]));
        let trusted = case["peer_trusted"].as_bool().expect("bool");
        let got = clientip::effective_host(trusted, &as_slices(&lines), host.as_deref());
        assert_eq!(got, bytes_of(&case["expected"]).as_slice(), "{case}");
        let block = IpBlock::new(ip("203.0.113.77"), 24, 64);
        let ctx = ClientContext::new(got, block, None).expect("short host");
        assert_eq!(
            to_hex(ctx.host()),
            str_of(case, "expected_lowercase_hex"),
            "{case}"
        );
    }
}

#[test]
fn effective_scheme_cases() {
    let v = vectors();
    for case in array(&v, "effective_scheme_cases") {
        let lines = lines_of(&case["x_forwarded_proto"]);
        let trusted = case["peer_trusted"].as_bool().expect("bool");
        let scheme = clientip::effective_scheme(trusted, &as_slices(&lines));
        assert_eq!(scheme.as_str(), str_of(case, "expected"), "{case}");
        assert_eq!(scheme == Scheme::Https, str_of(case, "expected") == "https");
    }
}

#[test]
fn lang_cases() {
    let v = vectors();
    for case in array(&v, "lang_cases") {
        let value = case["accept_language"].as_str().map(str::as_bytes);
        assert_eq!(
            Lang::negotiate(value).as_str(),
            str_of(case, "expected"),
            "{case}"
        );
    }
}

#[test]
fn answer_header_cases() {
    let v = vectors();
    let level_bits = array(config_of(&v), "level_bits");
    let asks_for = |bits: u8| level_bits.contains(&bits.into());
    for case in array(&v, "answer_header_cases") {
        let value = bytes_of(&case["value"]);
        let expected = match &case["expected"] {
            Value::Null => None,
            answer if answer.get("challenge").is_some() => Some(AnswerHeader::Challenge {
                bits: u8_of(answer, "challenge"),
            }),
            answer => Some(AnswerHeader::TooManyRequests {
                reason: match str_of(answer, "reason") {
                    "challenge_required" => Reason::ChallengeRequired,
                    "rate_limited" => Reason::RateLimited,
                    other => panic!("reason {other:?}"),
                },
                retry_after: u64_of(answer, "retry_after"),
            }),
        };
        assert_eq!(AnswerHeader::parse(&value, asks_for), expected, "{case}");
        if let Some(answer) = expected {
            assert_eq!(answer.to_string().into_bytes(), value, "{case}");
        }
    }
}
