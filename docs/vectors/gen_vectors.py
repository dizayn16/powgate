#!/usr/bin/env python3
"""Generate docs/vectors/vectors.json, the powgate protocol test vectors.

This script is an independent reference implementation of docs/PROTOCOL.md.
It uses the Python 3 standard library only (no third-party packages) and works
on Python 3.9 and later, so it shares no code with the Rust server or the
JavaScript client. Both of those load vectors.json in their test suites.

Usage:
    python3 docs/vectors/gen_vectors.py          # (re)write vectors.json
    python3 docs/vectors/gen_vectors.py --check  # exit 1 if vectors.json is stale

The output is deterministic: no clock, no randomness, fixed key order.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sys

# ---------------------------------------------------------------------------
# Fixed parameters
# ---------------------------------------------------------------------------

SECRET = b"powgate test vector secret - not for production use"
CHAL_LABEL = b"powgate-chal-v1"
TOK_LABEL = b"powgate-tok-v1"
K = 4
MIN_BITS = 8
MAX_BITS_PROTOCOL = 32
MAX_FUTURE_SKEW = 30
MAX_VERIFY_BODY_LEN = 2048
MAX_JSON_INT = 2**53 - 1
MAX_TOKEN_LEN = 59
MAX_COOKIES_CHECKED = 8
MAX_RETRY_AFTER = 3600

# Server configuration assumed by the vectors (the documented defaults).
CHALLENGE_TTL = 300
MAX_BITS = 22
COOKIE_TTL = 1800
COOKIE_NAME = "powgate"
KID = "k1"
IPV4_PREFIX = 24
IPV6_PREFIX = 64
LEVEL_BITS = [16, 20]

TS = 1767225600  # 2026-01-01T00:00:00Z
RAND_SEED_VECTOR = bytes.fromhex("00112233445566778899aabbccddeeff")
RAND_SOLVED = bytes.fromhex("f0e1d2c3b4a5968778695a4b3c2d1e0f")
SOLVED_BITS = 12
VERIFY_DELAY = 7  # the solved challenge is submitted 7 s after issue

UA_FIREFOX = b"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
UA_CHROME = (
    b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    b"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# ---------------------------------------------------------------------------
# Encodings (PROTOCOL.md section 2)
# ---------------------------------------------------------------------------


def u8(n):
    assert 0 <= n <= 0xFF
    return bytes([n])


def u16be(n):
    return n.to_bytes(2, "big")


def u32be(n):
    return n.to_bytes(4, "big")


def u64be(n):
    return n.to_bytes(8, "big")


def lp(b):
    assert len(b) <= 0xFFFF
    return u16be(len(b)) + b


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


B64U_RE = re.compile(r"\A[A-Za-z0-9_-]*\Z")


def b64u_decode_strict(s, nbytes):
    """Strict canonical unpadded base64url decoding of exactly nbytes bytes."""
    if not isinstance(s, str):
        return None
    expected_len = {16: 22, 32: 43}[nbytes]
    if len(s) != expected_len or not B64U_RE.match(s):
        return None
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if len(raw) != nbytes or b64u(raw) != s:
        return None  # non-canonical (non-zero trailing bits)
    return raw


def hx(b):
    return b.hex()


B64U_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def noncanonical(s, nbytes):
    """Same length and alphabet, but a padding bit in the last character is set."""
    last = B64U_ALPHABET.index(s[-1])
    out = s[:-1] + B64U_ALPHABET[last + 1]
    assert b64u_decode_strict(s, nbytes) is not None
    assert b64u_decode_strict(out, nbytes) is None
    return out


def sha256(b):
    return hashlib.sha256(b).digest()


def hmac_sha256(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# Client context (PROTOCOL.md section 3)
# ---------------------------------------------------------------------------


def normalize_ip(ip):
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def in_nets(ip, nets):
    ip = normalize_ip(ip)
    return any(ip.version == n.version and ip in n for n in nets)


def ip_block(ip_text, v4_prefix=IPV4_PREFIX, v6_prefix=IPV6_PREFIX):
    """Canonical IpBlock encoding: tag, prefix, full masked address."""
    ip = normalize_ip(ipaddress.ip_address(ip_text))
    if ip.version == 4:
        prefix = min(v4_prefix, 32)
        net = ipaddress.ip_network("%s/%d" % (ip, prefix), strict=False)
        return u8(0x04) + u8(prefix) + net.network_address.packed
    prefix = min(v6_prefix, 128)
    net = ipaddress.ip_network("%s/%d" % (ip, prefix), strict=False)
    return u8(0x06) + u8(prefix) + net.network_address.packed


def lower_ascii(b):
    return bytes(c + 32 if 0x41 <= c <= 0x5A else c for c in b)


def ua_digest(ua):
    return sha256(b"" if ua is None else ua)


class Ctx(object):
    def __init__(self, name, host_raw, ip, ua):
        assert len(host_raw) <= 1024
        self.name = name
        self.host_raw = host_raw
        self.host = lower_ascii(host_raw)
        self.ip = ip
        self.block = ip_block(ip)
        self.ua = ua
        self.ua_digest = ua_digest(ua)

    def encode(self):
        return lp(self.host) + lp(self.block) + self.ua_digest

    def to_json(self):
        out = {"name": self.name, "host_raw": text_or_hex(self.host_raw)}
        out["host"] = self.host.decode("latin-1")
        out["host_hex"] = hx(self.host)
        out["ip"] = self.ip
        out["ip_block_hex"] = hx(self.block)
        if self.ua is None:
            out["user_agent"] = None
        else:
            out["user_agent"] = self.ua.decode("ascii")
        out["ua_digest_hex"] = hx(self.ua_digest)
        out["encoding_hex"] = hx(self.encode())
        return out


def text_or_hex(b):
    try:
        s = b.decode("ascii")
        if all(0x20 <= ord(ch) < 0x7F for ch in s):
            return s
    except UnicodeDecodeError:
        pass
    return {"hex": hx(b)}


CTX = {
    c.name: c
    for c in [
        Ctx("main", b"example.com", "203.0.113.77", UA_FIREFOX),
        Ctx("same_block_ip", b"example.com", "203.0.113.200", UA_FIREFOX),
        Ctx("uppercase_host", b"EXAMPLE.com", "203.0.113.77", UA_FIREFOX),
        Ctx("other_host", b"example.org", "203.0.113.77", UA_FIREFOX),
        Ctx("host_with_port", b"example.com:8443", "203.0.113.77", UA_FIREFOX),
        Ctx("other_block_ip", b"example.com", "203.0.114.77", UA_FIREFOX),
        Ctx("other_ua", b"example.com", "203.0.113.77", UA_CHROME),
        Ctx("no_ua", b"example.com", "203.0.113.77", None),
        Ctx("ipv6", b"example.com", "2001:db8:abcd:12:3456:789a:bcde:f012", UA_FIREFOX),
        Ctx("ipv6_same_block", b"example.com", "2001:db8:abcd:12::1", UA_FIREFOX),
        Ctx("ipv4_mapped", b"example.com", "::ffff:203.0.113.5", UA_FIREFOX),
    ]
}

# ---------------------------------------------------------------------------
# Challenge (PROTOCOL.md section 4)
# ---------------------------------------------------------------------------


def seed_mac_input(ctx, ts, bits, rand):
    assert len(rand) == 16
    return CHAL_LABEL + b"\x00" + u64be(ts) + u8(bits) + rand + ctx.encode()


def compute_seed(ctx, ts, bits, rand):
    return hmac_sha256(SECRET, seed_mac_input(ctx, ts, bits, rand))


def puzzle_message(seed, j, nonce):
    msg = seed + u32be(j) + u64be(nonce)
    assert len(msg) == 44
    return msg


def puzzle_hash(seed, j, nonce):
    return sha256(puzzle_message(seed, j, nonce))


def leading_zero_bits(h):
    return 8 * len(h) - int.from_bytes(h, "big").bit_length()


def puzzle_bits(bits):
    return max(bits - 2, 0)


def solve(seed, bits):
    d = puzzle_bits(bits)
    nonces = []
    for j in range(K):
        n = 0
        while leading_zero_bits(puzzle_hash(seed, j, n)) < d:
            n += 1
        nonces.append(n)
    return nonces


def challenge_json(ts, bits, rand, seed, lang):
    return (
        '{"v":1,"ts":%d,"bits":%d,"k":4,"rand":"%s","seed":"%s","lang":"%s"}'
        % (ts, bits, b64u(rand), b64u(seed), lang)
    )


def nonce_hex(n):
    return "%016x" % n


def verify_body(ts, bits, rand, seed, nonces):
    return '{"v":1,"ts":%d,"bits":%d,"rand":"%s","seed":"%s","nonces":[%s]}' % (
        ts,
        bits,
        b64u(rand),
        b64u(seed),
        ",".join('"%s"' % nonce_hex(n) for n in nonces),
    )


# ---------------------------------------------------------------------------
# Verify endpoint (PROTOCOL.md section 5)
# ---------------------------------------------------------------------------

NONCE_RE = re.compile(r"\A[0-9a-f]{16}\Z")
VERIFY_KEYS = {"v", "ts", "bits", "rand", "seed", "nonces"}


class Reject(Exception):
    pass


def _pairs_hook(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise Reject("duplicate key")
    return dict(pairs)


def _reject_constant(name):
    raise Reject("non-standard constant " + name)


def _parse_unsigned_int(literal):
    # json.loads turns the literal -0 into the integer 0, which would hide the sign.
    # Section 5.2 forbids signs and no integer in the body may be negative, so a
    # leading "-" is rejected before conversion.
    if literal.startswith("-"):
        raise Reject("signed integer " + literal)
    return int(literal)


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def parse_verify_body(body):
    """Strict verify body parser. Returns a dict or None (bad_request)."""
    if len(body) > MAX_VERIFY_BODY_LEN:
        return None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.startswith("\ufeff"):
        return None
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_pairs_hook,
            parse_constant=_reject_constant,
            parse_int=_parse_unsigned_int,
        )
    except (ValueError, Reject):
        return None
    if not isinstance(obj, dict) or set(obj.keys()) != VERIFY_KEYS:
        return None
    if not _is_int(obj["v"]) or obj["v"] != 1:
        return None
    if not _is_int(obj["ts"]) or not 0 <= obj["ts"] <= MAX_JSON_INT:
        return None
    if not _is_int(obj["bits"]) or not 0 <= obj["bits"] <= 255:
        return None
    rand = b64u_decode_strict(obj["rand"], 16)
    seed = b64u_decode_strict(obj["seed"], 32)
    if rand is None or seed is None:
        return None
    nonces = obj["nonces"]
    if not isinstance(nonces, list) or len(nonces) != K:
        return None
    values = []
    for n in nonces:
        if not isinstance(n, str) or not NONCE_RE.match(n):
            return None
        values.append(int(n, 16))
    return {"ts": obj["ts"], "bits": obj["bits"], "rand": rand, "seed": seed, "nonces": values}


def is_json_content_type(value):
    if value is None:
        return False
    media = value.split(b";", 1)[0].strip(b" \t")
    return media.lower() == b"application/json"


def server_verify(body, ctx, now, challenge_ttl=CHALLENGE_TTL, max_bits=MAX_BITS):
    """Returns ("ok", ts, bits) or the error code."""
    req = parse_verify_body(body)
    if req is None:
        return "bad_request"
    ts, bits = req["ts"], req["bits"]
    if ts > now + MAX_FUTURE_SKEW or now - ts > challenge_ttl:
        return "expired"
    expected = compute_seed(ctx, ts, bits, req["rand"])
    if not hmac.compare_digest(expected, req["seed"]):
        return "context_mismatch"
    if not MIN_BITS <= bits <= max_bits:
        return "expired"
    d = puzzle_bits(bits)
    for j in range(K):
        if leading_zero_bits(puzzle_hash(req["seed"], j, req["nonces"][j])) < d:
            return "invalid_solution"
    return ("ok", ts, bits)


# ---------------------------------------------------------------------------
# Tokens and cookies (PROTOCOL.md section 6)
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(
    rb"\Av1\.([a-z0-9]{1,8})\.(0|[1-9][0-9]{0,19})\.(0|[1-9][0-9]{0,2})\.([A-Za-z0-9_-]{22})\Z"
)


def token_mac_input(kid, exp, bits, ctx):
    return TOK_LABEL + b"\x00" + lp(kid.encode("ascii")) + u64be(exp) + u8(bits) + ctx.encode()


def token_mac(kid, exp, bits, ctx):
    return hmac_sha256(SECRET, token_mac_input(kid, exp, bits, ctx))[:16]


def token_id(mac):
    return int.from_bytes(mac[:8], "big")


def issue_token(kid, exp, bits, ctx):
    return "v1.%s.%d.%d.%s" % (kid, exp, bits, b64u(token_mac(kid, exp, bits, ctx)))


def verify_token(value, ctx, now, known_kid=KID):
    """Returns ("valid", {exp, bits, id}) or (error_code, None)."""
    if len(value) > MAX_TOKEN_LEN:
        return ("malformed", None)
    m = TOKEN_RE.match(value)
    if not m:
        return ("malformed", None)
    kid = m.group(1).decode("ascii")
    exp = int(m.group(2))
    bits = int(m.group(3))
    if exp > 2**64 - 1 or bits > 255:
        return ("malformed", None)
    mac = b64u_decode_strict(m.group(4).decode("ascii"), 16)
    if mac is None:
        return ("malformed", None)
    if kid != known_kid:
        return ("unknown_kid", None)
    if not hmac.compare_digest(mac, token_mac(kid, exp, bits, ctx)):
        return ("bad_mac", None)
    if now >= exp:
        return ("expired", None)
    return ("valid", {"exp": exp, "bits": bits, "id": token_id(mac)})


def cookie_values(lines, name):
    prefix = name.encode("ascii") + b"="
    out = []
    for line in lines:
        for piece in line.split(b";"):
            piece = piece.strip(b" \t")
            if piece.startswith(prefix):
                out.append(piece[len(prefix):])
    return out


def evaluate(lines, name, ctx, now):
    values = cookie_values(lines, name)
    if not values:
        return {"status": "missing"}
    best = None
    any_expired = False
    for v in values[:MAX_COOKIES_CHECKED]:
        status, info = verify_token(v, ctx, now)
        if status == "valid":
            if best is None or info["bits"] > best["bits"]:
                best = info
        elif status == "expired":
            any_expired = True
    if best is not None:
        return token_status_json("valid", best)
    return {"status": "expired" if any_expired else "invalid"}


def token_status_json(status, info=None):
    out = {"status": status}
    if info is not None:
        out["exp"] = info["exp"]
        out["bits"] = info["bits"]
        out["id_hex"] = "%016x" % info["id"]
    return out


def strip_cookie(lines, name):
    prefix = name.encode("ascii") + b"="
    kept = []
    for line in lines:
        for piece in line.split(b";"):
            piece = piece.strip(b" \t")
            if not piece or piece.startswith(prefix):
                continue
            kept.append(piece)
    return b"; ".join(kept) if kept else None


def set_cookie(name, token, max_age, secure):
    s = "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax" % (name, token, max_age)
    return s + "; Secure" if secure else s


# ---------------------------------------------------------------------------
# Forwarded headers (PROTOCOL.md section 3.1 and 3.2)
# ---------------------------------------------------------------------------


def parse_ip_strict(b):
    try:
        s = b.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not s or any(ch in s for ch in "%[]/ \t"):
        return None
    try:
        return normalize_ip(ipaddress.ip_address(s))
    except ValueError:
        return None


def client_ip(peer, xff_lines, trusted_nets):
    p = normalize_ip(ipaddress.ip_address(peer))
    if not in_nets(p, trusted_nets) or not xff_lines:
        return p
    elements = []
    for line in xff_lines:
        elements.extend(line.split(b","))
    last = p
    for element in reversed(elements):
        ip = parse_ip_strict(element.strip(b" \t"))
        if ip is None:
            return p
        if not in_nets(ip, trusted_nets):
            return ip
        last = ip
    return last


def effective_host(peer_trusted, xfh_lines, host):
    if peer_trusted and xfh_lines:
        last = xfh_lines[-1].split(b",")[-1].strip(b" \t")
        if last:
            return last
    return host if host is not None else b""


def effective_scheme(peer_trusted, xfp_lines):
    if peer_trusted and xfp_lines:
        last = xfp_lines[-1].split(b",")[-1].strip(b" \t")
        if last.lower() == b"https":
            return "https"
    return "http"


# ---------------------------------------------------------------------------
# Policy (PROTOCOL.md section 7)
# ---------------------------------------------------------------------------


HEX_DIGITS = b"0123456789abcdefABCDEF"
# Escapes of these bytes, and of every byte above 0x7F, make a path suspicious.
SUSPICIOUS_ESCAPED_BYTES = frozenset(b"/\\\x00%;")


def is_suspicious_path(path):
    # 1. A backslash, or any byte above 0x7F.
    if b"\\" in path or any(c > 0x7F for c in path):
        return True
    for i, c in enumerate(path):
        if c != 0x25:
            continue
        digits = path[i + 1:i + 3]
        # 2. A '%' that is not followed by two hex digits.
        if len(digits) < 2 or not all(d in HEX_DIGITS for d in digits):
            return True
        # 3. An escape of '/', '\', NUL, '%', ';' or of a byte above 0x7F.
        byte = int(digits, 16)
        if byte in SUSPICIOUS_ESCAPED_BYTES or byte > 0x7F:
            return True
    # 4. A segment that is '.' or '..' once cut at ';' and with %2e as '.'.
    for segment in path.split(b"/"):
        segment = segment.split(b";", 1)[0]
        segment = segment.replace(b"%2e", b".").replace(b"%2E", b".")
        if segment in (b".", b".."):
            return True
    return False
# Step 1 of normalize_path decodes escapes of these bytes, and of no others.
DECODED_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~" + b"/\\;"
)


def decode_selected(path):
    """Step 1 of normalize_path, one left-to-right pass: every escape %XX of a byte
    in DECODED_BYTES becomes that byte, unless the byte is a hex digit and the
    output so far ends with '%' or '%' and a hex digit (decoding would form a new
    escape, as in %%34%31). Other escapes and lone '%' characters are copied."""
    out = bytearray()
    i = 0
    while i < len(path):
        escape = path[i:i + 3]
        if (len(escape) == 3 and escape[0] == 0x25 and escape[1] in HEX_DIGITS
                and escape[2] in HEX_DIGITS and int(escape[1:], 16) in DECODED_BYTES):
            byte = int(escape[1:], 16)
            partial = out.endswith(b"%") or (
                len(out) >= 2 and out[-2] == 0x25 and out[-1] in HEX_DIGITS)
            if not (byte in HEX_DIGITS and partial):
                out.append(byte)
                i += 3
                continue
        out.append(path[i])
        i += 1
    return bytes(out)


def remove_dot_segments(path):
    """RFC 3986 section 5.2.4, literally."""
    inp, out = path, b""
    while inp:
        if inp.startswith(b"../"):
            inp = inp[3:]
        elif inp.startswith(b"./"):
            inp = inp[2:]
        elif inp.startswith(b"/./"):
            inp = b"/" + inp[3:]
        elif inp == b"/.":
            inp = b"/"
        elif inp.startswith(b"/../") or inp == b"/..":
            inp = b"/" + inp[4:]
            last = out.rfind(b"/")
            out = out[:last] if last >= 0 else b""
        elif inp in (b".", b".."):
            inp = b""
        else:
            end = inp.find(b"/", 1 if inp.startswith(b"/") else 0)
            if end < 0:
                end = len(inp)
            out += inp[:end]
            inp = inp[end:]
    return out


def merge_slashes(path):
    return re.sub(rb"/+", b"/", path)


def later_steps(path):
    """Steps 2 to 6 of N1, shared by N-infinity."""
    # 2. Backslashes are slashes.
    path = path.replace(b"\\", b"/")
    # 3. Cut every segment at its first ';'.
    path = b"/".join(segment.split(b";", 1)[0] for segment in path.split(b"/"))
    # 4. Merge runs of '/', and start with '/'.
    path = merge_slashes(path)
    if not path.startswith(b"/"):
        path = b"/" + path
    # 5. Remove dot-segments.
    path = remove_dot_segments(path)
    # 6. ASCII-lowercase.
    return lower_ascii(path)


def normalize_path(path):
    """N1(path), PROTOCOL.md section 7.6, one step at a time."""
    # 1. Decode the selected escapes in one pass, never forming a new escape.
    return later_steps(decode_selected(path))


DECODE_ROUNDS = 4
# Overlong UTF-8 forms of the bytes 00 to 7F: C0 or C1 and a continuation byte, or
# E0, F0 80, F8 80 80 or FC 80 80 80, then 80 or 81 and a continuation byte.
OVERLONG_ASCII = re.compile(
    rb"[\xc0\xc1][\x80-\xbf]|(?:\xe0|\xf0\x80|\xf8\x80\x80|\xfc\x80\x80\x80)[\x80\x81][\x80-\xbf]"
)


def fold_overlong(path):
    def ascii_byte(match):
        form = match.group()
        return bytes([(form[-2] & 1) << 6 | (form[-1] & 0x3F)])
    return OVERLONG_ASCII.sub(ascii_byte, path)


def decode_round(path):
    """One round of N-infinity's decoding: every %XX and every IIS %uXXXX in one
    left-to-right pass, then every overlong form of an ASCII byte."""
    out = bytearray()
    i = 0
    while i < len(path):
        if path[i] == 0x25:
            two = path[i + 1:i + 3]
            if len(two) == 2 and all(c in HEX_DIGITS for c in two):
                out.append(int(two, 16))
                i += 3
                continue
            four = path[i + 2:i + 6]
            if (path[i + 1:i + 2] in (b"u", b"U") and len(four) == 4
                    and all(c in HEX_DIGITS for c in four)):
                out += chr(int(four, 16)).encode("utf-8", "surrogatepass")
                i += 6
                continue
        out.append(path[i])
        i += 1
    return fold_overlong(bytes(out))


def normalize_decoded(path):
    """N-infinity(path): decoding rounds until one changes nothing (at most
    DECODE_ROUNDS), then steps 2 to 6 of N1."""
    for _ in range(DECODE_ROUNDS):
        decoded = decode_round(path)
        if decoded == path:
            break
        path = decoded
    return later_steps(path)


# How Nw reads a segment of N1(path): '%20', '%3a' and '%24' (N1 lowercases hex
# digits) are a space, ':' and '$'; anything else is one byte.
WINDOWS_UNITS = re.compile(rb"%20|%3a|%24|.", re.S)
WINDOWS_CHARS = {b"%20": b" ", b"%3a": b":", b"%24": b"$"}


def windows_segment(segment):
    units = WINDOWS_UNITS.findall(segment)
    chars = [WINDOWS_CHARS.get(unit, unit) for unit in units]
    # 1. An NTFS stream suffix: from the first ':' on, if ':$' follows later.
    if b":" in chars:
        first = chars.index(b":")
        if b":$" in b"".join(chars[first + 1:]):
            units, chars = units[:first], chars[:first]
    # 2. The trailing dots and spaces, 3. the leading spaces.
    while chars and chars[-1] in (b".", b" "):
        units.pop()
        chars.pop()
    while chars and chars[0] == b" ":
        units.pop(0)
        chars.pop(0)
    return b"".join(units)


def normalize_windows(path):
    """Nw(path): N1(path) with every segment read as Windows reads names."""
    segments = normalize_path(path).split(b"/")
    return merge_slashes(b"/".join(windows_segment(s) for s in segments))


DEFAULT_STRIP_PREFIXES = ["/index.php"]


def strip_forms(form, strip):
    """The form, and what follows every strip prefix that it starts with at a
    segment boundary ('/' if nothing does)."""
    out = [form]
    for entry in strip:
        if form == entry or form.startswith(entry + b"/"):
            out.append(form[len(entry):] or b"/")
    return out


def covers(prefix, form):
    """A byte-wise prefix, or the bare directory: '/admin/' covers '/admin'."""
    return form.startswith(prefix) or (
        len(prefix) > 1 and prefix.endswith(b"/") and form == prefix[:-1])


def match_route(path, routes, strip_prefixes=None):
    """The first route that matches under its own rule: a `pass` route matches the
    raw path when the path starts with the prefix at a segment boundary (the prefix
    ends with '/', or the path ends or continues with '/' right after it) and is not
    suspicious; any other route matches when N1(prefix) covers N1(path),
    N-infinity(path) or Nw(path), or N-infinity(prefix) covers N-infinity(path),
    each form also taken with a strip prefix removed."""
    if strip_prefixes is None:
        strip_prefixes = DEFAULT_STRIP_PREFIXES
    strip = []
    for entry in strip_prefixes:
        entry = normalize_path(entry.encode("ascii"))
        entry = entry[:-1] if entry.endswith(b"/") else entry
        if entry:
            strip.append(entry)
    forms = (normalize_path(path), normalize_decoded(path), normalize_windows(path))
    for i, (prefix, action) in enumerate(routes):
        prefix = prefix.encode("ascii")
        if action == "pass":
            under = path.startswith(prefix) and (
                prefix.endswith(b"/") or path[len(prefix):len(prefix) + 1] in (b"", b"/"))
            matched = under and not is_suspicious_path(path)
        else:
            n1, ninf = normalize_path(prefix), normalize_decoded(prefix)
            matched = (any(covers(n1, f) for form in forms for f in strip_forms(form, strip))
                       or any(covers(ninf, f) for f in strip_forms(forms[1], strip)))
        if matched:
            return {"index": i, "action": action}
    return "default"


def wants_html(sec_fetch_mode, accept_lines):
    if sec_fetch_mode is not None:
        return sec_fetch_mode.strip(b" \t").lower() == b"navigate"
    return any(b"text/html" in a.lower() for a in accept_lines)


def is_navigation(method, sec_fetch_mode, accept_lines):
    return method in (b"GET", b"HEAD") and wants_html(sec_fetch_mode, accept_lines)


def is_loopback_host(host):
    if host is None:
        return False
    h = host.lower()
    for name in (b"localhost", b"127.0.0.1", b"[::1]"):
        if h == name:
            return True
        if h.startswith(name + b":"):
            port = h[len(name) + 1:]
            return 1 <= len(port) <= 5 and all(0x30 <= c <= 0x39 for c in port)
    return False


def negotiate_lang(accept_language):
    if accept_language is None:
        return "en"
    first = accept_language.split(b",", 1)[0]
    tag = first.split(b";", 1)[0].strip(b" \t")
    primary = tag.split(b"-", 1)[0]
    return "tr" if primary.lower() == b"tr" else "en"


def parse_answer_header(value, level_bits):
    """The answer that a value of X-Powgate-Answer describes (PROTOCOL.md section
    7.11), or None if it is not valid."""
    m = re.fullmatch(rb"([a-z_]+)=(0|[1-9][0-9]*)", value)
    if m is None:
        return None
    name, number = m.group(1).decode("ascii"), int(m.group(2))
    if name == "challenge":
        return {"challenge": number} if number in level_bits else None
    if name in ("challenge_required", "rate_limited"):
        if 1 <= number <= MAX_RETRY_AFTER:
            return {"reason": name, "retry_after": number}
    return None


def decide(allowlisted, route, requirement, token, navigation):
    action = "challenge" if route == "default" else route["action"]
    if action == "pass":
        return {"decision": "pass"}
    if action == "ratelimit":
        return {"decision": "rate_limit_ip", "route": route["index"]}
    if allowlisted or requirement["level"] == 0:
        return {"decision": "pass"}
    if token["status"] == "valid" and token["bits"] >= requirement["bits"]:
        return {"decision": "rate_limit_token", "token_id_hex": token["id_hex"]}
    if navigation:
        return {"decision": "challenge", "bits": requirement["bits"]}
    return {"decision": "too_many_requests"}


# ---------------------------------------------------------------------------
# Vector sections
# ---------------------------------------------------------------------------


def lines_json(lines):
    return [text_or_hex(x) for x in lines]


def section_parameters():
    return {
        "secret_utf8": SECRET.decode("ascii"),
        "secret_hex": hx(SECRET),
        "challenge_label": CHAL_LABEL.decode("ascii"),
        "token_label": TOK_LABEL.decode("ascii"),
        "k": K,
        "min_bits": MIN_BITS,
        "max_bits_protocol": MAX_BITS_PROTOCOL,
        "max_future_skew_secs": MAX_FUTURE_SKEW,
        "max_verify_body_len": MAX_VERIFY_BODY_LEN,
        "max_json_int": MAX_JSON_INT,
        "max_token_len": MAX_TOKEN_LEN,
        "max_cookies_checked": MAX_COOKIES_CHECKED,
        "max_retry_after_secs": MAX_RETRY_AFTER,
        "config": {
            "challenge_ttl_secs": CHALLENGE_TTL,
            "max_bits": MAX_BITS,
            "cookie_ttl_secs": COOKIE_TTL,
            "cookie_name": COOKIE_NAME,
            "kid": KID,
            "ipv4_prefix": IPV4_PREFIX,
            "ipv6_prefix": IPV6_PREFIX,
            "level_bits": LEVEL_BITS,
        },
    }


def section_ip_blocks():
    cases = [
        ("203.0.113.77", 24, 64, "0418cb007100"),
        ("203.0.113.200", 24, 64, "0418cb007100"),
        ("203.0.113.77", 20, 64, "0414cb007000"),
        ("203.0.113.77", 32, 64, "0420cb00714d"),
        ("203.0.113.77", 8, 64, "0408cb000000"),
        ("::ffff:198.51.100.200", 24, 64, "0418c6336400"),
        ("::ffff:198.51.100.200", 32, 128, "0420c63364c8"),
        ("2001:db8:abcd:12:3456:789a:bcde:f012", 24, 64, "064020010db8abcd00120000000000000000"),
        ("2001:db8:abcd:12:3456:789a:bcde:f012", 24, 60, "063c20010db8abcd00100000000000000000"),
        ("2001:db8:abcd:12:3456:789a:bcde:f012", 24, 128, "068020010db8abcd00123456789abcdef012"),
        ("::1", 24, 64, "064000000000000000000000000000000000"),
        ("::198.51.100.200", 24, 96, "066000000000000000000000000000000000"),
    ]
    out = []
    for ip, p4, p6, expected in cases:
        enc = ip_block(ip, p4, p6)
        assert hx(enc) == expected, (ip, p4, p6, hx(enc))
        out.append({"ip": ip, "ipv4_prefix": p4, "ipv6_prefix": p6, "encoding_hex": expected})
    return out


def section_ua_digests():
    out = []
    for ua in (UA_FIREFOX, UA_CHROME, b""):
        out.append({"user_agent": ua.decode("ascii"), "digest_hex": hx(sha256(ua))})
    out.append({"user_agent": None, "digest_hex": hx(sha256(b""))})
    assert out[2]["digest_hex"] == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    return out


def section_contexts():
    main = CTX["main"].encode()
    assert CTX["uppercase_host"].encode() == main
    assert CTX["same_block_ip"].encode() == main
    assert CTX["ipv6"].encode() == CTX["ipv6_same_block"].encode()
    for name in ("other_host", "host_with_port", "other_block_ip", "other_ua", "no_ua"):
        assert CTX[name].encode() != main
    return [c.to_json() for c in CTX.values()]


def section_challenge_seed():
    ctx, bits = CTX["main"], 16
    seed = compute_seed(ctx, TS, bits, RAND_SEED_VECTOR)
    out = {
        "context": "main",
        "ts": TS,
        "bits": bits,
        "rand_hex": hx(RAND_SEED_VECTOR),
        "rand_b64": b64u(RAND_SEED_VECTOR),
        "mac_input_hex": hx(seed_mac_input(ctx, TS, bits, RAND_SEED_VECTOR)),
        "seed_hex": hx(seed),
        "seed_b64": b64u(seed),
        "challenge_json_en": challenge_json(TS, bits, RAND_SEED_VECTOR, seed, "en"),
        "challenge_json_tr": challenge_json(TS, bits, RAND_SEED_VECTOR, seed, "tr"),
        "other_contexts": [],
        "other_parameters": [],
    }
    for name in CTX:
        other = compute_seed(CTX[name], TS, bits, RAND_SEED_VECTOR)
        out["other_contexts"].append(
            {"context": name, "seed_hex": hx(other), "equals_main": other == seed}
        )
    for name, other_ts, other_bits, other_rand in (
        ("ts_plus_1", TS + 1, bits, RAND_SEED_VECTOR),
        ("bits_plus_1", TS, bits + 1, RAND_SEED_VECTOR),
        ("rand_last_byte_flipped", TS, bits, RAND_SEED_VECTOR[:15] + b"\xfe"),
    ):
        other = compute_seed(ctx, other_ts, other_bits, other_rand)
        assert other != seed
        out["other_parameters"].append(
            {"variant": name, "ts": other_ts, "bits": other_bits, "rand_hex": hx(other_rand),
             "seed_hex": hx(other)}
        )
    return out


def section_leading_zero_bits():
    cases = [
        ("00" * 32, 256),
        ("80" + "00" * 31, 0),
        ("7f" + "ff" * 31, 1),
        ("0001" + "ff" * 30, 15),
        ("00001f" + "ff" * 29, 19),
        ("000000ff" + "00" * 28, 24),
        ("00" * 31 + "01", 255),
        ("0f" + "00" * 31, 4),
    ]
    out = []
    for h, n in cases:
        assert leading_zero_bits(bytes.fromhex(h)) == n, (h, n)
        out.append({"hash_hex": h, "leading_zero_bits": n})
    return out


def solved_challenge_data():
    ctx = CTX["main"]
    seed = compute_seed(ctx, TS, SOLVED_BITS, RAND_SOLVED)
    nonces = solve(seed, SOLVED_BITS)
    return ctx, seed, nonces


def section_puzzle_hashes(seed, nonces):
    out = []
    picks = []
    for j in range(K):
        picks.append((j, 0))
        picks.append((j, 1))
        picks.append((j, nonces[j]))
    picks.append((0, 2**64 - 1))
    picks.append((3, 0x0123456789ABCDEF))
    for j, n in picks:
        msg = puzzle_message(seed, j, n)
        h = sha256(msg)
        out.append(
            {
                "seed_b64": b64u(seed),
                "j": j,
                "nonce_hex": nonce_hex(n),
                "message_hex": hx(msg),
                "hash_hex": hx(h),
                "leading_zero_bits": leading_zero_bits(h),
            }
        )
    return out


def section_solved_challenge(ctx, seed, nonces):
    d = puzzle_bits(SOLVED_BITS)
    hashes = []
    for j in range(K):
        h = puzzle_hash(seed, j, nonces[j])
        assert leading_zero_bits(h) >= d
        for smaller in range(nonces[j]):
            assert leading_zero_bits(puzzle_hash(seed, j, smaller)) < d
        hashes.append({"j": j, "hash_hex": hx(h), "leading_zero_bits": leading_zero_bits(h)})
    body = verify_body(TS, SOLVED_BITS, RAND_SOLVED, seed, nonces)
    now = TS + VERIFY_DELAY
    result = server_verify(body.encode("ascii"), ctx, now)
    assert result == ("ok", TS, SOLVED_BITS), result
    exp = TS + COOKIE_TTL
    mac = token_mac(KID, exp, SOLVED_BITS, ctx)
    token = issue_token(KID, exp, SOLVED_BITS, ctx)
    max_age = exp - now
    return {
        "context": "main",
        "ts": TS,
        "bits": SOLVED_BITS,
        "puzzle_bits": d,
        "rand_hex": hx(RAND_SOLVED),
        "rand_b64": b64u(RAND_SOLVED),
        "mac_input_hex": hx(seed_mac_input(ctx, TS, SOLVED_BITS, RAND_SOLVED)),
        "seed_hex": hx(seed),
        "seed_b64": b64u(seed),
        "challenge_json": challenge_json(TS, SOLVED_BITS, RAND_SOLVED, seed, "en"),
        "nonces": [nonce_hex(n) for n in nonces],
        "hashes": hashes,
        "verify_body": body,
        "verified_at": now,
        "token": {
            "kid": KID,
            "exp": exp,
            "bits": SOLVED_BITS,
            "mac_input_hex": hx(token_mac_input(KID, exp, SOLVED_BITS, ctx)),
            "mac_hex": hx(mac),
            "mac_b64": b64u(mac),
            "id_hex": "%016x" % token_id(mac),
            "value": token,
            "max_age": max_age,
            "set_cookie_http": set_cookie(COOKIE_NAME, token, max_age, False),
            "set_cookie_https": set_cookie(COOKIE_NAME, token, max_age, True),
        },
    }


def section_token(ctx_main):
    exp, bits = TS + COOKIE_TTL, 16
    mac = token_mac(KID, exp, bits, ctx_main)
    out = {
        "context": "main",
        "kid": KID,
        "exp": exp,
        "bits": bits,
        "mac_input_hex": hx(token_mac_input(KID, exp, bits, ctx_main)),
        "mac_hex": hx(mac),
        "mac_b64": b64u(mac),
        "id_hex": "%016x" % token_id(mac),
        "value": issue_token(KID, exp, bits, ctx_main),
        "other_contexts": [],
    }
    for name in CTX:
        other = token_mac(KID, exp, bits, CTX[name])
        out["other_contexts"].append(
            {"context": name, "mac_b64": b64u(other), "equals_main": other == mac}
        )
    return out


def flip_last_mac_char(token):
    head, mac = token.rsplit(".", 1)
    raw = bytearray(b64u_decode_strict(mac, 16))
    raw[0] ^= 0x01
    return head + "." + b64u(bytes(raw))


def section_token_verification(ctx_main):
    exp, bits = TS + COOKIE_TTL, 16
    good = issue_token(KID, exp, bits, ctx_main)
    mac = good.rsplit(".", 1)[1]
    now = TS + 10
    k2_token = issue_token("k2", exp, bits, ctx_main)
    cases = [
        ("valid token", good, "main", now, "valid"),
        ("valid from the same /24", good, "same_block_ip", now, "valid"),
        ("valid with uppercase host", good, "uppercase_host", now, "valid"),
        ("last second before expiry", good, "main", exp - 1, "valid"),
        ("expired at exp", good, "main", exp, "expired"),
        ("other host", good, "other_host", now, "bad_mac"),
        ("host with port", good, "host_with_port", now, "bad_mac"),
        ("other IP block", good, "other_block_ip", now, "bad_mac"),
        ("other user agent", good, "other_ua", now, "bad_mac"),
        ("user agent missing", good, "no_ua", now, "bad_mac"),
        ("tampered mac", flip_last_mac_char(good), "main", now, "bad_mac"),
        ("bits raised", good.replace(".16.", ".17.", 1), "main", now, "bad_mac"),
        ("exp extended", good.replace(".%d." % exp, ".%d." % (exp + 1), 1), "main", now, "bad_mac"),
        ("bad mac wins over expiry", flip_last_mac_char(good), "main", exp + 5, "bad_mac"),
        ("unknown kid", k2_token, "main", now, "unknown_kid"),
        ("empty", "", "main", now, "malformed"),
        ("wrong version", "v2" + good[2:], "main", now, "malformed"),
        ("uppercase kid", good.replace("v1.k1.", "v1.K1.", 1), "main", now, "malformed"),
        ("kid too long", good.replace("v1.k1.", "v1.k12345678.", 1), "main", now, "malformed"),
        ("empty kid", good.replace("v1.k1.", "v1..", 1), "main", now, "malformed"),
        ("kid with dash", good.replace("v1.k1.", "v1.k-1.", 1), "main", now, "malformed"),
        ("exp leading zero", good.replace(".%d." % exp, ".0%d." % exp, 1), "main", now, "malformed"),
        ("exp with plus sign", good.replace(".%d." % exp, ".+%d." % exp, 1), "main", now, "malformed"),
        ("exp overflows u64", good.replace(".%d." % exp, ".18446744073709551616.", 1), "main", now, "malformed"),
        ("bits leading zero", good.replace(".16.", ".016.", 1), "main", now, "malformed"),
        ("bits above 255", good.replace(".16.", ".256.", 1), "main", now, "malformed"),
        ("mac with padding", good + "==", "main", now, "malformed"),
        ("mac too short", good[:-1], "main", now, "malformed"),
        ("mac non-canonical last char", good[:-22] + noncanonical(mac, 16), "main", now,
         "malformed"),
        ("mac in standard base64 alphabet", good[:-22] + "+" + good[-21:], "main", now, "malformed"),
        ("extra part", good + ".x", "main", now, "malformed"),
        ("missing part", good.rsplit(".", 1)[0], "main", now, "malformed"),
        ("leading space", " " + good, "main", now, "malformed"),
        ("trailing space", good + " ", "main", now, "malformed"),
        ("quoted", '"' + good + '"', "main", now, "malformed"),
    ]
    out = []
    for desc, value, ctx_name, at, expected in cases:
        status, info = verify_token(value.encode("ascii"), CTX[ctx_name], at)
        assert status == expected, (desc, status, expected)
        entry = {"description": desc, "value": value, "context": ctx_name, "now": at,
                 "expected": expected}
        if info is not None:
            entry["exp"] = info["exp"]
            entry["bits"] = info["bits"]
            entry["id_hex"] = "%016x" % info["id"]
        out.append(entry)
    return out


def section_verify_cases(ctx, seed, nonces):
    now = TS + VERIFY_DELAY
    body = verify_body(TS, SOLVED_BITS, RAND_SOLVED, seed, nonces)
    d = puzzle_bits(SOLVED_BITS)

    def bad_nonce(j):
        n = nonces[j] + 1
        while leading_zero_bits(puzzle_hash(seed, j, n)) >= d:
            n += 1
        out = list(nonces)
        out[j] = n
        return out

    swapped = [nonces[1], nonces[0], nonces[2], nonces[3]]
    swapped_valid = all(
        leading_zero_bits(puzzle_hash(seed, j, swapped[j])) >= d for j in range(K)
    )
    assert not swapped_valid
    flipped_seed = bytearray(seed)
    flipped_seed[0] ^= 0x80
    # A challenge for a difficulty above max_bits, correctly signed (bits 30).
    seed30 = compute_seed(ctx, TS, 30, RAND_SOLVED)
    # A challenge below MIN_BITS, correctly signed (bits 6).
    seed6 = compute_seed(ctx, TS, 6, RAND_SOLVED)
    nonces6 = solve(seed6, 6)
    cases = [
        ("valid", body, "main", now, "ok"),
        ("valid from the same /24", body, "same_block_ip", now, "ok"),
        ("valid at the end of the TTL", body, "main", TS + CHALLENGE_TTL, "ok"),
        ("one second after the TTL", body, "main", TS + CHALLENGE_TTL + 1, "expired"),
        ("ts 30 s in the future", body, "main", TS - MAX_FUTURE_SKEW, "ok"),
        ("ts 31 s in the future", body, "main", TS - MAX_FUTURE_SKEW - 1, "expired"),
        ("other host", body, "other_host", now, "context_mismatch"),
        ("other IP block", body, "other_block_ip", now, "context_mismatch"),
        ("other user agent", body, "other_ua", now, "context_mismatch"),
        ("seed bit flipped", verify_body(TS, SOLVED_BITS, RAND_SOLVED, bytes(flipped_seed), nonces),
         "main", now, "context_mismatch"),
        ("bits changed", verify_body(TS, SOLVED_BITS + 1, RAND_SOLVED, seed, nonces), "main", now,
         "context_mismatch"),
        ("ts changed", verify_body(TS + 1, SOLVED_BITS, RAND_SOLVED, seed, nonces), "main", now,
         "context_mismatch"),
        ("rand changed", verify_body(TS, SOLVED_BITS, RAND_SEED_VECTOR, seed, nonces), "main", now,
         "context_mismatch"),
        ("expiry is checked before the seed", body, "other_host", TS + CHALLENGE_TTL + 1, "expired"),
        ("signed bits above max_bits", verify_body(TS, 30, RAND_SOLVED, seed30, [0, 0, 0, 0]),
         "main", now, "expired"),
        ("signed bits below MIN_BITS", verify_body(TS, 6, RAND_SOLVED, seed6, nonces6), "main", now,
         "expired"),
        ("nonce 0 wrong", verify_body(TS, SOLVED_BITS, RAND_SOLVED, seed, bad_nonce(0)), "main", now,
         "invalid_solution"),
        ("nonce 3 wrong", verify_body(TS, SOLVED_BITS, RAND_SOLVED, seed, bad_nonce(3)), "main", now,
         "invalid_solution"),
        ("nonces 0 and 1 swapped", verify_body(TS, SOLVED_BITS, RAND_SOLVED, seed, swapped), "main",
         now, "invalid_solution"),
        ("context is checked before the solution",
         verify_body(TS, SOLVED_BITS, RAND_SOLVED, seed, bad_nonce(0)), "other_host", now,
         "context_mismatch"),
    ]
    out = []
    for desc, b, ctx_name, at, expected in cases:
        result = server_verify(b.encode("ascii"), CTX[ctx_name], at)
        got = "ok" if isinstance(result, tuple) else result
        assert got == expected, (desc, got, expected)
        entry = {"description": desc, "body": b, "context": ctx_name, "now": at, "expected": expected}
        if isinstance(result, tuple):
            entry["ts"] = result[1]
            entry["bits"] = result[2]
        out.append(entry)
    return out


def section_verify_bodies(seed, nonces):
    good = verify_body(TS, SOLVED_BITS, RAND_SOLVED, seed, nonces)
    r, s = b64u(RAND_SOLVED), b64u(seed)
    n = [nonce_hex(x) for x in nonces]
    nl = '["%s","%s","%s","%s"]' % tuple(n)

    def body(v="1", ts=str(TS), bits=str(SOLVED_BITS), rand='"%s"' % r, seed_='"%s"' % s,
             nonces_=nl, extra=""):
        return '{"v":%s,"ts":%s,"bits":%s,"rand":%s,"seed":%s,"nonces":%s%s}' % (
            v, ts, bits, rand, seed_, nonces_, extra)

    assert body() == good
    valid = [
        ("canonical", good),
        ("keys reordered", '{"nonces":%s,"seed":"%s","rand":"%s","bits":%d,"ts":%d,"v":1}'
         % (nl, s, r, SOLVED_BITS, TS)),
        ("whitespace", '\n{ "v" : 1 ,\t"ts":%d, "bits":%d, "rand":"%s", "seed":"%s",\r\n'
         ' "nonces":[ "%s", "%s", "%s", "%s" ] }\n' % ((TS, SOLVED_BITS, r, s) + tuple(n))),
    ]
    noncanonical_rand = noncanonical(r, 16)
    upper_nonce = n[0].upper() if any(c in "abcdef" for c in n[0]) else "00000000000000AB"
    invalid = [
        ("empty body", ""),
        ("not JSON", "{"),
        ("top-level array", "[%s]" % good),
        ("trailing garbage", good + "x"),
        ("two objects", good + good),
        ("UTF-8 BOM", "\ufeff" + good),
        ("too long", good + " " * (MAX_VERIFY_BODY_LEN - len(good) + 1)),
        ("unknown key", body(extra=',"k":4')),
        ("duplicate key", body(extra=',"v":1')),
        ("missing key", '{"v":1,"ts":%d,"bits":%d,"rand":"%s","seed":"%s"}'
         % (TS, SOLVED_BITS, r, s)),
        ("v is 2", body(v="2")),
        ("v is a string", body(v='"1"')),
        ("v is true", body(v="true")),
        ("ts is a float", body(ts="%d.0" % TS)),
        ("ts has an exponent", body(ts="1.7672256e9")),
        ("ts is negative", body(ts="-1")),
        ("ts is -0", body(ts="-0")),
        ("ts above 2^53-1", body(ts=str(MAX_JSON_INT + 1))),
        ("ts is a string", body(ts='"%d"' % TS)),
        ("ts is null", body(ts="null")),
        ("bits is 256", body(bits="256")),
        ("bits is negative", body(bits="-12")),
        ("bits is -0", body(bits="-0")),
        ("bits is a float", body(bits="12.0")),
        ("bits is NaN", body(bits="NaN")),
        ("rand padded", body(rand='"%s=="' % r)),
        ("rand 21 chars", body(rand='"%s"' % r[:21])),
        ("rand non-canonical", body(rand='"%s"' % noncanonical_rand)),
        ("rand standard alphabet", body(rand='"+%s"' % r[1:])),
        ("seed 42 chars", body(seed_='"%s"' % s[:42])),
        ("seed non-canonical", body(seed_='"%s"' % noncanonical(s, 32))),
        ("seed is null", body(seed_="null")),
        ("three nonces", body(nonces_='["%s","%s","%s"]' % tuple(n[:3]))),
        ("five nonces", body(nonces_='["%s","%s","%s","%s","%s"]' % (tuple(n) + (n[0],)))),
        ("uppercase hex nonce", body(nonces_=nl.replace('"%s"' % n[0], '"%s"' % upper_nonce, 1))),
        ("nonce with 15 digits", body(nonces_=nl.replace('"%s"' % n[0], '"%s"' % n[0][1:], 1))),
        ("nonce with 17 digits", body(nonces_=nl.replace('"%s"' % n[0], '"0%s"' % n[0], 1))),
        ("nonce with 0x prefix", body(nonces_=nl.replace('"%s"' % n[0], '"0x%s"' % n[0][2:], 1))),
        ("nonce as number", body(nonces_=nl.replace('"%s"' % n[0], str(nonces[0]), 1))),
        ("nonces is an object", body(nonces_='{"0":"%s"}' % n[0])),
    ]
    out_valid = []
    for desc, b in valid:
        req = parse_verify_body(b.encode("utf-8"))
        assert req is not None and req["nonces"] == nonces, desc
        out_valid.append({"description": desc, "body": b})
    out_invalid = []
    for desc, b in invalid:
        assert parse_verify_body(b.encode("utf-8")) is None, desc
        out_invalid.append({"description": desc, "body": b})
    return out_valid, out_invalid


def section_content_types():
    cases = [
        (b"application/json", True),
        (b"application/json; charset=utf-8", True),
        (b"Application/JSON", True),
        (b" application/json ;charset=UTF-8", True),
        (b"text/plain", False),
        (b"text/plain; charset=utf-8", False),
        (b"application/json-patch+json", False),
        (b"application/jsonx", False),
        (b"application/x-www-form-urlencoded", False),
        (b"", False),
        (None, False),
    ]
    out = []
    for value, expected in cases:
        assert is_json_content_type(value) == expected, value
        out.append({"content_type": None if value is None else value.decode("ascii"),
                    "expected": expected})
    return out


def section_cookie_cases(ctx_main):
    now = TS + 10
    exp = TS + COOKIE_TTL
    v12 = issue_token(KID, exp, 12, ctx_main)
    v16 = issue_token(KID, exp, 16, ctx_main)
    v16b = issue_token(KID, exp + 60, 16, ctx_main)
    expired = issue_token(KID, TS + 5, 20, ctx_main)
    garbage = "garbage"
    cases = [
        ("no cookie header", [], "missing"),
        ("other cookies only", ["a=1; b=2"], "missing"),
        ("one valid token", ["powgate=%s" % v12], "valid"),
        ("valid token among other cookies", ["a=1; powgate=%s; b=2" % v12], "valid"),
        ("valid token on the second line", ["a=1", "b=2;powgate=%s" % v12], "valid"),
        ("garbage first, valid second", ["powgate=%s; powgate=%s" % (garbage, v12)], "valid"),
        ("highest bits wins", ["powgate=%s; powgate=%s" % (v12, v16)], "valid"),
        ("first wins on equal bits", ["powgate=%s; powgate=%s" % (v16, v16b)], "valid"),
        ("expired only", ["powgate=%s" % expired], "expired"),
        ("expired and garbage", ["powgate=%s; powgate=%s" % (garbage, expired)], "expired"),
        ("garbage only", ["powgate=%s" % garbage], "invalid"),
        ("empty value", ["powgate="], "invalid"),
        ("name is case-sensitive", ["Powgate=%s" % v12], "missing"),
        ("space before =", ["powgate =%s" % v12], "missing"),
        ("quoted value", ['powgate="%s"' % v12], "invalid"),
        ("only the first 8 cookies are checked",
         ["; ".join(["powgate=%s" % garbage] * MAX_COOKIES_CHECKED + ["powgate=%s" % v12])],
         "invalid"),
        ("a valid token within the first 8",
         ["; ".join(["powgate=%s" % garbage] * (MAX_COOKIES_CHECKED - 1) + ["powgate=%s" % v12])],
         "valid"),
    ]
    out = []
    for desc, lines, expected in cases:
        blines = [x.encode("ascii") for x in lines]
        result = evaluate(blines, COOKIE_NAME, ctx_main, now)
        assert result["status"] == expected, (desc, result)
        out.append({"description": desc, "cookie_headers": lines, "context": "main", "now": now,
                    "expected": result})
    # Spot checks of the selection rule.
    assert out[6]["expected"]["bits"] == 16
    assert out[7]["expected"]["exp"] == exp
    return out


def section_strip_cookie():
    cases = [
        (["a=1; powgate=x; b=2"], "a=1; b=2"),
        (["powgate=x"], None),
        (["powgate=x; powgate=y"], None),
        (["a=1;b=2"], "a=1; b=2"),
        (["a=1", "powgate=x; c=3"], "a=1; c=3"),
        ([";; a=1 ;\t; "], "a=1"),
        (["powgatex=1; xpowgate=2"], "powgatex=1; xpowgate=2"),
        (["Powgate=1"], "Powgate=1"),
        (["flag; powgate=1"], "flag"),
        (["a=1; powgate"], "a=1; powgate"),
        (["a=x=y; powgate=v1.k1.1.1.x"], "a=x=y"),
        ([], None),
    ]
    out = []
    for lines, expected in cases:
        got = strip_cookie([x.encode("ascii") for x in lines], COOKIE_NAME)
        got_s = None if got is None else got.decode("ascii")
        assert got_s == expected, (lines, got_s, expected)
        out.append({"cookie_headers": lines, "expected": expected})
    return out


TRUSTED = [ipaddress.ip_network(n) for n in ("127.0.0.1/32", "::1/128", "10.0.0.0/8")]


def section_client_ip():
    cases = [
        ("untrusted peer, XFF ignored", "198.51.100.1", ["203.0.113.9"], "198.51.100.1"),
        ("trusted peer, no XFF", "127.0.0.1", [], "127.0.0.1"),
        ("trusted peer, one hop", "127.0.0.1", ["203.0.113.9"], "203.0.113.9"),
        ("skips trusted hops", "127.0.0.1", ["192.0.2.1, 203.0.113.9, 10.0.0.2"], "203.0.113.9"),
        ("left part is never inspected", "127.0.0.1", ["garbage, 203.0.113.9"], "203.0.113.9"),
        ("client-supplied spoof is ignored", "127.0.0.1", ["127.0.0.1, 203.0.113.9"], "203.0.113.9"),
        ("malformed rightmost element", "127.0.0.1", ["203.0.113.9, garbage"], "127.0.0.1"),
        ("malformed element reached after a trusted hop", "127.0.0.1",
         ["unknown, 10.0.0.2"], "127.0.0.1"),
        ("empty header", "127.0.0.1", [""], "127.0.0.1"),
        ("trailing comma", "127.0.0.1", ["203.0.113.9,"], "127.0.0.1"),
        ("whitespace is trimmed", "127.0.0.1", [" \t203.0.113.9 "], "203.0.113.9"),
        ("several lines form one list", "127.0.0.1", ["192.0.2.1", "203.0.113.9, 10.0.0.2"],
         "203.0.113.9"),
        ("all hops trusted: leftmost", "127.0.0.1", ["10.0.0.5, 10.0.0.2"], "10.0.0.5"),
        ("IPv4-mapped peer and element", "::ffff:127.0.0.1", ["::ffff:203.0.113.9"], "203.0.113.9"),
        ("IPv6 client", "::1", ["2001:db8::7"], "2001:db8::7"),
        ("port is malformed", "127.0.0.1", ["203.0.113.9:4711"], "127.0.0.1"),
        ("brackets are malformed", "127.0.0.1", ["[2001:db8::7]"], "127.0.0.1"),
        ("zone id is malformed", "127.0.0.1", ["fe80::1%eth0"], "127.0.0.1"),
        ("leading zeros are malformed", "127.0.0.1", ["203.0.113.09"], "127.0.0.1"),
        ("untrusted IPv4-mapped peer is normalized", "::ffff:198.51.100.1", ["203.0.113.9"],
         "198.51.100.1"),
    ]
    out = []
    for desc, peer, lines, expected in cases:
        got = client_ip(peer, [x.encode("ascii") for x in lines], TRUSTED)
        assert str(got) == expected, (desc, got, expected)
        out.append({"description": desc, "peer": peer, "x_forwarded_for": lines,
                    "expected": expected})
    return {"trusted_proxies": [str(n) for n in TRUSTED], "cases": out}


def section_effective_host():
    cases = [
        ("untrusted peer uses Host", False, [b"evil.example"], b"example.com", b"example.com"),
        ("trusted peer uses X-Forwarded-Host", True, [b"Example.COM"], b"internal:8080",
         b"Example.COM"),
        ("last element of the list", True, [b"a.example, b.example"], b"internal", b"b.example"),
        ("last element of the last line", True, [b"a.example", b"b.example, c.example"],
         b"internal", b"c.example"),
        ("empty X-Forwarded-Host falls back", True, [b""], b"example.com", b"example.com"),
        ("empty last element falls back", True, [b"a.example, "], b"example.com", b"example.com"),
        ("whitespace is trimmed", True, [b" \tb.example "], b"internal", b"b.example"),
        ("no X-Forwarded-Host", True, [], b"example.com", b"example.com"),
        ("port is kept", False, [], b"Example.com:8443", b"Example.com:8443"),
        ("no Host at all", False, [], None, b""),
        ("non-ASCII bytes are kept", False, [], b"\xc3\x84B.example", b"\xc3\x84B.example"),
    ]
    out = []
    for desc, trusted, lines, host, expected in cases:
        got = effective_host(trusted, lines, host)
        assert got == expected, (desc, got, expected)
        out.append({"description": desc, "peer_trusted": trusted,
                    "x_forwarded_host": lines_json(lines),
                    "host": None if host is None else text_or_hex(host),
                    "expected": text_or_hex(expected),
                    "expected_lowercase_hex": hx(lower_ascii(expected))})
    return out


def section_effective_scheme():
    cases = [
        (True, [b"https"], "https"),
        (True, [b"HTTPS"], "https"),
        (True, [b" https "], "https"),
        (True, [b"http"], "http"),
        (True, [b"http, https"], "https"),
        (True, [b"https, http"], "http"),
        (True, [b"https", b"http"], "http"),
        (True, [b"wss"], "http"),
        (True, [], "http"),
        (False, [b"https"], "http"),
    ]
    out = []
    for trusted, lines, expected in cases:
        assert effective_scheme(trusted, lines) == expected, (trusted, lines)
        out.append({"peer_trusted": trusted, "x_forwarded_proto": lines_json(lines),
                    "expected": expected})
    return out


def section_suspicious_paths():
    cases = [
        (b"/", False),
        (b"/webhooks/github", False),
        (b"/a/b/c.html", False),
        (b"/files/archive.tar.gz", False),
        (b"/.well-known/acme-challenge/x", False),
        (b"/...", False),
        (b"/a..b/", False),
        (b"/%2e%2e%2e/", False),
        (b"/a%20b", False),
        (b"/a/./b", True),
        (b"/a/../b", True),
        (b"/a/..", True),
        (b"/..", True),
        (b"/webhooks/../admin", True),
        (b"/webhooks/%2e%2e/admin", True),
        (b"/webhooks/%2E%2e/admin", True),
        (b"/webhooks/.%2e/admin", True),
        (b"/webhooks/%2e/admin", True),
        (b"/webhooks/..;/admin", True),
        (b"/webhooks/..;jsessionid=1/admin", True),
        (b"/webhooks/..%2fadmin", True),
        (b"/webhooks/..%2Fadmin", True),
        (b"/webhooks/x%2Fy", True),
        (b"/webhooks\\..\\admin", True),
        (b"/webhooks/%5c../admin", True),
        (b"/webhooks/a%00b", True),
        # Escapes that an upstream decoding twice (%25), one decoding before it drops
        # path parameters (%3b), IIS (%u) or a lenient UTF-8 decoder (overlong %c0 /
        # %c1 forms) may turn into dot-segments.
        (b"/webhooks/%252e%252e/admin", True),
        (b"/webhooks/100%25", True),
        (b"/webhooks/..%3b/admin", True),
        (b"/webhooks/x%3By", True),
        (b"/webhooks/%u002e%u002e/admin", True),
        (b"/webhooks/%U002F", True),
        (b"/webhooks/%c0%ae%c0%ae/admin", True),
        (b"/webhooks/%C0%AE", True),
        (b"/webhooks/%c1%9c", True),
        (b"/webhooks/%C1", True),
        # A '%' that does not start an escape, which an upstream decoding twice may
        # complete: %%32e and %2%65 are %2e after one pass, then '.'.
        (b"/webhooks/%%32e%%32e/admin", True),
        (b"/webhooks/%2%65%2%65/admin", True),
        (b"/webhooks/%%", True),
        (b"/webhooks/100%", True),
        (b"/webhooks/%3", True),
        (b"/webhooks/%2", True),
        (b"/webhooks/%c", True),
        (b"/webhooks/%5u", True),
        (b"/webhooks/%zz", True),
        (b"/webhooks/%4G", True),
        # Any escape of a byte above 0x7F: longer overlong forms, fullwidth dots
        # (U+FF0E, '.' after Unicode normalization), and any other non-ASCII byte.
        (b"/webhooks/%e0%80%ae%e0%80%ae/admin", True),
        (b"/webhooks/%f0%80%80%ae/admin", True),
        (b"/webhooks/%ef%bc%8e%ef%bc%8e/admin", True),
        (b"/webhooks/%c2%a0", True),
        (b"/webhooks/%C3%A9", True),
        (b"/webhooks/%80", True),
        (b"/webhooks/%Ff", True),
        # Any raw byte above 0x7F.
        (b"/webhooks/\xef\xbc\x8e\xef\xbc\x8e/admin", True),
        (b"/webhooks/caf\xc3\xa9", True),
        (b"/webhooks/\x80", True),
        # Lookalikes that are not suspicious.
        (b"/webhooks/%3a", False),
        (b"/webhooks/%7f", False),
        (b"/webhooks/%7E%41", False),
        (b"/webhooks/u002e", False),
        (b"/webhooks/..%20/admin", False),
        (b"/webhooks/x./y", False),
    ]
    out = []
    for path, expected in cases:
        assert is_suspicious_path(path) == expected, path
        out.append({"path": text_or_hex(path), "expected": expected})
    return out


def section_normalized_paths():
    cases = [
        # Already in normal form.
        (b"/", b"/"),
        (b"/api/v1/items", b"/api/v1/items"),
        (b"/.well-known/acme-challenge/x", b"/.well-known/acme-challenge/x"),
        # Step 1: escapes of unreserved bytes, '/', '\' and ';', in either hex case.
        (b"/%61pi/x", b"/api/x"),
        (b"/%73earch", b"/search"),
        (b"/%41%5a%7e%2D%2e%5F%30", b"/az~-._0"),
        (b"/api%2Fx", b"/api/x"),
        (b"/api%2fx", b"/api/x"),
        (b"/api%5Cx", b"/api/x"),
        (b"/api%3Bv=1/x", b"/api/x"),
        # Every other escape and every lone '%' stays (its hex digits lowercased).
        (b"/a%20b%3A%3f%23", b"/a%20b%3a%3f%23"),
        (b"/caf%C3%A9", b"/caf%c3%a9"),
        (b"/%00/%2541", b"/%00/%2541"),
        (b"/%u0061pi/%c0%ae", b"/%u0061pi/%c0%ae"),
        (b"/%/%4/%zz/%4g", b"/%/%4/%zz/%4g"),
        # One pass, and an escape of a hex digit that would complete an escape with
        # the output so far stays encoded: %25 and lone '%' never form escapes.
        (b"/%%34%31pi", b"/%%341pi"),
        (b"/%4%31pi/x", b"/%4%31pi/x"),
        (b"/%%32e%%32e/x", b"/%%32e%%32e/x"),
        (b"/%2%30", b"/%2%30"),
        (b"/%25%34%31", b"/%2541"),
        # Step 2: backslashes.
        (b"/api\\x", b"/api/x"),
        (b"\\api\\\\x", b"/api/x"),
        # Step 3: path parameters.
        (b"/api;jsessionid=1/x;y=2", b"/api/x"),
        (b"/;x/api", b"/api"),
        (b"/api/x;", b"/api/x"),
        (b"/..;x/api", b"/api"),
        # Step 4: runs of '/', and a leading '/'.
        (b"//api///x//", b"/api/x/"),
        (b"", b"/"),
        (b"api/x", b"/api/x"),
        (b"*", b"/*"),
        # Step 5: dot-segments (RFC 3986 section 5.2.4).
        (b"/a/b/c/./../../g", b"/a/g"),
        (b"/x/../api/y", b"/api/y"),
        (b"/a/./b", b"/a/b"),
        (b"/a/.", b"/a/"),
        (b"/a/b/..", b"/a/"),
        (b"/a/..", b"/"),
        (b"/..", b"/"),
        (b"/../../a", b"/a"),
        (b"/a/%2e%2E/b", b"/b"),
        (b"/a/.%2e/b", b"/b"),
        (b"/a/..b/.../c.", b"/a/..b/.../c."),
        # Step 6: ASCII letters only.
        (b"/API/X", b"/api/x"),
        (b"/\xc3\x89T\xc3\xa9", b"/\xc3\x89t\xc3\xa9"),
        # Steps combined.
        (b"/WEBHOOKS/%2E%2E/Admin", b"/admin"),
        (b"/api;v=1/../search", b"/search"),
        (b"/static/%2e%2e%5capi%2Fx", b"/api/x"),
        (b"/a/b%2F..%2F..%2Fc", b"/c"),
    ]
    out = []
    for path, expected in cases:
        got = normalize_path(path)
        assert got == expected, (path, got, expected)
        # N is idempotent, and its result is absolute and free of '//' and
        # dot-segments.
        assert normalize_path(got) == got, path
        assert got.startswith(b"/") and b"//" not in got, path
        assert not set(got.split(b"/")) & {b".", b".."}, path
        out.append({"path": text_or_hex(path), "expected": text_or_hex(expected)})
    return out


def is_normal_shape(path):
    return (path.startswith(b"/") and b"//" not in path
            and not set(path.split(b"/")) & {b".", b".."}
            and b"\\" not in path and b";" not in path and lower_ascii(path) == path)


def section_path_variants():
    """N1, N-infinity and Nw of each path (PROTOCOL.md section 7.6)."""
    same = None  # the expected form equals N1
    cases = [
        # Already normal: every form is the path itself.
        (b"/", b"/", same, same),
        (b"/api/v1/items", b"/api/v1/items", same, same),
        (b"/a..b/.c/x.y", b"/a..b/.c/x.y", same, same),
        # The spellings of the security review.
        (b"/webhooks/%%32e%%32e/admin", b"/webhooks/%%32e%%32e/admin", b"/admin", same),
        (b"/webhooks/%2%65%2%65/admin", b"/webhooks/%2%65%2%65/admin", b"/admin", same),
        (b"/webhooks/%e0%80%ae%e0%80%ae/admin", b"/webhooks/%e0%80%ae%e0%80%ae/admin",
         b"/admin", same),
        (b"/webhooks/%ef%bc%8e%ef%bc%8e/admin", b"/webhooks/%ef%bc%8e%ef%bc%8e/admin",
         b"/webhooks/\xef\xbc\x8e\xef\xbc\x8e/admin", same),
        (b"/%2561pi/x", b"/%2561pi/x", b"/api/x", same),
        (b"/%4%31pi/x", b"/%4%31pi/x", b"/api/x", same),
        (b"/%u0061pi/x", b"/%u0061pi/x", b"/api/x", same),
        (b"/%c1%a1pi/x", b"/%c1%a1pi/x", b"/api/x", same),
        (b"/api./x", b"/api./x", same, b"/api/x"),
        (b"/api%20/x", b"/api%20/x", b"/api /x", b"/api/x"),
        # N-infinity: every %XX, %25 included, in rounds until nothing changes ...
        (b"/a%20b%3A%3f%23", b"/a%20b%3a%3f%23", b"/a b:?#", same),
        (b"/a%2Fb%5cc%3Bd/e", b"/a/b/c/e", same, same),
        (b"/a%253Ab/x", b"/a%253ab/x", b"/a:b/x", same),
        (b"/%%34%31pi", b"/%%341pi", b"/api", same),
        (b"/x/%252e%252e/api", b"/x/%252e%252e/api", b"/api", same),
        # ... at most four of them.
        (b"/%25252561", b"/%25252561", b"/a", same),
        (b"/%2525252561", b"/%2525252561", b"/%61", same),
        # IIS escapes, as UTF-8; a surrogate on its own.
        (b"/%U0041PI/%u002E%u002e/x", b"/%u0041pi/%u002e%u002e/x", b"/x", same),
        (b"/%u00e9/%uFF0E/%ud800", b"/%u00e9/%uff0e/%ud800",
         b"/\xc3\xa9/\xef\xbc\x8e/\xed\xa0\x80", same),
        (b"/%u0025%u0034%u0031", b"/%u0025%u0034%u0031", b"/a", same),
        (b"/%u006/%u/%u00g1", b"/%u006/%u/%u00g1", same, same),
        # Overlong UTF-8 forms of ASCII bytes, of every length, escaped or raw.
        (b"/%C0%AE%c0%ae/x", b"/%c0%ae%c0%ae/x", b"/x", same),
        (b"/%e0%81%a1pi", b"/%e0%81%a1pi", b"/api", same),
        (b"/%f0%80%81%a1pi", b"/%f0%80%81%a1pi", b"/api", same),
        (b"/%f8%80%80%81%a1pi", b"/%f8%80%80%81%a1pi", b"/api", same),
        (b"/%fc%80%80%80%81%a1pi", b"/%fc%80%80%80%81%a1pi", b"/api", same),
        (b"/\xc1\xa1pi/\xe0\x80\xaf", b"/\xc1\xa1pi/\xe0\x80\xaf", b"/api/", same),
        (b"/%c0%a561pi", b"/%c0%a561pi", b"/api", same),
        (b"/%c2%a1%e0%82%80%f0%81%81%a1", b"/%c2%a1%e0%82%80%f0%81%81%a1",
         b"/\xc2\xa1\xe0\x82\x80\xf0\x81\x81\xa1", same),
        # Nw: trailing dots, spaces and %20 go from every segment, after the
        # dot-segments are resolved.
        (b"/API.%20./x", b"/api.%20./x", b"/api. ./x", b"/api/x"),
        (b"/api%2e/x", b"/api./x", same, b"/api/x"),
        (b"/a/.../b", b"/a/.../b", same, b"/a/b"),
        (b"/a/...", b"/a/...", same, b"/a/"),
        (b"/...", b"/...", same, b"/"),
        (b"/x/..%20/api", b"/x/..%20/api", b"/x/.. /api", b"/x/api"),
        (b"/a%%20", b"/a%%20", b"/a% ", b"/a%"),
        (b"/a.b/.c/%20d", b"/a.b/.c/%20d", b"/a.b/.c/ d", b"/a.b/.c/d"),
        # Nw also drops leading spaces and NTFS stream suffixes ('%3a' is ':' and
        # '%24' is '$'), but no other colon.
        (b"/%20admin/x", b"/%20admin/x", b"/ admin/x", b"/admin/x"),
        (b"/admin::$INDEX_ALLOCATION/x", b"/admin::$index_allocation/x", same, b"/admin/x"),
        (b"/admin:$i30:$INDEX_ALLOCATION/x", b"/admin:$i30:$index_allocation/x", same,
         b"/admin/x"),
        (b"/admin%3A%3A%24DATA/x", b"/admin%3a%3a%24data/x", b"/admin::$data/x", b"/admin/x"),
        (b"/admin.%20::$DATA/x", b"/admin.%20::$data/x", b"/admin. ::$data/x", b"/admin/x"),
        (b"/a:b/a::b/a:$b/x", b"/a:b/a::b/a:$b/x", same, same),
    ]
    out = []
    for path, n1, ninf, nw in cases:
        ninf = n1 if ninf is same else ninf
        nw = n1 if nw is same else nw
        got = (normalize_path(path), normalize_decoded(path), normalize_windows(path))
        assert got == (n1, ninf, nw), (path, got)
        for form in got:
            assert is_normal_shape(form), (path, form)
        # Nw is idempotent; so is N-infinity unless its rounds ran out.
        assert normalize_windows(nw) == nw, path
        assert normalize_decoded(ninf) == ninf or path == b"/%2525252561", path
        out.append({"path": text_or_hex(path), "n1": text_or_hex(n1), "ninf": text_or_hex(ninf),
                    "nw": text_or_hex(nw)})
    return out


class Target(object):
    """A request target with a query, in a route table of section_route_matches."""

    def __init__(self, value):
        self.value = value


def section_route_matches():
    """Several route tables: `pass`, `ratelimit` and `challenge` routes in
    different orders, each with the paths it is checked against."""

    def hit(index, action):
        return {"index": index, "action": action}

    tables = [
        (
            [("/api/", "ratelimit"), ("/webhooks/", "pass"), ("/search", "challenge"),
             ("/static", "pass")],
            [
                (b"/api/v1/items", hit(0, "ratelimit")),
                # The bare directory of '/api/'.
                (b"/api", hit(0, "ratelimit")),
                (b"/API/v1", hit(0, "ratelimit")),
                (b"/webhooks/github", hit(1, "pass")),
                (b"/webhooks//github", hit(1, "pass")),
                (b"/webhooks/../admin", "default"),
                (b"/webhooks/%2e%2e/admin", "default"),
                (b"/search", hit(2, "challenge")),
                (b"/searchable", hit(2, "challenge")),
                (b"/static/app.js", hit(3, "pass")),
                # A pass prefix is matched up to a segment boundary only.
                (b"/staticfiles/x", "default"),
                (b"/%61pi/v1", hit(0, "ratelimit")),
                (b"/", "default"),
                (b"//api/v1", hit(0, "ratelimit")),
                # Other spellings of /api/ and /search reach those routes ...
                (b"/%61pi/x", hit(0, "ratelimit")),
                (b"//api/x", hit(0, "ratelimit")),
                (b"/API/x", hit(0, "ratelimit")),
                (b"/x/../api/y", hit(0, "ratelimit")),
                (b"/api;v=1/x", hit(0, "ratelimit")),
                (b"/api%2Fx", hit(0, "ratelimit")),
                (b"/api\\x", hit(0, "ratelimit")),
                (b"/webhooks/../api/x", hit(0, "ratelimit")),
                (b"/%73earch", hit(2, "challenge")),
                (b"/SEARCH", hit(2, "challenge")),
                (b"/Sea%52ch", hit(2, "challenge")),
                (b"/static/../search", hit(2, "challenge")),
                # A '%' that one decode leaves alone forms no dot-segment in N1 ...
                (b"/api/%%32e%%32e/admin", hit(0, "ratelimit")),
                # ... and the spellings that only a second decode, an IIS or lenient
                # UTF-8 decoder (N-infinity) or Windows (Nw) resolve match too.
                (b"/%4%31pi/x", hit(0, "ratelimit")),
                (b"/%2561pi/x", hit(0, "ratelimit")),
                (b"/%u0061pi/x", hit(0, "ratelimit")),
                (b"/%c1%a1pi/x", hit(0, "ratelimit")),
                (b"/api./x", hit(0, "ratelimit")),
                (b"/api%20/x", hit(0, "ratelimit")),
                (b"/webhooks/%%32e%%32e/api/x", hit(0, "ratelimit")),
                (b"/static/%c0%ae%c0%ae/search", hit(2, "challenge")),
                # Another spelling never reaches a pass route.
                (b"/WEBHOOKS/github", "default"),
                (b"/Static/app.js", "default"),
                (b"/webhooks/%252e%252e/admin", "default"),
                (b"/webhooks/..%3b/admin", "default"),
                (b"/webhooks/%u002e%u002e/admin", "default"),
                (b"/webhooks/%c0%ae%c0%ae/admin", "default"),
                (b"/webhooks/%%32e%%32e/admin", "default"),
                (b"/webhooks/%2%65%2%65/admin", "default"),
                (b"/webhooks/%e0%80%ae%e0%80%ae/admin", "default"),
                (b"/webhooks/%ef%bc%8e%ef%bc%8e/admin", "default"),
                (b"/webhooks/\xef\xbc\x8e\xef\xbc\x8e/admin", "default"),
            ],
        ),
        (
            [("/api/public/", "pass"), ("/search", "challenge"), ("/api/", "ratelimit"),
             ("/assets/", "pass")],
            [
                (b"/api/public/status", hit(0, "pass")),
                (b"/api/public//status", hit(0, "pass")),
                (b"/API/public/status", hit(2, "ratelimit")),
                (b"/api/%70ublic/status", hit(2, "ratelimit")),
                (b"/api/public/../private", hit(2, "ratelimit")),
                (b"/api/public/%2e%2e/private", hit(2, "ratelimit")),
                (b"/api/publicity", hit(2, "ratelimit")),
                (b"/api/x", hit(2, "ratelimit")),
                (b"//api/x", hit(2, "ratelimit")),
                (b"/%61pi/x", hit(2, "ratelimit")),
                (b"/%73earch", hit(1, "challenge")),
                (b"/api/../search", hit(1, "challenge")),
                (b"/assets/app.js", hit(3, "pass")),
                (b"/assets/../api/x", hit(2, "ratelimit")),
                (b"/assets/%2e%2e/search", hit(1, "challenge")),
                (b"/assets/%2e%2e/admin", "default"),
                (b"/ASSETS/app.js", "default"),
                (b"/api/public/%%32e%%32e/private", hit(2, "ratelimit")),
                (b"/assets/%u002e%u002e/%73earch", hit(1, "challenge")),
            ],
        ),
        (
            [("/webhooks/", "pass"), ("/Login", "ratelimit"), ("/", "challenge")],
            [
                (b"/webhooks/github", hit(0, "pass")),
                (b"/webhooks/../admin", hit(2, "challenge")),
                (b"/webhooks/%2e%2e/admin", hit(2, "challenge")),
                (b"/WEBHOOKS/github", hit(2, "challenge")),
                (b"/webhooks", hit(2, "challenge")),
                (b"/login", hit(1, "ratelimit")),
                (b"/Login", hit(1, "ratelimit")),
                (b"/LOGIN/x", hit(1, "ratelimit")),
                (b"/%4cogin", hit(1, "ratelimit")),
                (b"/x/../login", hit(1, "ratelimit")),
                (b"/login/../webhooks/github", hit(2, "challenge")),
                (b"/", hit(2, "challenge")),
                (b"", hit(2, "challenge")),
                (b"/webhooks/%e0%80%ae%e0%80%ae/login", hit(1, "ratelimit")),
                (b"/webhooks/%%32e%%32e/admin", hit(2, "challenge")),
            ],
        ),
        (
            # A catch-all pass route: what reaches no protecting route is forwarded
            # unless it is suspicious.
            [("/api/", "ratelimit"), ("/search", "challenge"), ("/", "pass")],
            [
                (b"/api/x", hit(0, "ratelimit")),
                (b"/API/x", hit(0, "ratelimit")),
                (b"/%2561pi/x", hit(0, "ratelimit")),
                (b"/%4%31pi/x", hit(0, "ratelimit")),
                (b"/%u0061pi/x", hit(0, "ratelimit")),
                (b"/%c1%a1pi/x", hit(0, "ratelimit")),
                (b"/api./x", hit(0, "ratelimit")),
                (b"/api%20/x", hit(0, "ratelimit")),
                (b"/x/%252e%252e/api/y", hit(0, "ratelimit")),
                (b"/x/%%32e%%32e/search", hit(1, "challenge")),
                (b"/%73earch.", hit(1, "challenge")),
                (b"/x", hit(2, "pass")),
                (b"/x.", hit(2, "pass")),
                (b"/webhooks/github", hit(2, "pass")),
                (b"/webhooks/../admin", "default"),
                (b"/webhooks/%2e%2e/admin", "default"),
                (b"/webhooks/%%32e%%32e/admin", "default"),
                (b"/webhooks/%2%65%2%65/admin", "default"),
                (b"/webhooks/%e0%80%ae%e0%80%ae/admin", "default"),
                (b"/webhooks/%ef%bc%8e%ef%bc%8e/admin", "default"),
                (b"/webhooks/\xef\xbc\x8e\xef\xbc\x8e/admin", "default"),
                (b"/caf%C3%A9", "default"),
            ],
        ),
        (
            # Prefixes with escapes that N1 keeps also match, through
            # N-infinity(prefix), the spellings that decode to the same bytes.
            [("/%C3%BCr%C3%BCn/", "ratelimit"), ("/a%3Ab/", "challenge"), ("/", "pass")],
            [
                (b"/%c3%bcr%c3%bcn/x", hit(0, "ratelimit")),
                (b"/\xc3\xbcr\xc3\xbcn/x", hit(0, "ratelimit")),
                (b"/%25C3%25BCr%25C3%25BCn/x", hit(0, "ratelimit")),
                (b"/%u00fcr%u00FCn/x", hit(0, "ratelimit")),
                (b"/%C3%9Cr%C3%BCn/x", "default"),
                (b"/a:b/x", hit(1, "challenge")),
                (b"/A%3ab/x", hit(1, "challenge")),
                (b"/a%253Ab/x", hit(1, "challenge")),
                (b"/a/b", hit(2, "pass")),
            ],
        ),
        (
            # A pass prefix is a path-segment prefix: without a trailing slash it
            # matches the path itself and what is below it, never a longer name.
            # Prefixes of ratelimit and challenge routes are string prefixes.
            [("/oauth/callback", "pass"), ("/webhooks/", "pass"), ("/api", "ratelimit"),
             ("/search", "challenge")],
            [
                (b"/oauth/callback", hit(0, "pass")),
                (Target(b"/oauth/callback?code=1&state=xyz"), hit(0, "pass")),
                (b"/oauth/callback/", hit(0, "pass")),
                (b"/oauth/callback/x", hit(0, "pass")),
                (b"/oauth/callback-x", "default"),
                (b"/oauth/callbackx", "default"),
                (b"/oauth/callback;jsessionid=1", "default"),
                (b"/oauth/callback.", "default"),
                (b"/oauth/callback%2Fx", "default"),
                (b"/oauth/callback/../x", "default"),
                (b"/OAuth/callback", "default"),
                (b"/webhooks/github", hit(1, "pass")),
                (b"/webhooks/github-x", hit(1, "pass")),
                (b"/webhooks", "default"),
                (b"/api", hit(2, "ratelimit")),
                (b"/apix", hit(2, "ratelimit")),
                (b"/api-v2/x", hit(2, "ratelimit")),
                (b"/searchable", hit(3, "challenge")),
                (Target(b"/search?q=oauth"), hit(3, "challenge")),
            ],
        ),
        (
            # Front controllers (strip prefixes, default '/index.php'), bare
            # directories and the Windows extras, for protecting routes only.
            [("/admin/", "challenge"), ("/api", "ratelimit"), ("/", "pass")],
            [
                (b"/admin/x", hit(0, "challenge")),
                (b"/admin", hit(0, "challenge")),
                (b"/ADMIN", hit(0, "challenge")),
                (b"/admin.", hit(0, "challenge")),
                (b"/adminx", hit(2, "pass")),
                (b"/index.php/admin/x", hit(0, "challenge")),
                (b"/index.php/admin", hit(0, "challenge")),
                (b"/INDEX.PHP/Admin/x", hit(0, "challenge")),
                (b"/index.php/%61dmin/x", hit(0, "challenge")),
                (b"/index.php./admin/x", hit(0, "challenge")),
                (b"/index.php/api/v1", hit(1, "ratelimit")),
                (b"/index.php", hit(2, "pass")),
                (b"/index.phpx/admin/x", hit(2, "pass")),
                (b"/app/index.php/admin/x", hit(2, "pass")),
                (b"/index.php/index.php/admin/x", hit(2, "pass")),
                (b"/%20admin/x", hit(0, "challenge")),
                (b"/admin::$INDEX_ALLOCATION/x", hit(0, "challenge")),
                (b"/admin:$i30:$INDEX_ALLOCATION/x", hit(0, "challenge")),
                (b"/admin%3A%3A%24DATA/x", hit(0, "challenge")),
                (b"/admin::$DATA", hit(0, "challenge")),
                (b"/index.php/%20admin./x", hit(0, "challenge")),
                (b"/a:b/x", hit(2, "pass")),
                # 8.3 short names are out of scope.
                (b"/ADMINI~1/x", hit(2, "pass")),
            ],
        ),
        (
            # Another list of strip prefixes.
            [("/admin/", "challenge"), ("/", "pass")],
            [
                (b"/app.php/admin/x", hit(0, "challenge")),
                (b"/cgi-bin/run/admin", hit(0, "challenge")),
                (b"/index.php/admin/x", hit(1, "pass")),
            ],
            ["/app.php", "/cgi-bin/run"],
        ),
        (
            # No strip prefixes.
            [("/admin/", "challenge"), ("/", "pass")],
            [
                (b"/index.php/admin/x", hit(1, "pass")),
                (b"/admin", hit(0, "challenge")),
            ],
            [],
        ),
        (
            # The first route that matches under any normal form wins.
            [("/v1.", "challenge"), ("/v1/", "ratelimit")],
            [
                (b"/v1./x", hit(0, "challenge")),
                (b"/v1%2e/x", hit(0, "challenge")),
                (b"/v1.0/x", hit(0, "challenge")),
                (b"/v1/x", hit(1, "ratelimit")),
                (b"/V1/x", hit(1, "ratelimit")),
                (b"/v1%20/x", hit(1, "ratelimit")),
                (b"/v2/x", "default"),
            ],
        ),
    ]
    out = []
    for table in tables:
        routes, cases = table[0], table[1]
        strip = table[2] if len(table) > 2 else None
        out_cases = []
        for path, expected in cases:
            entry = {}
            if isinstance(path, Target):
                # Only the path component of the request target is matched.
                target = path.value
                path = target.split(b"?", 1)[0]
                entry["target"] = text_or_hex(target)
            got = match_route(path, routes, strip)
            assert got == expected, (path, got, expected)
            out_cases.append({"path": text_or_hex(path), **entry, "expected": expected})
        out_table = {"routes": [{"prefix": p, "action": a} for p, a in routes]}
        if strip is not None:
            out_table["strip_prefixes"] = strip
        out_table["cases"] = out_cases
        out.append(out_table)
    return out


def section_navigation():
    """`expected` is is_navigation(); `wants_html` is the method-independent part
    that selects HTML bodies for 429 responses."""
    html = b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    cases = [
        (b"GET", b"navigate", [html], True, True),
        (b"GET", b"navigate", [], True, True),
        (b"HEAD", b"navigate", [], True, True),
        (b"GET", b" Navigate ", [], True, True),
        (b"GET", b"cors", [html], False, False),
        (b"GET", b"no-cors", [html], False, False),
        (b"GET", b"same-origin", [b"text/html"], False, False),
        (b"GET", b"nested-navigate", [html], False, False),
        (b"GET", None, [html], True, True),
        (b"GET", None, [b"TEXT/HTML"], True, True),
        (b"GET", None, [b"application/json", b"text/html;q=0.1"], True, True),
        (b"GET", None, [b"*/*"], False, False),
        (b"GET", None, [b"application/json"], False, False),
        (b"GET", None, [], False, False),
        (b"POST", b"navigate", [html], False, True),
        (b"POST", None, [html], False, True),
        (b"get", b"navigate", [html], False, True),
        (b"OPTIONS", None, [html], False, True),
        (b"POST", b"cors", [b"application/json"], False, False),
        (b"PUT", None, [b"application/json"], False, False),
    ]
    out = []
    for method, sfm, accept, expected, html_expected in cases:
        assert is_navigation(method, sfm, accept) == expected, (method, sfm, accept)
        assert wants_html(sfm, accept) == html_expected, (method, sfm, accept)
        out.append({"method": method.decode("ascii"),
                    "sec_fetch_mode": None if sfm is None else sfm.decode("ascii"),
                    "accept": [a.decode("ascii") for a in accept], "expected": expected,
                    "wants_html": html_expected})
    return out


def section_admin_host():
    cases = [
        (b"127.0.0.1", True),
        (b"127.0.0.1:9090", True),
        (b"localhost", True),
        (b"LocalHost:9090", True),
        (b"[::1]", True),
        (b"[::1]:9090", True),
        (None, False),
        (b"", False),
        (b"127.0.0.2", False),
        (b"0.0.0.0:9090", False),
        (b"::1", False),
        (b"[::1", False),
        (b"[::ffff:127.0.0.1]", False),
        (b"localhost.", False),
        (b"localhost.attacker.example", False),
        (b"attacker.example:9090", False),
        (b"127.0.0.1:", False),
        (b"127.0.0.1:123456", False),
        (b"localhost:90a", False),
        (b" localhost", False),
        (b"localhost ", False),
    ]
    out = []
    for host, expected in cases:
        assert is_loopback_host(host) == expected, host
        out.append({"host": None if host is None else host.decode("ascii"),
                    "expected": expected})
    return out


def section_lang():
    cases = [
        (None, "en"),
        (b"", "en"),
        (b"tr", "tr"),
        (b"tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7", "tr"),
        (b"TR-tr", "tr"),
        (b" tr ;q=1", "tr"),
        (b"en-US,en;q=0.9,tr;q=0.8", "en"),
        (b"de-DE,tr;q=0.9", "en"),
        (b"trk", "en"),
        (b"*", "en"),
    ]
    out = []
    for value, expected in cases:
        assert negotiate_lang(value) == expected, value
        out.append({"accept_language": None if value is None else value.decode("ascii"),
                    "expected": expected})
    return out


def section_answer_header():
    """X-Powgate-Answer, for a configuration whose levels have LEVEL_BITS."""
    challenge = {"challenge": 16}

    def limited(reason, seconds):
        return {"reason": reason, "retry_after": seconds}

    cases = [
        (b"challenge=16", challenge),
        (b"challenge=20", {"challenge": 20}),
        (b"challenge_required=30", limited("challenge_required", 30)),
        (b"challenge_required=1", limited("challenge_required", 1)),
        (b"rate_limited=1", limited("rate_limited", 1)),
        (b"rate_limited=59", limited("rate_limited", 59)),
        (b"rate_limited=3600", limited("rate_limited", 3600)),
        # Bits that no level has.
        (b"challenge=0", None),
        (b"challenge=8", None),
        (b"challenge=15", None),
        (b"challenge=17", None),
        (b"challenge=19", None),
        (b"challenge=21", None),
        (b"challenge=22", None),
        (b"challenge=255", None),
        # 16 + 256: not a number of 8 bits.
        (b"challenge=272", None),
        (b"challenge=18446744073709551632", None),
        # No time to wait, and longer ones than any limiter says.
        (b"rate_limited=0", None),
        (b"challenge_required=0", None),
        (b"rate_limited=3601", None),
        (b"rate_limited=18446744073709551617", None),
        # Not canonical decimal.
        (b"challenge=016", None),
        (b"challenge=+16", None),
        (b"challenge=-16", None),
        (b"challenge=16.0", None),
        (b"challenge=1_6", None),
        (b"challenge=0x10", None),
        (b"challenge=1e1", None),
        (b"rate_limited=01", None),
        (b"challenge=\xd9\xa1\xd9\xa6", None),  # Arabic-Indic digits
        # Something is missing.
        (b"", None),
        (b"=", None),
        (b"=16", None),
        (b"challenge", None),
        (b"challenge=", None),
        (b"rate_limited", None),
        (b"rate_limited=", None),
        (b"16", None),
        # Another name.
        (b"Challenge=16", None),
        (b"CHALLENGE=16", None),
        (b"challenge_=16", None),
        (b"challenge_require=30", None),
        (b"challenge_requiredd=30", None),
        (b"rate-limited=1", None),
        (b"ratelimited=1", None),
        (b"rate_limited_=1", None),
        (b"allowed=1", None),
        (b"bad_request=1", None),
        (b"pass=1", None),
        # Something more.
        (b" challenge=16", None),
        (b"challenge=16 ", None),
        (b"challenge =16", None),
        (b"challenge= 16", None),
        (b"challenge=\t16", None),
        (b"challenge=16;", None),
        (b"challenge=16,", None),
        (b"challenge=16, challenge=16", None),
        (b"challenge=16,challenge=20", None),
        (b"challenge=16;lang=tr", None),
        (b"challenge==16", None),
        (b"challenge=16=16", None),
        (b"challenge=16\x00", None),
        (b"challenge=16\xff", None),
        (b"\"challenge=16\"", None),
        (b"rate_limited=1 rate_limited=1", None),
    ]
    out = []
    for value, expected in cases:
        assert parse_answer_header(value, LEVEL_BITS) == expected, value
        out.append({"value": text_or_hex(value), "expected": expected})
    return out


def section_decisions():
    routes = [
        ("default", "default"),
        ("challenge route", {"index": 0, "action": "challenge"}),
        ("ratelimit route", {"index": 1, "action": "ratelimit"}),
        ("pass route", {"index": 2, "action": "pass"}),
    ]
    requirements = [{"level": 0, "bits": 0}, {"level": 1, "bits": 16}]
    token_id_hex = "00000000075bcd15"
    tokens = [
        {"status": "missing"},
        {"status": "invalid"},
        {"status": "expired"},
        {"status": "valid", "exp": TS + COOKIE_TTL, "bits": 12, "id_hex": token_id_hex},
        {"status": "valid", "exp": TS + COOKIE_TTL, "bits": 16, "id_hex": token_id_hex},
        {"status": "valid", "exp": TS + COOKIE_TTL, "bits": 20, "id_hex": token_id_hex},
    ]
    out = []
    for allowlisted in (False, True):
        for _, route in routes:
            for req in requirements:
                for tok in tokens:
                    for nav in (False, True):
                        d = decide(allowlisted, route, req, tok, nav)
                        out.append({"allowlisted": allowlisted, "route": route,
                                    "requirement": req, "token": tok, "navigation": nav,
                                    "expected": d})
    # Hand-checked rows of the decision table.
    def find(allowlisted, route_index, level, tok_bits, nav):
        for c in out:
            r = c["route"]
            if (c["allowlisted"] == allowlisted
                    and (r == "default" if route_index is None else
                         (r != "default" and r["index"] == route_index))
                    and c["requirement"]["level"] == level
                    and c["token"].get("bits") == tok_bits
                    and c["token"]["status"] == ("valid" if tok_bits is not None else "missing")
                    and c["navigation"] == nav):
                return c["expected"]
        raise AssertionError("row not found")

    assert find(True, None, 1, None, True) == {"decision": "pass"}
    assert find(True, 0, 1, None, False) == {"decision": "pass"}
    assert find(True, 1, 1, None, True) == {"decision": "rate_limit_ip", "route": 1}
    assert find(False, 2, 1, None, True) == {"decision": "pass"}
    assert find(False, 1, 1, None, True) == {"decision": "rate_limit_ip", "route": 1}
    assert find(False, None, 0, None, True) == {"decision": "pass"}
    assert find(False, None, 1, None, True) == {"decision": "challenge", "bits": 16}
    assert find(False, None, 1, None, False) == {"decision": "too_many_requests"}
    assert find(False, 0, 1, 12, True) == {"decision": "challenge", "bits": 16}
    assert find(False, 0, 1, 16, False) == {"decision": "rate_limit_token",
                                            "token_id_hex": token_id_hex}
    return out


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def build():
    ctx, seed, nonces = solved_challenge_data()
    valid_bodies, invalid_bodies = section_verify_bodies(seed, nonces)
    return {
        "_comment": [
            "powgate protocol test vectors, generated by docs/vectors/gen_vectors.py.",
            "Do not edit by hand; run `python3 docs/vectors/gen_vectors.py` instead.",
            "Byte strings are hex (*_hex) or unpadded base64url (*_b64). Values that",
            "may not be ASCII are given as {\"hex\": ...}. u64 values above 2^53 are hex.",
            "Every context name refers to an entry of `contexts`.",
        ],
        "version": 1,
        "parameters": section_parameters(),
        "ip_blocks": section_ip_blocks(),
        "ua_digests": section_ua_digests(),
        "contexts": section_contexts(),
        "challenge_seed": section_challenge_seed(),
        "leading_zero_bits": section_leading_zero_bits(),
        "puzzle_hashes": section_puzzle_hashes(seed, nonces),
        "solved_challenge": section_solved_challenge(ctx, seed, nonces),
        "token": section_token(CTX["main"]),
        "token_verification_cases": section_token_verification(CTX["main"]),
        "verify_cases": section_verify_cases(ctx, seed, nonces),
        "valid_verify_bodies": valid_bodies,
        "invalid_verify_bodies": invalid_bodies,
        "content_type_cases": section_content_types(),
        "cookie_header_cases": section_cookie_cases(CTX["main"]),
        "strip_cookie_cases": section_strip_cookie(),
        "client_ip_cases": section_client_ip(),
        "effective_host_cases": section_effective_host(),
        "effective_scheme_cases": section_effective_scheme(),
        "normalized_path_cases": section_normalized_paths(),
        "path_variant_cases": section_path_variants(),
        "suspicious_path_cases": section_suspicious_paths(),
        "route_match_cases": section_route_matches(),
        "navigation_cases": section_navigation(),
        "admin_host_cases": section_admin_host(),
        "lang_cases": section_lang(),
        "decision_cases": section_decisions(),
        "answer_header_cases": section_answer_header(),
    }


WIDTH = 100


def render(value, indent=0, used=0):
    """JSON with 2-space indentation; containers that fit in WIDTH columns stay on one
    line. `used` is the number of characters already on the line after the indent."""
    compact = json.dumps(value, ensure_ascii=True, separators=(", ", ": "))
    if not isinstance(value, (dict, list)) or not value or indent + used + len(compact) <= WIDTH:
        return compact
    pad = " " * (indent + 2)
    if isinstance(value, list):
        items = [pad + render(v, indent + 2, 0) for v in value]
        return "[\n" + ",\n".join(items) + "\n" + " " * indent + "]"
    items = []
    for k, v in value.items():
        key = json.dumps(k, ensure_ascii=True) + ": "
        items.append(pad + key + render(v, indent + 2, len(key)))
    return "{\n" + ",\n".join(items) + "\n" + " " * indent + "}"


def main(argv):
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.json")
    text = render(build()) + "\n"
    data = text.encode("ascii")
    # The rendering must round-trip.
    json.loads(text)
    if "--check" in argv[1:]:
        try:
            with open(out_path, "rb") as f:
                current = f.read()
        except OSError:
            current = b""
        if current != data:
            sys.stderr.write("vectors.json is stale: run python3 docs/vectors/gen_vectors.py\n")
            return 1
        return 0
    with open(out_path, "wb") as f:
        f.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
