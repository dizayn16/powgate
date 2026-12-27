# Security policy

powgate sits in front of other people's applications, so security reports are
very welcome. Thank you for helping to keep its users safe.

## Supported versions

powgate is pre-1.0. Only the latest 0.x release receives security fixes; please
upgrade before reporting, if you can.

| Version             | Supported |
|---------------------|-----------|
| latest 0.x release  | yes       |
| older releases      | no        |

## Reporting a vulnerability

**Please do not report security problems in public issues, pull requests or
discussions.**

Report them privately through GitHub instead:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**
   (direct link: <https://github.com/dizayn16/powgate/security/advisories/new>).
3. Describe the problem: the affected version or commit, your configuration (with
   secrets removed), steps or a small script to reproduce it, and what an attacker
   gains.

This is the only reporting channel. The report stays private between you and the
maintainers until a fix is published.

What happens next:

- powgate is maintained by volunteers. We aim to acknowledge a report within a week
  and will keep you informed while we investigate.
- Confirmed issues are fixed in a new release. The fix is published together with a
  GitHub security advisory (and a CVE where appropriate), crediting you unless you
  prefer to stay anonymous.
- Please give us a reasonable time to release a fix before you disclose details
  publicly; we will agree on a date with you.

## Scope

In scope, for example:

- getting past the gate without solving a challenge of the required difficulty:
  forged or modified tokens, tokens or solutions accepted in a different context
  (host, IP block, User-Agent), weaknesses in the MACs or their comparison;
- spoofing the client IP while the peer is not in `trusted_proxies`, or making
  `pass` and `ratelimit` routes reach other paths (dot-segments, encoded slashes,
  backslashes);
- a request header that grants access or bypasses a rate limit;
- with `forward_auth`, a request that gets past the gate or past powgate's rate limits,
  although the front proxy is set up as in `docs/FORWARD-AUTH.md`;
- crashes, panics, unbounded memory growth or excessive CPU use caused by request
  data (cookies, verify bodies, headers, paths) or by the file of a list of suspects,
  which somebody else has written;
- request smuggling or header handling mistakes in the proxy, including WebSocket
  upgrades;
- the admin API being reachable or controllable from outside the host, for example
  through DNS rebinding;
- script injection or a Content Security Policy bypass on the challenge or blocked
  pages;
- problems in the release binaries, the Dockerfile or the CI and release workflows.

Out of scope:

- volumetric attacks at the network or transport layer (L3/L4); powgate only
  works at the HTTP layer;
- solving challenges faster with native code or GPUs: proof-of-work is a cost, not a
  wall, and the README describes this limitation, unless the attack also gets
  around the per-token, per-IP-block or verify rate limits;
- the documented limitations in the README, such as IPv6 /64 rotation and shared
  addresses behind CGNAT;
- configurations that make powgate trust addresses it should not, for example
  `0.0.0.0/0` in `trusted_proxies`;
- vulnerabilities in the protected application, in the front proxy or in other
  third-party software (please report those to their maintainers, and tell us if
  powgate makes them worse).

Please test only against installations you own or are allowed to test, and do not
degrade other people's services while doing so.
