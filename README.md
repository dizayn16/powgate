# powgate

**English** | [Türkçe](README.tr.md)

[![CI](https://github.com/dizayn16/powgate/actions/workflows/ci.yml/badge.svg)](https://github.com/dizayn16/powgate/actions/workflows/ci.yml)

powgate is a self-hosted reverse proxy that sits between your TLS front proxy
(Caddy or Nginx) and your web application. In normal traffic it is fully
transparent: requests are forwarded (only the rate limits you set for API routes and
the [resource limits](#resource-limits) apply), no cookie is set and no JavaScript
runs.
When the traffic starts to look like an attack, powgate switches on an "under
attack" mode by itself: browsers have to solve a short SHA-256 proof-of-work before
their requests reach the application. When the traffic calms down, it switches the
gate off again.

<p align="center">
  <img src="docs/images/demo.gif" width="660" alt="A recording of the demo. Above, a website with a chart of the requests that reach its server: one per second. Below, a terminal in which an attack from a hundred networks begins. The chart jumps to 200 requests per second, the browser shows &quot;Just a moment…&quot; for about a second, and then the website is back. The chart falls to one request per second again, while the terminal reports 200 puzzles per second.">
</p>

A hundred networks attack a website behind powgate. In the third second the gate closes:
from then on, the attackers get nothing but puzzles, while the visitor's browser solves
one and goes on. [Try it yourself](#try-it).

- **Transparent until attacked.** At protection level 0, powgate is a plain proxy,
  apart from the rate limits you configure for `ratelimit` routes, its caps on
  connections, requests in flight and tunnels, and your
  [lists of known bots](#challenge-known-bots-at-any-time), if you have any.
- **Automatic.** Protection levels rise as soon as the request rate or the rate of
  upstream `404` responses crosses a threshold, and fall back slowly (hysteresis),
  without anyone on call. You can also force the gate on or off at runtime.
- **Aimed.** A client network that floods all by itself is challenged alone, and
  nobody else notices. Only load that is spread over several networks puts the gate in
  front of everyone.
- **Stateless.** Challenges and cookies are signed with HMAC; there is no database
  and no Redis. Several instances only need the same secret (and synchronised
  clocks).
- **Bounded.** All counters live in memory, in tables of bounded size, and
  connections, requests in flight and WebSocket tunnels are capped.
- **Small and auditable.** One Rust binary whose own code contains no `unsafe`, and
  a written [wire protocol](docs/PROTOCOL.md) with test vectors from an independent
  reference implementation.
- **Private.** One strictly necessary security cookie, no tracking and no
  third-party requests.

> **Status: v0.4, experimental.** powgate is young and has not had an external
> security audit. The configuration, the wire protocol, the `/status` output and the
> metrics may change before 1.0. Try it on a staging site first, and then
> [observe your real traffic](#observe-first-then-protect) before you let it challenge
> anybody.

## Try it

With [Docker](https://docs.docker.com/get-started/get-docker/) and Docker Compose, you can
attack a small website behind powgate on your own computer:

```sh
git clone https://github.com/dizayn16/powgate.git
cd powgate/examples/compose
docker compose up
```

Open <http://localhost:8080>, and start the attacks from a second terminal in the same
directory:

```sh
docker compose run --rm flood   # one client, 300 requests per second
docker compose run --rm swarm   # a hundred networks, two requests per second each
```

powgate stops the flood where it comes from, and you notice nothing. The swarm closes the
gate for everybody: your browser solves a puzzle, and then the page goes on.

The first start downloads about 50 MB. [The demo's README](examples/compose/README.md)
explains what you see, and how to watch the gate in a terminal or in Prometheus.

## Contents

- [Try it](#try-it)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Configuration overview](#configuration-overview)
- [Operations](#operations)
- [Performance](#performance)
- [Threat model and limitations](#threat-model-and-limitations)
- [Privacy](#privacy)
- [Comparison with Anubis](#comparison-with-anubis)
- [Roadmap](#roadmap)
- [Contributing, security and license](#contributing-security-and-license)

## How it works

```text
visitor --HTTPS--> Caddy / Nginx --HTTP--> powgate --HTTP--> application
                   (TLS)                      |
                                              v   the first matching line decides
  path under /.powgate/ ................. answered by powgate (page assets, verify)
  route "pass" .......................... forwarded
  route "ratelimit" ..................... forwarded within the per-IP-block limit,
                                          otherwise 429
  everything else (no route, or a "challenge" route):
    allowlisted client, or level 0 ...... forwarded: powgate is transparent
    valid token with enough bits ........ forwarded within the per-token and
                                          per-IP-block limits, otherwise 429
    no valid token, page navigation ..... 503 challenge page (proof-of-work)
    no valid token, any other request ... 429 challenge_required
```

For a client on one of your [lists of known bots](#challenge-known-bots-at-any-time), the
level is always at least 1.

Whatever the line, a request that is forwarded also needs room under the caps on
connections, requests in flight and tunnels, which apply to allowlisted clients and
`pass` routes too (see [Resource limits](#resource-limits)).

### Protection levels and hysteresis

powgate measures the traffic that the gate can protect (requests that match no
route or a `challenge` route): requests per second and upstream `404` responses per
second, averaged over a sliding window (`adaptive.window`, 10 seconds by default).
Each level has thresholds and a difficulty. The defaults:

| Level | Difficulty                       | Switched on at                            |
|-------|----------------------------------|-------------------------------------------|
| 0     | none: nothing is challenged      | –                                         |
| 1     | 16 bits (about 65 000 hashes)    | 200 requests/s or 30 upstream `404`s/s    |
| 2     | 20 bits (about 1 million hashes) | 800 requests/s                            |

- **One flooding network is gated alone.** powgate also measures every client group (an
  IPv4 client's `/24`, an IPv6 client's `/48`) by itself. A group that reaches a quarter
  of a threshold (`adaptive.source_share`; with the defaults 50 requests/s, or 500 at
  once) gets a level of its own, starting with the very request that crosses the line.
  Only that group is challenged, and what it sends from then on does not count towards
  the level for everyone.
- **Up fast:** when the rest of the traffic reaches a threshold, the level for everyone
  jumps straight to the highest triggered level at the next one-second tick.
- **Down slowly:** a level drops by one after `cooldown` (5 minutes by default)
  of uninterrupted calm. Calm means that every rate is below 70 % (`hysteresis`) of
  the current level's thresholds and that requests refused by the gate stay below
  70 % of its largest threshold, so an attack that the gate is absorbing keeps the
  level up. Each further step down takes another cooldown.
- Solved challenges are not counted, so replaying solutions cannot talk the level
  down. Traffic on `pass` and `ratelimit` routes and that of allowlisted clients is
  never counted, so webhook or API bursts do not put the gate in front of your pages.
- Routes can have their own, more sensitive levels. A request needs the highest of the
  difficulties that apply to it.
- The mode `off` never challenges, `auto` (the default) follows the levels, and
  `always` keeps at least level 1 everywhere. `observe` is a dry run of `auto`: it
  challenges nobody, but counts whom `auto` would have challenged. The mode can be changed
  at runtime.

The full rules are in [docs/CONFIG.md](docs/CONFIG.md#adaptive).

### The challenge

1. A browser without a valid token asks for a page. powgate answers at the same URL
   (no redirect) with `503 Service Unavailable`, `Retry-After: 30` and a small page
   that embeds the challenge.
2. The page's script solves the challenge in up to 4 Web Workers (on the main
   thread if workers are unavailable) and shows its progress.
3. It sends the solution to `POST /.powgate/verify`. powgate recomputes the
   challenge, checks it and answers `204` with a `Set-Cookie` header.
4. The page reloads. The request now carries a valid token and is forwarded.

A challenge of difficulty `bits` consists of 4 independent puzzles of `bits − 2`
bits each: find a nonce such that `SHA-256(seed ‖ j ‖ nonce)` starts with `bits − 2`
zero bits. On average that is `2^bits` hashes in total, the same as one puzzle of
`bits` bits, but the total work varies much less: the chance that it exceeds three
times the average drops from about 5 % to about 0.2 %.

### Stateless, bound tokens

powgate keeps no per-visitor state. The challenge seed is an HMAC over a timestamp,
the difficulty, 16 random bytes and the **client context**: the host, the client's
IP block (its /24 for IPv4 and /64 for IPv6, by default) and a SHA-256 digest of its
User-Agent. To verify a solution, powgate recomputes the seed for the request at
hand, so a solution only counts for the context it was issued to, and only while
it is fresh (5 minutes by default).

The cookie holds a token `v1.<kid>.<exp>.<bits>.<mac>`: an expiry (30 minutes after
the challenge was issued, by default), the difficulty, and an HMAC that also covers
the client context without writing it into the cookie. A token is therefore
useless on another site, from another network or with a different User-Agent, and a
token with fewer bits than the current level leads to a new challenge. The details are
in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Quick start

### Build from source

You need Rust 1.89 or later ([rustup](https://rustup.rs/)).

```sh
git clone https://github.com/dizayn16/powgate.git
cd powgate
cargo build --release --locked
sudo install -m 0755 target/release/powgate /usr/local/bin/powgate
```

Starting with v0.1.0, every [release](https://github.com/dizayn16/powgate/releases)
also carries prebuilt archives for Linux x86_64 and aarch64 (static musl binaries)
and macOS arm64, together with a `SHA256SUMS` file. Check an archive with
`sha256sum --check --ignore-missing SHA256SUMS` (on macOS:
`shasum -a 256 -c <archive>.sha256`). The macOS binary is not notarized; if you
download it with a browser, remove the quarantine flag with
`xattr -d com.apple.quarantine powgate`.

### Minimal configuration

```yaml
# config.yaml
upstream: "http://127.0.0.1:3000"   # your application (plain HTTP)
listen: "127.0.0.1:8080"            # where the front proxy connects (the default)
admin_listen: "127.0.0.1:9090"      # admin API; off unless set
```

Everything else has defaults: mode `auto`, the two levels above, and
`trusted_proxies` set to `127.0.0.1` and `::1`, which fits a front proxy on the same
machine. [config.example.yaml](config.example.yaml) shows every key.

### Run

powgate signs challenges and tokens with a secret of at least 32 bytes. Create it
once and keep it stable, so that tokens survive restarts:

```sh
(umask 077 && openssl rand -base64 48 > powgate.secret)

POWGATE_SECRET="$(cat powgate.secret)" powgate --config config.yaml --check-config
POWGATE_SECRET="$(cat powgate.secret)" powgate --config config.yaml
```

The first command only checks: it validates the configuration and loads the secret
the way the server would, prints `config.yaml: configuration OK (secret from
POWGATE_SECRET)` and exits with status 0, or prints the first error and exits with
status 1. Warnings, for example about levels so low that a single visitor reaches them,
go to stderr and do not change the status. Run it after every change to the
configuration and before every upgrade. The second command starts powgate.

Instead of the environment variable you can point `secret_file` in the configuration
at the file, which suits a service manager such as systemd (keep the file readable
only by the user powgate runs as); `--check-config` then also fails if the file is
missing or unreadable. Without either, powgate generates a random secret at startup
and logs a warning; tokens then stop working at every restart.

To see the gate without an attack, switch the mode through the admin API:

```sh
curl -X PUT --data always http://127.0.0.1:9090/mode
curl -i -H 'Accept: text/html' http://127.0.0.1:8080/   # 503 and the challenge page
curl -X PUT --data auto http://127.0.0.1:9090/mode
```

In a browser, the challenge page solves the puzzles and reloads by itself.

### Front proxy

powgate does not terminate TLS. Put it behind Caddy or Nginx and make sure that:

- the proxy passes the original `Host` header and sets `X-Forwarded-For`,
  `X-Forwarded-Proto` and `X-Forwarded-Host`;
- it talks HTTP/1.1 to powgate and passes WebSocket upgrades through;
- **`trusted_proxies` contains the address the proxy connects from.** powgate only
  believes `X-Forwarded-*` headers from these peers. If the proxy's address is
  missing, every visitor looks like the proxy itself, and all of them share one IP
  block: its rate limits, its caps on requests in flight and tunnels, and its
  tokens' binding. They are also one client group for the protection levels, so
  everyone is challenged as soon as the whole site reaches a quarter of a threshold
  (50 requests/s with the defaults); the log then names the proxy's network as a
  group that got a level of its own. Even before that, powgate logs a warning if a
  private or loopback address that is not in the list sends `X-Forwarded-For`: that is
  most likely your proxy. If the list is too broad, clients can fake
  their address, and with an `allowlist` that is a complete bypass of the gate.
  Prefer single addresses (`/32`, `/128`); trust a network only if nothing but your
  proxies can connect from it.

**Caddy**

```caddyfile
example.com {
	reverse_proxy 127.0.0.1:8080
}
```

Caddy's `reverse_proxy` keeps the `Host` header, sets `X-Forwarded-For`,
`X-Forwarded-Proto` and `X-Forwarded-Host` (ignoring values sent by clients),
proxies WebSocket upgrades and flushes server-sent events immediately. It connects
from `127.0.0.1`, which the default `trusted_proxies` covers.

**Nginx**

```nginx
# In the http {} block.
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      '';      # no Connection header: keep-alive to powgate
}

upstream powgate {
    server 127.0.0.1:8080;
    keepalive 16;
}

server {
    listen 443 ssl;
    server_name example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    location / {
        proxy_pass http://powgate;
        proxy_http_version 1.1;

        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;

        # WebSocket upgrades.
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
    }
}
```

`$proxy_add_x_forwarded_for` appends the client's address to whatever the client
sent. powgate reads the list from the right and stops at the first address that is
not a trusted proxy, so a forged header gains nothing. If your application uses
server-sent events or other long-lived responses, also set `proxy_buffering off;`
and a longer `proxy_read_timeout` (the default is 60 seconds).

**HTTPS-only sites** should give the cookie a name with the `__Host-` prefix, for
example `cookie: { name: "__Host-powgate" }`. Browsers accept a cookie with this
prefix only if it is `Secure`, host-only and set for `Path=/`, so another subdomain
of your domain cannot plant cookies of that name (cookie tossing). Without the
prefix, a sibling subdomain can set cookies named `powgate` for the whole domain;
powgate checks at most 8 token cookies per request, so 8 or more planted ones hide
the real token and the visitor is challenged again and again. Use the prefix only if
every request reaches powgate over HTTPS (with `X-Forwarded-Proto: https` from a
trusted proxy): over plain HTTP powgate sets the cookie without `Secure`, the
browser rejects it, and the challenge repeats.

### Beside your proxy instead

If a Traefik, Caddy or Nginx already has your applications behind it, powgate can also
stand beside it: the proxy asks powgate about every request (`forwardAuth`,
`forward_auth`, `auth_request`), and passes it on itself. Visitors see the same challenge.
This setup needs powgate v0.3.0 or later.

But powgate then only sees the question, and not what happens next. There are no levels by
`404`s, no caps on requests in flight and on WebSocket connections, and no timeouts for
uploads. powgate's cookie, and headers that a visitor makes up, get to your application
unless the proxy removes them. And requests that the proxy does not ask about are not
protected. So the data path is the better place if you have the choice.

[docs/FORWARD-AUTH.md](docs/FORWARD-AUTH.md) compares the two and has a complete setup for
each proxy. Take it as a whole: here, the configuration of the proxy is a part of the gate.
[`examples/forward-auth`](examples/forward-auth) has smaller setups to try out, with Docker
Compose.

### Observe first, then protect

Only your own traffic can tell whether the default thresholds fit your site. So go live
with a dry run:

```yaml
mode: observe
```

In this mode powgate does everything it does in `auto`, except challenge: it forwards the
requests that `auto` would have refused, and only counts them. So neither your visitors
nor your application notice the gate. The rate limits of `ratelimit` routes and the
[resource limits](#resource-limits) work as in every mode. Apart from them, nothing is
protected: a flood gets through, as with `off`.

Give it at least a week, so that your busiest hours, your newsletter, backups, monitoring
and the crawlers are all in it. Then look at three things:

1. **How much would have been refused** since the start: `would_refuse` in
   [`/status`](#admin-api), or `powgate_would_refuse_total` in [`/metrics`](#metrics). A
   week without an attack should end with 0, unless you already have
   [lists of known bots](#challenge-known-bots-at-any-time): requests of clients on them
   count as well. The number is an upper bound: with the gate on, a visitor is asked once
   and then holds a token for 30 minutes, while a dry run counts everything they request.
   (Only a level that has nothing but `not_found_per_sec` can refuse more with the gate
   on.)
2. **Who it was**, if it is not 0. The log names client networks that would have been
   challenged alone (up to three per second) and every change of the level for everyone, but
   not the clients on a list:

   ```text
   mode observe, nothing is challenged: global: 1 client group would get a protection level of its own: 203.0.113.0/24 (level 1, 61.2 requests/s, 0.0 upstream 404s/s)
   mode observe, nothing is challenged: global protection level would rise from 0 to 1 (16 bits): 214.0 requests/s, 0.3 upstream 404s/s, 0.0 gated/s
   ```

   Put a network you know, such as your office or your monitoring, into `allowlist`, and
   the address of your front proxy into `trusted_proxies`. If it was ordinary visitors,
   raise the thresholds. If it was an attack, this is what the gate is for.
3. **Your normal peak**: `rps` of `global` in `/status` at a busy hour, or with Prometheus
   `max_over_time(powgate_engine_rate{engine="global",kind="requests",scope="total"}[7d])`.
   The `rps` of level 1 should be at least twice as high.

Then set `mode: auto` and restart powgate, or change it without a restart (and in the file
as well, or the next restart begins another dry run):

```sh
curl -X PUT --data auto http://127.0.0.1:9090/mode
```

[docs/CONFIG.md](docs/CONFIG.md#mode-observe) says exactly what a dry run does and what it
cannot show.

### Challenge known bots at any time

While it is calm, powgate challenges nobody. So a bot that sends little gets through, such as a
scanner or one that guesses passwords. There are public lists of addresses that are known for
that. powgate reads such lists from files, and challenges their clients at any time, also while
the gate is open for everybody else:

```yaml
suspects:
  lists:
    - { name: known-bots, file: /etc/powgate/lists/known-bots.txt }
```

Nobody is blocked, because addresses change hands, and people share them: a visitor whose
address is on a list solves one puzzle and goes on. API clients, webhooks and feed readers
cannot do that, and may need a route or an entry in the `allowlist`. powgate does not download
lists; a small cron job does. [docs/SUSPECT-LISTS.md](docs/SUSPECT-LISTS.md) has one, and says
what lists are good for, whom they hit besides bots, and how to try one without challenging
anybody. Lists need powgate v0.4.0 or later.

### What the application receives

powgate forwards the method, the request target and the body unchanged (paths are
never rewritten), over HTTP/1.1, and streams responses without buffering. It changes
these headers:

- It sets `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` and
  `X-Real-IP` (the client address it resolved). Values that a client sends are only
  taken over from a trusted proxy.
- It always removes `Expect`, `X-Original-URL`, `X-Rewrite-URL` and `Forwarded`.
- From peers that are not trusted proxies, it also removes every other
  `X-Forwarded-*` header, every `X-Original-*` header, `X-Host`, and client-IP
  headers such as `True-Client-IP` and `CF-Connecting-IP`. A trusted proxy's are
  passed on. This matters if your application believes identity headers from an
  authenticating proxy, such as `X-Forwarded-User` or `X-Forwarded-Email` from
  oauth2-proxy: only a peer listed in `trusted_proxies` can send them.
- It removes its own cookie and the hop-by-hop headers (`Connection`, `Keep-Alive`,
  `Transfer-Encoding`, `Upgrade` and the others).
- It removes other spellings of all these names, such as `X_Original_URL` and
  `X.Forwarded.User`, whoever sends them. Applications that get headers as CGI
  variables (PHP, WSGI, Rack and others) cannot tell them from the real names. So if
  your front proxy sets one of these headers, write its name with `-`. Any other name
  with such characters, for example `X_Request_Id`, is passed on.

WebSocket upgrades work over HTTP/1.1. Offers of an `h2c` upgrade are refused: the
request goes upstream as a plain HTTP/1.1 request, because HTTP/2 through a tunnel
would carry requests that the gate never sees. `OPTIONS *` and `CONNECT` requests
get `400`, paths longer than 8 KiB `414` (the query does not count), and request
heads larger than 64 KiB or with more than 100 header lines `431`.

### Docker

Every release is also published as a container image for `linux/amd64` and
`linux/arm64` on the GitHub Container Registry:

```sh
docker pull ghcr.io/dizayn16/powgate:0.4.0
```

The image contains the same static binaries as the
[GitHub Release](https://github.com/dizayn16/powgate/releases): they are checked
against its `SHA256SUMS` and copied in, not recompiled. The base is distroless (no
shell), and `LICENSE` and `config.example.yaml` are in `/usr/share/doc/powgate/`.
The image runs as the non-root user 65532, exposes port 8080 and reads its
configuration from `/etc/powgate/config.yaml`. Each release is tagged with its
version (`0.4.0`) and its minor version (`0.4`), and the newest one also with
`latest`; pre-releases only get their version. Each image has a signed provenance
attestation that names the workflow run of this repository that created it; check
it with the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify oci://ghcr.io/dizayn16/powgate:0.4.0 --repo dizayn16/powgate
```

To build an image from source instead, use the [Dockerfile](Dockerfile), and write
`powgate` instead of `ghcr.io/dizayn16/powgate:0.4.0` below:

```sh
docker build -t powgate .
```

A configuration for a container differs from the one above:

```yaml
listen: "0.0.0.0:8080"              # required in a container
upstream: "http://app:3000"         # the application container, not 127.0.0.1
admin_listen: "127.0.0.1:9090"      # loopback inside the container
trusted_proxies: ["172.18.0.1/32"]  # the front proxy's address only; see below
```

```sh
docker network create mynet   # once; run your application container on it too
(umask 077 && printf 'POWGATE_SECRET=%s\n' "$(openssl rand -base64 48)" > powgate.env)

docker run -d --name powgate --restart unless-stopped \
  --network mynet \
  -p 127.0.0.1:8080:8080 \
  -v "$PWD/config.yaml:/etc/powgate/config.yaml:ro" \
  --env-file powgate.env \
  ghcr.io/dizayn16/powgate:0.4.0
```

- **`listen` must be `0.0.0.0:8080`.** The default `127.0.0.1:8080` only accepts
  connections from inside the container.
- **`upstream`** must name the application as seen from the container, for example
  its container name on a shared network (`mynet` above). `127.0.0.1` is the
  powgate container itself.
- **`trusted_proxies` must be the front proxy's single address** (a `/32`), **never
  a whole subnet** such as the network's `/16`. Otherwise any container on that
  network can connect to powgate directly and send a forged `X-Forwarded-For`; with
  an `allowlist`, that bypasses the gate completely. Inside the container, the front
  proxy does not connect from `127.0.0.1`: a proxy on the host usually appears as
  the Docker network's gateway (`172.18.0.1` above is an example), a proxy
  container as its own address on the shared network. `docker network inspect
  mynet` shows both. A container's address can change when it is re-created, and
  the old one can go to another container, so give a proxy container a fixed
  address. To check the result, look at the `X-Real-IP` header that your
  application receives: it should be the visitor's address, not a Docker address.
- **Admin API:** `admin_listen` must be a loopback address, so the API is only
  reachable from inside the container's network namespace, and the image has no
  shell or `curl`. Use a helper container that shares the namespace, for example
  `docker run --rm --network container:powgate curlimages/curl -s http://127.0.0.1:9090/status`.
- **Metrics and health checks:** with `metrics_listen: "0.0.0.0:9091"`, the other
  containers of the network can read `/metrics` and `/healthz` (and nothing else) at
  `http://powgate:9091`. Do not publish this port with `-p`; see [Metrics](#metrics).
- If you prefer `secret_file` to `POWGATE_SECRET`, the mounted file must be readable
  by UID 65532.

## Configuration overview

The reference is [docs/CONFIG.md](docs/CONFIG.md), and
[config.example.yaml](config.example.yaml) lists every key with its default. Unknown
keys are errors, so a typo never falls back to a default silently.

| Key                                  | Controls                                                      |
|--------------------------------------|---------------------------------------------------------------|
| `listen`, `upstream`, `admin_listen` | where powgate listens and which application it protects       |
| `forward_auth`                       | instead of `upstream`: which [front proxy asks](docs/FORWARD-AUTH.md) about every request, and where |
| `metrics_listen`                     | an optional listener that serves only `/metrics` and `/healthz` |
| `trusted_proxies`                    | whose `X-Forwarded-*` headers are believed                    |
| `secret_file`                        | the HMAC secret (`POWGATE_SECRET` takes precedence)           |
| `mode`                               | `off`, `observe`, `auto` or `always`                          |
| `adaptive`                           | window, cooldown, hysteresis, levels (difficulty, thresholds), and the share of a threshold at which one client group is challenged alone |
| `routes`                             | what to do with which paths                                   |
| `path_normalization`                 | path prefixes that the application strips before routing (front controllers) |
| `limits`                             | rate limits per token, per IP block and for verification; caps on connections, requests in flight and tunnels |
| `cookie`, `challenge`                | cookie name, token lifetime, IP block sizes, challenge lifetime |
| `allowlist`                          | client networks that are never challenged                     |
| `suspects`                           | files with [lists of networks](docs/SUSPECT-LISTS.md) whose clients are challenged at any time |
| `timeouts`                           | request head, upstream progress, idle connections, stalled writes, idle tunnels |

Requests that match no route are protected by the gate. Routes, matched by path
prefix in order, change that:

```yaml
routes:
  # Called by other servers or by cross-site form posts: never challenge.
  - { prefix: "/webhooks/", action: pass }
  - { prefix: "/oauth/callback", action: pass }
  - { prefix: "/payments/notify", action: pass }
  # An API for apps and scripts: a per-IP-block rate limit instead of a challenge.
  - { prefix: "/api/", action: ratelimit, per_ip_rps: 20, burst: 40 }
  # An expensive page with its own, more sensitive levels.
  - prefix: "/search"
    action: challenge
    adaptive:
      levels:
        - { bits: 16, rps: 30 }
```

- **Use `pass` for webhooks, OAuth and payment callbacks.** Requests made by other
  servers (webhooks, payment notifications) cannot run JavaScript. Browsers do not
  send the `SameSite=Lax` token cookie with cross-site POST requests, such as OAuth
  or OpenID Connect `form_post` responses, SAML assertions or a bank's 3-D Secure
  return. During an attack, all of these would be refused. Keep `pass` prefixes
  narrow and let the application authenticate these requests (for example by
  checking signatures): `pass` traffic is not rate-limited and not counted by the
  protection levels; only the [resource limits](#resource-limits) apply.
- **Use `ratelimit` for APIs** that apps, scripts and integrations call. They get a
  per-IP-block limit (`per_ip_rps`, `burst`) and `429` beyond it, but never a
  challenge, and they do not influence the protection level.
- **Prefixes work differently per action.** A `pass` prefix matches whole path
  segments: `/oauth/callback` matches the callback itself, whatever its query, and
  `/oauth/callback/x`, but not `/oauth/callback-x`; `/webhooks/`, with its slash,
  matches only what lies below it. A `ratelimit` or `challenge` prefix is a plain
  string prefix, deliberately broad: `/search` also covers `/searchable`, and a
  prefix that ends in `/` also covers the bare directory (`/api/` covers `/api`).
  End `ratelimit` prefixes with `/`: these routes never challenge, so `/api` would
  also take `/api-admin` away from the gate.
- `allowlist` takes client networks that are never challenged, such as your
  monitoring, your office or a search engine's published address ranges. Their
  requests do not count towards any protection level. `ratelimit` routes and the
  resource limits still apply to them.

**How a path is matched.** Applications disagree about which spellings name the
same path, so the two kinds of route match differently:

- `ratelimit` and `challenge` routes match a **normalized** path: escapes are
  decoded, letters compared case-insensitively, `\` read as `/`, path parameters
  (`;v=1`) dropped, repeated slashes merged and dot-segments resolved. Double-encoded
  spellings match too, and so do the parts of names that Windows ignores: trailing
  dots and spaces, leading spaces and NTFS stream suffixes such as `::$DATA`. So
  `/API/x`, `//api/x`, `/%61pi/x`, `/x/../api/x`, `/%2561pi/x`, `/api./x`,
  `/%20api/x` and `/api::$DATA/x` all get the `/api/` route: the usual other
  spellings of a protected path do not escape its route. The few that still do are
  listed under [Threat model](#threat-model-and-limitations).
- **Front controllers.** PHP applications behind a front controller (Symfony or
  Laravel with nginx `try_files ... /index.php`) serve `/index.php/admin/x` as
  `/admin/x`. `ratelimit` and `challenge` routes therefore also match a path with a
  leading `path_normalization.strip_prefixes` entry removed (default
  `["/index.php"]`; `[]` turns this off), so `/index.php/api/x` gets the `/api/`
  route. Write their prefixes without the entry: `/admin/`, not
  `/index.php/admin/`, which is rejected. `pass` routes never strip anything.
- `pass` routes match the **raw** path: whole segments, byte by byte and
  case-sensitively. They never match a suspicious path, one with dot-segments,
  encoded slashes or backslashes, or double or unusual encodings
  (`/webhooks/../admin`, `/webhooks/%2e%2e/admin`, `/webhooks/%252e%252e/admin`), so
  a `pass` prefix cannot be used to reach other paths. Such a request is matched
  against the other routes, or gets the `challenge` action. Paths with non-ASCII
  characters (`/webhooks/caf%C3%A9`) count as suspicious too and never match a
  `pass` route.
- Either way the application receives the request target exactly as the client sent
  it.

**Order.** Routes are tried in order and the first match wins, so list specific
routes before broad ones. `--check-config` rejects a table in which an earlier route
hides a later one, or in which a `pass` route would forward, unchecked, another
spelling of a later route's paths
([the exact rules](docs/CONFIG.md#cross-key-rules)):

```yaml
routes:   # rejected: /api/ is tried first and takes /api/hooks/x
  - { prefix: "/api/", action: ratelimit, per_ip_rps: 20 }
  - { prefix: "/api/hooks/", action: pass }
```

With `/api/hooks/` listed first, the table is valid.
[docs/CONFIG.md](docs/CONFIG.md#cross-key-rules) has the complete rules.

### Choosing difficulty

On average a challenge of `bits` takes `2^bits` SHA-256 hashes, as 4 puzzles that
the page solves in parallel in up to 4 Web Workers. With 4 workers the expected time
is about `2.08 × 2^(bits−2)` divided by the hash rate of one worker: one puzzle
takes `2^(bits−2)` hashes on average, and the slowest of 4 takes 2.08 times as long.

- **Hash rates.** A desktop computer manages about 5 million hashes per second per
  worker; low-end phones are roughly 10 times slower. On such a phone, 20 bits take
  about 1 second and 22 bits about 4 to 5 seconds.
- **Measured** on an Apple M-series laptop with 4 workers, from single samples that
  vary a lot: 16 bits about 30 ms, 20 bits about 0.5 s, 22 bits about 0.6 s.
- **The defaults** (16 and 20 bits, `max_bits: 22`) keep phones usable. Do not count
  on the hash cost: a native or GPU solver is far faster than any browser. The real
  protection is that a client has to run JavaScript at all, together with the
  per-token and per-IP-block limits. A higher difficulty mostly slows down your
  visitors on old phones.

## Operations

### Admin API

The admin API is disabled unless `admin_listen` is set, and that must be a loopback
address. It has no authentication: every local process can use it, and so can a
server-side request forgery (SSRF) bug in another service on the same machine. Only
enable it where that is acceptable; an admin token or a Unix socket is on the
roadmap. Requests whose `Host` header is not a loopback name (`localhost`,
`127.0.0.1` or `[::1]`, with an optional port) get `403`, which stops DNS-rebinding
attacks from web pages.

```sh
curl http://127.0.0.1:9090/healthz                     # "ok"
curl http://127.0.0.1:9090/status                      # mode, levels, rates, limiter and connection statistics (JSON)
curl http://127.0.0.1:9090/metrics                     # the same and more for Prometheus
curl -X PUT --data always  http://127.0.0.1:9090/mode  # challenge now, for example during an incident
curl -X PUT --data auto    http://127.0.0.1:9090/mode  # back to automatic
curl -X PUT --data observe http://127.0.0.1:9090/mode  # challenge nobody, but count whom auto would challenge
curl -X PUT --data off     http://127.0.0.1:9090/mode  # never challenge
```

`/healthz`, `/status` and `/metrics` answer `GET` and `HEAD`. `PUT /mode` takes a body of
at most 64 bytes: `off`, `observe`, `auto` or `always`, surrounding whitespace ignored,
whatever the `Content-Type` (so `curl --data` works). It answers `204` and takes effect
immediately, but it is not saved: after a restart, powgate starts in the `mode` of
the configuration file. `/status` is meant for people and may change before 1.0;
its rates are those of the last one-second tick. For the whole site and for every route
with its own levels it shows the total rates, the part of them that counts towards the
level for everyone (`counted`), and how many client groups are measured and how many of
them have a level of their own (`sources`). Its `connections` object shows open
connections and tunnels next to their caps, and the requests in flight with the
number of IP blocks they come from. `would_refuse` counts the requests that the mode
`auto` would have refused while the mode was `observe`. If you have
[lists of known bots](#challenge-known-bots-at-any-time), `suspects` shows for each of them how
many networks it has, how old it is and how many requests came from its clients.

### Metrics

`/metrics` shows what powgate counts in the Prometheus text format: requests by what
became of them, solution submissions, answers and errors of your application, the
protection levels and request rates, connections, tunnels and requests in flight next
to their limits, and your lists of known bots.
[docs/PROTOCOL.md](docs/PROTOCOL.md#79-admin-api-and-metrics) describes every metric.
There are no client addresses or networks among them.

A Prometheus on the same machine can read it from the admin API. For one that runs in
another container or on another machine, and for the probes of a container platform, there
is a listener that serves only `/metrics` and `/healthz`:

```yaml
metrics_listen: "0.0.0.0:9091"   # any address; off unless set
```

It has no authentication: whoever can connect sees your request rates, your route prefixes,
the names of your lists of known bots and the mode. Keep it in a private network, and
**never publish it to the internet**.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: powgate
    static_configs:
      - targets: ["powgate:9091"]      # another container: metrics_listen
      # - targets: ["127.0.0.1:9090"]  # the same machine: admin_listen
```

(9090 is also the default port of Prometheus itself. If both run on one machine, give one
of them another port.)

Three alerts to begin with are in
[`examples/compose/alerts.yml`](examples/compose/alerts.yml): the gate is closed for
everyone, the application does not answer, and connections are running out. The
[demo](examples/compose/README.md#watch-it-in-prometheus) has a Prometheus that uses them,
so you can watch them during an attack on your own computer.

`/healthz` answers as long as powgate itself runs; it says nothing about your application.

### Logging

powgate logs to stderr at level `info` by default. Set `RUST_LOG` to change it, for
example `RUST_LOG=powgate=debug` or `RUST_LOG=warn`. At startup it says from which rates
on a single client group is challenged by itself, and warns if one page view can be
enough for that, or if the mode is `observe`, which challenges nobody. Changes of the
protection level and mode changes through the admin API are logged as warnings, as are a
generated secret, a full connection limit (`limits.max_connections`), connections that
cannot be accepted, for example because there are no file descriptors left, rate limiters
that have reached `limits.max_keys` (each at most once a minute), and a peer that looks
like your front proxy but is not in `trusted_proxies` (at most once in 10 minutes). Client
groups that get a protection level of their own are logged as a warning too, in at most
one line per second for the whole site and one for each route with its own levels: how
many there are, and up to three of them with their rates:

```text
global: 1 client group got a protection level of its own: 203.0.113.0/24 (level 2, 812.3 requests/s, 0.0 upstream 404s/s)
```

The modes `observe` and `off` challenge nobody. There, lines about levels start with
`mode observe, nothing is challenged:` or `mode off, nothing is challenged:` and say what
would have happened.

powgate never waits for its log. If stderr is blocked, because whoever reads it does not
keep up, up to 1 MB of lines wait in memory. Further lines are dropped, and so are lines
that cannot be written at all. As soon as the log can be written again, it says how many
are missing, in the place where they are missing:

```text
WARN powgate::log: lines of the log missing here: 37 (stderr was blocked, or writing to it failed)
```

### Resource limits

These limits bound what powgate holds open. They apply to all traffic: allowlisted
clients and `pass` routes are not exempt.

| Key                          | Default | Caps                                           | At the cap |
|------------------------------|---------|------------------------------------------------|------------|
| `limits.max_connections`     | 4096    | open client connections (without those of `admin_listen` and `metrics_listen`; `forward_auth.listen` has as many of its own) | powgate stops accepting; new connections wait in the kernel's queue until one closes |
| `limits.per_block_in_flight` | 256     | forwarded requests and submitted solutions of one client group at once | `429 rate_limited` with `Retry-After: 1` |
| `limits.max_tunnels`         | 1024    | WebSocket (upgraded) connections at once       | `503 {"error":"too_many_tunnels"}` with `Retry-After: 30` |
| `limits.per_block_tunnels`   | 256     | WebSocket connections of one client group at once | the same `503` |
| `timeouts.write_stall`       | 30s     | how long a write to a client may stay blocked  | the connection is closed; quiet streams such as server-sent events are not affected |
| `timeouts.tunnel_idle`       | 10m     | how long a tunnel may carry no bytes in either direction | the tunnel is closed |
| `timeouts.upload_min_rate`   | 1024    | slowest average rate of a request body, in bytes per second, after a 10-second grace | `408 {"error":"request_timeout"}`, and the connection is closed |
| `timeouts.upload`            | off     | longest time a request body may take in all    | `408`, or `504` if the application is not reading it |

- **Memory:** in the worst case a held connection takes about 0.2 MB, so 4096 of
  them take about 0.8 GB. On a small server, lower `limits.max_connections`.
- **File descriptors:** powgate needs about two per connection (client and
  upstream), so allow about 2 × `limits.max_connections` open files (`ulimit -n`, or
  `LimitNOFILE=` in a systemd unit).
- **Client groups:** the per-block caps count an IPv4 client's IP block (`/24`) and
  an IPv6 client's `/48` (`limits.ipv6_concurrency_prefix`), not its `/64`, as one
  allocation holds thousands of `/64`s. If a carrier gives many of your users `/64`s
  from one `/48`, they share its places: raise the caps, or set the prefix to 56 or
  64. The protection levels tell the same groups apart.
- **One group for everyone:** if `trusted_proxies` does not match your front proxy,
  all visitors count as one client group. They share the per-block caps, and they are
  all challenged together at a quarter of the thresholds, by default from 50 requests/s
  for the whole site on. The log warns about it if the proxy connects from a private or
  loopback address. Correct `trusted_proxies`; as a stopgap,
  `adaptive.source_share: null` brings the full thresholds back.
- **Slow uploads:** `timeouts.upstream` (60 seconds) is a progress timeout: a
  request body may pause for up to that long (a longer pause gets
  `408 {"error":"request_timeout"}`), and if the application takes that long to
  answer, powgate answers `504 {"error":"gateway_timeout"}`. In addition,
  `timeouts.upload_min_rate` makes a body average at least 1 KiB/s once the client
  has kept powgate waiting for 10 seconds; only the time spent waiting for the
  client counts. `null` turns that check off.

### Shutdown

On SIGTERM or SIGINT, powgate closes its listeners, closes idle connections and
WebSocket tunnels at once, and gives requests in flight up to 10 seconds to finish;
after that it closes whatever is still open, such as server-sent event streams. A
second signal makes it exit immediately.

## Performance

What powgate costs and how fast it reacts, measured on an Apple M5 with the default
levels. The load generator, powgate and the application ran on the same machine, so there
is no network in these numbers.

| Question | Answer |
|----------|--------|
| How much longer does a request take while nothing is challenged? | about 28 µs in the median, 35 µs at the 99th percentile |
| How many requests per second get through? | 93 000 over 32 connections, and 187 000 without powgate. All three programs shared ten cores, so this is a lower bound |
| One client network sends 1 000 requests/s for 12 seconds. How many reach the application? | about 500 of 12 000, all of them in the first half second |
| What do 20 visitors notice who open a page every second in the meantime? | nothing: all 240 pages arrive at once, without a challenge |
| When does the gate close for networks that send only 5 requests/s each? | with 80 networks after 5.6 seconds, with 160 after 2.9 and with 320 after 1.9. From then on, none of their requests reaches the application |

`cargo run --release --example loadgen -- all` measures this on your own machine and takes
about two minutes. [docs/BENCHMARKS.md](docs/BENCHMARKS.md) has the complete output.

## Threat model and limitations

powgate makes floods of HTTP requests expensive for the sender and keeps them away
from your application. What it does not do matters just as much:

- **Layer 7 only.** powgate sees HTTP requests. Floods at the network or transport
  layer (for example UDP amplification or SYN floods) fill your link or exhaust the
  kernel before powgate sees anything; for those you need protection from your
  hosting provider or a scrubbing service. powgate itself still accepts connections
  up to `limits.max_connections` and reads every request head on them: the gate is
  cheap per request, not free.
- **Proof-of-work is a cost, not a wall.** Native code solves SHA-256 puzzles about
  100 times faster than a browser, and GPUs much faster still. A determined
  attacker can solve challenges. What powgate ensures is that every IP block pays
  for its own tokens, that every token expires (30 minutes by default) and that
  every token is rate-limited (50 requests/s, burst 200). Because a fast solver
  could mint many tokens in one IP block, verified traffic per IP block is capped as
  well (300 requests/s, burst 600), and so are solution submissions (300 per minute
  per IP block). The difficulty you can ask for is limited by the slowest devices
  you want to serve: an old phone is many times slower than a desktop (see
  [Choosing difficulty](#choosing-difficulty)).
- **A few networks together can still close the gate for everyone.** One client group
  alone cannot: it gets a level of its own first, and contributes less than half of a
  threshold until then. But several groups that each stay just below their own threshold
  look like many ordinary visitors: with the defaults, three to five are enough to raise
  the level for everyone, and two or three to keep it up. If your ordinary traffic
  already reaches half of a threshold, a single group can tip the balance, so set the
  thresholds to at least twice your normal peak. And an attacker with addresses in more
  groups than `limits.max_keys` (100 000) fills the table that tells them apart; further
  groups are then only counted together, as in v0.1.
- **Networks that solve the challenges get through, however many there are.** A network that
  exceeds its own threshold is challenged by itself. If its clients solve the challenges,
  it is let through, up to the limits for verified traffic: 50 requests/s per token and 300
  per IP block. The level for everyone and its difficulty do not react to that, whether it
  is one such network or a hundred. In `/metrics` you see such networks in
  `powgate_sources_gated`, and in a `powgate_engine_rate` that is much higher with
  `scope="total"` than with `scope="counted"`; in `/status`, look at `sources`, and at
  `rps` next to `counted`. If that is too much for your application, lower
  `limits.per_block_rps`. With `adaptive.source_share: null` this traffic raises the level
  for everyone, as in v0.1.
- **Low thresholds challenge ordinary visitors.** However small your site is, a threshold
  also has to leave room for what one browser requests for a page, which can be 100 files
  and more. Rule of thumb for the whole site, with the default `source_share` and
  `window`: no `rps` below 40. With `rps: 20`, a visitor who opens one page with 80 files
  has 32 of these requests refused. The same goes for the levels of a route with the prefix
  `/`. powgate warns about such levels at startup and with `--check-config`.
- **Neighbours of a flooder are challenged with it.** A group is a network, not a
  person: everyone in the same `/24` or IPv6 `/48` shares its level.
- **Escalation of the level for everyone takes a tick.** It changes on one-second ticks.
  A short burst from many groups that arrives before the next tick reaches the
  application, and a pulsing attack gets through briefly at the start of every pulse
  that follows a drop of the level. A single group is cut off within its burst, with
  the defaults after about 500 requests or 75 upstream `404`s.
- **Open tunnels stay open.** WebSocket connections opened before the level rose
  stay open as long as they carry traffic.
- **Unusual path spellings.** Path normalization works on ASCII and
  percent-encoding. Unicode tricks, such as case folding (a dotless `ı` that some
  frameworks treat as `i`) or NFKC normalization, are out of scope, and so are
  spellings that need two normalizations at once (`/api%252e/x`), more than four
  levels of percent-encoding, Windows 8.3 short names (`/ADMINI~1/` for
  `/administrator/`) and front controllers that are not a leading `strip_prefixes`
  entry (`/app/index.php/admin/`). Against an application that resolves such a
  spelling, a `ratelimit` or `challenge` route can be missed; a `pass` prefix still
  cannot be used to reach other paths. The details are in
  [docs/PROTOCOL.md](docs/PROTOCOL.md#76-route-matching-and-suspicious-paths).
- **Query strings.** Routes match the path, never the query. Applications that route
  by a query parameter, such as WordPress's REST API (`/?rest_route=/wp/v2/users`
  for `/wp-json/wp/v2/users`), are therefore not covered by a route on the path:
  such a request gets the action of its own path, usually none. It then skips a
  `ratelimit` route's limit at level 0, and while the gate is active it is
  challenged like any page. To give these requests more sensitive levels, add a
  `challenge` route for `/` with its own `adaptive` levels as the last route (it
  covers every path that no earlier route matches; without `adaptive` it would
  change nothing), or rely on the global levels. It covers your pages with all of their
  files, too, so the rule of thumb for low thresholds (above) applies to it. Do not put a
  `ratelimit` route on `/`: it would take every unmatched path away from the gate.
- **IPv6 rotation.** Tokens and limits are bound to IP blocks: /24 for IPv4 and /64
  for IPv6 by default. Holders of large IPv6 allocations can rotate /64 blocks (a /48
  contains 65 536 of them), which multiplies every per-block budget and makes each
  block a fresh context. You can bind more coarsely with `cookie.ipv6_prefix: 56` or
  `48`, at the price of grouping more legitimate users together. Memory stays
  bounded either way (`limits.max_keys`). The caps on requests in flight and tunnels
  and the protection levels already group IPv6 clients by `/48` (see
  [Resource limits](#resource-limits)), so rotating `/64`s does not multiply those.
- **Trusted proxies decide identity.** powgate passes `X-Forwarded-*`, client-IP and
  similar headers to the application only from peers in `trusted_proxies`. If your
  application believes identity headers such as `X-Forwarded-User` from an
  authenticating proxy, keep that list to the proxies that set them: any other
  trusted peer could claim to be any user.
- **CGNAT and shared addresses.** Users behind one carrier-grade NAT address share an
  IP block. They do not share tokens (every browser solves its own challenge), but
  they share the verify limit, the limits of `ratelimit` routes, the per-block cap
  for verified traffic and the per-block caps on requests in flight and tunnels. The
  defaults are generous for this reason; raise them if large NATs sit in front of
  your users. They also share one protection level: a carrier's NAT, a campus or an
  office that sends a quarter of a threshold (with the defaults 50 requests/s, or 500 at
  once) is challenged as a whole, although nobody in it does anything unusual. In v0.1
  that took four times as much traffic. The log names such a network: put it into
  `allowlist` if you know it, or raise the thresholds or `adaptive.source_share` (at most
  0.5; `null` turns the distinction off). Users who switch networks (Wi-Fi to mobile)
  land in a new IP block and solve a new challenge.
- **Clients without JavaScript** (curl, many feed readers, text browsers, browsers
  with JavaScript turned off) are blocked only while the gate is active; at level 0
  everything passes, unless their address is on a
  [list of known bots](#challenge-known-bots-at-any-time). Give such clients `pass` or
  `ratelimit` routes, or allowlist their networks.
- **Search engines.** In `auto` mode, crawlers see your normal site except during an
  attack, unless a crawler itself sends a quarter of a threshold and is gated alone, or
  its address is on a list of known bots. While the gate is active, requests for HTML
  pages get `503` with the challenge page, and other requests, such as those for
  `robots.txt`, images or feeds, usually get `429 challenge_required`; both carry
  `Retry-After`. Search engines treat these as temporary errors and come back later; a
  gate that stays on for days can still reduce crawling. In `always` mode crawlers are
  challenged all the time: put their published address ranges into `allowlist`. powgate
  never trusts a User-Agent, which anyone can fake.
- **Restarts and multiple instances.** Levels and rate-limit counters live in memory
  and start from zero after a restart; tokens survive as long as the secret stays
  the same. Instances behind a load balancer measure and limit only their own
  traffic, and need the same secret and synchronised clocks.
- **Secret rotation** invalidates all tokens and open challenges; while the gate is
  active, visitors simply solve a new challenge. Gradual key rotation is on the
  roadmap.
- **Scope.** One upstream per instance, plain HTTP/1.1 to it, no TLS of its
  own, and no external security audit yet.

## Privacy

powgate is designed to process as little data as possible:

- **One cookie, only when needed.** The token cookie (`powgate` by default) is set
  only after a browser has solved a challenge, which only happens while the gate is
  active, or if the visitor's address is on a
  [list of known bots](#challenge-known-bots-at-any-time). It is a strictly necessary
  security cookie: `HttpOnly`, `SameSite=Lax`, limited to your host, `Secure` over
  HTTPS, valid for `cookie.ttl` (30 minutes by default). It holds a version, a key id,
  an expiry, a difficulty and a MAC, and no identifier: the IP block and User-Agent it
  is bound to are covered by the MAC but stored neither in the cookie nor on the server.
  powgate removes the cookie before forwarding requests, so your application never sees
  it.
- **A reload counter in the tab.** The challenge page counts its own automatic
  reloads in `sessionStorage` (a number and a timestamp per page) so that it cannot
  end up in a reload loop. This value never leaves the browser and disappears with
  the tab.
- **No tracking, no third parties.** The challenge page loads only powgate's own
  files from `/.powgate/`: no CDN, no web fonts, no analytics, no external CAPTCHA
  service. powgate keeps no database; its rate-limit counters, keyed by token or IP
  block, and its request rates per client network live briefly in memory.
  Lists of known bots are files on your server: powgate compares addresses with them
  itself and asks nobody.
- **Networks in the log, not addresses.** When a client network gets a protection level
  of its own, because it floods or because it is large and busy, powgate logs that
  network (such as `203.0.113.0/24` or `2001:db8:1::/48`, not the full address) with its
  rates; at most three networks per second for the whole site and for each route with
  its own levels. If you set `cookie.ipv4_prefix` to 32, the "network" is a single
  address.
- **One full address, but never a public one.** If a peer that is not in `trusted_proxies`
  sends `X-Forwarded-For`, or asks for a [check](docs/FORWARD-AUTH.md), from a loopback,
  private or link-local address, powgate logs that address, at most one in 10 minutes,
  because it is most likely your front proxy. In a local network it can be the device of a
  user. Apart from this and the networks above, nothing in powgate's log points to a client
  at the default log level; at `debug` it also contains the addresses that connect to
  powgate, normally those of your front proxy.
- **Numbers only in the metrics.** `/metrics` and `/status` contain no addresses and no
  networks.

As context, not legal advice: a single strictly necessary security cookie without
tracking or third-party requests is usually easy to account for under data
protection rules such as the EU's GDPR or Turkey's KVKK. Check your own
obligations, in particular for the access logs of your front proxy and application,
which do contain IP addresses, and for how long you keep powgate's log.

## Comparison with Anubis

[Anubis](https://github.com/TecharoHQ/anubis) by Techaro is the best-known
open-source proof-of-work gate: a mature, widely deployed project built mainly to
keep AI scrapers away from small sites. powgate solves a related but different
problem, and the defaults differ:

|                       | powgate                                                       | Anubis                                                        |
|-----------------------|---------------------------------------------------------------|---------------------------------------------------------------|
| Default behaviour     | transparent; challenges only while the traffic looks like an attack (`auto`), or always (`always`) | challenges according to a bot policy; the default policy challenges every client that looks like a browser |
| What decides          | built in: request and upstream `404` rates of the proxied traffic, per client network, per route and for the whole site, with levels and hysteresis; optionally also lists of networks from files | policy rules on User-Agent, path, headers, address ranges and expressions, with weights and thresholds; expressions can also use the system load average (the default policy ships such rules commented out) |
| Challenge             | SHA-256 proof-of-work in 4 puzzles                            | several methods, including SHA-256 proof-of-work and a meta-refresh challenge |
| State                 | HMAC-signed challenges and tokens, counters in memory; nothing to set up | a storage backend for temporary data: in memory by default, or bbolt, S3-compatible storage or Valkey |
| Integration           | reverse proxy; or [beside your proxy](docs/FORWARD-AUTH.md) (Traefik, Caddy, Nginx), with fewer protections: no levels by `404`s, no caps on requests in flight and WebSockets, no upload timeouts | reverse proxy, or subrequest authentication next to your proxy |
| Language and license  | Rust, MIT                                                     | Go, MIT                                                       |
| Maturity              | v0.4, experimental                                            | mature and widely deployed                                    |

If you want always-on filtering of scrapers with a rich policy language, Anubis is
the more complete and proven choice. powgate aims at a different trade-off: a site
that nobody notices is protected until it is attacked, with nothing but a secret
to share between instances. (Comparison as of December 2026; if something here is
outdated or unfair, please open an issue.)

## Roadmap

Ideas for releases after v0.4, in no particular order and without promises:

- a WebAssembly solver, and memory-hard puzzles (Argon2 or scrypt) as an option
- triggers based on upstream latency and the rate of `5xx` responses
- search engine address lists (Google, Bing) and reverse DNS verification
- built-in TLS with rustls and ACME
- a concurrency limit for the upstream (load shedding)
- key rotation
- an admin token or a Unix socket for the admin API

## Contributing, security and license

- Contributions are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) explains the setup
  and the checks CI runs. Changes are listed in [CHANGELOG.md](CHANGELOG.md).
- Please report vulnerabilities privately, as described in
  [SECURITY.md](SECURITY.md), and not in public issues.
- powgate is licensed under the [MIT License](LICENSE).
