# powgate beside your proxy (forward auth)

Normally powgate stands in the data path: front proxy → powgate → application. It can also
stand beside the front proxy. Then the proxy asks powgate about every request ("forward
auth", or `auth_request` in Nginx), and passes the request on to the application itself if
powgate has nothing against it. Visitors see the same: the challenge during an attack, or if
their address is on a [list of suspects](SUSPECT-LISTS.md), and nothing at all otherwise. This
setup needs powgate v0.3.0 or later.

This guide has the complete setups for [Traefik](#traefik), [Caddy](#caddy) and
[Nginx](#nginx), for Traefik 3.8, Caddy 2.11 and Nginx 1.30 ([older versions](#older-versions)
lack some of it). CI takes the snippets from this page and tests them with the real proxies.
Smaller setups that you can start and try are in
[`examples/forward-auth`](../examples/forward-auth), with Docker Compose.

- [Which of the two](#which-of-the-two)
- [How it works](#how-it-works)
- [powgate](#powgate)
- [Traefik](#traefik)
- [Caddy](#caddy)
- [Nginx](#nginx)
- [Behind a CDN](#behind-a-cdn)
- [Several sites](#several-sites)
- [Check your setup](#check-your-setup)
- [Older versions](#older-versions)

## Which of the two

**Put powgate into the data path if you can.** There it sees what the application answers,
bounds what is open at the same time, and nothing gets around it. Choose the setup beside the
proxy if you cannot or do not want to: for example, if a Traefik already has a dozen
applications behind it, and you do not want one more hop in front of each.

This is what powgate cannot do beside a proxy:

| | In the data path | Beside a proxy |
|-|-|-|
| Challenges, rate limits, `pass` routes, levels by request rate, lists of suspects, mode `observe` | yes | yes |
| Levels by the rate of `404`s (`not_found_per_sec`), against scanners | yes | no: powgate does not see the answers |
| Caps on requests in flight and on WebSocket connections | yes | no: they are between the proxy and the application |
| Timeouts for slow uploads and for an application that does not answer | yes | no: set them in the proxy |
| The application never sees powgate's cookie | yes | no: it arrives with the other cookies, and can be ignored |
| Headers that a visitor makes up (`X-Forwarded-User`, ...) are removed from the request to the application | yes | only those that lead around the gate, by the setups below; the others are up to the proxy |
| Requests that the proxy does not ask about | there are none | not protected and not counted |

**If powgate is down, no request gets through in either setup**, not even one for a `pass`
route; CI stops powgate to check that. Beside a proxy, visitors then get a `500` from Traefik
and Nginx, and a `502` from Caddy, usually at once, because the connection is refused. If
there is no reaction at all, the proxy gives up after a while: Caddy and Nginx after 3 seconds
if they cannot connect, and after 5 if powgate accepts the connection but does not answer
(Caddy then says `504`); Traefik after 30. With [labels](#labels), Traefik can also say `404`
while powgate has no container at all, for example because nobody has started it yet.

## How it works

```text
             1. the request          2. a check: may it pass?
  visitor ------------------> proxy ---------------------------> powgate (forward_auth.listen)
                                |   <---------------------------
                                |    3. yes (200), or the answer for the visitor
                                |
                                |--- 4. after a yes: the request itself ----> application
                                |
                                '--- everything under /.powgate/ -----------> powgate (listen)
```

The check is a request without a body. It has the headers of the visitor, among them the
cookie, and two more in which the proxy says what the visitor wants: method and URL. powgate
decides about it as it does in the data path.
[PROTOCOL.md](PROTOCOL.md#711-checks-of-a-front-proxy-forward-auth) has the details.

Whether this is safe is up to the setup of the proxy. There are five rules. The snippets below
keep them; if you change something, [check your setup](#check-your-setup) again.

1. **The proxy asks about everything.** Only `/.powgate/` is exempt, and that leads to powgate
   and nowhere else.
2. **The proxy itself says what it asks about.** Whatever a visitor sends in the headers for
   method and URL must not get to powgate.
3. **Nobody answers in powgate's place.** An error page, a cache or a rewrite of your site
   could make a yes of "no answer", or take the place of the challenge.
4. **The application gets the request that powgate has judged, and only that.** Some
   applications take `X-Original-URL` or `X-Rewrite-URL` for the URL: `GET /webhooks/x` with
   `X-Original-URL: /admin` would be judged as the one page and answered with the other. And in
   a connection that has been switched to HTTP/2 (`Upgrade: h2c`), a visitor can send further
   requests that nobody asks about. In the data path, powgate prevents both itself.
5. **Only the proxy can ask.** powgate answers the peers in `trusted_proxies`, and nobody else
   should be able to connect to `forward_auth.listen` in the first place.

## powgate

Replace `upstream` in powgate's configuration:

```yaml
# /etc/powgate/config.yaml
listen: "127.0.0.1:8080"          # the proxy sends everything under /.powgate/ here

forward_auth:                     # instead of upstream
  listen: "127.0.0.1:8081"        # the proxy asks here
  proxy: traefik                  # traefik, caddy or nginx

trusted_proxies: ["127.0.0.1/32"] # the address that the proxy connects from, and no other
admin_listen: "127.0.0.1:9090"
```

- `trusted_proxies` matters even more here than in the data path: a peer in this list chooses
  not only the address of the visitor, but also the request that powgate judges. List single
  addresses, not networks.
- If powgate runs in a container, both listeners need `0.0.0.0` instead of `127.0.0.1`. Put
  powgate and the proxy into a network that has nothing else in it, do not publish any port
  of powgate, and give the proxy a fixed address there. The examples do that.
- `proxy: traefik` also fits other proxies that work like Traefik; see
  [CONFIG.md](CONFIG.md#forward_auth). There you also find the keys that have no effect here.
- Start with `mode: observe`, as [in the data path](../README.md#observe-first-then-protect).

## Traefik

The static configuration needs one line more than usual:

```yaml
# /etc/traefik/traefik.yaml
entryPoints:
  websecure:
    address: ":443"
    http:
      # Some applications read X_Original_URL as X-Original-URL, which is deleted below.
      aliasHeadersStrategy: delete

providers:
  file:
    directory: /etc/traefik/dynamic
```

And the dynamic one, with the file provider ([labels](#labels) are below):

```yaml
# /etc/traefik/dynamic/powgate.yaml
http:
  routers:
    example:
      rule: "Host(`example.com`)"
      # In this order and before all others: powgate has to judge the path as the visitor has
      # sent it, and nothing may change its answers.
      middlewares: [forget-made-up-headers, ask-powgate]
      service: example
      tls: &tls {}   # your certResolver, options, ...

    # powgate's own paths, without a check, because visitors need them to get through one. For
    # the same hosts and with the same "tls" as your site: otherwise Traefik can answer 421.
    powgate:
      rule: "Host(`example.com`) && (Path(`/.powgate`) || PathPrefix(`/.powgate/`))"
      priority: 10000   # before every other router, however long its rule is
      service: powgate
      tls: *tls

  middlewares:
    forget-made-up-headers:
      headers:
        customRequestHeaders:   # an empty value deletes the header
          # Traefik says in these two what it asks about, and would keep those of a visitor who
          # comes through a CDN.
          X-Forwarded-Uri: ""
          X-Forwarded-Method: ""
          # Some applications take these two for the URL, which powgate has not judged then.
          X-Original-Url: ""
          X-Rewrite-Url: ""
    ask-powgate:
      forwardAuth:
        address: "http://127.0.0.1:8081/"
        trustForwardHeader: true     # tell powgate what the entry point knows about the visitor
        maxResponseBodySize: 65536   # powgate's pages have 2 KB

  services:
    example:
      loadBalancer:
        servers: [{ url: "http://127.0.0.1:3000" }]
    powgate:
      loadBalancer:
        servers: [{ url: "http://127.0.0.1:8080" }]
```

**Never leave out the first middleware.** Traefik tells powgate method and URL in
`X-Forwarded-Method` and `X-Forwarded-Uri`. With `trustForwardHeader: true`, it only sets
them if the request does not have them yet. Usually it does not: Traefik's entry point
deletes `X-Forwarded-*` headers of visitors. But not those of the peers in
`forwardedHeaders.trustedIPs`, such as your CDN, and a CDN may pass on what a visitor has made
up. A visitor who sends `X-Forwarded-Uri: /webhooks/x` with a request for `/` would then have
powgate judge `/webhooks/x`, perhaps a `pass` route, while the application gets `/`: that is a
way around the gate, and powgate cannot notice it. The middleware deletes both headers, so
that Traefik sets them itself. Use it even without a CDN: nobody will think of it on the day
you add one.

**The router `powgate` needs your hosts, and the same `tls` as your site.** For a router
without a host, Traefik always assumes its default TLS options. If your site has others
(`tls.options`, or `http.tls.options` of the entry point), Traefik answers everything under
`/.powgate/` with `421 Misdirected Request`: visitors see the challenge, but cannot solve it.
Without TLS, or if no router has such options, the rule can do without the hosts, and then one
router is enough for all sites:
``Path(`/.powgate`) || PathPrefix(`/.powgate/`)``.

**What looks at answers belongs behind `ask-powgate`**, such as `errors`, `retry` and
`circuitBreaker`. In front of it, `errors` would put its own page in the place of the
challenge, which is a `503`, and `retry` would ask several times.

Traefik drops offers of `h2c` by itself, so there is nothing to do about them.

### Labels

The same as labels of powgate's container; the line for the entry point stays in the static
configuration. Every application then only needs
`traefik.http.routers.<name>.middlewares=powgate`, and its host in the rule here:

```yaml
# compose.yaml, for the service powgate
labels:
  # Otherwise Traefik forgets all of this while powgate is stopped, and your sites answer 404.
  - "traefik.docker.allownonrunning=true"
  # For the same hosts and with the same "tls" as your sites: otherwise Traefik can answer 421.
  - "traefik.http.routers.powgate.rule=Host(`example.com`) && (Path(`/.powgate`) || PathPrefix(`/.powgate/`))"
  - "traefik.http.routers.powgate.priority=10000"
  - "traefik.http.routers.powgate.tls=true"
  - "traefik.http.services.powgate.loadbalancer.server.port=8080"
  # Nobody but Traefik may say what it asks about, and no header may stand in for the URL.
  - "traefik.http.middlewares.powgate-forget.headers.customrequestheaders.X-Forwarded-Uri="
  - "traefik.http.middlewares.powgate-forget.headers.customrequestheaders.X-Forwarded-Method="
  - "traefik.http.middlewares.powgate-forget.headers.customrequestheaders.X-Original-Url="
  - "traefik.http.middlewares.powgate-forget.headers.customrequestheaders.X-Rewrite-Url="
  - "traefik.http.middlewares.powgate-ask.forwardauth.address=http://powgate:8081/"
  - "traefik.http.middlewares.powgate-ask.forwardauth.trustforwardheader=true"
  - "traefik.http.middlewares.powgate-ask.forwardauth.maxresponsebodysize=65536"
  - "traefik.http.middlewares.powgate.chain.middlewares=powgate-forget,powgate-ask"
```

### More about Traefik

- The router `powgate` has to match wherever your applications can be reached, or
  `/.powgate/` is not found there and nobody can solve a challenge. A router with `tls` only
  takes HTTPS, and one without it only HTTP. If the entry point sets `http.tls`, leave `tls` out
  of both routers.
- `trustForwardHeader: false` would set all of these headers anew, too. But it is deprecated,
  and behind a CDN every visitor would have the address of the CDN.
- `maxResponseBodySize`: Traefik recommends a limit, and makes a `401` of an answer that is
  larger.
- Leave `preserveRequestMethod` and `forwardBody` off. powgate needs neither. If powgate
  closes a connection just when Traefik uses it, for example because powgate restarts, Traefik
  repeats a check on a new one, but only a `GET` without a body.
- If you set `authRequestHeaders`, powgate only sees the headers in that list. It needs
  `Cookie`, `User-Agent`, `Accept`, `Accept-Language` and `Sec-Fetch-Mode`.
- Do not put the two middlewares on the entry point: they would then also apply to
  `/.powgate/`, and nobody could solve a challenge.

## Caddy

```caddyfile
# /etc/caddy/Caddyfile

# The question, and what belongs to it. Every block that leads to an application imports this.
(ask-powgate) {
	forward_auth 127.0.0.1:8081 {
		uri /
		# powgate answers at once. Without a limit, a powgate that hangs would keep visitors
		# waiting for ever.
		transport http {
			response_header_timeout 5s
		}
	}
	# Some applications take these two for the URL, which powgate has not judged then.
	request_header -X-Original-URL
	request_header -X-Rewrite-URL
	# Only a WebSocket may make something else of a connection. In one with HTTP/2 (h2c), a
	# visitor could send requests that nobody asks about.
	@no_websocket not vars_regexp {header.Upgrade} (?i)^websocket$
	request_header @no_websocket -Upgrade
}

example.com {
	# powgate's own paths, without a check, because visitors need them to get through one.
	@powgate path /.powgate /.powgate/*
	handle @powgate {
		reverse_proxy 127.0.0.1:8080
	}

	# Everything else, so that nothing can be forgotten.
	handle {
		import ask-powgate
		reverse_proxy 127.0.0.1:3000 {
			header_up X-Real-IP {client_ip}
		}
	}
}
```

Caddy always sets `X-Forwarded-Method` and `X-Forwarded-Uri` itself, whatever a visitor sends.
If you add a `handle` for some paths, write it after the one for `@powgate`, and import
`ask-powgate` into it as well.

**Nothing may change the path before the check.** powgate has to judge the URL that the
visitor has asked for, because your `routes` are written for these URLs. Caddy does not run
directives in the order in which you write them: `rewrite`, `uri` and `try_files` come before
`forward_auth`, and in a `handle_path` the prefix is gone from the start. If you need one of
them, put everything into a `route` block, which keeps the order:

```caddyfile
# /etc/caddy/Caddyfile, in the block of example.com
handle /shop/* {
	route {
		import ask-powgate
		uri strip_prefix /shop
		reverse_proxy 127.0.0.1:3000 {
			header_up X-Real-IP {client_ip}
		}
	}
}
```

**`handle_errors` has to ask, too, if it leads to an application.** A powgate that is down is
an error like any other. A block such as `handle_errors { reverse_proxy 127.0.0.1:3001 }`, for
an older server that takes over, would let everybody in at that moment. Import `ask-powgate`
there as well: then it takes over for the application, but not for powgate.

**`intercept` belongs into a `handle` block**, next to `import ask-powgate`. There, Caddy runs
it after the check. Around the `handle` blocks, it would take powgate's challenge, which is a
`503`, for an error of the application, and show something else instead.

## Nginx

`auth_request` is a module that the official packages and images contain
(`--with-http_auth_request_module`). It only understands "yes" and "no" and throws the page
away that powgate would show. So powgate describes the page in a header, `X-Powgate-Answer`,
and Nginx fetches it with a second request.

```nginx
# /etc/nginx/powgate.conf
# Every location that leads to powgate includes this file.

# What powgate has to know about a visitor. If the three locations did not say the same,
# powgate would refuse the solutions of its own challenges.
proxy_set_header Host              $host;
proxy_set_header X-Forwarded-Host  $host;
proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;

# Nobody may answer in powgate's place: an error page of your site with "=200", or a cached
# answer, would be a yes. A location that has an error_page of its own takes over none from
# outside, so here is one that never applies.
error_page             599 /;
proxy_intercept_errors off;
proxy_cache            off;

# Keep the connections open, and give up soon: powgate answers at once, or it is down.
proxy_http_version    1.1;
proxy_set_header      Connection "";
proxy_connect_timeout 3s;
proxy_read_timeout    5s;
```

```nginx
# /etc/nginx/conf.d/example.com.conf

upstream powgate       { server 127.0.0.1:8080; keepalive 8; }
upstream powgate_check { server 127.0.0.1:8081; keepalive 8; }

map $http_upgrade $connection_upgrade { default upgrade; "" ""; }

server {
    listen 443 ssl;
    server_name example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    # Ask powgate about everything: every location takes over these lines. powgate says 200, or
    # 401 and which page to show instead.
    auth_request     /powgate-check;
    auth_request_set $powgate_answer $upstream_http_x_powgate_answer;
    error_page 401 = @powgate;
    # Nginx asks again whenever it goes on in another location, for example after try_files. This
    # remembers a yes, so that every request counts once.
    auth_request_set $powgate_status "$powgate_status$upstream_status";

    # Some applications take these two for the URL, which powgate has not judged then.
    if ($http_x_original_url != "") { return 400; }
    if ($http_x_rewrite_url != "") { return 400; }
    # Only a WebSocket may make something else of a connection. In one with HTTP/2 (h2c), a
    # visitor could send requests that nobody asks about.
    if ($http_upgrade !~* "^(websocket)?$") { return 400; }
    # A "rewrite" of your site must not touch the ways to powgate: keep it below this line.
    if ($uri ~ "^/(powgate-check$|\.powgate/)") { break; }

    # Your site.
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host       $host;
        proxy_set_header X-Real-IP  $remote_addr;
        # Before Nginx 1.23, the "if" above only see the first line of a header, and a second one
        # would get through. Then every location that leads to an application needs these.
        proxy_set_header X-Original-URL "";
        proxy_set_header X-Rewrite-URL  "";
        # For WebSockets.
        proxy_http_version 1.1;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
    }

    # The question. $request_uri is what the visitor has sent, and not what Nginx makes of it.
    location = /powgate-check {
        internal;
        if ($powgate_status = 200) { return 204; }  # asked already, see above
        proxy_pass http://powgate_check/;
        include    /etc/nginx/powgate.conf;
        proxy_set_header X-Original-URI    $request_uri;
        proxy_set_header X-Original-Method $request_method;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
    }

    # The page of a request that powgate has refused.
    location @powgate {
        auth_request off;
        if ($powgate_answer = "") { return 401; }  # not powgate's, but for example a password's
        proxy_pass http://powgate;
        include    /etc/nginx/powgate.conf;
        proxy_set_header X-Powgate-Answer $powgate_answer;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
    }

    # powgate's own paths, without a check, because visitors need them to get through one. "^~"
    # puts them before every location with a regular expression, such as one for *.js.
    location ^~ /.powgate/ {
        auth_request off;
        proxy_pass http://powgate;
        include    /etc/nginx/powgate.conf;
        proxy_set_header X-Powgate-Answer "";
    }
}
```

- **A location with an `error_page` of its own** takes over none from the `server` block. Repeat
  `error_page 401 = @powgate;` there, or its visitors see a bare `401` instead of the challenge.
  Leave out any other `error_page` for `401`: of several in the same block Nginx takes the first,
  and if that is one of your site, visitors see its page instead of the challenge.
- **Do not send a `400` to a named location** (`error_page 400 = @name;`). Nginx would go on
  there with a request that the first three `if` have just refused.
- **Never use `satisfy any` here.** powgate's yes would then open what a password protects.
  Without it, both have to agree, which is what you want.
- **A location has only one `auth_request`.** If you use one of your own for a login, powgate
  does not protect that location.
- **Files that Nginx has itself** are behind the gate as well. If nobody attacks them, they can
  do without: `auth_request off;`. Do that for `/.well-known/acme-challenge/`, if you have it, or
  your certificate cannot be renewed while the gate is closed.
- **Without TLS**, a few clients offer `h2c` or other protocols by themselves, such as
  `curl --http2` and Java's `HttpClient`, and get a `400` from the third `if`.
- **If powgate runs in a container**, give it a fixed address, too, as the example does. Or
  reload Nginx whenever the container has been created anew, for example by an update: Nginx
  looks up the name of powgate only when it starts, and at another address it does not find it,
  so that every request ends with a `500`.
- Nginx reads the body of a refused upload to its end (up to `client_max_body_size`) before it
  fetches the page. powgate gets none of it.

## Behind a CDN

As in the data path, powgate has to know which hops to believe about the address of a
visitor. Otherwise all visitors of a CDN are one client, share its limits and are challenged
together. So the networks of the CDN belong into two places:

- in the proxy, so that it passes on what the CDN says: `forwardedHeaders.trustedIPs` of
  Traefik's entry point, or `trusted_proxies` in Caddy's `servers` options (Nginx passes the
  header on in any case);
- in powgate's `trusted_proxies`, next to the address of the proxy.

Whoever has an address in these networks can claim to be any visitor, so list those of the
CDN and nothing broader. They could also ask powgate about requests, if they got to
`forward_auth.listen`: one more reason to let nobody but the proxy connect to it. And with
Traefik, do not forget [the middleware](#traefik) that deletes made-up headers.

## Several sites

One powgate can answer for all sites of a proxy. Every host then needs the route for
`/.powgate/`, because the challenge is solved on the site that shows it. With Traefik, its rule
lists them all, ``(Host(`a.example`) || Host(`b.example`)) && (...)``, and hosts with other TLS
options get a router of their own. With Nginx, every `server` block needs the lines from
`auth_request` to `break` and the three locations: put them into a file, and include it. Two
things to know:

- **The sites share the levels.** An attack on one of them that closes the gate for everyone
  closes it for the visitors of all. A flood from a single network only concerns that network,
  as ever.
- **A cookie is good for one host.** Whoever visits two sites while the gate is closed solves
  two challenges.

If you want separate levels, thresholds or routes, run one powgate for each site. It needs
little: a few megabytes of memory while nothing happens.

`routes` match paths and do not know hosts, so `/api/` is the `/api/` of every site.

## Check your setup

Do this after every change of the proxy's configuration. Close the gate for a moment, and look
at the site from outside:

```sh
curl -X PUT --data always http://127.0.0.1:9090/mode

curl -i -H 'Accept: text/html' https://example.com/            # 503 and the challenge
curl -i -X POST https://example.com/                           # 429
curl -i https://example.com/.powgate/challenge.js              # 200
# A pass route of yours instead of /webhooks/x. All of these must be 503, not your page:
curl -i -H 'Accept: text/html' -H 'X-Forwarded-Uri: /webhooks/x' https://example.com/
curl -i -H 'Accept: text/html' -H 'X-Original-URI: /webhooks/x' https://example.com/

curl -X PUT --data auto http://127.0.0.1:9090/mode
```

Then stop powgate, and ask for a page, for a picture and for a `pass` route. Each has to end
with a `500` or a `502`, and never with something of your site. Last, compare `/metrics` before
and after you have asked for one page: `powgate_requests_total` has to grow by one.

A browser solves the challenge by itself and shows the page. If it does not work:

| What you see | What is wrong |
|-|-|
| `403` for every request | The address of the proxy is not in `trusted_proxies`. The log names it, unless it is a public address; `powgate_requests_total` has `outcome="forbidden"`. |
| `400` for every request, with Nginx `500` | The proxy does not describe its requests as `forward_auth.proxy` says. The log says which header is missing. |
| `500` for every request with Traefik and Nginx, `502` or `504` with Caddy | The proxy cannot reach powgate. Is it running, and does the proxy ask at the address in `forward_auth.listen`? (Nginx names the status of the check in its error log, here `502` or `504`.) |
| `404` for every request | Traefik with [labels](#labels): powgate has no container, or a stopped one without `allownonrunning`, or two with different labels. |
| `421` for everything under `/.powgate/` | Traefik: the router `powgate` has other TLS options than your site. It needs [the hosts of your site and the same `tls`](#traefik). |
| A challenge page without style that never ends | The proxy does not send `/.powgate/` to `listen`, or asks about it. The log says so. |
| The challenge comes back after it was solved | powgate learns another host or another address of the visitor in the check than at `/.powgate/verify`. Or the browser does not keep the cookie: see `cookie.name` in [CONFIG.md](CONFIG.md#cookie). |
| An error page of your site instead of the challenge | Traefik: `errors` stands in front of `ask-powgate`. Caddy: `intercept` stands around the `handle` blocks. |
| `401` instead of the challenge | Traefik: `maxResponseBodySize` is too small. Nginx: `error_page 401 = @powgate;` is missing, perhaps because the location has an `error_page` of its own, or stands below another one for `401`. |
| Every page counts twice | Nginx: the line with `$powgate_status` is missing. |
| All visitors are challenged together | powgate sees one address for all of them: see [Behind a CDN](#behind-a-cdn). |

`/metrics` counts what became of the checks: `powgate_requests_total` with
`outcome="allowed"`, `"challenged"` and so on. The alert about connections in
[`examples/compose/alerts.yml`](../examples/compose/alerts.yml) needs a twin here, with
`powgate_check_connections` and `powgate_check_connections_limit`.

## Older versions

What the setups above need, and what it means if your version does not have it:

| | Since | Before |
|-|-|-|
| Traefik drops offers of `h2c` | v3.7.13, v2.11.57 | If your application accepts them, visitors can get around the gate. |
| Traefik: `aliasHeadersStrategy` | v3.7.12, v2.11.56 | If your application reads `X_Original_URL` as `X-Original-URL`, add every spelling with underscores to `forget-made-up-headers`. |
| Traefik: `maxResponseBodySize` | v3.6.9, v2.11.38 | Leave it out. |
| Traefik: `traefik.docker.allownonrunning` | v3.6.0 | Your sites answer `404` while powgate is stopped. |
| Caddy drops headers with underscores in their names, and those with dots, which PHP reads the same way | v2.11.4, dots v2.11.5 | If your application reads `X_Original_URL` or `X.Original.URL` as `X-Original-URL`, add a `request_header` for every such spelling to `(ask-powgate)`. |
| Nginx: `$http_x_original_url` has all lines of the header, and not only the first | v1.23.0 | Put the lines about `X-Original-URL` and `X-Rewrite-URL` in `location /` into every other location that leads to an application, too. With `fastcgi_pass`, they are `fastcgi_param HTTP_X_ORIGINAL_URL "";` and `fastcgi_param HTTP_X_REWRITE_URL "";`. A location that has such lines of its own takes over none from the `server` block, so repeat those there. |

The setup for Nginx has been tested with 1.18 and later.
