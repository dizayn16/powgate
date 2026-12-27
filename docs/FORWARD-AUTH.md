# powgate beside your proxy (forward auth)

Normally powgate stands in the data path: front proxy → powgate → application. It can also
stand beside the front proxy. Then the proxy asks powgate about every request ("forward
auth", or `auth_request` in Nginx), and passes the request on to the application itself if
powgate has nothing against it. Visitors see the same: nothing at all until there is an
attack, and then the challenge.

This guide has the complete setups for [Traefik](#traefik), [Caddy](#caddy) and
[Nginx](#nginx). Each of them is also in [`examples/forward-auth`](../examples/forward-auth)
as a Docker Compose file that you can start and try; CI runs them with the real proxies.

- [Which of the two](#which-of-the-two)
- [How it works](#how-it-works)
- [powgate](#powgate)
- [Traefik](#traefik)
- [Caddy](#caddy)
- [Nginx](#nginx)
- [Behind a CDN](#behind-a-cdn)
- [Several sites](#several-sites)
- [Check your setup](#check-your-setup)

## Which of the two

**Put powgate into the data path if you can.** There it sees what the application answers,
bounds what is open at the same time, and nothing gets around it. Choose the setup beside the
proxy if you cannot or do not want to: for example, if a Traefik already has a dozen
applications behind it, and you do not want one more hop in front of each.

This is what powgate cannot do beside a proxy:

| | In the data path | Beside a proxy |
|-|-|-|
| Challenges, rate limits, `pass` routes, levels by request rate, mode `observe` | yes | yes |
| Levels by the rate of `404`s (`not_found_per_sec`), against scanners | yes | no: powgate does not see the answers |
| Caps on requests in flight and on WebSocket connections | yes | no: they are between the proxy and the application |
| Timeouts for slow uploads and for an application that does not answer | yes | no: set them in the proxy |
| The application never sees powgate's cookie | yes | no: it arrives with the other cookies, and can be ignored |
| Headers that a visitor makes up (`X-Forwarded-User`, `X-Original-URL`, ...) are removed from the request to the application | yes | no: that is up to the proxy |
| Requests that the proxy does not ask about | there are none | not protected and not counted |

**If powgate is down, no request gets through in either setup**, not even one for a `pass`
route. Beside a proxy, visitors then get a `500` from Traefik and Nginx, and a `502` from
Caddy; CI stops powgate to check that. They get it at once if the proxy can tell that nobody
is there. If powgate's host does not react at all, the proxy waits before it gives up:
Traefik up to 30 seconds, Caddy up to 3, and Nginx up to 3 in [the setup below](#nginx).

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
decides about it as it does in the data path. [PROTOCOL.md](PROTOCOL.md#711-checks-of-a-front-proxy-forward-auth)
has the details.

Three things make this safe, and all of them are up to the setup of the proxy:

1. **The proxy asks about everything.** The route with the check is the default, and the only
   route without one is `/.powgate/`, which leads to powgate and nowhere else.
2. **The proxy itself says what it asks about.** Whatever a visitor sends in the headers for
   method and URL must not get to powgate.
3. **Only the proxy can ask.** powgate answers the peers in `trusted_proxies`, and nobody
   else should be able to connect to `forward_auth.listen` in the first place.

## powgate

Replace `upstream` in powgate's configuration:

```yaml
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

With the file provider:

```yaml
http:
  routers:
    example:
      rule: "Host(`example.com`)"
      # In this order, and before any middleware that changes the path.
      middlewares: [forget-made-up-headers, ask-powgate]
      service: example
      tls: {}

    # For all sites at once, so with the same "tls" and entry points as their routers.
    powgate:
      rule: "Path(`/.powgate`) || PathPrefix(`/.powgate/`)"
      priority: 10000   # before every other router, however long its rule is
      service: powgate
      tls: {}

  middlewares:
    forget-made-up-headers:
      headers:
        customRequestHeaders:   # an empty value deletes the header
          X-Forwarded-Uri: ""
          X-Forwarded-Method: ""
    ask-powgate:
      forwardAuth:
        address: "http://127.0.0.1:8081/"
        trustForwardHeader: true
        maxResponseBodySize: 65536

  services:
    example:
      loadBalancer:
        servers: [{ url: "http://127.0.0.1:3000" }]
    powgate:
      loadBalancer:
        servers: [{ url: "http://127.0.0.1:8080" }]
```

The same as labels of the powgate container; every application then needs only
`traefik.http.routers.<name>.middlewares=powgate`:

```yaml
labels:
  - "traefik.http.routers.powgate.rule=Path(`/.powgate`) || PathPrefix(`/.powgate/`)"
  - "traefik.http.routers.powgate.priority=10000"
  - "traefik.http.routers.powgate.tls=true"
  - "traefik.http.services.powgate.loadbalancer.server.port=8080"
  - "traefik.http.middlewares.powgate-forget.headers.customrequestheaders.X-Forwarded-Uri="
  - "traefik.http.middlewares.powgate-forget.headers.customrequestheaders.X-Forwarded-Method="
  - "traefik.http.middlewares.powgate-ask.forwardauth.address=http://powgate:8081/"
  - "traefik.http.middlewares.powgate-ask.forwardauth.trustforwardheader=true"
  - "traefik.http.middlewares.powgate-ask.forwardauth.maxresponsebodysize=65536"
  - "traefik.http.middlewares.powgate.chain.middlewares=powgate-forget,powgate-ask"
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

More about the options:

- The router `powgate` has to match wherever your applications can be reached, or
  `/.powgate/` is not found there and nobody can solve a challenge. A router with `tls` only
  takes HTTPS, and one without it only HTTP, unless its entry point sets `http.tls`: then
  leave `tls` out.
- `trustForwardHeader: false` would set all of these headers anew, too. But it is deprecated,
  and behind a CDN every visitor would have the address of the CDN.
- `maxResponseBodySize`: Traefik recommends a limit, and makes a `401` of an answer that is
  larger. powgate's pages have about 2 KB.
- Leave `preserveRequestMethod` and `forwardBody` off. powgate needs neither. If powgate
  closes a connection just when Traefik uses it, for example because powgate restarts, Traefik
  repeats a check on a new one, but only a `GET` without a body.
- If you set `authRequestHeaders`, powgate only sees the headers in that list. It needs
  `Cookie`, `User-Agent`, `Accept`, `Accept-Language` and `Sec-Fetch-Mode`.
- Do not put the two middlewares on the entry point: they would then also apply to
  `/.powgate/`, and nobody could solve a challenge.

## Caddy

```caddyfile
example.com {
	@powgate path /.powgate /.powgate/*
	handle @powgate {
		reverse_proxy 127.0.0.1:8080
	}

	handle {
		forward_auth 127.0.0.1:8081 {
			uri /
		}
		reverse_proxy 127.0.0.1:3000
	}
}
```

Caddy always sets `X-Forwarded-Method` and `X-Forwarded-Uri` itself, whatever a visitor sends.
If you add a `handle` for some paths, write it after the one for `@powgate`, and put a
`forward_auth` into it as well.

**Nothing may change the path before the check.** powgate has to judge the URL that the
visitor has asked for, because your `routes` are written for these URLs. Caddy does not run
directives in the order in which you write them: `rewrite`, `uri` and `try_files` come before
`forward_auth`, and in a `handle_path` the prefix is gone from the start. If you need one of
them, put everything into a `route` block, which keeps the order:

```caddyfile
handle /shop/* {
	route {
		forward_auth 127.0.0.1:8081 {
			uri /
		}
		uri strip_prefix /shop
		reverse_proxy 127.0.0.1:3000
	}
}
```

## Nginx

`auth_request` is a module that the official packages and images contain
(`--with-http_auth_request_module`). It only understands "yes" and "no" and throws the page
away that powgate would show. So powgate describes the page in a header, `X-Powgate-Answer`,
and Nginx fetches it with a second request.

In a file of its own, for example `/etc/nginx/powgate.conf`:

```nginx
# What powgate has to know about a visitor.
proxy_set_header Host              $host;
proxy_set_header X-Forwarded-Host  $host;
proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;

# Keep the connection to powgate open, and give up soon if powgate is down.
proxy_http_version    1.1;
proxy_set_header      Connection "";
proxy_connect_timeout 3s;
```

In the `http` block:

```nginx
upstream powgate       { server 127.0.0.1:8080; keepalive 8; }
upstream powgate_check { server 127.0.0.1:8081; keepalive 8; }

server {
    listen 443 ssl;
    server_name example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    location / {
        auth_request     /powgate-check;
        auth_request_set $powgate_answer $upstream_http_x_powgate_answer;
        error_page 401 = @powgate;

        proxy_pass http://127.0.0.1:3000;
        # ... and whatever your application needs
    }

    # The question.
    location = /powgate-check {
        internal;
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
        proxy_pass http://powgate;
        include    /etc/nginx/powgate.conf;
        proxy_set_header X-Powgate-Answer $powgate_answer;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_intercept_errors off;
    }

    # powgate's own paths. "^~" puts them before locations with a regular expression.
    location ^~ /.powgate/ {
        auth_request off;
        proxy_pass http://powgate;
        include    /etc/nginx/powgate.conf;
        proxy_set_header X-Powgate-Answer "";
    }
}
```

- **All three locations that lead to powgate include the same file.** powgate must learn the
  same host and the same address in each of them, or it refuses the solution of its own
  challenge, again and again. And a location with a `proxy_set_header` of its own takes over
  none from outside: without the file, the headers of the visitor would get through to
  powgate.
- Nginx looks up the name of powgate only when it starts. If powgate runs in a container, give
  it a fixed address, too, as the example does. Or reload Nginx whenever the container has been
  created anew, for example by an update: at another address, Nginx does not find it, and every
  request ends with a `500`. And do not leave out `proxy_connect_timeout`: while the container
  is stopped, nobody is at its address, and every request could wait for 60 seconds, the default.
- Use `$request_uri` for `X-Original-URI`, which is what the visitor has sent. `$uri` is what
  Nginx makes of it, already decoded.
- Do not leave out `^~`. Otherwise a location like `~ \.(js|css)$` would take the script and
  the style sheet of the challenge page away from powgate.
- If you have several locations, each needs the first three lines. You can also write these
  once into the `server` block: that is what `auth_request off` is for.
- `proxy_intercept_errors off` in `@powgate` keeps an error page of your own from replacing
  the challenge.
- `error_page 401` catches every `401` that Nginx itself makes in that location, also that of
  `auth_basic`, and with `proxy_intercept_errors on` that of your application. The visitor
  then gets a `404` from powgate instead of the question for a password. Do not combine these
  with the check in the same location.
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
`/.powgate/`, because the challenge is solved on the site that shows it. Two things to know:

- **The sites share the levels.** An attack on one of them that closes the gate for everyone
  closes it for the visitors of all. A flood from a single network only concerns that network,
  as ever.
- **A cookie is good for one host.** Whoever visits two sites while the gate is closed solves
  two challenges.

If you want separate levels, thresholds or routes, run one powgate for each site. It needs
little: a few megabytes of memory while nothing happens.

`routes` match paths and do not know hosts, so `/api/` is the `/api/` of every site.

## Check your setup

Close the gate for a moment, and look at the site from outside:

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

A browser solves the challenge by itself and shows the page. If it does not work:

| What you see | What is wrong |
|-|-|
| `403` for every request | The address of the proxy is not in `trusted_proxies`. The log names it, unless it is a public address; `powgate_requests_total` has `outcome="forbidden"`. |
| `400` for every request, with Nginx `500` | The proxy does not describe its requests as `forward_auth.proxy` says. The log says which header is missing. |
| `500` for every request with Traefik and Nginx, `502` with Caddy | The proxy cannot reach powgate. Is it running, and does the proxy ask at the address in `forward_auth.listen`? (Nginx names the status of the check in its error log, here `502` or `504`.) |
| A challenge page without style that never ends | The proxy does not send `/.powgate/` to `listen`, or asks about it. The log says so. |
| The challenge comes back after it was solved | powgate learns another host or another address of the visitor in the check than at `/.powgate/verify`. Or the browser does not keep the cookie: see `cookie.name` in [CONFIG.md](CONFIG.md#cookie). |
| `401` instead of the challenge | Traefik: `maxResponseBodySize` is too small. Nginx: `error_page 401` is missing. |
| `404` with `{"error":"not_found"}` instead of the challenge | Nginx: `X-Powgate-Answer` does not arrive in `@powgate`. |
| All visitors are challenged together | powgate sees one address for all of them: see [Behind a CDN](#behind-a-cdn). |

`/metrics` counts what became of the checks: `powgate_requests_total` with
`outcome="allowed"`, `"challenged"` and so on. The alert about connections in
[`examples/compose/alerts.yml`](../examples/compose/alerts.yml) needs a twin here, with
`powgate_check_connections` and `powgate_check_connections_limit`.
