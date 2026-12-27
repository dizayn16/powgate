# Attack a website and watch powgate protect it

[powgate](../../README.md) sits in front of a website. On a normal day, nobody notices
it. When the traffic starts to look like an attack, it closes a gate: before a browser
gets a page, it has to solve a small puzzle. For a person, that is one short pause. A
program that only fires off requests does not get in at all, and one that can solve the
puzzles pays for every pass with computing time. When things calm down, the gate opens
again by itself.

This demo puts a small website, powgate and two attackers on your computer. All you need
is [Docker](https://docs.docker.com/get-started/get-docker/) with Docker Compose, which
is part of Docker Desktop.

## Start it

```sh
git clone https://github.com/dizayn16/powgate.git
cd powgate/examples/compose
docker compose up
```

The first start takes a few minutes, because powgate is compiled from its source code.
(powgate then warns that no secret is configured. That is fine here.) When the messages
stop, open <http://localhost:8080>.

The page asks its server a question every second and draws what happened in the last
minute:

- **Your browser asks** gets a bar for every answer. As long as the bars keep coming, the
  site works for you.
- **Requests that reach the server** shows what the website has to deal with, from you
  and from everybody else. Right now that is one request per second: yours.

Open a second terminal in the same directory for the attacks, and place it so that you
can still see the page. Browsers slow down pages that nobody can see, which leaves gaps
between the bars.

## Attack 1: one noisy client

```sh
docker compose run --rm flood
```

One client sends 300 requests per second for 30 seconds. The terminal shows what it gets
back, second by second: the page for a moment, and then nothing but puzzles.

On the page, you see a short peak and then your one request per second again, although
the attack is still running. Your own bars go on without a gap. All those requests come
from one place, so powgate closes the gate for that place only.

## Attack 2: a swarm

```sh
docker compose run --rm swarm
```

Now a hundred networks take part, and each of them sends only two requests per second.
None stands out, but together they are far too many. powgate cannot tell friend from foe
any more, so it closes the gate for everybody, and that includes you:

1. After two or three seconds, the page reloads by itself, and for a moment you see
   powgate's own page: "Just a moment…".
2. Your browser solves the puzzle, usually in less than a second, and gets a pass.
3. You are back, and the page notes when that was and how long it took.

The swarm goes on for 45 seconds, but neither you nor the website notice any more of it.
About 15 seconds after it has ended, the gate is open again.

Your pass is good for half an hour, so another swarm will not bother you at all. To see
the puzzle again, open the page in a private window while a swarm is running.

## Watch the gate

```sh
docker compose run --rm watch
```

This prints the state of the gate every second, until you press Ctrl+C. Level 0 means
that the gate is open, level 1 that it is closed for everybody. The two rates are
averages of the last five seconds. This is the beginning of a swarm:

```text
level  requests/s   stopped/s  gate
    0         3.8         0.0  open
    0        43.8         0.0  open
    1        84.2         0.0  closed: a puzzle of 20 bits, then a pass
    1       123.8        39.8  closed: a puzzle of 20 bits, then a pass
    1       164.2        80.2  closed: a puzzle of 20 bits, then a pass
```

powgate also writes a line into the first terminal whenever the level changes.

## Watch it in Prometheus

[Prometheus](https://prometheus.io/) records what programs count and draws graphs of it.
The demo starts without it, because it is another download of about 120 MB. Add it while
the demo is running:

```sh
docker compose up --wait prometheus
```

Now run an attack and open these two pages. Reload them to see the latest numbers:

- [The requests by what became of them](http://localhost:9090/query?g0.expr=sum%20by%20%28outcome%29%20%28rate%28powgate_requests_total%5B10s%5D%29%29%20%3E%200&g0.tab=graph&g0.range_input=5m).
  "forwarded" reached the website, "challenged" got a puzzle instead.
- [The alerts](http://localhost:9090/alerts). During a swarm, "PowgateGateClosed" is
  pending: it only fires when the gate has been closed for a whole minute. Start a second
  swarm right after the first one to see that.

The alerts are in [`alerts.yml`](alerts.yml), as a start for your own site.

## See what happens without powgate

Change `mode: auto` to `mode: off` in [`powgate.yaml`](powgate.yaml), run
`docker compose restart powgate`, and attack again. Now every request reaches the
website, for as long as the attack lasts. Change it back and restart powgate to switch
it on again.

The website survives that as well, because these attacks are small on purpose. Real ones
are not, and some real attackers can solve puzzles.
[Threat model and limitations](../../README.md#threat-model-and-limitations) says what
powgate can do about them and what it cannot.

`mode: observe` is something in between: every request reaches the website, but powgate
goes on counting, and `watch` tells what it would do now. On a real site,
[start with that](../../README.md#observe-first-then-protect).

## Stop and clean up

Press Ctrl+C in both terminals, then run:

```sh
docker compose --profile metrics down --rmi all
```

This removes the containers, the networks and the images. (`--profile metrics` is there
for Prometheus, which would go on running otherwise.) Docker still keeps the
intermediate results of the build. `docker builder prune` deletes them, but for all your
projects at once.

## How it is built

```text
                      flood
                        |
your browser -------- Caddy -------- powgate -------- website
                                        |
                                      swarm
```

| File                               | What it is                                         |
|------------------------------------|----------------------------------------------------|
| [`compose.yaml`](compose.yaml)     | the containers and the networks between them       |
| [`Caddyfile`](Caddyfile)           | Caddy, the web server that visitors connect to     |
| [`powgate.yaml`](powgate.yaml)     | powgate's configuration                            |
| [`app/`](app)                      | the website: one page and a few lines of Python    |
| [`attack.py`](attack.py)           | the two attackers                                  |
| [`watch.py`](watch.py)             | asks powgate about the state of its gate           |
| [`prometheus.yml`](prometheus.yml) | tells Prometheus where powgate's metrics are       |
| [`alerts.yml`](alerts.yml)         | three alerts on these metrics                      |

- **The attacks stay on your computer.** The attackers run in networks without a way
  out, and `attack.py` has no option for a target: it stops at once if anything but this
  website answers. The website and Prometheus only accept connections from the computer
  itself.
- **You and the attackers live in different networks.** powgate treats the addresses of
  one network (a `/24`, for example `10.213.2.0` to `10.213.2.255`) as one group, because
  an attacker often has many addresses next to each other. That is why every network in
  `compose.yaml` has its own fixed range.

### Do not copy this to a real site

"DEMO ONLY" marks the settings that only make sense here, most of them in
`powgate.yaml`. One of them would be dangerous elsewhere: **the swarm is in
`trusted_proxies`.** One computer does not have a hundred networks, so this container may
claim that its requests come from a hundred different places, and powgate believes it. On
a real site, that list contains the address of your own front proxy and nothing else,
because whoever is on it can pose as any visitor.

The [main README](../../README.md#quick-start) shows how to set up powgate for a real
site.

## If something does not work

- **Something else uses port 8080:** create a file named `.env` in this directory with
  the line `DEMO_PORT=8090`, start the demo again and open <http://localhost:8090>. For
  port 9090, the one of Prometheus, the line is `PROMETHEUS_PORT=9095`.
- **"Pool overlaps with other one on this address space":** another Docker network uses
  one of the ranges that begin with `10.213`. `compose.yaml` says what to change.
- **You updated the repository, but the demo is still the old one:** start it with
  `docker compose up --build`.
