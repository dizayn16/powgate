# Benchmarks

What powgate costs while nothing is challenged, and how it reacts to two kinds of attack.
One command measures all of it and needs no other tools:

```sh
cargo run --release --example loadgen -- all
```

It starts powgate in front of a trivial application, and plays the trusted front proxy, so
that its requests can come from any number of client networks. The comment at the top of
[`examples/loadgen.rs`](../examples/loadgen.rs) describes the scenarios and how to read the
numbers. In short:

- Load generator, powgate and application share the cores of one machine. So the
  throughput is a lower bound, and there is no network in the latencies.
- With one connection, the difference between the two lines is what powgate adds to a
  request. With 32 connections, most of the latency is time spent waiting for each other.
- Compare results of one machine with each other, not with those of another one.

## Results

Apple M5 with 10 cores, macOS 27.3.1, Rust 1.100.1, 27 December 2026. Nothing else
was running. The code is that of v0.2.0, at commit `1e9693d`, which still called itself
0.1.0.

```text
powgate 0.1.0 on macos/aarch64, 10 logical cores
Load generator, powgate and application have threads of their own, but share this machine and its cores; there is no network in between.
Release build.

overhead: GET / with a 1 KiB answer, straight to the application and through powgate at
level 0 (mode auto, with a threshold out of reach). 5 rounds of 1.5 s per line, in
alternating order, each after a warm-up. Median of the rounds (lowest to highest).

1 connection, one request at a time
                                      requests/s                 p50 in µs                 p95 in µs                 p99 in µs
  direct               60 995 (59 430 to 65 181)       15.5 (14.5 to 15.9)       20.6 (19.4 to 20.8)       29.2 (27.7 to 29.4)
  through powgate      22 218 (21 530 to 23 775)       43.2 (40.5 to 45.8)       56.6 (53.8 to 56.8)       63.3 (62.3 to 67.0)
  difference            -63.8 % (-63.9 to -63.5)    +27.8 (+26.0 to +29.9)    +35.9 (+34.5 to +36.0)    +34.7 (+33.5 to +37.8)

32 connections, each sending the next request as soon as it has an answer
                                      requests/s                 p50 in µs                 p95 in µs                 p99 in µs
  direct            187 161 (181 020 to 188 648)    167.4 (165.9 to 171.8)    255.0 (252.6 to 269.5)    293.5 (291.0 to 312.8)
  through powgate      93 223 (91 191 to 94 232)    337.6 (334.1 to 344.8)    465.1 (460.3 to 484.0)    549.4 (538.7 to 575.1)
  difference            -49.7 % (-50.6 to -49.6) +169.3 (+166.7 to +173.0) +212.2 (+205.3 to +214.8) +256.8 (+245.2 to +264.9)

With one connection, the difference is what powgate adds to a request on an idle
machine. With many, the requests wait for each other: the throughput is what load
generator, powgate and application reach together, and the latency is mostly waiting.


flood: 20 visitors, each in a client group of its own, open a page every 1 s; after 3 s,
one other group sends 1 000 requests/s for 12 s. powgate has its default levels. A
visitor who gets the challenge page solves it and goes on, like a browser. 3 rounds.

                                       round 1     round 2     round 3
Visitors before the flood
  page views                                60          60          60
  got the page at once                      60          60          60
  had to solve a challenge first             0           0           0
  did not get the page                       0           0           0
  visitors challenged                  0 of 20     0 of 20     0 of 20
Visitors during the flood
  page views                               240         240         240
  got the page at once                     240         240         240
  had to solve a challenge first             0           0           0
  did not get the page                       0           0           0
  visitors challenged                  0 of 20     0 of 20     0 of 20
The flooding group
  requests sent                         12 000      12 000      12 000
  reached the application                  499         499         523
  refused: challenge required           11 501      11 501      11 477
  refused: rate limited                      0           0           0
  failed                                     0           0           0
  first refused after                    0.5 s       0.5 s       0.5 s
The level for everybody
  level 1 after                          never       never       never
  level 2 after                          never       never       never


swarm: client groups that send 5 requests/s each. powgate has its default levels, so
level 1 needs an average of 200 requests/s over 10 s from all of them together.
Median of 3 rounds (lowest to highest).

 groups   requests/s   gate closed after (s)     reached the application         after closing         refused by the gate
     80          400        5.6 (5.2 to 5.9)      2 227 (2 094 to 2 361)            0 (0 to 0)            573 (439 to 706)
    160          800        2.9 (2.6 to 3.2)      2 320 (2 053 to 2 587)            0 (0 to 0)      1 280 (1 013 to 1 547)
    320        1 600        1.9 (1.6 to 2.2)      3 040 (2 506 to 3 574)            0 (0 to 0)      2 160 (1 626 to 2 694)
```
