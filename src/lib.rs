//! powgate: a reverse proxy that turns on a browser proof-of-work gate by itself
//! when traffic looks like an attack, and stays fully transparent otherwise, except for
//! clients on a list of suspects, which it challenges at any time.
//!
//! Topology: `Internet -> Caddy/Nginx (TLS) -> powgate -> application`. Or, with
//! `forward_auth`, beside the front proxy, which asks powgate about every request and passes
//! it on to the application itself (docs/FORWARD-AUTH.md).
//!
//! # Module map
//!
//! | Module        | Responsibility                                                         |
//! |---------------|------------------------------------------------------------------------|
//! | [`config`]    | Typed, validated YAML configuration and secret loading                 |
//! | [`clientip`]  | Real client IP (trusted `X-Forwarded-*`), [`clientip::IpBlock`], client context |
//! | [`token`]     | Cookie token issue/verify (`v1.<kid>.<exp>.<bits>.<mac>`)              |
//! | [`pow`]       | Challenge seed derivation, puzzle hashing, verification, reference solver |
//! | [`adaptive`]  | Load/anomaly driven protection level with hysteresis                   |
//! | [`ratelimit`] | Keyed rate limiters (per token, per IP block) with bounded memory      |
//! | [`policy`]    | Route matching, navigation detection and the pure [`policy::decide`]   |
//! | [`answer_header`] | `X-Powgate-Answer`: a refusal in a few bytes, for Nginx            |
//! | [`network_list`] | Lists of networks in text files, for the lists of suspects          |
//! | [`server`]    | HTTP glue: proxying, challenge/verify endpoints, admin endpoint, metrics |
//!
//! Every module except [`server`] is HTTP-framework-agnostic: it works on plain
//! values (`&[u8]` header values, `IpAddr`, integers) and never performs network I/O.
//! Functions that depend on time take `now` as a parameter: wall-clock unix seconds
//! (`u64`) for token and challenge expiry, monotonic seconds (`u64`) for the
//! adaptive engine.
//!
//! The byte-level wire contract is `docs/PROTOCOL.md`; configuration keys are
//! documented in `docs/CONFIG.md`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(clippy::unwrap_used)]

pub mod adaptive;
pub mod answer_header;
pub mod clientip;
pub mod config;
pub mod network_list;
pub mod policy;
pub mod pow;
pub mod ratelimit;
pub mod server;
pub mod token;
