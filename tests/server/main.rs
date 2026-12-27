//! Integration tests of the HTTP server (`powgate::server`): an in-process powgate
//! on ephemeral ports in front of a dummy upstream. `127.0.0.1` is the trusted
//! proxy, so tests choose client addresses with `X-Forwarded-For`.

mod admin;
mod assets;
mod connections;
mod differential;
mod forward_auth;
mod front;
mod gate;
mod limits;
mod metrics;
mod observe;
mod proxy;
mod scrape;
mod sources;
mod support;
mod suspects;
mod verify;
