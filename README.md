# powgate

powgate is a self-hosted reverse proxy that sits between your TLS front proxy
(Caddy, Nginx) and your web application. Under normal traffic it is fully
transparent. When request rates or error patterns look like an attack, it switches
on by itself and asks browsers without a valid signed cookie to solve a short
SHA-256 proof-of-work in Web Workers, then switches off again once things stay
calm. It keeps no database: challenges and cookies are HMAC-signed, and all
counters live in bounded memory.

**Status: work in progress.** Nothing here is ready for production yet. The wire
protocol is specified in [docs/PROTOCOL.md](docs/PROTOCOL.md) and the configuration
in [docs/CONFIG.md](docs/CONFIG.md). Licensed under the [MIT License](LICENSE).
