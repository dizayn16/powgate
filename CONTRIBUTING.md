# Contributing to powgate

Thank you for your interest in powgate! Bug reports, documentation fixes and code
are all welcome. For larger changes, please open an issue first so that we can
agree on the approach before you invest time in it.

Security problems are the exception: please report them privately as described in
[SECURITY.md](SECURITY.md), not in an issue.

## Development setup

You need:

- **Rust** through [rustup](https://rustup.rs/): the stable toolchain with
  `rustfmt` and `clippy`. The minimum supported Rust version (MSRV) is **1.89**
  (`rust-version` in `Cargo.toml`); install it with
  `rustup toolchain install 1.89` to run the MSRV check.
- **Node.js** (a current LTS release) for the JavaScript tests. They use only
  Node's built-in test runner; there is nothing to `npm install`.
- **Python 3.9 or later** for the test vector generator. It uses only the standard
  library.
- Optional: [cargo-deny](https://github.com/EmbarkStudios/cargo-deny)
  (`cargo install --locked cargo-deny`) and Docker, to run the remaining CI checks
  locally.

```sh
git clone https://github.com/dizayn16/powgate.git
cd powgate
rustup component add rustfmt clippy
cargo build
```

## Checks

CI runs these checks on every pull request and on `main`
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)). Please run them before
you open a pull request:

```sh
# Rust (fmt, clippy, test)
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo test --doc --locked

# JavaScript tests and test vectors
node --test assets/tests/*.test.mjs
python3 docs/vectors/gen_vectors.py --check

# cargo-deny (advisories, licenses, sources)
cargo deny check

# Minimum supported Rust version
cargo +1.89 check --locked --all-targets

# Docker image (build only)
docker build --tag powgate:ci .
docker run --rm powgate:ci --version
```

`--locked` makes Cargo fail instead of silently changing `Cargo.lock`. If you change
dependencies, commit the updated `Cargo.lock`.

## Trying it locally

```sh
python3 -m http.server 3000 &      # a stand-in application
cat > config.yaml <<'EOF'
upstream: "http://127.0.0.1:3000"
admin_listen: "127.0.0.1:9090"
mode: always                       # challenge even without an attack
EOF
cargo run -- --config config.yaml
```

Then open <http://127.0.0.1:8080/> in a browser, or look at the raw responses with
`curl -i -H 'Accept: text/html' http://127.0.0.1:8080/`. `config.yaml` is listed in
`.gitignore`. Without a secret, powgate generates one at startup and logs a
warning, which is fine for local testing.

## Fuzzing

[`fuzz/`](fuzz/) is a crate of its own with one target for each part that reads
untrusted input: `path` (normal forms and route matching), `token` (cookies and
tokens), `verify` (the verify body and the solution), `client_ip`
(`X-Forwarded-For`, host and scheme), `answer_header` (`X-Powgate-Answer`), `network_list`
(the files with lists of suspects) and `config`.
The targets do not only look for
panics: each compares the code with a second, plain implementation of what
`docs/PROTOCOL.md` or `docs/CONFIG.md` promises, so a change of those rules also
changes `fuzz/src/`.

The properties also run without a fuzzer, on stable: over the inputs in
`fuzz/seeds/`, over every single small step away from them (a number one higher, a
line left out) and over pseudo-random changes. So a documented limit needs a seed that
is exactly at it, and both of its sides are tried in every run:

```sh
cargo test --release --manifest-path fuzz/Cargo.toml
FUZZ_INPUTS=5000000 cargo test --release --manifest-path fuzz/Cargo.toml -- driver::path
```

Fuzzing guided by coverage needs a nightly toolchain and
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
(`cargo install --locked cargo-fuzz`). It runs until you stop it or it finds
something:

```sh
mkdir -p fuzz/corpus/path
cargo +nightly fuzz run path fuzz/corpus/path fuzz/seeds/path -- \
    -dict=fuzz/dictionaries/path.dict
```

An input that breaks a property is saved in `fuzz/artifacts/<target>/`. Copy it to
`fuzz/seeds/<target>/` to reproduce it with `cargo test`, and find out which side is
wrong: fix the code and keep a short, readable form of the input as a seed and in a
unit test, or correct the property if it claims more than the documentation. If the
finding is a vulnerability, please report it as described in
[SECURITY.md](SECURITY.md) instead. CI fuzzes every target for a minute per pull
request; that job is informative and not required for merging.

## Measuring under load

```sh
cargo run --release --example loadgen -- all        # overhead, flood and swarm
cargo run --release --example loadgen -- flood --json
```

[`examples/loadgen.rs`](examples/loadgen.rs) starts a trivial application and powgate
on loopback ports and plays the trusted front proxy, so it can pose as many client
groups. `overhead` compares requests straight to the application with requests through
powgate at level 0, `flood` shows what visitors see while one client group floods, and
`swarm` when the gate closes under many small groups. Each takes less than a minute.
Everything shares one machine, so compare results from the same machine only, and run
it before and after a change that touches the request path.

## Beside a front proxy

What powgate answers to the checks of a front proxy ([docs/FORWARD-AUTH.md](docs/FORWARD-AUTH.md))
is tested in `tests/server/`: `differential.rs` sends the same requests to a powgate in front
of an application and to one beside a proxy, and `forward_auth.rs` uses stand-ins for Traefik,
Caddy and Nginx (`front.rs`), which are written from the source code of the real ones. With
Docker, you can run the tests that CI runs with the real ones:

```sh
cd examples/forward-auth/nginx   # or caddy, or traefik
docker compose up --build --wait
node ../test.mjs
docker compose --profile mode down
```

The guide itself is tested as well: `examples/forward-auth/site` takes its snippets, as they
are, and puts them into a site with error pages, rewrites and other things that could lead
around powgate. So a snippet keeps the comment in its first line, which says into which file
it belongs. If you add a line to one that protects something, add a check that fails without
it.

```sh
cd examples/forward-auth/site
node prepare.mjs nginx           # or caddy, or traefik
docker compose up --build --detach
export SITE=https://example.com:8443 SERVER=127.0.0.1
node ../test.mjs && node test.mjs
docker compose --profile mode down
```

A change of `gate::decide` applies to both kinds of setup; only what happens after the
decision is separate.

## Changing the protocol

[`docs/PROTOCOL.md`](docs/PROTOCOL.md) is the contract between the Rust server and
the JavaScript client, and [`docs/vectors/vectors.json`](docs/vectors/vectors.json)
is its executable form. Any change to what is signed, parsed, sent or accepted must
update, **in the same pull request**:

1. `docs/PROTOCOL.md`;
2. `docs/vectors/gen_vectors.py`, the independent reference implementation, with
   test cases for the new rule (including inputs that must be rejected);
3. `docs/vectors/vectors.json`, regenerated with `python3 docs/vectors/gen_vectors.py`
   (never edit it by hand; CI checks that it matches the generator);
4. the Rust and JavaScript implementations and their tests.

## Changing the configuration

Keep [`docs/CONFIG.md`](docs/CONFIG.md), [`config.example.yaml`](config.example.yaml)
and the `Default` implementations in `src/config.rs` in agreement. Unknown keys are
errors, so a renamed key breaks existing configurations; mention it in
`CHANGELOG.md`.

## Code guidelines

- `unsafe` code is forbidden (`#![forbid(unsafe_code)]`).
- Nothing that handles request data may panic: no `unwrap()` or `expect()` outside
  tests (Clippy warns about `unwrap()`), no unchecked indexing or arithmetic on
  untrusted values. Add tests for inputs that must be rejected, not only for the
  happy path.
- Secrets and MACs are compared in constant time.
- Only `src/server/` talks to the network; the other modules work on plain values
  and take the current time as a parameter, so they stay easy to test.
- New dependencies need a good reason and must pass `cargo deny check` (see
  [`deny.toml`](deny.toml) for the accepted licenses).

## Language, commits and pull requests

- Code, comments, documentation, commit messages and pull request descriptions are
  written in **English**. [`README.tr.md`](README.tr.md) is the Turkish version of
  the README; if you change `README.md` and cannot update the Turkish text, say so
  in the pull request.
- Write commit messages in the imperative mood ("Add …", "Fix …"), with a short
  first line and a body that explains why when it is not obvious.
- Keep each pull request focused on one change, and add an entry under
  "Unreleased" in [`CHANGELOG.md`](CHANGELOG.md) for user-visible changes.

## License

powgate is licensed under the [MIT License](LICENSE). By contributing, you agree
that your contributions are licensed under the same terms.
