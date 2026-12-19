## What and why

<!-- What does this change, and why? Link the issue it addresses, if any (for example "Fixes #12"). -->

## How it was tested

<!-- Commands you ran, new tests, manual checks (for example curl requests or a browser). -->

## Checklist

- [ ] The checks in [CONTRIBUTING.md](https://github.com/dizayn16/powgate/blob/main/CONTRIBUTING.md#checks) pass locally.
- [ ] New behaviour is covered by tests, including inputs that must be rejected.
- [ ] Protocol change: `docs/PROTOCOL.md`, `docs/vectors/gen_vectors.py` and the regenerated `docs/vectors/vectors.json` are updated together (or this PR does not touch the protocol).
- [ ] Configuration change: `docs/CONFIG.md`, `config.example.yaml` and the defaults in `src/config.rs` agree (or there is none).
- [ ] User-visible change: `CHANGELOG.md` (under "Unreleased") and, where needed, `README.md` and `README.tr.md` are updated.
- [ ] Code, comments and commit messages are in English; no secrets or personal data are included.
