# Contributing

This repository holds **AutoDiscover** (`src/`, `autodiscover/`, `app.py`, `action.yml`) and a copy of **Forkit Core**
(`forkit*/`, `web/`). For AutoDiscover, start here. For Forkit Core, open your change
[upstream](https://github.com/Forkit-Dev-Core/Forkit_Dev): the copy here stays identical to it.

## Contributing to AutoDiscover

```bash
python -m pip install -e ".[dev]" -r requirements.txt   # Python 3.11+
python -m pytest -q
ruff check .
```

Tests use fake homes and fake secrets (`FAKE_..._DO_NOT_USE`), so they never read your own configs.

### Add support for an MCP client

This is the most useful first contribution, and usually a few lines in [`src/engine.py`](src/engine.py):

1. Find the client's own documentation for its config path and format. Link it in the pull request.
2. A config in the user's home: add `(client, base, path parts)` to `_LOCATIONS` for Windows, macOS and Linux.
   A config committed to repositories: add it to `_WORKSPACE_CONFIGS`, and to `files` in
   [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) (a test fails if you forget).
3. If the servers aren't under `mcpServers` or `servers`, or the endpoint isn't `url`, extend `_SERVER_KEYS` or `_url`.
4. Add a test to `tests/test_wider_discovery.py` with a fake config, including a fake secret that must not show up.

No time for code? [Open a client request](../../issues/new?template=mcp_client.yml) with the path and a sample.

### Rules every change keeps

- **Never guess.** A fact the config doesn't state is `UNKNOWN`.
- **No secrets.** Values are redacted before anything is hashed, stored or printed, and every output is leak-scanned.
- **Passport IDs are stable.** Don't change the inputs of `derive_passport_id`: people have approvals committed against
  those IDs. New facts belong in `config_hash` or a separate record.
- **The gate fails closed.** If something can't be checked, it doesn't pass.
- **Nothing found in a config is executed.**

# Contributing to Forkit Core

Forkit Core is the **local-first, independent Apache-2.0 AI Passport identity layer**.
Footprints is a separate local app that uses the Core engine.
Contributions here must not require hosted Forkit accounts, production secrets, or private services.

## First contribution

1. Pick an issue (look for `good first issue` if you are new), comment that you are working on it, and fork this repository.
2. Create a focused branch: `git switch -c fix/short-description`.
3. Set up a Python 3.10+ environment and run:

   ```bash
   python -m pip install -e ".[dev]" build
   ruff check .
   pytest
   python -m build
   ```

4. For UI changes, install Node 20+ and run:

   ```bash
   cd web
   npm ci
   npm run lint
   npm run build
   ```

5. Push your fork branch and open a pull request against `main`. Link its issue, explain actual behavior, include before/after tests and redacted screenshots when useful. A maintainer reviews and merges; do not push directly to `main`.

## Contract and privacy boundaries

- Treat identity derivation, canonical serialization, hashes, schema semantics, verification, lineage, registry and sync envelope shape as **high-risk contracts**. Propose these changes in an issue first and preserve regression fixtures.
- Never silently rewrite `passport_id`, alter a stored identity field, downgrade verification, or import untrusted lineage/sync data without validation. Identify migrations and backwards compatibility explicitly.
- Do not add hosted login, API keys, remote telemetry, third-party uploads, or production system access. The existing local service must remain local by default.
- Never put credentials, customer records, private repository URLs, real prompts, model weights, local filesystem paths, personal data or internal infrastructure details into issues, tests, commits, screenshots or Actions logs. Use fictitious, deterministic fixtures.
- Prototype UI results must be labelled when simulated. A green check confirms deterministic consistency, **not** safety, ownership, legal approval, or truthful provenance.
- A new framework adapter must be optional, with its external dependency in a corresponding extra; keep base Python usage dependency-free.

## Review checklist

- [ ] One PR for one change, with a linked issue and tests for positive, negative, malformed and repeated inputs as applicable
- [ ] No change to stable IDs without explicit maintainer sign-off and identity specification update
- [ ] No secret, private integration, or personal data exposure
- [ ] `ruff check .` and `pytest` run; package and frontend checks run if applicable
- [ ] Docs, examples, and migration notes reflect actual current behavior

Security vulnerabilities must be reported privately as described in [SECURITY.md](SECURITY.md), not as public issues. By submitting a contribution, you represent that you may license it under Apache-2.0; you retain any rights not granted under that license.
