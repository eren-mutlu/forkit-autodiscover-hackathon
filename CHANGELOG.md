# Changelog

This repository holds two things: **AutoDiscover** (the app and scanner, documented in the [README](README.md)) and
the upstream **Forkit Core** library it is built on. Their changes are listed separately.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

# AutoDiscover

## [Unreleased]

## [0.3.0] — 2026-12-25 · approvals you can trust, and a one-line install

Release notes: [docs/releases/v0.3.0.md](docs/releases/v0.3.0.md).

### Added

- `--format footprints`: MCP servers as [Forkit Footprints](https://github.com/Forkit-Dev-Core/footprints) evidence
  (`mcp-server` items, names only, with passport ID and approval as context). Checked with Footprints' own
  `discover()`. Scan reports now include `scanned_at` and a per-tool `scope` (`user` or `project`).
- Proposal for Footprints: [MCP server approvals and a pull request check](docs/proposals/footprints-mcp-approvals.md).
- README section "Part of the Forkit community".

### Fixed

- Config files with `//` or `/* */` comments, trailing commas or a byte order mark are now read. Editors accept
  them, but the scanner reported them as invalid JSON and listed none of their servers. `--config` also reads
  Codex `config.toml` now.
- Codex `config.toml` is read on Python 3.10 too (through `tomli`). The app and its launchers now ask for Python 3.11,
  which Streamlit 1.67 needs. They used to accept 3.10 and then fail while installing.

### Security

- **The gate no longer passes on a config it can't read.** A broken `mcp.json` used to count as "no servers found",
  so the check went green. It now fails and names the file. `--fail-on never` still only reports.
- **Approvals can be pinned to a tool's settings.** Editing a server's arguments or URL keeps its passport ID by
  design, so an approved `npx` server could be pointed at another package and still pass. An approval with a
  `config_hash` (shown in the JSON scan output) now covers only those settings; after an edit the tool is `pending`
  and the gate says it changed since it was approved. Approvals without the field work as before.
- **Both server blocks are checked.** A `.vscode/mcp.json` with an approved `mcpServers` block and a different
  `servers` block showed only the first, while VS Code runs the second.

- **Four more MCP clients.** Gemini CLI, Kiro and Copilot CLI user configs (`COPILOT_HOME` respected), and Gemini
  CLI, Kiro and Roo Code project configs in repositories, so the pull request gate covers them too. Gemini's
  `httpUrl` is read as the server's endpoint.

- **`python -m autodiscover approve <tool> --by <name>`** records an approval in `.autodiscover/approvals.json`, pinned
  to the tool's current settings. `--all`, `--action` and `--note` are optional. It refuses an ambiguous name.
- **Approve a tool in the app.** Passports has an approval panel: pick a registered tool, enter your name and the
  actions it may take. Every card shows its approval state, including "changed since approval". Approvals given there
  stay in the app's own store, can be withdrawn, and are part of the audit ZIP.
- **Installable command.** `pipx install git+https://github.com/eren-mutlu/forkit-autodiscover-hackathon` (or `uvx`)
  gives an `autodiscover` command that works in any folder. CI installs the built wheel and runs it.
- **pre-commit hook** `autodiscover-mcp-gate`: the same gate on the developer's machine, before the commit exists.
- **SARIF 2.1.0 output** (`--format sarif` and the action's `sarif` output) for GitHub code scanning: unapproved
  servers, unreadable configs and rule findings, each on the server's line in its config. Validated against the
  official schema. Findings in the JSON report now include the rule's `explanation`.
- CI runs the AutoDiscover tests on Linux, Windows and macOS, with Python 3.10 to 3.13.
- `autodiscover --version`, a contributor guide for adding an MCP client, and an issue form to request one.

### Changed

- Verified that the bundled Forkit Core is identical to upstream `c3857c2`, the version Footprints pins, and
  carried upstream's contribution story link into `docs/FORKIT_CORE_README.md`.

## [0.2.0] — 2026-12-06 · first update after the hackathon

Release notes: [docs/releases/v0.2.0.md](docs/releases/v0.2.0.md).

### Added

- **Headless scan.** `python -m autodiscover scan` runs discovery, identity and policy-as-code without Streamlit,
  on a repository's committed MCP configs (`--repo`), explicit files (`--config`) or this machine (`--local`,
  `--include-clients`). Text, JSON, Markdown or CycloneDX output, read-only, writes no registry. Exits `1` when an
  MCP server is not approved, or on findings at the `--fail-on` severity.
- **GitHub Action: MCP gate.** `uses: eren-mutlu/forkit-autodiscover-hackathon@main` fails a pull request that adds
  an unapproved MCP server to `.vscode/mcp.json`, `.cursor/mcp.json`, `.mcp.json` or `.codex/config.toml`, and
  writes a job summary with each server's passport ID. Approvals live in `.autodiscover/approvals.json`. The
  action is self-tested on two example repositories in `autodiscover-gate.yml`.
- **CycloneDX 1.6 AI-BOM export.** `--format cyclonedx` (and the action's `aibom` output). One component per tool
  with its passport ID as `bom-ref`, no guessed facts, validated against the official schema.
- Repository-mode passport IDs use the config's path inside the repository, so they are identical on every
  checkout and CI runner.

### Changed

- AutoDiscover is now the repository's front-page README, with a post-hackathon status section and screenshots
  of the current UI. The upstream Forkit Core README moved to `docs/FORKIT_CORE_README.md`;
  `AUTODISCOVER_README.md` points to the new location.

### Security

- Every CLI and action output (text, JSON, Markdown, CycloneDX) is leak-scanned against the raw secret values of
  the scanned configs before it is printed or written, and blocked if anything matches.

## [0.1.0-hackathon] — 2026-11-22 · as pitched

The version presented at the Forkit AI Hackathon (commit `b4d22e9`): discovery of MCP servers and installed AI
clients with secrets redacted, deterministic passports on Forkit Core's `compute_id`, config drift, policy-as-code
(`POL-001`…`POL-019`), consent-gated event linking and incidents, the provenance map, the activity timeline with
log checkpoints, the audit ZIP and append-only Git archive, live capture of agent runs, Ask Forkit, and the
prompt injection comparison. Merged with our teammate's
[forkit-agent-audit](https://github.com/UdanM/forkit-agent-audit).

---

# Forkit Core (upstream)

All notable changes to `forkit-core` will be documented here.
This project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- `verify_passport_id` now normalises uppercase `artifact_hash` and stored `id`
  before comparison, matching the identity specification. Fixes #10.

- Require non-empty ASCII integer components in two- or three-part passport
  versions, matching the identity specification. Previously accepted malformed
  versions now fail validation in both schema backends, including on load;
  valid versions retain their existing identity. Fixes #9.
  Legacy records remain available through `LocalRegistry.get_raw()` and
  `forkit inspect <full-id> --raw` without validation or writes. Document explicit
  recovery into a separate registry with a new ID, retained originals, and
  unchanged lineage references; cover persisted upgrade fixtures in both backends.

- Reject cycles, missing endpoints, and unknown edge types when loading lineage
  JSON, while preserving saved edge timestamps. Fixes #16.

---

## [0.1.0] — 2026-03-16

Initial public release.

### Added

**Core domain (`forkit.domain`)**
- `identity.py` — `compute_id`, `validate_hash`, `validate_version`, `to_json_safe`. Canonical, offline-first passport ID derivation via SHA-256.
- `hashing.py` — `HashEngine` with `hash_file`, `hash_directory`, `hash_dict`, `hash_string`, `hash_bytes`, `hash_artifact`, `hash_config`, `hash_system_prompt`, `hash_metadata`; corresponding `verify_*` methods; strict `is_valid_hash`.
- `lineage.py` — `LineageGraph` DAG with DFS cycle detection, `ancestors`, `descendants`, `edges_for`, `nodes_by_type`; `register_model` / `register_agent` convenience constructors; JSON save/load.
- `integrity.py` — `verify_passport_id`, `compute_metadata_hash`.

**Schemas (`forkit.schemas`)**
- `ModelPassport` — identity and provenance document for an AI model. Fields include `artifact_hash`, `parent_hash`, `base_model_id`, `base_model_name`, `fine_tuning_method`, `training_data`, `capabilities`, `parameter_count`.
- `AgentPassport` — identity and provenance document for an AI agent. Fields include `model_id` (hard link to `ModelPassport`), `system_prompt`, `tools`, `parent_agent_id`, `endpoint_hash`, `fork_reason`.
- Auto-selects Pydantic v2 backend when available; falls back to pure-Python dataclasses (zero hard dependencies).
- Shared Pydantic inner models extracted to `pydantic/_types.py` — no duplication between model and agent backends.
- Full `to_dict` / `from_dict` serialisation roundtrip with enum and datetime coercion.
- `_PYDANTIC_AVAILABLE` flag exported from `forkit.schemas`.

**Registry (`forkit.registry`)**
- `LocalRegistry` — filesystem-backed store (JSON files + SQLite index).
- `register_model`, `register_agent`, `get`, `delete`, `list`, `search`, `stats`, `verify_passport`.
- SQLite index is always rebuildable from JSON via `rebuild_index()`.

**SDK (`forkit.sdk`)**
- `ForkitClient` — `client.models`, `client.agents`, `client.lineage`, `client.verify`.

**CLI (`forkit.cli`)**
- `forkit register model/agent <yaml>` — register from YAML file.
- `forkit inspect <id>` — print full passport JSON.
- `forkit list [--type model|agent] [--status draft|active|...]`
- `forkit search <query>`
- `forkit lineage <id>` — print ancestor / descendant tree.
- `forkit verify <id>` — integrity verification.
- `forkit stats` — registry summary.

**Examples and tests**
- `examples/use_cases.py` — standalone runnable demo for all 10 use cases.
- `tests/test_use_cases.py` — pytest test suite (39 assertions, 10 test classes).
- `tests/conftest.py` — shared fixtures.

**Documentation**
- `docs/identity-spec.md` — formal specification of the passport identity contract, hash-chain provenance model, serialisation guarantees, and regression anchors.

### Design decisions

- **Offline-first** — all identity and integrity operations work without a network connection or a running server.
- **Hash-chain provenance** — `artifact_hash` (content fingerprint) + `parent_hash` (lineage link) form a verifiable chain without PKI or central authority.
- **Dual backend, one interface** — dataclass backend has zero external dependencies; install `pydantic>=2` for JSON Schema generation and `.model_validate()` / `.model_dump()` support.
- **SQLite as a rebuildable index** — JSON files are the source of truth; SQLite is a query convenience, not the store of record.

---

[Unreleased]: https://github.com/Forkit-Dev-Core/Forkit_Dev/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Forkit-Dev-Core/Forkit_Dev/releases/tag/v0.1.0
