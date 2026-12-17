# Proposal: MCP server approvals and a pull request check for Footprints

**Status:** draft for discussion with the Footprints maintainers. Nothing here is implemented in Footprints. Every
behavior described below already runs in AutoDiscover and has tests there, so it can be tried before anyone decides.

**Written against:** Footprints `f4a1ea5` and Forkit Core `c3857c2`.

## Problem

Footprints already sees MCP servers. The device scan reports each server **name** as `mcp-server` evidence, and the
repository scan lists server names in `ai.mcp_servers` and folds `.mcp.json`, `.cursor/mcp.json` and
`.vscode/mcp.json` into the agent setup's fingerprint. Three questions remain open:

1. **Which server is this?** Two servers called `postgres` in two config files look the same by name. A renamed
   or re-pointed server looks new or unchanged, depending on what changed.
2. **Is it allowed?** There is no record of which servers a team has approved. A changed fingerprint says
   *something* changed in the setup, not that an unapproved server appeared.
3. **Can it be stopped before it lands?** A new server reaches `main` in a normal pull request. Footprints only sees
   it after someone scans the device.

MCP servers are often the most powerful part of an agent setup, because they run commands and hold credentials.
These questions are where reviewers spend their time.

## Proposal

Three small steps, each useful on its own. Step 1 is the base for the other two.

### 1. A stable ID per MCP server

For each server in a repository's MCP config files, Footprints computes:

```
server_id = HashEngine.hash_dict({"source_path": <config path inside the repo>,
                                  "tool_name": <server name>,
                                  "command": <the command as written, home folder masked>})
```

- A remote server with no command is identified by its config path and name alone.
- It uses the path **inside the repository** (`.cursor/mcp.json`), never the checkout path. The same commit gives
  the same IDs on every device and in CI.
- Same name in two config files gives two IDs, so they are never merged.
- Editing arguments or environment variables does **not** change the ID. It shows up as a change to the same server,
  as Footprints already reports changes to a setup.
- It is **not a new passport type.** The ID sits next to the server name in the existing repository agent passport
  (`tools`) and scan result, so Core's `AgentPassport` and its version and creator rules stay unchanged.

### 2. Approvals, committed with the code

A small approvals file in the repository lists approved server IDs, each with a status and who approved it, plus
optional allowed actions. The **Repositories** tab then shows each server as *approved*, *pending* or *not approved*,
next to the setup it belongs to.

### 3. An optional pull request check

The same logic as a GitHub Action, run in the repository's own workflow with `contents: read`. It fails when a pull
request adds a server that is not approved. The job summary names the server, its config file and the ID to approve.
Teams that don't want a gate can run it in report-only mode.

## What is read

| Source | What is taken | New? |
|---|---|---|
| `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` (already read by the repository scan) | server name, transport | no |
| the same files | the server's **command**, used **only in memory** to compute `server_id` | **yes** |
| the approvals file in the repository | approved server IDs and their status | **yes** |

## What is never read or returned

- MCP server arguments, environment variables, headers and URLs. The command is hashed and is never returned or
  stored by Footprints. (AutoDiscover's own report shows the redacted command; a Footprints version would not.)
- Config file contents beyond the fields above, and agent file text.
- Checkout paths, user names and device names. Results carry repository-relative config paths, server names and IDs.

## Permissions and data flow

- **No new permissions and no network use.** Steps 1 and 2 read files that the repository scan already opens, plus
  one file in the same repository.
- **Step 3 runs in the user's own CI**, not in Footprints, with read-only repository access. Its report goes to the
  job summary. Before anything is printed, the output is checked against the raw secret values of the scanned
  configs, and printing is blocked if any of them appears.

## Tests

In AutoDiscover today, which would carry over:

- IDs are the same after moving a checkout to a different folder name.
- Two servers with the same name in different config files stay separate.
- Pending and missing approvals both fail the check, and an approved server passes.
- No fake secret from a test config appears in any output format.
- A redaction bug is simulated, and the output is blocked.
- In CI, the action is run on an approved example repository, which passes, and on an unapproved one, which must
  fail.

For Footprints, the tests would follow the existing `tests/test_repos.py` and `tests/test_repo_passports.py`
pattern, on a fake home with synthetic configs.

## Try it now

AutoDiscover implements all three steps on Forkit Core `c3857c2`:

```bash
git clone https://github.com/eren-mutlu/forkit-autodiscover-hackathon && cd forkit-autodiscover-hackathon
python -m autodiscover scan --repo examples/mcp-gate/approved      # passes
python -m autodiscover scan --repo examples/mcp-gate/unapproved    # fails: postgres-mcp is not approved
python -m autodiscover scan --local --format footprints --fail-on never   # Footprints evidence, names only
```

- Scanner: [`src/cli.py`](../../src/cli.py) · Footprints export: [`src/footprints.py`](../../src/footprints.py)
- Action: [`action.yml`](../../action.yml) · self-test: [`autodiscover-gate.yml`](../../.github/workflows/autodiscover-gate.yml)
- Tests: [`tests/test_cli.py`](../../tests/test_cli.py), [`tests/test_footprints_export.py`](../../tests/test_footprints_export.py)

The Footprints export was checked with Footprints' own `discover()`. Next to a Claude desktop app finding, the fixture
servers add the line "2 MCP servers: filesystem-mcp, postgres-mcp", the same as Footprints' own scan.

## Open questions for maintainers

1. Should the server ID go in the agent passport's `tools`, or only in the scan result and history?
2. What should the approvals file be called? AutoDiscover uses `.autodiscover/approvals.json`. Forkit Core's own
   `.gitignore` excludes `.forkit/` (its local registry folder), so a committed file would need to live elsewhere.
3. Should the pull request check live in Footprints, in Core, or stay a separate action that Footprints documents?

## Credit

Built in AutoDiscover by Eren Mutlu, including activity and attribution work ported from Udan M's
[forkit-agent-audit](https://github.com/UdanM/forkit-agent-audit), which is credited in each commit. Happy to open
the pull requests against Footprints if the maintainers want them.
