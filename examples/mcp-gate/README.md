# MCP gate examples

Two tiny repositories used by the `AutoDiscover MCP gate` workflow to prove the GitHub Action works:

- `approved/` commits a read-only `filesystem-mcp` in `.cursor/mcp.json` and its approval in `.autodiscover/approvals.json`. The gate passes.
- `unapproved/` commits a `postgres-mcp` in `.vscode/mcp.json` with no approval. The gate fails, and the secret in its (fake) connection string never reaches the report.

Try them locally from the repository root:

```bash
python -m autodiscover scan --repo examples/mcp-gate/approved     # exit 0
python -m autodiscover scan --repo examples/mcp-gate/unapproved   # exit 1
```

Approve the blocked one in a copy, and its gate passes until someone edits the server:

```bash
cp -r examples/mcp-gate/unapproved /tmp/gate-demo
python -m autodiscover approve postgres-mcp --repo /tmp/gate-demo --by "Your name"
python -m autodiscover scan --repo /tmp/gate-demo                 # exit 0
```
