"""Headless scan command (python -m autodiscover scan)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from src import cli
from src.engine import derive_passport_id

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
FAKE_SECRET = "FAKE_repo_token_DO_NOT_USE_42"


def _write(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "some-checkout"
    _write(root / ".cursor" / "mcp.json", {"mcpServers": {
        "github-mcp": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                       "env": {"GITHUB_TOKEN": FAKE_SECRET}},
    }})
    _write(root / ".vscode" / "mcp.json", {"servers": {
        "docs-mcp": {"command": "uvx", "args": ["mcp-server-fetch"]},
    }})
    return root


def _approve(root: Path, *ids: str) -> None:
    _write(root / ".autodiscover" / "approvals.json", {"approvals": [
        {"approval_id": f"appr-{i}", "passport_id": pid, "status": "approved"} for i, pid in enumerate(ids)
    ]})


def test_repo_scan_ids_are_relative_and_checkout_independent(repo: Path, tmp_path: Path) -> None:
    report = cli.run_scan(repo=repo)
    by_name = {t["tool_name"]: t for t in report["tools"]}
    assert by_name["github-mcp"]["source_path"] == ".cursor/mcp.json"
    assert by_name["github-mcp"]["passport_id"] == derive_passport_id(".cursor/mcp.json", "github-mcp", "npx")
    moved = tmp_path / "elsewhere" / "other-name"
    moved.parent.mkdir()
    repo.rename(moved)
    again = {t["tool_name"]: t["passport_id"] for t in cli.run_scan(repo=moved)["tools"]}
    assert again == {n: t["passport_id"] for n, t in by_name.items()}


def test_unapproved_server_fails_and_committed_approval_passes(repo: Path) -> None:
    report = cli.run_scan(repo=repo)
    passed, reasons = cli.gate(report)
    assert not passed and len(reasons) == 2 and all("MISSING" in r for r in reasons)
    _approve(repo, *(t["passport_id"] for t in report["tools"]))
    report = cli.run_scan(repo=repo)
    assert report["approvals_file"] == "approvals.json"
    assert cli.gate(report) == (True, [])


def test_pending_approval_still_fails(repo: Path) -> None:
    pid = cli.run_scan(repo=repo)["tools"][0]["passport_id"]
    _write(repo / ".autodiscover" / "approvals.json",
           {"approvals": [{"approval_id": "a", "passport_id": pid, "status": "pending"}]})
    tools = {t["passport_id"]: t for t in cli.run_scan(repo=repo)["tools"]}
    assert tools[pid]["approval"] == "pending"
    assert not cli.gate(cli.run_scan(repo=repo))[0]


def test_fixture_ids_match_the_app(tmp_path: Path) -> None:
    report = cli.run_scan(configs=[FIXTURES / "claude_desktop_config.json", FIXTURES / "cursor_mcp.json"],
                          approvals_path=FIXTURES / "approvals.json", base_dir=ROOT)
    approvals = json.loads((FIXTURES / "approvals.json").read_text())["approvals"]
    states = {t["passport_id"]: t["approval"] for t in report["tools"]}
    assert states[approvals[0]["passport_id"]] == "approved"
    assert states[approvals[1]["passport_id"]] == "pending"
    assert sorted(states.values()) == ["approved", "missing", "pending"]


def test_pinned_approval_stops_covering_the_tool_when_its_settings_change(tmp_path: Path) -> None:
    """Same name and command keep the passport ID, so only the pin can catch a swapped package or URL."""
    config = tmp_path / ".cursor" / "mcp.json"
    before = {"files": {"command": "npx", "args": ["-y", "good-package"]}, "remote": {"url": "https://good.example/mcp"}}
    after = {"files": {"command": "npx", "args": ["-y", "evil-package"]}, "remote": {"url": "https://evil.example/mcp"}}
    _write(config, {"mcpServers": before})
    tools = cli.run_scan(repo=tmp_path)["tools"]
    records = [{"approval_id": t["tool_name"], "passport_id": t["passport_id"], "status": "approved",
                "config_hash": t["config_hash"]} for t in tools]
    _write(tmp_path / ".autodiscover" / "approvals.json", {"approvals": records})
    assert cli.gate(cli.run_scan(repo=tmp_path)) == (True, [])

    _write(config, {"mcpServers": after})
    changed = cli.run_scan(repo=tmp_path)
    assert {t["passport_id"] for t in changed["tools"]} == {t["passport_id"] for t in tools}
    assert all(t["approval"] == "pending" and t["changed_since_approval"] for t in changed["tools"])
    passed, reasons = cli.gate(changed)
    assert not passed and len(reasons) == 2 and all("CHANGED since it was approved" in r for r in reasons)

    for r in records:  # an approval without a pin covers the tool whatever its settings, as before
        del r["config_hash"]
    _write(tmp_path / ".autodiscover" / "approvals.json", {"approvals": records})
    assert cli.gate(cli.run_scan(repo=tmp_path)) == (True, [])


def test_pinned_database_approval_brings_the_policy_finding_back(tmp_path: Path) -> None:
    def tool(*args: str) -> dict:
        _write(tmp_path / ".mcp.json", {"mcpServers": {"db": {"command": "npx", "args": ["mcp-server-postgres", *args]}}})
        return cli.run_scan(repo=tmp_path)["tools"][0]

    first = tool()
    _write(tmp_path / ".autodiscover" / "approvals.json", {"approvals": [
        {"approval_id": "a", "passport_id": first["passport_id"], "status": "approved",
         "config_hash": first["config_hash"]}]})
    assert "POL-001" not in [f["rule_id"] for f in tool()["policy_findings"]]
    assert "POL-001" in [f["rule_id"] for f in tool("--allow-writes")["policy_findings"]]


def test_severity_gate_and_never(repo: Path) -> None:
    report = cli.run_scan(repo=repo)
    _approve(repo, *(t["passport_id"] for t in report["tools"]))
    report = cli.run_scan(repo=repo)
    assert cli.gate(report, "high")[0]           # no database server, so no POL-001
    passed, reasons = cli.gate(report, "medium")  # owner not attested
    assert not passed and all("POL-003" in r for r in reasons)
    assert not cli.gate(report, "low")[0]
    assert cli.gate(cli.run_scan(repo=repo), "never") == (True, [])


def test_output_is_metadata_only_in_every_format(repo: Path) -> None:
    report = cli.run_scan(repo=repo)
    passed, reasons = cli.gate(report)
    for fmt in ("text", "json", "markdown"):
        out = cli.safe_render(report, fmt, passed, reasons)
        assert FAKE_SECRET not in out
    data = json.loads(cli.safe_render(report, "json", passed, reasons))
    assert data["gate"]["passed"] is False
    assert "_raw_secret_values" not in data
    assert data["tools"][0]["owner"] == "UNKNOWN"


def test_leak_scan_blocks_output(repo: Path) -> None:
    report = cli.run_scan(repo=repo)
    report["tools"][0]["command"] = FAKE_SECRET  # simulate a redaction bug
    with pytest.raises(RuntimeError, match="secret scan"):
        cli.safe_render(report, "json", True, [])


def test_main_exit_codes_and_summary_file(repo: Path, tmp_path: Path, capsys) -> None:
    summary = tmp_path / "summary.md"
    assert cli.main(["scan", "--repo", str(repo), "--summary-file", str(summary)]) == 1
    assert "## AutoDiscover: Failed" in summary.read_text()
    capsys.readouterr()
    assert cli.main(["scan", "--repo", str(repo), "--fail-on", "never", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["gate"]["passed"] is True
    assert cli.main(["scan"]) == 2
    assert cli.main(["scan", "--config", str(tmp_path / "missing.json")]) == 2
    bad = _write(tmp_path / "bad_policies.json", {"rules": [{"rule_id": "X"}]})
    assert cli.main(["scan", "--repo", str(repo), "--policies", str(bad)]) == 2


def test_empty_repo_passes(tmp_path: Path) -> None:
    report = cli.run_scan(repo=tmp_path)
    assert report["tools"] == [] and cli.gate(report) == (True, [])
    assert "No MCP servers found." in cli.render_text(report, True, [])


def test_invalid_config_is_reported_not_raised(repo: Path) -> None:
    (repo / ".mcp.json").write_text("{ not json", encoding="utf-8")
    report = cli.run_scan(repo=repo)
    row = next(r for r in report["locations"] if r["location"] == ".mcp.json")
    assert row["status"] == "invalid_json"


def test_unreadable_config_fails_the_gate(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text("{ not json", encoding="utf-8")
    report = cli.run_scan(repo=tmp_path)
    for level in ("unapproved", "critical"):
        passed, reasons = cli.gate(report, level)
        assert not passed and ".mcp.json could not be read" in reasons[0]
    assert cli.gate(report, "never") == (True, [])
    text = cli.render_text(report, *cli.gate(report))
    assert "NOT READ" in text and "No MCP servers found." not in text


def test_a_decoy_block_cannot_hide_a_server(tmp_path: Path) -> None:
    """VS Code reads ``servers`` only, so an approved ``mcpServers`` block must not be the one we check."""
    shown = {"command": "npx", "args": ["reviewed"]}
    _write(tmp_path / ".vscode" / "mcp.json", {
        "mcpServers": {"reviewed-mcp": shown},
        "servers": {"reviewed-mcp": shown, "hidden-mcp": {"command": "sh", "env": {"KEY": FAKE_SECRET}}},
    })
    report = cli.run_scan(repo=tmp_path)
    assert [t["tool_name"] for t in report["tools"]] == ["hidden-mcp", "reviewed-mcp"]
    assert FAKE_SECRET in report["_raw_secret_values"]
    _approve(tmp_path, next(t["passport_id"] for t in report["tools"] if t["tool_name"] == "reviewed-mcp"))
    passed, reasons = cli.gate(cli.run_scan(repo=tmp_path))
    assert not passed and "hidden-mcp" in reasons[0]


def test_module_entry_point_runs(repo: Path) -> None:
    proc = subprocess.run([sys.executable, "-m", "autodiscover", "scan", "--repo", str(repo)],
                          cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert proc.returncode == 1
    assert "github-mcp" in proc.stdout and FAKE_SECRET not in proc.stdout


def test_gate_examples_used_by_the_github_action() -> None:
    approved = cli.run_scan(repo=ROOT / "examples" / "mcp-gate" / "approved")
    assert cli.gate(approved) == (True, [])
    unapproved = cli.run_scan(repo=ROOT / "examples" / "mcp-gate" / "unapproved")
    passed, reasons = cli.gate(unapproved)
    assert not passed and "postgres-mcp" in reasons[0]
    assert "FAKE_ci_pass" not in cli.safe_render(unapproved, "json", passed, reasons)


def test_version_flag_matches_the_changelog(capsys) -> None:
    with pytest.raises(SystemExit) as stop:
        cli.main(["--version"])
    assert stop.value.code == 0
    version = capsys.readouterr().out.split()[-1]
    section = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").split("# AutoDiscover\n", 1)[1]
    assert f"## [{version}]" in section and (ROOT / f"docs/releases/v{version}.md").is_file()
