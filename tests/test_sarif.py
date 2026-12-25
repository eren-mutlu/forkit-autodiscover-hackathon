"""SARIF 2.1.0 export for GitHub code scanning."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src import cli
from src.sarif import build_sarif

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "tests/fixtures/sarif-2.1.0/sarif-schema-2.1.0.json"
GATE = ROOT / "examples/mcp-gate"


def _scan(capsys, *args: str) -> dict:
    assert cli.main(["scan", "--format", "sarif", "--fail-on", "never", *args]) == 0
    return json.loads(capsys.readouterr().out)


def _where(result: dict) -> tuple[str, int]:
    place = result["locations"][0]["physicalLocation"]
    return place["artifactLocation"]["uri"], place["region"]["startLine"]


def test_valid_against_the_official_schema(capsys) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.Draft4Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
    log = _scan(capsys, "--repo", str(GATE / "unapproved"))
    assert [e.message for e in validator.iter_errors(log)] == []
    log["runs"][0]["results"][0]["level"] = "not-a-level"  # the validator really checks
    assert list(validator.iter_errors(log))


def test_unapproved_server_points_at_its_line(capsys) -> None:
    run, = _scan(capsys, "--repo", str(GATE / "unapproved"), "--sarif-root", str(ROOT))["runs"]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert set(by_rule) == {"MCP-UNAPPROVED", "POL-001", "POL-003", "POL-004"}
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == set(by_rule)
    line = (GATE / "unapproved/.vscode/mcp.json").read_text().splitlines().index('    "postgres-mcp": {') + 1
    assert _where(by_rule["MCP-UNAPPROVED"]) == ("examples/mcp-gate/unapproved/.vscode/mcp.json", line)
    assert (by_rule["POL-001"]["level"], by_rule["POL-004"]["level"]) == ("error", "note")
    assert "FAKE_ci_pass" not in json.dumps(run)


def test_approved_server_has_no_approval_result(capsys) -> None:
    run, = _scan(capsys, "--repo", str(GATE / "approved"))["runs"]
    assert "MCP-UNAPPROVED" not in {r["ruleId"] for r in run["results"]}


def test_fingerprints_survive_moved_lines_and_edited_settings(tmp_path: Path) -> None:
    config = tmp_path / ".mcp.json"

    def prints(text: str) -> set[str]:
        config.write_text(text, encoding="utf-8")
        results = build_sarif(cli.run_scan(repo=tmp_path))["runs"][0]["results"]
        return {r["partialFingerprints"]["autodiscover/v1"] for r in results}
    first = prints('{"mcpServers": {"a": {"command": "npx"}}}')
    assert len(first) == 3
    assert prints('{\n\n"mcpServers": {\n"a": {"command": "npx", "args": ["x"]}}}') == first


def test_line_is_only_given_when_the_name_is_unambiguous(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text('{"mcpServers": {\n"env": {"command": "x", "env": {"A": "1"}},\n'
                                        '"b": {"command": "x"}}}', encoding="utf-8")
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex/config.toml").write_text('model = "m"\n[mcp_servers.docs]\ncommand = "npx"\n', encoding="utf-8")
    report = cli.run_scan(repo=tmp_path)
    lines = {t["tool_name"]: report["_lines"].get(t["passport_id"]) for t in report["tools"]}
    assert lines == {"env": None, "b": 3, "docs": 2}


def test_unreadable_config_is_a_result(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text("{ nope", encoding="utf-8")
    result, = build_sarif(cli.run_scan(repo=tmp_path))["runs"][0]["results"]
    assert result["ruleId"] == "MCP-UNREADABLE" and _where(result) == (".mcp.json", 1)


def test_sarif_root_must_contain_the_repo(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert cli.main(["scan", "--repo", str(tmp_path / "a"), "--sarif-root", str(tmp_path / "b")]) == 2
