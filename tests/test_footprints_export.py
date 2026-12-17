"""Forkit Footprints evidence export (python -m autodiscover scan --format footprints)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from src import cli
from src.footprints import FOOTPRINTS_TRANSPORTS, build_footprints_evidence

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
ZONED = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
# Footprints' docs/evidence-format.md: the fields an mcp-server item may carry. Anything else must be a string.
FOOTPRINTS_FIELDS = {"kind", "value", "client", "scope", "transport", "observedAt", "count"}


def _report() -> dict:
    return cli.run_scan(configs=[FIXTURES / "claude_desktop_config.json", FIXTURES / "cursor_mcp.json"],
                        approvals_path=FIXTURES / "approvals.json", base_dir=ROOT)


def test_shape_matches_footprints_collect_result() -> None:
    out = build_footprints_evidence(_report(), platform="linux")
    assert set(out) == {"platform", "collected", "not_collected", "errors", "evidence"}
    assert out["collected"] == ["mcp-server"] and out["errors"] == []
    assert len(out["evidence"]) == 3
    for item in out["evidence"]:
        assert item["kind"] == "mcp-server"
        assert isinstance(item["value"], str) and item["value"]
        assert item["transport"] in FOOTPRINTS_TRANSPORTS or item["transport"] == "other"
        assert ZONED.match(item["observedAt"])
        assert all(isinstance(v, str) for k, v in item.items() if k not in FOOTPRINTS_FIELDS)
    assert {i["client"] for i in out["evidence"]} == {"claude-desktop", "cursor"}


def test_names_only_like_footprints_never_commands_args_env_or_paths() -> None:
    report = _report()
    text = json.dumps(build_footprints_evidence(report))
    for tool in report["tools"]:
        assert tool["source_path"] not in text
    for forbidden in ("npx", "docker", "postgres://", "postgresql://", "FAKE_", "REDACTED", "/Users/", "args", "env"):
        assert forbidden not in text


def test_passport_and_approval_ride_along_as_context() -> None:
    report = _report()
    items = {i["passport"]: i for i in build_footprints_evidence(report)["evidence"]}
    assert set(items) == {t["passport_id"] for t in report["tools"]}
    assert sorted(i["approval"] for i in items.values()) == ["approved", "missing", "pending"]


def test_scope_from_scan_mode(tmp_path: Path) -> None:
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {"docs": {"url": "https://x"}}}))
    item = build_footprints_evidence(cli.run_scan(repo=tmp_path))["evidence"][0]
    assert item["scope"] == "project" and item["transport"] == "http" and item["client"] == "cursor"
    assert "scope" not in build_footprints_evidence(_report())["evidence"][0]  # unknown for --config files
    assert cli._local_scope("~/.claude.json#projects/~/app") == "project"
    assert cli._local_scope("~/.cursor/mcp.json") == "user"


def test_transport_and_time_normalisation() -> None:
    report = _report()
    report["scanned_at"] = "2026-12-17T03:16:59+01:00"
    report["tools"][0]["transport"] = "streamablehttp"
    report["tools"][1]["transport"] = "UNKNOWN"
    ev = build_footprints_evidence(report)["evidence"]
    assert ev[0]["transport"] == "streamable-http" and ev[1]["transport"] == "other"
    assert ev[0]["observedAt"] == "2026-12-17T02:16:59Z"


def test_installed_clients_are_left_to_footprints() -> None:
    report = _report()
    report["tools"].append({**report["tools"][0], "passport_type": "cli_tool", "tool_name": "claude"})
    out = build_footprints_evidence(report)
    assert len(out["evidence"]) == 3 and "installed-clients" in out["not_collected"]


def test_cli_footprints_format(capsys) -> None:
    code = cli.main(["scan", "--config", str(FIXTURES / "cursor_mcp.json"), "--format", "footprints",
                     "--fail-on", "never"])
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["evidence"][0]["value"] == "postgres-mcp"
