"""Approvals given in the app: stored next to the registry, pinned, and reversible."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from src.engine import AutoDiscoverEngine, build_audit_bundle

ROOT = Path(__file__).resolve().parent.parent
CLAUDE, CURSOR = "fixtures/claude_desktop_config.json", "fixtures/cursor_mcp.json"


@pytest.fixture()
def eng(tmp_path: Path) -> AutoDiscoverEngine:
    return AutoDiscoverEngine(data_dir=tmp_path / "data", base_dir=ROOT, approvals_path=ROOT / "fixtures/approvals.json")


def _cursor_db(eng: AutoDiscoverEngine) -> dict:
    return next(c for c in eng.discover_tools([CLAUDE, CURSOR]) if c["source_path"] == CURSOR)


def test_approve_and_withdraw(eng: AutoDiscoverEngine) -> None:
    committed = (ROOT / "fixtures/approvals.json").read_bytes()
    tool = _cursor_db(eng)
    with pytest.raises(ValueError, match="Register"):
        eng.approve_tool(tool, "Ada")
    pid = eng.mint_passport(tool)
    passports = eng.passports_path.read_bytes()
    assert eng.approval_state(tool) == "missing"
    assert "POL-001" in [f["rule_id"] for f in _cursor_db(eng)["policy_findings"]]

    eng.approve_tool(tool, "Ada", ["pg.query"])
    assert eng.approval_state(tool) == "approved"
    assert "POL-001" not in [f["rule_id"] for f in _cursor_db(eng)["policy_findings"]]
    assert eng.approval_state({**tool, "config_hash": "edited"}) == "pending"

    assert eng.withdraw_approval(pid) and not eng.withdraw_approval(pid)
    assert eng.approval_state(tool) == "missing"
    assert eng.passports_path.read_bytes() == passports
    assert (ROOT / "fixtures/approvals.json").read_bytes() == committed


def test_app_approvals_are_in_the_audit_bundle(eng: AutoDiscoverEngine) -> None:
    tool = _cursor_db(eng)
    eng.mint_passport(tool)
    eng.approve_tool(tool, "Ada")
    report = eng.build_audit_report()
    assert "local_approvals.json" in report["secret_scan"]["files_scanned"]
    assert [c["state"] for c in report["approval_coverage"]] == ["approved"]
    bundle = build_audit_bundle(report, eng.data_dir, inputs=[eng.approvals_path, eng.local_approvals_path])
    with zipfile.ZipFile(io.BytesIO(bundle)) as zf:
        assert json.loads(zf.read("inputs/local_approvals.json"))["approvals"][0]["approved_by"] == "Ada"
