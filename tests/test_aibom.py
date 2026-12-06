"""CycloneDX 1.6 AI-BOM export."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src import cli
from src.aibom import build_cyclonedx

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
SCHEMAS = Path(__file__).resolve().parent / "fixtures" / "cyclonedx-1.6"


@pytest.fixture()
def report() -> dict:
    return cli.run_scan(configs=[FIXTURES / "claude_desktop_config.json", FIXTURES / "cursor_mcp.json"],
                        approvals_path=FIXTURES / "approvals.json", base_dir=ROOT)


def test_bom_validates_against_the_official_schema(report: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.json")}
    registry = referencing.Registry().with_resources(
        [(name, referencing.Resource.from_contents(s)) for name, s in schemas.items()]
    )
    validator = jsonschema.Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry)
    bom = build_cyclonedx(report)
    assert [e.message for e in validator.iter_errors(bom)] == []
    bom["components"][0]["type"] = "not-a-type"  # the validator really checks
    assert list(validator.iter_errors(bom))


def test_one_component_per_passport_and_no_guessed_facts(report: dict) -> None:
    bom = build_cyclonedx(report)
    assert [c["bom-ref"] for c in bom["components"]] == [t["passport_id"] for t in report["tools"]]
    for comp in bom["components"]:
        assert "version" not in comp          # configs declare none, so none is invented
        assert not {"purl", "supplier", "licenses", "hashes"} & set(comp)
        props = {p["name"]: p["value"] for p in comp["properties"]}
        assert props["autodiscover:owner"] == "UNKNOWN"
        assert props["autodiscover:passport_id"] == comp["bom-ref"]
    approvals = {c["name"] + c["bom-ref"][:6]: {p["name"]: p["value"] for p in c["properties"]}["autodiscover:approval"]
                 for c in bom["components"]}
    assert sorted(approvals.values()) == ["approved", "missing", "pending"]


def test_findings_and_declared_version_are_carried(report: dict) -> None:
    report["tools"][0]["version"] = "1.4.0"
    comp = build_cyclonedx(report)["components"][0]
    assert comp["version"] == "1.4.0"
    findings = [p["value"] for p in comp["properties"] if p["name"] == "autodiscover:policy_finding"]
    assert findings and all(f.startswith("POL-") for f in findings)


def test_serial_number_is_stable_for_the_same_inventory(report: dict) -> None:
    a = build_cyclonedx(report, timestamp="2026-12-06T00:00:00Z")
    b = build_cyclonedx(cli.run_scan(configs=[FIXTURES / "cursor_mcp.json", FIXTURES / "claude_desktop_config.json"],
                                     base_dir=ROOT), timestamp="2026-12-06T00:00:00Z")
    assert a["serialNumber"] == b["serialNumber"]
    report["tools"][0]["config_hash"] = "0" * 64
    assert build_cyclonedx(report)["serialNumber"] != a["serialNumber"]


def test_cli_cyclonedx_output_is_leak_scanned(report: dict, capsys) -> None:
    code = cli.main(["scan", "--config", str(FIXTURES / "cursor_mcp.json"), "--format", "cyclonedx",
                     "--fail-on", "never"])
    out = capsys.readouterr().out
    assert code == 0 and json.loads(out)["bomFormat"] == "CycloneDX"
    assert "FAKE_devpass" not in out
    report["tools"][0]["command"] = "postgresql://u:FAKE_s3cr3t_DO_NOT_USE_9f3k@h/db"
    with pytest.raises(RuntimeError, match="secret scan"):
        cli.safe_render(report, "cyclonedx", True, [])
