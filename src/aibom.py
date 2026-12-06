"""
CycloneDX AI-BOM export
=======================

Turns an AutoDiscover scan report into a CycloneDX 1.6 JSON bill of materials,
so other security tools (Dependency-Track, SBOM scanners, GRC platforms) can
import the AI tool inventory.

Mapping, deliberately conservative:

- Every discovered tool is one ``component`` of type ``application`` whose
  ``bom-ref`` is its passport ID.
- ``version`` is set only when the config declares one. UNKNOWN facts are not
  turned into guesses (no invented purl, supplier or license); they stay
  visible as ``autodiscover:*`` properties with the value ``UNKNOWN``.
- Approval state, access mode, client, config path, provenance and config
  hashes, and each policy finding are ``autodiscover:*`` properties.
  ``config_hash`` hashes the redacted config entry, not a binary, so it is a
  property, never a component ``hashes`` entry.
- The serial number is derived from the tools' passport and config hashes, so
  the same inventory always gets the same serial number.

Pure: no I/O. The CLI leak-scans the rendered document before printing it.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from .engine import UNKNOWN

AUTODISCOVER_VERSION = "0.2.0"
SPEC_VERSION = "1.6"
_NAMESPACE = uuid.UUID("6f1d3c1e-6a0b-4c55-9a43-0b7d1c2e5f10")
_PROPERTY_FIELDS = (
    "passport_id", "passport_type", "client", "source_path", "command", "transport", "enabled",
    "access_mode", "owner", "version", "approval", "approval_id", "provenance_hash", "config_hash",
)

__all__ = ["AUTODISCOVER_VERSION", "SPEC_VERSION", "build_cyclonedx"]


def _value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return UNKNOWN if value in (None, "") else str(value)


def _component(tool: dict[str, Any]) -> dict[str, Any]:
    props = [{"name": f"autodiscover:{k}", "value": _value(tool.get(k))} for k in _PROPERTY_FIELDS]
    props += [
        {"name": "autodiscover:policy_finding", "value": f"{f['rule_id']} {f['severity']}: {f['title']}"}
        for f in tool.get("policy_findings", [])
    ]
    comp: dict[str, Any] = {
        "type": "application",
        "bom-ref": tool["passport_id"],
        "name": tool["tool_name"],
        "description": f"{tool['passport_type']} configured in {tool['source_path']}",
        "properties": props,
    }
    if tool.get("version") not in (None, "", UNKNOWN):
        comp["version"] = str(tool["version"])
    return comp


def build_cyclonedx(report: dict[str, Any], timestamp: str | None = None) -> dict[str, Any]:
    """CycloneDX 1.6 BOM for a scan report from ``src.cli.run_scan``."""
    tools = report["tools"]
    seed = "|".join(sorted(f"{t['passport_id']}:{t.get('config_hash', UNKNOWN)}" for t in tools))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid5(_NAMESPACE, seed)}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{
                "type": "application",
                "name": "AutoDiscover",
                "version": AUTODISCOVER_VERSION,
                "externalReferences": [{
                    "type": "vcs",
                    "url": "https://github.com/eren-mutlu/forkit-autodiscover-hackathon",
                }],
            }]},
            "properties": [
                {"name": "autodiscover:tools", "value": str(report["summary"]["tools"])},
                {"name": "autodiscover:approved", "value": str(report["summary"]["approved"])},
                {"name": "autodiscover:unapproved", "value": str(report["summary"]["unapproved"])},
            ],
        },
        "components": [_component(t) for t in tools],
    }
