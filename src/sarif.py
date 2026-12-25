"""
SARIF export
============

Scan results as SARIF 2.1.0, the format GitHub code scanning and most security
dashboards import. Each finding points at the config file that declares the
server, and at its line when the server's name appears there exactly once.

What becomes a result:

- ``MCP-UNAPPROVED``: an MCP server without an approval that covers its current settings.
- ``MCP-UNREADABLE``: a config that exists but can't be read, so its servers are unknown.
- one result per policy-as-code finding, under the policy's own rule ID.

Metadata only: names, paths, IDs and rule facts. The CLI leak-scans the document
before printing it. Pure: no I/O.
"""

from __future__ import annotations

import hashlib
from typing import Any
from urllib.parse import quote

from .aibom import AUTODISCOVER_VERSION
from .engine import PASSPORT_TYPE

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
PROJECT_URL = "https://github.com/eren-mutlu/forkit-autodiscover-hackathon"
_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub shows a severity from this score: over 9 critical, 7 high, 4 medium, below that low.
_SCORES = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}

__all__ = ["build_sarif"]


def _rule(rule_id: str, title: str, severity: str, help_text: str) -> dict[str, Any]:
    return {
        "id": rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {"text": help_text},
        "help": {"text": help_text},
        "helpUri": PROJECT_URL,
        "defaultConfiguration": {"level": _LEVELS[severity]},
        "properties": {"tags": ["security", "mcp"], "security-severity": _SCORES[severity]},
    }


_UNAPPROVED = _rule(
    "MCP-UNAPPROVED", "MCP server without an approval", "high",
    "Nobody has approved this MCP server with the settings it has now. Review it, then run "
    "'autodiscover approve <server> --by <your name>' and commit .autodiscover/approvals.json.")
_UNREADABLE = _rule(
    "MCP-UNREADABLE", "MCP config could not be read", "high",
    "The config file exists but is not valid, so AutoDiscover can't tell which MCP servers it adds. Fix the file.")


def _result(rule: dict[str, Any], message: str, path: str, line: int, prefix: str, identity: str) -> dict[str, Any]:
    uri = quote("/".join(p for p in (prefix.strip("/"), path.split("#", 1)[0]) if p), safe="/~")
    return {
        "ruleId": rule["id"],
        "level": rule["defaultConfiguration"]["level"],
        "message": {"text": message},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
        # Stable across commits, so GitHub tracks one alert per server and rule.
        "partialFingerprints": {
            "autodiscover/v1": hashlib.sha256(f"{rule['id']}|{prefix}|{identity}".encode()).hexdigest()},
    }


def build_sarif(report: dict[str, Any], path_prefix: str = "") -> dict[str, Any]:
    """SARIF log for a scan report. ``path_prefix`` is the scanned folder inside the
    repository, when that is not its root."""
    lines = report.get("_lines", {})
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def add(rule: dict[str, Any], message: str, path: str, line: int, identity: str) -> None:
        rules.setdefault(rule["id"], rule)
        results.append(_result(rules[rule["id"]], message, path, line, path_prefix, identity))

    for loc in report["locations"]:
        if loc["status"] in ("invalid_json", "invalid_format", "unreadable"):
            add(_UNREADABLE, f"{loc['location']} could not be read ({loc['status']}), so its MCP servers were not "
                             "checked.", loc["location"], 1, loc["location"])
    for tool in report["tools"]:
        path, line, pid = tool["source_path"], lines.get(tool["passport_id"], 1), tool["passport_id"]
        if tool["passport_type"] == PASSPORT_TYPE and tool["approval"] != "approved":
            why = "was changed since it was approved" if tool.get("changed_since_approval") else "is not approved"
            add(_UNAPPROVED, f"MCP server '{tool['tool_name']}' {why}. Passport {pid}.", path, line, pid)
        for f in tool["policy_findings"]:
            facts = ", ".join(f"{k}={v}" for k, v in f["evidence"].items())
            add(_rule(f["rule_id"], f["title"], f["severity"], f.get("explanation") or f["title"]),
                f"{f['title']}: '{tool['tool_name']}' ({facts}).", path, line, pid)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AutoDiscover",
                "informationUri": PROJECT_URL,
                "semanticVersion": AUTODISCOVER_VERSION,
                "rules": [rules[k] for k in sorted(rules)],
            }},
            "results": results,
        }],
    }
