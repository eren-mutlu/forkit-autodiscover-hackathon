"""
Forkit Footprints evidence export
=================================

Writes AutoDiscover's MCP servers in the evidence format of Forkit Footprints
(https://github.com/Forkit-Dev-Core/footprints, ``docs/evidence-format.md``),
shaped like the result of its ``collector.collect()``::

    {"platform": ..., "collected": ["mcp-server"], "not_collected": {...},
     "errors": [], "evidence": [{"kind": "mcp-server", "value": "github",
                                 "client": "claude-code", "scope": "user",
                                 "transport": "stdio", "observedAt": "...Z", ...}]}

It follows Footprints' own privacy rule for MCP servers: server name, client,
scope and transport only. Commands, arguments, environment variables, URLs and
config paths are never written. Two context fields are added, which Footprints'
matcher ignores and its explanations can show: ``passport`` (the AutoDiscover
passport ID, a hash) and ``approval`` (approved, pending or missing).

Pure: no I/O. The CLI leak-scans the rendered document before printing it.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from typing import Any

from .engine import PASSPORT_TYPE, UNKNOWN

# Footprints' collector.MCP_TRANSPORTS; anything else is reported as "other", as Footprints does.
FOOTPRINTS_TRANSPORTS = ("stdio", "http", "sse", "streamable-http")
_TRANSPORT_ALIASES = {"streamablehttp": "streamable-http"}

__all__ = ["FOOTPRINTS_TRANSPORTS", "build_footprints_evidence"]


def _observed_at(scanned_at: str | None) -> str:
    """UTC with an explicit zone, as Footprints requires (zone-free times are ignored there)."""
    try:
        when = datetime.fromisoformat(str(scanned_at).replace("Z", "+00:00"))
    except ValueError:
        when = datetime.now(timezone.utc)
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _transport(value: Any) -> str:
    value = _TRANSPORT_ALIASES.get(str(value).lower(), str(value).lower())
    return value if value in FOOTPRINTS_TRANSPORTS else "other"


def build_footprints_evidence(report: dict[str, Any], platform: str | None = None) -> dict[str, Any]:
    """Footprints ``collect()``-shaped result with one ``mcp-server`` item per MCP server passport."""
    observed = _observed_at(report.get("scanned_at"))
    evidence = []
    skipped = 0
    for tool in report["tools"]:
        if tool.get("passport_type") != PASSPORT_TYPE:
            skipped += 1
            continue
        item = {
            "kind": "mcp-server",
            "value": str(tool["tool_name"]).strip(),
            "client": str(tool.get("client") or UNKNOWN).lower(),
            "transport": _transport(tool.get("transport")),
            "observedAt": observed,
            "passport": tool["passport_id"],
            "approval": tool.get("approval", "missing"),
        }
        if tool.get("scope") in ("user", "project"):
            item["scope"] = tool["scope"]
        evidence.append(item)
    not_collected = {}
    if skipped:
        not_collected["installed-clients"] = (
            f"{skipped} installed AI client(s) found by AutoDiscover are not exported: Footprints finds "
            "apps, CLIs and extensions with its own scan"
        )
    return {
        "platform": platform or sys.platform,
        "collected": ["mcp-server"],
        "not_collected": not_collected,
        "errors": [],
        "evidence": evidence,
    }
