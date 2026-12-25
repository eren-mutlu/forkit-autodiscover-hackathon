"""
Approval records
================

Builds and saves the records in ``approvals.json``, so nobody has to copy a
64-character passport ID by hand. Used by ``python -m autodiscover approve`` and
by the app.

A record says who approved which tool, when, for which settings (``config_hash``)
and for which runtime actions. It is application metadata joined by
``passport_id``: writing one never touches a passport or its ID. Approving a tool
again replaces its record; the file's own version history keeps the old one.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from forkit.domain.hashing import HashEngine

from .engine import _leak_kinds, _now, _safe_error

__all__ = ["ApprovalError", "build_record", "load_document", "save_approvals", "select_tools"]

MIN_ID_PREFIX = 8


class ApprovalError(ValueError):
    """An approval that can't be recorded as asked."""


def build_record(tool: dict[str, Any], approved_by: str, actions: list[str] | None = None,
                 note: str = "") -> dict[str, Any]:
    """An approval of this tool with the settings it has now."""
    approved_by, note = approved_by.strip(), note.strip()
    if not approved_by:
        raise ApprovalError("An approval needs the name of the person who approves it.")
    record = {
        "approval_id": "appr-" + HashEngine.hash_dict({"p": tool["passport_id"], "c": tool["config_hash"]})[:12],
        "passport_id": tool["passport_id"],
        "config_hash": tool["config_hash"],
        "tool_name": tool["tool_name"],
        "source_path": tool["source_path"],
        "status": "approved",
        "approved_actions": sorted({a.strip() for a in actions or [] if a.strip()}),
        "approved_by": approved_by,
        "approved_at": _now(),
    }
    if note:
        record["note"] = note
    if _leak_kinds(json.dumps(record), []):
        raise ApprovalError("the approval text looks like it contains a credential, so it was not saved")
    return record


def load_document(path: str | Path) -> dict[str, Any]:
    """The approvals file as it is, or an empty one. Unknown keys and comments are kept."""
    path = Path(path)
    if not path.exists():
        return {"approvals": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApprovalError(f"cannot read approvals file {path.name}: {_safe_error(exc)}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("approvals"), list):
        raise ApprovalError(f"approvals file {path.name} must contain an 'approvals' list")
    return data


def save_approvals(path: str | Path, records: list[dict[str, Any]]) -> None:
    """Add records to the file, each replacing earlier records of the same passport. Atomic."""
    path = Path(path)
    data = load_document(path)
    replaced = {r["passport_id"] for r in records}
    kept = [a for a in data["approvals"] if not (isinstance(a, dict) and a.get("passport_id") in replaced)]
    data["approvals"] = kept + records
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    os.chmod(tmp, path.stat().st_mode & 0o777 if path.exists() else 0o644)  # mkstemp makes it private
    os.replace(tmp, path)


def select_tools(tools: list[dict[str, Any]], wanted: list[str]) -> list[dict[str, Any]]:
    """Tools named exactly, or by passport ID (at least its first 8 characters).

    A name shared by several tools is refused instead of approving all of them.
    """
    chosen: dict[str, dict[str, Any]] = {}
    for want in wanted:
        hits = [t for t in tools if t["tool_name"] == want]
        if not hits and len(want) >= MIN_ID_PREFIX:
            hits = [t for t in tools if t["passport_id"].startswith(want.lower())]
        if not hits:
            raise ApprovalError(f"no tool found with the name or passport ID '{want}'")
        if len(hits) > 1:
            options = "".join(f"\n  {t['passport_id'][:16]}  {t['tool_name']} in {t['source_path']}" for t in hits)
            raise ApprovalError(f"'{want}' matches {len(hits)} tools, use a passport ID instead:{options}")
        chosen[hits[0]["passport_id"]] = hits[0]
    return list(chosen.values())
