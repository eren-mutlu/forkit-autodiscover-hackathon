"""
AutoDiscover command line
=========================

A headless, read-only scan for scripts and CI::

    python -m autodiscover scan --repo .                  # MCP configs committed to a repository
    python -m autodiscover scan --config path/to/mcp.json # explicit config files
    python -m autodiscover scan --local --include-clients # this machine (same as the app's real mode)
    python -m autodiscover approve github-mcp --by "Ada"  # record a review in .autodiscover/approvals.json

It prints every tool with its passport ID, its approval state and the
policy-as-code findings, as text, JSON, Markdown, SARIF, a CycloneDX 1.6 AI-BOM,
or Forkit Footprints evidence. Nothing is written to a
registry: ``scan`` is stateless, so it is safe to run on every pull request.

Exit codes: 0 when the gate passes, 1 when it fails (see ``--fail-on``),
2 on a usage or input error (bad policy file, unreadable approvals).

Guardrails are the engine's: secrets are redacted before anything is hashed,
unknown facts stay UNKNOWN, and the output is leak-scanned against the raw
secret values of the scanned configs before it is printed (fail closed).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any

from .aibom import AUTODISCOVER_VERSION
from .approvals import ApprovalError, build_record, save_approvals, select_tools
from .engine import (
    _WORKSPACE_CONFIGS,
    PASSPORT_EXPORT_FIELDS,
    PASSPORT_TYPE,
    SEVERITIES,
    UNKNOWN,
    _approval_state,
    _candidates_from_location,
    _leak_kinds,
    _load_config,
    _now,
    _safe_error,
    changed_since_approval,
    discover_tools,
    evaluate_policies,
    load_policies,
    raw_secret_values_from_configs,
    scan_local_machine,
)

TOOL_HOME = Path(__file__).resolve().parents[1]
DEFAULT_POLICIES = TOOL_HOME / "fixtures" / "policies.json"
REPO_APPROVALS = PurePosixPath(".autodiscover", "approvals.json")
FAIL_ON = ("unapproved", "critical", "high", "medium", "low", "never")
UNREAD = ("invalid_json", "invalid_format", "unreadable")
OUTPUT_FIELDS = (*PASSPORT_EXPORT_FIELDS[:5], "command", *PASSPORT_EXPORT_FIELDS[5:12])

__all__ = ["scan_repository", "run_scan", "gate", "render_text", "render_markdown", "main"]


class InputError(Exception):
    """Bad input the user can fix (exit code 2)."""


# ── Discovery ──────────────────────────────────────────────────────────────────

def scan_repository(repo: str | Path) -> dict[str, Any]:
    """Project-level MCP configs committed to a repository.

    ``source_path`` is the config's path relative to the repository root (for
    example ``.cursor/mcp.json``), so passport IDs are the same on every
    checkout, laptop and CI runner, and approvals can be committed next to them.
    """
    root = Path(repo)
    if not root.is_dir():
        raise InputError(f"--repo is not a folder: {repo}")
    locations: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    paths: list[Path] = []
    for client, parts in _WORKSPACE_CONFIGS:
        label = "/".join(parts)
        path = root.joinpath(*parts)
        row: dict[str, Any] = {"client": client, "location": label, "status": "missing", "servers": 0, "error": None}
        try:
            if path.is_file():
                found = _candidates_from_location(_load_config(path), label, client, None)
                candidates += found
                paths.append(path)
                row.update(status="found", servers=len(found))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            row.update(status="invalid_json", error=_safe_error(exc))
        except OSError as exc:
            row.update(status="unreadable", error=_safe_error(exc))
        except ValueError as exc:
            row.update(status="invalid_format", error=str(exc))
        locations.append(row)
    return {"locations": locations, "candidates": candidates, "config_paths": paths}


def _local_scope(source_path: str) -> str:
    """User-level config, or a project's: a workspace config or a Claude Code per-project block."""
    return "project" if source_path.startswith("<workspace:") or "#projects/" in source_path else "user"


def _load_approvals(path: Path | None) -> list[dict[str, Any]]:
    if path is None or not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputError(f"cannot read approvals file {path.name}: {_safe_error(exc)}") from exc
    approvals = data.get("approvals") if isinstance(data, dict) else None
    if not isinstance(approvals, list):
        raise InputError(f"approvals file {path.name} must contain an 'approvals' list")
    return [a for a in approvals if isinstance(a, dict)]


def _server_lines(paths: list[Path], tools: list[dict[str, Any]], root: Path | None) -> dict[str, int]:
    """passport_id -> line of the server's entry, only where its name appears as a key exactly once."""
    lines: dict[str, int] = {}
    for path in paths if root else []:
        label = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8-sig")
        for tool in tools:
            if tool["source_path"] == label:
                name = tool["tool_name"]
                quoted, bare = re.escape(json.dumps(name, ensure_ascii=False)), re.escape(name)
                pattern = (rf"^\s*\[mcp_servers\.(?:{quoted}|{bare})\]" if path.suffix == ".toml"
                           else rf"{quoted}\s*:")
                hits = list(re.finditer(pattern, text, re.MULTILINE))
                if len(hits) == 1:
                    lines[tool["passport_id"]] = text.count("\n", 0, hits[0].end()) + 1
    return lines


def run_scan(
    repo: str | Path | None = None,
    configs: list[str | Path] | None = None,
    local: bool = False,
    include_clients: bool = False,
    approvals_path: str | Path | None = None,
    policies_path: str | Path | None = None,
    base_dir: str | Path = ".",
) -> dict[str, Any]:
    """Run a stateless scan and return a metadata-only report (nothing is written)."""
    if not (repo or configs or local):
        raise InputError("nothing to scan: give --repo, --config or --local")
    try:
        rules = [r for r in load_policies(policies_path or DEFAULT_POLICIES) if r["applies_to"] == "passport"]
    except (OSError, ValueError) as exc:
        raise InputError(f"invalid policy file: {exc}") from exc

    candidates: list[dict[str, Any]] = []
    locations: list[dict[str, Any]] = []
    raw_paths: list[Path] = []
    if repo:
        found = scan_repository(repo)
        candidates += [{**c, "scope": "project"} for c in found["candidates"]]
        locations += found["locations"]
        raw_paths += found["config_paths"]
        if approvals_path is None and (Path(repo) / REPO_APPROVALS).exists():
            approvals_path = Path(repo) / REPO_APPROVALS
    if configs:
        missing = [str(c) for c in configs if not Path(c).is_file()]
        if missing:
            raise InputError(f"config file not found: {', '.join(missing)}")
        try:
            candidates += discover_tools(list(configs), base_dir)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            raise InputError(f"cannot parse config: {_safe_error(exc)}") from exc
        locations += [{"client": UNKNOWN, "location": str(c), "status": "found", "error": None} for c in configs]
        raw_paths += [Path(c) for c in configs]
    if local:
        summary = scan_local_machine()
        candidates += [{**c, "scope": _local_scope(c["source_path"])} for c in summary["candidates"]]
        locations += summary["locations"]
        if include_clients:
            from .installed import scan_installed_clients
            candidates += scan_installed_clients()["candidates"]

    approvals = _load_approvals(Path(approvals_path) if approvals_path else None)
    findings = evaluate_policies(rules, candidates, {}, approvals)
    tools = []
    for cand in sorted(candidates, key=lambda c: (c["source_path"], c["tool_name"], c["passport_id"])):
        state, approval_id = _approval_state(cand["passport_id"], approvals, cand["config_hash"])
        tool = {k: cand.get(k, UNKNOWN) for k in OUTPUT_FIELDS if k != "minted_at"}
        tool["scope"] = cand.get("scope", UNKNOWN)
        tool["approval"] = state
        tool["approval_id"] = approval_id or UNKNOWN
        tool["changed_since_approval"] = changed_since_approval(cand["passport_id"], approvals, cand["config_hash"])
        tool["policy_findings"] = [
            {k: f[k] for k in ("rule_id", "severity", "title", "evidence", "explanation")}
            for f in findings if f["passport_id"] == cand["passport_id"]
        ]
        tools.append(tool)
    report = {
        "schema": "autodiscover.scan/v1",
        "scanned_at": _now(),
        "approvals_file": Path(approvals_path).name if approvals_path else None,
        "locations": [{k: loc.get(k) for k in ("client", "location", "status", "error")} for loc in locations],
        "summary": {
            "tools": len(tools),
            "mcp_servers": sum(t["passport_type"] == PASSPORT_TYPE for t in tools),
            "approved": sum(t["approval"] == "approved" for t in tools),
            "unapproved": sum(t["approval"] != "approved" for t in tools),
            "findings": {s: sum(f["severity"] == s for t in tools for f in t["policy_findings"]) for s in SEVERITIES},
        },
        "tools": tools,
    }
    report["_lines"] = _server_lines(raw_paths, tools, Path(repo) if repo else None)
    report["_raw_secret_values"] = raw_secret_values_from_configs(raw_paths)
    return report


# ── Gate ───────────────────────────────────────────────────────────────────────

def unread_configs(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Config files that exist but could not be parsed or opened."""
    return [loc for loc in report["locations"] if loc["status"] in UNREAD]


def gate(report: dict[str, Any], fail_on: str = "unapproved") -> tuple[bool, list[str]]:
    """Return (passed, reasons). ``unapproved`` fails on any MCP server that is not
    approved; a severity fails on any finding at that severity or above. A config
    that exists but can't be read fails both: its servers are unknown, not absent."""
    if fail_on == "never":
        return True, []
    reasons = [f"{loc['location']} could not be read ({loc['status']}), so its servers were not checked"
               for loc in unread_configs(report)]
    if fail_on == "unapproved":
        for t in report["tools"]:
            if t["passport_type"] == PASSPORT_TYPE and t["approval"] != "approved":
                state = "CHANGED since it was approved" if t["changed_since_approval"] else t["approval"].upper()
                reasons.append(f"{t['tool_name']} in {t['source_path']} is {state} "
                               f"(passport {t['passport_id']})")
        return not reasons, reasons
    order = sorted(SEVERITIES, key=SEVERITIES.index, reverse=True)  # critical first
    blocking = set(order[: order.index(fail_on) + 1])
    for t in report["tools"]:
        for f in t["policy_findings"]:
            if f["severity"] in blocking:
                reasons.append(f"{f['rule_id']} {f['severity'].upper()} on {t['tool_name']} "
                               f"in {t['source_path']}: {f['title']}")
    return not reasons, reasons


# ── Rendering ──────────────────────────────────────────────────────────────────

def render_text(report: dict[str, Any], passed: bool, reasons: list[str]) -> str:
    s = report["summary"]
    lines = [f"AutoDiscover scan: {s['tools']} tool(s), {s['approved']} approved, {s['unapproved']} not approved", ""]
    for t in report["tools"]:
        rules = ", ".join(f"{f['rule_id']}:{f['severity']}" for f in t["policy_findings"]) or "none"
        lines += [
            f"{t['tool_name']}  [{t['approval'].upper()}]",
            f"  passport  {t['passport_id']}",
            f"  config    {t['source_path']} ({t['client']})",
            f"  command   {t['command']}   access {t['access_mode']}",
            f"  rules     {rules}",
        ]
    unread = unread_configs(report)
    lines += [f"{loc['location']}  [NOT READ: {loc['status']}]" for loc in unread]
    if not report["tools"] and not unread:
        lines.append("No MCP servers found.")
    lines += ["", "PASS" if passed else "FAIL"] + [f"  - {r}" for r in reasons]
    return "\n".join(lines) + "\n"


def _md(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any], passed: bool, reasons: list[str]) -> str:
    s = report["summary"]
    status = "Passed" if passed else "Failed"
    out = [
        f"## AutoDiscover: {status}",
        "",
        f"{s['tools']} tool(s) found, **{s['approved']} approved**, **{s['unapproved']} not approved**.",
        "",
    ]
    if reasons:
        out += ["**Why it failed**", ""] + [f"- {_md(r)}" for r in reasons] + [""]
    if report["tools"]:
        out += ["| Tool | Config | Approval | Access | Rules | Passport ID |", "|---|---|---|---|---|---|"]
        for t in report["tools"]:
            rules = ", ".join(f"{f['rule_id']} {f['severity']}" for f in t["policy_findings"]) or "none"
            out.append(f"| {_md(t['tool_name'])} | `{_md(t['source_path'])}` | {t['approval'].upper()} | "
                       f"{_md(t['access_mode'])} | {rules} | `{t['passport_id'][:16]}…` |")
        out.append("")
    if not passed and any(t["approval"] != "approved" for t in report["tools"]):
        out += [
            "To approve a tool after reviewing it, run `python -m autodiscover approve <tool> --by <your name>` in "
            "the repository and commit `.autodiscover/approvals.json`.",
            "",
        ]
    return "\n".join(out) + "\n"


def _public(report: dict[str, Any], passed: bool, reasons: list[str]) -> dict[str, Any]:
    out = {k: v for k, v in report.items() if not k.startswith("_")}
    out["gate"] = {"passed": passed, "reasons": reasons}
    return out


def render(report: dict[str, Any], fmt: str, passed: bool, reasons: list[str]) -> str:
    if fmt == "json":
        return json.dumps(_public(report, passed, reasons), indent=2, sort_keys=True) + "\n"
    if fmt == "markdown":
        return render_markdown(report, passed, reasons)
    if fmt == "footprints":
        from .footprints import build_footprints_evidence
        return json.dumps(build_footprints_evidence(report), indent=2) + "\n"
    if fmt == "sarif":
        from .sarif import build_sarif
        return json.dumps(build_sarif(report, report.get("_path_prefix", "")), indent=2) + "\n"
    if fmt == "cyclonedx":
        from .aibom import build_cyclonedx
        return json.dumps(build_cyclonedx(report), indent=2) + "\n"
    return render_text(report, passed, reasons)


def safe_render(report: dict[str, Any], fmt: str, passed: bool, reasons: list[str]) -> str:
    """Render, then leak-scan against the scanned configs' raw secret values. Fail closed."""
    text = render(report, fmt, passed, reasons)
    leaks = _leak_kinds(text, report.get("_raw_secret_values", []))
    if leaks:
        raise RuntimeError(f"output blocked: secret scan found {', '.join(sorted(set(leaks)))}")
    return text


# ── Entry point ────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="autodiscover",
                                     description="AutoDiscover: find AI tools and check them against your rules.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {AUTODISCOVER_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan MCP configs (read-only, writes no registry)")
    scan.add_argument("--repo", help="repository folder: scans " + ", ".join("/".join(p) for _, p in _WORKSPACE_CONFIGS))
    scan.add_argument("--config", action="append", default=[], help="an MCP config file (repeatable)")
    scan.add_argument("--local", action="store_true", help="scan this machine's AI clients' configs")
    scan.add_argument("--include-clients", action="store_true", help="with --local: also list installed AI "
                                                                       "CLIs, apps and editor extensions")
    scan.add_argument("--approvals", help=f"approvals JSON (default with --repo: <repo>/{REPO_APPROVALS})")
    scan.add_argument("--policies", help="policy-as-code JSON (default: the bundled fixtures/policies.json)")
    scan.add_argument("--format", choices=("text", "json", "markdown", "cyclonedx", "footprints", "sarif"),
                      default="text", help="cyclonedx: a CycloneDX 1.6 AI-BOM of the tools found; footprints: "
                                           "MCP server evidence in Forkit Footprints' evidence format; sarif: findings "
                                           "for GitHub code scanning")
    scan.add_argument("--sarif-root", help="with --format sarif: folder the file paths are relative to, when it is a "
                                           "parent of --repo (default: --repo itself)")
    scan.add_argument("--output", help="also write the report to this file")
    scan.add_argument("--summary-file", help="append a Markdown summary to this file (e.g. $GITHUB_STEP_SUMMARY)")
    scan.add_argument("--fail-on", choices=FAIL_ON, default="unapproved",
                      help="unapproved (default): fail if any MCP server is not approved; a severity: fail on "
                           "findings at or above it; never: always exit 0")
    approve = sub.add_parser("approve", help="record that you reviewed and approve a repository's MCP servers")
    approve.add_argument("tools", nargs="*", metavar="TOOL", help="tool name or passport ID (first 8+ characters)")
    approve.add_argument("--all", action="store_true", help="approve every MCP server that is not approved yet")
    approve.add_argument("--by", required=True, help="who approves, for example a name or team")
    approve.add_argument("--repo", default=".", help="repository folder (default: the current one)")
    approve.add_argument("--approvals", help=f"approvals JSON to write (default: <repo>/{REPO_APPROVALS})")
    approve.add_argument("--action", action="append", default=[], metavar="CALL",
                         help="runtime action the tool may take, e.g. fs.read_file (repeatable, '*' for any)")
    approve.add_argument("--note", default="", help="why it was approved")
    return parser


def approve_tools(args: argparse.Namespace) -> int:
    """Approve servers with the settings they have now, and say what was approved."""
    if bool(args.tools) == args.all:
        raise InputError("name the tools to approve, or use --all")
    path = Path(args.approvals) if args.approvals else Path(args.repo) / REPO_APPROVALS
    report = run_scan(repo=args.repo, approvals_path=path)
    open_tools = [t for t in report["tools"] if t["approval"] != "approved"]
    try:
        chosen = open_tools if args.all else select_tools(report["tools"], args.tools)
        records = [build_record(t, args.by, args.action, args.note) for t in chosen]
        if records:
            save_approvals(path, records)
    except ApprovalError as exc:
        raise InputError(str(exc)) from exc
    for t in chosen:
        print(f"approved {t['tool_name']} in {t['source_path']} (passport {t['passport_id'][:16]}…)")
    print(f"{len(chosen)} approval(s) written to {path}" if chosen else "Nothing to approve.")
    for loc in unread_configs(report):
        print(f"autodiscover: {loc['location']} could not be read ({loc['status']}), its servers were not approved",
              file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "approve":
        try:
            return approve_tools(args)
        except InputError as exc:
            print(f"autodiscover: {exc}", file=sys.stderr)
            return 2
    try:
        report = run_scan(repo=args.repo, configs=args.config, local=args.local,
                          include_clients=args.include_clients, approvals_path=args.approvals,
                          policies_path=args.policies)
        if args.sarif_root and args.repo:
            try:
                prefix = Path(args.repo).resolve().relative_to(Path(args.sarif_root).resolve())
            except ValueError as exc:
                raise InputError("--sarif-root must be --repo or one of its parent folders") from exc
            report["_path_prefix"] = "" if prefix == Path(".") else prefix.as_posix()
        passed, reasons = gate(report, args.fail_on)
        text = safe_render(report, args.format, passed, reasons)
        summary = safe_render(report, "markdown", passed, reasons) if args.summary_file else None
    except InputError as exc:
        print(f"autodiscover: {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(f"autodiscover: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    if summary:
        with open(args.summary_file, "a", encoding="utf-8") as fh:
            fh.write(summary)
    return 0 if passed else 1
