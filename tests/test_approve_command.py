"""``python -m autodiscover approve``: reviews recorded without editing JSON by hand."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src import cli


def _write(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    _write(tmp_path / ".cursor/mcp.json", {"mcpServers": {"github-mcp": {"command": "npx", "args": ["a"]},
                                                          "shared": {"command": "npx"}}})
    _write(tmp_path / ".vscode/mcp.json", {"servers": {"shared": {"command": "npx"}}})
    return tmp_path


def _approve(repo: Path, *args: str) -> int:
    return cli.main(["approve", "--repo", str(repo), "--by", "Ada", *args])


def _records(repo: Path) -> list[dict]:
    return json.loads((repo / ".autodiscover/approvals.json").read_text(encoding="utf-8"))["approvals"]


def test_approve_by_name_then_an_edit_needs_a_new_review(repo: Path) -> None:
    assert _approve(repo, "github-mcp", "--action", "repo.read", "--note", "reviewed") == 0
    record, = _records(repo)
    assert (record["approved_by"], record["approved_actions"], record["note"]) == ("Ada", ["repo.read"], "reviewed")

    def state() -> str:
        return next(t["approval"] for t in cli.run_scan(repo=repo)["tools"] if t["tool_name"] == "github-mcp")
    assert state() == "approved"
    _write(repo / ".cursor/mcp.json", {"mcpServers": {"github-mcp": {"command": "npx", "args": ["b"]}}})
    assert state() == "pending"
    assert _approve(repo, "github-mcp") == 0 and state() == "approved"
    assert len(_records(repo)) == 1  # the new review replaces the old one


def test_shared_name_is_refused_and_an_id_works(repo: Path, capsys) -> None:
    assert _approve(repo, "shared") == 2
    assert "matches 2 tools" in capsys.readouterr().err
    assert not (repo / ".autodiscover").exists()
    pid = next(t["passport_id"] for t in cli.run_scan(repo=repo)["tools"] if t["client"] == "vscode")
    assert _approve(repo, pid[:12]) == 0
    assert [r["passport_id"] for r in _records(repo)] == [pid]


def test_all_passes_the_gate_and_keeps_the_rest_of_the_file(repo: Path) -> None:
    other = {"approval_id": "x", "passport_id": "f" * 64, "status": "approved"}
    _write(repo / ".autodiscover/approvals.json", {"_comment": "ours", "approvals": [other]})
    assert cli.main(["scan", "--repo", str(repo)]) == 1
    assert _approve(repo, "--all") == 0
    assert cli.main(["scan", "--repo", str(repo)]) == 0
    data = json.loads((repo / ".autodiscover/approvals.json").read_text(encoding="utf-8"))
    assert data["_comment"] == "ours" and data["approvals"][0] == other and len(data["approvals"]) == 4
    before = (repo / ".autodiscover/approvals.json").read_bytes()
    assert _approve(repo, "--all") == 0  # nothing left to approve, file untouched
    assert (repo / ".autodiscover/approvals.json").read_bytes() == before


@pytest.mark.parametrize("args", [(), ("github-mcp", "--all"), ("no-such-tool",), ("github-mcp", "--by", "  "),
                                  ("github-mcp", "--note", "token ghp_" + "a" * 24)])
def test_bad_requests_write_nothing(repo: Path, args: tuple[str, ...]) -> None:
    assert _approve(repo, *args) == 2
    assert not (repo / ".autodiscover").exists()


def test_broken_approvals_file_is_never_overwritten(repo: Path) -> None:
    path = repo / ".autodiscover/approvals.json"
    path.parent.mkdir()
    path.write_text("{ half", encoding="utf-8")
    assert _approve(repo, "github-mcp") == 2
    assert path.read_text(encoding="utf-8") == "{ half"
