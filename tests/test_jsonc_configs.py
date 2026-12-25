"""Editor config files with comments and trailing commas (JSONC) are scanned like plain JSON."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src import cli
from src.engine import _strip_jsonc, discover_tools, raw_secret_values_from_configs

SECRET = "FAKE_jsonc_token_DO_NOT_USE"
JSONC = """{
  // servers for this project
  "servers": {
    /* the docs server,
       reviewed */
    "docs-mcp": {
      "url": "https://docs.example/mcp", // keep the double slash in the URL
      "headers": { "X-Key": "@SECRET@" },
    },
    "odd-mcp": { "command": "npx", "args": ["// not a comment", "/* nor this */", "a,]", "quote \\" // in",], },
  },
}
""".replace("@SECRET@", SECRET)


def _repo(tmp_path: Path, text: str) -> Path:
    path = tmp_path / ".vscode" / "mcp.json"
    path.parent.mkdir()
    path.write_text(text, encoding="utf-8")
    return path


def test_commented_config_is_scanned_and_strings_are_untouched(tmp_path: Path) -> None:
    path = _repo(tmp_path, JSONC)
    found = {c["tool_name"]: c for c in discover_tools([path], tmp_path)}
    assert found["docs-mcp"]["url"] == "https://docs.example/mcp"
    assert found["odd-mcp"]["args"] == ["// not a comment", "/* nor this */", "a,]", 'quote " // in']
    assert {t["tool_name"] for t in cli.run_scan(repo=tmp_path)["tools"]} == {"docs-mcp", "odd-mcp"}


def test_comments_do_not_change_the_passport_or_config_hash(tmp_path: Path) -> None:
    path = _repo(tmp_path, JSONC)
    commented = discover_tools([path], tmp_path)
    path.write_text(json.dumps(json.loads(_strip_jsonc(JSONC))), encoding="utf-8")
    assert discover_tools([path], tmp_path) == commented


def test_secrets_in_a_commented_config_are_known_to_the_leak_scan(tmp_path: Path) -> None:
    path = _repo(tmp_path, JSONC)
    assert SECRET in raw_secret_values_from_configs([path])
    assert SECRET not in json.dumps(discover_tools([path], tmp_path))


def test_broken_json_still_fails_with_its_line_number(tmp_path: Path) -> None:
    path = _repo(tmp_path, '{\n  // note\n  "servers": oops\n}')
    with pytest.raises(json.JSONDecodeError) as err:
        discover_tools([path], tmp_path)
    assert err.value.lineno == 3
