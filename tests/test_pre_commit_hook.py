"""The published pre-commit hook runs whenever a file the gate reads is committed."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from src.cli import REPO_APPROVALS, build_parser
from src.engine import _WORKSPACE_CONFIGS

yaml = pytest.importorskip("yaml")
HOOK, = yaml.safe_load((Path(__file__).resolve().parent.parent / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))


def test_hook_covers_every_config_the_gate_reads() -> None:
    watched = ["/".join(parts) for _, parts in _WORKSPACE_CONFIGS] + [str(REPO_APPROVALS)]
    assert [p for p in watched if not re.search(HOOK["files"], p)] == []
    assert not re.search(HOOK["files"], "docs/mcp.json")


def test_hook_entry_is_a_valid_command() -> None:
    program, *args = shlex.split(HOOK["entry"])
    assert program == "autodiscover"
    assert build_parser().parse_args(args).fail_on == "unapproved"
