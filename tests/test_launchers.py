"""Launchers (merge M8): double-click on Windows, one command on macOS/Linux."""

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def test_windows_launcher_uses_crlf_and_starts_the_app() -> None:
    raw = (REPO / "Start AutoDiscover.cmd").read_bytes()
    assert b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b"")
    text = raw.decode()
    assert 'cd /d "%~dp0"' in text and "streamlit run app.py" in text


def test_unix_launcher_starts_the_app() -> None:
    text = (REPO / "start-autodiscover.sh").read_text()
    assert text.startswith("#!/usr/bin/env sh") and "streamlit run app.py" in text


def test_launchers_ask_for_the_python_streamlit_needs() -> None:
    """Streamlit 1.67+ has no release for Python 3.10, so letting 3.10 through ends in a failed install."""
    for name in ("Start AutoDiscover.cmd", "start-autodiscover.sh"):
        text = (REPO / name).read_text()
        assert "(3, 11)" in text and "Python 3.11 or newer" in text
