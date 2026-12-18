"""Terminal styling stays opt-in and never leaks into piped output."""

from __future__ import annotations

import io

from bugbundle.ui import Console, color_enabled


def _clean_env(monkeypatch):
    for name in ("NO_COLOR", "FORCE_COLOR", "TERM"):
        monkeypatch.delenv(name, raising=False)


def test_pipe_stream_is_plain(monkeypatch):
    _clean_env(monkeypatch)
    assert color_enabled(io.StringIO()) is False


def test_force_color_enables_style(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert color_enabled(io.StringIO()) is True


def test_no_color_beats_force_color(monkeypatch):
    _clean_env(monkeypatch)
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert color_enabled(io.StringIO()) is False


def test_plain_console_emits_no_ansi():
    stream = io.StringIO()
    console = Console(stream, color=False)
    console.banner("0.1.0")
    console.panel("at a glance", ["findings   none"])
    console.ok("done")
    assert "\033[" not in stream.getvalue()
    assert "B U G B U N D L E" in stream.getvalue()
    assert "at a glance" in stream.getvalue()


def test_colored_console_emits_ansi():
    stream = io.StringIO()
    console = Console(stream, color=True)
    console.banner("0.1.0")
    console.ok("done")
    assert "\033[" in stream.getvalue()


def test_colored_panel_rows_stay_aligned():
    import re

    from bugbundle.ui import BOLD, CYAN

    stream = io.StringIO()
    console = Console(stream, color=True)
    console.panel(
        "layer 01 // at a glance",
        [
            ("verdict", [("no confirmed problems", (CYAN, BOLD))]),
            ("findings", [("2 info", (CYAN,))]),
        ],
        width=50,
    )
    plain = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in stream.getvalue().splitlines()]
    assert len({len(line) for line in plain}) == 1
