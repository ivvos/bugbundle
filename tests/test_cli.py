"""CLI behaviour and end-to-end smoke tests."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from bugbundle.cli import main
from tests.conftest import JOURNAL_CMD, FakeRunner, make_redactor

SRC = Path(__file__).resolve().parents[1] / "src"


def _module(*args):
    env = dict(os.environ, PYTHONPATH=str(SRC))
    return subprocess.run(
        [sys.executable, "-m", "bugbundle", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


def test_module_version_and_modules_command():
    version = _module("--version")
    assert version.returncode == 0
    assert "bugbundle 0.1.0" in version.stdout

    modules = _module("modules")
    assert modules.returncode == 0
    assert "wifi" in modules.stdout
    assert "bluetooth" in modules.stdout


def test_module_help_shows_examples_and_epigraph():
    result = _module("--help")
    assert result.returncode == 0
    assert "bugbundle collect wifi" in result.stdout
    assert "exit codes" in result.stdout
    assert "present day. present time." in result.stdout


def test_collect_stdout_prints_valid_json():
    out = io.StringIO()
    runner = FakeRunner()
    code = main(
        ["collect", "wifi", "--stdout", "--format", "json"],
        stdout=out,
        interactive=False,
        runner=runner,
        redactor=make_redactor(),
    )
    assert code == 0
    payload = json.loads(out.getvalue())
    assert payload["metadata"]["module"] == "wifi"
    assert ("ip", "-j", "addr", "show") in runner.calls


def test_output_file_is_written_with_private_permissions(tmp_path):
    destination = tmp_path / "report.json"
    out = io.StringIO()
    code = main(
        ["collect", "wifi", "--output", str(destination), "--yes"],
        stdout=out,
        interactive=False,
        runner=FakeRunner(),
        redactor=make_redactor(),
    )
    assert code == 0
    assert destination.exists()
    assert json.loads(destination.read_text())["schema_version"] == "1.0"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert "Report preview" in out.getvalue()
    assert f"Report written to: {destination}" in out.getvalue()


def test_interactive_decline_writes_nothing(tmp_path, monkeypatch):
    destination = tmp_path / "declined.md"
    monkeypatch.setattr("builtins.input", lambda *_: "n")
    code = main(
        ["collect", "wifi", "--output", str(destination)],
        stdout=io.StringIO(),
        interactive=True,
        runner=FakeRunner(),
        redactor=make_redactor(),
    )
    assert code == 1
    assert not destination.exists()


def test_format_is_inferred_from_output_suffix(tmp_path):
    destination = tmp_path / "inferred.json"
    code = main(
        ["collect", "wifi", "--output", str(destination), "--yes"],
        stdout=io.StringIO(),
        interactive=False,
        runner=FakeRunner(),
        redactor=make_redactor(),
    )
    assert code == 0
    assert json.loads(destination.read_text())["schema_version"] == "1.0"


def test_include_logs_flag_reaches_collector():
    runner = FakeRunner()
    code = main(
        ["collect", "wifi", "--stdout", "--format", "json", "--include-logs"],
        stdout=io.StringIO(),
        interactive=False,
        runner=runner,
        redactor=make_redactor(),
    )
    assert code == 0
    assert JOURNAL_CMD in runner.calls


def test_invalid_timeout_returns_usage_error():
    code = main(
        ["collect", "wifi", "--timeout", "0", "--stdout"],
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        runner=FakeRunner(),
    )
    assert code == 2


def test_existing_file_not_overwritten_without_force(tmp_path):
    # Regression: output path was silently overwritten. Without --force in a
    # non-interactive context the command must refuse and exit non-zero.
    destination = tmp_path / "existing.md"
    destination.write_text("user data")
    err = io.StringIO()
    code = main(
        ["collect", "wifi", "--output", str(destination), "--yes"],
        stdout=io.StringIO(),
        stderr=err,
        interactive=False,
        runner=FakeRunner(),
        redactor=make_redactor(),
    )
    assert code == 1
    assert destination.read_text() == "user data"
    assert "already exists" in err.getvalue()


def test_force_overwrites_existing_file(tmp_path):
    destination = tmp_path / "existing.md"
    destination.write_text("old content")
    code = main(
        ["collect", "wifi", "--output", str(destination), "--yes", "--force"],
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        interactive=False,
        runner=FakeRunner(),
        redactor=make_redactor(),
    )
    assert code == 0
    assert "BugBundle Wi-Fi Diagnostic Report" in destination.read_text()


def test_keyboard_interrupt_declines_write(tmp_path, monkeypatch):
    destination = tmp_path / "kb.md"

    def raise_interrupt(*_):
        raise KeyboardInterrupt()

    monkeypatch.setattr("builtins.input", raise_interrupt)
    code = main(
        ["collect", "wifi", "--output", str(destination)],
        stdout=io.StringIO(),
        interactive=True,
        runner=FakeRunner(),
        redactor=make_redactor(),
    )
    assert code == 1
    assert not destination.exists()


def test_plain_output_contains_no_ansi(tmp_path):
    out = io.StringIO()
    code = main(
        ["collect", "wifi", "--output", str(tmp_path / "plain.md"), "--yes"],
        stdout=out,
        stderr=io.StringIO(),
        interactive=False,
        runner=FakeRunner(),
        redactor=make_redactor(),
    )
    assert code == 0
    assert "\033[" not in out.getvalue()


def test_modules_color_mode_renders_layer_chrome(monkeypatch):
    for name in ("NO_COLOR", "TERM"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    out = io.StringIO()
    code = main(["modules"], stdout=out, stderr=io.StringIO())
    assert code == 0
    rendered = out.getvalue()
    assert "B U G B U N D L E" in rendered
    assert "wifi" in rendered
    assert "bluetooth" in rendered


def test_colored_terminal_renders_banner_and_glance(tmp_path, monkeypatch):
    for name in ("NO_COLOR", "TERM"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    destination = tmp_path / "cool.md"
    out = io.StringIO()
    code = main(
        ["collect", "wifi", "--output", str(destination), "--yes"],
        stdout=out,
        stderr=io.StringIO(),
        interactive=False,
        runner=FakeRunner(),
        redactor=make_redactor(),
    )
    assert code == 0
    rendered = out.getvalue()
    assert "\033[" in rendered
    assert "B U G B U N D L E" in rendered
    assert "at a glance" in rendered
    assert "trace" in rendered
    assert (
        "no confirmed problems" in rendered
        or "action recommended" in rendered
        or "not enough evidence" in rendered
    )
    # ANSI styling is terminal chrome only; the report file stays clean.
    assert "\033[" not in destination.read_text()


def test_no_color_flag_disables_styling(tmp_path, monkeypatch):
    for name in ("NO_COLOR", "TERM"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    out = io.StringIO()
    code = main(
        ["--no-color", "collect", "wifi", "--output", str(tmp_path / "x.md"), "--yes"],
        stdout=out,
        stderr=io.StringIO(),
        interactive=False,
        runner=FakeRunner(),
        redactor=make_redactor(),
    )
    assert code == 0
    assert "\033[" not in out.getvalue()


def test_real_end_to_end_module_run():
    """Deterministic assertions only; no assumption about host network state."""
    result = _module("collect", "wifi", "--stdout", "--format", "json", "--timeout", "4")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["metadata"]["module"] == "wifi"
    assert isinstance(payload["network"]["interfaces"], list)
    assert isinstance(payload["diagnostics"]["findings"], list)
    assert payload["privacy"]["redaction_summary"]["best_effort"] is True
