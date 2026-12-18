"""Command-line interface for BugBundle."""

from __future__ import annotations

import argparse
import os
import platform
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .collector.wifi import collect_wifi_report
from .models import Finding, Report
from .privacy import Redactor
from .reporter import json_report, markdown
from .ui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    GREY,
    PINK,
    RED,
    SEVERITY_STYLE,
    WHITE,
    YELLOW,
    Console,
)
from .utils.commands import CommandRunner

PREVIEW_LINES = 18
SEVERITY_ORDER = ("error", "warning", "info")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bugbundle",
        description=(
            "Privacy-first Linux diagnostics. Reports are generated locally; "
            "nothing is uploaded."
        ),
        epilog=(
            "examples:\n"
            "  bugbundle collect wifi                     interactive preview + report\n"
            "  bugbundle collect wifi --include-logs      opt-in redacted journal excerpts\n"
            "  bugbundle collect wifi --stdout -f json    machine-readable output\n"
            "\n"
            "exit codes: 0 success \u00b7 1 report not written \u00b7 2 usage error\n"
            "\n"
            "present day. present time."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"bugbundle {__version__}")
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI styling (also honoured: NO_COLOR, TERM=dumb)",
    )
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("modules", help="list available diagnostic modules")

    collect = subparsers.add_parser("collect", help="collect a diagnostic report")
    collect_sub = collect.add_subparsers(dest="module", required=True)
    wifi = collect_sub.add_parser("wifi", help="collect a Wi-Fi diagnostic report")
    wifi.add_argument("-o", "--output", type=Path, help="report file path")
    wifi.add_argument(
        "-f", "--format", choices=("markdown", "md", "json"), help="report format"
    )
    wifi.add_argument(
        "--include-logs",
        action="store_true",
        help="include opt-in NetworkManager/iwd journal excerpts (redacted)",
    )
    wifi.add_argument(
        "--stdout", action="store_true", help="print the report instead of writing a file"
    )
    wifi.add_argument("--yes", action="store_true", help="skip the write confirmation prompt")
    wifi.add_argument("--force", action="store_true", help="overwrite existing output file without prompting")
    wifi.add_argument(
        "--timeout", type=float, default=5.0, help="per-command timeout in seconds (default: 5)"
    )
    return parser


def _default_redactor() -> Redactor:
    home = Path.home()
    username = home.name if str(home) not in {"/", "."} else None
    return Redactor(home=str(home), username=username, hostname=platform.node())


def _output_format(args: argparse.Namespace) -> str:
    if args.format in {"md", "markdown"}:
        return "markdown"
    if args.format == "json":
        return "json"
    suffix = (args.output.suffix.lower() if args.output else "") or ""
    return "json" if suffix == ".json" else "markdown"


def _default_output(extension: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return Path(f"bugbundle-wifi-{stamp}.{extension}")


def _warn_if_root(stderr: TextIO) -> None:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        print(
            "warning: running as root is not required or recommended; "
            "BugBundle only reads diagnostic data.",
            file=stderr,
        )


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {name: 0 for name in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def _glance_rows(report: Report, redactor: Redactor, elapsed: float | None = None) -> list[object]:
    """Build styled rows for the terminal 'at a glance' panel.

    Each non-string row is ``(label, [(text, tokens), ...])`` so colour is
    applied only after the visible width has been computed.
    """
    severity = _severity_counts(report.findings)
    confirmed_findings = [f for f in report.findings if f.status == "confirmed"]
    confirmed = len(confirmed_findings)
    possible = sum(1 for f in report.findings if f.status == "possible")

    if any(f.severity in {"error", "warning"} for f in confirmed_findings):
        verdict = [("\u2716 action recommended", (RED, BOLD))]
    elif confirmed:
        verdict = [("\u2714 no confirmed problems", (CYAN, BOLD))]
    else:
        verdict = [("\u25cc not enough evidence", (GREY,))]

    severity_segments: list[tuple[str, tuple[str, ...]]] = []
    for name in SEVERITY_ORDER:
        count = severity.get(name, 0)
        if not count:
            continue
        glyph, role = SEVERITY_STYLE.get(name, ("?", GREY))
        if name == "info":
            label = "info"
        else:
            label = name if count == 1 else f"{name}s"
        if severity_segments:
            severity_segments.append((" \u00b7 ", (GREY,)))
        severity_segments.append((f"{glyph} {count} {label}", (role,)))
    if not severity_segments:
        severity_segments = [("none", (GREY,))]

    device = report.wireless_devices[0] if report.wireless_devices else None
    if device is None:
        wireless: list[tuple[str, tuple[str, ...]]] = [("not detected", (GREY,))]
    else:
        wireless = [(device.interface, (WHITE, BOLD))]
        if device.channel:
            wireless += [(" \u00b7 channel ", (GREY,)), (str(device.channel), (WHITE,))]

    services = report.services
    nm_state = services.network_manager.state
    state_tokens = {
        "active": (GREEN, BOLD),
        "failed": (RED, BOLD),
        "activating": (YELLOW,),
        "deactivating": (YELLOW,),
        "inactive": (GREY,),
    }.get(nm_state, (GREY,))
    radio = services.wifi_radio
    if radio == "enabled":
        radio_tokens: tuple[str, ...] = (GREEN,)
    elif radio == "disabled":
        radio_tokens = (RED,)
    else:
        radio_tokens = (GREY,)
    service_segments = [
        ("NetworkManager ", (GREY,)),
        (nm_state, state_tokens),
        (" \u00b7 radio ", (GREY,)),
        (radio, radio_tokens),
    ]

    redactions = sum(redactor.summary().get("redacted_values", {}).values())
    logs = "included (opt-in)" if report.logs else "excluded (default)"
    privacy_segments = [
        (f"{redactions} values redacted", (WHITE,)),
        (" \u00b7 logs ", (GREY,)),
        (logs, (WHITE,)),
    ]

    rows: list[object] = [
        ("verdict", verdict),
        ("findings", severity_segments),
        (
            "status",
            [
                (f"{confirmed} confirmed", (WHITE,)),
                (" \u00b7 ", (GREY,)),
                (f"{possible} possible", (GREY,)),
            ],
        ),
        ("wireless", wireless),
        ("service", service_segments),
        ("privacy", privacy_segments),
    ]
    if elapsed is not None:
        rows.append(
            (
                "trace",
                [
                    (f"{elapsed:.2f}s", (WHITE,)),
                    (" \u00b7 ", (GREY,)),
                    (f"{len(report.interfaces)} interfaces", (WHITE,)),
                    (" \u00b7 ", (GREY,)),
                    (f"{len(report.wireless_devices)} wireless", (WHITE,)),
                ],
            )
        )
    return rows


def _print_preview(console: Console, text: str) -> None:
    lines = text.splitlines()
    if console.color:
        console.rule("layer 02 // report preview")
        console.line("\n".join(lines[:PREVIEW_LINES]))
        console.hint(f"\u2026 {len(lines)} lines total")
    else:
        console.line("Report preview (first lines):")
        console.line("\n".join(lines[:PREVIEW_LINES]))
        console.line(f"... ({len(lines)} lines total)")


def _collect_wifi(
    args: argparse.Namespace,
    console: Console,
    err_console: Console,
    *,
    runner: CommandRunner | None = None,
    redactor: Redactor | None = None,
    interactive: bool | None = None,
) -> int:
    out = console.stream
    if args.timeout <= 0:
        err_console.line("error: --timeout must be greater than zero")
        return 2
    _warn_if_root(err_console.stream)
    active_runner = runner if runner is not None else CommandRunner(timeout=args.timeout)
    active_redactor = redactor if redactor is not None else _default_redactor()

    if console.color and not args.stdout:
        console.banner(__version__)
        console.status("reading the local layer\u2026")

    started = time.monotonic()
    try:
        report = collect_wifi_report(
            active_runner,
            active_redactor,
            include_logs=args.include_logs,
        )
        elapsed = time.monotonic() - started
        if _output_format(args) == "json":
            text = json_report.render(report, active_redactor)
            extension = "json"
        else:
            text = markdown.render(report, active_redactor)
            extension = "md"
    except (OSError, ValueError) as exc:
        err_console.error(f"error: report generation failed: {exc.__class__.__name__}")
        return 1

    if args.stdout:
        out.write(text)
        return 0

    if console.color:
        console.line()
        console.panel(
            "layer 01 // at a glance",
            _glance_rows(report, active_redactor, elapsed),
        )
        console.line()

    _print_preview(console, text)
    console.line()

    write_report = True
    is_interactive = interactive if interactive is not None else sys.stdin.isatty()

    destination = args.output or _default_output(extension)

    # Check if file exists and handle overwrite
    if destination.exists() and not args.force:
        if is_interactive and not args.yes:
            try:
                answer = console.ask(f"{destination} exists. Overwrite?", default="n")
            except (EOFError, KeyboardInterrupt):
                answer = "n"
            write_report = answer.strip().lower() in {"y", "yes"}
        else:
            err_console.error(
                f"error: {destination} already exists (use --force to overwrite)"
            )
            return 1

    if is_interactive and not args.yes and not destination.exists():
        try:
            answer = console.ask("Write this report to disk?", default="n")
        except (EOFError, KeyboardInterrupt):
            answer = "n"
        write_report = answer.strip().lower() in {"y", "yes"}

    if not write_report:
        console.warn("No file was written. Nothing was uploaded.")
        return 1

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding="utf-8")
        # Reports can contain system details; keep them owner-readable only.
        os.chmod(destination, 0o600)
    except OSError as exc:
        err_console.error(f"error: could not write {destination}: {exc.__class__.__name__}")
        return 1

    console.ok(f"Report written to: {destination}")
    console.hint("Review the complete report before sharing it. Redaction is best-effort.")
    return 0


def main(
    argv: list[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    runner: CommandRunner | None = None,
    redactor: Redactor | None = None,
    interactive: bool | None = None,
) -> int:
    """CLI entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    out: TextIO = stdout if stdout is not None else sys.stdout
    err: TextIO = stderr if stderr is not None else sys.stderr
    color = False if getattr(args, "no_color", False) else None
    console = Console(out, color=color)
    err_console = Console(err, color=color)
    extra: dict[str, Any] = {
        "runner": runner,
        "redactor": redactor,
        "interactive": interactive,
    }

    if args.command is None:
        if console.color:
            console.banner(__version__)
        parser.print_help(file=out)
        return 0
    if args.command == "modules":
        if console.color:
            console.banner(__version__)
            console.rule("layer 00 // modules")
        console.line("Available diagnostic modules:" if not console.color else "  // available layers")
        ready = console.paint("\u25cf", RED, BOLD) if console.color else "-"
        badge = f"   {console.paint('ready', PINK)}" if console.color else ""
        console.line(f"  {ready} wifi      Wi-Fi diagnostics (v0.1){badge}")
        console.line()
        console.line("Planned for later releases (not implemented):")
        planned = console.paint("\u25cb", DIM) if console.color else "-"
        for name in ("audio", "bluetooth", "display/gpu", "boot/systemd", "storage", "usb"):
            console.line(f"  {planned} {name}")
        return 0
    if args.command == "collect":
        return _collect_wifi(args, console, err_console, **extra)
    parser.print_help(file=out)
    return 2
