"""Terminal presentation helpers with a Wired / Lain-inspired aesthetic.

Everything here is cosmetic and dependency-free. Styling is only emitted when
the destination stream is an interactive terminal, so piped output, log files
and tests stay plain and machine-readable.

Environment variables honoured (the conventional ones):

* ``NO_COLOR``    -- disable colour when set to any value.
* ``FORCE_COLOR`` -- force colour on even when the stream is not a TTY.
* ``TERM=dumb``   -- disable colour.
* ``COLORTERM=truecolor`` / ``TERM=*256color`` -- richer palette selection.
"""

from __future__ import annotations

import os
import shutil
from typing import Iterable, TextIO

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
ITALIC = "\033[3m"

# Colour *roles*. ``Console.paint`` resolves these to the best escape sequence
# the current terminal supports. Callers may also pass raw escape codes.
RED = "red"
PINK = "pink"
CYAN = "cyan"
WHITE = "white"
GREY = "grey"
MAGENTA = "magenta"
GREEN = "green"
YELLOW = "yellow"
BLUE = "blue"

# role -> (24-bit truecolor, xterm-256, basic 16-colour)
_PALETTE: dict[str, tuple[str, str, str]] = {
    "red": ("\033[38;2;255;46;99m", "\033[38;5;197m", "\033[91m"),
    "pink": ("\033[38;2;255;158;203m", "\033[38;5;211m", "\033[95m"),
    "cyan": ("\033[38;2;107;231;255m", "\033[38;5;80m", "\033[96m"),
    "white": ("\033[38;2;236;236;245m", "\033[38;5;255m", "\033[97m"),
    "grey": ("\033[38;2;120;126;150m", "\033[38;5;244m", "\033[90m"),
    "magenta": ("\033[38;2;255;92;160m", "\033[38;5;205m", "\033[95m"),
    "green": ("\033[38;2;120;255;190m", "\033[38;5;121m", "\033[92m"),
    "yellow": ("\033[38;2;255;214;102m", "\033[38;5;221m", "\033[93m"),
    "blue": ("\033[38;2;128;160;255m", "\033[38;5;105m", "\033[94m"),
}

_DEPTH_INDEX = {"true": 0, "256": 1, "16": 2}

SEVERITY_STYLE: dict[str, tuple[str, str]] = {
    "error": ("\u2716", RED),
    "warning": ("\u25b2", YELLOW),
    "info": ("\u25cf", CYAN),
}

# ANSI Shadow rendering of "BUG" — the title card.
_BANNER_ART = (
    " \u2588\u2588\u2588\u2588\u2588\u2588\u2557 \u2588\u2588\u2557   \u2588\u2588\u2557 \u2588\u2588\u2588\u2588\u2588\u2588\u2557 ",
    " \u2588\u2588\u2554\u2550\u2550\u2588\u2588\u2557\u2588\u2588\u2551   \u2588\u2588\u2551\u2588\u2588\u2554\u2550\u2550\u2550\u2550\u255d ",
    " \u2588\u2588\u2588\u2588\u2588\u2588\u2554\u255d\u2588\u2588\u2551   \u2588\u2588\u2551\u2588\u2588\u2551  \u2588\u2588\u2588\u2557",
    " \u2588\u2588\u2554\u2550\u2550\u2588\u2588\u2557\u2588\u2588\u2551   \u2588\u2588\u2551\u2588\u2588\u2551   \u2588\u2588\u2551",
    " \u2588\u2588\u2588\u2588\u2588\u2588\u2554\u255d\u255a\u2588\u2588\u2588\u2588\u2588\u2588\u2554\u255d\u255a\u2588\u2588\u2588\u2588\u2588\u2588\u2554\u255d",
    " \u255a\u2550\u2550\u2550\u2550\u2550\u255d  \u255a\u2550\u2550\u2550\u2550\u2550\u255d  \u255a\u2550\u2550\u2550\u2550\u2550\u255d ",
)

_STATIC = "\u2591\u2592\u2593\u2588\u2593\u2592\u2591"


def color_depth() -> str:
    """Return ``"true"``, ``"256"`` or ``"16"`` for the current terminal."""
    colorterm = os.environ.get("COLORTERM", "").lower()
    term = os.environ.get("TERM", "").lower()
    if colorterm in {"truecolor", "24bit"}:
        return "true"
    if "256color" in term or "truecolor" in term:
        return "256"
    return "16"


def color_enabled(stream: TextIO, *, force: bool | None = None) -> bool:
    """Decide whether to emit ANSI styling for ``stream``."""
    if force is not None:
        return force
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR") is not None:
        return True
    if os.environ.get("TERM", "") == "dumb":
        return False
    isatty = getattr(stream, "isatty", None)
    try:
        return bool(isatty and isatty())
    except (OSError, ValueError):
        return False


def terminal_width(default: int = 72, maximum: int = 78) -> int:
    try:
        columns = shutil.get_terminal_size((default, 24)).columns
    except OSError:
        columns = default
    return max(40, min(columns, maximum))


class Console:
    """A thin, styling-aware wrapper around a text stream."""

    def __init__(self, stream: TextIO, *, color: bool | None = None) -> None:
        self.stream = stream
        self.color = color_enabled(stream, force=color)
        self.depth = color_depth()

    # -- primitives -----------------------------------------------------
    def paint(self, text: str, *tokens: str) -> str:
        if not self.color or not tokens:
            return text
        codes: list[str] = []
        index = _DEPTH_INDEX.get(self.depth, 2)
        for token in tokens:
            palette = _PALETTE.get(token)
            codes.append(palette[index] if palette is not None else token)
        return "".join(codes) + text + RESET

    def line(self, text: str = "", *, flush: bool = False) -> None:
        print(text, file=self.stream, flush=flush)

    def status(self, text: str) -> None:
        """A dim 'in progress' line, printed immediately."""
        self.line(self.paint(f"  \u25b8 {text}", PINK, DIM), flush=True)

    # -- chrome ---------------------------------------------------------
    def banner(self, version: str) -> None:
        width = terminal_width()
        if width >= 62:
            art_width = max(len(row) for row in _BANNER_ART)
            side: list[tuple[str, tuple[str, ...]] | None] = [
                ("B U G B U N D L E", (BOLD, WHITE)),
                ("present day. present time.", (PINK,)),
                ("privacy-first linux diagnostics", (GREY,)),
                (f"v{version} // local only", (CYAN,)),
                None,
                None,
            ]
            self.line()
            for index, art_row in enumerate(_BANNER_ART):
                left = self.paint(art_row.ljust(art_width), RED, BOLD)
                label = side[index]
                if label is None:
                    self.line("  " + left)
                else:
                    text, tokens = label
                    self.line("  " + left + "   " + self.paint(text, *tokens))
        else:
            self.line()
            self.line(
                "  "
                + self.paint("\u25c8  B U G B U N D L E", BOLD, RED)
                + self.paint(f"  //  v{version}", CYAN)
            )
            self.line(
                "  "
                + self.paint("present day. present time.", PINK)
                + self.paint("  //  local only", GREY)
            )
        self.line(
            "  "
            + self.paint(_STATIC, RED)
            + " "
            + self.paint("local trace", GREY)
            + " "
            + self.paint(_STATIC, RED)
        )
        self.line()

    def _panel_row(self, row: object, inner: int) -> str:
        if isinstance(row, str):
            text = row if len(row) <= inner else row[: inner - 1] + "\u2026"
            return self.paint(text.ljust(inner), WHITE)
        label, segments = row  # type: ignore[misc]
        label_text = f"{label:<10} "
        value_plain = "".join(text for text, _ in segments)
        plain = label_text + value_plain
        if len(plain) > inner:
            clipped = plain[: inner - 1] + "\u2026"
            return self.paint(clipped.ljust(inner), WHITE)
        pad = " " * (inner - len(plain))
        styled_label = self.paint(label_text, PINK)
        styled_value = "".join(
            self.paint(text, *tokens) for text, tokens in segments
        )
        return styled_label + styled_value + pad

    def panel(self, title: str, rows: Iterable[object], *, width: int | None = None) -> None:
        width = width or terminal_width()
        inner = width - 4
        heading = f"\u2500 {title} "
        pad = max(0, width - len(heading) - 2)
        border = self.paint("\u2502", RED)
        self.line(
            self.paint("\u256d", RED)
            + self.paint(heading, BOLD, PINK)
            + self.paint("\u2500" * pad + "\u256e", RED)
        )
        for row in rows:
            self.line(border + " " + self._panel_row(row, inner) + " " + border)
        self.line(self.paint("\u2570" + "\u2500" * (width - 2) + "\u256f", RED))

    def rule(self, label: str = "") -> None:
        width = terminal_width()
        if not label:
            self.line(self.paint("\u2500" * width, GREY))
            return
        head = "\u2500\u2500 "
        tail = " "
        used = len(head) + len(label) + len(tail)
        self.line(
            self.paint(head, GREY)
            + self.paint(label, PINK, BOLD)
            + self.paint(tail + "\u2500" * max(0, width - used), GREY)
        )

    def ok(self, text: str) -> None:
        check = self.paint("\u2714", CYAN, BOLD)
        label = self.paint(text, WHITE)
        self.line(f"  {check} {label}")

    def warn(self, text: str) -> None:
        mark = self.paint("\u25b2", YELLOW)
        label = self.paint(text, WHITE)
        self.line(f"  {mark} {label}")

    def error(self, text: str) -> None:
        mark = self.paint("\u2716", RED, BOLD)
        label = self.paint(text, PINK)
        self.line(f"  {mark} {label}")

    def hint(self, text: str) -> None:
        self.line(self.paint(f"  {text}", GREY))

    def ask(self, question: str, *, default: str = "n") -> str:
        mark = self.paint("?", RED, BOLD)
        prompt_text = self.paint(question, WHITE)
        default_text = self.paint(f"[{default}]", GREY)
        return input(f"  {mark} {prompt_text} {default_text} ")
