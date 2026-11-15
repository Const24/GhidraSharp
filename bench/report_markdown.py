"""Markdown for the reports bench/ writes, clean under the markdownlint config at the repository root:
tables whose pipes line up as a terminal shows them, and no line past 140 characters."""
from __future__ import annotations

import re
import textwrap
import unicodedata

LINE = 140


def width(text: str) -> int:
    """The columns a terminal gives text, which is how markdownlint lines a table up: an emoji takes two."""
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def cell(text: object) -> str:
    """Text for one table cell: a single line, with a pipe escaped and no `<` read as HTML."""
    return " ".join(str(text).split()).replace("|", "\\|").replace("<", "&lt;")


def table(header: list[str], rows: list[list[object]], align: str = "") -> list[str]:
    """A table's lines. `align` holds l, r or c per column; a column it leaves out is l."""
    cells = [[cell(c) for c in row] for row in [header, *rows]]
    sides = align.ljust(len(header), "l")
    widths = [max(3, *(width(row[i]) for row in cells)) for i in range(len(header))]

    def fit(text: str, w: int, side: str) -> str:
        room = w - width(text)
        left = room if side == "r" else room // 2 if side == "c" else 0
        return " " * left + text + " " * (room - left)

    def rule(w: int, side: str) -> str:
        return {"r": "-" * (w - 1) + ":", "c": ":" + "-" * (w - 2) + ":"}.get(side, "-" * w)

    def line(parts: list[str]) -> str:
        return "| " + " | ".join(parts) + " |"

    return [line([fit(c, w, s) for c, w, s in zip(cells[0], widths, sides)]),
            line([rule(w, s) for w, s in zip(widths, sides)]),
            *(line([fit(c, w, s) for c, w, s in zip(row, widths, sides)]) for row in cells[1:])]


def paragraph(text: str, first: str = "", rest: str = "") -> list[str]:
    """Prose wrapped to the line limit; `first` and `rest` indent the first line and the others, as a list item needs."""
    return textwrap.wrap(" ".join(text.split()), LINE, initial_indent=first, subsequent_indent=rest,
                         break_long_words=False, break_on_hyphens=False)


def code(text: str, language: str = "text") -> list[str]:
    """A fenced block holding text as it is, each line cut at the limit, and a fence no run of backticks in it closes."""
    fence = "`" * max(3, 1 + max((len(run) for run in re.findall("`+", text)), default=0))
    lines = []
    for raw in text.expandtabs(4).splitlines() or [""]:
        raw = raw.rstrip()
        if not raw:
            lines.append("")
        for at in range(0, len(raw), LINE):
            lines.append(raw[at:at + LINE].rstrip())
    return [fence + language, *lines, fence]


def document(blocks: list[list[str]]) -> str:
    """The blocks, a blank line between each, and the file ending in one newline."""
    return "\n\n".join("\n".join(block) for block in blocks if block) + "\n"
