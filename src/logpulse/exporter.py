"""Stream query output as CSV, JSON Lines, Markdown, or standalone HTML."""

from __future__ import annotations

import csv
import html
import re
from pathlib import Path
from typing import Callable, Iterable, Mapping, TextIO

from .models import JSON
from .utils import atomic_text, json_text

Row = Mapping[str, JSON]
Writer = Callable[[TextIO, tuple[str, ...], Iterable[Row], str], int]
LINE_BREAK = re.compile(r"\r\n?|\n")
FORMULA = re.compile(r"^[\s\uFEFF]*[=+\-@]|^[\t\r\n]")


def _cell(value: JSON) -> str:
    """Format a cell without Python-specific container representations."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json_text(value)


def _csv_cell(value: JSON) -> str:
    """Neutralize formula-leading strings when opened in spreadsheets."""
    text = _cell(value)
    return "'" + text if isinstance(value, str) and FORMULA.match(text) else text


def write_csv(stream: TextIO, columns: tuple[str, ...], rows: Iterable[Row],
              title: str = "") -> int:
    """Write a CSV header followed by rows in the requested column order."""
    writer = csv.writer(stream, lineterminator="\r\n")
    writer.writerow(_csv_cell(column) for column in columns)
    count = 0
    for row in rows:
        writer.writerow(_csv_cell(row.get(column)) for column in columns)
        count += 1
    return count


def write_jsonl(stream: TextIO, columns: tuple[str, ...], rows: Iterable[Row],
                title: str = "") -> int:
    """Write one JSON object per line using the selected columns."""
    count = 0
    for row in rows:
        stream.write(json_text({column: row.get(column) for column in columns}) + "\n")
        count += 1
    return count


def _markdown_cell(value: JSON) -> str:
    """Escape Markdown punctuation and represent physical line breaks."""
    text = html.escape(_cell(value), quote=False)
    text = re.sub(r"([\\|*_`~\[\]!])", lambda found: "\\" + found[0], text)
    return LINE_BREAK.sub("<br>", text)


def write_markdown(stream: TextIO, columns: tuple[str, ...], rows: Iterable[Row],
                   title: str = "LogPulse report") -> int:
    """Write an escaped Markdown table and optional heading."""
    if title:
        stream.write(f"# {_markdown_cell(title)}\n\n")
    stream.write("| " + " | ".join(map(_markdown_cell, columns)) + " |\n")
    stream.write("| " + " | ".join("---" for _ in columns) + " |\n")
    count = 0
    for row in rows:
        stream.write("| " + " | ".join(_markdown_cell(row.get(key)) for key in columns) + " |\n")
        count += 1
    return count


def write_html(stream: TextIO, columns: tuple[str, ...], rows: Iterable[Row],
               title: str = "LogPulse report") -> int:
    """Write an escaped, self-contained HTML report with accessible headers."""
    heading = html.escape(title)
    stream.write(
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{heading}</title>"
        "<style>body{font:1rem system-ui;margin:2rem;color:#17212b}"
        ".report{overflow:auto}table{border-collapse:collapse;width:100%}"
        "td,th{border:1px solid #aeb8c2;padding:.55rem;text-align:left}"
        "th{background:#edf2f7}td{white-space:pre-wrap}tr:nth-child(even)"
        "{background:#f7f9fb}</style></head><body>"
        f'<main><h1>{heading}</h1><div class="report"><table><thead><tr>'
    )
    for column in columns:
        stream.write(f'<th scope="col">{html.escape(column)}</th>')
    stream.write("</tr></thead><tbody>\n")
    count = 0
    for row in rows:
        stream.write("<tr>")
        for column in columns:
            stream.write(f"<td>{html.escape(_cell(row.get(column)))}</td>")
        stream.write("</tr>\n")
        count += 1
    stream.write("</tbody></table></div></main></body></html>\n")
    return count


WRITERS: dict[str, Writer] = {
    "csv": write_csv,
    "jsonl": write_jsonl,
    "markdown": write_markdown,
    "html": write_html,
}


def export(
    target: Path | TextIO,
    format_name: str,
    columns: Iterable[str],
    rows: Iterable[Row],
    *,
    title: str = "LogPulse report",
) -> int:
    """Export rows, atomically replacing a destination path on success."""
    try:
        writer = WRITERS[format_name]
    except KeyError as exc:
        raise ValueError(f"unknown export format {format_name!r}") from exc
    names = tuple(columns)
    if not names or len(set(names)) != len(names):
        raise ValueError("column names must be nonempty and unique")
    if isinstance(target, Path):
        with atomic_text(target) as stream:
            return writer(stream, names, rows, title)
    return writer(target, names, rows, title)
