"""Test serialization, escaping, streaming, and atomic reports."""

import csv
import json
from html.parser import HTMLParser
from io import StringIO
from pathlib import Path
from typing import Iterator

import pytest

from logpulse.exporter import Row, export

COLUMNS = ("status", "subject", "metadata")
ROWS = (
    {"subject": 'dummy, "quoted"\r\nsecond line', "status": 201, "metadata": {"a": True}},
    {"subject": "用户", "status": None, "unused": "dummy"},
)


def test_csv_quoting_and_header_order() -> None:
    stream = StringIO(newline="")
    assert export(stream, "csv", COLUMNS, iter(ROWS)) == 2
    cells = list(csv.reader(StringIO(stream.getvalue(), newline="")))
    assert cells == [
        ["status", "subject", "metadata"],
        ["201", 'dummy, "quoted"\r\nsecond line', '{"a":true}'],
        ["", "用户", ""],
    ]


@pytest.mark.parametrize(("value", "expected"), [
    ("=1+1", "'=1+1"),
    (" +9", "' +9"),
    ("-123", "'-123"),
    ("@example", "'@example"),
    ("\ttext", "'\ttext"),
    ("\ntext", "'\ntext"),
    ("\ufeff=1", "'\ufeff=1"),
    (-20, "-20"),
    ("normal", "normal"),
])
def test_csv_spreadsheet_formula_guard(value: object, expected: str) -> None:
    stream = StringIO(newline="")
    export(stream, "csv", ("value",), [{"value": value}])
    assert list(csv.reader(StringIO(stream.getvalue(), newline="")))[1] == [expected]


def test_jsonl_emits_selected_columns_and_preserves_null() -> None:
    stream = StringIO()
    assert export(stream, "jsonl", COLUMNS, iter(ROWS)) == 2
    assert stream.getvalue().count("\n") == 2
    assert [json.loads(line) for line in stream.getvalue().splitlines()] == [
        ROWS[0], {"status": None, "subject": "用户", "metadata": None},
    ]


def test_markdown_escapes_table_and_html_markup() -> None:
    stream = StringIO()
    export(stream, "markdown", ("subject|column",),
           [{"subject|column": "<script>dummy</script>|**bold**\r\nline"}], title="Dummy")
    assert stream.getvalue() == (
        "# Dummy\n\n| subject\\|column |\n| --- |\n"
        "| &lt;script&gt;dummy&lt;/script&gt;\\|\\*\\*bold\\*\\*<br>line |\n"
    )


def test_html_report_has_only_expected_markup() -> None:
    class ReportParser(HTMLParser):
        """Collect tags and header attributes from the generated report."""

        def __init__(self) -> None:
            super().__init__()
            self.tags = []
            self.headers = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            self.tags.append(tag)
            if tag == "th":
                self.headers.append(dict(attrs))

    stream = StringIO()
    export(stream, "html", ("<heading>",),
           [{"<heading>": '<img src="dummy" onerror="alert(1)">'}],
           title="<script>dummy</script>")
    content = stream.getvalue()
    assert content.startswith("<!doctype html>")
    assert "&lt;heading&gt;" in content
    assert "&lt;script&gt;dummy&lt;/script&gt;" in content
    assert "&lt;img" in content
    parser = ReportParser()
    parser.feed(content)
    assert parser.headers == [{"scope": "col"}]
    assert "img" not in parser.tags
    assert "script" not in parser.tags


@pytest.mark.parametrize("format_name", ["csv", "jsonl", "markdown", "html"])
def test_report_consumes_a_single_pass_iterable(format_name: str) -> None:
    class SinglePass:
        """Raise if the writer attempts to iterate a result twice."""

        started = False

        def __iter__(self) -> Iterator[Row]:
            assert not self.started
            self.started = True
            yield from ROWS

    assert export(StringIO(), format_name, COLUMNS, SinglePass()) == 2


def test_empty_result_retains_csv_schema(tmp_path: Path) -> None:
    path = tmp_path / "report.csv"
    assert export(path, "csv", COLUMNS, []) == 0
    assert path.read_bytes() == b"status,subject,metadata\r\n"


def test_reports_replace_only_complete_files(tmp_path: Path) -> None:
    path = tmp_path / "report.jsonl"
    path.write_text("previous")

    def failed_rows() -> Iterator[Row]:
        yield {"subject": "dummy"}
        raise RuntimeError("dummy failure")

    with pytest.raises(RuntimeError):
        export(path, "jsonl", COLUMNS, failed_rows())
    assert path.read_text() == "previous"
    assert list(tmp_path.iterdir()) == [path]
    export(path, "jsonl", COLUMNS, ROWS)
    assert len(path.read_text().splitlines()) == 2


@pytest.mark.parametrize(("format_name", "columns"), [
    ("xml", ("x",)), ("csv", ()), ("jsonl", ("x", "x")),
])
def test_invalid_export_arguments(format_name: str, columns: tuple[str, ...]) -> None:
    with pytest.raises(ValueError):
        export(StringIO(), format_name, columns, [])
