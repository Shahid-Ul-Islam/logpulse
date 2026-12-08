"""Test bounded ingestion, transformations, diagnostics, and commit behavior."""

from io import StringIO
from pathlib import Path

import pytest

from logpulse.models import LogEvent
from logpulse.parser import parse_jsonl
from logpulse.pipeline import IngestionError, Pipeline
from logpulse.redactor import Redactor
from logpulse.storage import Store

LINE = '{"time":0,"message":"dummy user@example.com"}'


def test_ingest_reports_all_outcomes(store: Store) -> None:
    def omit(event: LogEvent) -> LogEvent | None:
        return None if event.message == "omit" else event

    pipeline = Pipeline(store, parse_jsonl, (Redactor(), omit), batch_size=2, max_issues=1)
    result = pipeline.ingest([LINE, "\n", "bad", '{"time":1,"message":"omit"}', LINE, "{bad"], "dummy")
    assert result.as_dict() == {"lines": 6, "stored": 2, "blank": 1, "rejected": 2, "filtered": 1}
    assert [(issue.line_number, issue.stage) for issue in result.issues] == [(3, "parse")]
    assert [row.message for row in store.scan()] == ["dummy [EMAIL]", "dummy [EMAIL]"]


def test_each_stage_sees_previous_output(store: Store) -> None:
    def add(event: LogEvent) -> LogEvent:
        return event.with_changes(message=event.message + " stage")

    def observe(event: LogEvent) -> LogEvent:
        assert event.message == "dummy [EMAIL] stage"
        return event.with_changes(level="WARN")

    row = Pipeline(store, parse_jsonl, (Redactor(), add, observe)).ingest([LINE])
    assert row.stored == 1
    assert next(store.scan()).level == "WARNING"


def test_strict_mode_keeps_committed_batches_only(store: Store) -> None:
    pipeline = Pipeline(store, parse_jsonl, batch_size=2, on_error="stop")
    with pytest.raises(IngestionError) as error:
        pipeline.ingest([LINE, LINE, LINE, "dummy password=DO_NOT_ECHO", LINE], "sample")
    assert error.value.issue.line_number == 4
    assert error.value.issue.source == "sample"
    assert "DO_NOT_ECHO" not in str(error.value)
    assert store.count() == 2


def test_oversized_stream_line_is_discarded_as_one(store: Store) -> None:
    stream = StringIO(LINE + "\r\n" + "x" * 100_000 + "\n" + LINE)
    pipeline = Pipeline(store, parse_jsonl, max_line_chars=len(LINE))
    result = pipeline.ingest_stream(stream)
    assert result.lines == 3
    assert result.stored == 2
    assert [(issue.stage, issue.line_number) for issue in result.issues] == [("input", 2)]


def test_ingest_utf8_bom_and_fallback_source(store: Store, tmp_path: Path) -> None:
    path = tmp_path / "dummy.jsonl"
    path.write_bytes(b"\xef\xbb\xbf" + LINE.encode("utf-8"))
    pipeline = Pipeline(store, parse_jsonl)
    assert pipeline.ingest_path(path).stored == 1
    assert pipeline.ingest_path(path, "").stored == 1
    assert [row.source for row in store.scan()] == ["dummy.jsonl", ""]


def test_transform_rejection_has_generic_reason(store: Store) -> None:
    def reject(event: LogEvent) -> LogEvent:
        raise ValueError("DUMMY_SECRET")

    result = Pipeline(store, parse_jsonl, (reject,)).ingest([LINE])
    assert result.rejected == 1
    assert result.issues[0].reason == "event rejected"
    assert not store.count()


def test_unexpected_transform_exception_propagates(store: Store) -> None:
    def broken(event: LogEvent) -> LogEvent:
        raise RuntimeError("dummy defect")

    with pytest.raises(RuntimeError, match="dummy defect"):
        Pipeline(store, parse_jsonl, (broken,)).ingest([LINE])
    assert store.count() == 0


@pytest.mark.parametrize("settings", [
    {"batch_size": 0}, {"max_line_chars": -1}, {"max_issues": -1}, {"on_error": "retry"},
])
def test_invalid_pipeline_settings(store: Store, settings: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Pipeline(store, parse_jsonl, **settings)
