"""Cover complete file-to-database-to-report workflows and recovery behavior."""

import csv
import json
from dataclasses import dataclass
from datetime import timedelta
from io import StringIO
from pathlib import Path
from typing import Callable

import pytest

from logpulse.alerting import AlertEngine, AlertRule, FileDispatcher
from logpulse.anomaly import DetectorSettings, detect
from logpulse.cli import main
from logpulse.exporter import export
from logpulse.models import LogEvent
from logpulse.parser import parse_auto, parse_jsonl
from logpulse.pipeline import Pipeline
from logpulse.query import execute, stream_query
from logpulse.redactor import Redactor, RedactionRule
from logpulse.storage import Store
from logpulse.utils import EPOCH

Factory = Callable[..., LogEvent]


def test_multi_format_import_can_be_reopened_queried_and_exported(
    tmp_path: Path, fixtures_path: Path,
) -> None:
    """Carry structured access and application fields through the full stack."""
    path = tmp_path / "workflow.sqlite3"
    report = tmp_path / "errors.jsonl"
    with Store(path) as first:
        pipeline = Pipeline(
            first,
            parse_auto,
            (Redactor((RedactionRule(r"DEMO-[0-9]+", "[TRACE]"),)),),
            batch_size=2,
        )
        expected = {"apache.log": 2, "nginx.log": 2, "events.jsonl": 3, "syslog.log": 2}
        for filename, count in expected.items():
            result = pipeline.ingest_path(fixtures_path / filename)
            assert result.stored == count
            assert result.rejected == 0
            assert result.lines == count
        assert first.count() == sum(expected.values())
    with Store(path) as reopened:
        with stream_query(
            reopened,
            "SELECT source, status, message, attributes.trace AS trace "
            "FROM logs WHERE status >= 400 ORDER BY status, source",
        ) as (columns, rows):
            assert export(report, "jsonl", columns, rows) == 4
        snapshots = list(reopened.scan())
        assert len(snapshots) == 9
        assert all("user@example.com" not in row.message for row in snapshots)
        assert all(row.attributes.get("client_ip") in {None, "[REDACTED]"} for row in snapshots)
    rows = [json.loads(line) for line in report.read_text().splitlines()]
    assert rows == [
        {"source": "apache.log", "status": 404, "message": "GET /missing HTTP/1.1", "trace": None},
        {"source": "demo-api", "status": 429, "message": "dummy access", "trace": "[TRACE]"},
        {"source": "demo-api", "status": 503, "message": "sample failure", "trace": None},
        {"source": "nginx.log", "status": 503, "message": "POST /demo HTTP/2.0", "trace": None},
    ]


@dataclass(frozen=True)
class ReplayCase:
    """Settings and expected anomaly counts for a file-backed replay."""

    label: str
    amounts: tuple[int, ...]
    error_slots: tuple[int, ...]
    report_kind: str
    expected: int


CASES = (
    ReplayCase(
        label="zero-anomalies",
        amounts=(1, 1, 1, 1, 1),
        error_slots=(),
        report_kind="rate_spike",
        expected=0,
    ),
    ReplayCase(
        label="rate-spike-in-final-window",
        amounts=(1, 1, 1, 1, 8),
        error_slots=(),
        report_kind="rate_spike",
        expected=1,
    ),
    ReplayCase(
        label="rate-spike-before-empty-window",
        amounts=(1, 1, 1, 9, 0, 1),
        error_slots=(),
        report_kind="rate_spike",
        expected=1,
    ),
    ReplayCase(
        label="one-burst-emits-once",
        amounts=(1, 1, 1, 6, 2),
        error_slots=(3,),
        report_kind="error_burst",
        expected=1,
    ),
    ReplayCase(
        label="error-burst-rearms",
        amounts=(1, 5, 0, 5, 7),
        error_slots=(1, 3, 4),
        report_kind="error_burst",
        expected=3,
    ),
    ReplayCase(
        label="sparse-error-events",
        amounts=(1, 1, 1, 1, 1),
        error_slots=(0, 1, 2, 3, 4),
        report_kind="error_burst",
        expected=0,
    ),
)


def _make_replay(case: ReplayCase) -> list[str]:
    """Encode deterministic fixed-width traffic for the replay."""
    batch = []
    for index, count in enumerate(case.amounts):
        for offset in range(count):
            batch.append(json.dumps({
                "source": "demo-replay",
                "time": index * 10 + offset / 10,
                "message": f"synthetic slot {index}, row {offset}",
                "status": 503 if index in case.error_slots else 200,
            }))
    return batch


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.label)
@pytest.mark.parametrize("format_name", ["csv", "jsonl", "markdown", "html"])
def test_ingest_detect_dispatch_and_report_roundtrip(
    tmp_path: Path, case: ReplayCase, format_name: str,
) -> None:
    """Inspect every delivery, replay suppression, and report row count."""
    database = tmp_path / "replay.sqlite3"
    inbox = tmp_path / "alerts.jsonl"
    report = tmp_path / f"summary.{format_name}"
    records = _make_replay(case)
    settings = DetectorSettings(
        rate_width=timedelta(seconds=10),
        rate_buckets=4,
        rate_minimum=3,
        rate_multiplier=2.5,
        rate_min_count=6,
        error_window=timedelta(seconds=3),
        error_count=4,
    )
    with Store(database) as store:
        result = Pipeline(store, parse_jsonl, batch_size=3).ingest(records, "demo")
        assert result.stored == len(records)
        assert result.rejected == 0
    with Store(database) as store:
        anomalies = tuple(detect(store.scan(), settings))
        chosen = [anomaly for anomaly in anomalies if anomaly.kind == case.report_kind]
        assert len(chosen) == case.expected
        rule = AlertRule("test-rule", case.report_kind, source="demo-*", cooldown=timedelta(0))
        engine = AlertEngine(store, (rule,), FileDispatcher(inbox), clock=lambda: EPOCH)
        initial = engine.evaluate(anomalies)
        replayed = engine.evaluate(anomalies)
        assert all(item.status == "sent" for item in initial)
        assert all(item.status == "duplicate" for item in replayed)
        assert len(initial) == len(replayed) == case.expected
        rows = (item.alert.payload() for item in initial)
        exported = export(report, format_name, ("source", "kind", "timestamp"), rows)
        assert exported == case.expected
        assert store.count() == len(records)
    if case.expected:
        incoming = [json.loads(line) for line in inbox.read_text().splitlines()]
        assert len(incoming) == case.expected
        assert len({item["fingerprint"] for item in incoming}) == case.expected
    else:
        assert not inbox.exists()
    if format_name == "csv":
        with report.open(newline="") as stream:
            output = list(csv.DictReader(stream))
        assert len(output) == case.expected
    elif format_name == "jsonl":
        assert len(report.read_text().splitlines()) == case.expected
    elif format_name == "markdown":
        assert report.read_text().count("| demo-replay") == case.expected
    else:
        assert report.read_text().count("<td>demo-replay</td>") == case.expected


def test_invalid_unicode_input_keeps_surrounding_batch(tmp_path: Path) -> None:
    """Lone surrogates become malformed-line counts and valid data commits."""
    path = tmp_path / "input.jsonl"
    path.write_text(
        '{"time":0,"message":"first"}\n'
        '{"time":1,"message":"\\ud800"}\n'
        '{"time":2,"message":"last"}\n',
    )
    with Store(tmp_path / "valid.sqlite3") as store:
        result = Pipeline(store, parse_jsonl, batch_size=2).ingest_path(path)
        assert result.stored == 2
        assert result.rejected == 1
        assert result.issues[0].line_number == 2
        assert execute(store, "SELECT message").rows == (
            {"message": "first"}, {"message": "last"},
        )


def test_streaming_report_failure_keeps_previous_file(tmp_path: Path, event: Factory) -> None:
    """Keep a previous report if a later group yields a nonfinite value."""
    database = tmp_path / "events.sqlite3"
    report = tmp_path / "report.jsonl"
    report.write_text("previous report")
    with Store(database) as store:
        store.append_many([
            event(source="demo-normal", duration_ms=1),
            event(source="demo-overflow", duration_ms=1e308),
            event(source="demo-overflow", duration_ms=1e308),
        ])
    errors = StringIO()
    code = main(
        [
            "--db", str(database), "query",
            "SELECT source, SUM(duration_ms) AS total GROUP BY source ORDER BY source",
            "--output", str(report),
        ],
        stdout=StringIO(), stderr=errors,
    )
    assert code == 1
    assert "finite numeric range" in errors.getvalue()
    assert report.read_text() == "previous report"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["events.sqlite3", "report.jsonl"]


def test_retention_and_selection_are_consistent_after_reopen(tmp_path: Path, event: Factory) -> None:
    """Check age and capacity policies against the normal query entry point."""
    database = tmp_path / "events.sqlite3"
    with Store(database) as store:
        store.append_many(
            event(seconds, status=201, attributes={"sequence": index})
            for index, seconds in enumerate((30, 20, 10, 20, 31, 2), 1)
        )
        summary = store.rotate(now=event(30).timestamp, max_age=timedelta(seconds=10), max_rows=3)
        assert (summary.expired, summary.overflow, summary.remaining) == (2, 1, 3)
    with Store(database) as store:
        query = execute(store, "SELECT attributes.sequence AS seq WHERE status = 201")
        assert query.rows == ({"seq": 4}, {"seq": 1}, {"seq": 5})
        assert store.count() == 3
