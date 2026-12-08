"""Cross-check query functions against direct Python calculations."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from math import ceil, floor
from random import Random
from statistics import mean
from typing import Callable

import pytest

from logpulse.models import JSON, LogEvent
from logpulse.query import compile_query, execute, stream_query
from logpulse.storage import Store
from logpulse.utils import iso

Factory = Callable[..., LogEvent]


@dataclass(frozen=True)
class QueryScenario:
    """A grouped report with an independent model configuration."""

    bucket: int
    milliseconds: float | None
    high: int | None
    low: int | None
    rank: int
    limit: int | None = None


SCENARIOS = (
    QueryScenario(1, None, None, None, 0),
    QueryScenario(1, None, None, None, 100),
    QueryScenario(2, None, None, None, 10),
    QueryScenario(2, None, 500, None, 50),
    QueryScenario(2, 40, None, None, 50),
    QueryScenario(3, None, None, 401, 90),
    QueryScenario(4, 30, None, 200, 75),
    QueryScenario(4, None, 400, 500, 20),
    QueryScenario(5, 0, None, None, 95),
    QueryScenario(5, 100, 500, 503, 50),
    QueryScenario(5, None, 300, 400, 50),
    QueryScenario(5, None, None, None, 25, 0),
    QueryScenario(5, None, None, None, 25, 1),
    QueryScenario(5, None, None, None, 25, 5),
    QueryScenario(5, None, None, None, 25, 80),
    QueryScenario(6, 50, 200, 500, 99, 10),
    QueryScenario(10, None, None, None, 50),
    QueryScenario(15, None, None, None, 99),
    QueryScenario(30, None, None, None, 50),
    QueryScenario(60, None, 599, 599, 95),
    QueryScenario(120, None, None, None, 90),
)


def _query_rows(event: Factory, seed: int) -> list[LogEvent]:
    """Generate a reproducible mix of numeric, null, and repeated values."""
    rng = Random(seed)
    return [
        event(
            rng.randrange(-12, 27) + rng.choice((0, 0.01, 0.9999)),
            source=rng.choice(("alpha", "beta", "gamma")),
            status=rng.choice((None, 200, 201, 304, 403, 500, 502, 503)),
            duration_ms=rng.choice((None, 0, 1.25, 2.5, 8, 17, 33, 50, 80, 95)),
            message=f"synthetic query sample {index}",
        )
        for index in range(137)
    ]


def _statement(case: QueryScenario) -> str:
    """Build a report over the restricted query interface."""
    query = (
        f"SELECT BUCKET('{case.bucket}s') AS slot, source, COUNT(*) AS events, "
        "COUNT(duration_ms) AS timed, MIN(duration_ms) AS low, MAX(duration_ms) AS high, "
        f"AVG(duration_ms) AS average, PERCENTILE(duration_ms, {case.rank}) AS pct "
        "FROM logs"
    )
    filters = []
    if case.milliseconds is not None:
        filters.append(f"duration_ms >= {case.milliseconds}")
    if case.high is not None:
        filters.append(f"status >= {case.high}")
    if case.low is not None:
        filters.append(f"status <= {case.low}")
    if filters:
        query += " WHERE " + " AND ".join(filters)
    query += " GROUP BY slot, source ORDER BY events DESC, slot ASC, source DESC"
    if case.limit is not None:
        query += f" LIMIT {case.limit}"
    return query


def _eligible(item: LogEvent, case: QueryScenario) -> bool:
    """Apply the expected null and range semantics directly."""
    if case.milliseconds is not None:
        if item.duration_ms is None or item.duration_ms < case.milliseconds:
            return False
    if case.high is not None:
        if item.status is None or item.status < case.high:
            return False
    if case.low is not None:
        if item.status is None or item.status > case.low:
            return False
    return True


def _rank(values: list[float], rank: int) -> float:
    """Compute the weighted neighbor average independently."""
    slot = (len(values) - 1) * rank / 100
    lower, upper = floor(slot), ceil(slot)
    if lower == upper:
        return values[lower]
    return values[lower] + (values[upper] - values[lower]) * (slot - lower)


def _expected(
    sample: list[LogEvent], case: QueryScenario, event: Factory,
) -> list[dict[str, JSON]]:
    """Build grouped results without SQLite or LogPulse query helpers."""
    slots = defaultdict(list)
    base = event().timestamp.replace(hour=0)
    width = timedelta(seconds=case.bucket)
    for item in sample:
        if _eligible(item, case):
            start = base + ((item.timestamp - base) // width) * width
            slots[(iso(start), item.source)].append(item)
    output = []
    for (slot, source), rows in slots.items():
        durations = sorted(item.duration_ms for item in rows if item.duration_ms is not None)
        output.append({
            "slot": slot,
            "source": source,
            "events": len(rows),
            "timed": len(durations),
            "low": durations[0] if durations else None,
            "high": durations[-1] if durations else None,
            "average": mean(durations) if durations else None,
            "pct": _rank(durations, case.rank) if durations else None,
        })
    output.sort(key=lambda row: row["source"], reverse=True)
    output.sort(key=lambda row: row["slot"])
    output.sort(key=lambda row: row["events"], reverse=True)
    return output[:case.limit]


@pytest.mark.parametrize("seed", [1, 924])
@pytest.mark.parametrize("case", SCENARIOS)
def test_grouped_query_matches_independent_model(
    store: Store, event: Factory, seed: int, case: QueryScenario,
) -> None:
    """Check every group, numeric result, and sorted position."""
    records = _query_rows(event, seed)
    store.append_many(records)
    actual = execute(store, _statement(case))
    assert actual.columns == ("slot", "source", "events", "timed", "low", "high", "average", "pct")
    expected = _expected(records, case, event)
    assert len(actual.rows) == len(expected)
    for row, reference in zip(actual.rows, expected, strict=True):
        for field in actual.columns:
            value = reference[field]
            if field in ("average", "pct") and value is not None:
                assert row[field] == pytest.approx(value)
            else:
                assert row[field] == value


@pytest.mark.parametrize(("part", "width", "minimum"), [
    ("milliseconds", "500ms", 18),
    ("seconds", "8s", 58),
    ("one-minute", "1m", 93),
])
def test_window_filters_and_streaming_match_materialized_results(
    store: Store, event: Factory, part: str, width: str, minimum: int,
) -> None:
    """Use the same validated plan across sequential report exports."""
    store.append_many(_query_rows(event, 6))
    statement = (
        f"SELECT BUCKET('{width}') AS slot, source AS {part.replace('-', '_')}, COUNT(*) AS hits "
        f"WHERE BUCKET('{width}') >= '2026-12-01T08:59:50Z' AND duration_ms >= {minimum} "
        "GROUP BY slot, source ORDER BY hits DESC, slot ASC"
    )
    result = execute(store, statement)
    plan = compile_query(statement)
    for _ in range(2):
        with stream_query(store, plan) as (columns, rows):
            assert columns == result.columns
            assert tuple(rows) == result.rows


@pytest.mark.parametrize(("field", "operation", "value"), [
    ("attributes.http.user", "=", "'dummy'"),
    ("attributes.value", "IS NOT", "NULL"),
    ("message", "CONTAINS", "'dummy'"),
    ("source", "LIKE", "'demo%'"),
    ("status", ">", "200"),
    ("timestamp", ">=", "'1970-01-01'"),
])
def test_compiled_queries_keep_column_and_literal_roles_separate(
    store: Store, event: Factory, field: str, operation: str, value: str,
) -> None:
    """Check compilation and execution against a seeded positive control."""
    store.append(event(
        source="demo-api", message="dummy", status=201,
        attributes={"http": {"user": "dummy"}, "value": 0},
    ))
    plan = compile_query(f"SELECT id WHERE {field} {operation} {value}")
    with stream_query(store, plan) as (columns, rows):
        assert columns == ("id",)
        assert list(rows) == [{"id": 1}]
