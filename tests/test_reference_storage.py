"""Compare SQLite scans and retention to an independent in-memory model."""

from dataclasses import dataclass
from datetime import timedelta
from random import Random
from typing import Callable

import pytest

from logpulse.models import LogEvent
from logpulse.storage import RotationResult, Store

Factory = Callable[..., LogEvent]


@dataclass(frozen=True)
class ScanCase:
    """Arguments for a scan and an identifier describing its boundary."""

    label: str
    since: float | None = None
    until: float | None = None
    source: str | None = None
    level: str | None = None
    status: int | None = None
    reverse: bool = False
    limit: int | None = None


SCAN_CASES = (
    ScanCase("uncapped-forward"),
    ScanCase("uncapped-reverse", reverse=True),
    ScanCase("first-three", limit=3),
    ScanCase("newest-three", reverse=True, limit=3),
    ScanCase("zero-cap", limit=0),
    ScanCase("future", since=25),
    ScanCase("past", until=-25),
    ScanCase("exact-left-boundary", since=-1),
    ScanCase("exact-right-boundary", until=2),
    ScanCase("small-window", since=-1, until=1),
    ScanCase("tie-window", since=0, until=0.000001),
    ScanCase("empty-window", since=0, until=0),
    ScanCase("reversed-window", since=2, until=-2),
    ScanCase("source", source="demo-edge"),
    ScanCase("absent-source", source="demo-missing"),
    ScanCase("empty-source", source=""),
    ScanCase("severity", level="ERROR"),
    ScanCase("status-exact", status=503),
    ScanCase("status-absent", status=502),
    ScanCase("source-severity", source="demo-db", level="INFO"),
    ScanCase("source-status", source="demo-api", status=200),
    ScanCase("severity-status", level="WARNING", status=404),
    ScanCase("time-and-source", since=-2, until=1, source="demo-edge"),
    ScanCase("time-and-severity", since=-2, until=1, level="WARNING"),
    ScanCase("time-and-status", since=-2, until=1, status=503),
    ScanCase("all-criteria", since=-4, until=3, source="demo-db", level="ERROR",
             status=503, reverse=True, limit=2),
)


def _synthetic_events(event: Factory) -> list[LogEvent]:
    """Build 120 records with repeated times and orthogonal indexed fields."""
    times = (-9, -4, -2, -1, 0, 0.000001, 1, 2, 7)
    sources = ("", "demo-api", "demo-edge", "demo-db")
    levels = ("INFO", "WARNING", "ERROR")
    statuses = (None, 200, 404, 503)
    rng = Random(9126)
    records = []
    for index in range(120):
        records.append(event(
            rng.choice(times),
            source=rng.choice(sources),
            level=rng.choice(levels),
            status=rng.choice(statuses),
            message=f"synthetic event {index}",
            attributes={"sample": index},
        ))
    return records


def _model_scan(records: list[LogEvent], case: ScanCase, event: Factory) -> list[LogEvent]:
    """Select and sort records using direct Python comparisons."""
    lower = event(case.since).timestamp if case.since is not None else None
    upper = event(case.until).timestamp if case.until is not None else None
    matches = []
    for row_id, original in enumerate(records, 1):
        if lower is not None and original.timestamp < lower:
            continue
        if upper is not None and original.timestamp >= upper:
            continue
        if case.source is not None and original.source != case.source:
            continue
        if case.level is not None and original.level != case.level:
            continue
        if case.status is not None and original.status != case.status:
            continue
        matches.append(original.with_changes(id=row_id))
    matches.sort(key=lambda row: (row.timestamp, row.id), reverse=case.reverse)
    return matches[:case.limit]


@pytest.mark.parametrize("case", SCAN_CASES, ids=lambda case: case.label)
def test_indexed_scan_matches_model(store: Store, event: Factory, case: ScanCase) -> None:
    """Check all values and order for each filter combination."""
    records = _synthetic_events(event)
    assert store.append_many(records) == len(records)
    since = event(case.since).timestamp if case.since is not None else None
    until = event(case.until).timestamp if case.until is not None else None
    assert list(store.scan(
        since=since, until=until, source=case.source, level=case.level,
        status=case.status, reverse=case.reverse, limit=case.limit,
    )) == _model_scan(records, case, event)


@pytest.mark.parametrize(("age", "row_limit"), [
    (None, None),
    (None, 0),
    (None, 1),
    (None, 120),
    (None, 121),
    (1, None),
    (4, None),
    (9, None),
    (12, None),
    (1, 0),
    (1, 13),
    (2, 120),
    (6, 11),
    (9, 13),
])
def test_rotation_matches_model(
    store: Store, event: Factory, age: int | None, row_limit: int | None,
) -> None:
    """Apply time then capacity, verifying surviving record IDs and contents."""
    records = _synthetic_events(event)
    store.append_many(records)
    ordered = _model_scan(records, ScanCase("all"), event)
    now = event(1).timestamp
    window = timedelta(seconds=age) if age is not None else None
    survivors = ordered if window is None else [row for row in ordered if row.timestamp >= now - window]
    age_count = len(ordered) - len(survivors)
    count_before_cap = len(survivors)
    if row_limit is not None:
        start = max(len(survivors) - row_limit, 0)
        survivors = survivors[start:]
    result = store.rotate(now=now, max_age=window, max_rows=row_limit)
    assert result == RotationResult(age_count, count_before_cap - len(survivors), len(survivors))
    assert list(store.scan()) == survivors
    for row in survivors:
        assert store.get(row.id) == row


def test_sequential_rotation_is_idempotent_on_same_snapshot(store: Store, event: Factory) -> None:
    """A second rotation at the same instant leaves both IDs and counts intact."""
    store.append_many(_synthetic_events(event))
    options = {"now": event(2).timestamp, "max_age": timedelta(seconds=7), "max_rows": 31}
    initial = store.rotate(**options)
    snapshot = list(store.scan())
    repeated = store.rotate(**options)
    assert initial.remaining == repeated.remaining
    assert repeated.deleted == 0
    assert list(store.scan()) == snapshot
