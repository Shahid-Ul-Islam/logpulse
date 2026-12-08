"""Verify SQLite indexing, durability, scans, and retention boundaries."""

import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Callable, Iterator

import pytest

from logpulse.models import LogEvent, LogPulseError
from logpulse.storage import Store

Factory = Callable[..., LogEvent]


def test_insert_reload_and_roundtrip(tmp_path: Path, event: Factory) -> None:
    path = tmp_path / "keep.sqlite3"
    record = event(0.000001, level="WARN", status=429, duration_ms=0.125,
                   attributes={"nested": [{"dummy": "é"}]})
    with Store(path) as database:
        first_id = database.append(record)
        assert database.count() == 1
    with Store(path) as database:
        assert database.get(first_id) == record.with_changes(id=first_id)
        assert database.get(first_id + 1) is None
        assert database.append(record) > first_id


def test_scans_use_half_open_time_and_id_ties(store: Store, event: Factory) -> None:
    rows = [event(2, message="late"), event(1, message="first"),
            event(1, message="second"), event(3, message="outside")]
    assert store.append_many(rows) == 4
    options = {"since": event(1).timestamp, "until": event(3).timestamp}
    assert [item.message for item in store.scan(**options)] == ["first", "second", "late"]
    assert [item.message for item in store.scan(**options, reverse=True, limit=2)] == ["late", "second"]
    assert list(store.scan(limit=0)) == []


def test_indexed_filters_combine_and_bind_values(store: Store, event: Factory) -> None:
    source = "demo' OR 'x'='x"
    selected = event(source=source, level="WARNING", status=404)
    store.append_many([selected, event(source=source), event(level="WARNING", status=404)])
    matches = list(store.scan(source=source, level="warn", status=404))
    assert matches == [selected.with_changes(id=1)]
    for column, index in [("source", "events_source_ts"), ("level", "events_level_ts"),
                          ("status", "events_status_ts")]:
        plan = store.connection.execute(
            f"EXPLAIN QUERY PLAN SELECT * FROM events WHERE {column}=? ORDER BY ts,id",
            ("dummy",),
        ).fetchone()[3]
        assert index in plan


def test_batch_rollback_on_producer_failure(store: Store, event: Factory) -> None:
    def broken_batch() -> Iterator[LogEvent]:
        yield event()
        raise RuntimeError("dummy iterator failure")

    store.append(event(-1))
    with pytest.raises(RuntimeError):
        store.append_many(broken_batch())
    assert store.count() == 1
    assert store.append_many([]) == 0
    assert store.append_many([event(1)]) == 1


def test_write_transaction_rollback_restores_data(store: Store, event: Factory) -> None:
    store.append(event())
    with pytest.raises(ValueError):
        with store.transaction() as db:
            db.execute("DELETE FROM events")
            raise ValueError("dummy transaction failure")
    assert store.count() == 1


def test_rotation_age_and_row_cap(store: Store, event: Factory) -> None:
    rows = [event(-20), event(-10), event(-2), event(-2), event(-1)]
    store.append_many(rows)
    result = store.rotate(now=event().timestamp, max_age=timedelta(seconds=10), max_rows=2)
    assert (result.expired, result.overflow, result.deleted, result.remaining) == (1, 2, 3, 2)
    assert [item.id for item in store.scan()] == [4, 5]


def test_rotation_boundary_and_zero_limit(store: Store, event: Factory) -> None:
    store.append_many([event(-2.000001), event(-2), event(-1)])
    result = store.rotate(now=event().timestamp, max_age=timedelta(seconds=2))
    assert result.expired == 1
    assert result.remaining == 2
    result = store.rotate(now=event().timestamp, max_rows=0, vacuum=True)
    assert result.overflow == 2
    assert result.remaining == store.count() == 0
    assert store.append(event()) == 4


@pytest.mark.parametrize("options", [
    {"max_age": timedelta(0)}, {"max_age": timedelta(seconds=-1)},
    {"max_rows": -1}, {"max_rows": True},
])
def test_invalid_rotation_does_not_delete(store: Store, event: Factory,
                                          options: dict[str, object]) -> None:
    store.append(event())
    with pytest.raises(ValueError):
        store.rotate(now=event().timestamp, **options)
    assert store.count() == 1


def test_unsupported_schema_version(tmp_path: Path) -> None:
    path = tmp_path / "future.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA user_version=99")
    db.close()
    with pytest.raises(LogPulseError, match="unsupported database schema 99"):
        Store(path)


def test_second_store_observes_committed_batch(tmp_path: Path, event: Factory) -> None:
    path = tmp_path / "shared.sqlite3"
    with Store(path) as first, Store(path) as second:
        assert second.count() == 0
        first.append_many([event(1), event(2)])
        assert second.count() == 2
        second.rotate(now=event(3).timestamp, max_rows=1)
        assert [row.id for row in first.scan()] == [2]
