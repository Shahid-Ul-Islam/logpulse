"""Verify SQL-like filtering, aggregation, bucket alignment, and guardrails."""

from typing import Callable

import pytest

from logpulse.models import LogEvent, QueryError
from logpulse.query import compile_query, execute, percentile, tokenize
from logpulse.storage import Store
from logpulse.utils import EPOCH, from_micros

Factory = Callable[..., LogEvent]


def seed(store: Store, event: Factory) -> None:
    """Populate records with ordering ties, nulls, and numeric metadata."""
    store.append_many([
        event(4, source="edge", level="error", status=503, duration_ms=50,
              attributes={"http": {"method": "GET"}, "size": 40}),
        event(1, source="edge", level="warn", status=404, duration_ms=10,
              attributes={"http": {"method": "GET"}, "size": "unknown"}),
        event(2, source="app", status=200, duration_ms=20,
              attributes={"http": {"method": "POST"}, "size": 20}),
        event(2, source="app", status=None, message="dummy's startup", attributes={"size": 10}),
        event(6, source="edge", status=200, duration_ms=80,
              attributes={"http": {"method": "PUT"}}),
    ])


@pytest.mark.parametrize(("where", "ids"), [
    ("WHERE status >= 400 OR source = 'app' AND status IS NULL", [2, 4, 1]),
    ("WHERE (status >= 400 OR source = 'app') AND status IS NULL", [4]),
    ("WHERE NOT (status IS NULL OR status = 200)", [2, 1]),
    ("WHERE NOT NOT level = 'warn'", [2]),
    ("WHERE attributes.http.method = 'GET'", [2, 1]),
    ("WHERE attributes.http.method IS NULL", [4]),
    ("WHERE message CONTAINS 'dummy''s'", [4]),
    ("WHERE message LIKE '%startup'", [4]),
    ("WHERE status <> 200 AND status IS NOT NULL", [2, 1]),
    ("WHERE source = 'edge' ORDER BY id DESC LIMIT 2", [5, 2]),
    ("WHERE id >= +2 ORDER BY id ASC LIMIT 0", []),
    ("WHERE timestamp >= '2026-12-01T14:30:02+05:30'", [3, 4, 1, 5]),
    ("WHERE attributes.size >= 20 AND status IS NOT NULL", [2, 3, 1]),
])
def test_filter_semantics(store: Store, event: Factory, where: str, ids: list[int]) -> None:
    seed(store, event)
    assert execute(store, f"SELECT id FROM logs {where}").rows == tuple({"id": i} for i in ids)


def test_grouped_aggregates(store: Store, event: Factory) -> None:
    seed(store, event)
    rows = execute(
        store,
        "SELECT source, COUNT(*) AS n, COUNT(status) AS with_status, "
        "SUM(attributes.size) AS total, AVG(duration_ms) AS average, "
        "MIN(status) AS low, MAX(status) AS high, PERCENTILE(duration_ms, 75) AS p75 "
        "FROM logs GROUP BY source ORDER BY n DESC, source ASC",
    ).rows
    assert rows == (
        {"source": "edge", "n": 3, "with_status": 3, "total": 40,
         "average": pytest.approx(140 / 3), "low": 200, "high": 503, "p75": 65},
        {"source": "app", "n": 2, "with_status": 1, "total": 30,
         "average": 20, "low": 200, "high": 200, "p75": 20},
    )


def test_buckets_and_aggregate_timestamp_encoding(store: Store, event: Factory) -> None:
    seed(store, event)
    rows = execute(
        store, "SELECT BUCKET('5s') AS slot, COUNT(*) AS n, MIN(timestamp) AS first "
        "GROUP BY slot ORDER BY slot",
    ).rows
    assert rows == (
        {"slot": "2026-12-01T09:00:00.000000Z", "n": 4, "first": "2026-12-01T09:00:01.000000Z"},
        {"slot": "2026-12-01T09:00:05.000000Z", "n": 1, "first": "2026-12-01T09:00:06.000000Z"},
    )


def test_bucket_alignment_before_epoch(store: Store) -> None:
    store.append_many([LogEvent(from_micros(-1), "dummy"), LogEvent(EPOCH, "dummy")])
    result = execute(store, "SELECT BUCKET('250ms'), COUNT(*) GROUP BY BUCKET('250ms')")
    assert result.rows == (
        {"bucket": "1969-12-31T23:59:59.750000Z", "count": 1},
        {"bucket": "1970-01-01T00:00:00.000000Z", "count": 1},
    )


def test_wildcard_and_empty_results(store: Store, event: Factory) -> None:
    assert execute(store, "SELECT source AS origin LIMIT 5").columns == ("origin",)
    assert execute(store, "SELECT source").rows == ()
    assert execute(store, "SELECT COUNT(*), PERCENTILE(duration_ms, 95)").rows == (
        {"count": 0, "percentile": None},
    )
    row = event(attributes={"nested": [{"id": 7}]})
    event_id = store.append(row)
    assert execute(store, "select * from logs;").rows == (row.with_changes(id=event_id).as_dict(),)


def test_literals_bind_without_sql_reinterpretation(store: Store, event: Factory) -> None:
    store.append(event(message="x' OR 1=1 --"))
    plan = compile_query("SELECT id WHERE message = 'x'' OR 1=1 --'")
    assert plan.args == ("x' OR 1=1 --",)
    assert "OR 1=1" not in plan.sql
    assert execute(store, "SELECT id WHERE message = 'x'' OR 1=1 --'").rows == ({"id": 1},)


@pytest.mark.parametrize("statement", [
    "", "UPDATE events SET message = 'dummy'", "SELECT id; DELETE FROM events",
    "SELECT id FROM events", "SELECT sqlite_version()", "SELECT missing",
    "SELECT attributes.double..separator", "SELECT id, id",
    "SELECT id AS count, COUNT(*)", "SELECT * GROUP BY source",
    "SELECT status, COUNT(*) GROUP BY source", "SELECT COUNT(*) AS n GROUP BY n",
    "SELECT id ORDER BY status", "SELECT id WHERE source = NULL",
    "SELECT id WHERE message LIKE 10", "SELECT id WHERE timestamp = 'not a time'",
    "SELECT id WHERE id IN (1)", "SELECT id WHERE id = 1e999",
    "SELECT id WHERE id = 9223372036854775808", "SELECT id WHERE id = ?",
    "SELECT id LIMIT -1", "SELECT id LIMIT 1.5", "SELECT id LIMIT TRUE",
    "SELECT BUCKET('0s')", "SELECT BUCKET('500000000w')", "SELECT BUCKET(2)",
    "SELECT PERCENTILE(status, 101)", "SELECT PERCENTILE(status, -1)",
    "SELECT PERCENTILE(status, '95')", "SELECT MIN(MAX(status))",
    "SELECT id WHERE COUNT(*) = 1", "SELECT id -- dummy",
    "SELECT id WHERE " + "NOT " * 33 + "id = 1",
    "SELECT id WHERE " + "(" * 33 + "id = 1" + ")" * 33,
    "SELECT id WHERE " + " OR ".join(["id = 1"] * 140),
    "SELECT id WHERE message = '" + "x" * 17_000 + "'",
])
def test_unrecognized_query_is_rejected(store: Store, statement: str) -> None:
    with pytest.raises(QueryError):
        execute(store, statement)
    assert store.count() == 0


def test_token_offsets_and_escaped_strings() -> None:
    tokens = tokenize("SELECT message WHERE message='it''s dummy'")
    assert [(token.kind, token.text, token.offset) for token in tokens[:3]] == [
        ("name", "SELECT", 0), ("name", "message", 7), ("name", "WHERE", 15),
    ]
    assert tokens[-2].text == "'it''s dummy'"
    assert tokens[-1].kind == "end"


@pytest.mark.parametrize(("sample", "rank", "expected"), [
    ([], 50, None), ([9], 0, 9), ([9], 100, 9), ([20, 10], 25, 12.5),
    ([20, 10, 10, 40], 50, 15), ([3, 2, 1], 0, 1), ([3, 2, 1], 100, 3),
])
def test_percentile_interpolation(sample: list[int], rank: float, expected: float | None) -> None:
    assert percentile(iter(sample), rank) == expected


@pytest.mark.parametrize("rank", [-1, 101, float("nan"), True])
def test_percentile_validation(rank: float) -> None:
    with pytest.raises(ValueError):
        percentile([1, 2], rank)


def test_stream_closes_cursor_after_partial_read(store: Store, event: Factory) -> None:
    from logpulse.query import stream_query

    seed(store, event)
    with stream_query(store, compile_query("SELECT id ORDER BY id")) as (columns, rows):
        assert columns == ("id",)
        assert next(rows) == {"id": 1}
    assert store.rotate(now=event().timestamp, vacuum=True).remaining == 5


def test_nonfinite_sum_reports_query_error(store: Store, event: Factory) -> None:
    store.append_many([event(duration_ms=1e308), event(duration_ms=1e308)])
    with pytest.raises(QueryError, match="finite numeric range"):
        execute(store, "SELECT SUM(duration_ms)")


def test_two_active_cursors_are_independent(store: Store, event: Factory) -> None:
    from logpulse.query import stream_query

    seed(store, event)
    with stream_query(store, "SELECT id ORDER BY id") as (_, outer):
        assert next(outer) == {"id": 1}
        with stream_query(store, "SELECT PERCENTILE(status, 0)") as (_, inner):
            assert tuple(inner) == ({"percentile": 200},)
        assert tuple(outer) == tuple({"id": row_id} for row_id in range(2, 6))
