"""Test event invariants and JSON-ready representations."""

from dataclasses import FrozenInstanceError
from datetime import datetime, timezone, timedelta

import pytest

from logpulse.models import Anomaly, LogEvent, normalize_level
from logpulse.utils import EPOCH


@pytest.mark.parametrize(("source", "output"), [
    (" warn ", "WARNING"), ("err", "ERROR"), ("Crit", "CRITICAL"),
    ("fatal", "CRITICAL"), ("emerg", "EMERGENCY"), ("info", "INFO"),
    ("TRACE", "TRACE"), ("notice", "NOTICE"), ("verbose", "UNKNOWN"),
])
def test_severity_normalization(source: str, output: str) -> None:
    assert normalize_level(source) == output


@pytest.mark.parametrize(("level", "status", "is_error"), [
    ("INFO", None, False), ("WARNING", 404, False), ("INFO", 500, True),
    ("INFO", 599, True), ("WARN", 499, False), ("ERROR", 200, True),
    ("CRITICAL", None, True), ("ALERT", None, True), ("EMERGENCY", None, True),
])
def test_server_error_semantics(level: str, status: int | None, is_error: bool) -> None:
    assert LogEvent(EPOCH, "dummy", level=level, status=status).is_error is is_error


@pytest.mark.parametrize("fields", [
    {"status": 99}, {"status": 600}, {"status": True}, {"status": 200.0},
    {"duration_ms": -1}, {"duration_ms": "4"}, {"duration_ms": float("inf")},
    {"duration_ms": False}, {"message": None}, {"source": 9}, {"level": []},
    {"attributes": {1: "dummy"}}, {"attributes": {"bad": float("nan")}},
])
def test_event_rejects_invalid_core_values(fields: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        LogEvent(EPOCH, **{"message": "dummy", **fields})


def test_event_constructor_and_serialization_detach_nested_data() -> None:
    metadata = {"items": [{"key": "first"}]}
    event = LogEvent(EPOCH, "dummy", attributes=metadata)
    metadata["items"][0]["key"] = "second"
    items = event.as_dict()["attributes"]["items"]
    items[0]["key"] = "third"
    assert event.attributes["items"] == [{"key": "first"}]
    with pytest.raises(TypeError):
        event.attributes["other"] = "fourth"
    with pytest.raises(FrozenInstanceError):
        event.message = "changed"


def test_with_changes_validates_and_preserves_original() -> None:
    local = timezone(timedelta(hours=-4))
    event = LogEvent(datetime(1969, 12, 31, 20, tzinfo=local), "dummy")
    changed = event.with_changes(status=204, duration_ms=4)
    assert event.timestamp == EPOCH == changed.timestamp
    assert event.status is None
    assert changed.as_dict()["duration_ms"] == 4.0
    assert changed.as_dict()["status"] == 204
    with pytest.raises(ValueError):
        changed.with_changes(status=9)


def test_anomaly_serialization() -> None:
    hit = Anomaly("error_burst", "demo", EPOCH, 5, 5)
    assert hit.as_dict() == {
        "kind": "error_burst", "source": "demo", "timestamp": "1970-01-01T00:00:00.000000Z",
        "observed": 5, "baseline": 5, "score": None,
    }
