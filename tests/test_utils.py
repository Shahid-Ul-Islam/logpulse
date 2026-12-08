"""Test time precision, strict JSON, validation, and atomic output."""

import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from logpulse.utils import (
    EPOCH, atomic_text, duration, duration_micros, finite_number, floor_time,
    from_micros, iso, json_text, micros, parse_time, positive_int, strict_json, utc,
)


@pytest.mark.parametrize(
    ("value", "offset"),
    [
        ("1970-01-01T00:00:00Z", 0),
        ("1969-12-31T23:59:59.999999Z", -1),
        ("1970-01-01T02:30:00.000001+02:30", 1),
        ("1969-12-31T17:00:00-07:00", 0),
        ("1970-01-01", 0),
        (0.000001, 1),
        (-0.000001, -1),
        (1_000_000, 1_000_000_000_000),
    ],
)
def test_timestamp_roundtrip(value: object, offset: int) -> None:
    assert micros(parse_time(value)) == offset
    assert parse_time(iso(from_micros(offset))) == from_micros(offset)


@pytest.mark.parametrize("value", [None, True, [], " ", "bad", "2026-02-29", "00:00"])
def test_invalid_timestamp(value: object) -> None:
    with pytest.raises(ValueError):
        parse_time(value)


def test_timezone_normalization() -> None:
    local = timezone(timedelta(hours=5, minutes=30))
    assert utc(datetime(1970, 1, 1, 5, 30, tzinfo=local)) == EPOCH
    assert utc(datetime(1970, 1, 1)).tzinfo is UTC


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1us", 1),
        ("3ms2us", 3002),
        (" 2S ", 2_000_000),
        ("1m1s", 61_000_000),
        ("1h30m", 5_400_000_000),
        ("1d1h", 90_000_000_000),
        ("1w3d", 864_000_000_000),
    ],
)
def test_duration_units(text: str, expected: int) -> None:
    assert duration_micros(duration(text)) == expected


@pytest.mark.parametrize("value", ["", "0s", "1y", "-5s", "1m 2s", "1.5s", "ms", True])
def test_bad_durations(value: object) -> None:
    with pytest.raises(ValueError):
        duration(value)


def test_bucket_floors_negative_offsets() -> None:
    width = timedelta(seconds=5)
    assert floor_time(from_micros(-1), width) == from_micros(-5_000_000)
    assert floor_time(EPOCH, width) == EPOCH
    assert floor_time(from_micros(5_000_001), width) == from_micros(5_000_000)
    with pytest.raises(ValueError):
        floor_time(EPOCH, timedelta(0))


@pytest.mark.parametrize("value", [True, "1", None, float("nan"), float("inf")])
def test_finite_number_validation(value: object) -> None:
    with pytest.raises(ValueError):
        finite_number(value)


@pytest.mark.parametrize("value", [-1, True, 1.5, "2"])
def test_integer_validation(value: object) -> None:
    with pytest.raises(ValueError, match="batch"):
        positive_int(value, "batch", minimum=0)


def test_zero_limit() -> None:
    assert positive_int(0, "limit", minimum=0) == 0
    with pytest.raises(ValueError):
        positive_int(0, "batch")


@pytest.mark.parametrize("raw", [
    '{"event":1,"event":2}', '{"nested":{"a":0,"a":1}}', '{"x":NaN}',
    '[Infinity]', '[-Infinity]', '{"incomplete":',
])
def test_strict_json_errors(raw: str) -> None:
    with pytest.raises(ValueError):
        strict_json(raw)


def test_json_output_is_stable_and_unicode() -> None:
    data = {"z": [False, None], "a": "é"}
    assert json_text(data) == '{"a":"é","z":[false,null]}'
    assert json.loads(json_text(data)) == data
    with pytest.raises(ValueError):
        json_text({"x": float("inf")})


def test_atomic_text_commits_and_cleans_up(tmp_path: Path) -> None:
    target = tmp_path / "output"
    target.write_text("previous")
    with atomic_text(target) as stream:
        stream.write("complete")
        assert target.read_text() == "previous"
    assert target.read_text() == "complete"
    assert list(tmp_path.iterdir()) == [target]


def test_atomic_text_preserves_destination_on_error(tmp_path: Path) -> None:
    target = tmp_path / "output"
    target.write_text("previous")
    with pytest.raises(RuntimeError):
        with atomic_text(target) as stream:
            stream.write("partial")
            raise RuntimeError("dummy failure")
    assert target.read_text() == "previous"
    assert list(tmp_path.iterdir()) == [target]
