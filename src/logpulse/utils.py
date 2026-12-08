"""Time, duration, JSON, filesystem, and validation utilities."""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterator, TextIO

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
DURATION = re.compile(r"([0-9]+)(us|ms|s|m|h|d|w)")
UNITS = {
    "us": 1,
    "ms": 1_000,
    "s": 1_000_000,
    "m": 60_000_000,
    "h": 3_600_000_000,
    "d": 86_400_000_000,
    "w": 604_800_000_000,
}


def utc(value: datetime) -> datetime:
    """Normalize a datetime to UTC, treating naive values as UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def parse_time(value: datetime | str | int | float) -> datetime:
    """Accept an ISO timestamp, epoch seconds, or datetime and return UTC."""
    if isinstance(value, datetime):
        return utc(value)
    if isinstance(value, bool):
        raise ValueError("a boolean is not a timestamp")
    if isinstance(value, (int, float)):
        return EPOCH + timedelta(seconds=finite_number(value))
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be ISO text or epoch seconds")
    return utc(datetime.fromisoformat(value.strip()))


def micros(value: datetime) -> int:
    """Convert UTC time to integer epoch microseconds without rounding."""
    offset = utc(value) - EPOCH
    return (offset.days * 86_400 + offset.seconds) * 1_000_000 + offset.microseconds


def from_micros(value: int) -> datetime:
    """Decode integer epoch microseconds."""
    return EPOCH + timedelta(microseconds=value)


def iso(value: datetime) -> str:
    """Serialize a timestamp with a fixed microsecond precision and Z suffix."""
    return utc(value).isoformat(timespec="microseconds").replace("+00:00", "Z")


def duration(value: str) -> timedelta:
    """Parse a positive duration such as 250ms, 1h30m, or 2d."""
    if not isinstance(value, str):
        raise ValueError("duration must be text")
    text = value.strip().lower()
    total = 0
    position = 0
    for part in DURATION.finditer(text):
        if part.start() != position:
            raise ValueError(f"invalid duration {value!r}")
        total += int(part[1]) * UNITS[part[2]]
        position = part.end()
    if total <= 0 or position != len(text):
        raise ValueError(f"invalid positive duration {value!r}")
    return timedelta(microseconds=total)


def duration_micros(value: timedelta) -> int:
    """Return the exact number of microseconds in a positive duration."""
    if value <= timedelta(0):
        raise ValueError("duration must be positive")
    return (value.days * 86_400 + value.seconds) * 1_000_000 + value.microseconds


def floor_time(value: datetime, width: timedelta) -> datetime:
    """Floor a timestamp to an epoch-aligned bucket, including pre-epoch times."""
    step = duration_micros(width)
    return from_micros(micros(value) // step * step)


def finite_number(value: Any) -> float:
    """Convert a real numeric value to float and reject booleans and infinities."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("expected a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("expected a finite number")
    return result


def positive_int(value: Any, name: str, *, minimum: int = 1) -> int:
    """Validate an integer setting against its inclusive lower bound."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def json_text(value: Any) -> str:
    """Serialize JSON compactly and deterministically, rejecting nonfinite values."""
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":"))


def strict_json(text: str) -> Any:
    """Load JSON and reject nonfinite constants and duplicate keys."""
    def reject_constant(name: str) -> Any:
        raise ValueError(f"nonfinite JSON constant {name}")

    def unique_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON object key")
            result[key] = value
        return result

    return json.loads(text, parse_constant=reject_constant, object_pairs_hook=unique_object)


@contextmanager
def atomic_text(path: Path) -> Iterator[TextIO]:
    """Write UTF-8 beside the destination and replace it only after success."""
    handle = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False,
    )
    temporary = Path(handle.name)
    try:
        with handle:
            yield handle
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
