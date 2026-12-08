"""Shared synthetic timestamps, event factories, and temporary stores."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Callable, Iterator

import pytest

from logpulse.models import LogEvent
from logpulse.storage import Store

BASE = datetime(2026, 12, 1, 9, tzinfo=UTC)


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    """Open a new file-backed database for one test."""
    with Store(tmp_path / "events.sqlite3") as database:
        yield database


@pytest.fixture
def fixtures_path() -> Path:
    """Locate the public synthetic fixture directory."""
    return Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture
def event() -> Callable[..., LogEvent]:
    """Build events around a stable timestamp and default synthetic source."""
    def factory(seconds: float = 0, **fields: object) -> LogEvent:
        defaults = {"message": "synthetic event", "source": "demo-api"}
        return LogEvent(BASE + timedelta(seconds=seconds), **{**defaults, **fields})

    return factory
