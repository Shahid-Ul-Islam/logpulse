"""Compare streaming detectors with direct calculations over retained history."""

from collections import defaultdict
from dataclasses import replace
from datetime import datetime, timedelta
from math import sqrt
from random import Random
from typing import Callable

import pytest

from logpulse.anomaly import DetectorSettings, detect
from logpulse.models import Anomaly, LogEvent

Factory = Callable[..., LogEvent]
SETTINGS = DetectorSettings(
    latency_samples=11,
    latency_minimum=5,
    latency_z=2.5,
    latency_floor_ms=1,
    rate_width=timedelta(seconds=15),
    rate_buckets=7,
    rate_minimum=3,
    rate_multiplier=1.8,
    rate_min_count=8,
    error_window=timedelta(seconds=30),
    error_count=4,
)


def _sample(event: Factory, seed: int) -> list[LogEvent]:
    """Produce interleaved traffic, silence, balanced traffic, and bursts."""
    rng = Random(seed)
    records = []
    for source in ("demo-api", "demo-edge", "demo-job"):
        for interval in range(20):
            if interval in (7, 8, 9, 10, 16) and source != "demo-api":
                continue
            count = 14 if interval in (5, 14, 19) else rng.randrange(1, 5)
            for _ in range(count):
                second = interval * 15 + rng.randrange(15)
                roll = rng.randrange(20)
                status = 503 if roll < 3 or interval == 14 else 404 if roll < 5 else 200
                latency = rng.randrange(9, 17) if roll != 12 else 100 + rng.randrange(60)
                records.append(event(second, source=source, status=status,
                                     duration_ms=None if roll == 3 else latency))
    return sorted(records, key=lambda row: row.timestamp)


def _partition_sources(events: list[LogEvent]) -> dict[str, list[LogEvent]]:
    """Collect the complete observed series per source for offline analysis."""
    groups = defaultdict(list)
    for event in events:
        groups[event.source].append(event)
    return dict(groups)


def _offline_latency(rows: list[LogEvent], config: DetectorSettings) -> list[Anomaly]:
    """Calculate population z-scores from previous positional slices."""
    samples = [row for row in rows if row.duration_ms is not None]
    output = []
    for index, row in enumerate(samples):
        if index < config.latency_minimum:
            continue
        history = [
            item.duration_ms
            for item in samples[max(index - config.latency_samples, 0):index]
        ]
        average = sum(history) / len(history)
        variance = sum((value - average) ** 2 for value in history) / len(history)
        score = (row.duration_ms - average) / max(sqrt(variance), config.latency_floor_ms)
        if score >= config.latency_z:
            output.append(Anomaly(
                "latency_zscore", row.source, row.timestamp, row.duration_ms, average, score,
            ))
    return output


def _offline_errors(rows: list[LogEvent], config: DetectorSettings) -> list[Anomaly]:
    """Calculate threshold crossings by rescanning preceding records."""
    output = []
    for index, row in enumerate(rows):
        if not row.is_error:
            continue
        start = row.timestamp - config.error_window
        previous = sum(item.is_error and item.timestamp > start for item in rows[:index])
        if previous + 1 == config.error_count:
            output.append(Anomaly(
                "error_burst", row.source, row.timestamp, previous + 1, config.error_count,
            ))
    return output


def _offline_rate(rows: list[LogEvent], config: DetectorSettings,
                  include_partial: bool) -> list[Anomaly]:
    """Build a dense per-source rate series independently of the streaming engine."""
    origin = rows[0].timestamp.replace(hour=0, minute=0, second=0, microsecond=0)
    by_bucket = defaultdict(int)
    for row in rows:
        bucket = (row.timestamp - origin) // config.rate_width
        by_bucket[bucket] += 1
    first = min(by_bucket)
    final = max(by_bucket)
    counts = [by_bucket[index] for index in range(first, final + 1)]
    output = []
    count_limit = len(counts) if include_partial else len(counts) - 1
    for index in range(config.rate_minimum, count_limit):
        count = counts[index]
        if count < config.rate_min_count:
            continue
        history = counts[max(0, index - config.rate_buckets):index]
        average = sum(history) / len(history)
        if count >= average * config.rate_multiplier:
            start = origin + (index + first) * config.rate_width
            output.append(Anomaly(
                "rate_spike", rows[0].source, start, count, average,
                count / average if average else None,
            ))
    return output


def _offline(events: list[LogEvent], config: DetectorSettings, partial: bool) -> list[Anomaly]:
    """Evaluate all three definitions over the complete sample."""
    signals = []
    for rows in _partition_sources(events).values():
        signals.extend(_offline_latency(rows, config))
        signals.extend(_offline_errors(rows, config))
        signals.extend(_offline_rate(rows, config, partial))
    return signals


def _key(hit: Anomaly) -> tuple[str, datetime, str, float]:
    """Canonicalize order without depending on bucket close timing."""
    return hit.source, hit.timestamp, hit.kind, hit.observed


@pytest.mark.parametrize("seed", [17, 28, 153, 537, 2026])
@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("window", [15, 30])
def test_streaming_anomalies_match_offline_model(
    event: Factory, seed: int, partial: bool, window: int,
) -> None:
    """Compare every signal and statistic for reproducible synthetic series."""
    sample = _sample(event, seed)
    config = replace(SETTINGS, rate_width=timedelta(seconds=window))
    actual = sorted(detect(iter(sample), config, include_partial=partial), key=_key)
    expected = sorted(_offline(sample, config, partial), key=_key)
    assert [_key(item) for item in actual] == [_key(item) for item in expected]
    for observed, reference in zip(actual, expected, strict=True):
        assert observed.baseline == pytest.approx(reference.baseline)
        if reference.score is None:
            assert observed.score is None
        else:
            assert observed.score == pytest.approx(reference.score)


@pytest.mark.parametrize("threshold", [1, 2, 3, 10])
def test_equal_timestamps_do_not_create_repeated_threshold_crossings(
    event: Factory, threshold: int,
) -> None:
    """A dense burst produces one signal and can rearm after exact expiry."""
    settings = replace(SETTINGS, error_count=threshold, error_window=timedelta(seconds=2))
    records = [event(0, level="error") for _ in range(31)]
    records.extend(event(2, level="critical") for _ in range(31))
    signals = [item for item in detect(records, settings) if item.kind == "error_burst"]
    assert [item.timestamp for item in signals] == [event(0).timestamp, event(2).timestamp]
    assert [item.observed for item in signals] == [threshold, threshold]


def test_finish_with_no_observations_is_empty() -> None:
    """A replay over an empty store produces no signals."""
    assert list(detect(iter(()), SETTINGS)) == []
