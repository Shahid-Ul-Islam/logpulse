"""Exercise each detector, replay behavior, and rolling boundaries."""

from dataclasses import replace
from datetime import timedelta
from typing import Callable

import pytest

from logpulse.anomaly import Detector, DetectorSettings, detect
from logpulse.models import LogEvent

Factory = Callable[..., LogEvent]
SETTINGS = DetectorSettings(
    latency_samples=3, latency_minimum=2, latency_z=3, latency_floor_ms=1,
    rate_width=timedelta(seconds=10), rate_buckets=3, rate_minimum=2, rate_multiplier=2,
    rate_min_count=4, error_window=timedelta(seconds=10), error_count=3,
)


def test_latency_uses_prior_samples_and_floor(event: Factory) -> None:
    rows = [event(i, duration_ms=ms) for i, ms in enumerate([10, 10, 13, 12])]
    hits = list(detect(rows, SETTINGS))
    assert len(hits) == 1
    assert hits[0].kind == "latency_zscore"
    assert hits[0].timestamp == rows[2].timestamp
    assert hits[0].baseline == 10
    assert hits[0].observed == 13
    assert hits[0].score == 3


def test_latency_ignores_missing_values_and_other_sources(event: Factory) -> None:
    rows = [
        event(0, duration_ms=10), event(1, duration_ms=None), event(2, duration_ms=10),
        event(3, source="other", duration_ms=900), event(4, duration_ms=90),
    ]
    hits = list(detect(rows, SETTINGS))
    assert [(hit.source, hit.observed) for hit in hits] == [("demo-api", 90)]


def test_latency_uses_population_standard_deviation(event: Factory) -> None:
    rows = [event(0, duration_ms=10), event(1, duration_ms=20), event(2, duration_ms=30)]
    hits = list(detect(rows, SETTINGS))
    assert [(hit.baseline, hit.score) for hit in hits] == [(15, 3)]


def test_rate_spike_is_reported_when_bucket_closes(event: Factory) -> None:
    detector = Detector(SETTINGS)
    for second in [0, 1, 10, 11, 20, 21, 22, 23]:
        assert detector.observe(event(second)) == ()
    hits = detector.observe(event(30))
    assert len(hits) == 1
    assert hits[0].kind == "rate_spike"
    assert hits[0].timestamp == event(20).timestamp
    assert hits[0].observed == 4
    assert hits[0].baseline == 2
    assert hits[0].score == 2


def test_rate_accounts_for_empty_buckets_and_finishes_once(event: Factory) -> None:
    detector = Detector(SETTINGS)
    for second in [0, 10, 100, 101, 102, 103]:
        assert detector.observe(event(second)) == ()
    hits = detector.finish()
    assert len(hits) == 1
    assert hits[0].baseline == 0
    assert hits[0].score is None
    assert detector.finish() == ()
    with pytest.raises(ValueError, match="finished"):
        detector.observe(event(104))


def test_replay_can_omit_partial_rate_bucket(event: Factory) -> None:
    rows = [event(second) for second in [0, 10, 20, 21, 22, 23]]
    assert not list(detect(rows, SETTINGS, include_partial=False))
    assert [hit.kind for hit in detect(rows, SETTINGS)] == ["rate_spike"]


def test_error_burst_crossing_and_rearm(event: Factory) -> None:
    rows = [
        event(0, status=503), event(1, level="error"), event(2, status=500),
        event(3, level="critical"), event(15, status=404),
        event(20, status=503), event(21, level="alert"), event(22, status=599),
    ]
    hits = [hit for hit in detect(rows, SETTINGS) if hit.kind == "error_burst"]
    assert [hit.timestamp for hit in hits] == [event(2).timestamp, event(22).timestamp]
    assert all(hit.observed == 3 for hit in hits)


def test_error_window_excludes_exact_left_edge(event: Factory) -> None:
    rows = [event(second, status=500) for second in [0, 5, 10, 11]]
    assert [hit.timestamp for hit in detect(rows, SETTINGS)] == [event(11).timestamp]


def test_ordering_is_per_source(event: Factory) -> None:
    detector = Detector(SETTINGS)
    detector.observe(event(20, source="a"))
    detector.observe(event(10, source="b"))
    detector.observe(event(20, source="a"))
    with pytest.raises(ValueError, match="ordered"):
        detector.observe(event(19, source="a"))
    detector.observe(event(21, source="a"))


@pytest.mark.parametrize("updates", [
    {"latency_samples": 0}, {"latency_minimum": 1}, {"latency_minimum": 5},
    {"latency_z": float("inf")}, {"latency_floor_ms": 0}, {"rate_buckets": 1},
    {"rate_min_count": True}, {"rate_multiplier": 1},
    {"rate_width": timedelta(0)}, {"error_count": -1},
    {"error_window": timedelta(seconds=-1)},
])
def test_detector_validation(updates: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        replace(SETTINGS, **updates)
