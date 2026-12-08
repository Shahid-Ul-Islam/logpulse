"""Source-scoped latency, traffic-rate, and error-burst detectors."""

from __future__ import annotations

import math
import statistics
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, Iterator

from .models import Anomaly, LogEvent
from .utils import duration_micros, finite_number, floor_time, micros, positive_int


@dataclass(frozen=True, slots=True)
class DetectorSettings:
    """Thresholds and history lengths for a streaming detector."""

    latency_samples: int = 30
    latency_minimum: int = 8
    latency_z: float = 3.5
    latency_floor_ms: float = 1.0
    rate_width: timedelta = timedelta(minutes=1)
    rate_buckets: int = 12
    rate_minimum: int = 4
    rate_multiplier: float = 3.0
    rate_min_count: int = 8
    error_window: timedelta = timedelta(minutes=1)
    error_count: int = 5

    def __post_init__(self) -> None:
        """Reject invalid thresholds before constructing a detector."""
        for name in ("latency_samples", "latency_minimum", "rate_buckets",
                     "rate_minimum", "rate_min_count", "error_count"):
            positive_int(getattr(self, name), name)
        if not 2 <= self.latency_minimum <= self.latency_samples:
            raise ValueError("latency_minimum must be between 2 and latency_samples")
        if self.rate_minimum > self.rate_buckets:
            raise ValueError("rate_minimum cannot exceed rate_buckets")
        for name in ("latency_z", "latency_floor_ms", "rate_multiplier"):
            if finite_number(getattr(self, name)) <= 0:
                raise ValueError(f"{name} must be positive")
        if self.rate_multiplier <= 1:
            raise ValueError("rate_multiplier must exceed 1")
        duration_micros(self.rate_width)
        duration_micros(self.error_window)


@dataclass(slots=True)
class _SourceState:
    """Bounded rolling state for one source."""

    latencies: deque[float]
    rates: deque[int]
    errors: deque[datetime] = field(default_factory=deque)
    bucket: datetime | None = None
    count: int = 0
    last: datetime | None = None


class Detector:
    """Process events in timestamp order within each source.

    A rate spike is emitted when a bucket closes. Call finish to close the
    final buckets for a complete replay. A burst is emitted at the threshold
    crossing and can recur after enough errors leave the sliding window.
    """

    def __init__(self, settings: DetectorSettings | None = None) -> None:
        """Start with empty per-source histories."""
        self.settings = settings or DetectorSettings()
        self._states: dict[str, _SourceState] = {}
        self._finished = False

    def _state(self, source: str) -> _SourceState:
        """Allocate bounded histories when first seeing a source."""
        if source not in self._states:
            self._states[source] = _SourceState(
                deque(maxlen=self.settings.latency_samples),
                deque(maxlen=self.settings.rate_buckets),
            )
        return self._states[source]

    def _latency(self, event: LogEvent, state: _SourceState) -> Anomaly | None:
        """Compare an observation against prior samples only."""
        observed = event.duration_ms
        if observed is None:
            return None
        hit = None
        settings = self.settings
        if len(state.latencies) >= settings.latency_minimum:
            baseline = statistics.mean(state.latencies)
            spread = statistics.pstdev(state.latencies)
            score = (observed - baseline) / max(spread, settings.latency_floor_ms)
            if score >= settings.latency_z:
                hit = Anomaly("latency_zscore", event.source, event.timestamp,
                              observed, baseline, score)
        state.latencies.append(observed)
        return hit

    def _close_bucket(self, source: str, state: _SourceState) -> Anomaly | None:
        """Evaluate a completed bucket and then update its baseline."""
        assert state.bucket is not None
        hit = None
        settings = self.settings
        if len(state.rates) >= settings.rate_minimum:
            baseline = statistics.mean(state.rates)
            if state.count >= settings.rate_min_count and state.count >= baseline * settings.rate_multiplier:
                score = state.count / baseline if baseline else None
                hit = Anomaly("rate_spike", source, state.bucket, state.count, baseline, score)
        state.rates.append(state.count)
        return hit

    def _rate(self, event: LogEvent, state: _SourceState) -> Anomaly | None:
        """Close the previous bucket and account for bounded empty intervals."""
        settings = self.settings
        bucket = floor_time(event.timestamp, settings.rate_width)
        previous = state.bucket
        hit = None
        if previous is None or bucket != previous:
            if previous is not None:
                hit = self._close_bucket(event.source, state)
                step = duration_micros(settings.rate_width)
                skipped = (micros(bucket) - micros(previous)) // step - 1
                state.rates.extend(0 for _ in range(min(skipped, settings.rate_buckets)))
            state.bucket = bucket
            state.count = 0
        state.count += 1
        return hit

    def _errors(self, event: LogEvent, state: _SourceState) -> Anomaly | None:
        """Track errors over the trailing half-open window."""
        width = duration_micros(self.settings.error_window)
        cutoff = micros(event.timestamp) - width
        while state.errors and micros(state.errors[0]) <= cutoff:
            state.errors.popleft()
        if not event.is_error:
            return None
        threshold = self.settings.error_count
        crossing = len(state.errors) == threshold - 1
        if len(state.errors) == threshold:
            state.errors.popleft()
        state.errors.append(event.timestamp)
        if crossing:
            return Anomaly("error_burst", event.source, event.timestamp, threshold, threshold)
        return None

    def observe(self, event: LogEvent) -> tuple[Anomaly, ...]:
        """Update the detector once and return the signals caused by the event."""
        if self._finished:
            raise ValueError("detector has already finished")
        state = self._state(event.source)
        if state.last is not None and event.timestamp < state.last:
            raise ValueError("events must be ordered within each source")
        state.last = event.timestamp
        signals = (self._rate(event, state), self._latency(event, state), self._errors(event, state))
        return tuple(signal for signal in signals if signal is not None)

    def finish(self) -> tuple[Anomaly, ...]:
        """Close final nonempty buckets and end the stream."""
        if self._finished:
            return ()
        self._finished = True
        hits = []
        for source, state in self._states.items():
            if state.bucket is not None:
                hit = self._close_bucket(source, state)
                if hit is not None:
                    hits.append(hit)
        return tuple(sorted(hits, key=lambda hit: (hit.timestamp, hit.source)))


def detect(events: Iterable[LogEvent], settings: DetectorSettings | None = None,
           *, include_partial: bool = True) -> Iterator[Anomaly]:
    """Replay ordered events and optionally assess each source's last bucket."""
    detector = Detector(settings)
    for event in events:
        yield from detector.observe(event)
    if include_partial:
        yield from detector.finish()
