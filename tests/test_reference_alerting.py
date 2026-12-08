"""Compare persisted deduplication and cooldown with a deterministic model."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from random import Random

import pytest

from logpulse.alerting import Alert, AlertEngine, AlertRule, DispatchError
from logpulse.models import Anomaly
from logpulse.storage import Store
from logpulse.utils import EPOCH


@dataclass(frozen=True)
class Step:
    """One signal arrival and the injected transport outcome for that arrival."""

    clock_seconds: int
    occurrence_seconds: int
    source: str
    kind: str
    observed: int
    failure: bool

    def signal(self) -> Anomaly:
        """Build an occurrence whose time is independent of arrival order."""
        return Anomaly(
            self.kind, self.source, EPOCH + timedelta(seconds=self.occurrence_seconds),
            self.observed, 0, float(self.observed),
        )


@dataclass
class Transport:
    """An in-memory destination with deterministic per-attempt failures."""

    failure: bool = False
    attempts: int = 0

    def send(self, alert: Alert) -> None:
        """Count delivery attempts and then simulate the selected result."""
        self.attempts += 1
        if self.failure:
            raise DispatchError("synthetic failure")


@dataclass
class Clock:
    """Mutable clock for a deterministic replay."""

    timestamp: datetime = EPOCH

    def __call__(self) -> datetime:
        return self.timestamp


def _steps(seed: int) -> list[Step]:
    """Generate repeat occurrences, independent sources, and mixed anomalies."""
    rng = Random(seed)
    current = 100
    output = []
    for _ in range(140):
        current += rng.randrange(0, 8)
        output.append(Step(
            clock_seconds=current,
            occurrence_seconds=rng.randrange(0, 6),
            source=rng.choice(("demo-a", "demo-b", "other")),
            kind=rng.choice(("error_burst", "rate_spike")),
            observed=rng.randrange(3, 8),
            failure=rng.randrange(4) == 0,
        ))
    return output


def _rules(cooldown: int, deduplication: int) -> tuple[AlertRule, ...]:
    """Configure overlapping, source-scoped policies for the same detector."""
    delay = timedelta(seconds=cooldown)
    retention = timedelta(seconds=deduplication)
    return (
        AlertRule("all-errors", "error_burst", minimum_observed=5,
                  cooldown=delay, deduplication=retention),
        AlertRule("demo-errors", "error_burst", source="demo-*",
                  cooldown=delay, deduplication=retention),
        AlertRule("other-rate", "rate_spike", source="other", minimum_score=5,
                  cooldown=delay, deduplication=retention),
    )


def _match(step: Step, name: str) -> bool:
    """Check scenario predicates without invoking the production rule matcher."""
    if name == "all-errors":
        return step.kind == "error_burst" and step.observed >= 5
    if name == "demo-errors":
        return step.kind == "error_burst" and step.source.startswith("demo-")
    return step.kind == "rate_spike" and step.source == "other" and step.observed >= 5


def _simulate(steps: list[Step], cooldown: int,
              deduplication: int) -> tuple[list[list[tuple[str, str]]], int]:
    """Determine outcomes from a chronological list of successful deliveries."""
    successes = defaultdict(list)
    results = []
    attempts = 0
    for step in steps:
        alternatives = []
        for name in ("all-errors", "demo-errors", "other-rate"):
            if not _match(step, name):
                continue
            history = successes[name, step.source]
            if any(
                occurrence == step.occurrence_seconds and step.clock_seconds - stamp < deduplication
                for occurrence, stamp in history
            ):
                state = "duplicate"
            elif history and step.clock_seconds - history[-1][1] < cooldown:
                state = "cooldown"
            else:
                attempts += 1
                if step.failure:
                    state = "failed"
                else:
                    state = "sent"
                    history.append((step.occurrence_seconds, step.clock_seconds))
            alternatives.append((name, state))
        results.append(alternatives)
    return results, attempts


@pytest.mark.parametrize("seed", [13, 27, 55])
@pytest.mark.parametrize(("cooldown", "deduplication"), [
    (0, 0), (0, 31), (12, 0), (12, 4), (12, 12), (12, 40), (100, 100),
])
def test_alert_replay_matches_delivery_model(
    tmp_path: Path, seed: int, cooldown: int, deduplication: int,
) -> None:
    """Check every decision and repeat comparisons across reopened SQLite connections."""
    steps = _steps(seed)
    wanted, attempts = _simulate(steps, cooldown, deduplication)
    sender, clock = Transport(), Clock()
    path = tmp_path / "alerts.sqlite3"
    rules = _rules(cooldown, deduplication)
    actual = []
    for start in range(0, len(steps), 35):
        with Store(path) as store:
            engine = AlertEngine(store, rules, sender, clock=clock)
            for step in steps[start:start + 35]:
                clock.timestamp = EPOCH + timedelta(seconds=step.clock_seconds)
                sender.failure = step.failure
                actual.append([
                    (outcome.alert.rule, outcome.status)
                    for outcome in engine.evaluate([step.signal()])
                ])
    assert actual == wanted
    assert sender.attempts == attempts
