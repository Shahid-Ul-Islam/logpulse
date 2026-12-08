"""Test alert policies and file and webhook dispatch boundaries."""

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable
from urllib.error import URLError
from urllib.request import Request

import pytest

from logpulse.alerting import (
    Alert, AlertEngine, AlertRule, DispatchError, FileDispatcher, WebhookDispatcher,
)
from logpulse.models import Anomaly
from logpulse.storage import Store
from logpulse.utils import EPOCH


class Clock:
    """A deterministic wall clock for cooldown tests."""

    def __init__(self) -> None:
        self.now = EPOCH + timedelta(days=4)

    def __call__(self) -> datetime:
        return self.now

    def tick(self, seconds: float) -> None:
        """Advance the test wall clock."""
        self.now += timedelta(seconds=seconds)


class Recorder:
    """Collect dispatches in memory and optionally inject transport failure."""

    def __init__(self) -> None:
        self.sent: list[Alert] = []
        self.fail = False
        self.callback: Callable[[], None] | None = None

    def send(self, alert: Alert) -> None:
        """Record one send attempt or simulate a recoverable failure."""
        if self.fail:
            raise DispatchError("dummy failure")
        if self.callback is not None:
            self.callback()
        self.sent.append(alert)


def hit(second: int = 0, source: str = "dummy", kind: str = "error_burst",
        observed: float = 5, score: float | None = None) -> Anomaly:
    """Construct a synthetic detector output."""
    return Anomaly(kind, source, EPOCH + timedelta(seconds=second), observed, 4, score)


def test_rule_checks_kind_glob_observed_and_score() -> None:
    rule = AlertRule("demo", "latency_zscore", "demo-*", minimum_observed=50, minimum_score=4)
    assert rule.matches(hit(source="demo-api", kind="latency_zscore", observed=50, score=4))
    assert not rule.matches(hit(source="other-api", kind="latency_zscore", observed=50, score=4))
    assert not rule.matches(hit(source="demo-api", kind="rate_spike", observed=50, score=4))
    assert not rule.matches(hit(source="demo-api", kind="latency_zscore", observed=49, score=4))
    assert not rule.matches(hit(source="demo-api", kind="latency_zscore", observed=50))
    assert not rule.matches(hit(source="demo-api", kind="latency_zscore", observed=50, score=3))


def test_deduplication_and_cooldown_per_source(store: Store) -> None:
    clock = Clock()
    sender = Recorder()
    rule = AlertRule("demo", "error_burst", cooldown=timedelta(seconds=10),
                     deduplication=timedelta(seconds=60))
    engine = AlertEngine(store, [rule], sender, clock=clock)
    assert [item.status for item in engine.evaluate([hit(), hit(), hit(1), hit(source="second")])] == [
        "sent", "duplicate", "cooldown", "sent",
    ]
    clock.tick(10)
    assert engine.evaluate([hit(1)])[0].status == "sent"
    assert engine.evaluate([hit()])[0].status == "duplicate"
    clock.tick(50)
    assert engine.evaluate([hit()])[0].status == "sent"
    assert len(sender.sent) == 4


def test_delivery_state_survives_reopening(tmp_path: Path) -> None:
    path = tmp_path / "shared.sqlite3"
    clock = Clock()
    sender = Recorder()
    rule = AlertRule("rule", "error_burst")
    with Store(path) as first:
        assert AlertEngine(first, [rule], sender, clock=clock).evaluate([hit()])[0].status == "sent"
    with Store(path) as reopened:
        engine = AlertEngine(reopened, [rule], sender, clock=clock)
        assert engine.evaluate([hit()])[0].status == "duplicate"
        clock.tick(60)
        assert engine.prune_history(clock.now) == 1
        assert engine.evaluate([hit()])[0].status == "cooldown"


def test_failed_dispatch_releases_reservation(store: Store) -> None:
    clock = Clock()
    sender = Recorder()
    engine = AlertEngine(store, [AlertRule("rule", "error_burst")], sender, clock=clock)
    sender.fail = True
    assert engine.evaluate([hit()])[0].status == "failed"
    sender.fail = False
    assert engine.evaluate([hit()])[0].status == "sent"
    assert engine.evaluate([hit()])[0].status == "duplicate"


def test_concurrent_connection_observes_pending_lease(tmp_path: Path) -> None:
    path = tmp_path / "shared.sqlite3"
    clock = Clock()
    sender = Recorder()
    rules = [AlertRule("rule", "error_burst")]
    with Store(path) as first, Store(path) as second:
        competitor = AlertEngine(second, rules, Recorder(), clock=clock)

        def concurrent_attempt() -> None:
            assert competitor.evaluate([hit()])[0].status == "pending"

        sender.callback = concurrent_attempt
        assert AlertEngine(first, rules, sender, clock=clock).evaluate([hit()])[0].status == "sent"
        assert competitor.evaluate([hit()])[0].status == "duplicate"


def test_expired_pending_lease_can_be_recovered(store: Store) -> None:
    clock = Clock()
    sender = Recorder()
    rule = AlertRule("rule", "error_burst")
    engine = AlertEngine(store, [rule], sender, clock=clock, lease=timedelta(seconds=10))
    alert = Alert(rule.name, hit())
    old = clock.now
    assert engine._reserve(rule, alert, old) is None
    clock.tick(10)
    assert engine.evaluate([hit()])[0].status == "sent"
    assert not engine._settle(alert, old, clock.now)
    assert engine.evaluate([hit()])[0].status == "duplicate"


def test_independent_rules_and_empty_matches(store: Store) -> None:
    sender = Recorder()
    engine = AlertEngine(
        store, [AlertRule("first", "error_burst"), AlertRule("second", "error_burst")], sender,
        clock=Clock(),
    )
    assert engine.evaluate([hit(kind="rate_spike")]) == ()
    delivered = engine.evaluate([hit()])
    assert [item.alert.rule for item in delivered] == ["first", "second"]
    assert delivered[0].alert.fingerprint != delivered[1].alert.fingerprint


def test_duplicate_rule_identifiers_rejected(store: Store) -> None:
    rule = AlertRule("dummy", "error_burst")
    with pytest.raises(ValueError, match="unique"):
        AlertEngine(store, [rule, rule], Recorder())
    with pytest.raises(ValueError, match="lease"):
        AlertEngine(store, [], Recorder(), lease=timedelta(0))


def test_file_dispatch_appends_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "alerts.jsonl"
    sender = FileDispatcher(path)
    alerts = [Alert("dummy", hit(i)) for i in range(2)]
    for alert in alerts:
        sender.send(alert)
    assert [json.loads(line) for line in path.read_text().splitlines()] == [
        alert.payload() for alert in alerts
    ]
    assert path.stat().st_mode & 0o077 == 0
    with pytest.raises(DispatchError):
        FileDispatcher(tmp_path / "missing" / "dummy").send(alerts[0])


def test_webhook_post_serialization(monkeypatch: pytest.MonkeyPatch) -> None:
    alert = Alert("dummy", hit())
    url = "https://example.com/dummy"

    class Response:
        """Minimal successful HTTP response."""

        status = 204

        def __enter__(self) -> "Response":
            return self

        def __exit__(self, *_: object) -> None:
            return None

    class FakeOpener:
        """Validate the request before returning a fake response."""

        def open(self, request: Request, timeout: float) -> Response:
            assert request.get_method() == "POST"
            assert request.full_url == url
            assert timeout == 2
            assert request.headers["Content-type"] == "application/json"
            assert request.headers["Idempotency-key"] == alert.fingerprint
            assert json.loads(request.data) == alert.payload()
            return Response()

    monkeypatch.setattr("logpulse.alerting.build_opener", lambda *a: FakeOpener())
    WebhookDispatcher(url, 2).send(alert)


def test_webhook_wraps_transport_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    class BrokenOpener:
        """Raise a representative urllib transport error."""

        def open(self, request: Request, timeout: float) -> None:
            raise URLError("dummy error")

    monkeypatch.setattr("logpulse.alerting.build_opener", lambda *a: BrokenOpener())
    with pytest.raises(DispatchError, match="webhook delivery failed"):
        WebhookDispatcher("https://example.com/dummy").send(Alert("dummy", hit()))


@pytest.mark.parametrize("url", [
    "", "ftp://example.com", "https:///dummy", "https://user@example.com",
    "https://example.com/#fragment", "https://example.com/white space",
    "https://example.com:0", "https://example.com:bad",
])
def test_invalid_webhook_urls(url: str) -> None:
    with pytest.raises(ValueError):
        WebhookDispatcher(url)


@pytest.mark.parametrize("changes", [
    {"name": ""}, {"name": "with space"}, {"kind": "dummy"}, {"source": ""},
    {"minimum_observed": float("nan")}, {"minimum_score": False},
    {"cooldown": timedelta(seconds=-1)}, {"deduplication": timedelta(seconds=-1)},
])
def test_invalid_alert_rules(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        AlertRule(**{"name": "valid", "kind": "error_burst", **changes})
