"""Evaluate anomaly rules and dispatch deduplicated alerts."""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Callable, Iterable, Literal, Protocol
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .models import JSON, Anomaly, LogPulseError
from .storage import Store
from .utils import finite_number, iso, json_text, micros, utc

KINDS = frozenset({"latency_zscore", "rate_spike", "error_burst"})
DeliveryStatus = Literal["sent", "duplicate", "cooldown", "pending", "failed"]


class DispatchError(LogPulseError):
    """A configured dispatcher failed to deliver a payload."""


@dataclass(frozen=True, slots=True)
class AlertRule:
    """Match anomaly kind, source glob, and optional numeric lower bounds."""

    name: str
    kind: str
    source: str = "*"
    minimum_observed: float | None = None
    minimum_score: float | None = None
    cooldown: timedelta = timedelta(minutes=5)
    deduplication: timedelta = timedelta(days=1)

    def __post_init__(self) -> None:
        """Validate rule identifiers and thresholds."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", self.name):
            raise ValueError("rule name must contain 1–80 identifier characters")
        if self.kind not in KINDS:
            raise ValueError(f"unknown anomaly kind {self.kind!r}")
        if not isinstance(self.source, str) or not self.source:
            raise ValueError("rule source glob must be nonempty text")
        for value in (self.minimum_observed, self.minimum_score):
            if value is not None:
                finite_number(value)
        if self.cooldown < timedelta(0) or self.deduplication < timedelta(0):
            raise ValueError("alert time limits cannot be negative")

    def matches(self, anomaly: Anomaly) -> bool:
        """Return whether an anomaly meets all configured criteria."""
        return (
            anomaly.kind == self.kind
            and fnmatchcase(anomaly.source, self.source)
            and (self.minimum_observed is None or anomaly.observed >= self.minimum_observed)
            and (self.minimum_score is None or
                 (anomaly.score is not None and anomaly.score >= self.minimum_score))
        )


@dataclass(frozen=True, slots=True)
class Alert:
    """A stable alert identity plus the triggering signal."""

    rule: str
    anomaly: Anomaly

    @property
    def fingerprint(self) -> str:
        """Identify the rule and source occurrence independent of delivery time."""
        data = [self.rule, self.anomaly.kind, self.anomaly.source, iso(self.anomaly.timestamp)]
        return hashlib.sha256(json_text(data).encode("utf-8")).hexdigest()

    def payload(self) -> dict[str, JSON]:
        """Build a JSON-ready payload for dispatch."""
        return {"rule": self.rule, "fingerprint": self.fingerprint, **self.anomaly.as_dict()}


class Dispatcher(Protocol):
    """A destination capable of sending one alert or raising DispatchError."""

    def send(self, alert: Alert) -> None:
        """Deliver the alert to the configured destination."""
        ...


@dataclass(frozen=True, slots=True)
class FileDispatcher:
    """Append alerts as UTF-8 JSON Lines using a single append write."""

    path: Path

    def send(self, alert: Alert) -> None:
        """Append one JSON object with restrictive permissions on new files."""
        data = (json_text(alert.payload()) + "\n").encode("utf-8")
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                if os.write(fd, data) != len(data):
                    raise OSError("short alert file write")
            finally:
                os.close(fd)
        except OSError as exc:
            raise DispatchError("could not append alert file") from exc


class _NoRedirect(HTTPRedirectHandler):
    """Require delivery to the exact configured URL."""

    def redirect_request(self, req: Request, fp: object, code: int,
                         msg: str, headers: object, newurl: str) -> None:
        """Decline redirects from the configured endpoint."""
        return None


@dataclass(frozen=True, slots=True)
class WebhookDispatcher:
    """Send a JSON POST with a stable idempotency key to a configured URL."""

    url: str
    timeout: float = 5.0

    def __post_init__(self) -> None:
        """Validate the HTTP endpoint and bounded timeout."""
        parts = urlsplit(self.url)
        if (parts.scheme not in {"http", "https"} or not parts.hostname
                or parts.username is not None or parts.fragment or
                (parts.port is not None and parts.port == 0) or
                any(character.isspace() for character in self.url)):
            raise ValueError("webhook requires an HTTP(S) URL without credentials or fragment")
        if not 0 < finite_number(self.timeout) <= 60:
            raise ValueError("webhook timeout must be in (0, 60] seconds")

    def send(self, alert: Alert) -> None:
        """POST to the configured endpoint and require a successful response."""
        request = Request(
            self.url,
            data=json_text(alert.payload()).encode("utf-8"),
            headers={"Content-Type": "application/json", "Idempotency-Key": alert.fingerprint},
            method="POST",
        )
        try:
            with build_opener(_NoRedirect()).open(request, timeout=self.timeout) as response:
                if not 200 <= response.status < 300:
                    raise DispatchError("webhook returned an unsuccessful status")
        except (URLError, OSError, ValueError) as exc:
            raise DispatchError("webhook delivery failed") from exc


@dataclass(frozen=True, slots=True)
class Delivery:
    """Outcome of evaluating the configured delivery policy for one alert."""

    alert: Alert
    status: DeliveryStatus


class AlertEngine:
    """Evaluate rules with SQLite-backed deduplication and per-source cooldown.

    An in-flight lease prevents concurrent workers from starting the same rule
    for the same source. After a crash the lease expires. Webhook receivers
    can use the stable idempotency key to handle retries after a crash.
    """

    def __init__(
        self, store: Store, rules: Iterable[AlertRule], dispatcher: Dispatcher,
        *, clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        lease: timedelta = timedelta(minutes=2),
    ) -> None:
        """Record policy and verify independently tracked rule names."""
        self.store = store
        self.rules = tuple(rules)
        self.dispatcher = dispatcher
        self.clock = clock
        self.lease = lease
        if len({rule.name for rule in self.rules}) != len(self.rules):
            raise ValueError("alert rule names must be unique")
        if lease <= timedelta(0):
            raise ValueError("alert lease must be positive")

    def _reserve(self, rule: AlertRule, alert: Alert, now: datetime) -> DeliveryStatus | None:
        """Atomically evaluate suppression and acquire a new delivery lease."""
        key = (rule.name, alert.anomaly.source)
        stamp = micros(now)
        with self.store.transaction() as db:
            last = db.execute(
                "SELECT updated FROM deliveries WHERE rule=? AND subject=? AND pending=0",
                key,
            ).fetchone()
            duplicate = db.execute(
                "SELECT delivered FROM fingerprints WHERE rule=? AND subject=? AND fingerprint=?",
                (*key, alert.fingerprint),
            ).fetchone()
            if duplicate and duplicate[0] > micros(now - rule.deduplication):
                return "duplicate"
            if last and last[0] > micros(now - rule.cooldown):
                return "cooldown"
            pending = db.execute(
                "SELECT updated FROM deliveries WHERE rule=? AND subject=? AND pending=1", key,
            ).fetchone()
            if pending and pending[0] > micros(now - self.lease):
                return "pending"
            db.execute(
                """INSERT INTO deliveries(rule, subject, fingerprint, pending, updated)
                   VALUES(?, ?, ?, 1, ?)
                   ON CONFLICT(rule, subject) DO UPDATE
                   SET fingerprint=excluded.fingerprint, pending=1, updated=excluded.updated""",
                (*key, alert.fingerprint, stamp),
            )
        return None

    def _settle(self, alert: Alert, reserved: datetime, delivered: datetime | None) -> bool:
        """Complete or release only the lease acquired by this worker."""
        key = (alert.rule, alert.anomaly.source, alert.fingerprint, micros(reserved))
        predicate = "rule=? AND subject=? AND fingerprint=? AND updated=? AND pending=1"
        with self.store.transaction() as db:
            if delivered is None:
                return bool(db.execute(f"DELETE FROM deliveries WHERE {predicate}", key).rowcount)
            stamp = micros(delivered)
            updated = db.execute(
                f"UPDATE deliveries SET pending=0, updated=? WHERE {predicate}", (stamp, *key),
            ).rowcount
            if updated:
                db.execute(
                    """INSERT INTO fingerprints(rule, subject, fingerprint, delivered)
                       VALUES(?, ?, ?, ?)
                       ON CONFLICT(rule, subject, fingerprint) DO UPDATE
                       SET delivered=excluded.delivered""",
                    (*key[:3], stamp),
                )
            return bool(updated)

    def evaluate(self, anomalies: Iterable[Anomaly]) -> tuple[Delivery, ...]:
        """Evaluate signals in order and return per-rule delivery outcomes."""
        results = []
        for anomaly in anomalies:
            for rule in self.rules:
                if not rule.matches(anomaly):
                    continue
                alert = Alert(rule.name, anomaly)
                now = utc(self.clock())
                status = self._reserve(rule, alert, now)
                if status is None:
                    try:
                        self.dispatcher.send(alert)
                    except DispatchError:
                        self._settle(alert, now, None)
                        status = "failed"
                    else:
                        settled = self._settle(alert, now, utc(self.clock()))
                        status = "sent" if settled else "pending"
                results.append(Delivery(alert, status))
        return tuple(results)

    def prune_history(self, before: datetime) -> int:
        """Remove fingerprints older than an explicit retention cutoff."""
        with self.store.transaction() as db:
            return db.execute(
                "DELETE FROM fingerprints WHERE delivered < ?", (micros(before),),
            ).rowcount
