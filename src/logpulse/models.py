"""Shared immutable records and exceptions for LogPulse components."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping, TypeAlias

from .utils import finite_number, iso, json_text, utc

JSON: TypeAlias = str | int | float | bool | None | list["JSON"] | dict[str, "JSON"]
LEVELS = frozenset({"TRACE", "DEBUG", "INFO", "NOTICE", "WARNING", "ERROR",
                    "CRITICAL", "ALERT", "EMERGENCY", "UNKNOWN"})
LEVEL_ALIASES = {"WARN": "WARNING", "ERR": "ERROR", "FATAL": "CRITICAL",
                 "CRIT": "CRITICAL", "EMERG": "EMERGENCY"}
ERROR_LEVELS = frozenset({"ERROR", "CRITICAL", "ALERT", "EMERGENCY"})


class LogPulseError(Exception):
    """Base exception for a user-facing LogPulse operation failure."""


class ParseError(LogPulseError, ValueError):
    """Input cannot be interpreted by the selected parser."""


class QueryError(LogPulseError, ValueError):
    """A query could not be parsed or validated."""


class ConfigError(LogPulseError, ValueError):
    """A configuration file could not be loaded or validated."""


def normalize_level(value: str) -> str:
    """Normalize known severity aliases and map unknown levels to UNKNOWN."""
    if not isinstance(value, str):
        raise ValueError("level must be text")
    value = value.strip().upper()
    value = LEVEL_ALIASES.get(value, value)
    return value if value in LEVELS else "UNKNOWN"


@dataclass(frozen=True, slots=True)
class LogEvent:
    """A normalized occurrence with core fields and format-specific metadata.

    Timestamp is UTC. Status is an HTTP status when present, and duration_ms
    is a nonnegative latency in milliseconds. Attributes must be JSON values.
    The source identifies the emitting service or input file.
    """

    timestamp: datetime
    message: str
    level: str = "INFO"
    source: str = ""
    status: int | None = None
    duration_ms: float | None = None
    attributes: Mapping[str, JSON] = field(default_factory=dict)
    id: int | None = None

    def __post_init__(self) -> None:
        """Validate and normalize data at construction."""
        object.__setattr__(self, "timestamp", utc(self.timestamp))
        object.__setattr__(self, "level", normalize_level(self.level))
        if not isinstance(self.message, str) or not isinstance(self.source, str):
            raise ValueError("message and source must be text")
        if self.status is not None:
            if type(self.status) is not int or not 100 <= self.status <= 599:
                raise ValueError("HTTP status must be an integer from 100 to 599")
        if self.duration_ms is not None:
            latency = finite_number(self.duration_ms)
            if latency < 0:
                raise ValueError("duration_ms must be nonnegative")
            object.__setattr__(self, "duration_ms", latency)
        if any(not isinstance(key, str) for key in self.attributes):
            raise ValueError("attribute names must be text")
        attributes = deepcopy(dict(self.attributes))
        self.message.encode("utf-8")
        self.source.encode("utf-8")
        json_text(attributes).encode("utf-8")
        object.__setattr__(self, "attributes", MappingProxyType(attributes))

    @property
    def is_error(self) -> bool:
        """Identify server errors and explicit error-or-higher severities."""
        return self.level in ERROR_LEVELS or (self.status is not None and self.status >= 500)

    def with_changes(self, **changes: Any) -> LogEvent:
        """Return another validated event with the requested fields replaced."""
        return replace(self, **changes)

    def as_dict(self) -> dict[str, JSON]:
        """Return a detached JSON-ready representation."""
        return {
            "id": self.id,
            "timestamp": iso(self.timestamp),
            "message": self.message,
            "level": self.level,
            "source": self.source,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "attributes": deepcopy(dict(self.attributes)),
        }


@dataclass(frozen=True, slots=True)
class Anomaly:
    """A detector signal scoped to a source and timestamp."""

    kind: str
    source: str
    timestamp: datetime
    observed: float
    baseline: float
    score: float | None = None

    def as_dict(self) -> dict[str, JSON]:
        """Return a JSON-ready anomaly."""
        return {
            "kind": self.kind,
            "source": self.source,
            "timestamp": iso(self.timestamp),
            "observed": self.observed,
            "baseline": self.baseline,
            "score": self.score,
        }
