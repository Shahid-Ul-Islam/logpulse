"""Load strict TOML configuration with typed, validated defaults."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, fields
from datetime import timedelta
from pathlib import Path
from typing import Any

from .alerting import AlertRule, Dispatcher, FileDispatcher, WebhookDispatcher
from .anomaly import DetectorSettings
from .models import ConfigError
from .parser import get_parser
from .redactor import RedactionRule
from .utils import duration, positive_int


@dataclass(frozen=True, slots=True)
class IngestSettings:
    """Parser selection, batching, and malformed input policy."""

    parser: str = "auto"
    pattern: str | None = None
    timestamp_format: str | None = None
    batch_size: int = 500
    max_line_chars: int = 65_536
    max_issues: int = 20
    on_error: str = "skip"

    def __post_init__(self) -> None:
        """Validate built-in and configured parser options."""
        if not isinstance(self.parser, str):
            raise ValueError("parser must be text")
        for name in ("pattern", "timestamp_format"):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise ValueError(f"{name} must be text")
        if self.parser != "regex" and (self.pattern is not None or self.timestamp_format is not None):
            raise ValueError("pattern and timestamp_format require the regex parser")
        get_parser(self.parser, self.pattern, self.timestamp_format)
        positive_int(self.batch_size, "batch_size")
        positive_int(self.max_line_chars, "max_line_chars")
        positive_int(self.max_issues, "max_issues", minimum=0)
        if self.on_error not in ("skip", "stop"):
            raise ValueError("on_error must be skip or stop")


@dataclass(frozen=True, slots=True)
class RedactionSettings:
    """Whether to apply redaction and the local rule additions."""

    enabled: bool = True
    defaults: bool = True
    keys: frozenset[str] = frozenset()
    rules: tuple[RedactionRule, ...] = ()


@dataclass(frozen=True, slots=True)
class RetentionSettings:
    """Optional time and row retention policies."""

    max_age: timedelta | None = None
    max_rows: int | None = None


@dataclass(frozen=True, slots=True)
class Settings:
    """Effective settings for the application."""

    database: Path = Path("logpulse.sqlite3")
    ingest: IngestSettings = IngestSettings()
    redaction: RedactionSettings = RedactionSettings()
    retention: RetentionSettings = RetentionSettings()
    detector: DetectorSettings = DetectorSettings()
    alerts: tuple[AlertRule, ...] = ()
    dispatcher: Dispatcher | None = None


def _table(value: Any, context: str, keys: set[str]) -> dict[str, Any]:
    """Require a mapping with explicitly supported keys."""
    if not isinstance(value, dict):
        raise ValueError(f"{context} must be a table")
    extras = set(value).difference(keys)
    if extras:
        raise ValueError(f"unknown key in {context}: {', '.join(sorted(extras))}")
    return dict(value)


def _array(value: Any, context: str) -> list[Any]:
    """Require a TOML array."""
    if not isinstance(value, list):
        raise ValueError(f"{context} must be an array")
    return value


def _text(value: Any, context: str) -> str:
    """Require nonempty text."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context} must be nonempty text")
    return value


def _boolean(value: Any, context: str) -> bool:
    """Require a TOML boolean."""
    if not isinstance(value, bool):
        raise ValueError(f"{context} must be a boolean")
    return value


def _fields(cls: type) -> set[str]:
    """List constructor fields for a settings record."""
    return {item.name for item in fields(cls) if item.init}


def _relative(value: Any, context: str, base: Path) -> Path:
    """Resolve a configured filesystem path relative to its config location."""
    path = Path(_text(value, context)).expanduser()
    return path if path.is_absolute() else base / path


def _redaction(value: Any) -> RedactionSettings:
    """Validate redaction controls and precompile custom rules."""
    data = _table(value, "redaction", {"enabled", "defaults", "keys", "rules"})
    rules = []
    for item in _array(data.get("rules", []), "redaction.rules"):
        item = _table(item, "redaction rule", _fields(RedactionRule))
        pattern = _text(item.get("pattern"), "redaction pattern")
        replacement = item.get("replacement", "[REDACTED]")
        if not isinstance(replacement, str):
            raise ValueError("redaction replacement must be text")
        ignore_case = _boolean(item.get("ignore_case", False), "redaction ignore_case")
        rules.append(RedactionRule(pattern, replacement, ignore_case))
    return RedactionSettings(
        enabled=_boolean(data.get("enabled", True), "redaction.enabled"),
        defaults=_boolean(data.get("defaults", True), "redaction.defaults"),
        keys=frozenset(_text(item, "redaction key") for item in
                       _array(data.get("keys", []), "redaction.keys")),
        rules=tuple(rules),
    )


def _time_settings(data: dict[str, Any], *names: str, allow_zero: bool = False) -> None:
    """Convert configured duration strings in a copied settings mapping."""
    for name in names:
        if name in data:
            value = data[name]
            data[name] = timedelta(0) if allow_zero and value == "0s" else duration(value)


def _retention(value: Any) -> RetentionSettings:
    """Read optional age and row retention limits."""
    data = _table(value, "retention", _fields(RetentionSettings))
    _time_settings(data, "max_age")
    if "max_rows" in data:
        positive_int(data["max_rows"], "retention.max_rows", minimum=0)
    return RetentionSettings(**data)


def _detector(value: Any) -> DetectorSettings:
    """Read thresholds and duration fields for the anomaly detectors."""
    data = _table(value, "detector", _fields(DetectorSettings))
    _time_settings(data, "rate_width", "error_window")
    return DetectorSettings(**data)


def _alert_rules(value: Any) -> tuple[AlertRule, ...]:
    """Read alert rules and require unique identifiers."""
    rules = []
    for item in _array(value, "alerts"):
        data = _table(item, "alert rule", _fields(AlertRule))
        for name in ("name", "kind"):
            data[name] = _text(data.get(name), f"alert {name}")
        _time_settings(data, "cooldown", "deduplication", allow_zero=True)
        rules.append(AlertRule(**data))
    if len({rule.name for rule in rules}) != len(rules):
        raise ValueError("alert rule names must be unique")
    return tuple(rules)


def _dispatcher(value: Any, base: Path) -> Dispatcher:
    """Construct the one configured delivery destination."""
    data = _table(value, "dispatch", {"type", "path", "url", "timeout"})
    if data.get("type") == "file":
        _table(data, "file dispatch", {"type", "path"})
        return FileDispatcher(_relative(data.get("path"), "dispatch.path", base))
    if data.get("type") == "webhook":
        _table(data, "webhook dispatch", {"type", "url", "timeout"})
        return WebhookDispatcher(_text(data.get("url"), "dispatch.url"), data.get("timeout", 5.0))
    raise ValueError("dispatch.type must be file or webhook")


def load_config(path: Path | None = None) -> Settings:
    """Load explicit TOML settings or return defaults when no path is provided."""
    if path is None:
        return Settings()
    try:
        with path.open("rb") as stream:
            raw = tomllib.load(stream)
        data = _table(raw, "configuration", _fields(Settings) - {"dispatcher"} | {"dispatch"})
        base = path.absolute().parent
        return Settings(
            database=_relative(data.get("database", "logpulse.sqlite3"), "database", base),
            ingest=IngestSettings(**_table(data.get("ingest", {}), "ingest", _fields(IngestSettings))),
            redaction=_redaction(data.get("redaction", {})),
            retention=_retention(data.get("retention", {})),
            detector=_detector(data.get("detector", {})),
            alerts=_alert_rules(data.get("alerts", [])),
            dispatcher=_dispatcher(data["dispatch"], base) if "dispatch" in data else None,
        )
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
