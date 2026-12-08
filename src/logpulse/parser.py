"""Parse common access logs, JSON Lines, syslog, and named regex captures."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Protocol

from .models import LogEvent, ParseError
from .utils import parse_time, strict_json

ACCESS_HEAD = (
    r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>[0-9]{3}) (?P<size>[0-9]+|-)'
)
QUOTED = r'"(?:[^"\\]|\\.)*"'
ACCESS = re.compile(
    ACCESS_HEAD
    + rf'(?: (?P<referer>{QUOTED}) (?P<agent>{QUOTED}))?'
    + r'(?: (?P<seconds>[0-9]+(?:\.[0-9]+)?))?'
)
SYSLOG_5424 = re.compile(
    r'<(?P<priority>[0-9]{1,3})>1 (?P<timestamp>\S+) (?P<host>\S+) '
    r'(?P<app>\S+) (?P<pid>\S+) (?P<msgid>\S+) (?P<body>.*)'
)
SYSLOG_3164 = re.compile(
    r'(?:(?:<(?P<priority>[0-9]{1,3})>))?'
    r'(?P<timestamp>[A-Za-z]{3} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}) '
    r'(?P<host>\S+) (?P<body>.*)'
)
SYSLOG_TAG = re.compile(r'(?P<app>[^\s:\[]+)(?:\[(?P<pid>[^\]]+)\])?:\s*(?P<message>.*)')
SYSLOG_DATA = re.compile(r'(?:\[(?:[^\]"\\]|\\.|"(?:[^"\\]|\\.)*")*\])+')
SYSLOG_LEVELS = ("EMERGENCY", "ALERT", "CRITICAL", "ERROR",
                 "WARNING", "NOTICE", "INFO", "DEBUG")
MONTHS = {month: index for index, month in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
ACCESS_DATE = re.compile(
    r"([0-9]{2})/([A-Za-z]{3})/([0-9]{4}):([0-9]{2}:[0-9]{2}:[0-9]{2}) ([+-][0-9]{4})"
)
CORE = frozenset({"id", "timestamp", "time", "message", "msg", "level", "severity",
                  "source", "status", "duration_ms", "attributes"})


class Parser(Protocol):
    """Callable that normalizes one physical line or raises ParseError."""

    def __call__(self, line: str, source: str = "") -> LogEvent:
        """Parse a line associated with an optional input source."""
        ...


def _http_time(text: str) -> datetime:
    """Read an English access-log date regardless of the process locale."""
    found = ACCESS_DATE.fullmatch(text)
    if found is None:
        raise ValueError("invalid access log timestamp")
    day, month, year, clock, offset = found.groups()
    if int(offset[1:3]) >= 24 or int(offset[3:]) >= 60:
        raise ValueError("invalid access log UTC offset")
    date = f"{year}-{MONTHS[month.title()]:02d}-{day}T{clock}{offset[:3]}:{offset[3:]}"
    return parse_time(date)


def _unquote(value: str) -> str:
    """Undo access-log quote and backslash escaping."""
    return re.sub(r'\\(["\\])', r'\1', value)


def _access(line: str, source: str, *, nginx: bool) -> LogEvent:
    """Convert an access log match into normalized fields."""
    match = ACCESS.fullmatch(line.rstrip("\r\n"))
    if match is None or (match["seconds"] is not None and not nginx):
        raise ParseError("invalid access log line")
    try:
        code = int(match["status"])
        request = _unquote(match["request"])
        columns = request.split()
        attributes = {
            "client_ip": match["ip"],
            "remote_user": None if match["user"] == "-" else match["user"],
            "bytes": None if match["size"] == "-" else int(match["size"]),
        }
        if len(columns) == 3:
            attributes.update(method=columns[0], path=columns[1], protocol=columns[2])
        for name in ("referer", "agent"):
            value = match[name]
            if value is not None:
                attributes[name] = _unquote(value[1:-1])
        seconds = match["seconds"]
        return LogEvent(
            timestamp=_http_time(match["timestamp"]),
            message=request,
            level="ERROR" if code >= 500 else "WARNING" if code >= 400 else "INFO",
            source=source,
            status=code,
            duration_ms=None if seconds is None else float(seconds) * 1000,
            attributes=attributes,
        )
    except (ValueError, KeyError, OverflowError) as exc:
        raise ParseError("invalid access log field") from exc


def parse_apache(line: str, source: str = "") -> LogEvent:
    """Parse Apache common or combined access format."""
    return _access(line, source, nginx=False)


def parse_nginx(line: str, source: str = "") -> LogEvent:
    """Parse Nginx combined access format with optional trailing request_time."""
    return _access(line, source, nginx=True)


def _from_mapping(data: dict[str, Any], source: str) -> LogEvent:
    """Normalize canonical keys, aliases, and additional metadata."""
    timestamp = data.get("timestamp", data.get("time"))
    message = data.get("message", data.get("msg"))
    attributes = data.get("attributes", {})
    if not isinstance(attributes, dict):
        raise ValueError("attributes must be a JSON object")
    extras = {key: value for key, value in data.items() if key not in CORE}
    return LogEvent(
        timestamp=parse_time(timestamp),
        message=message,
        level=data.get("level", data.get("severity", "INFO")),
        source=data.get("source", source),
        status=data.get("status"),
        duration_ms=data.get("duration_ms"),
        attributes={**extras, **attributes},
    )


def parse_jsonl(line: str, source: str = "") -> LogEvent:
    """Parse one JSON object with timestamp and message fields."""
    try:
        data = strict_json(line)
        if not isinstance(data, dict):
            raise ValueError("expected a JSON object")
        return _from_mapping(data, source)
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise ParseError("invalid JSON log fields") from exc


def _syslog_level(priority: str | None) -> tuple[str, int | None]:
    """Decode a PRI code into severity and facility."""
    if priority is None:
        return "INFO", None
    number = int(priority)
    if number > 191:
        raise ValueError("syslog priority exceeds 191")
    return SYSLOG_LEVELS[number % 8], number // 8


def _structured_body(body: str) -> tuple[str | None, str]:
    """Separate RFC 5424 structured data from the optional message."""
    if body == "-" or body.startswith("- "):
        return None, body[2:].removeprefix("\ufeff")
    match = SYSLOG_DATA.match(body)
    if match is None:
        raise ValueError("invalid structured data")
    rest = body[match.end():]
    if rest and not rest.startswith(" "):
        raise ValueError("missing separator after structured data")
    return match[0], rest[1:].removeprefix("\ufeff")


def parse_syslog(
    line: str,
    source: str = "",
    *,
    reference: datetime | None = None,
) -> LogEvent:
    """Parse RFC 5424 or traditional syslog, inferring the nearest year.

    Traditional timestamps are interpreted as UTC. A supplied reference
    makes year inference deterministic for historical imports.
    """
    line = line.rstrip("\r\n")
    try:
        modern = SYSLOG_5424.fullmatch(line)
        if modern:
            level, facility = _syslog_level(modern["priority"])
            structured, message = _structured_body(modern["body"])
            attributes = {
                key: None if modern[key] == "-" else modern[key]
                for key in ("host", "app", "pid", "msgid")
            }
            attributes.update(facility=facility, structured_data=structured)
            return LogEvent(
                parse_time(modern["timestamp"]), message, level,
                source or attributes["host"] or "", attributes=attributes,
            )
        legacy = SYSLOG_3164.fullmatch(line)
        if legacy is None:
            raise ValueError("unrecognized syslog syntax")
        level, facility = _syslog_level(legacy["priority"])
        now = parse_time(reference or datetime.now(UTC))
        month, day, clock = legacy["timestamp"].split()
        candidates = []
        for year in (now.year - 1, now.year, now.year + 1):
            try:
                date = f"{year:04d}-{MONTHS[month.title()]:02d}-{int(day):02d}T{clock}"
                candidates.append(parse_time(date))
            except ValueError:
                continue
        timestamp = min(candidates, key=lambda item: abs(item - now))
        attributes = {"host": legacy["host"], "facility": facility}
        tag = SYSLOG_TAG.fullmatch(legacy["body"])
        message = legacy["body"]
        if tag:
            attributes.update(app=tag["app"], pid=tag["pid"])
            message = tag["message"]
        return LogEvent(timestamp, message, level, source or legacy["host"], attributes=attributes)
    except (ValueError, KeyError, OverflowError) as exc:
        raise ParseError("invalid syslog fields") from exc


class RegexParser:
    """Parse a trusted full-line regex with timestamp and message captures."""

    def __init__(self, pattern: str, timestamp_format: str | None = None) -> None:
        """Compile once and validate the required named capture groups."""
        try:
            self.pattern = re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"invalid custom regex: {exc}") from exc
        if not {"timestamp", "message"}.issubset(self.pattern.groupindex):
            raise ValueError("custom regex requires timestamp and message groups")
        self.timestamp_format = timestamp_format

    def __call__(self, line: str, source: str = "") -> LogEvent:
        """Coerce recognized captures and preserve extra named captures."""
        match = self.pattern.fullmatch(line.rstrip("\r\n"))
        if match is None:
            raise ParseError("line does not match custom regex")
        fields: dict[str, Any] = {
            key: value for key, value in match.groupdict().items() if value is not None
        }
        try:
            if self.timestamp_format:
                fields["timestamp"] = datetime.strptime(
                    fields["timestamp"], self.timestamp_format,
                )
            if "status" in fields:
                fields["status"] = int(fields["status"])
            if "duration_ms" in fields:
                fields["duration_ms"] = float(fields["duration_ms"])
            return _from_mapping(fields, source)
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            raise ParseError("invalid custom regex field") from exc


PARSERS: dict[str, Parser] = {
    "apache": parse_apache,
    "nginx": parse_nginx,
    "jsonl": parse_jsonl,
    "syslog": parse_syslog,
}


def parse_auto(line: str, source: str = "") -> LogEvent:
    """Detect built-in formats, trying the more permissive Nginx format once."""
    if line.lstrip().startswith(("{", "[")):
        return parse_jsonl(line, source)
    for parser in (parse_nginx, parse_syslog):
        try:
            return parser(line, source)
        except ParseError:
            continue
    raise ParseError("unrecognized log format")


def get_parser(name: str, pattern: str | None = None,
               timestamp_format: str | None = None) -> Parser:
    """Construct the selected parser or report a configuration error."""
    if name == "regex":
        if pattern is None:
            raise ValueError("regex parser requires a pattern")
        return RegexParser(pattern, timestamp_format)
    if name == "auto":
        return parse_auto
    try:
        return PARSERS[name]
    except KeyError as exc:
        raise ValueError(f"unknown parser {name!r}") from exc
