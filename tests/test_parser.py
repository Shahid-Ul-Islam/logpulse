"""Exercise fixture formats and parser edge cases with synthetic records."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from logpulse.models import ParseError
from logpulse.parser import (
    RegexParser, get_parser, parse_apache, parse_auto, parse_jsonl, parse_nginx, parse_syslog,
)
from logpulse.utils import EPOCH, parse_time


def test_common_access_log() -> None:
    line = '192.0.2.1 - - [01/Dec/2026:09:00:01 +0530] "GET /demo HTTP/1.1" 200 -'
    event = parse_apache(line, "access")
    assert event.timestamp == parse_time("2026-12-01T03:30:01Z")
    assert event.source == "access"
    assert event.attributes == {
        "client_ip": "192.0.2.1", "remote_user": None, "bytes": None,
        "method": "GET", "path": "/demo", "protocol": "HTTP/1.1",
    }


def test_nginx_combined_with_quote_escaping() -> None:
    line = (
        r'192.0.2.1 - - [01/Dec/2026:09:00:01 +0000] "GET /demo HTTP/1.1" '
        r'503 12 "https://example.com/" "Dummy \"Agent\"" 0.12'
    )
    event = parse_nginx(line)
    assert event.attributes["agent"] == 'Dummy "Agent"'
    assert event.attributes["referer"] == "https://example.com/"
    assert event.duration_ms == 120
    assert event.is_error
    with pytest.raises(ParseError):
        parse_apache(line)


@pytest.mark.parametrize(("name", "filename", "count"), [
    ("apache", "apache.log", 2),
    ("nginx", "nginx.log", 2),
    ("jsonl", "events.jsonl", 3),
    ("syslog", "syslog.log", 2),
])
def test_fixture_formats(fixtures_path: Path, name: str, filename: str, count: int) -> None:
    lines = (fixtures_path / filename).read_text().splitlines()
    assert len(lines) == count
    for line in lines:
        assert get_parser(name)(line, "dummy") == parse_auto(line, "dummy")


def test_json_aliases_extras_and_metadata_precedence() -> None:
    event = parse_jsonl(
        '{"time":0,"msg":"dummy","severity":"warn","id":99,"label":"outer",'
        '"other":true,"attributes":{"label":"inner"}}', "input",
    )
    assert event.timestamp == EPOCH
    assert event.level == "WARNING"
    assert event.id is None
    assert event.source == "input"
    assert event.attributes == {"label": "inner", "other": True}


@pytest.mark.parametrize("line", [
    "null", "[]", '""', "{invalid}", '{"message":"demo"}', '{"time":0}',
    '{"time":0,"message":42}', '{"time":true,"message":"dummy"}',
    '{"time":0,"message":"dummy","status":"503"}',
    '{"time":0,"message":"dummy","duration_ms":1e999}',
    '{"time":0,"message":"dummy","attributes":[]}',
    '{"time":0,"message":"dummy","source":2}',
    '{"time":0,"message":"dummy","level":null}',
    '{"time":0,"message":"dummy","time":1}',
])
def test_json_parser_rejects_malformed_records(line: str) -> None:
    with pytest.raises(ParseError):
        parse_jsonl(line)


def test_structured_syslog() -> None:
    line = '<35>1 2026-12-01T09:00:08Z demo.example.com app 7 DUMMY [x a="1"][y] \ufefffailure'
    event = parse_syslog(line)
    assert event.level == "ERROR"
    assert event.source == "demo.example.com"
    assert event.message == "failure"
    assert event.attributes == {
        "host": "demo.example.com", "app": "app", "pid": "7", "msgid": "DUMMY",
        "facility": 4, "structured_data": '[x a="1"][y]',
    }


def test_modern_nil_fields() -> None:
    event = parse_syslog("<191>1 1970-01-01T00:00:00Z - - - - -", "dummy")
    assert event.timestamp == EPOCH
    assert event.source == "dummy"
    assert event.level == "DEBUG"
    assert event.message == ""
    assert event.attributes["facility"] == 23
    assert event.attributes["pid"] is None


def test_legacy_infers_previous_year_and_extracts_tag() -> None:
    reference = datetime(2027, 1, 1, tzinfo=UTC)
    event = parse_syslog("<13>Dec 31 23:59:59 demo app[9]: ready", reference=reference)
    assert event.timestamp == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
    assert event.level == "NOTICE"
    assert event.attributes["pid"] == "9"
    assert event.message == "ready"


@pytest.mark.parametrize("line", [
    "<192>1 2026-12-01T00:00:00Z demo app - - -",
    "<13>1 - demo app - - -",
    "<13>1 2026-12-01T00:00:00Z demo app - - [bad",
    "<13>1 2026-12-01T00:00:00Z demo app - - [x]text",
    "Feb 30 01:00:00 demo ready",
    "Bad 02 01:00:00 demo ready",
])
def test_invalid_syslog(line: str) -> None:
    with pytest.raises(ParseError):
        parse_syslog(line)


def test_custom_regex_coercion_and_metadata(fixtures_path: Path) -> None:
    parser = RegexParser(
        r"(?P<timestamp>[^|]+)\|(?P<level>[^|]+)\|(?P<message>[^|]+)\|(?P<duration_ms>[^|]+)",
        "%Y-%m-%d %H:%M:%S",
    )
    first, second = (fixtures_path / "custom.log").read_text().splitlines()
    assert parser(first).duration_ms == 12.5
    assert parser(first).level == "WARNING"
    assert parser(second, "custom").source == "custom"


@pytest.mark.parametrize("pattern", ["[", "(?P<timestamp>.*)", "(?P<message>.*)"])
def test_invalid_regex_definitions(pattern: str) -> None:
    with pytest.raises(ValueError):
        RegexParser(pattern)


@pytest.mark.parametrize("line", [
    "prefix 1970-01-01|200|dummy",
    "1970-01-01|none|dummy",
    "1970-01-01|999|dummy",
    "bad|200|dummy",
])
def test_regex_fields_are_validated(line: str) -> None:
    parser = get_parser("regex", r"(?P<timestamp>[^|]+)\|(?P<status>[^|]+)\|(?P<message>[^|]+)")
    with pytest.raises(ParseError):
        parser(line)


def test_unknown_format_errors() -> None:
    with pytest.raises(ValueError, match="unknown parser"):
        get_parser("dummy")
    with pytest.raises(ValueError, match="requires a pattern"):
        get_parser("regex")
    with pytest.raises(ParseError, match="unrecognized"):
        parse_auto("dummy line")
