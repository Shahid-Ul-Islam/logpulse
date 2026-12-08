"""Exercise interoperable timestamps and synthetic parser format boundaries."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Callable

import pytest

from logpulse.models import LogEvent, ParseError
from logpulse.parser import RegexParser, parse_apache, parse_jsonl, parse_nginx, parse_syslog

AccessParser = Callable[[str, str], LogEvent]
TEMPLATE = '192.0.2.25 - {user} [{stamp}] "{request}" {status} {size}'


@dataclass(frozen=True)
class CommonCase:
    """One access record with explicit fields and normalized expectations."""

    label: str
    user: str
    stamp: str
    request: str
    status: int
    size: str
    time: datetime
    level: str
    method: str | None


ACCESS_CASES = (
    CommonCase(
        label="continue-no-content-length",
        user="-",
        stamp="07/Jan/2026:00:00:00 +0000",
        request="GET /demo HTTP/1.0",
        status=100,
        size="-",
        time=datetime(2026, 1, 7, tzinfo=UTC),
        level="INFO",
        method="GET",
    ),
    CommonCase(
        label="success-from-western-offset",
        user="user@example.com",
        stamp="08/Feb/2026:20:00:00 -0500",
        request="POST /dummy HTTP/1.1",
        status=201,
        size="50",
        time=datetime(2026, 2, 9, 1, tzinfo=UTC),
        level="INFO",
        method="POST",
    ),
    CommonCase(
        label="eastern-offset-crosses-month",
        user="-",
        stamp="01/Mar/2026:00:30:00 +0100",
        request="PATCH /demo HTTP/2.0",
        status=204,
        size="0",
        time=datetime(2026, 2, 28, 23, 30, tzinfo=UTC),
        level="INFO",
        method="PATCH",
    ),
    CommonCase(
        label="not-modified-in-non-integral-offset",
        user="-",
        stamp="25/Apr/2026:03:00:00 +0545",
        request="HEAD /cache HTTP/1.1",
        status=304,
        size="0",
        time=datetime(2026, 4, 24, 21, 15, tzinfo=UTC),
        level="INFO",
        method="HEAD",
    ),
    CommonCase(
        label="missing-http-request",
        user="-",
        stamp="18/May/2026:04:00:00 -0330",
        request="-",
        status=400,
        size="45",
        time=datetime(2026, 5, 18, 7, 30, tzinfo=UTC),
        level="WARNING",
        method=None,
    ),
    CommonCase(
        label="request-with-extension-method",
        user="demo-user",
        stamp="21/Jun/2026:13:01:02 +0000",
        request="PROPFIND /demo HTTP/2.0",
        status=403,
        size="123",
        time=datetime(2026, 6, 21, 13, 1, 2, tzinfo=UTC),
        level="WARNING",
        method="PROPFIND",
    ),
    CommonCase(
        label="rate-limit",
        user="-",
        stamp="09/Jul/2026:13:01:02 +0000",
        request="GET /demo?source=dummy HTTP/1.1",
        status=429,
        size="1234567890",
        time=datetime(2026, 7, 9, 13, 1, 2, tzinfo=UTC),
        level="WARNING",
        method="GET",
    ),
    CommonCase(
        label="nginx-client-closed",
        user="-",
        stamp="14/Aug/2026:00:00:00 +0000",
        request="GET /dummy HTTP/2.0",
        status=499,
        size="0",
        time=datetime(2026, 8, 14, tzinfo=UTC),
        level="WARNING",
        method="GET",
    ),
    CommonCase(
        label="server-failure-threshold",
        user="-",
        stamp="24/Sep/2026:06:00:01 +0000",
        request="PUT /demo HTTP/2.0",
        status=500,
        size="12",
        time=datetime(2026, 9, 24, 6, 0, 1, tzinfo=UTC),
        level="ERROR",
        method="PUT",
    ),
    CommonCase(
        label="gateway-timeout",
        user="-",
        stamp="02/Oct/2026:12:00:00 -0800",
        request="DELETE /demo HTTP/1.1",
        status=504,
        size="7",
        time=datetime(2026, 10, 2, 20, tzinfo=UTC),
        level="ERROR",
        method="DELETE",
    ),
    CommonCase(
        label="highest-extended-status",
        user="-",
        stamp="06/Nov/2026:00:00:00 +0000",
        request="GET /edge HTTP/3",
        status=599,
        size="0",
        time=datetime(2026, 11, 6, tzinfo=UTC),
        level="ERROR",
        method="GET",
    ),
    CommonCase(
        label="offset-crosses-year",
        user="dummy",
        stamp="31/Dec/2026:22:15:00 -0400",
        request="GET /demo HTTP/1.1",
        status=200,
        size="8",
        time=datetime(2027, 1, 1, 2, 15, tzinfo=UTC),
        level="INFO",
        method="GET",
    ),
)


@pytest.mark.parametrize("case", ACCESS_CASES, ids=lambda case: case.label)
@pytest.mark.parametrize("parser", [parse_apache, parse_nginx], ids=["apache", "nginx"])
def test_common_access_normalization(case: CommonCase, parser: AccessParser) -> None:
    """Check core fields, extensions, and timestamp rollover end to end."""
    line = TEMPLATE.format(
        user=case.user, stamp=case.stamp, request=case.request, status=case.status, size=case.size,
    )
    event = parser(line + "\r\n", "fixture")
    assert event.timestamp == case.time
    assert event.status == case.status
    assert event.level == case.level
    assert event.message == case.request
    assert event.source == "fixture"
    assert event.attributes["client_ip"] == "192.0.2.25"
    assert event.attributes["remote_user"] == (None if case.user == "-" else case.user)
    assert event.attributes["bytes"] == (None if case.size == "-" else int(case.size))
    assert event.attributes.get("method") == case.method
    assert event.duration_ms is None
    if case.method is not None:
        _, path, protocol = case.request.split()
        assert (event.attributes["path"], event.attributes["protocol"]) == (path, protocol)


@pytest.mark.parametrize("stamp", [
    "01/Dec/2026:00:00:00 +2400",
    "01/Dec/2026:00:00:00 +1260",
    "01/Dec/2026:00:00:00 +9999",
    "29/Feb/2026:00:00:00 +0000",
    "30/Feb/2028:00:00:00 +0000",
    "01/Dum/2026:00:00:00 +0000",
    "01/Dec/2026:24:00:00 +0000",
    "01/Dec/2026:00:60:00 +0000",
    "01/Dec/2026:00:00:60 +0000",
    "01/Dec/0000:00:00:00 +0000",
])
def test_invalid_access_timestamp_rejected(stamp: str) -> None:
    """Reject impossible clock, calendar, and offset fields."""
    line = TEMPLATE.format(user="-", stamp=stamp, request="-", status=200, size="-")
    with pytest.raises(ParseError):
        parse_apache(line)


@pytest.mark.parametrize("facility", [0, 1, 3, 4, 10, 16, 23])
@pytest.mark.parametrize(("number", "level"), [
    (0, "EMERGENCY"),
    (1, "ALERT"),
    (2, "CRITICAL"),
    (3, "ERROR"),
    (4, "WARNING"),
    (5, "NOTICE"),
    (6, "INFO"),
    (7, "DEBUG"),
])
def test_syslog_facility_and_severity(facility: int, number: int, level: str) -> None:
    """Check documented priority arithmetic for legacy and RFC 5424 syntax."""
    priority = 8 * facility + number
    reference = datetime(2026, 12, 1, tzinfo=UTC)
    modern = parse_syslog(
        f"<{priority}>1 2026-12-01T00:00:00Z demo.example.com report 42 JOB - dummy",
    )
    legacy = parse_syslog(
        f"<{priority}>Dec  1 00:00:00 demo.example.com report[42]: dummy", reference=reference,
    )
    for row in (modern, legacy):
        assert row.level == level
        assert row.attributes["facility"] == facility
        assert row.attributes["app"] == "report"
        assert row.attributes["pid"] == "42"
        assert row.timestamp == reference
        assert row.message == "dummy"


@pytest.mark.parametrize(("text", "ref", "expected"), [
    ("Jan  1 00:00:00", datetime(2026, 12, 31, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC)),
    ("Dec 31 23:00:00", datetime(2027, 1, 1, tzinfo=UTC), datetime(2026, 12, 31, 23, tzinfo=UTC)),
    ("Feb 29 05:00:00", datetime(2027, 12, 31, tzinfo=UTC), datetime(2028, 2, 29, 5, tzinfo=UTC)),
    ("Feb 29 05:00:00", datetime(2028, 2, 28, tzinfo=UTC), datetime(2028, 2, 29, 5, tzinfo=UTC)),
    ("Jul  1 03:00:00", datetime(2026, 12, 28, tzinfo=UTC), datetime(2026, 7, 1, 3, tzinfo=UTC)),
])
def test_legacy_syslog_year_inference(text: str, ref: datetime, expected: datetime) -> None:
    """Verify year inference across December and leap years."""
    row = parse_syslog(f"{text} demo.example.com raw message", reference=ref)
    assert row.timestamp == expected
    assert row.message == "raw message"


def test_regex_optional_capture_and_custom_fields() -> None:
    """A custom regex can capture text and optional numeric core fields."""
    parser = RegexParser(
        r"(?P<timestamp>\S+) (?P<source>\w+) (?P<job>\w+) "
        r"(?:(?P<status>\d+) )?(?P<message>.+)",
    )
    first = parser("2026-12-01T00:00:00Z dummy work 200 synthetic message", "fallback")
    second = parser("2026-12-01T00:00:01Z dummy other plain message", "fallback")
    assert first.status == 200
    assert first.attributes == {"job": "work"}
    assert first.source == "dummy"
    assert second.status is None
    assert second.attributes == {"job": "other"}
    assert second.message == "plain message"


@pytest.mark.parametrize("data", [
    r'{"time":0,"message":"\ud800"}',
    r'{"time":0,"message":"dummy","source":"\udfff"}',
    r'{"time":0,"message":"dummy","attributes":{"key":"\udc00"}}',
    r'{"time":0,"message":"dummy","attributes":{"\ud800":"value"}}',
])
def test_json_rejects_unpaired_surrogates_before_storage(data: str) -> None:
    """Malformed Unicode becomes a line error without failing a valid batch."""
    with pytest.raises(ParseError):
        parse_jsonl(data)


def test_json_supports_valid_surrogate_pairs() -> None:
    """A legal escaped supplementary character round-trips as UTF-8."""
    row = parse_jsonl(r'{"time":0,"message":"synthetic \ud83d\ude80"}')
    assert row.message == "synthetic 🚀"
