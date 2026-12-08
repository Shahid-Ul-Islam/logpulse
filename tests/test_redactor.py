"""Verify default and custom scrubbing for text and structured metadata."""

import pytest

from logpulse.models import LogEvent
from logpulse.redactor import RedactionRule, Redactor
from logpulse.utils import EPOCH


@pytest.mark.parametrize(("raw", "expected"), [
    ("contact user@example.com", "contact [EMAIL]"),
    ("user+dummy@example.com and other@example.org", "[EMAIL] and [EMAIL]"),
    ("visitor 192.0.2.20", "visitor [IP]"),
    ("addr 2001:db8::1", "addr [IP]"),
    ("seen 198.51.100.42.", "seen [IP]."),
    ("password=DUMMY", "[REDACTED]"),
    ('password="DUMMY VALUE"', "[REDACTED]"),
    ("api-key: DUMMY", "[REDACTED]"),
    ("refresh_token=DUMMY&path=/demo", "[REDACTED]&path=/demo"),
    ("Bearer DUMMY.JWT.FAKE", "[REDACTED]"),
    ("middleware bearer DUMMY", "middleware [REDACTED]"),
    ("not an address 999.0.0.1", "not an address 999.0.0.1"),
    ("time is 09:30:17", "time is 09:30:17"),
    ("clean /dummy-path", "clean /dummy-path"),
])
def test_default_text_rules(raw: str, expected: str) -> None:
    assert Redactor().text(raw) == expected


def test_recursive_scrubbing_and_sensitive_key_match() -> None:
    event = LogEvent(
        EPOCH, "contact user@example.com", source="demo@example.com",
        attributes={"EMAIL": "user@example.com", "remote_user": None,
                    "nested": [{"api-key": "DUMMY", "message": "IP 192.0.2.1"}, True]},
    )
    cleaned = Redactor()(event)
    assert cleaned.message == "contact [EMAIL]"
    assert cleaned.source == "[EMAIL]"
    assert cleaned.attributes == {
        "EMAIL": "[REDACTED]", "remote_user": None,
        "nested": [{"api-key": "[REDACTED]", "message": "IP [IP]"}, True],
    }
    assert event.attributes["EMAIL"] == "user@example.com"


def test_key_collisions_preserve_all_values() -> None:
    data = {"a@example.com": 1, "b@example.com": 2, "[EMAIL]#2": 3}
    result = Redactor().value(data)
    assert sorted(result.values()) == [1, 2, 3]
    assert len(result) == 3
    assert all("@example.com" not in key for key in result)


def test_custom_rules_literal_replacement_and_defaults_toggle() -> None:
    rules = (RedactionRule("DEMO-[0-9]+", r"\1 literal", ignore_case=True),)
    redactor = Redactor(rules, defaults=False, sensitive_keys=frozenset({"run_id"}),
                        replacement="[RUN]")
    cleaned = redactor.value({"run-id": 1234, "route": "demo-01", "email": "user@example.com"})
    assert cleaned == {"run-id": "[RUN]", "route": r"\1 literal", "email": "user@example.com"}


def test_invalid_regex_is_reported_at_configuration() -> None:
    with pytest.raises(ValueError, match="redaction regex"):
        RedactionRule("[")


@pytest.mark.parametrize(("raw", "expected"), [
    ("prefix 2001:db8::", "prefix [IP]"),
    ("prefix 2001::", "prefix [IP]"),
    ("prefix ::", "prefix [IP]"),
    ("prefix ::1", "prefix [IP]"),
    ("prefix [2001:db8::1]:443", "prefix [[IP]]:443"),
    ("prefix ::ffff:192.0.2.1", "prefix [IP]"),
    ("prefix 203.0.113.1:443", "prefix [IP]:443"),
])
def test_compressed_ip_and_endpoint_scrubbing(raw: str, expected: str) -> None:
    """Scrub IPv6 endpoints and IPv4-mapped addresses as complete literals."""
    assert Redactor().text(raw) == expected
