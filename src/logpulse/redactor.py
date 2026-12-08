"""Configurable recursive scrubbing before events reach persistent storage."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Callable

from .models import JSON, LogEvent

EMAIL = r"(?<![\w.+-])[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
BEARER = r"\bBearer[ \t]+[A-Za-z0-9._~+/-]+=*"
ASSIGNMENT = (
    r"""\b(?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|"""
    r"""token|secret|authorization)["']?\s*[:=]\s*(?:"(?:[^"\\]|\\.)*"|"""
    r"""'(?:[^'\\]|\\.)*'|[^\s&,;]+)"""
)
IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w]|\.[0-9])")
IPV6 = re.compile(r"(?<![\w:])[0-9a-fA-F:]*:[0-9a-fA-F:.]*:[0-9a-fA-F:.]*(?![\w:])")
SENSITIVE_KEYS = frozenset({
    "password", "passwd", "token", "access_token", "refresh_token", "api_key",
    "apikey", "secret", "authorization", "cookie", "set_cookie", "email",
    "client_ip", "remote_user", "ip", "ip_address",
})


@dataclass(frozen=True, slots=True)
class RedactionRule:
    """A trusted regular expression and literal replacement string."""

    pattern: str
    replacement: str = "[REDACTED]"
    ignore_case: bool = False
    _compiled: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Precompile the regex and fail early on invalid rules."""
        try:
            compiled = re.compile(self.pattern, re.IGNORECASE if self.ignore_case else 0)
        except re.error as exc:
            raise ValueError(f"invalid redaction regex: {exc}") from exc
        object.__setattr__(self, "_compiled", compiled)

    def apply(self, text: str) -> str:
        """Replace all matching substrings literally."""
        return self._compiled.sub(lambda _: self.replacement, text)


DEFAULT_RULES = (
    RedactionRule(BEARER, "[REDACTED]", True),
    RedactionRule(ASSIGNMENT, "[REDACTED]", True),
    RedactionRule(EMAIL, "[EMAIL]"),
)


def _mask_address(match: re.Match[str]) -> str:
    """Mask a syntactically valid IP address and leave other text intact."""
    candidate = match[0]
    address = candidate.rstrip(".")
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return candidate
    return "[IP]" + candidate[len(address):]


class Redactor:
    """Scrub message, source, metadata names and nested metadata values.

    Sensitive metadata keys replace the whole value while retaining a null
    value as null. User-defined rules run after the default text rules.
    """

    def __init__(
        self,
        rules: tuple[RedactionRule, ...] = (),
        *,
        defaults: bool = True,
        sensitive_keys: frozenset[str] = frozenset(),
        replacement: str = "[REDACTED]",
    ) -> None:
        """Build the ordered rule set and normalize sensitive key names."""
        self.rules = (*DEFAULT_RULES, *rules) if defaults else rules
        keys = SENSITIVE_KEYS | sensitive_keys if defaults else sensitive_keys
        self.keys = frozenset(self._key(key) for key in keys)
        self.replacement = replacement
        self.addresses = defaults

    @staticmethod
    def _key(value: str) -> str:
        """Normalize common key spelling differences."""
        return value.casefold().replace("-", "_")

    def text(self, value: str) -> str:
        """Scrub secrets and PII in an arbitrary string."""
        for rule in self.rules:
            value = rule.apply(value)
        if self.addresses:
            value = IPV6.sub(_mask_address, value)
            value = IPV4.sub(_mask_address, value)
        return value

    def _mapping(self, data: dict[str, JSON]) -> dict[str, JSON]:
        """Scrub keys and values while preserving colliding entries."""
        result: dict[str, JSON] = {}
        for key, value in data.items():
            safe_key = self.text(key)
            candidate = safe_key
            suffix = 2
            while candidate in result:
                candidate = f"{safe_key}#{suffix}"
                suffix += 1
            if self._key(key) in self.keys:
                result[candidate] = None if value is None else self.replacement
            else:
                result[candidate] = self.value(value)
        return result

    def value(self, value: JSON) -> JSON:
        """Apply scrubbing recursively to an arbitrary JSON value."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return self._mapping(value)
        if isinstance(value, list):
            return [self.value(item) for item in value]
        return value

    def __call__(self, event: LogEvent) -> LogEvent:
        """Return a new event containing only scrubbed text and metadata."""
        return event.with_changes(
            message=self.text(event.message),
            source=self.text(event.source),
            attributes=self._mapping(dict(event.attributes)),
        )
