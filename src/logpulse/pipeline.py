"""Bounded batch ingestion with explicit parsing and transformation stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, Literal, TextIO

from .models import LogEvent, LogPulseError, ParseError
from .parser import Parser
from .storage import Store
from .utils import positive_int

Transform = Callable[[LogEvent], LogEvent | None]


@dataclass(frozen=True, slots=True)
class InputIssue:
    """A sanitized line-addressed input failure."""

    source: str
    line_number: int
    stage: str
    reason: str


class IngestionError(LogPulseError):
    """An ingestion policy stopped processing a bad input line."""

    def __init__(self, issue: InputIssue) -> None:
        self.issue = issue
        super().__init__(f"{issue.source}:{issue.line_number}: {issue.stage}: {issue.reason}")


@dataclass(slots=True)
class IngestionResult:
    """Counts of input lines, committed events, and retained diagnostics."""

    lines: int = 0
    stored: int = 0
    blank: int = 0
    rejected: int = 0
    filtered: int = 0
    issues: list[InputIssue] = field(default_factory=list)

    def as_dict(self) -> dict[str, int]:
        """Return the summary counters independently of diagnostic limits."""
        return {name: getattr(self, name) for name in
                ("lines", "stored", "blank", "rejected", "filtered")}


class Pipeline:
    """Parse, transform, filter, and commit records in bounded batches.

    A transform returns None to filter out the event. A ValueError from a
    transform becomes a sanitized line issue. Other exceptions propagate.
    In stop mode prior committed batches remain available.
    """

    def __init__(
        self,
        store: Store,
        parser: Parser,
        transforms: Iterable[Transform] = (),
        *,
        batch_size: int = 500,
        max_line_chars: int = 65_536,
        max_issues: int = 20,
        on_error: Literal["skip", "stop"] = "skip",
    ) -> None:
        """Validate ingestion policy and freeze the configured stage order."""
        self.store = store
        self.parser = parser
        self.transforms = tuple(transforms)
        self.batch_size = positive_int(batch_size, "batch_size")
        self.max_line_chars = positive_int(max_line_chars, "max_line_chars")
        self.max_issues = positive_int(max_issues, "max_issues", minimum=0)
        if on_error not in {"skip", "stop"}:
            raise ValueError("on_error must be skip or stop")
        self.on_error = on_error

    def _record(self, result: IngestionResult, issue: InputIssue) -> None:
        """Apply error policy and keep at most max_issues diagnostics."""
        result.rejected += 1
        if self.on_error == "stop":
            raise IngestionError(issue)
        if len(result.issues) < self.max_issues:
            result.issues.append(issue)

    def _process(
        self, line: str, source: str, number: int, result: IngestionResult,
    ) -> LogEvent | None:
        """Execute stages for one line and record its outcome."""
        if len(line.rstrip("\r\n")) > self.max_line_chars:
            self._record(result, InputIssue(source, number, "input", "line exceeds length limit"))
            return None
        if not line.strip():
            result.blank += 1
            return None
        try:
            event = self.parser(line, source)
        except ParseError:
            self._record(result, InputIssue(source, number, "parse", "malformed log line"))
            return None
        for transform in self.transforms:
            try:
                changed = transform(event)
            except ValueError:
                self._record(result, InputIssue(source, number, "transform", "event rejected"))
                return None
            if changed is None:
                result.filtered += 1
                return None
            event = changed
        return event

    def ingest(self, lines: Iterable[str], source: str = "") -> IngestionResult:
        """Ingest an iterable of complete logical lines."""
        result = IngestionResult()
        batch = []
        for number, line in enumerate(lines, 1):
            result.lines = number
            event = self._process(line, source, number, result)
            if event is not None:
                batch.append(event)
                if len(batch) == self.batch_size:
                    result.stored += self.store.append_many(batch)
                    batch.clear()
        if batch:
            result.stored += self.store.append_many(batch)
        return result

    def _bounded_lines(self, stream: TextIO) -> Iterator[str]:
        """Read bounded chunks and discard the rest of any oversized line."""
        size = self.max_line_chars + 2
        while chunk := stream.readline(size):
            if len(chunk) == size and not chunk.endswith("\n"):
                while tail := stream.readline(size):
                    if tail.endswith("\n"):
                        break
            yield chunk

    def ingest_stream(self, stream: TextIO, source: str = "") -> IngestionResult:
        """Ingest text without retaining an arbitrarily long physical line."""
        return self.ingest(self._bounded_lines(stream), source)

    def ingest_path(self, path: Path, source: str | None = None) -> IngestionResult:
        """Read a UTF-8 file, replacing invalid bytes in textual log data."""
        with path.open(encoding="utf-8-sig", errors="replace") as stream:
            return self.ingest_stream(stream, path.name if source is None else source)
