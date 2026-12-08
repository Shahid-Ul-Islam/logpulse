"""SQLite event storage with indexed scans and transactional retention."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable, Iterator

from .models import LogEvent, LogPulseError, normalize_level
from .utils import from_micros, json_text, micros, positive_int, strict_json, utc

SCHEMA_VERSION = 1
SCHEMA = (
    """CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        source TEXT NOT NULL,
        level TEXT NOT NULL,
        message TEXT NOT NULL,
        status INTEGER,
        duration_ms REAL,
        attributes TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS events_ts ON events(ts, id)",
    "CREATE INDEX IF NOT EXISTS events_source_ts ON events(source, ts, id)",
    "CREATE INDEX IF NOT EXISTS events_level_ts ON events(level, ts, id)",
    "CREATE INDEX IF NOT EXISTS events_status_ts ON events(status, ts, id)",
    """CREATE TABLE IF NOT EXISTS deliveries (
        rule TEXT NOT NULL,
        subject TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        pending INTEGER NOT NULL,
        updated INTEGER NOT NULL,
        PRIMARY KEY (rule, subject)
    )""",
    """CREATE TABLE IF NOT EXISTS fingerprints (
        rule TEXT NOT NULL,
        subject TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        delivered INTEGER NOT NULL,
        PRIMARY KEY (rule, subject, fingerprint)
    )""",
    "CREATE INDEX IF NOT EXISTS fingerprints_delivered ON fingerprints(delivered)",
)
INSERT = """
    INSERT INTO events(ts, source, level, message, status, duration_ms, attributes)
    VALUES (?, ?, ?, ?, ?, ?, ?)
"""


@dataclass(frozen=True, slots=True)
class RotationResult:
    """Counts removed by age and row caps, and the final population."""

    expired: int
    overflow: int
    remaining: int

    @property
    def deleted(self) -> int:
        """Return the total number of deleted events."""
        return self.expired + self.overflow


class Store:
    """Own a SQLite connection for one thread and initialize its schema.

    Separate Store instances can share the same file. Explicit write
    transactions acquire the write lock before reading mutable state.
    """

    def __init__(self, path: str | Path, *, timeout: float = 5.0, read_only: bool = False) -> None:
        """Connect and initialize the database, closing on setup failure."""
        target = Path(path).absolute().as_uri() + "?mode=ro" if read_only else path
        self.connection = sqlite3.connect(
            target, timeout=timeout, isolation_level=None, uri=read_only,
        )
        self.connection.row_factory = sqlite3.Row
        try:
            version = self.connection.execute("PRAGMA user_version").fetchone()[0]
            if version != SCHEMA_VERSION and (read_only or version != 0):
                raise LogPulseError(f"unsupported database schema {version}")
            if not read_only:
                self.connection.execute("PRAGMA journal_mode=WAL").fetchone()
                with self.transaction() as db:
                    for statement in SCHEMA:
                        db.execute(statement)
                    db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            from .query import register_query_functions

            register_query_functions(self.connection)
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> Store:
        """Return the open store for a context block."""
        return self

    def __exit__(self, *_: object) -> None:
        """Close the connection on all exits."""
        self.close()

    def close(self) -> None:
        """Release the SQLite connection."""
        self.connection.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Commit an immediate transaction or roll back all writes on failure."""
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            yield self.connection
            self.connection.commit()
        except BaseException:
            self.connection.rollback()
            raise

    @staticmethod
    def _encode(event: LogEvent) -> tuple[object, ...]:
        """Convert one public record to SQLite bind parameters."""
        return (
            micros(event.timestamp), event.source, event.level, event.message,
            event.status, event.duration_ms, json_text(dict(event.attributes)),
        )

    @staticmethod
    def _decode(row: sqlite3.Row) -> LogEvent:
        """Convert one database row to a validated public record."""
        return LogEvent(
            timestamp=from_micros(row["ts"]), message=row["message"],
            source=row["source"], level=row["level"], status=row["status"],
            duration_ms=row["duration_ms"], attributes=strict_json(row["attributes"]),
            id=row["id"],
        )

    def append(self, event: LogEvent) -> int:
        """Insert one event and return its generated row ID."""
        with self.transaction() as db:
            cursor = db.execute(INSERT, self._encode(event))
            assert cursor.lastrowid is not None
            return cursor.lastrowid

    def append_many(self, events: Iterable[LogEvent]) -> int:
        """Insert all events atomically and return their count."""
        with self.transaction() as db:
            cursor = db.executemany(INSERT, map(self._encode, events))
            return cursor.rowcount

    def get(self, event_id: int) -> LogEvent | None:
        """Look up a stored event by ID."""
        row = self.connection.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        return None if row is None else self._decode(row)

    def count(self) -> int:
        """Return the number of retained events."""
        return self.connection.execute("SELECT count(*) FROM events").fetchone()[0]

    def scan(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        source: str | None = None,
        level: str | None = None,
        status: int | None = None,
        limit: int | None = None,
        reverse: bool = False,
    ) -> Iterator[LogEvent]:
        """Stream events in timestamp/ID order over a half-open time interval."""
        predicates = []
        parameters: list[object] = []
        filters = (
            ("ts >= ?", None if since is None else micros(since)),
            ("ts < ?", None if until is None else micros(until)),
            ("source = ?", source),
            ("level = ?", None if level is None else normalize_level(level)),
            ("status = ?", status),
        )
        for condition, value in filters:
            if value is not None:
                predicates.append(condition)
                parameters.append(value)
        statement = "SELECT * FROM events"
        if predicates:
            statement += " WHERE " + " AND ".join(predicates)
        direction = "DESC" if reverse else "ASC"
        statement += f" ORDER BY ts {direction}, id {direction}"
        if limit is not None:
            statement += " LIMIT ?"
            parameters.append(positive_int(limit, "limit", minimum=0))
        cursor = self.connection.execute(statement, parameters)
        try:
            for row in cursor:
                yield self._decode(row)
        finally:
            cursor.close()

    def rotate(
        self,
        *,
        now: datetime,
        max_age: timedelta | None = None,
        max_rows: int | None = None,
        vacuum: bool = False,
    ) -> RotationResult:
        """Delete expired rows and then keep the newest max_rows atomically.

        At the cutoff timestamp events are retained. Equal timestamps are
        ordered by insertion ID. VACUUM, if requested, runs after commit.
        """
        if max_age is not None and max_age <= timedelta(0):
            raise ValueError("max_age must be positive")
        if max_rows is not None:
            positive_int(max_rows, "max_rows", minimum=0)
        expired = 0
        overflow = 0
        with self.transaction() as db:
            if max_age is not None:
                cutoff = micros(utc(now) - max_age)
                expired = db.execute("DELETE FROM events WHERE ts < ?", (cutoff,)).rowcount
            count = self.count()
            if max_rows is not None and count > max_rows:
                overflow = db.execute(
                    """DELETE FROM events WHERE id IN (
                        SELECT id FROM events ORDER BY ts, id LIMIT ?
                    )""",
                    (count - max_rows,),
                ).rowcount
        if vacuum:
            self.connection.execute("VACUUM")
        return RotationResult(expired, overflow, count - overflow)
