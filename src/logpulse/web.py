"""Serve the offline dashboard and read-only JSON APIs on loopback."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from heapq import nlargest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import islice
from pathlib import Path
from sys import prefix
from time import monotonic
from typing import Any, TextIO
from urllib.parse import parse_qs, urlsplit

from . import ui_templates
from .alerting import Alert, AlertRule
from .anomaly import detect
from .config import Settings
from .models import ERROR_LEVELS, LogEvent, LogPulseError
from .parser import RegexParser, parse_auto, parse_syslog
from .pipeline import Pipeline
from .query import stream_query
from .redactor import Redactor
from .storage import INSERT, Store
from .utils import duration, duration_micros, from_micros, iso, json_text, micros, parse_time, strict_json

MAX_BODY = 65_536
MAX_ROWS = 250
DEMO_KEY = "dashboard-demo-v1"
DEMO_RULES = (AlertRule("demo-errors", "error_burst", "demo-*"),)
ASSETS = {
    "/": ("text/html", ui_templates.PAGE),
    "/dashboard.css": ("text/css", ui_templates.STYLES),
    "/dashboard.js": ("text/javascript", ui_templates.SCRIPT),
}
GET_API = {"/api/stats", "/api/logs", "/api/anomalies", "/api/alerts"}
POST_API = {"/api/query", "/api/redact-preview"}


class RequestError(ValueError):
    """An HTTP error whose message can be shown to the dashboard user."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def _redactor(settings: Settings) -> Redactor:
    """Build the text redactor from the configured default and custom rules."""
    config = settings.redaction
    return Redactor(config.rules, defaults=config.defaults, sensitive_keys=config.keys)


def demo_fixture_dir() -> Path:
    """Locate sample fixtures in a checkout or a standard installation."""
    checkout = Path(__file__).resolve().parents[2] / "fixtures"
    installed = Path(prefix) / "share" / "logpulse" / "fixtures"
    for directory in (checkout, installed):
        if (directory / "dashboard.jsonl").is_file():
            return directory
    raise LogPulseError("LogPulse demo fixtures were not found")


def seed_demo(store: Store, settings: Settings, directory: Path | None = None) -> int:
    """Load the checked-in fixtures once per database in a single transaction."""
    directory = directory if directory is not None else demo_fixture_dir()
    scrubber = _redactor(settings)
    reference = parse_time("2026-12-01T09:00:00Z")

    def sample_parser(line: str, source: str = "") -> LogEvent:
        """Use a fixed reference year for the traditional syslog fixture."""
        if source == "syslog.log":
            return parse_syslog(line, source, reference=reference)
        return parse_auto(line, source)

    custom = RegexParser(
        r"(?P<timestamp>[^|]+)\|(?P<level>[^|]+)\|(?P<message>[^|]+)\|(?P<duration_ms>[^|]+)",
        "%Y-%m-%d %H:%M:%S",
    )
    with Store(":memory:") as staged:
        for name in ("apache.log", "nginx.log", "events.jsonl", "syslog.log", "custom.log",
                     "dashboard.jsonl"):
            Pipeline(
                staged, custom if name == "custom.log" else sample_parser, (scrubber,),
                on_error="stop",
            ).ingest_path(directory / name)
        with store.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS demo_imports (name TEXT PRIMARY KEY)")
            marker = db.execute("INSERT OR IGNORE INTO demo_imports VALUES (?)", (DEMO_KEY,))
            if marker.rowcount == 0:
                return 0
            return db.executemany(INSERT, map(Store._encode, staged.scan())).rowcount


def _one(params: dict[str, list[str]], name: str, default: str = "") -> str:
    """Read an optional singleton URL parameter."""
    values = params.get(name)
    if values is None:
        return default
    if len(values) != 1:
        raise RequestError(f"{name} may appear only once")
    return values[0]


def _integer(params: dict[str, list[str]], name: str, default: int,
             minimum: int, maximum: int) -> int:
    """Read an integer parameter constrained to an inclusive range."""
    raw = _one(params, name, str(default))
    try:
        value = int(raw)
    except ValueError as exc:
        raise RequestError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise RequestError(f"{name} must be between {minimum} and {maximum}")
    return value


def _range(params: dict[str, list[str]]) -> tuple[datetime | None, datetime | None]:
    """Decode optional inclusive/exclusive ISO time bounds."""
    since = _one(params, "since")
    until = _one(params, "until")
    lower = parse_time(since) if since else None
    upper = parse_time(until) if until else None
    if lower is not None and upper is not None and lower >= upper:
        raise RequestError("since must precede until")
    return lower, upper


def _log_filter(params: dict[str, list[str]]) -> tuple[str, list[object]]:
    """Compile explorer filters using bound values and the store's indexes."""
    clauses = []
    args: list[object] = []
    lower, upper = _range(params)
    for field, value in (("ts >= ?", lower), ("ts < ?", upper)):
        if value is not None:
            clauses.append(field)
            args.append(micros(value))
    source = _one(params, "source")
    if source:
        clauses.append("source = ?")
        args.append(source)
    status = _one(params, "status")
    if status:
        clauses.append("status = ?")
        args.append(_integer(params, "status", 200, 100, 599))
    search = _one(params, "q").strip()
    if search:
        if len(search) > 512:
            raise RequestError("search must be at most 512 characters")
        clauses.append("(instr(lower(message), lower(?)) > 0 OR instr(lower(source), lower(?)) > 0)")
        args.extend((search, search))
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), args


@dataclass(frozen=True, slots=True)
class Dashboard:
    """Dashboard operations shared by HTTP handlers and unit tests."""

    settings: Settings
    rules: tuple[AlertRule, ...]

    def stats(self, store: Store) -> dict[str, Any]:
        """Count events, errors, p95 latency, and detected anomalies in retained logs."""
        placeholders = ",".join("?" for _ in ERROR_LEVELS)
        count, errors, p95 = store.connection.execute(
            f"""SELECT COUNT(*), COUNT(CASE WHEN status >= 500 OR level IN ({placeholders})
                       THEN 1 END), lp_percentile(duration_ms, 95) FROM events""",
            tuple(ERROR_LEVELS),
        ).fetchone()
        return {
            "total_logs": count,
            "error_rate": errors / count if count else 0.0,
            "p95_latency_ms": p95,
            "active_anomalies": sum(1 for _ in detect(store.scan(), self.settings.detector)),
            "sources": [row[0] for row in store.connection.execute(
                "SELECT DISTINCT source FROM events WHERE source != '' ORDER BY source LIMIT 500"
            )],
        }

    def logs(self, store: Store, params: dict[str, list[str]]) -> dict[str, Any]:
        """Return a filtered event page and optional newest populated time buckets."""
        where, args = _log_filter(params)
        limit = _integer(params, "limit", 50, 1, MAX_ROWS)
        offset = _integer(params, "offset", 0, 0, 1_000_000_000)
        width = _one(params, "bucket")
        step = duration_micros(duration(width)) if width else None
        if step is not None and step > duration_micros(timedelta(days=366)):
            raise RequestError("bucket width must be at most 366 days")
        db = store.connection
        total = db.execute("SELECT COUNT(*) FROM events" + where, args).fetchone()[0]
        rows = db.execute(
            "SELECT * FROM events" + where + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            (*args, limit, offset),
        )
        result = {
            "total": total, "offset": offset, "limit": limit,
            "logs": [Store._decode(row).as_dict() for row in rows],
            "buckets": [],
        }
        if step is not None:
            buckets = db.execute(
                "SELECT lp_bucket(ts, ?) AS start, COUNT(*) FROM events" + where
                + " GROUP BY start ORDER BY start DESC LIMIT 30",
                (step, *args),
            )
            result["buckets"] = [
                {"timestamp": iso(from_micros(start)), "count": count}
                for start, count in reversed(list(buckets))
            ]
        return result

    def anomalies(self, store: Store, params: dict[str, list[str]]) -> dict[str, Any]:
        """Replay each source and return newest signals within the requested range."""
        since, until = _range(params)
        limit = _integer(params, "limit", 50, 1, MAX_ROWS)
        source = _one(params, "source") or None
        hits = (
            item for item in detect(store.scan(until=until, source=source), self.settings.detector)
            if (since is None or item.timestamp >= since) and (until is None or item.timestamp < until)
        )
        return {"anomalies": [item.as_dict() for item in nlargest(
            limit, hits, key=lambda item: (item.timestamp, item.source, item.kind),
        )]}

    def alerts(self, store: Store) -> dict[str, Any]:
        """List replayed rule matches and independently recorded past deliveries."""
        matched = nlargest(
            MAX_ROWS,
            (Alert(rule.name, hit) for hit in detect(store.scan(), self.settings.detector)
             for rule in self.rules if rule.matches(hit)),
            key=lambda alert: alert.anomaly.timestamp,
        ) if self.rules else []
        history = [
            {"rule": rule, "source": source, "fingerprint": mark,
             "delivered_at": iso(from_micros(sent)), "status": "delivered"}
            for rule, source, mark, sent in store.connection.execute(
                "SELECT rule, subject, fingerprint, delivered FROM fingerprints "
                "ORDER BY delivered DESC LIMIT ?", (MAX_ROWS,),
            )
        ]
        fingerprint_rows = [(alert.rule, alert.anomaly.source, alert.fingerprint) for alert in matched]
        delivered = set()
        if fingerprint_rows:
            placeholders = ", ".join("(?, ?, ?)" for _ in fingerprint_rows)
            delivered = {row[0] for row in store.connection.execute(
                "SELECT fingerprint FROM fingerprints WHERE (rule, subject, fingerprint) IN "
                f"(VALUES {placeholders})", tuple(value for row in fingerprint_rows for value in row),
            )}
        return {
            "alerts": [
                {**alert.payload(), "status": "delivered" if alert.fingerprint in delivered else "matched"}
                for alert in matched
            ],
            "deliveries": history,
        }

    def query(self, store: Store, payload: dict[str, Any]) -> dict[str, Any]:
        """Run a restricted query with a result cap and SQLite execution budget."""
        statement = payload.get("statement")
        if not isinstance(statement, str) or not statement.strip():
            raise RequestError("statement must be nonempty text")
        deadline = monotonic() + 3
        store.connection.set_progress_handler(lambda: int(monotonic() > deadline), 1000)
        try:
            with stream_query(store, statement) as (columns, rows):
                page = list(islice(rows, MAX_ROWS + 1))
        finally:
            store.connection.set_progress_handler(None, 0)
        return {"columns": columns, "rows": page[:MAX_ROWS], "truncated": len(page) > MAX_ROWS}

    def preview(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Scrub physical lines without persisting or logging the submitted text."""
        text = payload.get("text")
        if not isinstance(text, str):
            raise RequestError("text must be a string")
        text.encode("utf-8")
        scrubber = _redactor(self.settings)
        return {"redacted": "".join(scrubber.text(line) for line in text.splitlines(keepends=True))}


class DashboardServer(ThreadingHTTPServer):
    """Loopback server that holds immutable application configuration."""

    def __init__(self, port: int, application: Dashboard) -> None:
        self.application = application
        super().__init__(("127.0.0.1", port), DashboardHandler)


class DashboardHandler(BaseHTTPRequestHandler):
    """Serve local static assets and constrained JSON endpoints."""

    server: DashboardServer
    server_version = "LogPulse"
    sys_version = ""

    def setup(self) -> None:
        """Bound the time waiting for request headers and body."""
        self.request.settimeout(10)
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:
        """Keep request paths and user-supplied input out of terminal logs."""

    def _reply(self, status: int, content_type: str, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, status: int, value: Any) -> None:
        self._reply(status, "application/json", json_text(value))

    def _body(self) -> dict[str, Any]:
        if self.headers.get_content_type() != "application/json":
            raise RequestError("use application/json", 415)
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or self.headers.get("Transfer-Encoding"):
            raise RequestError("a single Content-Length is required")
        try:
            size = int(lengths[0])
        except ValueError as exc:
            raise RequestError("invalid Content-Length") from exc
        if size < 0 or size > MAX_BODY:
            raise RequestError("request body too large", 413)
        payload = strict_json(self.rfile.read(size).decode("utf-8"))
        if not isinstance(payload, dict):
            raise RequestError("request body must be a JSON object")
        return payload

    def _dispatch(self) -> None:
        host = self.headers.get_all("Host", [])
        port = self.server.server_port
        if len(host) != 1 or host[0].lower() not in {
            f"localhost:{port}", f"127.0.0.1:{port}",
            *({"localhost", "127.0.0.1"} if port == 80 else set()),
        }:
            raise RequestError("use the loopback dashboard address", 403)
        target = urlsplit(self.path)
        if target.scheme or target.netloc:
            raise RequestError("expected a local URL path")
        path = target.path
        if self.command in {"GET", "HEAD"} and path in ASSETS:
            self._reply(200, *ASSETS[path])
            return
        if path not in GET_API | POST_API:
            raise RequestError("route not found", 404)
        method = "POST" if path in POST_API else "GET"
        if self.command != method and not (self.command == "HEAD" and method == "GET"):
            raise RequestError(f"use {method} for this endpoint", 405)
        app = self.server.application
        params = parse_qs(target.query, keep_blank_values=True, max_num_fields=20)
        if path == "/api/redact-preview":
            result = app.preview(self._body())
        else:
            payload = self._body() if method == "POST" else {}
            with Store(app.settings.database, read_only=True) as store:
                store.connection.execute("BEGIN")
                if path == "/api/stats":
                    result = app.stats(store)
                elif path == "/api/logs":
                    result = app.logs(store, params)
                elif path == "/api/query":
                    result = app.query(store, payload)
                elif path == "/api/anomalies":
                    result = app.anomalies(store, params)
                else:
                    result = app.alerts(store)
        self._json(200, result)

    def _handle(self) -> None:
        try:
            self._dispatch()
        except (BrokenPipeError, ConnectionResetError):
            return
        except RequestError as exc:
            self._json(exc.status, {"error": str(exc)})
        except LogPulseError as exc:
            self._json(400, {"error": str(exc)})
        except (ValueError, OverflowError, RecursionError):
            self._json(400, {"error": "invalid request values"})
        except TimeoutError:
            self.close_connection = True
        except sqlite3.Error:
            self._json(503, {"error": "database temporarily unavailable"})

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle


def serve(settings: Settings, port: int, *, seed: bool, output: TextIO) -> int:
    """Initialize the database and serve the dashboard until interrupted."""
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    with Store(settings.database) as store:
        if seed:
            count = seed_demo(store, settings)
            if count:
                print(f"Imported {count} demo events.", file=output, flush=True)
    rules = settings.alerts or (DEMO_RULES if seed else ())
    with DashboardServer(port, Dashboard(settings, rules)) as server:
        print(f"LogPulse dashboard at http://127.0.0.1:{server.server_port}/", file=output, flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
