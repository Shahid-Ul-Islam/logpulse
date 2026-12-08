"""Command-line entry points for the local LogPulse workflow."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Sequence, TextIO

from . import __version__
from .alerting import AlertEngine, FileDispatcher
from .anomaly import detect
from .config import Settings, load_config
from .exporter import WRITERS, export
from .models import LogPulseError
from .parser import get_parser
from .pipeline import Pipeline
from .query import compile_query, stream_query
from .redactor import Redactor
from .storage import Store
from .utils import duration, json_text, parse_time

FORMAT_NAMES = ("auto", "apache", "nginx", "jsonl", "syslog", "regex")
ANOMALY_COLUMNS = ("kind", "source", "timestamp", "observed", "baseline", "score")
DELIVERY_COLUMNS = ("rule", "status", "fingerprint", *ANOMALY_COLUMNS)


def _output_options(parser: argparse.ArgumentParser, default: str) -> None:
    """Register common output controls."""
    parser.add_argument("--format", choices=tuple(WRITERS), default=default)
    parser.add_argument("--output", "-o", type=Path, help="write to this file instead of stdout")
    parser.add_argument("--title", help="title for Markdown and HTML reports")


def _range_options(parser: argparse.ArgumentParser) -> None:
    """Register event-scan filters for detection and alerts."""
    parser.add_argument("--since", help="inclusive ISO timestamp")
    parser.add_argument("--until", help="exclusive ISO timestamp")
    parser.add_argument("--source", help="exact event source")
    parser.add_argument("--complete-buckets", action="store_true",
                        help="omit the final rate bucket for each source")


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI grammar without filesystem side effects."""
    parser = argparse.ArgumentParser(
        prog="logpulse", description="Ingest and analyze local log files.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", type=Path, help="read options from a TOML file")
    parser.add_argument("--db", type=Path, help="override the database path")
    commands = parser.add_subparsers(dest="command", required=True)

    ingest = commands.add_parser("ingest", help="ingest files or - for stdin")
    ingest.add_argument("paths", nargs="+")
    ingest.add_argument("--format", choices=FORMAT_NAMES)
    ingest.add_argument("--source", help="fallback source for all input paths")
    ingest.add_argument("--pattern", help="custom named-capture regex")
    ingest.add_argument("--timestamp-format", help="strptime format for custom regex")
    ingest.add_argument("--batch-size", type=int)
    ingest.add_argument("--strict", action="store_true", help="stop on the first rejected line")

    query = commands.add_parser("query", help="run a read-only log query")
    query.add_argument("statement")
    _output_options(query, "jsonl")

    report = commands.add_parser("report", help="generate a formatted query report")
    report.add_argument("statement", nargs="?", default=(
        "SELECT level, COUNT(*) AS events FROM logs GROUP BY level ORDER BY events DESC"
    ))
    _output_options(report, "markdown")

    anomalies = commands.add_parser("anomalies", help="replay stored events through detectors")
    _range_options(anomalies)
    _output_options(anomalies, "jsonl")

    alerts = commands.add_parser("alerts", help="evaluate configured alert rules")
    _range_options(alerts)
    _output_options(alerts, "jsonl")
    alerts.add_argument("--dispatch", action="store_true",
                        help="send matching alerts to the configured destination")

    rotate = commands.add_parser("rotate", help="apply age and row retention")
    rotate.add_argument("--max-age", help="maximum age, for example 14d")
    rotate.add_argument("--max-rows", type=int, help="maximum number of retained rows")
    rotate.add_argument("--now", help="use this ISO timestamp for the age cutoff")
    rotate.add_argument("--vacuum", action="store_true", help="compact SQLite after deleting rows")

    dashboard = commands.add_parser("serve", help="open the offline dashboard on localhost")
    dashboard.add_argument("--port", type=int, default=8080, help="localhost port (default 8080)")
    dashboard.add_argument("--db", type=Path, default=argparse.SUPPRESS,
                           help="override the database path")
    dashboard.add_argument("--seed-demo", action="store_true", help="load synthetic demo fixtures once")
    return parser


def _guard_target(path: Path | None, database: Path) -> None:
    """Reject writing a report or alert over the database or its sidecars."""
    if path is None:
        return
    reserved = (database, Path(str(database) + "-wal"), Path(str(database) + "-shm"),
                Path(str(database) + "-journal"))
    candidate = path.resolve()
    for protected in reserved:
        if candidate == protected.resolve() or (
            path.exists() and protected.exists() and path.samefile(protected)
        ):
            raise ValueError("output path conflicts with the SQLite database")


def _ingest(
    args: argparse.Namespace, settings: Settings, store: Store,
    stdin: TextIO, stdout: TextIO, stderr: TextIO,
) -> int:
    """Build the ingestion stages and report per-input counts."""
    policy = settings.ingest
    updates = {}
    if args.format is not None:
        updates["parser"] = args.format
        if args.format != "regex":
            updates.update(pattern=None, timestamp_format=None)
    for name in ("pattern", "timestamp_format", "batch_size"):
        value = getattr(args, name)
        if value is not None:
            updates[name] = value
    if args.strict:
        updates["on_error"] = "stop"
    policy = replace(policy, **updates)
    if args.paths.count("-") > 1:
        raise ValueError("stdin may appear only once")
    redaction = settings.redaction
    transforms = ()
    scrubber = Redactor(redaction.rules, defaults=redaction.defaults, sensitive_keys=redaction.keys)
    if redaction.enabled:
        transforms = (scrubber,)
    pipeline = Pipeline(
        store, get_parser(policy.parser, policy.pattern, policy.timestamp_format), transforms,
        batch_size=policy.batch_size, max_line_chars=policy.max_line_chars,
        max_issues=policy.max_issues, on_error=policy.on_error,
    )
    for item in args.paths:
        if item == "-":
            result = pipeline.ingest_stream(stdin, args.source if args.source is not None else "stdin")
        else:
            _guard_target(Path(item), settings.database)
            result = pipeline.ingest_path(Path(item), args.source)
        subject = scrubber.text(item) if redaction.enabled else item
        print(json_text({"input": subject, **result.as_dict()}), file=stdout)
        for issue in result.issues:
            print(f"{subject}:{issue.line_number}: {issue.stage}: {issue.reason}", file=stderr)
    return 0


def _analysis(
    args: argparse.Namespace, settings: Settings, store: Store, stdout: TextIO,
) -> int:
    """Generate an anomaly report or evaluate configured delivery rules."""
    since = parse_time(args.since) if args.since is not None else None
    until = parse_time(args.until) if args.until is not None else None
    if since is not None and until is not None and since >= until:
        raise ValueError("since must be earlier than until")
    events = store.scan(since=since, until=until, source=args.source)
    anomalies = tuple(detect(events, settings.detector, include_partial=not args.complete_buckets))
    target = args.output if args.output is not None else stdout
    if args.command == "anomalies":
        export(target, args.format, ANOMALY_COLUMNS, (item.as_dict() for item in anomalies),
               title=args.title or "LogPulse anomalies")
        return 0
    if args.dispatch:
        if settings.dispatcher is None:
            raise ValueError("alerts --dispatch requires a configured destination")
        if isinstance(settings.dispatcher, FileDispatcher):
            _guard_target(settings.dispatcher.path, settings.database)
            if args.output is not None:
                destination = settings.dispatcher.path
                if args.output.resolve() == destination.resolve() or (
                    args.output.exists() and destination.exists() and args.output.samefile(destination)
                ):
                    raise ValueError("report path conflicts with alert destination")
        results = AlertEngine(store, settings.alerts, settings.dispatcher).evaluate(anomalies)
        rows = (
            {**result.alert.payload(), "status": result.status}
            for result in results
        )
        export(target, args.format, DELIVERY_COLUMNS, rows, title=args.title or "LogPulse alerts")
        return int(any(item.status == "failed" for item in results))
    from .alerting import Alert

    matches = (
        {**Alert(rule.name, item).payload(), "status": "matched"}
        for item in anomalies for rule in settings.alerts if rule.matches(item)
    )
    export(target, args.format, DELIVERY_COLUMNS, matches, title=args.title or "LogPulse alerts")
    return 0


def _rotate(args: argparse.Namespace, settings: Settings, store: Store, stdout: TextIO) -> int:
    """Apply explicit overrides to configured retention and print the result."""
    age = duration(args.max_age) if args.max_age is not None else settings.retention.max_age
    rows = args.max_rows if args.max_rows is not None else settings.retention.max_rows
    if age is None and rows is None and not args.vacuum:
        raise ValueError("rotate requires a retention limit or --vacuum")
    now = parse_time(args.now) if args.now is not None else datetime.now(UTC)
    result = store.rotate(now=now, max_age=age, max_rows=rows, vacuum=args.vacuum)
    print(json_text({
        "deleted": result.deleted, "expired": result.expired,
        "overflow": result.overflow, "remaining": result.remaining,
    }), file=stdout)
    return 0


def main(
    argv: Sequence[str] | None = None, *,
    stdin: TextIO | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None,
) -> int:
    """Run a command and return a shell-compatible exit status."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    args = build_parser().parse_args(argv)
    try:
        settings = load_config(args.config)
        if args.db is not None:
            settings = replace(settings, database=args.db)
        if args.command == "serve":
            from .web import serve

            return serve(settings, args.port, seed=args.seed_demo, output=stdout)
        plan = compile_query(args.statement) if args.command in {"query", "report"} else None
        _guard_target(getattr(args, "output", None), settings.database)
        with Store(settings.database) as store:
            if args.command == "ingest":
                return _ingest(args, settings, store, stdin, stdout, stderr)
            if plan is not None:
                with stream_query(store, plan) as (columns, rows):
                    export(args.output if args.output is not None else stdout, args.format,
                           columns, rows, title=args.title or "LogPulse report")
                return 0
            if args.command == "rotate":
                return _rotate(args, settings, store, stdout)
            return _analysis(args, settings, store, stdout)
    except BrokenPipeError:
        return 1
    except (LogPulseError, ValueError, OSError, OverflowError, sqlite3.Error) as exc:
        print(f"logpulse: {exc}", file=stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
