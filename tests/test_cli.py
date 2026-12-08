"""Verify command entry points, output, and shared database workflows."""

import csv
import json
import os
import subprocess
import sys
from io import StringIO
from pathlib import Path
from typing import Callable

import pytest

from logpulse.cli import build_parser, main
from logpulse.storage import Store

Invocation = tuple[int, str, str]


@pytest.fixture
def invoke(tmp_path: Path) -> Callable[..., Invocation]:
    """Invoke commands with captured I/O against one temporary database."""
    path = tmp_path / "test.sqlite3"

    def call(*arguments: str, input_text: str = "") -> Invocation:
        stdout, stderr = StringIO(), StringIO()
        result = main(["--db", str(path), *arguments], stdin=StringIO(input_text),
                      stdout=stdout, stderr=stderr)
        return result, stdout.getvalue(), stderr.getvalue()

    return call


def test_fixture_ingestion_query_and_export(
    invoke: Callable[..., Invocation], fixtures_path: Path, tmp_path: Path,
) -> None:
    paths = [str(fixtures_path / name) for name in ("apache.log", "nginx.log", "events.jsonl")]
    result, output, errors = invoke("ingest", *paths)
    assert (result, errors) == (0, "")
    assert [json.loads(line)["stored"] for line in output.splitlines()] == [2, 2, 3]
    result, output, errors = invoke(
        "query", "SELECT status, COUNT(*) AS n WHERE status >= 400 GROUP BY status ORDER BY status",
    )
    assert (result, errors) == (0, "")
    assert [json.loads(line) for line in output.splitlines()] == [
        {"status": 404, "n": 1}, {"status": 429, "n": 1}, {"status": 503, "n": 2},
    ]
    report = tmp_path / "status.csv"
    result, output, errors = invoke(
        "report", "SELECT source, status WHERE status IS NOT NULL ORDER BY status",
        "--output", str(report), "--format", "csv",
    )
    assert (result, output, errors) == (0, "", "")
    with report.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0] == {"source": "apache.log", "status": "200"}
    assert sorted(row["status"] for row in rows) == ["200", "204", "404", "429", "503", "503"]


def test_stdin_and_sanitized_diagnostics(invoke: Callable[..., Invocation]) -> None:
    result, output, errors = invoke(
        "ingest", "-", "--format", "jsonl", "--source", "example",
        input_text='{"time":0,"message":"dummy password=DEMO_SECRET"}\nuser@example.com\n',
    )
    assert result == 0
    assert json.loads(output) == {
        "input": "-", "lines": 2, "stored": 1, "blank": 0, "filtered": 0, "rejected": 1,
    }
    assert errors == "-:2: parse: malformed log line\n"
    _, output, _ = invoke("query", "SELECT source, message")
    assert json.loads(output) == {"source": "example", "message": "dummy [REDACTED]"}


def test_strict_cli_skips_partial_batch(invoke: Callable[..., Invocation]) -> None:
    good = '{"time":0,"message":"dummy"}\n'
    result, output, errors = invoke(
        "ingest", "-", "--strict", "--batch-size", "2", input_text=good * 3 + "dummy invalid\n",
    )
    assert result == 1
    assert output == ""
    assert "stdin:4" in errors
    assert json.loads(invoke("query", "SELECT COUNT(*)")[1]) == {"count": 2}


def test_cli_custom_regex(invoke: Callable[..., Invocation], fixtures_path: Path) -> None:
    pattern = r"(?P<timestamp>[^|]+)\|(?P<level>[^|]+)\|(?P<message>[^|]+)\|(?P<duration_ms>[^|]+)"
    result, output, errors = invoke(
        "ingest", str(fixtures_path / "custom.log"), "--format", "regex",
        "--pattern", pattern, "--timestamp-format", "%Y-%m-%d %H:%M:%S",
    )
    assert (result, errors) == (0, "")
    assert json.loads(output)["stored"] == 2
    _, output, _ = invoke("query", "SELECT AVG(duration_ms) AS mean")
    assert json.loads(output)["mean"] == 7.25


def test_config_relative_database_and_default_redaction(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        "database = 'configured.sqlite3'\n[ingest]\nparser = 'jsonl'\n"
        "[redaction]\nenabled = false\n",
    )
    data = StringIO('{"time":0,"message":"user@example.com"}\n')
    output = StringIO()
    assert main(["--config", str(path), "ingest", "-"], stdin=data, stdout=output) == 0
    with Store(tmp_path / "configured.sqlite3") as store:
        assert next(store.scan()).message == "user@example.com"
    replacement = tmp_path / "override.sqlite3"
    assert main(["--config", str(path), "--db", str(replacement), "ingest", "-"],
                stdin=StringIO(data.getvalue()), stdout=StringIO()) == 0
    with Store(replacement) as store:
        assert store.count() == 1


def test_config_regex_can_be_overridden_with_builtin(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("[ingest]\nparser = 'regex'\npattern = '(?P<timestamp>.*):(?P<message>.*)'")
    stdout = StringIO()
    assert main(["--config", str(path), "ingest", "-", "--format", "jsonl"],
                stdin=StringIO('{"time":0,"message":"dummy"}\n'), stdout=stdout) == 0
    assert json.loads(stdout.getvalue())["stored"] == 1


def test_detection_alert_dry_run_and_reopen(tmp_path: Path, invoke: Callable[..., Invocation]) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        "[detector]\nerror_count = 2\n"
        "[[alerts]]\nname = 'demo'\nkind = 'error_burst'\nsource = 'demo-*'\n"
        "[dispatch]\ntype = 'file'\npath = 'alerts.jsonl'\n",
    )
    data = "\n".join(json.dumps({
        "time": i, "message": "dummy", "status": 503, "source": "demo-api",
    }) for i in range(3))
    assert invoke("ingest", "-", input_text=data)[0] == 0
    result, output, errors = invoke("--config", str(config), "anomalies", "--source", "demo-api")
    assert (result, errors) == (0, "")
    anomaly = json.loads(output)
    assert (anomaly["kind"], anomaly["observed"]) == ("error_burst", 2)
    _, output, _ = invoke("--config", str(config), "alerts")
    assert json.loads(output)["status"] == "matched"
    alerts = tmp_path / "alerts.jsonl"
    assert not alerts.exists()
    assert json.loads(invoke("--config", str(config), "alerts", "--dispatch")[1])["status"] == "sent"
    assert json.loads(invoke("--config", str(config), "alerts", "--dispatch")[1])["status"] == "duplicate"
    assert len(alerts.read_text().splitlines()) == 1


def test_rotate_config_and_cli_override(tmp_path: Path, invoke: Callable[..., Invocation]) -> None:
    config = tmp_path / "config.toml"
    config.write_text("[retention]\nmax_age = '5s'\nmax_rows = 3\n")
    data = "\n".join(json.dumps({"time": i, "msg": "dummy"}) for i in range(10))
    assert invoke("ingest", "-", input_text=data)[0] == 0
    code, output, errors = invoke(
        "--config", str(config), "rotate", "--now", "1970-01-01T00:00:10Z", "--max-rows", "2",
    )
    assert (code, errors) == (0, "")
    assert json.loads(output) == {"expired": 5, "overflow": 3, "deleted": 8, "remaining": 2}
    _, output, _ = invoke("query", "SELECT id ORDER BY id")
    assert [json.loads(line)["id"] for line in output.splitlines()] == [9, 10]


def test_report_path_cannot_replace_db_or_sidecar(
    tmp_path: Path, invoke: Callable[..., Invocation],
) -> None:
    path = tmp_path / "test.sqlite3"
    invoke("query", "SELECT id")
    before = path.read_bytes()
    for target in (path, Path(str(path) + "-wal"), Path(str(path) + "-journal"),
                   Path(str(path) + "-shm")):
        result, _, errors = invoke("query", "SELECT id", "--output", str(target))
        assert result == 1
        assert "conflicts" in errors
    assert path.read_bytes() == before


def test_alert_report_path_cannot_replace_dispatch_file(
    tmp_path: Path, invoke: Callable[..., Invocation],
) -> None:
    destination = tmp_path / "alerts.jsonl"
    config = tmp_path / "config.toml"
    config.write_text("[dispatch]\ntype = 'file'\npath = 'alerts.jsonl'")
    result, _, errors = invoke(
        "--config", str(config), "alerts", "--dispatch", "--output", str(destination),
    )
    assert result == 1
    assert "conflicts" in errors
    assert not destination.exists()


@pytest.mark.parametrize(("args", "message"), [
    (("query", "DELETE FROM logs"), "expected SELECT"),
    (("rotate",), "retention limit"),
    (("rotate", "--max-rows", "-1"), "max_rows"),
    (("anomalies", "--since", "bad"), "Invalid isoformat"),
    (("anomalies", "--since", "2026-01-02", "--until", "2026-01-01"), "since must be earlier"),
    (("alerts", "--dispatch"), "requires a configured destination"),
    (("ingest", "-", "-"), "stdin may appear only once"),
    (("ingest", "--format", "regex", "-"), "requires a pattern"),
])
def test_cli_errors_are_actionable(
    invoke: Callable[..., Invocation], args: tuple[str, ...], message: str,
) -> None:
    result, output, errors = invoke(*args)
    assert (result, output) == (1, "")
    assert errors.startswith("logpulse: ")
    assert message in errors


def test_module_entrypoint_and_version() -> None:
    source = Path(__file__).resolve().parents[1] / "src"
    process = subprocess.run(
        [sys.executable, "-m", "logpulse", "--version"],
        env={**os.environ, "PYTHONPATH": str(source)}, capture_output=True,
        text=True, check=True,
    )
    assert process.stdout.startswith("logpulse 0.")
    assert process.stderr == ""


def test_help_lists_main_commands(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as error:
        build_parser().parse_args(["--help"])
    assert error.value.code == 0
    help_text = capsys.readouterr().out
    for command in ("ingest", "query", "report", "anomalies", "alerts", "rotate"):
        assert command in help_text
