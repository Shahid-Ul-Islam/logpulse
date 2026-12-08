"""Exercise dashboard operations and the HTTP request/response contract."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from http.client import HTTPConnection
from io import BytesIO, StringIO
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from typing import Any, Iterator

import pytest

from logpulse.alerting import AlertEngine, FileDispatcher
from logpulse.anomaly import detect
from logpulse.cli import build_parser, main
from logpulse.config import RedactionSettings, Settings
from logpulse.redactor import RedactionRule
from logpulse.storage import Store
from logpulse.utils import EPOCH
from logpulse.web import (
    DEMO_RULES, MAX_BODY, MAX_ROWS, Dashboard, DashboardHandler, DashboardServer, seed_demo,
)


@pytest.fixture
def application(tmp_path: Path, fixtures_path: Path) -> Dashboard:
    """Seed a fresh database and configure the synthetic alert rule."""
    settings = Settings(database=tmp_path / "dashboard.sqlite3")
    with Store(settings.database) as store:
        seed_demo(store, settings, fixtures_path)
    return Dashboard(settings, DEMO_RULES)


@pytest.fixture
def server(application: Dashboard) -> Iterator[DashboardServer]:
    """Run a real loopback server on a kernel-selected port."""
    try:
        httpd = DashboardServer(0, application)
    except PermissionError:
        pytest.skip("the environment does not allow binding a loopback socket")
    with httpd:
        worker = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            yield httpd
        finally:
            httpd.shutdown()
            worker.join(timeout=5)


def request(
    server: DashboardServer, method: str, path: str,
    payload: Any = None, headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Send one HTTP request and return status, case-folded headers, and bytes."""
    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    headers = {} if headers is None else dict(headers)
    if payload is not None and not isinstance(payload, bytes):
        payload = json.dumps(payload).encode()
        headers.setdefault("Content-Type", "application/json")
    try:
        connection.request(method, path, payload, headers)
        response = connection.getresponse()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
    finally:
        connection.close()


def get_json(server: DashboardServer, path: str) -> dict[str, Any]:
    """Fetch a JSON object over the HTTP GET interface."""
    status, headers, body = request(server, "GET", path)
    assert status == 200
    assert headers["content-type"] == "application/json; charset=utf-8"
    return json.loads(body)


def test_seed_demo_is_idempotent_and_scrubs(
    application: Dashboard, fixtures_path: Path,
) -> None:
    """Repeated startup leaves the database unchanged and preserves demo signals."""
    with Store(application.settings.database) as store:
        assert store.count() == 24
        assert seed_demo(store, application.settings, fixtures_path) == 0
        assert store.count() == 24
        assert all("user@example.com" not in row.message for row in store.scan())
        hits = list(detect(store.scan()))
    assert {"latency_zscore", "error_burst"} <= {hit.kind for hit in hits}


def test_failed_demo_seed_leaves_destination_empty(tmp_path: Path) -> None:
    """A missing fixture rolls back the entire import by staging it first."""
    settings = Settings(database=tmp_path / "empty.sqlite3")
    with Store(settings.database) as store:
        with pytest.raises(FileNotFoundError):
            seed_demo(store, settings, tmp_path / "missing")
        assert store.count() == 0


def test_empty_stats(tmp_path: Path) -> None:
    settings = Settings(database=tmp_path / "empty.sqlite3")
    app = Dashboard(settings, ())
    with Store(settings.database) as store:
        assert app.stats(store) == {
            "total_logs": 0, "error_rate": 0.0, "p95_latency_ms": None,
            "active_anomalies": 0, "sources": [],
        }


def test_preview_respects_configured_rules_without_a_database(tmp_path: Path) -> None:
    config = RedactionSettings(
        defaults=False, rules=(RedactionRule("DUMMY-[0-9]+", "[SAMPLE]"),),
    )
    settings = Settings(database=tmp_path / "absent.sqlite3", redaction=config)
    text = "user@example.com DUMMY-201\r\nDUMMY-999\n"
    assert Dashboard(settings, ()).preview({"text": text}) == {
        "redacted": "user@example.com [SAMPLE]\r\n[SAMPLE]\n",
    }
    assert not settings.database.exists()


def test_read_only_store_refuses_writes(application: Dashboard, event) -> None:
    with Store(application.settings.database, read_only=True) as store:
        assert store.count() == 24
        with pytest.raises(sqlite3.OperationalError):
            store.append(event())


def test_overview_shell_and_offline_assets(server: DashboardServer) -> None:
    status, headers, body = request(server, "GET", "/")
    assert status == 200
    assert headers["content-type"] == "text/html; charset=utf-8"
    assert headers["content-security-policy"].startswith("default-src 'self'")
    assert headers["cache-control"] == "no-store"
    page = body.decode()
    for label in ("Total logs", "Log explorer", "Anomalies &amp; alerts", "PII redactor"):
        assert label in page
    assert "https://" not in page
    for route, content_type in (("/dashboard.js", "text/javascript"), ("/dashboard.css", "text/css")):
        status, headers, body = request(server, "GET", route)
        assert status == 200
        assert headers["content-type"].startswith(content_type)
        assert int(headers["content-length"]) == len(body)
        assert request(server, "HEAD", route)[2] == b""


def test_http_stats(server: DashboardServer) -> None:
    data = get_json(server, "/api/stats")
    assert data["total_logs"] == 24
    assert data["error_rate"] == pytest.approx(8 / 24)
    assert data["p95_latency_ms"] > 850
    assert data["active_anomalies"] >= 2
    assert "demo-checkout" in data["sources"]


def test_handler_dispatch_without_socket(application: Dashboard) -> None:
    """Exercise HTTP parsing and JSON response writing over byte streams."""
    payload = b'{"statement":"SELECT COUNT(*) AS rows"}'
    raw = BytesIO(
        b"POST /api/query HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n"
        b"Content-Type: application/json\r\nContent-Length: "
        + str(len(payload)).encode()
        + b"\r\n\r\n"
        + payload,
    )
    response = BytesIO()

    class MemoryRequest:
        """Provide the socket methods used by BaseHTTPRequestHandler."""

        def settimeout(self, timeout: float) -> None:
            assert timeout > 0

        def makefile(self, mode: str, size: int) -> BytesIO:
            assert mode == "rb"
            return raw

        def sendall(self, data: bytes) -> None:
            response.write(data)

    DashboardHandler(
        MemoryRequest(), ("127.0.0.1", 12345),
        SimpleNamespace(server_port=8080, application=application),
    )
    head, body = response.getvalue().split(b"\r\n\r\n", 1)
    assert head.startswith(b"HTTP/1.0 200")
    assert json.loads(body) == {"columns": ["rows"], "rows": [{"rows": 24}], "truncated": False}


def test_http_explorer_filters_pagination_and_time_buckets(server: DashboardServer) -> None:
    route = (
        "/api/logs?source=demo-checkout&status=503&q=UPSTREAM&bucket=5s"
        "&since=2026-12-01T09%3A02%3A00Z&until=2026-12-01T09%3A02%3A08Z&limit=2"
    )
    first = get_json(server, route)
    second = get_json(server, route + "&offset=2")
    assert first["total"] == second["total"] == 4
    assert first["offset"] == 0
    assert second["offset"] == 2
    assert [row["duration_ms"] for row in first["logs"] + second["logs"]] == [900, 950, 920, 880]
    assert first["buckets"] == [
        {"timestamp": "2026-12-01T09:02:00.000000Z", "count": 3},
        {"timestamp": "2026-12-01T09:02:05.000000Z", "count": 1},
    ]


@pytest.mark.parametrize("query", [
    "since=2026-12-02&until=2026-12-01", "limit=0", "offset=-1",
    "bucket=999999999999999h", "status=bad", "source=a&source=b",
])
def test_http_rejects_invalid_filter_values(server: DashboardServer, query: str) -> None:
    status, _, body = request(server, "GET", "/api/logs?" + query)
    assert status == 400
    assert json.loads(body)["error"]


def test_http_query_and_query_rejection(server: DashboardServer) -> None:
    status, _, body = request(server, "POST", "/api/query", {
        "statement": "SELECT COUNT(*) AS errors WHERE source = 'demo-checkout' AND status = 503",
    })
    assert status == 200
    assert json.loads(body) == {"columns": ["errors"], "rows": [{"errors": 5}], "truncated": False}
    status, _, body = request(server, "POST", "/api/query", {"statement": "DELETE FROM events"})
    assert status == 400
    assert "SELECT" in json.loads(body)["error"]
    assert get_json(server, "/api/stats")["total_logs"] == 24


def test_query_reports_truncation(tmp_path: Path, event) -> None:
    settings = Settings(database=tmp_path / "query.sqlite3")
    with Store(settings.database) as store:
        store.append_many(event(i) for i in range(MAX_ROWS + 2))
        page = Dashboard(settings, ()).query(store, {"statement": "SELECT id ORDER BY id"})
    assert page["truncated"]
    assert len(page["rows"]) == MAX_ROWS
    assert page["rows"][-1] == {"id": MAX_ROWS}


def test_http_anomaly_and_matching_alerts(server: DashboardServer) -> None:
    data = get_json(server, "/api/anomalies?source=demo-checkout")
    assert {item["kind"] for item in data["anomalies"]} >= {"error_burst", "latency_zscore"}
    assert all(item["source"] == "demo-checkout" for item in data["anomalies"])
    latency = next(item for item in data["anomalies"] if item["kind"] == "latency_zscore")
    assert latency["score"] >= 3.5
    alerts = get_json(server, "/api/alerts")
    assert alerts["deliveries"] == []
    assert [(alert["rule"], alert["status"]) for alert in alerts["alerts"]] == [
        ("demo-errors", "matched"),
    ]


def test_http_alert_displays_persisted_delivery(server: DashboardServer, tmp_path: Path) -> None:
    app = server.application
    with Store(app.settings.database) as store:
        hits = tuple(detect(store.scan(), app.settings.detector))
        engine = AlertEngine(store, app.rules, FileDispatcher(tmp_path / "alerts.jsonl"),
                             clock=lambda: EPOCH)
        assert [item.status for item in engine.evaluate(hits)] == ["sent"]
    result = get_json(server, "/api/alerts")
    assert result["alerts"][0]["status"] == "delivered"
    assert result["deliveries"][0]["fingerprint"] == result["alerts"][0]["fingerprint"]
    assert result["deliveries"][0]["delivered_at"] == "1970-01-01T00:00:00.000000Z"


def test_http_redaction_never_changes_stored_records(server: DashboardServer) -> None:
    original = get_json(server, "/api/stats")["total_logs"]
    status, _, body = request(server, "POST", "/api/redact-preview", {
        "text": "contact user@example.com at 192.0.2.10\nBearer DUMMY_TOKEN",
    })
    assert status == 200
    assert json.loads(body) == {"redacted": "contact [EMAIL] at [IP]\n[REDACTED]"}
    assert get_json(server, "/api/stats")["total_logs"] == original


@pytest.mark.parametrize(("method", "path", "payload", "headers", "expected"), [
    ("GET", "/missing", None, None, 404),
    ("GET", "/api/query", None, None, 405),
    ("POST", "/api/logs", {}, None, 405),
    ("POST", "/api/redact-preview", b"plain", {"Content-Type": "text/plain"}, 415),
    ("POST", "/api/query", b'{"broken":', {"Content-Type": "application/json"}, 400),
    ("POST", "/api/query", [], None, 400),
    ("POST", "/api/query", b"x" * (MAX_BODY + 1), {"Content-Type": "application/json"}, 413),
    ("GET", "/api/logs", None, {"Host": "example.com"}, 403),
])
def test_http_errors_are_json(
    server: DashboardServer, method: str, path: str, payload: Any,
    headers: dict[str, str] | None, expected: int,
) -> None:
    status, response_headers, body = request(server, method, path, payload, headers)
    assert status == expected
    assert response_headers["content-type"] == "application/json; charset=utf-8"
    assert json.loads(body)["error"]


def test_cli_passes_local_database_and_demo_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "cli.sqlite3"
    stdout = StringIO()

    def fake_serve(settings: Settings, port: int, *, seed: bool, output: StringIO) -> int:
        assert settings == replace(Settings(), database=path)
        assert port == 8080
        assert seed
        assert output is stdout
        return 0

    monkeypatch.setattr("logpulse.web.serve", fake_serve)
    assert main(["serve", "--db", str(path), "--seed-demo"], stdout=stdout) == 0
    assert build_parser().parse_args(["--db", str(path), "serve"]).db == path
