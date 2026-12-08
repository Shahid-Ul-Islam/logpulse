# LogPulse

LogPulse ingests local logs into SQLite, scrubs configured sensitive values,
queries events, detects anomalies, and exports reports. Runtime code uses the
Python 3.12 standard library. Tests use pytest.

## Quick start

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
logpulse --db demo.sqlite3 ingest fixtures/apache.log fixtures/nginx.log fixtures/events.jsonl
logpulse --db demo.sqlite3 query "SELECT timestamp, source, status FROM logs WHERE status >= 400"
logpulse --db demo.sqlite3 report --format html --output demo.html
logpulse --db demo.sqlite3 anomalies
logpulse --db demo.sqlite3 rotate --max-rows 10000
python -m pytest
```

`PYTHONPATH=src python3.12 -m logpulse` also runs the CLI directly from the
checkout. The global `--db` and `--config` flags precede the subcommand.

## Input and storage

Automatic format selection recognizes Apache common/combined, Nginx access
(with an optional trailing request time in seconds), JSON Lines, and RFC 5424
or traditional syslog. Use `ingest --format` to select a format explicitly.
Traditional syslog timestamps use the nearest inferred year in UTC. JSON
accepts ISO timestamps or epoch seconds and preserves extra keys in attributes.
A custom regex must match the entire line with named `timestamp` and
`message` groups. Named `level`, `source`, `status`, and `duration_ms`
are optional. A configured strptime format handles custom timestamp layouts.

```sh
logpulse ingest fixtures/custom.log --format regex \
  --pattern '(?P<timestamp>[^|]+)\|(?P<level>[^|]+)\|(?P<message>[^|]+)\|(?P<duration_ms>[^|]+)' \
  --timestamp-format '%Y-%m-%d %H:%M:%S'
```

Use `-` to read UTF-8 lines from stdin. Each batch commits atomically.
Malformed lines are skipped by default, with bounded line diagnostics.
`--strict` aborts on the first malformed record and keeps batches committed
before that record. Re-ingesting a file inserts new rows. Timestamp, source,
level, and status have indexes. Rotation applies an optional age cutoff and
then a newest-row cap, breaking timestamp ties by insertion ID.

Redaction runs before insertion by default. It masks common IP addresses,
emails, bearer credentials, key/value secrets, and sensitive metadata keys.
Add trusted regexes and sensitive keys in TOML to cover application-specific
fields. Input lines themselves are omitted from diagnostics.

## Queries and reports

```sql
SELECT BUCKET('5m') AS window, source, COUNT(*) AS requests,
       PERCENTILE(duration_ms, 95) AS p95
FROM logs
WHERE timestamp >= '2026-12-01T00:00:00Z'
  AND (status >= 200 OR status IS NULL)
GROUP BY window, source
ORDER BY window ASC, requests DESC
LIMIT 50
```

The fixed columns are `id`, `timestamp`, `message`, `level`, `source`,
`status`, `duration_ms`, and `attributes`. Use paths such as
`attributes.method` for metadata. SELECT supports fields, aliases, wildcard,
`BUCKET`, `COUNT`, `AVG`, `MIN`, `MAX`, `SUM`, and `PERCENTILE`.
Conditions support comparisons, `LIKE`, `CONTAINS`, null tests, and
parenthesized boolean logic. Use single quotes for strings and double a single
quote inside them. ORDER BY resolves output names. Buckets align to the UTC
epoch, and percentiles interpolate linearly over numeric observations. Use
`--format csv|jsonl|markdown|html` and optionally `--output PATH`. Path
exports replace the destination after a complete write.

## Detection and alerts

`anomalies` replays timestamp-ordered events separately per source. It detects
high latency relative to prior samples, high traffic relative to prior
fixed-width buckets, and bursts of 5xx or error-level events in a rolling
window. Use `--since`, `--until`, or `--source` to scope a replay. Pass
`--complete-buckets` to exclude the last rate bucket for each source.

See [fixtures/example.toml](fixtures/example.toml) for ingestion, redaction,
retention, detector, alert, and file dispatcher configuration. Relative
configured paths resolve from the TOML file's directory. Rules filter by
detector kind, source glob, observed value, and optional score. The alerts
command previews matches by default. Use `alerts --dispatch` to deliver;
configure `type = "webhook"` and an HTTP(S) `url` for JSON POST delivery.
The SQLite database retains deduplication and cooldown state across invocations.
Webhooks receive a stable `Idempotency-Key` to identify repeated attempts.

## Offline dashboard

Run the dashboard from an installed checkout and open the printed localhost URL.

```sh
python3 -m logpulse.cli serve --port 8080 --db demo.sqlite3 --seed-demo
```

For a source-only checkout, run the same command with `PYTHONPATH=src`.
`--seed-demo` imports the synthetic fixtures once per database and supplies a
demo error-burst rule when no alert rules are configured. Omit the flag for
your own database. The dashboard binds to `127.0.0.1` and serves its CSS and
JavaScript locally.

The overview covers all retained events. The explorer supports UTC time
filters, paginated results, and up to 30 populated time buckets. The monitor
replays detectors and configured alert rules and displays recorded deliveries
from SQLite. Dashboard requests never dispatch an alert. The redactor preview
applies the configured rules to submitted text without saving it.

| Method | Endpoint | Parameters |
| --- | --- | --- |
| GET | `/api/stats` | Overview metrics and service names |
| GET | `/api/logs` | `q`, `source`, `status`, `since`, `until`, `bucket`, `limit`, `offset` |
| POST | `/api/query` | JSON object with `statement`, returns up to 250 rows |
| GET | `/api/anomalies` | `since`, `until`, `source`, `limit` |
| GET | `/api/alerts` | Replayed rule matches and delivery history |
| POST | `/api/redact-preview` | JSON object with `text` |
