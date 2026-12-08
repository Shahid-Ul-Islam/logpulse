"""Verify TOML defaults, path resolution, and strict configuration validation."""

from datetime import timedelta
from pathlib import Path

import pytest

from logpulse.alerting import FileDispatcher, WebhookDispatcher
from logpulse.config import Settings, load_config
from logpulse.models import ConfigError


def test_no_file_returns_default_settings() -> None:
    settings = load_config()
    assert settings == Settings()
    assert settings.database == Path("logpulse.sqlite3")
    assert settings.ingest.parser == "auto"
    assert settings.redaction.enabled
    assert settings.alerts == ()
    assert settings.dispatcher is None


def test_public_configuration_fixture(fixtures_path: Path) -> None:
    settings = load_config(fixtures_path / "example.toml")
    assert settings.database == fixtures_path / "demo.sqlite3"
    assert settings.ingest.batch_size == 100
    assert settings.retention.max_age == timedelta(days=14)
    assert settings.retention.max_rows == 50_000
    assert settings.detector.error_count == 3
    assert settings.detector.error_window == timedelta(minutes=1)
    assert settings.redaction.keys == frozenset({"demo_identifier"})
    assert settings.redaction.rules[0].apply("DEMO-1234") == "[DEMO ID]"
    assert settings.alerts[0].kind == "error_burst"
    assert settings.dispatcher == FileDispatcher(fixtures_path / "demo-alerts.jsonl")


def test_validation_of_regex_and_webhook_configuration(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        "[ingest]\nparser = 'regex'\n"
        "pattern = '(?P<timestamp>[^|]+)\\|(?P<message>.*)'\n"
        "timestamp_format = '%d/%m/%Y'\n"
        "[dispatch]\ntype = 'webhook'\nurl = 'https://example.com/dummy'\ntimeout = 1.5\n"
        "[[alerts]]\nname = 'demo-spike'\nkind = 'rate_spike'\ncooldown = '0s'\n"
        "minimum_observed = 5\n",
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.ingest.timestamp_format == "%d/%m/%Y"
    assert config.dispatcher == WebhookDispatcher("https://example.com/dummy", 1.5)
    assert config.alerts[0].cooldown == timedelta(0)
    assert config.alerts[0].minimum_observed == 5


def test_relative_and_absolute_database_paths(tmp_path: Path) -> None:
    nested = tmp_path / "relative"
    nested.mkdir()
    path = nested / "config.toml"
    path.write_text("database = '../demo.sqlite3'\n")
    assert load_config(path).database.resolve() == tmp_path / "demo.sqlite3"
    absolute = tmp_path / "absolute.sqlite3"
    path.write_text(f'database = "{absolute}"\n')
    assert load_config(path).database == absolute


@pytest.mark.parametrize(("toml", "reason"), [
    ("extra = true", "unknown key"),
    ("database = false", "nonempty text"),
    ("ingest = []", "must be a table"),
    ("[ingest]\nbatc_size = 2", "unknown key"),
    ("[ingest]\nbatch_size = 0", "batch_size"),
    ("[ingest]\nparser = 2", "parser must be text"),
    ("[ingest]\nparser = 'unknown'", "unknown parser"),
    ("[ingest]\nparser = 'regex'", "requires a pattern"),
    ("[ingest]\nparser = 'auto'\npattern = '.*'", "require the regex parser"),
    ("[redaction]\nenabled = 'true'", "must be a boolean"),
    ("[redaction]\nkeys = 'dummy'", "must be an array"),
    ("[redaction]\nkeys = ['']", "nonempty text"),
    ("[[redaction.rules]]\npattern = '['", "invalid redaction regex"),
    ("[[redaction.rules]]\npattern = 'x'\nreplacement = 9", "must be text"),
    ("[retention]\nmax_rows = true", "must be an integer"),
    ("[retention]\nmax_age = '0s'", "invalid positive duration"),
    ("[detector]\nrate_width = 'garbage'", "invalid positive duration"),
    ("[detector]\nlatency_minimum = 1", "latency_minimum"),
    ("alerts = 'dummy'", "must be an array"),
    ("[[alerts]]\nname = 'dummy'", "nonempty text"),
    ("[[alerts]]\nname = 'a'\nkind = 'fake'", "unknown anomaly kind"),
    ("[[alerts]]\nname = 'a'\nkind = 'error_burst'\n"
     "[[alerts]]\nname = 'a'\nkind = 'rate_spike'", "unique"),
    ("[dispatch]\ntype = 'dummy'", "file or webhook"),
    ("[dispatch]\ntype = 'file'\nurl = 'https://example.com'", "unknown key"),
    ("[dispatch]\ntype = 'webhook'\nurl = 'file:///tmp/dummy'", "HTTP"),
    ("[dispatch]\ntype = 'webhook'\nurl = 'https://example.com'\ntimeout = 0", "timeout"),
    ("[ingest", "Expected"),
])
def test_configuration_errors_include_path(tmp_path: Path, toml: str, reason: str) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(toml)
    with pytest.raises(ConfigError, match=reason) as error:
        load_config(path)
    assert str(path) in str(error.value)


def test_missing_explicit_configuration_file(tmp_path: Path) -> None:
    path = tmp_path / "missing.toml"
    with pytest.raises(ConfigError) as error:
        load_config(path)
    assert str(path) in str(error.value)
