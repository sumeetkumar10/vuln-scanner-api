""".env.example, docker-compose.yml and the app's settings must agree.

Compose is read as text, because there is no YAML parser among our dependencies. CI's docker-smoke
job checks that a setting really reaches the container.
"""

import re
from pathlib import Path

import pytest

from app.core.config import Settings

ROOT = Path(__file__).resolve().parents[2]
ENV_EXAMPLE = ROOT / ".env.example"
COMPOSE = (ROOT / "docker-compose.yml").read_text()

# Read by Compose itself, not by the app.
COMPOSE_ONLY = {"POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB", "API_PORT"}
# Left out of .env.example on purpose: a label, and a debug switch that logs every query.
NOT_LISTED = {"APP_NAME", "DB_ECHO"}


def _listed() -> set[str]:
    """Names in .env.example, also commented out ones (`# NAME=value`)."""
    return set(re.findall(r"^(?:# )?([A-Z][A-Z_]*)=", ENV_EXAMPLE.read_text(), re.MULTILINE))


def _environment(start: str) -> list[str]:
    """The lines of the first `environment:` block after the line `start`."""
    lines = iter(COMPOSE.splitlines())
    for line in lines:
        if line == start:
            break
    for line in lines:
        if line.strip().startswith("environment:"):
            indent = len(line) - len(line.lstrip())
            break
    block = []
    for line in lines:
        if len(line) - len(line.lstrip()) <= indent:
            break
        block.append(line.strip())
    return block


def test_env_example_lists_every_setting() -> None:
    settings = {name.upper() for name in Settings.model_fields}
    assert _listed() - COMPOSE_ONLY == settings - NOT_LISTED


def test_env_example_has_the_app_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
    assert Settings(_env_file=ENV_EXAMPLE) == Settings(_env_file=None)


def test_compose_passes_every_listed_setting_to_the_api() -> None:
    database, *settings = _environment("  api:")
    assert database == "<<: *database"
    # Without a value: a default written here could drift from the app's.
    expected = {f"{name}:" for name in _listed() - COMPOSE_ONLY - {"DATABASE_URL"}}
    assert set(settings) == expected
    assert len(settings) == len(expected)


def test_compose_gives_the_other_containers_only_the_database_url() -> None:
    assert [line.split(":")[0] for line in _environment("x-app: &app")] == ["DATABASE_URL"]
    migrate = COMPOSE.split("\n  migrate:\n")[1].split("\n  api:\n")[0]
    assert "<<: *app" in migrate
    assert "environment:" not in migrate
