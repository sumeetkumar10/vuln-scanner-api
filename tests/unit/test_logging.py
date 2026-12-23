"""Tracebacks that show where and what kind of error, but no values (F10)."""

import pytest

from app.core.logging import traceback_without_messages
from app.db.session import create_engine


def _caught(action: object) -> Exception:
    assert callable(action)
    try:
        action()
    except Exception as exc:
        return exc
    pytest.fail("nothing raised")


def _chained() -> None:
    try:
        int("s3cret")
    except ValueError as exc:
        raise RuntimeError("s3cret") from exc


def _suppressed() -> None:
    try:
        int("s3cret")
    except ValueError:
        raise RuntimeError("s3cret") from None


def _group() -> None:
    raise ExceptionGroup("s3cret", [_caught(_chained), KeyError("s3cret")])


def _cycle() -> None:
    first, second = ValueError("s3cret"), KeyError("s3cret")
    first.__cause__, second.__cause__ = second, first
    raise first


@pytest.mark.parametrize(
    ("action", "types"),
    [
        (_chained, ["builtins.ValueError", "builtins.RuntimeError"]),
        (_suppressed, ["builtins.RuntimeError"]),
        (
            _group,
            [
                "builtins.ExceptionGroup",
                "builtins.ValueError",
                "builtins.RuntimeError",
                "builtins.KeyError",
            ],
        ),
        (_cycle, ["builtins.KeyError", "builtins.ValueError"]),
    ],
)
def test_types_and_places_without_messages(action: object, types: list[str]) -> None:
    text = traceback_without_messages(_caught(action))
    assert [line for line in text.splitlines() if line.startswith("builtins.")] == types
    assert "test_logging.py" in text
    # The source line may show a literal; no line with a message may.
    assert not [x for x in text.splitlines() if "Error: " in x or "Group: " in x]


async def test_engine_hides_parameters() -> None:
    engine = create_engine("postgresql+asyncpg://localhost/unused")
    assert engine.sync_engine.hide_parameters
    await engine.dispose()
