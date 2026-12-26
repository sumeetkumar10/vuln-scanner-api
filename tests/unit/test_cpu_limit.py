"""The time limit used by the timed tests always starts coverage again."""

import sys
from contextlib import nullcontext

import pytest

from tests.cpu_limit import cpu_limit


@pytest.mark.parametrize(
    ("limit", "error"),
    [(60, None), (60, ValueError), (0, AssertionError)],
    ids=["passes", "block-fails", "too-slow"],
)
def test_cpu_limit_always_starts_coverage_again(
    limit: float, error: type[Exception] | None
) -> None:
    def tracer(*_: object) -> None:
        pass

    during: object = tracer
    coverage = sys.gettrace()
    sys.settrace(tracer)
    try:
        with pytest.raises(error) if error else nullcontext(), cpu_limit(limit):
            during = sys.gettrace()
            if error is ValueError:
                raise ValueError
        after = sys.gettrace()
    finally:
        sys.settrace(coverage)
    assert during is None
    assert after is tracer


def test_cpu_limit_does_nothing_to_tracing_without_coverage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[object] = []
    monkeypatch.setattr(sys, "gettrace", lambda: None)
    monkeypatch.setattr(sys, "settrace", calls.append)
    with cpu_limit(60):
        pass
    assert calls == []
