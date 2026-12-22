"""WorkspaceMatcher: when unsure it must answer False, so the link is reported."""

import time

import pytest

from app.parsers.npm_workspaces import (
    MAX_PATH_LENGTH,
    MAX_PATTERN_LENGTH,
    MAX_WILDCARD_PATTERNS,
    WorkspaceMatcher,
)


@pytest.mark.parametrize(
    ("patterns", "folder"),
    [
        (["packages/*"], "packages/ui"),
        (["./packages/*"], "packages/ui"),
        (["/packages/*"], "packages/ui"),
        (["packages/*/"], "packages/ui"),
        (["packages/ui"], "packages/ui"),
        (["packages/u?"], "packages/ui"),
        (["packages/u*-*x"], "packages/ui-a-bx"),
        (["packages/**"], "packages/ui"),
        (["packages/**"], "packages/a/b/c"),
        (["**/ui"], "ui"),
        (["a/**/ui"], "a/b/c/ui"),
        (["libs/**/*"], "libs/a/b"),
        ([".tools"], ".tools"),
        (["other", "packages/*"], "packages/ui"),
        (["*/*", "!packages/t"], "packages/ui"),
    ],
)
def test_workspace_folders(patterns: list[str], folder: str) -> None:
    assert WorkspaceMatcher(patterns).matches(folder)
    assert WorkspaceMatcher({"packages": patterns}).matches(folder)


@pytest.mark.parametrize(
    ("patterns", "folder"),
    [
        (["packages/*"], "vendor/lodash"),
        (["packages/*"], "packages/ui/vendor/lodash"),
        (["packages/*"], "packages"),
        (["packages/**"], "packages"),
        (["packages/*"], "packages/.hidden"),
        (["**"], "a/.hidden/b"),
        (["**"], "../outside"),
        (["**"], "a/node_modules/b"),
        (["**"], ""),
        (["*/*", "!packages/t"], "packages/t"),
        (["packages/t", "!packages/*"], "packages/t"),
        # Hidden folders: negated patterns still count.
        ([".tools", "!.tools"], ".tools"),
        ([".tools", "!*"], ".tools"),
        (["packages/.x", "!packages/**"], "packages/.x"),
        # Unsupported syntax: not guessed.
        (["{packages,libs}/*"], "packages/ui"),
        (["packages/[tu]"], "packages/u"),
        (["packages/@(t|u)"], "packages/u"),
        (["#ui"], "#ui"),
        (["!!packages/*"], "packages/ui"),
        # An unsupported negated pattern might exclude anything.
        (["packages/*", "!packages/{t,u}"], "packages/ui"),
        (["packages/*", "!"], "packages/ui"),
        ([], "packages/ui"),
        ([1, None], "packages/ui"),
    ],
)
def test_other_folders(patterns: list[object], folder: str) -> None:
    assert not WorkspaceMatcher(patterns).matches(folder)


@pytest.mark.parametrize("workspaces", [None, "packages/*", 5, {}, {"packages": "x"}])
def test_missing_or_malformed_workspaces_match_nothing(workspaces: object) -> None:
    assert not WorkspaceMatcher(workspaces).matches("packages/ui")


# ------------------------------------------------------------------ limits


def test_limits_are_inclusive_and_over_them_nothing_matches() -> None:
    name = "a" * (MAX_PATTERN_LENGTH - 1)
    assert WorkspaceMatcher([name + "*"]).matches(name)
    assert not WorkspaceMatcher([name + "a*"]).matches(name + "a")

    path = "a/" * ((MAX_PATH_LENGTH - 1) // 2) + "bb"
    assert len(path) == MAX_PATH_LENGTH
    assert WorkspaceMatcher(["**"]).matches(path)
    assert not WorkspaceMatcher(["**"]).matches(path + "b")

    many = [f"p{i}/*" for i in range(MAX_WILDCARD_PATTERNS)]
    assert WorkspaceMatcher(many).matches("p1/x")
    assert not WorkspaceMatcher([*many, "q/*"]).matches("p1/x")


def test_plain_folders_are_not_limited_in_number() -> None:
    matcher = WorkspaceMatcher([f"packages/p{i}" for i in range(5_000)])
    assert all(matcher.matches(f"packages/p{i}") for i in range(5_000))


def test_too_long_negated_pattern_matches_nothing() -> None:
    assert not WorkspaceMatcher(["a/*", "!" + "b" * 1_000 + "*"]).matches("a/x")


def test_step_budget_is_shared_and_then_nothing_matches() -> None:
    matcher = WorkspaceMatcher(["packages/*", "x*x*x*x"])
    assert matcher.matches("packages/ui")
    results = [matcher.matches("x" * 500 + f"{i}y") for i in range(20_000)]
    assert not any(results)
    assert not matcher.matches("packages/ui2")


@pytest.mark.parametrize(
    ("pattern", "folder"),
    [
        pytest.param("**/a/" * 200_000 + "b", "a/" * 500 + "c", id="many-globstars-too-long"),
        pytest.param("**/a/" * 50 + "b", "a/" * 500 + "c", id="many-globstars"),
        pytest.param("*a" * 500_000 + "b", "a" * 1_000, id="many-stars-too-long"),
        pytest.param("*a" * 120 + "b", "a" * 1_000, id="many-stars"),
        pytest.param("*" + "a" * 250 + "b", "a" * 1_020 + "c", id="long-almost-match"),
        pytest.param("*" + "a" * 500_000 + "b", "a" * 1_000_000, id="both-huge"),
        pytest.param("**", "a/" * 500_000 + "b", id="huge-path"),
        pytest.param("**/" + "*a" * 100 + "b", "/".join(["a" * 100] * 10), id="stars-in-globstar"),
    ],
)
def test_hostile_patterns_stay_fast(pattern: str, folder: str) -> None:
    start = time.process_time()
    matcher = WorkspaceMatcher([pattern] * 50)
    # Different folders, so that remembering a result can't hide the cost.
    assert not any(matcher.matches(f"{folder}{i}") for i in range(1_000))
    assert time.process_time() - start < 0.5


def test_answer_for_a_folder_does_not_change_when_steps_run_out() -> None:
    # The parser asks once for the link and once for the folder entry. A skipped link whose
    # folder later stopped matching would leave the workspace's dependencies unchecked.
    matcher = WorkspaceMatcher(["packages/*", "x*x*x*x"])
    assert matcher.matches("packages/ui")
    for i in range(20_000):
        matcher.matches("x" * 500 + f"{i}y")
    assert not matcher.matches("packages/other")  # steps are used up
    assert matcher.matches("packages/ui")


@pytest.mark.parametrize(
    ("workspaces", "folder", "incomplete"),
    [
        (None, "a/b", False),
        ({}, "a/b", False),
        (["a/*", "!a/c"], "a/b", False),
        (["a/*"], "vendor/x", False),
        ("a/*", "a/b", True),  # not a list
        ([5], "a/b", True),
        (["{a,b}/*"], "a/b", True),
        (["a" * (MAX_PATTERN_LENGTH + 1)], "a/b", True),
        ([f"p{i}/*" for i in range(MAX_WILDCARD_PATTERNS + 1)], "a/b", True),
        (["a/**"], "a/" + "b" * MAX_PATH_LENGTH, True),
        (["a/*", "!a/b", "a/b"], "a/b", True),  # npm adds a/b back; this doesn't
    ],
)
def test_incomplete_says_that_workspaces_may_be_missed(
    workspaces: object, folder: str, incomplete: bool
) -> None:
    matcher = WorkspaceMatcher(workspaces)
    matcher.matches(folder)
    assert matcher.incomplete is incomplete


def test_running_out_of_steps_is_incomplete() -> None:
    matcher = WorkspaceMatcher(["x*x*x*x"])
    assert not matcher.incomplete
    for i in range(1_000):
        matcher.matches("x" * 500 + f"{i}y")
    assert matcher.incomplete
