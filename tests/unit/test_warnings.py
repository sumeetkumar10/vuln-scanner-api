"""The capped warning list (F8)."""

import pytest

from app.core.warnings import MAX_WARNING_LENGTH, WarningList


def test_limit_is_inclusive_and_the_rest_is_counted() -> None:
    warnings = WarningList(2)
    for i in range(5):
        warnings.add("line {}: {}", i, "x")
    assert list(warnings) == ["line 0: x", "line 1: x"]
    assert warnings.omitted == 3


def test_warnings_over_the_limit_are_never_built() -> None:
    class Unprintable:
        def __str__(self) -> str:
            raise AssertionError("a warning over the limit was built")

    warnings = WarningList(1)
    warnings.add("first")
    warnings.add("{}", Unprintable())
    assert (list(warnings), warnings.omitted) == (["first"], 1)
    with pytest.raises(AssertionError):
        WarningList(1).add("{}", Unprintable())


def test_scan_wide_warnings_ignore_the_limit() -> None:
    warnings = WarningList(1)
    warnings.add("a")
    warnings.add("b")
    warnings.add_scan_wide("nothing was checked")
    warnings.add("c")
    assert list(warnings) == ["a", "nothing was checked"]
    assert warnings.omitted == 2


def test_exact_duplicates_are_neither_repeated_nor_counted() -> None:
    warnings = WarningList(1)
    for _ in range(3):
        warnings.add("a")
        warnings.add_scan_wide("b")
    assert (list(warnings), warnings.omitted) == (["a", "b"], 0)


def test_text_is_shortened_and_braces_in_it_are_kept() -> None:
    warnings = WarningList(10)
    warnings.add("{}: skipped", "x{0}" + "y" * 500)
    warnings.add("no {parts}")
    warnings.add_scan_wide("z" * MAX_WARNING_LENGTH)
    warnings.add_scan_wide("w" * (MAX_WARNING_LENGTH + 1))
    first, second, third, fourth = warnings
    assert first == "x{0}" + "y" * 196 + "...: skipped"
    assert second == "no {parts}"
    assert third == "z" * MAX_WARNING_LENGTH
    assert fourth == "w" * MAX_WARNING_LENGTH + "..."


def test_stored_ends_with_the_number_left_out() -> None:
    warnings = WarningList(1, ["from the parser"])
    assert warnings.stored() == ["from the parser"]
    warnings.add("a")
    assert warnings.stored() == ["from the parser", "1 more warning not shown"]
    warnings.add("b")
    assert warnings.stored() == ["from the parser", "2 more warnings not shown"]
    assert WarningList(1, ["a"], omitted=4).stored() == ["a", "4 more warnings not shown"]
