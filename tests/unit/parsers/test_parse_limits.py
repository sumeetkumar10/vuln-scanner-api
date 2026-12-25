"""Input limits (F8): a full-size upload can't keep the parser busy or fill the report.

Every hostile input here is as large as an upload can be (2 MiB). The time limits are CPU time and
several times what the parser needs, so they only fail if work isn't bounded any more. Coverage
can make the parser up to six times slower, so it is paused while the full-size uploads are timed.
``tests/integration/test_parse_limits.py`` checks the limits end to end.
"""

import json
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext

import pytest

from app.core.config import Settings
from app.core.errors import AppError, ManifestParseError, PayloadTooLargeError
from app.parsers.base import ParsedManifest
from app.parsers.registry import default_registry

UPLOAD = 2 * 1024 * 1024
ENTRIES = 30_000
LINE = 32_768
WARNINGS = 100

REQ, PKG, LOCK = "requirements.txt", "package.json", "package-lock.json"
TOO_MANY = "manifest has more than 30000 entries"
TOO_LONG = "requirement line, longer than 32768 characters"
DEEP_FOLDER = "/".join(["d"] * 500)


def _parse(content: str | bytes, filename: str = REQ) -> ParsedManifest:
    data = content if isinstance(content, bytes) else content.encode()
    return default_registry.parse(data, filename=filename)


@contextmanager
def _cpu_limit(seconds: float) -> Iterator[None]:
    """Fail if the block needs more CPU time. Coverage, if it is running, is paused meanwhile."""
    tracer = sys.gettrace()
    if tracer is not None:
        sys.settrace(None)
    start = time.process_time()
    try:
        yield
    finally:
        elapsed = time.process_time() - start
        if tracer is not None:
            sys.settrace(tracer)
    assert elapsed < seconds


def _fill(unit: str, start: str = "") -> str:
    return start + unit * ((UPLOAD - len(start)) // len(unit))


def _numbered(unit: Callable[[int], str]) -> str:
    """``unit(0),unit(1),...`` up to the upload size, with room for the JSON around it."""
    parts: list[str] = []
    size = 200
    while size < UPLOAD:
        parts.append(unit(len(parts)))
        size += len(parts[-1]) + 1
    return ",".join(parts[:-1])


def _lines(line: str) -> str:
    assert len(line) <= LINE
    return _fill(line + "\n")


def _repeat(start: str, unit: str, end: str = "", length: int = LINE) -> str:
    return start + unit * ((length - len(start) - len(end)) // len(unit)) + end


def _wildcards(length: int) -> str:
    text, i = "a==0.*", 1
    while len(text) + 20 < length:
        text += f",=={i}.*"
        i += 1
    return text


def _lock(packages: str) -> str:
    return f'{{"lockfileVersion":3,"packages":{{{packages}}}}}'


def _pairs(count: int) -> str:
    return ",".join(f'"p{i}":"1"' for i in range(count))


HASH = "--hash=sha256:" + "0" * 64

# (id, file name, content, error, expected part of the message)
type Case = tuple[str, str, Callable[[], str], type[AppError], str]

FULL_SIZE: list[Case] = [
    ("pins", REQ, lambda: _fill("a==1\n"), PayloadTooLargeError, TOO_MANY),
    ("includes", REQ, lambda: _fill("-r a\n"), PayloadTooLargeError, TOO_MANY),
    ("unknown-options", REQ, lambda: _fill("-x\n"), PayloadTooLargeError, TOO_MANY),
    ("nameless-urls", REQ, lambda: _fill("./a\n"), PayloadTooLargeError, TOO_MANY),
    ("options-one-line", REQ, lambda: _fill(" -x", "-x"), ManifestParseError, TOO_LONG),
    (
        "options-long-lines",
        REQ,
        lambda: _lines(_repeat("-x", " -x")),
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "words-long-lines",
        REQ,
        lambda: _lines(_repeat("--pre", " a")),
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "extras-one-line",
        REQ,
        lambda: _repeat("a[", "x,", "x]==1", UPLOAD),
        ManifestParseError,
        TOO_LONG,
    ),
    (
        "extras-long-lines",
        REQ,
        lambda: _lines(_repeat("a[", "x,", "x]==1")),
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "markers-one-line",
        REQ,
        lambda: _fill(" and os_name=='a'", "a==1;os_name=='a'"),
        ManifestParseError,
        TOO_LONG,
    ),
    (
        "markers-long-lines",
        REQ,
        lambda: _lines(_repeat("a==1;os_name=='a'", " and os_name=='a'")),
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "markers-in-parentheses",
        REQ,
        lambda: _lines("a==1;" + "(" * 140 + "os_name=='a'" + ")" * 140),
        PayloadTooLargeError,
        TOO_MANY,
    ),
    ("wildcards-long-lines", REQ, lambda: _lines(_wildcards(LINE)), PayloadTooLargeError, TOO_MANY),
    ("continued-line", REQ, lambda: _fill("a\\\n"), ManifestParseError, TOO_LONG),
    (
        "exact",
        PKG,
        lambda: f'{{"dependencies":{{{_numbered(lambda i: f'"{i}":"1.0.0"')}}}}}',
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "ranges",
        PKG,
        lambda: f'{{"dependencies":{{{_numbered(lambda i: f'"{i}":"^"')}}}}}',
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "installed",
        LOCK,
        lambda: _lock(_numbered(lambda i: f'"node_modules/{i}":{{"version":"1.0.0"}}')),
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "leftover-folders",
        LOCK,
        lambda: _lock(_numbered(lambda i: f'"{i}":{{}}')),
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "declared-by-the-root",
        LOCK,
        lambda: _lock(f'"":{{"dependencies":{{{_numbered(lambda i: f'"{i}":"1"')}}}}}'),
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "declared-in-a-deep-workspace",
        LOCK,
        lambda: _lock(
            f'"":{{"workspaces":["**"]}},"{DEEP_FOLDER}":{{"dependencies":{{{_pairs(130_000)}}}}}'
        ),
        PayloadTooLargeError,
        TOO_MANY,
    ),
    (
        "sniffed-lockfile",
        "unknown.json",
        lambda: _lock(_numbered(lambda i: f'"{i}":{{}}')),
        PayloadTooLargeError,
        TOO_MANY,
    ),
]


@pytest.mark.parametrize(
    ("filename", "make", "error", "message"),
    [case[1:] for case in FULL_SIZE],
    ids=[f"{case[1]}-{case[0]}" for case in FULL_SIZE],
)
def test_full_size_hostile_upload_is_refused_quickly(
    filename: str, make: Callable[[], str], error: type[AppError], message: str
) -> None:
    content = make().encode()
    assert 0.7 * UPLOAD < len(content) <= UPLOAD
    with _cpu_limit(1.5), pytest.raises(error) as excinfo:
        _parse(content, filename)
    assert message in excinfo.value.detail
    assert len(excinfo.value.detail) < 300


@pytest.mark.parametrize("line", ["\n", " \n", "#\n", " # a\n"], ids=repr)
def test_full_size_file_without_requirements_is_fast(line: str) -> None:
    content = _fill(line)
    with _cpu_limit(1.5):
        result = _parse(content)
    assert result.dependencies == []
    assert result.warnings == [f"no dependencies found in this {REQ}, so nothing was checked"]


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
        with pytest.raises(error) if error else nullcontext(), _cpu_limit(limit):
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
    with _cpu_limit(60):
        pass
    assert calls == []


def test_settings_have_the_documented_defaults() -> None:
    settings = Settings(_env_file=None)
    assert settings.max_manifest_entries == ENTRIES
    assert settings.max_requirement_line_length == LINE
    assert settings.max_warnings_per_scan == WARNINGS


# ------------------------------------------------------------------ entries: at the limit, one over


def _requirement_entries(count: int) -> str:
    return "a==1\n" * count  # all the same: counted before deduplication


def _option_entries(count: int) -> str:
    lines, rest = divmod(count, 100)  # a requirement and 99 options
    return ("a==1" + " --hash=x" * 99 + "\n") * lines + "a==1\n" * rest


def _part_entries(count: int) -> str:
    lines, rest = divmod(count, 10)
    line = (
        "a[x,y]==1,!=2; (os_name == 'a' and os_name == 'b') or (os_name == 'c' or os_name == 'd')"
    )
    # 1 requirement, 2 commas, 2 parentheses, 1 "and", 2 "or", and two options
    return f"{line} --hash=x --pre\n" * lines + "a==1\n" * rest


def _package_entries(count: int) -> str:
    sections = ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies")
    each = dict.fromkeys((f"p{i}" for i in range(count // 4)), "1.0.0")  # the same in each section
    data = {section: dict(each) for section in sections}
    data["devDependencies"] |= dict.fromkeys((f"q{i}" for i in range(count % 4)), "1.0.0")
    return json.dumps(data)


def _lockfile_entries(count: int) -> str:
    packages: dict[str, object] = {
        "": {"workspaces": ["w"], "dependencies": {"p0": "1", "p1": "1"}},
        "w": {"devDependencies": {"p0": "1", "p1": "1"}, "optionalDependencies": {"p2": "1"}},
    }
    packages |= {f"node_modules/p{i}": {"version": "1.0.0"} for i in range(count - 7)}
    return json.dumps({"lockfileVersion": 3, "packages": packages})


ENTRY_MAKERS = [
    pytest.param(REQ, _requirement_entries, 1, id="requirements"),
    pytest.param(REQ, _option_entries, 1, id="options"),
    pytest.param(REQ, _part_entries, 1, id="parts"),
    pytest.param(PKG, _package_entries, ENTRIES // 4, id="package.json"),
    pytest.param(LOCK, _lockfile_entries, ENTRIES - 7, id="package-lock.json"),
]


@pytest.mark.parametrize(("filename", "make", "dependencies"), ENTRY_MAKERS)
def test_entry_limit_is_inclusive(
    filename: str, make: Callable[[int], str], dependencies: int
) -> None:
    result = _parse(make(ENTRIES), filename)
    assert len(result.dependencies) == dependencies
    assert result.warnings == []
    with pytest.raises(PayloadTooLargeError, match=TOO_MANY):
        _parse(make(ENTRIES + 1), filename)


def test_parsing_stops_at_the_limit() -> None:
    """The invalid line after the limit is never reached."""
    with pytest.raises(PayloadTooLargeError, match=TOO_MANY):
        _parse("a==1\n" * (ENTRIES + 1) + "not valid!!\n")


def test_comments_blank_lines_and_option_values_are_not_entries() -> None:
    text = "# note\n\n" * ENTRIES + "a==1 --hash x --hash y\n" * (ENTRIES // 3)
    assert len(_parse(text).dependencies) == 1


def test_metadata_of_installed_packages_is_not_counted() -> None:
    """Their declared dependencies aren't checked, so they aren't entries."""
    entry = {"version": "1.0.0", "dependencies": {f"d{i}": "1" for i in range(100)}}
    packages = {f"node_modules/p{i}": entry for i in range(400)}
    result = _parse(json.dumps({"lockfileVersion": 3, "packages": packages}), LOCK)
    assert len(result.dependencies) == 400


def test_full_size_file_of_real_hashes_is_accepted() -> None:
    """The entry limit leaves room for the most sha256 hashes that fit in an upload."""
    block = "".join(f"p{{}}==1.0.0 \\\n{f'    {HASH} \\\n' * 19}    {HASH}\n")
    text, i = "", 0
    while len(text) + len(block) + 5 < UPLOAD:
        text += block.format(i)
        i += 1
    with _cpu_limit(1.5):
        result = _parse(text)
    assert len(result.dependencies) == i > 1_000
    assert result.warnings == []


# ------------------------------------------------------------------ line length


@pytest.mark.parametrize(
    ("start", "end"),
    [("a==1 --find-links=", ""), ("a==1 \\\n--find-links=", ""), ("a==1 --find-links=", " # note")],
    ids=["one-line", "continued", "comment"],
)
def test_line_limit_is_inclusive(start: str, end: str) -> None:
    room = LINE - len(start.replace("\\\n", ""))
    [dep] = _parse(f"six==1\\\n6\n{start}{'x' * room}{end}\n").dependencies[1:]
    assert (dep.name, dep.version) == ("a", "1")
    with pytest.raises(ManifestParseError, match=rf"^line 3: invalid {TOO_LONG}"):
        _parse(f"six==1\\\n6\n{start}{'x' * (room + 1)}{end}\n")


def test_line_with_hundreds_of_hashes_is_accepted() -> None:
    [dep] = _parse("a==1" + f" \\\n    {HASH}" * 380).dependencies
    assert dep.version == "1"


def test_long_comment_is_accepted() -> None:
    assert len(_parse("# " + "x" * 100_000 + "\na==1 # " + "x" * 100_000).dependencies) == 1


def test_wildcard_specifiers_take_linear_time() -> None:
    line = _wildcards(LINE)
    start = time.process_time()
    [dep] = _parse(line).dependencies
    assert time.process_time() - start < 0.3
    assert (dep.unverifiable_reason or "").startswith("wildcard version ==")


@pytest.mark.parametrize(
    ("spec", "version", "reason"),
    [
        ("==1.0,==1.*", "1.0", None),
        ("==1.*,==2.*", None, "wildcard version =="),
        ("==1.0,===1.0,==1.*", None, "conflicting exact specifiers"),
        (">=1,<2", None, "version range <2,>=1"),
    ],
)
def test_wildcards_mixed_with_exact_versions(
    spec: str, version: str | None, reason: str | None
) -> None:
    [dep] = _parse(f"a{spec}").dependencies
    assert dep.version == version
    assert (dep.unverifiable_reason or "").startswith(reason or "")


# ------------------------------------------------------------------ warnings


@pytest.mark.parametrize(
    ("filename", "make"),
    [
        (REQ, lambda n: "a==1\n" + "".join(f"-r {i}\n" for i in range(n))),
        (REQ, lambda n: "a==1\n" + "-e.\n" * n),
        (REQ, lambda n: "a==1\n" + "./a\n" * n),
        (REQ, lambda n: "a==1 " + " ".join(f"-r {i}" for i in range(n))),
        (
            LOCK,
            lambda n: json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {"node_modules/a": {}} | {f"f{i}": {} for i in range(n)},
                }
            ),
        ),
    ],
    ids=["includes", "editables", "urls", "one-line", "leftover-folders"],
)
def test_warning_limit_is_inclusive(filename: str, make: Callable[[int], str]) -> None:
    result = _parse(make(WARNINGS), filename)
    assert (len(result.warnings), result.omitted_warnings) == (WARNINGS, 0)
    more = _parse(make(WARNINGS + 7), filename)
    assert (more.warnings, more.omitted_warnings) == (result.warnings, 7)


def test_repeated_option_on_one_line_is_one_warning() -> None:
    result = _parse("a==1" + " -x" * 10_000)
    assert result.warnings == ["line 1: ignored unknown option '-x'"]
    assert result.omitted_warnings == 0


def test_nothing_checked_warning_is_kept_over_the_limit() -> None:
    result = _parse("-r a\n" * 5_000)
    assert len(result.warnings) == WARNINGS + 1
    assert result.warnings[-1].endswith("so nothing was checked")
    assert result.omitted_warnings == 5_000 - WARNINGS


def test_lockfile_scan_wide_warnings_are_kept_over_the_limit() -> None:
    packages: dict[str, object] = {"": {"workspaces": ["{a,b}/*"]}}
    packages |= {f"f{i}": {} for i in range(500)}
    packages["node_modules/a"] = {
        "version": "1.0.0",
        "resolved": "https://x.example/b/-/b-1.0.0.tgz",
    }
    result = _parse(json.dumps({"lockfileVersion": 3, "packages": packages}), LOCK)
    assert result.omitted_warnings == 400
    assert len(result.warnings) == WARNINGS + 3
    text = "\n".join(result.warnings[WARNINGS:])
    assert "some 'workspaces' patterns are unsupported" in text
    assert "is for a different package or version" in text
    assert "isn't a standard https npm registry URL" in text


@pytest.mark.parametrize(
    ("filename", "content", "end"),
    [
        (REQ, "a==1\n-r " + "x" * 30_000, "' (only the uploaded file is scanned)"),
        (
            LOCK,
            json.dumps({"lockfileVersion": 3, "packages": {"x" * 1_000_000: {}}}),
            "neither a workspace nor the target of a link",
        ),
        (
            LOCK,
            json.dumps(
                {"lockfileVersion": 3, "packages": {"x" * 1_000_000 + "/node_modules/": {}}}
            ),
            "skipped entry without a package name",
        ),
    ],
    ids=["include", "folder", "no-name"],
)
def test_warning_echoes_little_input_and_stays_complete(
    filename: str, content: str, end: str
) -> None:
    warning = _parse(content, filename).warnings[0]
    assert "x" * 200 + "..." in warning
    assert warning.endswith(end)
    assert len(warning) < 400
