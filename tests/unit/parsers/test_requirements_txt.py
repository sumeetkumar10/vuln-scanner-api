import time

import pytest

from app.core.errors import ManifestParseError
from app.parsers.base import Ecosystem, PinStatus
from app.parsers.requirements_txt import RequirementsTxtParser
from tests.unit.parsers.conftest import ManifestLoader

parser = RequirementsTxtParser()


@pytest.mark.parametrize(
    ("line", "name", "version"),
    [
        ("requests==2.31.0", "requests", "2.31.0"),
        ("Django_REST.framework==3.14.0", "django-rest-framework", "3.14.0"),
        ("urllib3===1.26.18", "urllib3", "1.26.18"),
        ("pydantic[email]==2.5.2", "pydantic", "2.5.2"),
        ('numpy==1.24.4; python_version < "3.9"', "numpy", "1.24.4"),
        ("flask == 3.0.0", "flask", "3.0.0"),
        ("jinja2==3.1.2,!=3.1.1", "jinja2", "3.1.2"),
        ("pkg==1.0 --hash=sha256:abc --hash=sha256:def", "pkg", "1.0"),
    ],
)
def test_pinned(line: str, name: str, version: str) -> None:
    [dep] = parser.parse(line).dependencies
    assert (dep.normalized_name, dep.version, dep.pin_status) == (name, version, PinStatus.PINNED)
    assert dep.ecosystem is Ecosystem.PYPI
    assert dep.unverifiable_reason is None


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("celery>=5.3", "version range >=5.3"),
        ("attrs~=23.1", "version range ~=23.1"),
        ("click>=8.0,<9", "version range <9,>=8.0"),
        ("six", "no version specifier"),
        ("pytz==2023.*", "wildcard version ==2023.*"),
        ("a==1.0,==2.0", "conflicting exact specifiers"),
        ("mylib @ https://example.com/mylib-1.0.tar.gz", "direct URL reference"),
        ("https://example.com/x.zip#egg=thing", "URL or local path requirement"),
        ("./vendor/pkg#egg=vendored", "URL or local path requirement"),
        ("-e git+https://github.com/a/b.git#egg=b", "editable install from local path or VCS"),
        ("--editable=./local#egg=local", "editable install from local path or VCS"),
    ],
)
def test_unverifiable(line: str, reason: str) -> None:
    [dep] = parser.parse(line).dependencies
    assert dep.pin_status is PinStatus.UNVERIFIABLE
    assert dep.version is None
    assert dep.unverifiable_reason is not None
    assert dep.unverifiable_reason.startswith(reason)


@pytest.mark.parametrize(
    ("line", "warning"),
    [
        ("-r base.txt", "skipped include 'base.txt'"),
        ("--requirement=dev.txt", "skipped include 'dev.txt'"),
        ("-c constraints.txt", "skipped include 'constraints.txt'"),
        ("-e ./local", "skipped editable install without #egg= name"),
        ("https://example.com/thing-1.0-py3-none-any.whl", "skipped URL or path requirement"),
    ],
)
def test_skipped_with_warning(line: str, warning: str) -> None:
    result = parser.parse(line)
    assert result.dependencies == []
    assert len(result.warnings) == 1
    assert warning in result.warnings[0]


@pytest.mark.parametrize(
    "text",
    [
        "--index-url https://pypi.org/simple",
        "--extra-index-url=https://x",
        "--pre",
        "# just a comment",
        "",
        "   \n\n",
    ],
)
def test_ignored_lines(text: str) -> None:
    result = parser.parse(text)
    assert result.dependencies == []
    assert result.warnings == []


def test_comments_and_continuations() -> None:
    text = "pkg==1.0 \\\n    --hash=sha256:abc \\\n    --hash=sha256:def  # pinned\nother==2.0\n"
    deps = parser.parse(text).dependencies
    assert [(d.name, d.version, d.source) for d in deps] == [
        ("pkg", "1.0", "line 1"),
        ("other", "2.0", "line 4"),
    ]
    assert deps[0].raw_spec == "pkg==1.0"


@pytest.mark.parametrize(
    ("text", "raw_spec", "version"),
    [
        ("pkg==1.0 # c", "pkg==1.0", "1.0"),
        ("pkg==1.0    # c", "pkg==1.0", "1.0"),
        ("pkg==1.0\t# c", "pkg==1.0", "1.0"),
        ("pkg==1.0 \t \t# c # d", "pkg==1.0", "1.0"),
        ("\t # c\npkg==1.0", "pkg==1.0", "1.0"),
        ("pkg==1.0 --hash=sha256:a", "pkg==1.0", "1.0"),
        ("pkg==1.0    --hash=sha256:a", "pkg==1.0", "1.0"),
        ("pkg==1.0\t--hash=sha256:a", "pkg==1.0", "1.0"),
        ("pkg==1.0 \t -C \t x=y \t # c", "pkg==1.0", "1.0"),
        ("pkg \t ==  1.0", "pkg \t ==  1.0", "1.0"),
        # "#" without whitespace before it belongs to the URL.
        ("pkg @ https://x.test/a.zip#sha256=ab", "pkg @ https://x.test/a.zip#sha256=ab", None),
        ("https://x.test/a.zip#egg=pkg \t # c", "https://x.test/a.zip#egg=pkg", None),
        ("https://x.test/a.zip#egg=pkg  --hash=sha256:a", "https://x.test/a.zip#egg=pkg", None),
        ("-e git+https://x.test/a#egg=pkg\t# c", "-e git+https://x.test/a#egg=pkg", None),
        # "-" without whitespace before it belongs to the URL.
        ("https://x.test/a--b.zip#egg=pkg", "https://x.test/a--b.zip#egg=pkg", None),
    ],
)
def test_comment_and_option_stripping(text: str, raw_spec: str, version: str | None) -> None:
    [dep] = parser.parse(text).dependencies
    assert (dep.name, dep.raw_spec, dep.version) == ("pkg", raw_spec, version)


def test_long_whitespace_run_in_comment_stripping_is_linear() -> None:
    # An include line only goes through comment stripping. Quadratic backtracking took
    # seconds of CPU time here; linear matching takes milliseconds.
    start = time.process_time()
    result = parser.parse("-r a" + " " * 30_000 + "b")
    assert time.process_time() - start < 0.5
    assert len(result.warnings) == 1


def test_long_whitespace_run_in_option_stripping_is_linear() -> None:
    # A requirement line goes through comment stripping, then option stripping.
    start = time.process_time()
    with pytest.raises(ManifestParseError, match="line 1: invalid requirement"):
        parser.parse("a" + " " * 30_000 + "b")
    assert time.process_time() - start < 0.5


def test_url_fragment_hash_is_not_a_comment() -> None:
    [dep] = parser.parse("https://example.com/a.tar.gz#egg=thing").dependencies
    assert dep.name == "thing"


def test_trailing_continuation_at_eof() -> None:
    [dep] = parser.parse("pkg==1.0 \\").dependencies
    assert dep.version == "1.0"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            "# built from C:\\src\\\nDjango==3.2.0\n",
            [("Django", "3.2.0", "line 2")],
            id="comment",
        ),
        pytest.param(
            "six==1.16.0\n    # via foo \\\nDjango==3.2.0\n",
            [("six", "1.16.0", "line 1"), ("Django", "3.2.0", "line 3")],
            id="indented-comment",
        ),
        pytest.param(
            "# built from C:\\src\\\r\nDjango==3.2.0\r\n",
            [("Django", "3.2.0", "line 2")],
            id="comment-crlf",
        ),
        pytest.param(
            "six==1.16.0\r\n    # via foo \\\r\nDjango==3.2.0\r\n",
            [("six", "1.16.0", "line 1"), ("Django", "3.2.0", "line 3")],
            id="indented-comment-crlf",
        ),
        pytest.param(
            "six==1.16.0 \\\n    # via foo \\\nDjango==3.2.0\n",
            [("six", "1.16.0", "line 1"), ("Django", "3.2.0", "line 3")],
            id="comment-ends-continuation",
        ),
        pytest.param(
            "six==1.16.0\\\n# via foo\\\nDjango==3.2.0\n",
            [("six", "1.16.0", "line 1"), ("Django", "3.2.0", "line 3")],
            id="comment-ends-continuation-without-spaces",
        ),
        pytest.param(
            "Django==3.2.0\n# end \\",
            [("Django", "3.2.0", "line 1")],
            id="comment-at-eof",
        ),
        pytest.param(
            "Django==3.2.0 \\\n# end \\",
            [("Django", "3.2.0", "line 1")],
            id="comment-ends-continuation-at-eof",
        ),
    ],
)
def test_comment_line_never_continues(text: str, expected: list[tuple[str, str, str]]) -> None:
    result = parser.parse(text)
    assert [(d.name, d.version, d.source) for d in result.dependencies] == expected
    assert result.warnings == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            "Django\\\n==3.2.0\nsix==1.16.0\n",
            [("Django", "3.2.0", "line 1"), ("six", "1.16.0", "line 3")],
            id="requirement",
        ),
        pytest.param(
            "Django==3.2.0 \\\n  --hash=sha256:aa \\\n  --hash=sha256:bb\nsix==1.16.0\n",
            [("Django", "3.2.0", "line 1"), ("six", "1.16.0", "line 4")],
            id="hashes",
        ),
        # Not a comment line, so it continues and the comment swallows the next line. pip
        # doesn't install Django from this file either.
        pytest.param(
            "six==1.16.0 # note \\\nDjango==3.2.0\n",
            [("six", "1.16.0", "line 1")],
            id="trailing-comment",
        ),
    ],
)
def test_other_lines_still_continue(text: str, expected: list[tuple[str, str, str]]) -> None:
    deps = parser.parse(text).dependencies
    assert [(d.name, d.version, d.source) for d in deps] == expected


def test_invalid_line_raises_with_line_number() -> None:
    with pytest.raises(ManifestParseError, match=r"line 2: invalid requirement 'not valid!!'"):
        parser.parse("ok==1.0\nnot valid!!\n")


def test_fixture_file(manifest_text: ManifestLoader) -> None:
    result = parser.parse(manifest_text("requirements.txt"))
    pinned = {d.normalized_name: d.version for d in result.dependencies if d.version}
    assert pinned == {
        "django": "4.2.7",
        "requests": "2.31.0",
        "flask-login": "0.6.2",
        "urllib3": "1.26.18",
        "numpy": "1.24.4",
        "pydantic": "2.5.2",
    }
    unverifiable = {d.normalized_name for d in result.dependencies if d.version is None}
    assert unverifiable == {"celery", "attrs", "six", "pytz", "click", "localpkg", "mylib"}
    assert len(result.warnings) == 3  # -r, -c, nameless wheel URL
