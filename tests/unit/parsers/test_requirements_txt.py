import contextlib

import pytest

from app.core.errors import ManifestParseError
from app.parsers.base import Ecosystem, PinStatus
from app.parsers.registry import default_registry
from app.parsers.requirements_txt import RequirementsTxtParser
from tests.cpu_limit import cpu_limit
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


NO_NAME = "line 1: skipped URL or path requirement without #egg= name"


@pytest.mark.parametrize(
    "line",
    [
        ".",
        "..",
        ".[dev]",
        ".[dev, test]",
        ". ; python_version > '3.8'",
        ".\\pkgs",
        "pkgs/foo",
        "pkgs\\foo",
        "pkgs/foo/",
        "pkgs/foo[dev]",
        "pkgs/foo ; python_version > '3.8'",
        "vendor/foo-1.0.tar.bz2",
        "vendor/FOO-1.0.TBZ",
        # An archive in the same folder. Without the "+" these would be valid names.
        *(
            f"foo-1.0+cu118{end}"
            for end in (".zip", ".whl", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz")
        ),
        *(f"foo-1.0+cu118{end}" for end in (".tar.xz", ".txz", ".tar.lz", ".tlz", ".tar.lzma")),
    ],
)
def test_local_path_is_skipped_and_the_rest_is_kept(line: str) -> None:
    result = parser.parse(f"{line}\nrequests==2.19.0\n")
    assert [(d.name, d.version) for d in result.dependencies] == [("requests", "2.19.0")]
    assert result.warnings == [NO_NAME]


def test_local_path_with_egg_name_is_unverifiable() -> None:
    result = parser.parse("pkgs/foo#egg=foo")
    [dep] = result.dependencies
    assert (dep.name, dep.version, dep.raw_spec) == ("foo", None, "pkgs/foo#egg=foo")
    assert dep.unverifiable_reason == "URL or local path requirement"
    assert result.warnings == []


@pytest.mark.parametrize(
    "line",
    [
        "foo>=1/2",
        "foo=2.0/",
        "foo/bar==1.0",
        "foo/bar~=1.0",
        "foo/bar!",
        ".foo==1",
        "foo bar/baz",
        "foo (1/2)",
        "foo(/x)",
        "foo[/x]",
        "pkgs/foo[a/b]",
        "'pkgs/foo'",
        '"pkgs/foo"',
        "{{ pkgs/foo }}",
        "pkgs/foo ; nonsense",
        "HTTPS://host.example/a",
        "foo+cu118",
        "foo:bar",
        "foo-1.0+cu118.rar",
    ],
)
def test_line_that_only_resembles_a_path_is_still_invalid(line: str) -> None:
    with pytest.raises(ManifestParseError, match="line 1: invalid requirement"):
        parser.parse(line)


@pytest.mark.parametrize(
    "line",
    [
        "./TOKEN@github.com/org/repo",
        "org/TOKEN@github.com/repo",
        "user:TOKEN@github.com/org/repo",
        "github:TOKEN@org/repo",
        "https://TOKEN@github.com/org/repo",
        "pkgs/TOKEN",
        "pkgs/foo#TOKEN",
        "TOKEN+x.tar.bz2",
        ".[TOKEN]",
        "pkgs/foo ; python_version > 'TOKEN'",
    ],
)
def test_warning_shows_no_text_of_a_skipped_line(line: str) -> None:
    result = parser.parse(line)
    assert result.dependencies == []
    assert result.warnings == [NO_NAME]


@pytest.mark.parametrize(
    ("line", "raw_spec"),
    [
        ("org/TOKEN@github.com/repo#egg=foo", "***@github.com/repo#egg=foo"),
        ("org/TOKEN@a/TOKEN@github.com/repo#egg=foo", "***@github.com/repo#egg=foo"),
        (
            "org/TOKEN@github.com/repo ; python_version > '3'#egg=foo",
            "***@github.com/repo ; python_version > '3'#egg=foo",
        ),
        ("org/TOKEN@github.com/repo#egg=foo@v1", "***@v1"),  # the last "@", wherever it is
        ("org\\TOKEN@github.com/repo#egg=foo", "***@github.com/repo#egg=foo"),
        ("user:TOKEN@github.com/repo#egg=foo", "***@github.com/repo#egg=foo"),
        ("@scope/foo#egg=foo", "@scope/foo#egg=foo"),  # nothing in front of it
        ("pkgs/foo#egg=foo", "pkgs/foo#egg=foo"),
    ],
)
def test_text_before_the_last_at_of_a_path_is_hidden(line: str, raw_spec: str) -> None:
    for parse in (
        parser.parse,
        lambda t: default_registry.parse(
            t.encode(), filename="r.txt", format_name="requirements.txt"
        ),
    ):
        result = parse(line)
        [dep] = result.dependencies
        assert (dep.name, dep.version, dep.raw_spec) == ("foo", None, raw_spec)
        assert dep.unverifiable_reason == "URL or local path requirement"
        assert result.warnings == []


@pytest.mark.parametrize(
    "line", ["./vendor/pkg@v1#egg=foo", "/srv/a@b/pkg#egg=foo", "a/b@c.whl#egg=foo"]
)
def test_paths_that_were_accepted_before_keep_their_text(line: str) -> None:
    [dep] = parser.parse(line).dependencies
    assert (dep.name, dep.raw_spec) == ("foo", line)


def test_token_before_a_host_is_read_as_a_package_name() -> None:
    """As in pip: "name@url" is a valid requirement, so the line isn't skipped (see the README)."""
    result = parser.parse("TOKEN@github.com/org/repo")
    [dep] = result.dependencies
    assert (dep.name, dep.version) == ("TOKEN", None)
    assert dep.unverifiable_reason == "direct URL reference"
    assert result.warnings == []


@pytest.mark.parametrize(
    ("line", "name", "version"),
    [
        *((f"foo-1.0{end}", f"foo-1.0{end}", None) for end in (".zip", ".whl", ".tar.bz2")),
        ("foo.tgz==1.0", "foo.tgz", "1.0"),
        ("foo @ pkgs/foo", "foo", None),
        ("foo@./pkgs/foo", "foo", None),
        ("foo @ file:///pkgs/foo-1.0.zip", "foo", None),
        ("foo==1.0 ; platform_version == 'a/b'", "foo", "1.0"),
        ("foo[a.b]==1.0", "foo", "1.0"),
    ],
)
def test_valid_requirement_that_resembles_a_path_is_kept(
    line: str, name: str, version: str | None
) -> None:
    result = parser.parse(line)
    assert [(d.name, d.version) for d in result.dependencies] == [(name, version)]
    assert result.warnings == []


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
    with cpu_limit(0.5):
        result = parser.parse('-r "a' + " " * 30_000 + 'b"')
    assert len(result.warnings) == 1


def test_long_whitespace_run_in_option_stripping_is_linear() -> None:
    # A requirement line goes through comment stripping, then option stripping.
    with cpu_limit(0.5), pytest.raises(ManifestParseError, match="line 1: invalid requirement"):
        parser.parse("a" + " " * 30_000 + "b")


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


BASE = "line 1: skipped include 'base.txt' (only the uploaded file is scanned)"
CONS = "line 1: skipped include 'cons.txt' (only the uploaded file is scanned)"
MY_BASE = "line 1: skipped include 'my base.txt' (only the uploaded file is scanned)"
EXTRA_TEXT = "line 1: ignored extra text after options"
FOO = "git+https://x.test/a#egg=foo"


@pytest.mark.parametrize(
    ("text", "names", "warnings"),
    [
        # Includes: separate, attached and "=" forms, long and short.
        ("-r base.txt", [], [BASE]),
        ("-rbase.txt", [], [BASE]),
        ("-r=base.txt", [], [BASE]),
        ("--requirement base.txt", [], [BASE]),
        ("--requirement=base.txt", [], [BASE]),
        ("-c cons.txt", [], [CONS]),
        ("-ccons.txt", [], [CONS]),
        ("-c=cons.txt", [], [CONS]),
        ("--constraint cons.txt", [], [CONS]),
        ("--constraint=cons.txt", [], [CONS]),
        # Editables.
        (f"-e {FOO}", ["foo"], []),
        (f"-e{FOO}", ["foo"], []),
        (f"-e={FOO}", ["foo"], []),
        (f"--editable {FOO}", ["foo"], []),
        (f"--editable={FOO}", ["foo"], []),
        ("-e.", [], ["line 1: skipped editable install without #egg= name"]),
        # Unambiguous prefixes of long options work in pip; it rejects ambiguous ones.
        ("--requirem base.txt", [], [BASE]),
        ("--cons=cons.txt", [], [CONS]),
        (f"--ed {FOO}", ["foo"], []),
        ("--req base.txt", [], ["line 1: ignored ambiguous option '--req'"]),
        ("--con=cons.txt", [], ["line 1: ignored ambiguous option '--con'"]),
        # Several options on one line.
        ("--pre -r base.txt", [], [BASE]),
        ("--index-url https://x.test -r base.txt", [], [BASE]),
        ("-ihttps://x.test -rbase.txt", [], [BASE]),
        ("-r base.txt -r cons.txt", [], [BASE, CONS]),
        (f"-r base.txt -e {FOO}", ["foo"], [BASE]),
        (f"-e {FOO} -e git+https://x.test/b#egg=bar", ["foo", "bar"], []),
        # Quotes, tabs and continuations.
        ('-r "my base.txt"', [], [MY_BASE]),
        ("--requirement='my base.txt'", [], [MY_BASE]),
        ("-r my\\ base.txt", [], [MY_BASE]),
        ("-r\tbase.txt", [], [BASE]),
        ("--pre\t-r\tbase.txt", [], [BASE]),
        ("--pre \\\n  -r base.txt", [], [BASE]),
        ("-r \\\nbase.txt", [], [BASE]),
        # After a requirement.
        ("six==1 -r base.txt", ["six"], [BASE]),
        ("six==1\t-rbase.txt", ["six"], [BASE]),
        (f"six==1 -e {FOO}", ["six"], ["line 1: ignored editable install after a requirement"]),
        ("six==1 --hash=sha256:a other==2", ["six"], [EXTRA_TEXT]),
        # Text that belongs to no option.
        ("--pre six==1", [], [EXTRA_TEXT]),
        ("-- six==1", [], [EXTRA_TEXT]),
        ("-r base.txt six==1 seven==1", [], [BASE, EXTRA_TEXT]),
        # Malformed options, which pip rejects.
        ("-r", [], ["line 1: ignored option '-r' without a value"]),
        ("--index-url", [], ["line 1: ignored option '--index-url' without a value"]),
        ("--pre=x", [], ["line 1: ignored option '--pre', which takes no value"]),
        ('--pre -r "base.txt', [], ["line 1: ignored options with unbalanced quotes"]),
        ("-", [], [EXTRA_TEXT]),
    ],
)
def test_option_lines_are_never_silent(text: str, names: list[str], warnings: list[str]) -> None:
    result = parser.parse(text)
    assert [d.name for d in result.dependencies] == names
    assert sorted(result.warnings) == sorted(warnings)


@pytest.mark.parametrize(
    ("text", "option"),
    [
        ("--token=s3cret", "--token"),
        ("--token s3cret", "--token"),
        ("--token:s3cret", "--token"),
        ("--token='s3cret x'", "--token"),
        ("-xs3cret", "-x"),
        ("-x s3cret", "-x"),
        ("six==1 --token=s3cret", "--token"),
        ("--" + "a" * 100, "--" + "a" * 40),
    ],
)
def test_unknown_option_warning_never_shows_the_value(text: str, option: str) -> None:
    assert parser.parse(text).warnings == [f"line 1: ignored unknown option '{option}'"]


@pytest.mark.parametrize(
    "text",
    [
        "-i https://x.test",
        "-ihttps://x.test",
        "--index-url https://x.test",
        "--pypi-url=https://x.test",
        "--extra-index-url=https://x.test",
        "--extra https://x.test",
        "--no-index",
        "-f ./wheels",
        "--find-links ./wheels",
        "--no-binary :all:",
        "--only-binary=:all:",
        "--prefer-binary",
        "--require-hashes",
        "--no-require-hashes",
        "--pre",
        "--all-releases six",
        "--only-final six",
        "--trusted-host x.test",
        "--use-feature=fast-deps",
        "--hash=sha256:a",
        "--pre --no-index --find-links './my wheels'",
        "six==1 --hash=sha256:a --hash sha256:b",
        "six==1 -C a=b --config-settings='a=b c'",
    ],
)
def test_harmless_options_give_no_warning(text: str) -> None:
    result = parser.parse(text)
    assert result.warnings == []
    assert [d.name for d in result.dependencies] == (["six"] if text.startswith("six") else [])


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("-r " + "a" * 1_000_000, id="long-value"),
        pytest.param('-r "' + "a\\\\" * 300_000 + '"', id="long-quoted-value"),
        pytest.param('-r "' + "a" * 1_000_000, id="unbalanced-quote"),
        pytest.param("--pre " + "'a'" * 75_000, id="many-quoted-parts"),
        pytest.param("--pre " + "\\" * 199_999, id="many-backslashes"),
        pytest.param("--pre" + " " * 1_000_000 + "-r base.txt", id="spaces"),
        pytest.param("--" + "a" * 1_000_000, id="long-name"),
        pytest.param("--pre" + " --pre" * 20_000, id="many-options"),
        pytest.param("six==1" + " -" * 100_000 + "r", id="many-dashes"),
    ],
)
def test_long_option_lines_are_linear(text: str) -> None:
    with cpu_limit(0.5), contextlib.suppress(ManifestParseError):
        parser.parse(text)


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
