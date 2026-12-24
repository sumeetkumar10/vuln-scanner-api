"""Credentials in URLs are replaced before text is stored, returned or logged (F18)."""

import random
import time

import pytest

from app.core.errors import ManifestParseError
from app.core.redact import redact_urls
from app.core.text import shorten
from app.core.warnings import WarningList
from tests.secrets import leaked, make_secret, urls_with_secret


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://user:pass@host.example/x", "https://***@host.example/x"),
        ("https://TOKEN@host.example/x", "https://***@host.example/x"),
        ("https://TOKEN@host/x", "https://***@host/x"),
        ("https://user:pass@host", "https://***@host"),
        ("https://:pass@host/x", "https://***@host/x"),
        ("HTTPS://user:pass@Host.Example/x", "HTTPS://***@Host.Example/x"),
        ("git+https://user:pass@host.example/a.git", "git+https://***@host.example/a.git"),
        ("Git+SSH://user:pass@host.example/a.git", "Git+SSH://***@host.example/a.git"),
        ("ssh://user@host.example/a.git", "ssh://***@host.example/a.git"),
        ("ftp://user:pass@host.example:21/a", "ftp://***@host.example:21/a"),
        ("unknown+x.y-z://user:pass@host.example/a", "unknown+x.y-z://***@host.example/a"),
        ("https://user:pass@[2001:db8::1]:8443/x", "https://***@[2001:db8::1]:8443/x"),
        ("https://user:pass@localhost:4873/x@1", "https://***@localhost:4873/x@1"),
        ("a @ https://user:pass@host.example/x", "a @ https://***@host.example/x"),
        ("a@https://user:pass@host.example/x", "a@https://***@host.example/x"),
        ("file:https://user:pass@host.example/x", "file:https://***@host.example/x"),
        ("'https://user:pass@host.example': bad", "'https://***@host.example': bad"),
        # one slash, none, or backslashes: browsers and Node still read a host
        ("https:/user:pass@host.example/x", "https:/***@host.example/x"),
        ("https:user:pass@host.example/x", "https:***@host.example/x"),
        ("https:\\\\user:pass@host.example/x", "https:\\\\***@host.example/x"),
        ("//user:pass@host.example/x", "//***@host.example/x"),
        # without a scheme
        ("user:pass@host.example/x", "***@host.example/x"),
        ("user:pass@host.example:org/repo", "***@host.example:org/repo"),
        ("TOKEN@github.com:org/repo.git", "***@github.com:org/repo.git"),
        ("github:user:pass@org/repo", "github:***@org/repo"),
        ("github:TOKEN@org/repo", "github:***@org/repo"),
    ],
)
def test_user_info(text: str, expected: str) -> None:
    assert redact_urls(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("git:pass@github.com:org/repo", "***@github.com:org/repo"),
        ("ssh://git:pass@github.com/org/repo", "ssh://***@github.com/org/repo"),
        ("git+ssh://git:pass@github.com:org/repo", "git+ssh://***@github.com:org/repo"),
        ("https://git:pass@host.example/x", "https://***@host.example/x"),
    ],
)
def test_git_user_with_a_password_is_redacted(text: str, expected: str) -> None:
    assert redact_urls(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "requests==2.31.0",
        "^1.2.3 || >=2",
        "ssh://git@github.com",
        "ssh://git@github.com/org/repo.git",
        "git+ssh://git@github.com:org/repo.git",
        "git+ssh://git@github.com:org/repo.git@v1.0#egg=repo",
        "git+ssh://git@gitserver/org/repo.git@v1.0",
        "git@github.com:org/repo",
        "git@github.com:org/repo.git#" + "a1" * 20,
        "https://host/@scope/pkg",
        "https://host/@scope/pkg/-/pkg-1.0.0.tgz",
        "https://host.example/@scope/pkg@1.0.0",
        "https://cdn.example/npm/lodash@4.17.20/x.js",
        "http://localhost:4873/@scope/pkg/-/pkg-1.0.0.tgz",
        "git+https://github.com/org/repo.git@feature/x#egg=repo",
        "git+https://github.com/org/repo.git@main#egg=my.repo_x-1",
        "https://host.example/a.zip#egg=pkg",
        "git+https://github.com/org/repo.git#a1b2c3d",
        "git+https://github.com/org/repo.git#semver:^1.2.0",
        "https://github.com/org/repo.git#v1.2.3",
        "@scope/pkg",
        "@scope/pkg@1.0.0",
        "npm:@scope/pkg@1.0.0",
        "npm:lodash@4.17.20",
        "patch:lodash@npm:4.17.21",
        "workspace:@scope/pkg@^1",
        "dependencies.@scope/pkg: version spec must be a string",
        "node_modules/@scope/a/node_modules/@scope/b",
        "github:org/repo",
        "org/repo#main",
        "github:org/repo#main",
        "git+ssh://git@github.com/org/repo.git#feature/x",
        "file:../libs/@scope/pkg",
        "file:///home/me/a@b/x",
        "file://./a@b/x",
        "C:\\libs\\a@b",
        "./vendor/a@b/x",
        "lodash@4.17.20 (URL has other@1.0.0), minimist@1.2.0",
        "non-registry source (https)",
        "https://",
        "a: b @ c, d",
    ],
)
def test_text_without_credentials_is_unchanged(text: str) -> None:
    assert redact_urls(text) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://h.example/x?token=abc", "https://h.example/x?***"),
        ("https://h.example?token=abc", "https://h.example?***"),
        ("https://h.example/x?a=1&b=u:p@z/#egg=pkg", "https://h.example/x?***#egg=pkg"),
        (
            "https://u:p@h.example/x?a=1#egg=pkg&token=abc",
            "https://***@h.example/x?***#egg=pkg&***",
        ),
        ("https://h.example/x#token=abc&egg=pkg[a,b]", "https://h.example/x#***&egg=pkg[a,b]"),
        ("https://h.example/x#sha256=abc", "https://h.example/x#***"),
        ("https://h.example/x#a1b2c3d", "https://h.example/x#***"),  # not a git URL
        ("https://h.example/x#egg=a:b@c", "https://h.example/x#***"),
        ("git+https://h.example/a#k=s3cret", "git+https://h.example/a#***"),
        ("git+https://h.example/a#main&k=s3cret", "git+https://h.example/a#main&***"),
        ("git@github.com:org/repo?t=1#k=s3cret", "git@github.com:org/repo?***#***"),
        ("github:org/repo?token=abc", "github:org/repo?***"),
    ],
)
def test_query_and_fragment(text: str, expected: str) -> None:
    assert redact_urls(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://user:p@ss@h.example/x", "https://***@h.example/x"),
        ("https://user:p:ss@h.example/x", "https://***@h.example/x"),
        ("https://user:p/ss@h.example/x", "https://***@h.example/x"),
        ("https://user:p#ss@h.example/x", "https://***@h.example/x"),
        ("https://user:p?ss@h.example/x", "https://***@h.example/x"),
        ("https://user:p%40ss@h.example/x", "https://***@h.example/x"),
        ("https://user:1/ss@h.example/x", "https://***@h.example/x"),  # looks like a port
        ("https://user:/ss@h.example/x", "https://***@h.example/x"),
        ("https://user:p@s/s@h.example/x", "https://***@h.example/x"),
        ("https://user:a://b@h.example/x", "https://***@h.example/x"),
        ("https://TOK/EN@h.example/x", "https://***@h.example/x"),
        ("https://a\\@b.example/x", "https://***@b.example/x"),
        # no host that can be read: nothing after the scheme is shown
        ("https://user:pass@", "https://***"),
        ("https://user:pass@[bad/x", "https://***"),
        ("https://user:pass", "https://***"),
        ("https://user:pass/x", "https://***"),
        ("https://user:pass%40h.example/x", "https://***"),
        ("https://user:pa ss@h.example/x", "https://***"),
        ("https://TO KEN@h.example/x", "https://***"),
    ],
)
def test_unclear_urls_are_redacted_further(text: str, expected: str) -> None:
    assert redact_urls(text) == expected


def test_several_urls() -> None:
    for separator in (" ", ",", " b @ ", "/", "\n", "\t"):
        text = f"a @ https://u:p1@a.example/x{separator}git+https://p2@b.example/y?t=p3"
        redacted = redact_urls(text)
        assert redacted == f"a @ https://***@a.example/x{separator}git+https://***@b.example/y?***"


def test_the_cut_comes_after_the_redaction() -> None:
    for length in (10, 200, 2_000, 100_000):
        text = f"https://user:{'s3cret' * length}@h.example/x"
        assert shorten(text, 40) == "https://***@h.example/x"
        assert ManifestParseError(f"bad '{text}'").detail == "bad 'https://***@h.example/x'"
        warnings = WarningList(10)
        warnings.add("{}: '{}'", "line 1", text)
        warnings.add(f"plain {text}")
        warnings.add_scan_wide(f"wide {text}")
        assert "s3cret" not in "".join(warnings.stored())


def test_error_extras_are_redacted() -> None:
    exc = ManifestParseError("x", extra={"k": "https://u:s3cret@h.example"})
    assert exc.extra == {"k": "https://***@h.example"}
    assert "s3cret" not in str(ManifestParseError("https://u:s3cret@h.example"))


# ------------------------------------------------------------------ random


def test_random_urls_never_show_a_secret_and_stay_redacted() -> None:
    rng = random.Random(18)  # noqa: S311
    for number in range(6_000):
        secret = make_secret(rng, number)
        url = rng.choice(urls_with_secret(secret, rng))
        text = rng.choice(["{}", "a @ {}", "'{}': bad", "{} ; x", "-e {}", "x {},", "({})"])
        redacted = redact_urls(text.format(url))
        assert not leaked(secret, redacted), (url, redacted)
        # Text is redacted again when it is put in a warning or an error, also after a cut.
        assert redact_urls(redacted) == redacted, (url, redacted)
        for cut in (15, 25, 40):
            assert not leaked(secret, shorten(redact_urls(shorten(url, cut)), 30))


# ------------------------------------------------------------------ time

SIZE = 2 * 1024 * 1024


@pytest.mark.parametrize(
    "unit",
    [
        "a",
        "@",
        ":",
        "/",
        "?",
        "#",
        "&",
        ".",
        " ",
        "a@",
        "a:",
        "a: ",
        "a@b ",
        "/@",
        "://",
        "a://",
        "a://b.c/",
        "a://b@c.d/",
        "https:",
        "https://u:p@h.example/x ",
        "https://h/@a",
        "https://a ",
        "a.b:",
        "git@a.b:",
        "https://a.b/#&",
        "egg=a&",
        "'",
        "https://[",
        "git+",
    ],
)
@pytest.mark.parametrize("ends", [("", ""), ("https://", "@h.example"), ("https://a.b/#", "!")])
def test_two_megabytes_take_linear_time(unit: str, ends: tuple[str, str]) -> None:
    size = SIZE if ends == ("", "") else SIZE // 4
    text = ends[0] + unit * (size // len(unit)) + ends[1]
    start = time.process_time()
    redact_urls(text)
    assert time.process_time() - start < 3
