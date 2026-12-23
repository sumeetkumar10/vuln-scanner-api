"""Warnings about the ``resolved`` URLs of pinned package-lock.json entries (F6)."""

import json
import time

import pytest

from app.parsers.base import ParsedManifest, PinStatus
from app.parsers.package_lock_json import PackageLockJsonParser

NPM = "https://registry.npmjs.org"
SHA = "0123456789abcdef0123456789abcdef01234567"

type Entry = dict[str, object]


def _parse(packages: dict[str, Entry]) -> ParsedManifest:
    lock = {"lockfileVersion": 3, "packages": {"": {}, **packages}}
    return PackageLockJsonParser().parse(json.dumps(lock))


def _warnings(name: str, version: str, resolved: object) -> list[str]:
    """Warnings for one entry, which must stay pinned at its own name and version."""
    entry: Entry = {"version": version, "resolved": resolved}
    result = _parse({f"node_modules/{name}": entry})
    [dep] = result.dependencies
    assert dep.pin_status is PinStatus.PINNED
    assert (dep.name, dep.version) == (name, version)
    return result.warnings


def _mismatch(examples: str, count: str = "1 package") -> str:
    return (
        f"the resolved URL is for a different package or version for {count}, so the installed "
        f"package may not be the one checked: {examples}"
    )


def _other(hosts: str, count: str = "1 package") -> str:
    return (
        f"the resolved URL isn't a standard https npm registry URL for {count}, checked as the "
        f"public npm package of the same name and version; hosts: {hosts}"
    )


@pytest.mark.parametrize(
    ("name", "version", "resolved"),
    [
        ("lodash", "4.17.20", f"{NPM}/lodash/-/lodash-4.17.20.tgz"),
        ("lodash", "4.17.20", "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#" + SHA),
        ("lodash", "4.17.20", "HTTPS://Registry.NPMJS.org:443/lodash/-/lodash-4.17.20.tgz"),
        ("JSONStream", "1.3.5", f"{NPM}/JSONStream/-/JSONStream-1.3.5.tgz"),
        ("es6-1.0.0", "2.0.0", f"{NPM}/es6-1.0.0/-/es6-1.0.0-2.0.0.tgz"),
        ("@babel/core", "7.23.0", f"{NPM}/@babel/core/-/core-7.23.0.tgz"),
        ("@babel/core", "7.23.0", f"{NPM}/@babel%2fcore/-/core-7.23.0.tgz"),
        ("@babel/core", "7.23.0", f"{NPM}/%40babel%2Fcore/-/core-7.23.0.tgz"),
        # The file name includes the scope in some registries.
        ("@babel/core", "7.23.0", f"{NPM}/@babel/core/-/@babel/core-7.23.0.tgz"),
        ("a", "1.0.0-beta.1", f"{NPM}/a/-/a-1.0.0-beta.1.tgz"),
        ("a", "1.0.0-rc-2.0.0", f"{NPM}/a/-/a-1.0.0-rc-2.0.0.tgz"),
        # npm drops build metadata when publishing, so the URL may lack it.
        ("a", "1.0.0+build.5", f"{NPM}/a/-/a-1.0.0.tgz"),
        ("a", "1.0.0+build.5", f"{NPM}/a/-/a-1.0.0+build.5.tgz"),
        ("a", "1.0.0+build.5", f"{NPM}/a/-/a-1.0.0%2Bbuild.5.tgz"),
    ],
)
def test_registry_urls_do_not_warn(name: str, version: str, resolved: str) -> None:
    assert _warnings(name, version, resolved) == []


def test_missing_resolved_bundled_and_aliased_entries_do_not_warn() -> None:
    result = _parse(
        {
            "node_modules/a": {"version": "1.0.0"},
            "node_modules/null": {"version": "1.0.0", "resolved": None},
            "node_modules/npm": {"version": "10.0.0", "resolved": f"{NPM}/npm/-/npm-10.0.0.tgz"},
            "node_modules/npm/node_modules/b": {"version": "1.0.0", "inBundle": True},
            "node_modules/c": {
                "version": "1.0.0",
                "resolved": f"{NPM}/c/-/c-1.0.0.tgz",
                "inBundle": True,
            },
            "node_modules/old-lodash": {
                "name": "lodash",
                "version": "4.17.11",
                "resolved": f"{NPM}/lodash/-/lodash-4.17.11.tgz",
            },
        }
    )
    assert len(result.dependencies) == 6
    assert result.warnings == []


@pytest.mark.parametrize(
    ("name", "version", "path", "found"),
    [
        ("lodash", "4.17.21", "lodash/-/lodash-4.17.20.tgz", "lodash@4.17.20"),
        ("lodash", "4.17.21", "evil/-/evil-4.17.21.tgz", "evil@4.17.21"),
        ("lodash", "4.17.21", "lodash/-/evil-4.17.21.tgz", "evil@4.17.21"),
        ("evil", "4.17.21", "lodash/-/evil-4.17.21.tgz", "lodash@4.17.21"),
        ("lodash", "4.17.21", "lodash/-/lodash-es-4.17.21.tgz", "lodash-es@4.17.21"),
        ("lodash", "4.17.21", "@evil/lodash/-/lodash-4.17.21.tgz", "@evil/lodash@4.17.21"),
        ("@s/a", "1.0.0", "a/-/a-1.0.0.tgz", "a@1.0.0"),
        ("@s/a", "1.0.0", "@t%2fa/-/a-1.0.0.tgz", "@t/a@1.0.0"),
        ("a", "1.0.0", "a/-/a-1.0.0-beta.1.tgz", "a@1.0.0-beta.1"),
    ],
)
def test_mismatched_name_or_version_warns(name: str, version: str, path: str, found: str) -> None:
    expected = _mismatch(f"{name}@{version} (URL has {found})")
    assert _warnings(name, version, f"{NPM}/{path}") == [expected]
    # Any host: a private registry adds the second warning.
    private = f"https://npm.example.com/artifactory/api/npm/{path}"
    assert _warnings(name, version, private) == [expected, _other("npm.example.com")]


def test_alias_is_compared_by_its_real_name() -> None:
    entry: Entry = {
        "name": "lodash",
        "version": "1.0.0",
        "resolved": f"{NPM}/old/-/old-1.0.0.tgz",
    }
    assert _parse({"node_modules/old": entry}).warnings == [
        _mismatch("lodash@1.0.0 (URL has old@1.0.0)")
    ]


@pytest.mark.parametrize(
    ("resolved", "host"),
    [
        ("https://codeload.github.com/a/a/tar.gz/abc123", "codeload.github.com"),
        ("https://cdn.example.com/a-1.0.0.tgz", "cdn.example.com"),
        ("https://npm.example.com/repo/a/-/a-1.0.0.tgz", "npm.example.com"),
        (
            "https://registry.npmjs.org.evil.example/a/-/a-1.0.0.tgz",
            "registry.npmjs.org.evil.example",
        ),
        ("http://registry.npmjs.org/a/-/a-1.0.0.tgz", "registry.npmjs.org"),
        ("https://registry.npmjs.org:8443/a/-/a-1.0.0.tgz", "registry.npmjs.org"),
        ("https://registry.npmjs.org/a-1.0.0.tgz", "registry.npmjs.org"),
        ("https://registry.npmjs.org/-/a-1.0.0.tgz", "registry.npmjs.org"),
        ("https://registry.npmjs.org/a/-/a-latest.tgz", "registry.npmjs.org"),
        ("https://registry.npmjs.org/a/-/a-1.0.0.zip", "registry.npmjs.org"),
        ("https://registry.npmjs.org/other/a/-/a-1.0.0.tgz", "registry.npmjs.org"),
        ("https://registry.npmjs.org/evil/-/../../a/-/a-1.0.0.tgz", "registry.npmjs.org"),
        ("ftp://files.example.com/a/-/a-1.0.0.tgz", "files.example.com"),
        ("ssh://git@github.com/a/a.git", "github.com"),
        ("https://[2001:db8::1]/a.tgz", "2001:db8::1"),
    ],
)
def test_other_sources_warn_with_the_host_only(resolved: str, host: str) -> None:
    assert _warnings("a", "1.0.0", resolved) == [_other(host)]


@pytest.mark.parametrize(
    "resolved",
    [
        "",
        "x",
        5,
        False,
        {},
        "file",  # no scheme, so not a file: source
        "https://",
        "https:///a/-/a-1.0.0.tgz",
        "https:evil.example/a/-/a-1.0.0.tgz",
        "//registry.npmjs.org/a/-/a-1.0.0.tgz",
        "https://[bad/a/-/a-1.0.0.tgz",
        "https://registry.npmjs.org:port/a/-/a-1.0.0.tgz",
        "https://registry.npmjs.org:99999/a/-/a-1.0.0.tgz",
        "https://a\u2100b/a/-/a-1.0.0.tgz",
        "https://b\u00e4d\x00host/a.tgz",
        "https://" + "h" * 300 + "/a.tgz",
        # Node reads "\" as "/", so this downloads from evil.example.
        "https://evil.example\\@registry.npmjs.org/a/-/a-1.0.0.tgz",
    ],
)
def test_malformed_urls_warn_instead_of_failing(resolved: object) -> None:
    assert _warnings("a", "1.0.0", resolved) == [_other("(no valid host)")]


def test_credentials_queries_and_paths_are_never_shown() -> None:
    for resolved in (
        "https://us3r:s3cret@npm.example.com/s3cret/b/-/b-2.0.0.tgz?token=s3cret#s3cret",
        "https://us3r:s3cret@npm.example.com/s3cret/a.tgz?token=s3cret",
        "https://us3r:s3cret@npm.example.com/b%3Ftoken=s3cret/-/b-2.0.0.tgz",
        "https://us3r:s3cret@[bad/a.tgz",
        "us3r:s3cret",
    ):
        text = "\n".join(_warnings("a", "1.0.0", resolved))
        assert text
        for hidden in ("s3cret", "us3r", "token", "https://", ".tgz"):
            assert hidden not in text


def test_one_warning_per_type_with_a_count_and_five_examples() -> None:
    packages: dict[str, Entry] = {}
    for i in range(7):
        packages[f"node_modules/m{i}"] = {
            "version": "1.0.0",
            "resolved": f"{NPM}/m{i}/-/m{i}-2.0.0.tgz",
        }
        packages[f"node_modules/t{i}"] = {
            "version": "1.0.0",
            "resolved": f"https://h{i}.example/t.tgz",
        }
        # Same host again, and a nested copy of the same package: counted once.
        packages[f"node_modules/u{i}"] = {
            "version": "1.0.0",
            "resolved": "https://h0.example/u.tgz",
        }
        packages[f"node_modules/x/node_modules/m{i}"] = packages[f"node_modules/m{i}"]
    result = _parse(packages)
    shown = ", ".join(f"m{i}@1.0.0 (URL has m{i}@2.0.0)" for i in range(5))
    hosts = ", ".join(f"h{i}.example" for i in range(5))
    assert result.warnings == [
        _mismatch(f"{shown} and 2 more", "7 packages"),
        _other(f"{hosts} and 2 more", "14 packages"),
    ]


def test_long_names_and_versions_are_cut_in_the_warning() -> None:
    name, version = "b" * 5_000, "1.0.0-" + "c" * 200
    [warning] = _warnings("a", "1.0.0", f"{NPM}/{name}/-/{name}-{version}.tgz")
    assert warning == _mismatch(f"a@1.0.0 (URL has {'b' * 80}...@1.0.0-{'c' * 74}...)")


@pytest.mark.parametrize(
    ("resolved", "reason"),
    [
        ("GIT+SSH://git@github.com/a/b.git#abc", "non-registry source (git+ssh)"),
        ("GitHub:a/b", "non-registry source (github)"),
        ("FILE:../vendor/a", "non-registry source (file)"),
    ],
)
def test_git_and_file_schemes_match_in_any_case(resolved: str, reason: str) -> None:
    result = _parse({"node_modules/a": {"version": "1.0.0", "resolved": resolved}})
    [dep] = result.dependencies
    assert (dep.version, dep.unverifiable_reason) == (None, reason)
    assert result.warnings == []


def test_unverifiable_entries_do_not_warn() -> None:
    """They were never checked, so "checked as the public package" would be wrong."""
    entry: Entry = {"version": "banana", "resolved": "https://cdn.example.com/a.tgz"}
    assert _parse({"node_modules/a": entry}).warnings == []


@pytest.mark.parametrize(
    "resolved",
    [
        f"{NPM}/a/-/a" + "-1" * 750_000 + ".tgz",
        f"{NPM}/a/-/a-" + "1" * 1_500_000 + ".tgz",
        f"{NPM}/a/-/b-1.0.0-" + "a." * 750_000 + ".tgz",
        f"{NPM}/a/-/b-1.0.0-" + "1" * 1_500_000 + "!.tgz",
        f"{NPM}/a" + "/-/" * 500_000,
        f"{NPM}/" + "%2f" * 500_000 + "/-/a-1.0.0.tgz",
        f"{NPM}/" + "@a/" * 500_000 + "-/a-1.0.0.tgz",
        "https://" + "a@" * 750_000,
        "https://" + "[" * 1_500_000,
        " " * 1_500_000 + "https://x",
        ":" * 1_500_000,
    ],
    ids=range(11),
)
def test_long_urls_stay_fast(resolved: str) -> None:
    start = time.process_time()
    warnings = _warnings("a", "1.0.0", resolved)
    assert time.process_time() - start < 1
    assert warnings
    assert all(len(w) < 500 for w in warnings)


def test_many_urls_stay_fast() -> None:
    packages: dict[str, Entry] = {
        f"node_modules/p{i}": {"version": "1.0.0", "resolved": f"https://h{i}.example/p.tgz"}
        for i in range(20_000)
    }
    start = time.process_time()
    result = _parse(packages)
    assert time.process_time() - start < 2
    assert len(result.warnings) == 1
