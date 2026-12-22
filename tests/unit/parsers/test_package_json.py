import pytest

from app.core.errors import ManifestParseError
from app.parsers.base import Ecosystem, PinStatus
from app.parsers.npm import exact_version
from app.parsers.package_json import PackageJsonParser
from tests.unit.parsers.conftest import ManifestLoader

parser = PackageJsonParser()


def _one(spec: str, section: str = "dependencies") -> tuple[str | None, str | None]:
    text = f'{{"{section}": {{"pkg": "{spec}"}}}}'
    [dep] = parser.parse(text).dependencies
    return dep.version, dep.unverifiable_reason


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("1.2.3", "1.2.3"),
        ("v1.2.3", "1.2.3"),
        ("=1.2.3", "1.2.3"),
        ("=v1.2.3", "1.2.3"),
        (" = 1.2.3 ", "1.2.3"),
        ("1.2.3-beta.1", "1.2.3-beta.1"),
        ("v1.2.3+build.5", "1.2.3+build.5"),
    ],
)
def test_exact_versions_are_normalized(spec: str, expected: str) -> None:
    assert exact_version(spec) == expected
    assert _one(spec) == (expected, None)


@pytest.mark.parametrize(
    ("spec", "reason"),
    [
        ("^4.18.2", "version range ^4.18.2"),
        ("~4.3.4", "version range ~4.3.4"),
        (">=5.0.0 <6", "version range >=5.0.0 <6"),
        ("1.2.3 - 2.0.0", "version range 1.2.3 - 2.0.0"),
        ("1.0.0 || 2.0.0", "version range 1.0.0 || 2.0.0"),
        ("1.2", "partial version 1.2 (matches a range)"),
        ("1.x", "partial version 1.x (matches a range)"),
        ("*", "any version"),
        ("", "any version"),
        ("latest", "dist-tag 'latest'"),
        ("next", "dist-tag 'next'"),
        ("github:someone/fork#main", "non-registry source (github)"),
        ("git+https://github.com/a/b.git", "non-registry source (git+)"),
        ("https://example.com/a.tgz", "non-registry source (https)"),
        ("file:../local", "non-registry source (file)"),
        ("workspace:*", "non-registry source (workspace)"),
        ("npm:lodash@4.17.21", "non-registry source (npm)"),
        ("someone/fork", "GitHub repository shorthand"),
        ("1.2.3.4", "unrecognized version spec 1.2.3.4"),
    ],
)
def test_unverifiable_specs(spec: str, reason: str) -> None:
    version, actual = _one(spec)
    assert version is None
    assert actual == reason


@pytest.mark.parametrize(
    ("section", "is_dev"),
    [
        ("dependencies", False),
        ("optionalDependencies", False),
        ("peerDependencies", False),
        ("devDependencies", True),
    ],
)
def test_sections(section: str, is_dev: bool) -> None:
    [dep] = parser.parse(f'{{"{section}": {{"a": "1.0.0"}}}}').dependencies
    assert dep.is_dev is is_dev
    assert dep.source == f"{section}.a"
    assert dep.ecosystem is Ecosystem.NPM


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("{not json", "not valid JSON"),
        ("[]", "must be a JSON object"),
        ('{"dependencies": []}', "'dependencies' must be an object"),
        ('{"dependencies": {"a": 1}}', "dependencies.a: version spec must be a string"),
    ],
)
def test_invalid(text: str, message: str) -> None:
    with pytest.raises(ManifestParseError, match=message):
        parser.parse(text)


@pytest.mark.parametrize("version", ["1", "2", "3", "null"])
def test_lockfile_is_rejected_with_how_to_submit_it(version: str) -> None:
    # "dependencies" as in a v1/v2 lockfile: this message must win over the version spec error.
    text = f'{{"lockfileVersion": {version}, "dependencies": {{"a": {{"version": "1.0.0"}}}}}}'
    with pytest.raises(ManifestParseError) as excinfo:
        parser.parse(text)
    assert "this is a package-lock.json" in excinfo.value.detail
    assert "format=package-lock.json" in excinfo.value.detail


def test_no_dependencies() -> None:
    assert parser.parse('{"name": "x"}').dependencies == []


def test_fixture_file(manifest_text: ManifestLoader) -> None:
    deps = parser.parse(manifest_text("package.json")).dependencies
    pinned = {(d.name, d.version, d.is_dev) for d in deps if d.pin_status is PinStatus.PINNED}
    assert pinned == {
        ("lodash", "4.17.20", False),
        ("left-pad", "1.3.0", False),
        ("minimist", "1.2.5", False),
        ("jest", "29.7.0", True),
        ("lodash", "4.17.20", True),  # deduped by the registry, see test_registry
    }
    assert sum(d.pin_status is PinStatus.UNVERIFIABLE for d in deps) == 7
