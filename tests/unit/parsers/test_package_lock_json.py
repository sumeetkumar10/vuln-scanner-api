import json

import pytest

from app.core.errors import ManifestParseError
from app.parsers.base import ParsedDependency, PinStatus
from app.parsers.package_lock_json import PackageLockJsonParser
from tests.unit.parsers.conftest import ManifestLoader

parser = PackageLockJsonParser()


def _lock(packages: dict[str, object], version: int = 3) -> str:
    return json.dumps({"lockfileVersion": version, "packages": {"": {}, **packages}})


def _by_source(deps: list[ParsedDependency]) -> dict[str | None, ParsedDependency]:
    return {d.source: d for d in deps}


def test_fixture_file(manifest_text: ManifestLoader) -> None:
    result = parser.parse(manifest_text("package-lock.json"))
    deps = _by_source(result.dependencies)
    assert set(deps) == {
        "node_modules/lodash",
        "node_modules/old-lodash",
        "node_modules/@babel/core",
        "node_modules/@babel/core/node_modules/semver",
        "node_modules/jest",
        "node_modules/fsevents",
        "node_modules/semver",
        "node_modules/my-fork",
    }  # root "", the link entry and the packages/ui workspace folder are skipped
    assert result.warnings == []


def test_name_field_wins_over_path_for_aliases() -> None:
    text = _lock({"node_modules/old-lodash": {"name": "lodash", "version": "4.17.11"}})
    [dep] = parser.parse(text).dependencies
    assert (dep.name, dep.normalized_name, dep.version) == ("lodash", "lodash", "4.17.11")
    assert dep.source == "node_modules/old-lodash"


@pytest.mark.parametrize(
    ("path", "name"),
    [
        ("node_modules/lodash", "lodash"),
        ("node_modules/@babel/core", "@babel/core"),
        ("node_modules/@babel/core/node_modules/semver", "semver"),
        ("packages/ui/node_modules/react", "react"),
    ],
)
def test_name_from_path(path: str, name: str) -> None:
    [dep] = parser.parse(_lock({path: {"version": "1.0.0"}})).dependencies
    assert dep.name == name


def test_workspace_folder_is_skipped_even_with_name() -> None:
    text = _lock({"packages/ui": {"name": "@acme/ui", "version": "0.1.0"}})
    assert parser.parse(text).dependencies == []


def test_link_entries_are_skipped() -> None:
    text = _lock({"node_modules/@acme/ui": {"resolved": "packages/ui", "link": True}})
    assert parser.parse(text).dependencies == []


@pytest.mark.parametrize(
    ("entry", "is_dev"),
    [
        ({"dev": True}, True),
        ({"devOptional": True, "optional": True}, False),
        ({"optional": True}, False),
        ({}, False),
    ],
)
def test_dev_flag(entry: dict[str, object], is_dev: bool) -> None:
    [dep] = parser.parse(_lock({"node_modules/a": {"version": "1.0.0", **entry}})).dependencies
    assert dep.is_dev is is_dev


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (
            {"version": "1.0.0", "resolved": "git+ssh://git@github.com/a/b.git#abc"},
            "non-registry source (git+ssh)",
        ),
        ({"version": "1.0.0", "resolved": "file:../vendor/a"}, "non-registry source (file)"),
        ({"version": "not-semver"}, "non-semver version not-semver"),
    ],
)
def test_unverifiable_entries(entry: dict[str, object], reason: str) -> None:
    [dep] = parser.parse(_lock({"node_modules/a": entry})).dependencies
    assert dep.pin_status is PinStatus.UNVERIFIABLE
    assert dep.unverifiable_reason == reason


def test_registry_entry_is_pinned() -> None:
    entry = {"version": "4.17.20", "resolved": "https://registry.npmjs.org/a/-/a-4.17.20.tgz"}
    [dep] = parser.parse(_lock({"node_modules/a": entry})).dependencies
    assert dep.pin_status is PinStatus.PINNED
    assert dep.version == "4.17.20"


def test_entry_without_version_warns() -> None:
    result = parser.parse(_lock({"node_modules/a": {"resolved": "x"}}))
    assert result.dependencies == []
    assert result.warnings == ["node_modules/a: skipped entry without a version"]


def test_lockfile_v2_supported() -> None:
    assert len(parser.parse(_lock({"node_modules/a": {"version": "1.0.0"}}, 2)).dependencies) == 1


@pytest.mark.parametrize("version", [1, 4, None, "3"])
def test_unsupported_lockfile_versions(version: object) -> None:
    text = json.dumps({"lockfileVersion": version, "packages": {}})
    with pytest.raises(ManifestParseError, match="only versions 2 and 3 are supported"):
        parser.parse(text)


def test_lockfile_v1_fixture_rejected(manifest_text: ManifestLoader) -> None:
    with pytest.raises(ManifestParseError, match="Regenerate it with npm 7 or newer"):
        parser.parse(manifest_text("package-lock-v1.json"))


def test_missing_packages_object() -> None:
    with pytest.raises(ManifestParseError, match="missing the 'packages' object"):
        parser.parse('{"lockfileVersion": 3}')
