import json

import pytest

from app.core.errors import ManifestParseError
from app.parsers.base import ParsedDependency, PinStatus, dedupe
from app.parsers.package_lock_json import PackageLockJsonParser
from tests.cpu_limit import cpu_limit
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
    root = {"workspaces": ["packages/*"]}
    text = _lock({"": root, "node_modules/@acme/ui": {"resolved": "packages/ui", "link": True}})
    result = parser.parse(text)
    assert (result.dependencies, result.warnings) == ([], [])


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


@pytest.mark.parametrize("entry", [{}, {"resolved": "x"}, {"version": None}, {"version": 4}])
def test_entry_without_version_is_unverifiable(entry: dict[str, object]) -> None:
    result = parser.parse(_lock({"node_modules/a": entry}))
    [dep] = result.dependencies
    assert (dep.name, dep.version, dep.raw_spec) == ("a", None, "")
    assert dep.unverifiable_reason == "no version in the lockfile"
    assert result.warnings == []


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


def test_package_json_sent_as_lockfile_says_how_to_submit_it() -> None:
    with pytest.raises(ManifestParseError) as exc:
        parser.parse('{"name": "app", "dependencies": {"lodash": "4.17.20"}}')
    assert "no 'lockfileVersion'" in exc.value.detail
    assert "submit it with format=package.json" in exc.value.detail
    assert "only versions 2 and 3" not in exc.value.detail


def test_missing_packages_object() -> None:
    with pytest.raises(ManifestParseError, match="missing the 'packages' object"):
        parser.parse('{"lockfileVersion": 3}')


# ------------------------------------------------------------------ links and local folders

type Lock = dict[str, object]


def _unverifiable(text: str) -> list[tuple[str, str, str | None]]:
    result = parser.parse(text)
    assert result.warnings == []
    assert all(d.pin_status is PinStatus.UNVERIFIABLE for d in result.dependencies)
    return [(d.name, d.raw_spec, d.unverifiable_reason) for d in result.dependencies]


FILE_SOURCE = "non-registry source (file)"


@pytest.mark.parametrize("version", [2, 3])
def test_file_folder_dependencies_are_unverifiable(version: int) -> None:
    """Trimmed from a lockfile npm 11 wrote for local `file:` folders."""
    packages: Lock = {
        "": {
            "dependencies": {
                "alias": "file:vendor/inner",
                "ext": "file:../outside/ext",
                "lodash": "file:vendor/lodash",
                "nover": "file:vendor/nover",
            }
        },
        "../outside/ext": {"version": "3.0.0"},
        "node_modules/alias": {"resolved": "vendor/inner", "link": True},
        "node_modules/ext": {"resolved": "../outside/ext", "link": True},
        "node_modules/lodash": {"resolved": "vendor/lodash", "link": True},
        "node_modules/nover": {"resolved": "vendor/nover", "link": True},
        "vendor/inner": {"name": "inner", "version": "1.0.0"},
        "vendor/lodash": {"version": "4.17.20"},
        "vendor/nover": {},
    }
    assert _unverifiable(_lock(packages, version)) == [
        ("inner", "file:vendor/inner", FILE_SOURCE),  # the package's real name
        ("ext", "file:../outside/ext", FILE_SOURCE),
        ("lodash", "file:vendor/lodash", FILE_SOURCE),
        ("nover", "file:vendor/nover", FILE_SOURCE),
    ]


def test_npm_written_v2_and_v3_lockfiles_give_the_same_result(
    manifest_text: ManifestLoader,
) -> None:
    """One project, written by npm 11 with --lockfile-version 2 and 3 (local packages only)."""
    v2, v3 = (manifest_text(f"package-lock-local-v{version}.json") for version in (2, 3))
    assert json.loads(v2)["lockfileVersion"] == 2
    assert "dependencies" in json.loads(v2)  # the old tree that v3 no longer has
    assert parser.parse(v2) == parser.parse(v3)
    assert [(d.name, d.is_dev) for d in dedupe(parser.parse(v2).dependencies)] == [
        ("inner", False),
        ("lodash", False),
        ("no-version", True),
        ("tarball", False),
    ]
    assert _unverifiable(v2)[0] == ("inner", "file:vendor/inner", FILE_SOURCE)


UNIDENTIFIED = (
    "some 'workspaces' patterns are unsupported or over a limit, so some workspace packages "
    "couldn't be identified and their declared dependencies weren't checked"
)


@pytest.mark.parametrize(
    "patterns",
    [
        ["{apps,libs}/*"],
        ["{apps,libs}/*", "[ab]/*", "x" * 300],  # still one warning
        [f"p{i}/*" for i in range(101)],
        ["apps/*", "!apps/{a,b}"],
    ],
)
def test_unidentified_workspaces_give_one_warning(patterns: list[str]) -> None:
    packages: Lock = {
        "": {"workspaces": patterns},
        "node_modules/a": {"resolved": "apps/a", "link": True},
        "node_modules/b": {"resolved": "apps/b", "link": True},
        "apps/a": {"dependencies": {"gone": "1.0.0"}},
        "apps/b": {"dependencies": {"gone": "1.0.0"}},
    }
    result = parser.parse(_lock(packages))
    assert result.warnings == [UNIDENTIFIED]
    assert [d.name for d in result.dependencies] == ["a", "b"]


def test_override_to_a_folder_is_unverifiable() -> None:
    """Trimmed from npm 11 output: `overrides` leaves no `file:` spec in the lockfile."""
    packages: Lock = {
        "": {"workspaces": ["packages/*"]},
        "node_modules/lodash": {"resolved": "packages/u/vendor/lodash", "link": True},
        "node_modules/u": {"resolved": "packages/u", "link": True},
        "packages/u": {"version": "1.0.0", "dependencies": {"lodash": "^4.17.0"}},
        "packages/u/vendor/lodash": {},
    }
    assert _unverifiable(_lock(packages)) == [
        ("lodash", "file:packages/u/vendor/lodash", FILE_SOURCE)
    ]


def test_local_packages_installed_as_copies_are_unverifiable() -> None:
    """Trimmed from npm 11 output with --install-links; `nover` has no version."""
    packages: Lock = {
        "": {"dependencies": {"alias": "file:vendor/inner", "nover": "file:vendor/nover"}},
        "node_modules/alias": {
            "name": "inner",
            "version": "1.0.0",
            "resolved": "file:vendor/inner",
        },
        "node_modules/nover": {"resolved": "file:vendor/nover"},
    }
    assert _unverifiable(_lock(packages)) == [
        ("inner", "1.0.0", FILE_SOURCE),
        ("nover", "", FILE_SOURCE),
    ]


def test_workspaces_and_file_folder_together() -> None:
    packages: Lock = {
        "": {"workspaces": {"packages": ["packages/*"]}, "dependencies": {"two": "*"}},
        "node_modules/@s/one": {"resolved": "packages/one", "link": True},
        "node_modules/loc": {"resolved": "vendor/loc", "link": True},
        "node_modules/two": {"resolved": "packages/dir2", "link": True},
        "packages/dir2": {"name": "two", "dependencies": {"loc": "file:../../vendor/loc"}},
        "packages/one": {"name": "@s/one", "dependencies": {"two": "^1.0.0"}},
        "vendor/loc": {"version": "1.0.0"},
    }
    assert _unverifiable(_lock(packages)) == [("loc", "file:vendor/loc", FILE_SOURCE)]


@pytest.mark.parametrize(
    ("link", "target", "is_dev"),
    [
        ({"dev": True}, {}, True),
        ({}, {"dev": True}, True),  # npm marks the folder, not the link
        ({}, {"devOptional": True}, False),
        ({}, {}, False),
    ],
)
def test_link_dev_flag(link: Lock, target: Lock, is_dev: bool) -> None:
    text = _lock({"node_modules/d": {"resolved": "v/d", "link": True, **link}, "v/d": target})
    [dep] = parser.parse(text).dependencies
    assert dep.is_dev is is_dev


@pytest.mark.parametrize("resolved", [None, 5, "", "missing/folder"])
def test_link_with_unusable_target_is_unverifiable(resolved: object) -> None:
    text = _lock({"node_modules/a": {"resolved": resolved, "link": True}})
    [dep] = parser.parse(text).dependencies
    assert (dep.name, dep.unverifiable_reason) == ("a", FILE_SOURCE)


@pytest.mark.parametrize("link", ["false", "true", 1, False, None])
def test_only_true_is_a_link(link: object) -> None:
    text = _lock({"node_modules/lodash": {"version": "4.17.20", "link": link}})
    [dep] = parser.parse(text).dependencies
    assert (dep.name, dep.version) == ("lodash", "4.17.20")


@pytest.mark.parametrize("entry", [None, "4.17.20", 4, True, ["4.17.20"]])
@pytest.mark.parametrize("path", ["", "node_modules/lodash", "packages/ui"])
def test_entry_that_is_not_an_object_is_rejected(path: str, entry: object) -> None:
    with pytest.raises(ManifestParseError, match=f"entry '{path}' must be an object"):
        parser.parse(_lock({path: entry}))


def test_leftover_folder_and_empty_name_warn() -> None:
    result = parser.parse(
        _lock({"old/ui": {"version": "1.0.0"}, "node_modules/": {"version": "1.0.0"}})
    )
    assert result.dependencies == []
    assert result.warnings == [
        "old/ui: skipped folder that is neither a workspace nor the target of a link",
        "node_modules/: skipped entry without a package name",
    ]


def test_file_and_registry_lodash_are_both_kept() -> None:
    packages: Lock = {
        "": {"dependencies": {"lodash": "file:vendor/lodash", "x": "1.0.0"}},
        "node_modules/lodash": {"resolved": "vendor/lodash", "link": True},
        "node_modules/x": {"version": "1.0.0", "dependencies": {"lodash": "^4.17.0"}},
        "node_modules/x/node_modules/lodash": {"version": "4.17.20"},
        "vendor/lodash": {"version": "4.17.20"},
    }
    found = [(d.name, d.version) for d in dedupe(parser.parse(_lock(packages)).dependencies)]
    assert found == [("lodash", None), ("x", "1.0.0"), ("lodash", "4.17.20")]


# ------------------------------------------------------------------ declared but not installed


def _missing(packages: Lock) -> list[tuple[str, str, bool, str | None]]:
    return [
        (d.name, d.raw_spec, d.is_dev, d.source)
        for d in parser.parse(_lock(packages)).dependencies
        if d.unverifiable_reason == "declared but not installed in this lockfile"
    ]


def test_declared_but_not_installed_is_unverifiable() -> None:
    root = {
        "dependencies": {"lodash": "^4.17.0", "ok": "1.0.0"},
        "optionalDependencies": {"opt": "1.0.0"},
        "devDependencies": {"jest": "^29"},
        "peerDependencies": {"react": "^18"},  # npm may leave these out
    }
    assert _missing({"": root, "node_modules/ok": {"version": "1.0.0"}}) == [
        ("lodash", "^4.17.0", False, "dependencies.lodash"),
        ("opt", "1.0.0", False, "optionalDependencies.opt"),
        ("jest", "^29", True, "devDependencies.jest"),
    ]


def _workspace(dependencies: Lock, installed: Lock) -> Lock:
    return {
        "": {"workspaces": ["packages/*"]},
        "node_modules/ui": {"resolved": "packages/ui", "link": True},
        "packages/ui": {"name": "ui", "dependencies": dependencies},
        **installed,
    }


@pytest.mark.parametrize(
    "path",
    [
        "packages/ui/node_modules/react",  # nested in the workspace
        "packages/node_modules/react",  # parent folder
        "node_modules/react",  # hoisted to the root
    ],
)
def test_workspace_dependency_is_found_like_npm_does(path: str) -> None:
    assert _missing(_workspace({"react": "^18"}, {path: {"version": "18.0.0"}})) == []


@pytest.mark.parametrize(
    "path",
    [
        "packages/other/node_modules/react",  # another workspace's copy
        "node_modules/x/node_modules/react",  # nested under another package
        "packages/ui/lib/node_modules/react",  # below the workspace
    ],
)
def test_copy_installed_elsewhere_does_not_count(path: str) -> None:
    assert _missing(_workspace({"react": "^18"}, {path: {"version": "18.0.0"}})) == [
        ("react", "^18", False, "packages/ui: dependencies.react")
    ]


def test_root_dependency_nested_under_another_package_is_missing() -> None:
    packages: Lock = {
        "": {"dependencies": {"a": "1.0.0"}},
        "node_modules/b/node_modules/a": {"version": "1.0.0"},
    }
    assert _missing(packages) == [("a", "1.0.0", False, "dependencies.a")]


def test_alias_is_looked_up_by_its_key_not_the_real_name() -> None:
    declared: Lock = {"old-lodash": "npm:lodash@4.17.11"}
    alias: Lock = {"name": "lodash", "version": "4.17.11"}
    assert _missing({"": {"dependencies": declared}, "node_modules/old-lodash": alias}) == []
    assert _missing(_workspace(declared, {"node_modules/old-lodash": alias})) == []
    # The real name alone doesn't satisfy the alias, nor the alias the real name.
    assert _missing({"": {"dependencies": declared}, "node_modules/lodash": alias}) == [
        ("old-lodash", "npm:lodash@4.17.11", False, "dependencies.old-lodash")
    ]
    assert _missing({"": {"dependencies": {"lodash": "^4"}}, "node_modules/old-lodash": alias}) == [
        ("lodash", "^4", False, "dependencies.lodash")
    ]


def test_malformed_dependency_section_warns_and_bad_spec_is_kept() -> None:
    result = parser.parse(_lock({"": {"dependencies": ["a"], "devDependencies": {"b": 5}}}))
    assert result.warnings == ["root project: 'dependencies' is not an object; not checked"]
    assert [(d.name, d.raw_spec, d.is_dev) for d in result.dependencies] == [("b", "", True)]


def test_deep_workspace_folder_stays_fast() -> None:
    folder = "/".join(["d"] * 500)
    packages: Lock = {
        "": {"workspaces": ["**"]},
        "node_modules/w": {"resolved": folder, "link": True},
        folder: {"dependencies": {f"p{i}": "1.0.0" for i in range(5_000)}},
        # Beyond the lookup limit the package is reported, not assumed installed.
        "node_modules/p0": {"version": "1.0.0"},
    }
    text = _lock(packages)
    with cpu_limit(0.5):
        missing = _missing(packages)
    assert len(missing) == 5_000
    assert len(text) < 2 * 1024 * 1024  # an upload this size is accepted


def test_many_links_with_hostile_patterns_stay_fast() -> None:
    packages: Lock = {"": {"workspaces": ["*" + "a" * 200 + "b"] * 100}}
    for i in range(5_000):
        packages[f"node_modules/p{i}"] = {"resolved": "a" * 250 + str(i), "link": True}
    with cpu_limit(0.5):
        result = parser.parse(_lock(packages))
    assert len(result.dependencies) == 5_000  # over the limit: reported, never skipped
    assert result.warnings == [UNIDENTIFIED]


# ------------------------------------------------------------------ "node_modules" in a name


@pytest.mark.parametrize("folder", ["my_node_modules", "packages/my_node_modules"])
def test_workspace_below_a_folder_ending_in_node_modules(folder: str) -> None:
    """It is the project's own code, not the public lodash, and what it declares is checked."""
    packages: Lock = {
        "": {"workspaces": [f"{folder}/*"]},
        "node_modules/lodash": {"resolved": f"{folder}/lodash", "link": True},
        f"{folder}/lodash": {"version": "1.0.0", "dependencies": {"left-pad": "1", "a": "1"}},
        f"{folder}/lodash/node_modules/a": {"version": "1.2.3"},
    }
    result = parser.parse(_lock(packages))
    assert [(d.name, d.version, d.source) for d in result.dependencies] == [
        ("a", "1.2.3", f"{folder}/lodash/node_modules/a"),
        ("left-pad", None, f"{folder}/lodash: dependencies.left-pad"),
    ]
    assert result.warnings == []


def test_other_folder_below_one_ending_in_node_modules_gives_a_warning() -> None:
    result = parser.parse(_lock({"": {}, "my_node_modules/lodash": {"version": "1.0.0"}}))
    assert result.dependencies == []
    assert result.warnings[0].startswith("my_node_modules/lodash: skipped folder that is neither")


@pytest.mark.parametrize("before", ["", "node_modules/a/", "packages/ui/"])
def test_scope_ending_in_node_modules_keeps_its_name(before: str) -> None:
    path = f"{before}node_modules/@my_node_modules/lodash"
    [dep] = parser.parse(_lock({path: {"version": "1.0.0"}})).dependencies
    assert (dep.name, dep.version, dep.source) == ("@my_node_modules/lodash", "1.0.0", path)


def test_linked_folder_with_a_scope_ending_in_node_modules_keeps_its_name() -> None:
    path = "node_modules/@my_node_modules/lodash"
    packages: Lock = {path: {"resolved": "vendor/lodash", "link": True}, "vendor/lodash": {}}
    [dep] = parser.parse(_lock(packages)).dependencies
    assert (dep.name, dep.version) == ("@my_node_modules/lodash", None)
