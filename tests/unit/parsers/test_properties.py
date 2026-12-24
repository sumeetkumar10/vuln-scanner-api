"""Property tests: what must hold for every manifest, checked on generated ones.

The strategies in ``tests/strategies`` write realistic files and know what is in them. Every run
uses the same examples (profile ``ci``). To search for new bugs with random ones:

    uv run pytest tests/unit/parsers/test_properties.py --hypothesis-profile=long
"""

import json
from collections.abc import Callable, Iterable
from dataclasses import replace

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from app.core.errors import AppError, ManifestParseError
from app.core.types import JsonObject
from app.parsers.base import (
    Ecosystem,
    ParsedDependency,
    ParsedManifest,
    PinStatus,
    decode_manifest,
    dedupe,
)
from app.parsers.registry import default_registry
from tests.secrets import SEPARATORS, Secret, leaked
from tests.strategies import hostile, npm, requirements
from tests.strategies.common import (
    LOCK,
    PACKAGE,
    REQUIREMENTS,
    Expected,
    JsonStyle,
    Key,
    json_styles,
    merged_packages,
)
from tests.strategies.storable import assert_storable

lock_versions = st.sampled_from([2, 3])


def parse(content: bytes, format_name: str) -> ParsedManifest:
    return default_registry.parse(content, format_name=format_name)


def packages_of(manifest: ParsedManifest) -> dict[Key, bool]:
    packages = {(d.normalized_name, d.version): d.is_dev for d in manifest.dependencies}
    assert len(packages) == len(manifest.dependencies), "a package is reported twice"
    return packages


def without_places(manifest: ParsedManifest) -> tuple[list[ParsedDependency], list[str]]:
    """The result without line numbers."""
    return (
        [replace(dep, source=None) for dep in manifest.dependencies],
        [w.partition(": ")[2] if w.startswith("line ") else w for w in manifest.warnings],
    )


def assert_complete(manifest: ParsedManifest, parts: Iterable[Expected]) -> None:
    """Exactly the expected packages, every expected warning, and no other warning."""
    parts = list(parts)
    assert packages_of(manifest) == merged_packages(parts)
    expected = [warning for part in parts for warning in part.warnings]
    if not manifest.dependencies:
        expected.append(("no dependencies found in this ", "nothing was checked"))

    def matches(warning: str, start: str, text: str) -> bool:
        return warning.startswith(start) and text in warning

    for start, text in expected:
        assert any(matches(w, start, text) for w in manifest.warnings), (start, text)
    for warning in manifest.warnings:
        assert any(matches(warning, *e) for e in expected), warning
    assert manifest.omitted_warnings == 0


# ------------------------------------------------------------------ 1. nothing is lost


@given(requirements.blocks, requirements.file_styles)
def test_requirements_nothing_is_lost(
    blocks: list[requirements.Block], style: requirements.FileStyle
) -> None:
    manifest = parse(requirements.render(blocks, style), REQUIREMENTS)
    assert_complete(manifest, requirements.expected(blocks))


@given(npm.package_contents, json_styles)
def test_package_json_nothing_is_lost(entries: list[npm.PackageEntry], style: JsonStyle) -> None:
    manifest = parse(style.dump(npm.package_json(entries)), PACKAGE)
    assert_complete(manifest, [entry.expected for entry in entries])


@given(npm.lock_contents, lock_versions, json_styles)
def test_lockfile_nothing_is_lost(
    parts: list[npm.LockPart], version: int, style: JsonStyle
) -> None:
    manifest = parse(style.dump(npm.lock_json(parts, version)), LOCK)
    assert_complete(manifest, [part.expected for part in parts])


@given(npm.lock_contents, lock_versions, npm.names, npm.not_objects)
def test_lockfile_entry_that_is_not_an_object_is_an_error(
    parts: list[npm.LockPart], version: int, name: str, entry: object
) -> None:
    data = npm.lock_json(parts, version)
    data["packages"][f"node_modules/{name}"] = entry
    with pytest.raises(ManifestParseError, match="must be an object"):
        parse(JsonStyle().dump(data), LOCK)


@given(npm.lock_contents, lock_versions)
def test_lockfile_read_as_package_json_is_an_error(parts: list[npm.LockPart], version: int) -> None:
    content = JsonStyle().dump(npm.lock_json(parts, version))
    with pytest.raises(ManifestParseError, match=r"this is a package-lock\.json"):
        parse(content, PACKAGE)
    assert default_registry.parse(content).format_name == LOCK  # detected without a file name


@given(npm.package_contents, requirements.contents)
def test_other_wrong_formats_are_errors(
    entries: list[npm.PackageEntry], blocks: list[requirements.Block]
) -> None:
    package = JsonStyle().dump(npm.package_json(entries))
    for content, wrong in (
        (package, LOCK),
        (package, REQUIREMENTS),
        (requirements.render(blocks), PACKAGE),
        (requirements.render(blocks), LOCK),
    ):
        with pytest.raises(ManifestParseError):
            parse(content, wrong)


# ------------------------------------------------------------------ 2. noise changes nothing


@given(st.data(), requirements.contents, requirements.file_styles)
def test_requirements_noise_changes_nothing(
    data: st.DataObject, blocks: list[requirements.Block], style: requirements.FileStyle
) -> None:
    noisy = data.draw(requirements.with_noise(blocks))
    assert without_places(parse(requirements.render(noisy, style), REQUIREMENTS)) == without_places(
        parse(requirements.render(blocks), REQUIREMENTS)
    )


@given(st.data(), npm.package_contents, json_styles)
def test_package_json_noise_changes_nothing(
    data: st.DataObject, entries: list[npm.PackageEntry], style: JsonStyle
) -> None:
    clean = npm.package_json(entries)
    noisy = data.draw(npm.noisy_package_json(clean))
    assert parse(style.dump(noisy), PACKAGE) == parse(JsonStyle().dump(clean), PACKAGE)


@given(st.data(), npm.lock_contents, lock_versions, json_styles)
def test_lockfile_noise_changes_nothing(
    data: st.DataObject, parts: list[npm.LockPart], version: int, style: JsonStyle
) -> None:
    clean = npm.lock_json(parts, version)
    noisy = data.draw(npm.noisy_lock_json(clean))
    assert parse(style.dump(noisy), LOCK) == parse(JsonStyle().dump(clean), LOCK)


# ------------------------------------------------------------------ 3. adding a package


def assert_only_added(
    before: ParsedManifest, after: ParsedManifest, added: Expected, *, warnings: bool = True
) -> None:
    """The old packages are unchanged and in the same order, and the new ones are there."""
    new = {key for key, _ in added.packages}
    old_dependencies, old_warnings = without_places(before)
    dependencies, new_warnings = without_places(after)
    assert [d for d in dependencies if d.dedupe_key not in new] == old_dependencies
    assert packages_of(after) == packages_of(before) | merged_packages([added])
    if warnings and before.dependencies:
        assert set(old_warnings) <= set(new_warnings)


@given(st.data(), requirements.contents, requirements.packages())
def test_requirements_adding_a_package_keeps_the_others(
    data: st.DataObject, blocks: list[requirements.Block], new: requirements.Block
) -> None:
    assume(not merged_packages([new.expected]).keys() & _keys(b.expected for b in blocks))
    place = data.draw(st.integers(0, len(blocks)))
    before = parse(requirements.render(blocks), REQUIREMENTS)
    after = parse(requirements.render([*blocks[:place], new, *blocks[place:]]), REQUIREMENTS)
    assert_only_added(before, after, new.expected)


@given(st.data(), npm.package_contents, npm.package_entries())
def test_package_json_adding_a_package_keeps_the_others(
    data: st.DataObject, entries: list[npm.PackageEntry], new: npm.PackageEntry
) -> None:
    assume(new.name not in {entry.name for entry in entries})
    place = data.draw(st.integers(0, len(entries)))
    before = parse(JsonStyle().dump(npm.package_json(entries)), PACKAGE)
    more = [*entries[:place], new, *entries[place:]]
    after = parse(JsonStyle().dump(npm.package_json(more)), PACKAGE)
    # A section starts where its first package is, but the parser reads them in a fixed order.
    assert_only_added(before, after, new.expected)


@given(st.data(), npm.lock_contents, npm.lock_parts, lock_versions)
def test_lockfile_adding_a_package_keeps_the_others(
    data: st.DataObject, parts: list[npm.LockPart], new: npm.LockPart, version: int
) -> None:
    assume(new.name not in {part.name for part in parts})
    assume(not merged_packages([new.expected]).keys() & _keys(p.expected for p in parts))
    place = data.draw(st.integers(0, len(parts)))
    before = parse(JsonStyle().dump(npm.lock_json(parts, version)), LOCK)
    more = [*parts[:place], new, *parts[place:]]
    after = parse(JsonStyle().dump(npm.lock_json(more, version)), LOCK)
    # The warnings about `resolved` URLs count packages, so their text changes.
    assert_only_added(before, after, new.expected, warnings=False)


def _keys(parts: Iterable[Expected]) -> set[Key]:
    return set(merged_packages(parts))


# ------------------------------------------------------------------ 4. any upload at all


# More examples than the others, because there are more kinds of input.
@settings(max_examples=10 * settings().max_examples)
@given(
    hostile.uploads(), st.sampled_from(["format", "name", "other name"]), hostile.other_filenames
)
def test_any_upload_gives_a_storable_result_or_a_client_error(
    upload: tuple[bytes, str], chosen_by: str, filename: str | None
) -> None:
    content, format_name = upload
    if chosen_by == "name":
        filename = format_name
    result: ParsedManifest | AppError
    try:
        result = default_registry.parse(
            content, filename=filename, format_name=format_name if chosen_by == "format" else None
        )
    except AppError as exc:
        result = exc
    if isinstance(result, AppError):
        assert 400 <= result.status_code < 500
        assert result.detail
    else:
        assert_storable(result)
        assert result.dependencies or result.warnings


# ------------------------------------------------------------------ 5. credentials


@st.composite
def urls_with_a_secret(draw: st.DrawFn) -> tuple[Secret, str]:
    """URLs a tool accepts, and some with a host that can't be read."""
    secret = Secret("prop", draw(st.sampled_from(SEPARATORS)))
    plain, both = secret.halves[0], secret.text
    scheme = draw(st.sampled_from(["https", "HTTP", "git+https", "git+ssh", "ssh", "ftp", "git"]))
    host = draw(st.sampled_from(["h.example", "h.example:8443", "[::1]", "localhost", "h", "[bad"]))
    path = draw(st.sampled_from(["", "/", "/a/b.git", "/@s/p", "/a.git@v1", "/a-1.0.0.tgz"]))
    padding = "x" * draw(st.sampled_from([0, 0, 0, 250, 3_000]))  # over every length that is cut
    user = draw(
        st.sampled_from(
            [f"user:{both}", f":{both}", f"git:{both}", f"user:{padding}{both}", plain, f"{plain}:"]
        )
    )
    url = f"{scheme}://{user}@{host}{path}"
    if draw(st.integers(0, 3)) == 0:
        mark = draw(st.sampled_from(["?token=", "?a=b&token=", "#token="]))
        url = f"{scheme}://{host}{path}{mark}{plain}"
    return secret, url


def _package_with(url: str) -> JsonObject:
    return {"dependencies": {"lodash": "4.17.20", "a": url}}


def _lock_with(entry: JsonObject, root: JsonObject | None = None) -> JsonObject:
    return {"lockfileVersion": 3, "packages": {"": root or {}, "node_modules/a": entry}}


# Every place where a tool writes a URL, and some where it is a mistake.
_REQUIREMENT_PLACES = (
    "a @ {}",
    "a @ {} ; python_version > '3'",
    "{}",
    "{}#egg=a",
    "a=={}",
    "a==1 {}",
    "-e {}",
    "-e{}#egg=a",
    "-r {}",
    "--pre -c{}",
    "-i {}",
    "--extra-index-url={}",
    "--nope={}",
    "--nope {} {}",
    "a==1 --config-settings {}",
    "a==1 -r {}",
)
_JSON_PLACES: tuple[tuple[str, Callable[[str], JsonObject]], ...] = (
    (PACKAGE, _package_with),
    (PACKAGE, lambda u: _package_with(f"npm:{u}")),
    (PACKAGE, lambda u: _package_with(f"^1 || {u}")),
    (PACKAGE, lambda u: {"dependencies": {u: 1}}),
    (LOCK, lambda u: _lock_with({"version": "1.0.0", "resolved": u})),
    (LOCK, lambda u: _lock_with({"version": u})),
    (LOCK, lambda u: _lock_with({"resolved": u, "link": True})),
    (LOCK, lambda u: _lock_with({}, {"dependencies": {"b": u}})),
    (LOCK, lambda u: _lock_with({}, {"workspaces": [u]})),
    (LOCK, lambda u: {"lockfileVersion": u}),
    (LOCK, lambda u: {"lockfileVersion": 3, "packages": {u: {}}}),
    (LOCK, lambda u: {"lockfileVersion": 3, "packages": {u: 1}}),
)


def _shown(content: bytes, format_name: str) -> str:
    """Everything the parser returns or raises, as text."""
    try:
        manifest = parse(content, format_name)
    except AppError as exc:
        return f"{exc.detail} {exc} {exc.extra}"
    # `source` is only used in messages, which are checked here too.
    return repr([replace(d, source=None) for d in manifest.dependencies] + [*manifest.warnings])


@given(
    urls_with_a_secret(),
    st.sampled_from(_REQUIREMENT_PLACES),
    requirements.contents,
    requirements.contents,
)
def test_requirements_never_show_credentials(
    secret_url: tuple[Secret, str],
    place: str,
    before: list[requirements.Block],
    after: list[requirements.Block],
) -> None:
    secret, url = secret_url
    block = requirements.Block((place.replace("{}", url),))
    content = requirements.render([*before, block, *after])
    assert leaked(secret, decode_manifest(content))
    assert not leaked(secret, _shown(content, REQUIREMENTS))


@given(urls_with_a_secret(), st.sampled_from(_JSON_PLACES))
def test_npm_files_never_show_credentials(
    secret_url: tuple[Secret, str], place: tuple[str, Callable[[str], JsonObject]]
) -> None:
    secret, url = secret_url
    format_name, build = place
    assert not leaked(secret, _shown(json.dumps(build(url)).encode(), format_name))


# ------------------------------------------------------------------ 6. deduplication


def _pypi(name: str, version: str | None, is_dev: bool) -> ParsedDependency:
    pinned = version is not None
    return ParsedDependency(
        name=name,
        normalized_name=name,
        ecosystem=Ecosystem.PYPI,
        version=version,
        raw_spec=f"{name}=={version}",
        pin_status=PinStatus.PINNED if pinned else PinStatus.UNVERIFIABLE,
        unverifiable_reason=None if pinned else "version range",
        is_dev=is_dev,
    )


_GROUPS = {v: group for group, vs in enumerate(requirements.EQUAL_VERSIONS) for v in vs}
_versions = st.one_of(st.none(), st.sampled_from(list(_GROUPS)))


def _groups(dependencies: Iterable[ParsedDependency]) -> list[tuple[str, int | None, bool]]:
    return sorted(
        ((d.name, _GROUPS[d.version] if d.version else None, d.is_dev) for d in dependencies),
        key=repr,
    )


@given(
    st.data(),
    st.lists(st.builds(_pypi, st.sampled_from(["a", "b"]), _versions, st.booleans()), max_size=10),
)
def test_dedupe_is_stable_and_ignores_the_order(
    data: st.DataObject, dependencies: list[ParsedDependency]
) -> None:
    once = dedupe(dependencies)
    assert dedupe(once) == once
    assert dedupe([*dependencies, *once]) == once
    # One of each group, a dev dependency only if all of them are.
    wanted: dict[tuple[str, int | None], bool] = {}
    for name, group, is_dev in _groups(dependencies):
        wanted[(name, group)] = wanted.get((name, group), True) and is_dev
    assert _groups(once) == sorted(((*key, dev) for key, dev in wanted.items()), key=repr)
    assert _groups(dedupe(data.draw(st.permutations(dependencies)))) == _groups(once)


@given(st.data(), requirements.contents)
def test_requirements_order_and_repetition_change_nothing(
    data: st.DataObject, blocks: list[requirements.Block]
) -> None:
    manifest = parse(requirements.render(blocks), REQUIREMENTS)
    twice = parse(requirements.render(blocks + blocks), REQUIREMENTS)
    assert twice.dependencies == manifest.dependencies
    shuffled = parse(requirements.render(data.draw(st.permutations(blocks))), REQUIREMENTS)
    assert packages_of(shuffled) == packages_of(manifest)


@given(st.data(), npm.package_contents)
def test_package_json_order_changes_nothing(
    data: st.DataObject, entries: list[npm.PackageEntry]
) -> None:
    shuffled = data.draw(st.permutations(entries))
    results = [parse(JsonStyle().dump(npm.package_json(e)), PACKAGE) for e in (entries, shuffled)]
    assert packages_of(results[0]) == packages_of(results[1])


@given(st.data(), npm.lock_contents, lock_versions)
def test_lockfile_order_changes_nothing(
    data: st.DataObject, parts: list[npm.LockPart], version: int
) -> None:
    lock = npm.lock_json(parts, version)
    paths = data.draw(st.permutations(list(lock["packages"])))
    shuffled = {**lock, "packages": {path: lock["packages"][path] for path in paths}}
    results = [parse(JsonStyle().dump(d), LOCK) for d in (lock, shuffled)]
    assert packages_of(results[0]) == packages_of(results[1])
