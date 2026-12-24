"""Realistic package.json and package-lock.json files with known contents."""

from dataclasses import dataclass

from hypothesis import strategies as st

from app.core.types import JsonObject
from tests.strategies.common import Expected, Key, json_values, with_unknown_keys

KNOWN: dict[str, tuple[str, ...]] = {
    "lodash": ("4.17.20", "4.17.21"),
    "minimist": ("1.2.5", "0.0.8"),
    "react": ("18.2.0", "19.0.0-rc.1"),
    "@babel/core": ("7.23.0",),
    "@types/node": ("20.10.0", "18.0.0"),
    "JSONStream": ("1.3.5",),
    "socket.io": ("4.7.2",),
    "left-pad": ("1.3.0",),
    "esbuild": ("0.19.8", "0.19.8+build.1"),
    "a": ("1.0.0",),
}
names = st.sampled_from(sorted(KNOWN))

UNPINNED = (
    "^1.2.3",
    "~1.2",
    "1.x",
    "1.2",
    "*",
    "",
    "latest",
    ">=1.0.0 <2",
    "1.2.3 - 2.0.0",
    "^1 || ^2",
    "npm:lodash@4.17.20",
    "git+https://github.com/org/repo.git#v1.0.0",
    "github:org/repo",
    "org/repo#main",
    "file:../libs/x",
    "link:../libs/x",
    "workspace:*",
    "https://host.example/x-1.0.0.tgz",
)

# ------------------------------------------------------------------ package.json

SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies")
_PACKAGE_KEYS = frozenset({*SECTIONS, "lockfileVersion"})
_PACKAGE_NOISE: dict[str, object] = {
    "name": "app",
    "version": "1.0.0",
    "scripts": {"dependencies": "echo", "test": "jest"},
    "workspaces": ["packages/*"],
    "overrides": {"lodash": "4.17.21"},
    "resolutions": {"lodash": "4.17.21"},
    "bundledDependencies": ["lodash"],
    "peerDependenciesMeta": {"react": {"optional": True}},
}


@dataclass(frozen=True, slots=True)
class PackageEntry:
    section: str
    name: str
    spec: str
    version: str | None

    @property
    def expected(self) -> Expected:
        return Expected((((self.name, self.version), self.section == "devDependencies"),))


@st.composite
def package_entries(draw: st.DrawFn, name_strategy: st.SearchStrategy[str] = names) -> PackageEntry:
    section, name = draw(st.sampled_from(SECTIONS)), draw(name_strategy)
    if draw(st.booleans()):
        version = draw(st.sampled_from(KNOWN[name]))
        prefix = draw(st.sampled_from(["", "", "=", "v", "=v", "= ", " "]))
        return PackageEntry(section, name, prefix + version, version)
    return PackageEntry(section, name, draw(st.sampled_from(UNPINNED)), None)


# A name can be in several sections, but only once in each.
package_contents = st.lists(package_entries(), max_size=8, unique_by=lambda e: (e.section, e.name))


def package_json(entries: list[PackageEntry]) -> JsonObject:
    data: JsonObject = {}
    for entry in entries:
        data.setdefault(entry.section, {})[entry.name] = entry.spec
    return data


def noisy_package_json(data: JsonObject) -> st.SearchStrategy[JsonObject]:
    return with_unknown_keys(data, _PACKAGE_KEYS, _PACKAGE_NOISE)


# ------------------------------------------------------------------ package-lock.json


@dataclass(frozen=True, slots=True)
class LockPart:
    """One thing a project depends on, with everything npm writes about it.

    All its paths and root names come from one package name, so parts with different names never
    affect each other.
    """

    name: str
    expected: Expected
    entries: tuple[tuple[str, JsonObject], ...] = ()
    declared: tuple[tuple[str, str], ...] = ()  # (section, name) in the root project
    workspaces: tuple[str, ...] = ()


_integrity = "sha512-" + "Zz9+" * 21 + "ZQ=="
_DECLARED_SECTIONS = st.sampled_from(["dependencies", "optionalDependencies", "devDependencies"])
_OTHER_HOSTS = ("npm.corp.example", "codeload.github.com")


def _base(name: str) -> str:
    return name.rpartition("/")[2]


def _tarball(name: str, version: str, host: str = "registry.npmjs.org") -> str:
    return f"https://{host}/{name}/-/{_base(name)}-{version.partition('+')[0]}.tgz"


@st.composite
def _registry_entry(
    draw: st.DrawFn, name: str, version: str
) -> tuple[JsonObject, bool, tuple[tuple[str, str], ...]]:
    """(entry, is_dev, warnings)"""
    entry: JsonObject = {"version": version, "integrity": _integrity}
    warnings: tuple[tuple[str, str], ...] = ()
    source = draw(st.sampled_from(["registry", "registry", "none", "host", "mismatch"]))
    if source == "registry":
        entry["resolved"] = _tarball(name, version)
    elif source == "host":
        host = draw(st.sampled_from(_OTHER_HOSTS))
        entry["resolved"] = _tarball(name, version, host)
        warnings = (("the resolved URL isn't a standard", host),)
    elif source == "mismatch":
        entry["resolved"] = _tarball("other", "9.9.9")
        warnings = (("the resolved URL is for a different package", "package"),)
    flags = draw(st.sampled_from([{}, {}, {"dev": True}, {"devOptional": True}, {"peer": True}]))
    return entry | flags, "dev" in flags, warnings


_UNVERIFIABLE_ENTRIES: tuple[JsonObject, ...] = (
    {"version": "1.0.0", "resolved": "git+ssh://git@github.com/org/repo.git#a1b2c3d"},
    {"version": "1.0.0", "resolved": "GIT+HTTPS://github.com/org/repo.git"},
    {"version": "1.0.0", "resolved": "file:libs/x-1.0.0.tgz"},
    {"version": "file:libs/x"},
    {"version": ""},
    {"version": 7},
    {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
    {},
)
_KINDS = ("installed", "installed", "alias", "unverifiable", "missing", "link", "workspace")


@st.composite
def _lock_part(draw: st.DrawFn, name: str) -> LockPart:
    kind = draw(st.sampled_from([*_KINDS, "nested", "folder"]))
    version = draw(st.sampled_from(KNOWN[name]))
    base = _base(name)
    section = draw(_DECLARED_SECTIONS)
    declared = ((section, name),) if draw(st.booleans()) else ()

    if kind == "installed":
        entry, dev, warnings = draw(_registry_entry(name, version))
        return LockPart(
            name,
            Expected((((name, version), dev),), warnings),
            ((f"node_modules/{name}", entry),),
            declared,
        )
    if kind == "alias":
        entry, dev, warnings = draw(_registry_entry(name, version))
        alias = f"{base}-alias"
        return LockPart(
            name,
            Expected((((name, version), dev),), warnings),
            ((f"node_modules/{alias}", {"name": name, **entry}),),
            ((section, alias),),
        )
    if kind == "nested":  # also installed below another package, in another version
        inner = draw(names)
        inner_version = draw(st.sampled_from(KNOWN[inner]))
        entry, dev, warnings = draw(_registry_entry(name, version))
        entry2, dev2, warnings2 = draw(_registry_entry(inner, inner_version))
        path = f"node_modules/{name}"
        return LockPart(
            name,
            Expected(
                (((name, version), dev), ((inner, inner_version), dev2)), warnings + warnings2
            ),
            ((path, entry), (f"{path}/node_modules/{inner}", entry2)),
            declared,
        )
    if kind == "unverifiable":
        entry = draw(st.sampled_from(_UNVERIFIABLE_ENTRIES))
        dev = draw(st.booleans())
        entry = {**entry, "dev": True} if dev else entry
        return LockPart(
            name,
            Expected((((name, None), dev),)),
            ((f"node_modules/{name}", entry),),
            declared,
        )
    if kind == "missing":
        dev = section == "devDependencies"
        return LockPart(name, Expected((((name, None), dev),)), declared=((section, name),))
    if kind == "folder":  # neither a workspace nor the target of a link
        folder = f"old/{base}"
        warning = (f"{folder}: ", "neither a workspace nor the target of a link")
        return LockPart(name, Expected(warnings=(warning,)), ((folder, {"version": "1.0.0"}),))
    if kind == "link":  # "lodash": "file:vendor/lodash"
        folder = draw(st.sampled_from([f"vendor/{base}", f"../{base}"]))
        target: JsonObject = draw(st.sampled_from([{}, {"name": name}, {"version": "1.0.0"}]))
        entries: list[tuple[str, JsonObject]] = [
            (f"node_modules/{name}", {"resolved": folder, "link": True})
        ]
        if draw(st.booleans()):
            entries.append((folder, target))
        return LockPart(name, Expected((((name, None), False),)), tuple(entries), declared)
    # A workspace isn't reported itself, but what it declares is.
    folder = f"packages/{base}"
    dependency = f"{base}-dep"
    place = draw(st.sampled_from(["root", "own", "missing"]))
    key: Key = (dependency, None if place == "missing" else "1.0.0")
    entries = [
        (f"node_modules/@app/{base}", {"resolved": folder, "link": True}),
        (folder, {"name": f"@app/{base}", "version": "0.0.1", section: {dependency: "^1.0.0"}}),
    ]
    if place != "missing":
        above = "" if place == "root" else f"{folder}/"
        installed = {"version": "1.0.0", "resolved": _tarball(dependency, "1.0.0")}
        entries.append((f"{above}node_modules/{dependency}", installed))
    return LockPart(
        name,
        Expected(((key, place == "missing" and section == "devDependencies"),)),
        tuple(entries),
        workspaces=(draw(st.sampled_from([folder, "packages/*", "./packages/*"])),),
    )


lock_parts = names.flatmap(_lock_part)
# Different names, so that no part installs what another one declares as missing.
lock_contents = st.lists(lock_parts, max_size=5, unique_by=lambda part: part.name)


def lock_json(parts: list[LockPart], version: int = 3) -> JsonObject:
    root: JsonObject = {"name": "app", "version": "1.0.0"}
    packages: JsonObject = {"": root}
    for part in parts:
        for section, name in part.declared:
            root.setdefault(section, {})[name] = "^1.0.0"
        if part.workspaces:
            patterns = root.setdefault("workspaces", [])
            patterns += [w for w in part.workspaces if w not in patterns]
        packages |= {path: dict(entry) for path, entry in part.entries}
    data: JsonObject = {"name": "app", "lockfileVersion": version, "packages": packages}
    if version == 2:  # npm 7 also wrote the tree of version 1, for npm 6
        data["dependencies"] = {
            path.removeprefix("node_modules/"): {"version": entry.get("version", "file:x")}
            for path, entry in packages.items()
            if path.startswith("node_modules/")
        }
    return data


_ROOT_KEYS = frozenset({"lockfileVersion", "packages"})
_PROJECT_KEYS = frozenset({"workspaces", "name", "version", "link", "resolved", "dev", *SECTIONS})
_ROOT_NOISE: dict[str, object] = {
    "requires": True,
    "dependencies": {"left-pad": {"version": "1.3.0"}},
    "packageManager": "npm@10",
}
_ENTRY_NOISE: dict[str, object] = {
    "license": "MIT",
    "engines": {"node": ">=8"},
    "bin": {"x": "cli.js"},
    "funding": {"url": "https://opencollective.com/x"},
    "hasInstallScript": True,
    "inBundle": True,
    "deprecated": "use something else",
    "peerDependencies": {"react": "*"},
}
# What an installed package needs itself isn't checked: npm writes it as an entry.
_INSTALLED_NOISE = _ENTRY_NOISE | {"dependencies": {"x": "^1"}, "optionalDependencies": {"y": "1"}}


@st.composite
def noisy_lock_json(draw: st.DrawFn, data: JsonObject) -> JsonObject:
    packages: JsonObject = {}
    for path, entry in data["packages"].items():
        noise = _INSTALLED_NOISE if "node_modules/" in path else _ENTRY_NOISE
        known = _PROJECT_KEYS - noise.keys()
        packages[path] = draw(with_unknown_keys(entry, known, noise))
    return draw(with_unknown_keys({**data, "packages": packages}, _ROOT_KEYS, _ROOT_NOISE))


not_objects = json_values.filter(lambda value: not isinstance(value, dict))
