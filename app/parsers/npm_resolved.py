"""Checks where package-lock.json says each pinned package was downloaded from.

A pinned entry is looked up in OSV by its name and version, but npm installs whatever the
``resolved`` URL returns. ``ResolvedChecks`` collects the entries where that may not be the
same package and turns them into at most two warnings. It never changes a dependency.

URLs may hold credentials, so the warnings only show hosts, package names and versions. Every
check takes linear time in the length of the URL.
"""

import re
from collections.abc import Collection, Iterable
from itertools import islice
from urllib.parse import SplitResult, unquote, urlsplit

from app.core.text import shorten
from app.parsers.npm import exact_version

_REGISTRY_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})
_NAME_RE = re.compile(r"(@[A-Za-z0-9_.~-]+/)?[A-Za-z0-9_.~!'()*-]+")
_FILE_VERSION_RE = re.compile(r"-(?=\d+\.\d+\.\d)")
_HOST_RE = re.compile(r"[a-z0-9_.:-]{1,253}")
_NO_HOST = "(no valid host)"
_MAX_EXAMPLES = 5
_MAX_SHOWN = 80  # characters of a name or version


class ResolvedChecks:
    def __init__(self) -> None:
        # Dicts used as ordered sets, so a package installed in several places counts once.
        self._mismatched: dict[tuple[str, str], tuple[str, str]] = {}  # what the URL has
        self._other: dict[tuple[str, str], None] = {}
        self._other_hosts: dict[str, None] = {}

    def add(self, name: str, version: str, resolved: object) -> None:
        """Check one pinned entry; ``resolved`` is the raw JSON value, None if missing."""
        if resolved is None:  # bundled packages, or omit-lockfile-registry-resolved
            return
        url = _split(resolved)
        found = _registry_package(url.path) if url else None
        if found is not None:
            _, folder_name, file_name, found_version = found
            found_name = folder_name if folder_name != name else file_name
            if found_name != name or _public(found_version) != _public(version):
                self._mismatched.setdefault((name, version), (found_name, found_version))
        if not (
            url
            and url.scheme == "https"
            and url.hostname in _REGISTRY_HOSTS
            and url.port in (None, 443)
            and found is not None
            and found[0] == ""
        ):
            self._other[(name, version)] = None
            self._other_hosts[_shown_host(url)] = None

    def warnings(self) -> list[str]:
        warnings: list[str] = []
        if self._mismatched:
            examples = _examples(map(_mismatch, self._mismatched.items()), len(self._mismatched))
            warnings.append(
                "the resolved URL is for a different package or version for "
                f"{_packages(self._mismatched)}, so the installed package may not be the one "
                f"checked: {examples}"
            )
        if self._other:
            warnings.append(
                "the resolved URL isn't a standard https npm registry URL for "
                f"{_packages(self._other)}, checked as the public npm package of the same name "
                f"and version; hosts: {_examples(self._other_hosts, len(self._other_hosts))}"
            )
        return warnings


def _split(resolved: object) -> SplitResult | None:
    """The parsed URL, or None if it is malformed.

    Node reads a backslash as "/", so ``https://a\\@b/`` goes to host a there and to host b here.
    """
    if not isinstance(resolved, str) or "\\" in resolved:
        return None
    try:
        url = urlsplit(resolved)
        _ = url.port  # raises ValueError if invalid
    except ValueError:
        return None
    return url if url.scheme and url.hostname else None


def _registry_package(path: str) -> tuple[str, str, str, str] | None:
    """Split ``<prefix>/<name>/-/<file>-<version>.tgz``, or None if it has another shape.

    Returns (prefix, name, file, version). ``file`` equals ``name`` when the file is named after
    the package, as it should be.
    """
    folder, _, file = unquote(path).rpartition("/-/")
    prefix, _, base = folder.rpartition("/")
    name = base
    parent, _, scope = prefix.rpartition("/")
    if scope.startswith("@"):
        prefix, name = parent, f"{scope}/{base}"
        file = file.removeprefix(f"{scope}/")  # some registries repeat it: @s/a/-/@s/a-1.0.0.tgz
    if not file.endswith(".tgz") or not _NAME_RE.fullmatch(name):
        return None
    stem = file.removesuffix(".tgz")

    file_name = name
    version = exact_version(stem[len(base) + 1 :]) if stem.startswith(f"{base}-") else None
    if version is None and (match := _FILE_VERSION_RE.search(stem)):
        file_name, version = stem[: match.start()], exact_version(stem[match.end() :])
    if version is None or not _NAME_RE.fullmatch(file_name):
        return None
    return prefix, name, file_name, version


def _public(version: str) -> str:
    """The version without build metadata, which npm drops when a package is published."""
    return version.partition("+")[0]


def _shown_host(url: SplitResult | None) -> str:
    host = url.hostname if url else None
    return host if host and _HOST_RE.fullmatch(host) else _NO_HOST


def _label(name: str, version: str) -> str:
    return f"{shorten(name, _MAX_SHOWN)}@{shorten(version, _MAX_SHOWN)}"


def _mismatch(item: tuple[tuple[str, str], tuple[str, str]]) -> str:
    package, found = item
    return f"{_label(*package)} (URL has {_label(*found)})"


def _packages(packages: Collection[object]) -> str:
    return "1 package" if len(packages) == 1 else f"{len(packages)} packages"


def _examples(items: Iterable[str], count: int) -> str:
    """The first few of ``count`` items. The others are never built, there can be thousands."""
    shown = ", ".join(islice(items, _MAX_EXAMPLES))
    more = count - _MAX_EXAMPLES
    return f"{shown} and {more} more" if more > 0 else shown
