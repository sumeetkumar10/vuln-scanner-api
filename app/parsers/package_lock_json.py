"""package-lock.json / npm-shrinkwrap.json parser (lockfileVersion 2 and 3).

Every installed package has a resolved exact version in the ``packages`` map.
The package name is taken from the entry's ``name`` field when present (aliased
installs such as ``"foo": "npm:bar@1.0.0"`` are stored under ``node_modules/foo``
with ``"name": "bar"``), otherwise from the last ``node_modules/`` path segment.
lockfileVersion 1 is not supported.

Every entry gives a dependency, a warning or an error, except the root project and its
workspaces. A dependency that the root or a workspace declares, but that isn't
installed, is reported as unverifiable. A pinned entry whose ``resolved`` URL isn't the expected
npm registry tarball stays pinned, with a warning (see ``npm_resolved``).
"""

from app.core.errors import ManifestParseError
from app.core.limits import ParseLimits
from app.core.redact import redact_urls
from app.core.text import shorten
from app.core.types import JsonObject
from app.core.warnings import WarningList
from app.parsers.base import Ecosystem, EntryCounter, ParsedDependency, ParsedManifest
from app.parsers.npm import load_json_object, pinned_version, try_json_object
from app.parsers.npm_resolved import ResolvedChecks
from app.parsers.npm_workspaces import WorkspaceMatcher

SUPPORTED_VERSIONS = (2, 3)
_NODE_MODULES = "node_modules/"
_NON_REGISTRY_RESOLVED = ("git+", "git:", "github:", "file:")
_PLAIN_SCHEMES = frozenset(
    {"git", "git+ssh", "git+https", "git+http", "git+file", "github", "file"}
)
_FILE_SOURCE = "non-registry source (file)"
# (section, is_dev). Peer dependencies are left out: npm may legitimately not install them.
_DECLARED_SECTIONS = (
    ("dependencies", False),
    ("optionalDependencies", False),
    ("devDependencies", True),
)
# Folders above a workspace that are searched for node_modules, far more than real projects need.
_MAX_LOOKUP_FOLDERS = 32
_WORKSPACES_INCOMPLETE = (
    "some 'workspaces' patterns are unsupported or over a limit, so some workspace packages "
    "couldn't be identified and their declared dependencies weren't checked"
)


def _name_from_path(path: str) -> str | None:
    _, found, name = f"/{path}".rpartition(f"/{_NODE_MODULES}")
    return name if found and name else None  # none for a workspace folder such as "packages/app"


def _is_installed(path: str) -> bool:
    """Whether ``node_modules`` is a whole segment of the path, unlike in "my_node_modules/a"."""
    return f"/{_NODE_MODULES}" in f"/{path}"


def _is_link(entry: JsonObject) -> bool:
    return entry.get("link") is True


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _lookup_prefixes(folder: str) -> list[str]:
    """Where npm looks for a dependency of ``folder``: its node_modules, then each parent's.

    Too deep a folder is cut short, so its dependencies are reported rather than assumed
    installed.
    """
    prefixes: list[str] = []
    while folder and len(prefixes) < _MAX_LOOKUP_FOLDERS:
        prefixes.append(f"{folder}/{_NODE_MODULES}")
        folder = folder.rpartition("/")[0]
    if not folder:
        prefixes.append(_NODE_MODULES)
    return prefixes


class PackageLockJsonParser:
    format_name: str = "package-lock.json"
    ecosystem: Ecosystem = Ecosystem.NPM
    filename_patterns: tuple[str, ...] = ("package-lock.json", "npm-shrinkwrap.json")

    def __init__(self, limits: ParseLimits = ParseLimits()) -> None:
        self._limits = limits

    def sniff(self, text: str) -> bool:
        data = try_json_object(text)
        return data is not None and "lockfileVersion" in data

    def parse(self, text: str) -> ParsedManifest:
        data = load_json_object(text, "package-lock.json")
        if "lockfileVersion" not in data:
            raise ManifestParseError(
                "this has no 'lockfileVersion', so it isn't a package-lock.json that can be "
                "scanned. If it is a package.json, submit it with format=package.json, or name the "
                "file package.json and leave out format. If it is an old npm-shrinkwrap.json, "
                "regenerate it with npm 7 or newer."
            )
        lockfile_version = data["lockfileVersion"]
        if lockfile_version not in SUPPORTED_VERSIONS:
            shown = shorten(repr(lockfile_version), 40)
            raise ManifestParseError(
                f"Unsupported package-lock.json lockfileVersion {shown}; "
                "only versions 2 and 3 are supported. Regenerate it with npm 7 or newer."
            )
        packages = data.get("packages")
        if not isinstance(packages, dict):
            raise ManifestParseError("package-lock.json is missing the 'packages' object")
        counter = EntryCounter(self._limits.max_entries)
        counter.add(len(packages))
        for path, entry in packages.items():
            if not isinstance(entry, dict):
                raise ManifestParseError(
                    f"package-lock.json entry '{shorten(path)}' must be an object"
                )

        matcher = WorkspaceMatcher(packages.get("", {}).get("workspaces"))
        link_targets = {_text(e.get("resolved")) for e in packages.values() if _is_link(e)}
        dependencies: list[ParsedDependency] = []
        warnings = WarningList(self._limits.max_warnings)
        resolved_checks = ResolvedChecks()
        projects = [""] if "" in packages else []  # the root and its workspace folders
        for path, entry in packages.items():
            if path == "":
                continue
            if _is_link(entry):
                if (dep := self._link(path, entry, packages, matcher)) is not None:
                    dependencies.append(dep)
            elif _is_installed(path):
                if (dep := self._installed(path, entry)) is not None:
                    dependencies.append(dep)
                    if dep.version is not None:
                        resolved_checks.add(dep.name, dep.version, entry.get("resolved"))
                else:
                    warnings.add("{}: skipped entry without a package name", path)
            elif matcher.matches(path):
                projects.append(path)
            elif path not in link_targets:
                warnings.add(
                    "{}: skipped folder that is neither a workspace nor the target of a link", path
                )
        if matcher.incomplete:
            warnings.add_scan_wide(_WORKSPACES_INCOMPLETE)
        for folder in projects:
            dependencies.extend(self._not_installed(folder, packages, counter, warnings))
        for warning in resolved_checks.warnings():
            warnings.add_scan_wide(warning)
        return ParsedManifest(
            self.format_name, self.ecosystem, dependencies, list(warnings), warnings.omitted
        )

    def _link(
        self, path: str, entry: JsonObject, packages: JsonObject, matcher: WorkspaceMatcher
    ) -> ParsedDependency | None:
        """A link to a local folder, or None if the folder is one of the project's workspaces."""
        folder = _text(entry.get("resolved")) or ""
        if matcher.matches(folder):
            return None
        target = packages.get(folder, {}) if folder else {}
        name = _text(entry.get("name")) or _text(target.get("name")) or _name_from_path(path)
        return self._unverifiable(
            name or path,
            raw_spec=f"file:{folder}",
            reason=_FILE_SOURCE,
            is_dev=entry.get("dev") is True or target.get("dev") is True,
            source=path,
        )

    def _not_installed(
        self, folder: str, packages: JsonObject, counter: EntryCounter, warnings: WarningList
    ) -> list[ParsedDependency]:
        """Dependencies that a project folder declares but npm's lookup can't find.

        The lookup uses the ``node_modules`` key, so an alias is found by its own name.
        """
        missing: list[ParsedDependency] = []
        prefixes = _lookup_prefixes(folder)
        for section, is_dev in _DECLARED_SECTIONS:
            declared = packages[folder].get(section)
            if declared is None:
                continue
            if not isinstance(declared, dict):
                where = folder or "root project"
                warnings.add("{}: '{}' is not an object; not checked", where, section)
                continue
            counter.add(len(declared))
            for name, spec in declared.items():
                if any(prefix + name in packages for prefix in prefixes):
                    continue
                missing.append(
                    self._unverifiable(
                        name,
                        raw_spec=_text(spec) or "",
                        reason="declared but not installed in this lockfile",
                        is_dev=is_dev,
                        source=f"{folder}: {section}.{name}" if folder else f"{section}.{name}",
                    )
                )
        return missing

    def _installed(self, path: str, entry: JsonObject) -> ParsedDependency | None:
        name = _text(entry.get("name")) or _name_from_path(path)
        if name is None:
            return None
        is_dev = entry.get("dev") is True  # devOptional may install in production
        raw_version = _text(entry.get("version"))
        resolved = (_text(entry.get("resolved")) or "").lower()  # schemes ignore case
        version = pinned_version(raw_version, path) if raw_version else None

        if resolved.startswith(_NON_REGISTRY_RESOLVED):
            scheme = resolved.partition(":")[0]
            if scheme not in _PLAIN_SCHEMES:  # e.g. "git+user:password@host"
                scheme = redact_urls(resolved).partition(":")[0]
            reason = f"non-registry source ({scheme})"
        elif raw_version is None:
            reason = "no version in the lockfile"
        elif version is None:
            reason = f"non-semver version {raw_version}"
        else:
            return ParsedDependency.pinned(
                name=name,
                normalized_name=name,
                ecosystem=self.ecosystem,
                version=version,
                raw_spec=raw_version,
                is_dev=is_dev,
                source=path,
            )
        return self._unverifiable(
            name, raw_spec=raw_version or "", reason=reason, is_dev=is_dev, source=path
        )

    def _unverifiable(
        self, name: str, *, raw_spec: str, reason: str, is_dev: bool, source: str
    ) -> ParsedDependency:
        return ParsedDependency.unverifiable(
            name=name,
            normalized_name=name,
            ecosystem=self.ecosystem,
            raw_spec=raw_spec,
            reason=reason,
            is_dev=is_dev,
            source=source,
        )
