"""package-lock.json / npm-shrinkwrap.json parser (lockfileVersion 2 and 3).

Every installed package has a resolved exact version in the ``packages`` map.
The package name is taken from the entry's ``name`` field when present (aliased
installs such as ``"foo": "npm:bar@1.0.0"`` are stored under ``node_modules/foo``
with ``"name": "bar"``), otherwise from the last ``node_modules/`` path segment.
lockfileVersion 1 is not supported.
"""

from app.core.errors import ManifestParseError
from app.core.types import JsonObject
from app.parsers.base import Ecosystem, ParsedDependency, ParsedManifest
from app.parsers.npm import exact_version, load_json_object, try_json_object

SUPPORTED_VERSIONS = (2, 3)
_NODE_MODULES = "node_modules/"
_NON_REGISTRY_RESOLVED = ("git+", "git:", "github:", "file:")


def _name_from_path(path: str) -> str | None:
    idx = path.rfind(_NODE_MODULES)
    if idx == -1:
        return None  # workspace folder such as "packages/app"
    return path[idx + len(_NODE_MODULES) :] or None


class PackageLockJsonParser:
    format_name: str = "package-lock.json"
    ecosystem: Ecosystem = Ecosystem.NPM
    filename_patterns: tuple[str, ...] = ("package-lock.json", "npm-shrinkwrap.json")

    def sniff(self, text: str) -> bool:
        data = try_json_object(text)
        return data is not None and "lockfileVersion" in data

    def parse(self, text: str) -> ParsedManifest:
        data = load_json_object(text, "package-lock.json")
        lockfile_version = data.get("lockfileVersion")
        if lockfile_version not in SUPPORTED_VERSIONS:
            raise ManifestParseError(
                f"Unsupported package-lock.json lockfileVersion {lockfile_version!r}; "
                "only versions 2 and 3 are supported. Regenerate it with npm 7 or newer."
            )
        packages = data.get("packages")
        if not isinstance(packages, dict):
            raise ManifestParseError("package-lock.json is missing the 'packages' object")

        dependencies: list[ParsedDependency] = []
        warnings: list[str] = []
        for path, entry in packages.items():
            if path == "" or not isinstance(entry, dict) or entry.get("link"):
                continue  # root project, malformed entry, or symlinked workspace
            if (dep := self._dependency(path, entry, warnings)) is not None:
                dependencies.append(dep)
        return ParsedManifest(self.format_name, self.ecosystem, dependencies, warnings)

    def _dependency(
        self, path: str, entry: JsonObject, warnings: list[str]
    ) -> ParsedDependency | None:
        path_name = _name_from_path(path)
        if path_name is None:
            return None  # workspace source folder (not installed from the registry)
        declared = entry.get("name")
        name = declared if isinstance(declared, str) and declared else path_name
        is_dev = entry.get("dev") is True  # devOptional may install in production
        raw_version = entry.get("version")
        resolved = entry.get("resolved")
        if not isinstance(raw_version, str):
            warnings.append(f"{path}: skipped entry without a version")
            return None

        reason: str | None = None
        version = exact_version(raw_version)
        if isinstance(resolved, str) and resolved.startswith(_NON_REGISTRY_RESOLVED):
            reason = f"non-registry source ({resolved.split(':', 1)[0]})"
        elif version is None:
            reason = f"non-semver version {raw_version}"

        if reason is None and version is not None:
            return ParsedDependency.pinned(
                name=name,
                normalized_name=name,
                ecosystem=self.ecosystem,
                version=version,
                raw_spec=raw_version,
                is_dev=is_dev,
                source=path,
            )
        return ParsedDependency.unverifiable(
            name=name,
            normalized_name=name,
            ecosystem=self.ecosystem,
            raw_spec=raw_version,
            reason=reason or "unknown",
            is_dev=is_dev,
            source=path,
        )
