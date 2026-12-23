"""package.json parser (npm).

package.json declares ranges, so most entries are unverifiable; only exact
versions (``1.2.3``, ``v1.2.3``, ``=1.2.3``) are pinned. Upload package-lock.json
for a full, verifiable scan. A lockfile read as package.json would look empty, so it is
rejected.
"""

from app.core.errors import ManifestParseError
from app.core.limits import ParseLimits
from app.core.text import shorten
from app.parsers.base import Ecosystem, EntryCounter, ParsedDependency, ParsedManifest
from app.parsers.npm import load_json_object, pinned_version, try_json_object, unpinned_reason

# (section, is_dev); runtime sections first so a name in several sections dedupes as runtime.
SECTIONS: tuple[tuple[str, bool], ...] = (
    ("dependencies", False),
    ("optionalDependencies", False),
    ("peerDependencies", False),
    ("devDependencies", True),
)


class PackageJsonParser:
    format_name: str = "package.json"
    ecosystem: Ecosystem = Ecosystem.NPM
    filename_patterns: tuple[str, ...] = ("package.json",)

    def __init__(self, limits: ParseLimits = ParseLimits()) -> None:
        self._limits = limits

    def sniff(self, text: str) -> bool:
        data = try_json_object(text)
        if data is None or "lockfileVersion" in data:
            return False
        return any(isinstance(data.get(section), dict) for section, _ in SECTIONS)

    def parse(self, text: str) -> ParsedManifest:
        data = load_json_object(text, "package.json")
        if "lockfileVersion" in data:
            raise ManifestParseError(
                "this is a package-lock.json (it has 'lockfileVersion'), not a package.json. "
                "Submit it with format=package-lock.json, or name the file package-lock.json "
                "and leave out format."
            )
        counter = EntryCounter(self._limits.max_entries)
        dependencies: list[ParsedDependency] = []
        for section, is_dev in SECTIONS:
            entries = data.get(section)
            if entries is None:
                continue
            if not isinstance(entries, dict):
                raise ManifestParseError(f"package.json '{section}' must be an object")
            counter.add(len(entries))
            for name, spec in entries.items():
                dependencies.append(self._dependency(name, spec, section, is_dev))
        return ParsedManifest(self.format_name, self.ecosystem, dependencies)

    def _dependency(self, name: str, spec: object, section: str, is_dev: bool) -> ParsedDependency:
        source = f"{section}.{name}"
        if not isinstance(spec, str):
            raise ManifestParseError(
                f"package.json {shorten(source)}: version spec must be a string"
            )
        version = pinned_version(spec, source)
        if version is not None:
            return ParsedDependency.pinned(
                name=name,
                normalized_name=name,
                ecosystem=self.ecosystem,
                version=version,
                raw_spec=spec,
                is_dev=is_dev,
                source=source,
            )
        return ParsedDependency.unverifiable(
            name=name,
            normalized_name=name,
            ecosystem=self.ecosystem,
            raw_spec=spec,
            reason=unpinned_reason(spec),
            is_dev=is_dev,
            source=source,
        )
