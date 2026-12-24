"""Parser lookup, format detection and the single parsing entry point.

To add a format: implement ``ManifestParser`` in a new module and add an
instance to ``build_default_registry``.
"""

from dataclasses import replace
from fnmatch import fnmatchcase
from pathlib import PurePosixPath

from app.core.errors import UnsupportedFormatError
from app.core.limits import ParseLimits
from app.core.redact import redact_urls
from app.core.text import shorten
from app.parsers.base import (
    ManifestParser,
    ParsedDependency,
    ParsedManifest,
    check_storable,
    decode_manifest,
    dedupe,
)
from app.parsers.package_json import PackageJsonParser
from app.parsers.package_lock_json import PackageLockJsonParser
from app.parsers.requirements_txt import RequirementsTxtParser


class ParserRegistry:
    def __init__(self) -> None:
        self._parsers: dict[str, ManifestParser] = {}

    def register(self, parser: ManifestParser) -> None:
        if parser.format_name in self._parsers:
            raise ValueError(f"parser for {parser.format_name!r} already registered")
        self._parsers[parser.format_name] = parser

    @property
    def formats(self) -> list[str]:
        return list(self._parsers)

    def get(self, format_name: str) -> ManifestParser:
        try:
            return self._parsers[format_name]
        except KeyError:
            raise UnsupportedFormatError(
                f"Unknown format {shorten(format_name)!r}; supported: {', '.join(self.formats)}"
            ) from None

    def detect(self, filename: str | None, text: str) -> ManifestParser:
        if filename:
            basename = PurePosixPath(filename.replace("\\", "/")).name.lower()
            for parser in self._parsers.values():
                if any(fnmatchcase(basename, p) for p in parser.filename_patterns):
                    return parser
        for parser in self._parsers.values():
            if parser.sniff(text):
                return parser
        raise UnsupportedFormatError(
            f"Could not detect the manifest format of "
            f"{shorten(filename or 'the upload')!r}; "
            f"supported: {', '.join(self.formats)} (or pass 'format' explicitly)"
        )

    def parse(
        self, content: bytes, *, filename: str | None = None, format_name: str | None = None
    ) -> ParsedManifest:
        """Decode, detect (unless ``format_name`` is given), parse, dedupe, redact and check.

        A manifest without any dependency gets a warning, so it can't pass for a clean scan.
        Credentials in URLs are redacted here for every format, after parsing, so that it can't
        change what was found. ``shorten`` already did it for warnings and errors.
        """
        text = decode_manifest(content)
        parser = self.get(format_name) if format_name else self.detect(filename, text)
        manifest = parser.parse(text)
        warnings = list(manifest.warnings)
        if not manifest.dependencies:
            warnings.append(
                f"no dependencies found in this {manifest.format_name}, so nothing was checked"
            )
        result = ParsedManifest(
            format_name=manifest.format_name,
            ecosystem=manifest.ecosystem,
            dependencies=[_redacted(dep) for dep in dedupe(manifest.dependencies)],
            warnings=warnings,
            omitted_warnings=manifest.omitted_warnings,
        )
        check_storable(result)
        return result


def _redacted(dep: ParsedDependency) -> ParsedDependency:
    raw_spec = redact_urls(dep.raw_spec)
    reason = dep.unverifiable_reason
    if reason and reason.endswith(f" {dep.raw_spec}"):  # "version range <spec>": don't do it twice
        reason = redact_urls(reason[: -len(dep.raw_spec)]) + raw_spec
    elif reason:
        reason = redact_urls(reason)
    if raw_spec == dep.raw_spec and reason == dep.unverifiable_reason:
        return dep
    return replace(dep, raw_spec=raw_spec, unverifiable_reason=reason)


def build_default_registry(limits: ParseLimits = ParseLimits()) -> ParserRegistry:
    registry = ParserRegistry()
    # Order matters for content sniffing: the lockfile check is the most specific.
    registry.register(PackageLockJsonParser(limits))
    registry.register(PackageJsonParser(limits))
    registry.register(RequirementsTxtParser(limits))
    return registry


default_registry = build_default_registry()
