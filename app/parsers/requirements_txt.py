"""pip requirements file parser (PyPI).

Pinned means exactly one non-wildcard ``==`` / ``===`` specifier, e.g. ``requests==2.31.0``
(combined with other specifiers such as ``!=`` it still pins that single version).
Everything else is unverifiable: ranges, wildcards, bare names, URL / VCS / path
requirements and editable installs. ``-r`` / ``-c`` includes cannot be followed
because only one file is uploaded, so they are reported as warnings. So is any other option
that isn't known to be harmless (see ``pip_options``).
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from packaging.markers import InvalidMarker, Marker
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import Specifier
from packaging.utils import canonicalize_name

from app.core.errors import ManifestParseError
from app.core.limits import ParseLimits
from app.core.redact import HIDDEN
from app.core.text import shorten
from app.core.warnings import WarningList
from app.parsers.base import Ecosystem, EntryCounter, ParsedDependency, ParsedManifest
from app.parsers.pip_options import OptionKind, parse_options

# pip: a comment starts at "#" at line start or preceded by whitespace (keeps URL fragments).
# One \s, not \s+, here and below: \s+ backtracks quadratically on a long run of whitespace.
# Callers strip the rest of the run.
_COMMENT_RE = re.compile(r"(^|\s)#.*$")
# Per-requirement options (--hash, --config-settings, ...) follow the requirement.
_LINE_OPTION_RE = re.compile(r"\s--?[A-Za-z]")
# The parts that make one requirement expensive to parse: extras, specifiers and marker conditions.
_PART_RE = re.compile(r"[,(]|\b(?:and|or)\b")
_EGG_RE = re.compile(r"[#&]egg=(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)")
_URL_OR_PATH_RE = re.compile(r"^([a-z][a-z0-9+.-]*://|\.{0,2}/|[A-Za-z]:\\)|\.(whl|zip|tar\.gz)$")
_ARCHIVES = (  # pip's list
    *(".zip", ".whl", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz"),
    *(".tar.xz", ".txz", ".tar.lz", ".tlz", ".tar.lzma"),
)
_EXTRAS_AT_END_RE = re.compile(r"\[[\w\s.,-]*\]$")
# pip would accept these in a path that exists. Here they rather mean a mistyped requirement or URL.
_NOT_IN_A_PATH_RE = re.compile(r"://|[\s<>=!~'\"()\[\]{}]")


@dataclass(frozen=True, slots=True)
class _LogicalLine:
    number: int  # first physical line, 1-based
    text: str


def _logical_lines(text: str, max_length: int) -> Iterator[_LogicalLine]:
    """Join backslash continuations and strip comments, like pip does. Skips empty lines."""
    buffer: list[str] = []
    start = 0
    for number, physical in enumerate(text.splitlines(), start=1):
        if not buffer:
            start = number
        # A comment line never continues, even if it ends in a backslash; it ends any
        # continuation it appears in.
        content = physical.lstrip()
        is_comment = content.startswith("#")
        if not buffer and (is_comment or not content):
            continue
        if physical.endswith("\\") and not is_comment:
            buffer.append(physical[:-1])
            continue
        # The space keeps "#" a comment when the line before it ends right at its backslash.
        buffer.append(f" {physical}" if is_comment else physical)
        yield from _join(start, buffer, max_length)
        buffer = []
    if buffer:  # file ended with a continuation
        yield from _join(start, buffer, max_length)


def _join(start: int, parts: list[str], max_length: int) -> Iterator[_LogicalLine]:
    joined = _COMMENT_RE.sub("", "".join(parts)).strip()
    if len(joined) > max_length:
        raise ManifestParseError(
            f"line {start}: invalid requirement line, longer than {max_length} characters "
            "(comments don't count, continuation lines do)"
        )
    if joined:
        yield _LogicalLine(start, joined)


def _pinned_version(specifiers: list[Specifier]) -> tuple[str | None, str | None]:
    """Return (version, None) when pinned, else (None, reason)."""
    if not specifiers:
        return None, "no version specifier"
    exact = [s for s in specifiers if s.operator in ("==", "===")]
    wildcard = [s for s in exact if s.version.endswith(".*")]
    exact = [s for s in exact if not s.version.endswith(".*")]
    if len(exact) == 1:
        return exact[0].version, None
    if len(exact) > 1:
        return None, f"conflicting exact specifiers {','.join(map(str, exact))}"
    if wildcard:
        return None, f"wildcard version {wildcard[0]}"
    joined = ",".join(sorted(map(str, specifiers)))
    return None, f"version range {joined}"


def _is_local_path(text: str) -> bool:
    """Whether a line that isn't a valid requirement or known to ``_URL_OR_PATH_RE`` is a path.

    pip looks for a leading dot, a separator or an archive name, and then whether it
    exists. Only the text is known here, so a line that could also be a typing error is no path.
    """
    path, _, marker = text.split("#", 1)[0].partition(";")
    path = _EXTRAS_AT_END_RE.sub("", path.strip()).rstrip()
    looks_like_path = (
        path.startswith(".") or "/" in path or "\\" in path or path.lower().endswith(_ARCHIVES)
    )
    if not looks_like_path or _NOT_IN_A_PATH_RE.search(path):
        return False
    if marker.strip():
        try:
            Marker(marker)
        except (InvalidMarker, RecursionError, ValueError):  # some versions raise the last two
            return False
    return True


def _hide_before_at(text: str) -> str:
    """Hide what is in front of the last "@", which can be a token: "org/TOKEN@host/repo"."""
    before, _, after = text.rpartition("@")
    return f"{HIDDEN}@{after}" if before else text


class RequirementsTxtParser:
    format_name: str = "requirements.txt"
    ecosystem: Ecosystem = Ecosystem.PYPI
    filename_patterns: tuple[str, ...] = ("*requirements*.txt", "constraints*.txt")

    def __init__(self, limits: ParseLimits = ParseLimits()) -> None:
        self._limits = limits

    def sniff(self, text: str) -> bool:
        # Plain-text requirement lists are too ambiguous to detect by content alone.
        return False

    def parse(self, text: str) -> ParsedManifest:
        dependencies: list[ParsedDependency] = []
        warnings = WarningList(self._limits.max_warnings)
        counter = EntryCounter(self._limits.max_entries)
        for line in _logical_lines(text, self._limits.max_line_length):
            source = f"line {line.number}"
            if line.text.startswith("-"):
                requirement_text, options_text = "", line.text
            elif option := _LINE_OPTION_RE.search(line.text):
                requirement_text = line.text[: option.start()].strip()
                options_text = line.text[option.start() + 1 :]
            else:
                requirement_text, options_text = line.text, ""

            if requirement_text:
                counter.add(1 + sum(1 for _ in _PART_RE.finditer(requirement_text)))
                if dep := self._requirement(requirement_text, source, warnings):
                    dependencies.append(dep)
            for kind, value in parse_options(options_text, source, counter, warnings):
                if kind is OptionKind.INCLUDE:
                    warnings.add(
                        "{}: skipped include '{}' (only the uploaded file is scanned)",
                        source,
                        value,
                    )
                elif requirement_text:  # pip ignores it too
                    warnings.add("{}: ignored editable install after a requirement", source)
                elif dep := self._editable(value, source):
                    dependencies.append(dep)
                else:
                    warnings.add("{}: skipped editable install without #egg= name", source)
        return ParsedManifest(
            self.format_name, self.ecosystem, dependencies, list(warnings), warnings.omitted
        )

    def _editable(self, target: str, source: str) -> ParsedDependency | None:
        egg = _EGG_RE.search(target)
        if egg is None:
            return None
        return self._unverifiable(
            egg["name"], f"-e {target}", "editable install from local path or VCS", source
        )

    def _requirement(
        self, text: str, source: str, warnings: WarningList
    ) -> ParsedDependency | None:
        try:
            req = Requirement(text)
        except InvalidRequirement as exc:
            is_known = _URL_OR_PATH_RE.search(text.split("#", 1)[0]) is not None
            if not is_known and not _is_local_path(text):
                raise ManifestParseError(
                    f"{source}: invalid requirement '{shorten(text)}': {shorten(str(exc))}"
                ) from exc
            egg = _EGG_RE.search(text)
            if egg is None:
                warnings.add("{}: skipped URL or path requirement without #egg= name", source)
                return None
            shown = text if is_known else _hide_before_at(text)
            return self._unverifiable(egg["name"], shown, "URL or local path requirement", source)
        except (RecursionError, ValueError) as exc:  # not raised by the packaging we ship
            raise ManifestParseError(f"{source}: invalid requirement '{shorten(text)}'") from exc

        if req.url:
            return self._unverifiable(req.name, text, "direct URL reference", source)
        version, reason = _pinned_version(list(req.specifier))
        if version is None:
            if reason is None:  # _pinned_version returns a version or a reason
                raise RuntimeError(f"{source}: no version and no reason")
            return self._unverifiable(req.name, text, reason, source)
        return ParsedDependency.pinned(
            name=req.name,
            normalized_name=canonicalize_name(req.name),
            ecosystem=self.ecosystem,
            version=version,
            raw_spec=text,
            source=source,
        )

    def _unverifiable(self, name: str, raw_spec: str, reason: str, source: str) -> ParsedDependency:
        return ParsedDependency.unverifiable(
            name=name,
            normalized_name=canonicalize_name(name),
            ecosystem=self.ecosystem,
            raw_spec=raw_spec,
            reason=reason,
            source=source,
        )
