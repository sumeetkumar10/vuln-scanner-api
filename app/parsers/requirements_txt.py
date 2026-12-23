"""pip requirements file parser (PyPI).

Pinned means exactly one non-wildcard ``==`` / ``===`` specifier, e.g. ``requests==2.31.0``
(combined with other specifiers such as ``!=`` it still pins that single version).
Everything else is unverifiable: ranges, wildcards, bare names, URL / VCS / path
requirements and editable installs. ``-r`` / ``-c`` includes cannot be followed
because only one file is uploaded, so they are reported as warnings. So is any other option
that isn't known to be harmless (see ``pip_options``).
"""

import re
from dataclasses import dataclass

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import Specifier
from packaging.utils import canonicalize_name

from app.core.errors import ManifestParseError
from app.core.text import shorten
from app.parsers.base import Ecosystem, ParsedDependency, ParsedManifest
from app.parsers.pip_options import OptionKind, parse_options

# pip: a comment starts at "#" at line start or preceded by whitespace (keeps URL fragments).
# One \s, not \s+, here and below: \s+ backtracks quadratically on a long run of whitespace.
# Callers strip the rest of the run.
_COMMENT_RE = re.compile(r"(^|\s)#.*$")
# Per-requirement options (--hash, --config-settings, ...) follow the requirement.
_LINE_OPTION_RE = re.compile(r"\s--?[A-Za-z]")
_EGG_RE = re.compile(r"[#&]egg=(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)")
_URL_OR_PATH_RE = re.compile(r"^([a-z][a-z0-9+.-]*://|\.{0,2}/|[A-Za-z]:\\)|\.(whl|zip|tar\.gz)$")


@dataclass(frozen=True, slots=True)
class _LogicalLine:
    number: int  # first physical line, 1-based
    text: str


def _logical_lines(text: str) -> list[_LogicalLine]:
    """Join backslash continuations and strip comments, like pip does."""
    lines: list[_LogicalLine] = []
    buffer: list[str] = []
    start = 0
    for number, physical in enumerate(text.splitlines(), start=1):
        if not buffer:
            start = number
        # A comment line never continues, even if it ends in a backslash; it ends any
        # continuation it appears in.
        is_comment = physical.lstrip().startswith("#")
        if physical.endswith("\\") and not is_comment:
            buffer.append(physical[:-1])
            continue
        # The space keeps "#" a comment when the line before it ends right at its backslash.
        buffer.append(f" {physical}" if is_comment else physical)
        joined = _COMMENT_RE.sub("", "".join(buffer)).strip()
        buffer = []
        if joined:
            lines.append(_LogicalLine(start, joined))
    if buffer:  # file ended with a continuation
        joined = _COMMENT_RE.sub("", "".join(buffer)).strip()
        if joined:
            lines.append(_LogicalLine(start, joined))
    return lines


def _pinned_version(specifiers: list[Specifier]) -> tuple[str | None, str | None]:
    """Return (version, None) when pinned, else (None, reason)."""
    if not specifiers:
        return None, "no version specifier"
    exact = [s for s in specifiers if s.operator in ("==", "===")]
    wildcard = [s for s in exact if s.version.endswith(".*")]
    exact = [s for s in exact if s not in wildcard]
    if len(exact) == 1:
        return exact[0].version, None
    if len(exact) > 1:
        return None, f"conflicting exact specifiers {','.join(map(str, exact))}"
    if wildcard:
        return None, f"wildcard version {wildcard[0]}"
    joined = ",".join(sorted(map(str, specifiers)))
    return None, f"version range {joined}"


class RequirementsTxtParser:
    format_name: str = "requirements.txt"
    ecosystem: Ecosystem = Ecosystem.PYPI
    filename_patterns: tuple[str, ...] = ("*requirements*.txt", "constraints*.txt")

    def sniff(self, text: str) -> bool:
        # Plain-text requirement lists are too ambiguous to detect by content alone.
        return False

    def parse(self, text: str) -> ParsedManifest:
        dependencies: list[ParsedDependency] = []
        warnings: list[str] = []
        for line in _logical_lines(text):
            source = f"line {line.number}"
            if line.text.startswith("-"):
                requirement_text, options_text = "", line.text
            elif option := _LINE_OPTION_RE.search(line.text):
                requirement_text = line.text[: option.start()].strip()
                options_text = line.text[option.start() + 1 :]
            else:
                requirement_text, options_text = line.text, ""

            if requirement_text and (dep := self._requirement(requirement_text, source, warnings)):
                dependencies.append(dep)
            for kind, text_or_message in parse_options(options_text):
                if kind is OptionKind.WARNING:
                    warnings.append(f"{source}: {text_or_message}")
                elif kind is OptionKind.INCLUDE:
                    warnings.append(
                        f"{source}: skipped include '{text_or_message}' "
                        "(only the uploaded file is scanned)"
                    )
                elif requirement_text:  # pip ignores it too
                    warnings.append(f"{source}: ignored editable install after a requirement")
                elif dep := self._editable(text_or_message, source):
                    dependencies.append(dep)
                else:
                    warnings.append(f"{source}: skipped editable install without #egg= name")
        return ParsedManifest(self.format_name, self.ecosystem, dependencies, warnings)

    def _editable(self, target: str, source: str) -> ParsedDependency | None:
        egg = _EGG_RE.search(target)
        if egg is None:
            return None
        return self._unverifiable(
            egg["name"], f"-e {target}", "editable install from local path or VCS", source
        )

    def _requirement(self, text: str, source: str, warnings: list[str]) -> ParsedDependency | None:
        try:
            req = Requirement(text)
        except InvalidRequirement as exc:
            if not _URL_OR_PATH_RE.search(text.split("#", 1)[0]):
                raise ManifestParseError(
                    f"{source}: invalid requirement '{shorten(text)}': {shorten(str(exc))}"
                ) from exc
            egg = _EGG_RE.search(text)
            if egg is None:
                warnings.append(f"{source}: skipped URL or path requirement without #egg= name")
                return None
            return self._unverifiable(egg["name"], text, "URL or local path requirement", source)
        except (RecursionError, ValueError) as exc:  # not raised by the packaging we ship
            raise ManifestParseError(f"{source}: invalid requirement '{shorten(text)}'") from exc

        if req.url:
            return self._unverifiable(req.name, text, "direct URL reference", source)
        version, reason = _pinned_version(list(req.specifier))
        if version is None:
            if reason is None:  # _pinned_version returns a version or a reason
                raise RuntimeError(f"no version and no reason for {text!r}")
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
