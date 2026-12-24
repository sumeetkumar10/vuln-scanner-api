"""The capped list of a scan's warnings."""

from collections.abc import Iterable, Iterator

from app.core.text import shorten

# A backstop: warnings shorten the input they echo, so that they stay complete. Above the longest
# one we build, about 1,950 characters (five examples of a mismatched `resolved` URL).
MAX_WARNING_LENGTH = 2_000


class WarningList:
    """Warnings in the order they were added, without exact duplicates.

    Over the limit a warning is counted in ``omitted`` but never built. Warnings about the whole
    scan are always kept; there are only a few kinds of them.
    """

    def __init__(self, limit: int, warnings: Iterable[str] = (), omitted: int = 0) -> None:
        self._limit = limit
        self._warnings = dict.fromkeys(warnings)  # used as an ordered set
        self.omitted = omitted

    def __iter__(self) -> Iterator[str]:
        return iter(self._warnings)

    def add(self, template: str, *parts: object) -> None:
        """Add ``template.format(*parts)`` with each part shortened, or just the text."""
        warning = "" if parts else shorten(template, MAX_WARNING_LENGTH)
        if not parts and warning in self._warnings:
            return
        if len(self._warnings) >= self._limit:
            self.omitted += 1
            return
        if parts:
            self.add_scan_wide(template.format(*(shorten(str(part)) for part in parts)))
        else:
            self._warnings[warning] = None

    def add_scan_wide(self, warning: str) -> None:
        """Add a warning that must never be left out."""
        self._warnings[shorten(warning, MAX_WARNING_LENGTH)] = None

    def stored(self) -> list[str]:
        """The warnings to save, ending with how many were left out."""
        if not self.omitted:
            return list(self)
        noun = "warning" if self.omitted == 1 else "warnings"
        return [*self, f"{self.omitted} more {noun} not shown"]
