"""Tell a project's own workspace folders from other local folders in package-lock.json.

npm writes both as ``link: true``. Like npm, this matches the folder against the root's
``workspaces`` patterns. A folder that matches is left out of the report, so every doubt
(unsupported syntax, a limit reached) means "no match": the link is then reported, and
``incomplete`` is set so that the parser can warn.

Supported: plain paths, ``*``, ``?``, ``**`` and leading ``!``. Not supported: braces,
brackets, extglobs and backslashes. A folder excluded by any ``!`` pattern never matches,
even if a later pattern adds it back.
"""

import re

# Well above real projects. Matching cost is bounded by MAX_STEPS, whatever the patterns.
MAX_WILDCARD_PATTERNS = 100
MAX_PATTERN_LENGTH = 256
MAX_PATH_LENGTH = 1024
MAX_STEPS = 100_000  # for the whole lockfile; a step count keeps reports reproducible

_LEADING_SLASH_RE = re.compile(r"^\.?/+")
_UNSUPPORTED_RE = re.compile(r"[\[\]{}()\\!+@|]|^#")


class _OutOfStepsError(Exception):
    pass


class WorkspaceMatcher:
    def __init__(self, workspaces: object) -> None:
        if isinstance(workspaces, dict):
            workspaces = workspaces.get("packages")
        # True: a pattern or folder couldn't be fully checked, so a workspace may be missed.
        self.incomplete = workspaces is not None and not isinstance(workspaces, list)
        self._folders: set[str] = set()  # plain paths, no wildcard
        self._patterns: list[list[str]] = []
        self._excluded: list[list[str]] = []
        self._steps = MAX_STEPS
        self._answers: dict[str, bool] = {}  # so running out of steps can't change an answer
        # False: some pattern can't be evaluated, so nothing may be called a workspace.
        self._usable = True
        for pattern in workspaces if isinstance(workspaces, list) else []:
            if isinstance(pattern, str):
                self._add(pattern)
            else:
                self.incomplete = True
        if len(self._patterns) + len(self._excluded) > MAX_WILDCARD_PATTERNS:
            self._usable = False
            self.incomplete = True

    def _add(self, pattern: str) -> None:
        excludes = pattern.startswith("!")
        path = _LEADING_SLASH_RE.sub("", pattern[1:] if excludes else pattern).rstrip("/")
        too_long = len(path) > MAX_PATTERN_LENGTH
        segments = [] if too_long else path.split("/")
        if (
            too_long
            or _UNSUPPORTED_RE.search(path)
            or any(segment in ("", ".", "..") for segment in segments)
        ):
            self.incomplete = True
            if excludes:
                self._usable = False
            return
        if excludes:
            self._excluded.append(segments)
            return
        if self._excluded:
            self.incomplete = True  # npm lets a later pattern add a folder back
        if "*" in path or "?" in path:
            if segments[-1] == "**":
                segments.append("*")  # "a/**" means folders below "a", not "a" itself
            self._patterns.append(segments)
        else:
            self._folders.add(path)

    def matches(self, folder: str) -> bool:
        """True only if ``folder`` is certainly a workspace of the project."""
        if len(folder) > MAX_PATH_LENGTH:
            self.incomplete = True
            return False
        if folder not in self._answers:
            self._answers[folder] = self._matches(folder)
        return self._answers[folder]

    def _matches(self, folder: str) -> bool:
        if not self._usable or not folder:
            return False
        segments = folder.split("/")
        if any(segment in ("", ".", "..", "node_modules") for segment in segments):
            return False
        try:
            if any(self._match_path(p, segments, hidden=True) for p in self._excluded):
                return False
            return folder in self._folders or any(
                self._match_path(p, segments, hidden=False) for p in self._patterns
            )
        except _OutOfStepsError:
            self._usable = False
            self.incomplete = True
            return False

    def _step(self) -> None:
        self._steps -= 1
        if self._steps < 0:
            raise _OutOfStepsError

    # Both matchers go back only to the last wildcard, so they take at most
    # len(pattern) * len(text) steps; there is no exponential backtracking.

    def _match_path(self, pattern: list[str], path: list[str], *, hidden: bool) -> bool:
        """Match whole segments; ``**`` stands for any number of them.

        ``hidden``: wildcards also match segments starting with a dot.
        """
        if not hidden and any(segment.startswith(".") for segment in path):
            return False
        i = j = mark = 0
        star = -1
        while j < len(path):
            self._step()
            if i < len(pattern) and pattern[i] == "**":
                star, mark = i, j
                i += 1
            elif i < len(pattern) and self._match_segment(pattern[i], path[j]):
                i += 1
                j += 1
            elif star >= 0:
                mark += 1
                i, j = star + 1, mark
            else:
                return False
        return all(segment == "**" for segment in pattern[i:])

    def _match_segment(self, pattern: str, text: str) -> bool:
        """Match one segment; ``*`` stands for any characters and ``?`` for one."""
        if pattern == "*":
            return True
        if "*" not in pattern and "?" not in pattern:
            return pattern == text
        i = j = mark = 0
        star = -1
        while j < len(text):
            self._step()
            if i < len(pattern) and pattern[i] == "*":
                star, mark = i, j
                i += 1
            elif i < len(pattern) and pattern[i] in ("?", text[j]):
                i += 1
                j += 1
            elif star >= 0:
                mark += 1
                i, j = star + 1, mark
            else:
                return False
        return all(char == "*" for char in pattern[i:])
