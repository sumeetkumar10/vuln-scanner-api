"""Options on a pip requirements file line (``-r base.txt``, ``--pre``, ``--hash=...``).

Follows pip's rules: values may be attached (``-rbase.txt``), separate or after ``=``; long
options may be shortened to an unambiguous prefix; a line may hold several options.

An option can pull in dependencies the scanner doesn't see, so nothing is skipped silently:
every option is an include, an editable install, on the ``HARMLESS`` list, or a warning.
Warnings never show an unknown option's value, which could be a credential.
"""

import re
from collections.abc import Iterator
from enum import Enum, auto

from app.core.warnings import WarningList
from app.parsers.base import EntryCounter

INCLUDES = frozenset({"-r", "--requirement", "-c", "--constraint"})
EDITABLES = frozenset({"-e", "--editable"})

# Options that can't add a dependency or change a pinned version → whether they take a value.
HARMLESS: dict[str, bool] = {
    # Where packages are downloaded from.
    "-i": True,
    "--index-url": True,
    "--pypi-url": True,  # pip's alias of --index-url
    "--extra-index-url": True,
    "--no-index": False,
    "-f": True,
    "--find-links": True,
    "--trusted-host": True,
    # Which file or release pip picks; an exact pin stays the same version.
    "--no-binary": True,
    "--only-binary": True,
    "--prefer-binary": False,
    "--pre": False,
    "--all-releases": True,
    "--only-final": True,
    # Checks on what is downloaded.
    "--require-hashes": False,
    "--no-require-hashes": False,
    "--hash": True,
    # How pip runs or builds a package.
    "--use-feature": True,
    "-C": True,
    "--config-settings": True,
}

_TAKES_VALUE = {**dict.fromkeys(INCLUDES | EDITABLES, True), **HARMLESS}
_LONG_OPTIONS = tuple(name for name in _TAKES_VALUE if name.startswith("--"))

# One shell-style word, as shlex.split reads it (pip uses that, but it takes quadratic time
# on long words). The possessive quantifiers rule out backtracking.
_WORD_RE = re.compile(
    r"""[ \t]*+(?:((?:[^ \t"'\\]++|\\.|"(?:[^"\\]++|\\.)*+"|'[^']*+')++)(?=[ \t]|\Z)|\Z)""",
    re.DOTALL,
)
_QUOTED_RE = re.compile(r"""\\(.)|'([^']*+)'|"((?:[^"\\]++|\\.)*+)\"""", re.DOTALL)
_ESCAPED_IN_QUOTES_RE = re.compile(r'\\(["\\])')
# The part of an unknown option that is safe to show, with a length limit.
_SAFE_NAME_RE = re.compile(r"--?[A-Za-z0-9_-]{0,40}")


class OptionKind(Enum):
    INCLUDE = auto()  # the text is the included file
    EDITABLE = auto()  # the text is the editable target


def parse_options(
    text: str, source: str, counter: EntryCounter, warnings: WarningList
) -> Iterator[tuple[OptionKind, str]]:
    """Yield the includes and editables in ``text``; harmless options yield nothing.

    Every option is counted as an entry, and so is every word that isn't an option's value.
    """
    waiting: str | None = None  # option whose value is the next word
    after_rejected = False  # the next word may be the value of an option we don't know
    options_ended = False  # after "--"
    extra_text = False
    for word in _words(text):
        if word is None:
            warnings.add("{}: ignored options with unbalanced quotes", source)
            return
        if waiting is not None:
            yield from _option(waiting, word)
            waiting = None
            continue
        counter.add()
        if options_ended or word == "-" or not word.startswith("-"):
            if not after_rejected and not extra_text:
                extra_text = True
                warnings.add("{}: ignored extra text after options", source)
            after_rejected = False
            continue
        after_rejected = False
        if word == "--":
            options_ended = True
            continue

        value: str | None
        if word.startswith("--"):
            typed, equals, rest = word.partition("=")
            value = rest if equals else None
            matches = _long_matches(typed)
        else:
            typed = word[:2]
            value = word[2:].removeprefix("=") if len(word) > 2 else None
            matches = [typed] if typed in _TAKES_VALUE else []

        if len(matches) != 1:
            problem = "ambiguous" if matches else "unknown"
            warnings.add("{}: ignored {} option '{}'", source, problem, _safe_name(typed))
            after_rejected = value is None
        elif not _TAKES_VALUE[matches[0]]:
            if value is not None:
                warnings.add("{}: ignored option '{}', which takes no value", source, matches[0])
        elif value is None:
            waiting = matches[0]
        else:
            yield from _option(matches[0], value)
    if waiting is not None:
        warnings.add("{}: ignored option '{}' without a value", source, waiting)


def _option(name: str, value: str) -> Iterator[tuple[OptionKind, str]]:
    if name in INCLUDES:
        yield OptionKind.INCLUDE, value
    elif name in EDITABLES:
        yield OptionKind.EDITABLE, value


def _long_matches(typed: str) -> list[str]:
    """The long options ``typed`` can stand for: itself, or every option it is a prefix of."""
    if typed in _TAKES_VALUE:
        return [typed]
    return [name for name in _LONG_OPTIONS if name.startswith(typed)]


def _safe_name(typed: str) -> str:
    match = _SAFE_NAME_RE.match(typed)
    return match[0] if match else "-"


def _words(text: str) -> Iterator[str | None]:
    """Split like ``shlex.split``; yield None and stop at an unbalanced quote or escape."""
    position = 0
    while match := _WORD_RE.match(text, position):
        if match[1] is None:
            return
        yield _QUOTED_RE.sub(_unquote, match[1])
        position = match.end()
    yield None


def _unquote(match: re.Match[str]) -> str:
    escaped, single, double = match.groups()
    if escaped is not None:
        return str(escaped)
    if single is not None:
        return str(single)
    # Inside double quotes a backslash only escapes a quote or another backslash.
    return _ESCAPED_IN_QUOTES_RE.sub(r"\1", double)
