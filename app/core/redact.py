"""Removes credentials from URLs in uploaded text, before it is stored, returned or logged.

* The user part becomes ``***`` (``https://***@host``), except a bare ``git``.
* A query becomes ``?***``. Of a fragment only ``egg=<name>`` and, for git URLs, a commit
  reference (hash, tag, branch or ``semver:`` range) is kept.
* An ``@`` in the path (``/@scope/pkg``, ``/repo.git@v1``) is kept if the host before it is clear.
* If it isn't clear where the user part ends, everything up to the last ``@`` is redacted. If then
  no host is left, so is the rest of the text.

A message is redacted again when it is shortened. For a URL that gives the same text. For a jumble
of URL parts the second pass can hide more, since "***@" is clearer than what it replaced, but it
never shows more: the function only copies parts of its input or writes ``***``.

Every step takes linear time: a position is searched at most a fixed number of times.
"""

import re
import string

HIDDEN = "***"

# Words that can hold a URL; the lookbehind stops the search from starting inside a word.
_WORD_RE = re.compile(r"(?<!\S)[^\s@:/\\]*+[@:/\\]\S*")
# Where the part with the user and host starts. Browsers and Node accept any number of slashes and
# backslashes after a scheme they know, even none. Without a scheme, "//" only starts a URL at the
# start of a word or after a character that ends one, because "a//b" is a path.
_NO_SCHEME = r"(?:\A|(?<=[\"'`()\[\]{}<>=,;|]))[/\\]{2,}"
_START_RE = re.compile(
    rf"(?<![a-z])(?:https?|ftps?|sftp|ssh):[/\\]*|:[/\\]{{2,}}|{_NO_SCHEME}", re.IGNORECASE
)
_SCHEME_CHARACTERS = f"{string.ascii_lowercase}{string.digits}.+-"
_KNOWN_SCHEMES = frozenset({"", "http", "https", "ftp", "ftps", "sftp", "ssh", "git", "file"})
# "git:/host/a": one slash after a scheme that _START_RE doesn't know. Not a drive ("C:/a").
_ONE_SLASH_RE = re.compile(r"(?<=[a-z0-9+.-][a-z0-9+.-]):[/\\]", re.IGNORECASE)
_DRIVE_RE = re.compile(r"[a-z]:", re.IGNORECASE)
_OPEN_END_RE = re.compile(rf"{_NO_SCHEME}([^/\\]+)\Z")
_AUTHORITY_END_RE = re.compile(r"[/\\?#]")
_QUERY_RE = re.compile(r"[?#]")
_PATH_END_RE = re.compile(f"[?#]|{_START_RE.pattern}", re.IGNORECASE)
_LAST_AT_IN_WORD_RE = re.compile(r".*[^/]@", re.DOTALL)  # not the "@" of "/@scope"
_SEPARATORS_RE = re.compile(r"[\"'`()\[\]{}<>=,;|]+")
_LEADING_RE = re.compile(r"[\"'(\[{<]*")
_TRAILING = "\"',;:.)}>"  # punctuation of the message around a URL

_NAME = r"[\w-]{1,253}+(?:\.[\w-]{1,253}+){0,126}+\.?"
_HOST_RE = re.compile(rf"(?:{_NAME}|\[[0-9A-Fa-f:.%]{{2,60}}\])(?::\d{{1,5}})?")
_CLEAR_HOST_RE = re.compile(r"localhost\b|.*\.|\[", re.IGNORECASE)  # can't be half a user part
_HOST_AND_PATH_RE = re.compile(rf"{_NAME}:[^:]*")  # ssh://git@github.com:org/repo
# user@host:path, without a scheme. The path has no "@" before its first slash.
_SCP_RE = re.compile(rf"([^@/\\]*+)@(?!npm:)({_NAME}):(?=[^@/\\]*+(?:[/\\]|\Z))")
# Prefixes in front of a package or a path, which aren't a user name.
_PREFIX_RE = re.compile(
    r"(?P<hosted>github|gitlab|bitbucket|gist):"
    r"|(?:npm|file|link|portal|workspace|patch|catalog):|[a-z]:(?=[/\\])",
    re.IGNORECASE,
)

_EGG_RE = re.compile(r"egg=[A-Za-z0-9][\w.-]*(?:\[[\w,.-]*\])?", re.ASCII)
# A git URL's fragment names a commit, tag or branch, or a range of versions. Never "key=value".
_COMMIT_RE = re.compile(r"(?:semver:)?[\w^~<>*][\w./^~<>*-]{0,99}", re.ASCII)


def redact_urls(text: str) -> str:
    parts: list[str] = []
    done = 0
    open_host = False  # the last word ended in a host that may be the start of a user name
    for match in _WORD_RE.finditer(text):
        word = match[0]
        between = text[done : match.start()]
        if open_host and word.rfind("@") > 0 and between.isspace():
            # A space in the user part: "https://to ken@host".
            before = parts.pop()
            start = max(before.rfind("/"), before.rfind("\\"), before.rfind(":")) + 1
            return "".join([*parts, before[:start], HIDDEN])
        redacted, cut, open_host = _redact_word(word)
        parts += [between, redacted]
        done = match.end()
        if cut:
            return "".join(parts)
    return "".join([*parts, text[done:]]) if parts else text


def _redact_word(word: str) -> tuple[str, bool, bool]:
    """Return (redacted word, whether the rest of the text must go, whether it ends in a host that
    may be a user name).
    """
    core = word.rstrip(_TRAILING)
    trailing = word[len(core) :]
    start = _START_RE.search(core)
    if start is None:
        if ":" not in core:
            return word, False, False  # no scheme and no password
        return _without_scheme(core) + trailing, False, False
    before = core[: start.start()]
    last_at = core.rfind("@")
    if (kept := _before_a_query(before)) is not None:
        # The rest belongs to the query or fragment, unless the "?" is in a password.
        shown = f"{kept}{HIDDEN}" if last_at > start.start() else _without_scheme(core)
        return shown + trailing, False, False
    if last_at > start.start() and _is_in_password(before, _scheme(core, start)):
        rest = _query_and_fragment(core[last_at + 1 :], is_git=True)
        return f"{HIDDEN}@{rest}{trailing}", False, False

    out = [_without_scheme(before)]
    in_word = _LAST_AT_IN_WORD_RE.match(core) if last_at > 0 else None
    last_at_in_word = in_word.end() - 1 if in_word else -1
    # After the last of these, a URL has no scheme and no user part.
    last_special = max(last_at, core.rfind(":"), core.rfind("%")) + 1
    while start is not None:
        if not start[0].strip("/\\") and start.start() >= last_special:
            end = _find(_QUERY_RE, core, start.start())
            path = core[start.start() : end]
            rest = _query_and_fragment(core[end:], is_git=path.endswith(".git"))
            is_open = end == len(core) and _is_open(core, trailing)
            return "".join([*out, path, rest, trailing]), False, is_open
        scheme = _scheme(core, start)
        ssh = scheme.endswith("ssh")
        out.append(start[0])
        position = start.end()
        end = _find(_AUTHORITY_END_RE, core, position)
        authority = core[position:end]
        if authority and not _is_path(scheme, start[0], authority, last_at >= position):
            user, at, host = authority.rpartition("@")
            shown_user = user if user in ("", "git", HIDDEN) else HIDDEN
            if _is_clear(user, at, host, last_at >= end, last_at_in_word >= end, ssh=ssh):
                out.append(f"{shown_user}@{host}" if at else host)
                position = end
            else:
                position = last_at + 1
                end = _find(_AUTHORITY_END_RE, core, position)
                host = core[position:end]
                if last_at < start.end() or not _HOST_RE.fullmatch(host):
                    out.append(HIDDEN)
                    return "".join(out), True, False
                out.append(f"{HIDDEN}@{host}")
                position = end
            if position == len(core):
                is_open = not trailing and not _CLEAR_HOST_RE.match(host) and user != "git"
                return "".join(out) + trailing, False, is_open
        path_end = _PATH_END_RE.search(core, position)
        if path_end is None:
            out.append(_path(core[position:]))
            break
        path = core[position : path_end.start()]
        out.append(_path(path))
        if path_end[0] in ("?", "#"):
            is_git = ssh or "git" in scheme or path.endswith(".git")
            out.append(_query_and_fragment(core[path_end.start() :], is_git=is_git))
            break
        start = path_end
    return "".join(out) + trailing, False, False


def _is_open(core: str, trailing: str) -> bool:
    """Whether a word ends in "//host" that may be a user name with a space: "//to ken@host"."""
    last_slash = max(core.rfind("/"), core.rfind("\\"))
    slashes = len(core[: last_slash + 1].rstrip("/\\"))
    end = _OPEN_END_RE.match(core, slashes)
    return end is not None and not trailing and not _CLEAR_HOST_RE.match(end[1])


def _is_clear(
    user: str, at: str, host: str, at_follows: bool, at_in_word_follows: bool, *, ssh: bool
) -> bool:
    """Whether ``user@host`` is really that, and not the first half of a longer user part.

    ``at_follows``: there is another "@" later. In "https://user:p/w@host" that one ends the user
    part, in "https://host.example/repo@v1" it doesn't.
    """
    if _HOST_RE.fullmatch(host):
        return not at_in_word_follows or user == "git" or bool(_CLEAR_HOST_RE.match(host))
    if ssh and at and _HOST_AND_PATH_RE.fullmatch(host):
        return not at_follows or user == "git"
    return host == HIDDEN and not at


def _path(text: str) -> str:
    """A URL's path, which can end in a separator and another URL: "/a','user:pass@host/b"."""
    if "@" not in text or (separator := _SEPARATORS_RE.search(text)) is None:
        return text
    end = separator.end()
    return text[:end] + _without_scheme(text[end:])


def _scheme(text: str, start: re.Match[str]) -> str:
    """The scheme directly in front of a URL's slashes, in lower case: "" if it has none."""
    before, colon, _ = start[0].partition(":")
    if not colon:
        return ""
    end = start.start() + len(before)
    tail = text[max(0, end - 12) : end].lower()
    return tail[len(tail.rstrip(_SCHEME_CHARACTERS)) :]


def _is_path(scheme: str, start: str, authority: str, at_follows: bool) -> bool:
    """Whether the text after the slashes is a path, so that it has no user part."""
    if scheme.rpartition("+")[2] == "file":
        if authority.strip(".~") == "":
            return True
        # file:///home/me. With "user@" or "user:" there, it is a URL with a slash too many.
        has_user = authority.find("@") > 0 or ":" in authority
        slashes = len(start) - start.find(":") - 1
        return slashes > 2 and (not has_user or bool(_DRIVE_RE.fullmatch(authority)))
    return ":" not in start and not at_follows and not any(c in authority for c in ":%")


def _without_scheme(text: str) -> str:
    """user:password@host/path, git@host:path, github:org/repo and anything that isn't a URL."""
    if "@" not in text and "?" not in text and "#" not in text:
        return text
    leading = _LEADING_RE.match(text)
    body_start = leading.end() if leading else 0
    prefix = _PREFIX_RE.match(text, body_start)
    hosted = prefix is not None and prefix["hosted"] is not None
    if prefix:
        body_start = prefix.end()
    body = text[body_start:]
    if "@" in body:
        in_word = _LAST_AT_IN_WORD_RE.match(body)
        last_at = in_word.end() - 1 if in_word else -1
        first_at = body.find("@")
        slash = _find(_AUTHORITY_END_RE, body, 0)
        if scp := _SCP_RE.match(body):
            user = scp[1] if scp[1] in ("", "git", HIDDEN) else HIDDEN
            rest = _query_and_fragment(body[scp.end() :], is_git=True)
            return f"{text[:body_start]}{user}@{scp[2]}:{rest}"
        if last_at > 0 and (":" in body[:last_at] or (hosted and first_at < slash)):
            rest = _query_and_fragment(body[last_at + 1 :], is_git=True)
            return f"{text[:body_start]}{HIDDEN}@{rest}"
    if hosted:
        return text[:body_start] + _query_and_fragment(body, is_git=True)
    if one_slash := _ONE_SLASH_RE.search(text):
        end = one_slash.end()
        is_git = "git" in text[max(0, one_slash.start() - 12) : end].lower()
        return text[:end] + _query_and_fragment(text[end:], is_git=is_git)
    return text


def _before_a_query(text: str) -> str | None:
    """The part to keep of "github:a/b?x=", "git@host:a/b?x=" or "git:/host/a?x=" before a URL.

    None if it is something else, or has no "?" or "#".
    """
    if "?" not in text and "#" not in text:
        return None
    leading = _LEADING_RE.match(text)
    start = leading.end() if leading else 0
    prefix = _PREFIX_RE.match(text, start)
    if prefix and prefix["hosted"]:
        end = prefix.end()
    elif scp := _SCP_RE.match(text[start:]):
        end = start + scp.end()
    elif one_slash := _ONE_SLASH_RE.search(text):
        end = one_slash.end()
    else:
        return None
    return text[:end] if _QUERY_RE.search(text, end) else None


def _is_in_password(before: str, scheme: str) -> bool:
    """Whether the "://" after ``before`` is inside "user:pass://word@host", which has no scheme."""
    if scheme.rpartition("+")[2] in _KNOWN_SCHEMES:
        return False
    leading = _LEADING_RE.match(before)
    start = leading.end() if leading else 0
    while prefix := _PREFIX_RE.match(before, start):
        start = prefix.end()
    return ":" in before[start:]


def _query_and_fragment(text: str, *, is_git: bool) -> str:
    before, hash_sign, fragment = text.partition("#")
    path, question_mark, query = before.partition("?")
    if query:
        query = HIDDEN
    if fragment:
        parts: list[str] = []
        for part in fragment.split("&"):
            keep = _EGG_RE.fullmatch(part) or (is_git and _COMMIT_RE.fullmatch(part))
            shown = part if keep else HIDDEN
            if not parts or parts[-1] != shown:
                parts.append(shown)
        fragment = "&".join(parts)
    return f"{path}{question_mark}{query}{hash_sign}{fragment}"


def _find(pattern: re.Pattern[str], text: str, start: int) -> int:
    match = pattern.search(text, start)
    return match.start() if match else len(text)
