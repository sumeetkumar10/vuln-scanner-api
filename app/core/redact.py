"""Removes credentials from URLs in uploaded text, before it is stored, returned or logged.

* The user part becomes ``***`` (``https://***@host``), except a bare ``git``.
* A query becomes ``?***``. Of a fragment only ``egg=<name>`` and, for git URLs, a commit
  reference (hash, tag, branch or ``semver:`` range) is kept.
* An ``@`` in the path (``/@scope/pkg``, ``/repo.git@v1``) is kept if the host before it is clear.
* If it isn't clear where the user part ends, everything up to the last ``@`` is redacted. If then
  no host is left, so is the rest of the text.

Redacting twice gives the same text, because a message is redacted again when it is shortened. Every
step takes linear time: a position is searched at most a fixed number of times.
"""

import re

HIDDEN = "***"

# Words that can hold a URL; the lookbehind stops the search from starting inside a word.
_WORD_RE = re.compile(r"(?<!\S)[^\s@:/]*+[@:/]\S*")
# Where the part with the user and host starts. Browsers and Node accept any number of slashes and
# backslashes after a scheme they know, even none.
_START_RE = re.compile(
    r"(?<![a-z])(?:https?|ftps?|sftp|ssh):[/\\]*|:[/\\]{2,}|\A[/\\]{2,}", re.IGNORECASE
)
_AUTHORITY_END_RE = re.compile(r"[/\\?#]")
_PATH_END_RE = re.compile(f"[?#]|{_START_RE.pattern}", re.IGNORECASE)
_LAST_AT_IN_WORD_RE = re.compile(r".*[^/]@", re.DOTALL)  # not the "@" of "/@scope"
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
        if open_host and word.find("@") > 0 and between.isspace():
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
    if ":" not in word and word[0] not in "/\\":
        return word, False, False  # no scheme and no password
    core = word.rstrip(_TRAILING)
    trailing = word[len(core) :]
    start = _START_RE.search(core)
    if start is None:
        return _without_scheme(core) + trailing, False, False

    out = [_without_scheme(core[: start.start()])]
    last_at = core.rfind("@")
    in_word = _LAST_AT_IN_WORD_RE.match(core)
    last_at_in_word = in_word.end() - 1 if in_word else -1
    while start is not None:
        scheme = core[max(0, start.start() - 12) : start.end()].lower()
        ssh = "ssh:" in scheme
        out.append(start[0])
        position = start.end()
        end = _find(_AUTHORITY_END_RE, core, position)
        authority = core[position:end]
        if authority and not ("file:" in scheme and _is_file_path(scheme, authority)):
            user, at, host = authority.rpartition("@")
            shown_user = user if user in ("git", HIDDEN) else HIDDEN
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
            out.append(core[position:])
            break
        out.append(core[position : path_end.start()])
        if path_end[0] in ("?", "#"):
            is_git = ssh or "git" in scheme or out[-1].endswith(".git")
            out.append(_query_and_fragment(core[path_end.start() :], is_git=is_git))
            break
        start = path_end
    return "".join(out) + trailing, False, False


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


def _is_file_path(scheme: str, authority: str) -> bool:
    return scheme.endswith(("///", "\\\\\\")) or authority.strip(".~") == ""


def _without_scheme(text: str) -> str:
    """user:password@host/path, git@host:path, github:org/repo and anything that isn't a URL."""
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
            user = scp[1] if scp[1] in ("git", HIDDEN) else HIDDEN
            rest = _query_and_fragment(body[scp.end() :], is_git=True)
            return f"{text[:body_start]}{user}@{scp[2]}:{rest}"
        if last_at > 0 and (":" in body[:last_at] or (hosted and first_at < slash)):
            rest = _query_and_fragment(body[last_at + 1 :], is_git=True)
            return f"{text[:body_start]}{HIDDEN}@{rest}"
    if hosted:
        return text[:body_start] + _query_and_fragment(body, is_git=True)
    return text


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
