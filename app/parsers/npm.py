"""Helpers shared by the npm parsers."""

import json
import re

import semver

from app.core.errors import ManifestParseError
from app.core.types import JsonObject
from app.parsers.base import MAX_VERSION_LENGTH, version_too_long

# Specs that point somewhere other than the npm registry.
_NON_REGISTRY_RE = re.compile(
    r"^(git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:|file:|link:|workspace:|portal:|npm:)",
    re.IGNORECASE,
)
_GITHUB_SHORTHAND_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(#.*)?$")
_LEADING_EQ_V_RE = re.compile(r"^=?\s*v?")
_EXACT_SHAPE_RE = re.compile(r"\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]*)?")


def exact_version(spec: str) -> str | None:
    """Return the canonical version if ``spec`` pins one exact semver, else None.

    npm accepts ``1.2.3``, ``v1.2.3``, ``=1.2.3`` and ``=v1.2.3`` for the same exact
    version; all are normalized to ``1.2.3``. Partial versions such as ``1.2`` are
    ranges in npm (``1.2.x``) and are not pinned.
    """
    candidate = _LEADING_EQ_V_RE.sub("", spec.strip(), count=1)
    if candidate and semver.Version.is_valid(candidate):
        return candidate
    return None


def pinned_version(spec: str, source: str) -> str | None:
    """``exact_version``, but an exact version over the length limit is an error.

    semver rejects it only for its length, so it would be reported as "not semver".
    """
    version = exact_version(spec)
    if version is None and len(spec) > MAX_VERSION_LENGTH:
        candidate = _LEADING_EQ_V_RE.sub("", spec.strip(), count=1)
        if len(candidate) > MAX_VERSION_LENGTH and _EXACT_SHAPE_RE.fullmatch(candidate):
            raise version_too_long(source)
    return version


def unpinned_reason(spec: str) -> str:
    """Explain why an npm dependency spec does not identify one registry version."""
    s = spec.strip()
    if not s or s in ("*", "x", "X"):
        return "any version"
    if match := _NON_REGISTRY_RE.match(s):
        return f"non-registry source ({match[1].rstrip(':')})"
    if _GITHUB_SHORTHAND_RE.match(s):
        return "GitHub repository shorthand"
    if "||" in s:
        return f"version range {s}"
    if s[0] in "^~><" or " - " in s or " " in s:
        return f"version range {s}"
    if re.match(r"^v?\d+(\.(\d+|x|X|\*))?(\.(x|X|\*))?$", s):
        return f"partial version {s} (matches a range)"
    if re.match(r"^[A-Za-z][\w.-]*$", s):
        return f"dist-tag '{s}'"
    return f"unrecognized version spec {s}"


def _loads(text: str) -> object:
    """``json.loads``, with valid JSON that Python can't load as a ManifestParseError."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise
    except RecursionError as exc:
        raise ManifestParseError("JSON is nested too deeply") from exc
    except ValueError as exc:  # more digits than Python converts (sys.set_int_max_str_digits)
        raise ManifestParseError("JSON contains a number that is too long") from exc


def load_json_object(text: str, what: str) -> JsonObject:
    try:
        data = _loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestParseError(
            f"{what} is not valid JSON: {exc.msg} at line {exc.lineno} column {exc.colno}"
        ) from exc
    if not isinstance(data, dict):
        raise ManifestParseError(f"{what} must be a JSON object")
    return data


def try_json_object(text: str) -> JsonObject | None:
    """The object, or None if the text isn't JSON or not an object. Used to detect formats."""
    try:
        data = _loads(text)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None
