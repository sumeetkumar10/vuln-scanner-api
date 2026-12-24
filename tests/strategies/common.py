"""Shared by the Hypothesis strategies that write manifests, used by the property tests.

A manifest is built from parts. Each part knows the text it adds and what the parser must say about
it, so a test never has to ask the code under test for the right answer.
"""

import codecs
import json
import random
from collections.abc import Iterable
from dataclasses import dataclass

from hypothesis import strategies as st

from app.core.types import JsonObject

# (normalized name, version), with None for an unverifiable dependency
type Key = tuple[str, str | None]

REQUIREMENTS, PACKAGE, LOCK = "requirements.txt", "package.json", "package-lock.json"
FORMATS = (REQUIREMENTS, PACKAGE, LOCK)


@dataclass(frozen=True, slots=True)
class Expected:
    """What one part adds to the result.

    Each warning is (how it starts, what it contains). A part that isn't in ``packages`` needs one.
    """

    packages: tuple[tuple[Key, bool], ...] = ()  # (key, is_dev)
    warnings: tuple[tuple[str, str], ...] = ()


def merged_packages(parts: Iterable[Expected]) -> dict[Key, bool]:
    """A package is a dev dependency only if it is one everywhere."""
    merged: dict[Key, bool] = {}
    for part in parts:
        for key, is_dev in part.packages:
            merged[key] = merged.get(key, True) and is_dev
    return merged


# ------------------------------------------------------------------ encoding

ENCODINGS = st.sampled_from(["utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"])


def encode(text: str, encoding: str) -> bytes:
    bom = {"utf-16-le": codecs.BOM_UTF16_LE, "utf-16-be": codecs.BOM_UTF16_BE}.get(encoding, b"")
    return bom + text.encode(encoding)


# ------------------------------------------------------------------ JSON

plain_text = st.text(st.characters(codec="utf-8", exclude_characters="\0"), max_size=12)
json_scalars = st.one_of(
    st.none(), st.booleans(), st.integers(-(2**53), 2**53), st.floats(allow_nan=False), plain_text
)
json_values = st.recursive(
    json_scalars,
    lambda inner: st.one_of(
        st.lists(inner, max_size=3), st.dictionaries(plain_text, inner, max_size=3)
    ),
    max_leaves=5,
)


@dataclass(frozen=True, slots=True)
class JsonStyle:
    ensure_ascii: bool = False
    indent: int | str | None = 2
    encoding: str = "utf-8"
    crlf: bool = False

    def dump(self, data: JsonObject) -> bytes:
        text = json.dumps(data, ensure_ascii=self.ensure_ascii, indent=self.indent)
        return encode(text.replace("\n", "\r\n") if self.crlf else text, self.encoding)


json_styles = st.builds(
    JsonStyle, st.booleans(), st.sampled_from([None, 2, "\t"]), ENCODINGS, st.booleans()
)


@st.composite
def with_unknown_keys(
    draw: st.DrawFn, data: JsonObject, known: frozenset[str], extra: dict[str, object]
) -> JsonObject:
    """``data`` with keys the parser doesn't use, before, between and after the ones it does."""
    unknown = st.one_of(st.sampled_from(sorted(extra)), plain_text).filter(
        lambda key: key not in known and key not in data
    )
    result = dict(data)
    for key in draw(st.lists(unknown, max_size=3, unique=True)):
        result[key] = extra[key] if key in extra else draw(json_values)
    keys = list(result)
    added = keys[len(data) :]
    kept = keys[: len(data)]  # the order of the known keys stays, only the gaps are filled
    for key in added:
        kept.insert(draw(st.integers(0, len(kept))), key)
    return {key: result[key] for key in kept}


# ------------------------------------------------------------------ long text


def incompressible(length: int, seed: int, first: int = 0x20000, last: int = 0x2A6D0) -> str:
    """Random characters (4 bytes each by default): PostgreSQL compresses repeated ones."""
    rng = random.Random(seed)  # noqa: S311  # test data, not security
    return "".join(chr(rng.randrange(first, last)) for _ in range(length))
