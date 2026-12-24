"""Uploads that no tool would write: random bytes, odd JSON and damaged manifests."""

import copy
import json
from collections.abc import Iterator

from hypothesis import strategies as st

from app.core.types import JsonObject
from tests.strategies import npm, requirements
from tests.strategies.common import (
    FORMATS,
    LOCK,
    PACKAGE,
    REQUIREMENTS,
    incompressible,
    plain_text,
)

# All characters, with NUL and lone surrogates, which PostgreSQL can't store.
_any_character = st.characters(exclude_categories=())
_unstorable = st.sampled_from(["\0", "\ud800", "1.0.0\0", "a\udfffb"])
_WORDS = (
    "node_modules/",
    "node_modules/a",
    "packages/a",
    "../",
    "**",
    "!packages/*",
    "1.0.0",
    "git+https://u:p@h/a.git#egg=a",
    "https://[bad",
    "https://h:99999999/x",
    "file:",
    "npm:",
    "a==1",
    "1!0",
    "#egg=a",
    "--",
    "-e",
    "\\",
    "'",
    '"',
    "\u2028",
    "\x0c",
    "$" + "{X}",
)
# Around the limits of 300 for a name and 255 for a version, and far above them.
_long = st.builds(
    lambda length, seed, wide: incompressible(length, seed, *(() if wide else (97, 123))),
    st.sampled_from([255, 256, 300, 301, 3_000, 3_000]),
    st.integers(0, 9),
    st.booleans(),
)
_long_version = st.sampled_from([240, 249, 250, 251, 3_000]).map(
    lambda length: "1.0.0-" + incompressible(length, length, 97, 123)
)
texts = st.one_of(
    _unstorable,
    st.sampled_from(_WORDS),
    st.text(_any_character, max_size=8),
    st.lists(st.one_of(st.sampled_from(_WORDS), plain_text), max_size=4).map("".join),
    _long,
    _long_version,
)

# ------------------------------------------------------------------ JSON

# json.dumps can't write these itself, so it writes a marker that is then replaced.
_NESTED = "@nested:"
_DIGITS = "@digits:"


def _dump(data: object, *, ensure_ascii: bool) -> str:
    text = json.dumps(data, ensure_ascii=ensure_ascii)
    for depth in _DEPTHS:
        text = text.replace(f'"{_NESTED}{depth}"', "[" * depth + "]" * depth)
    for count in _DIGIT_COUNTS:
        text = text.replace(f'"{_DIGITS}{count}"', "1" * count)
    return text


_DEPTHS = (1_000, 50_000)  # the limit is about 10,000
_DIGIT_COUNTS = (4_300, 4_301)  # exactly at the limit, and one over
_markers = st.sampled_from(
    [*(f"{_NESTED}{n}" for n in _DEPTHS), *(f"{_DIGITS}{n}" for n in _DIGIT_COUNTS)]
)
_scalars = st.one_of(
    st.none(), st.booleans(), st.integers(), st.floats(), texts, _markers, st.sampled_from([2, 3])
)
_KEYS = (
    *npm.SECTIONS,
    "lockfileVersion",
    "packages",
    "workspaces",
    "version",
    "resolved",
    "link",
    "name",
    "dev",
    "",
)
_keys = st.one_of(st.sampled_from(_KEYS), texts)
_values = st.recursive(
    _scalars,
    lambda inner: st.one_of(st.lists(inner, max_size=3), st.dictionaries(_keys, inner, max_size=4)),
    max_leaves=8,
)


_paths = st.one_of(st.just(""), st.sampled_from(_WORDS), texts, texts.map("node_modules/{}".format))
_entries = st.fixed_dictionaries(
    {},
    optional={
        "version": texts,
        "resolved": texts,
        "name": texts,
        "link": st.sampled_from([True, True, False, 1]),
        "workspaces": st.lists(texts, max_size=3),
        "dependencies": st.dictionaries(texts, texts, max_size=2),
    },
)
# The right shape, but nothing in it is what a tool would write.
_odd_packages = st.dictionaries(
    st.sampled_from(npm.SECTIONS), st.dictionaries(texts, texts, max_size=2), max_size=2
)
_odd_locks = st.fixed_dictionaries(
    {
        "lockfileVersion": st.sampled_from([2, 3]),
        "packages": st.dictionaries(_paths, _entries, max_size=3),
    }
)


@st.composite
def _with_one_change(draw: st.DrawFn, data: JsonObject) -> JsonObject:
    """A realistic file in which one value or key, at any depth, is hostile."""
    data = copy.deepcopy(data)
    places = list(_places(data))
    where, key = draw(st.sampled_from(places))
    value = where[key]
    change = draw(st.sampled_from(["text", "insert", "value", "key", "too much"]))
    if change == "key":
        where[draw(texts)] = where.pop(key)
    elif change == "insert" and isinstance(value, str):
        at = draw(st.integers(0, len(value)))
        where[key] = value[:at] + draw(texts) + value[at:]
    elif change == "too much":  # nested too deep, or a number with too many digits
        where[key] = draw(_markers)
    else:
        where[key] = draw(_values if change == "value" else texts)
    return data


def _places(value: object) -> Iterator[tuple[JsonObject, str]]:
    if isinstance(value, dict):
        for key, inner in value.items():
            yield value, key
            yield from _places(inner)


_package_data = npm.package_contents.filter(bool).map(npm.package_json)
_lock_data = st.builds(npm.lock_json, npm.lock_contents, st.sampled_from([2, 3]))


def _json_bytes(data: object, escaped: bool) -> bytes:
    return _dump(data, ensure_ascii=escaped).encode("utf-8", "surrogatepass")


def _json_uploads(*data: st.SearchStrategy[JsonObject]) -> st.SearchStrategy[bytes]:
    return st.builds(_json_bytes, st.one_of(data), st.booleans())


# ------------------------------------------------------------------ text and bytes

_too_much_text = st.sampled_from(
    [
        "a==" + "1" * 4_301,
        "a===" + incompressible(3_000, 1),
        "a===" + "1.0+" + incompressible(3_000, 2, 97, 123),
        incompressible(3_000, 3, 97, 123) + "==1",
        "a==1;" + "(" * 5_000 + "os_name=='x'",
        "a[" * 200,
    ]
)
_requirement_lines = st.one_of(
    texts,
    st.builds("{}=={}".format, st.sampled_from(["a", "b"]), texts),
    st.builds("{}==={}".format, st.sampled_from(["a", "b"]), texts),  # any text is a version
    st.builds("{}==1".format, texts),
    st.builds("{} @ {}".format, st.sampled_from(["a", "b"]), texts),
    st.builds("-r {}".format, texts),
    st.builds("-e x#egg={}".format, texts),
    st.builds("a==1; os_name == '{}'".format, texts),
    _too_much_text,
)


@st.composite
def _text_uploads(draw: st.DrawFn) -> bytes:
    """Hostile lines, alone or in a realistic file."""
    odd = [requirements.Block((line,)) for line in draw(st.lists(_requirement_lines, max_size=2))]
    blocks = [*draw(requirements.contents), *odd]
    style = draw(requirements.file_styles)
    try:
        return requirements.render(blocks, style)
    except UnicodeEncodeError:  # a lone surrogate: write bytes that aren't valid in the encoding
        text = style.newline.join(line for block in blocks for line in block.lines)
        return text.encode("utf-8", "surrogatepass")


_realistic = {
    REQUIREMENTS: requirements.blocks.map(requirements.render),
    PACKAGE: _package_data.map(lambda data: json.dumps(data).encode()),
    LOCK: _lock_data.map(lambda data: json.dumps(data).encode()),
}


@st.composite
def _damaged(draw: st.DrawFn, format_name: str) -> bytes:
    """A realistic manifest with a few bytes cut, repeated or replaced."""
    content = draw(_realistic[format_name])
    start = draw(st.integers(0, len(content)))
    end = min(len(content), start + draw(st.integers(0, 20)))
    new = draw(
        st.one_of(
            st.just(b""),
            st.just(content[start:end] * 2),
            texts.map(lambda text: text.encode("utf-8", "surrogatepass")),
            texts.map(lambda text: json.dumps(text)[1:-1].encode()),
            st.binary(max_size=4),
        )
    )
    return content[:start] + new + content[end:]


_CONTENTS = {
    REQUIREMENTS: _text_uploads(),
    PACKAGE: _json_uploads(_package_data.flatmap(_with_one_change), _odd_packages),
    LOCK: _json_uploads(_lock_data.flatmap(_with_one_change), _odd_locks),
}
_anything = st.one_of(
    st.binary(max_size=60),
    st.builds(_json_bytes, _values, st.booleans()),
    st.sampled_from(FORMATS).flatmap(_damaged),
)


@st.composite
def uploads(draw: st.DrawFn) -> tuple[bytes, str]:
    """(content, format). Usually they match, so that most uploads get past the first checks."""
    format_name = draw(st.sampled_from(FORMATS))
    kind = draw(st.integers(0, 7))
    if kind == 0:
        return draw(_anything), format_name
    if kind == 1:
        return draw(_damaged(format_name)), format_name
    return draw(_CONTENTS[format_name]), format_name


other_filenames = st.one_of(st.none(), st.sampled_from(FORMATS), texts)
