"""Realistic requirements.txt files with known contents."""

from dataclasses import dataclass

from hypothesis import strategies as st

from tests.strategies.common import ENCODINGS, Expected, encode

# Real packages. No two versions of a package are equal under PEP 440.
KNOWN: dict[str, tuple[str, ...]] = {
    "requests": ("2.31.0", "2.19.1"),
    "django": ("3.2.0", "5.0rc1", "4.2.7"),
    "flask-login": ("0.6.3",),
    "torch": ("2.6.0", "2.6.0+cu118", "2.6.0+cpu"),
    "zope-interface": ("6.1",),
    "ruamel-yaml": ("0.17.21",),
    "pyyaml": ("5.3.1", "6.0.1"),
    "typing-extensions": ("4.9.0",),
    "python-dateutil": ("2.8.2",),
    "pytz": ("2023.3.post1", "2023.3"),
    "uvicorn": ("0.24.0",),
    "backports-zoneinfo": ("0.2.1",),
    "jinja2": ("3.1.2",),
    "a": ("1.0",),
}
names = st.sampled_from(sorted(KNOWN))


NOTHING = Expected()


@dataclass(frozen=True, slots=True)
class Block:
    """Some whole lines. A warning gets the number of the block's first line."""

    lines: tuple[str, ...]
    expected: Expected = NOTHING


@dataclass(frozen=True, slots=True)
class FileStyle:
    newline: str = "\n"
    final_newline: bool = True
    encoding: str = "utf-8"


file_styles = st.builds(FileStyle, st.sampled_from(["\n", "\r\n", "\r"]), st.booleans(), ENCODINGS)


def render(blocks: list[Block], style: FileStyle = FileStyle()) -> bytes:
    lines = [line for block in blocks for line in block.lines]
    text = style.newline.join(lines) + (style.newline if style.final_newline else "")
    return encode(text, style.encoding)


def expected(blocks: list[Block]) -> list[Expected]:
    """The expectations, with the line number at the start of each warning."""
    result = []
    line = 1
    for block in blocks:
        warnings = tuple((f"line {line}: ", text) for _, text in block.expected.warnings)
        result.append(Expected(block.expected.packages, warnings))
        line += len(block.lines)
    return result


# ------------------------------------------------------------------ noise

# pip and str.splitlines() end a line at each of these.
_LINE_BREAKS = "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
_comment_text = st.one_of(
    st.sampled_from(
        [
            "",
            " via requests",
            " django==1.0",
            "-r other.txt",
            " built from C:\\src",
            "!/usr/bin/env pip # twice",
            ' "unbalanced',
            " ---- web ----",
        ]
    ),
    st.text(st.characters(codec="utf-8", exclude_characters=_LINE_BREAKS), max_size=10),
)
_indent = st.sampled_from(["", " ", "    ", "\t"])
# A comment on its own line may end in a backslash: it doesn't continue (F2).
comment_lines = st.builds(
    "{}#{}{}".format, _indent, _comment_text, st.sampled_from(["", "\\", " \\"])
)

_HARMLESS = [
    "--index-url https://pypi.org/simple",
    "-ihttps://pypi.org/simple",
    "--extra-index-url=https://download.example/whl",
    "--extra-index https://download.example/whl",  # a prefix, as argparse allows
    "--trusted-host download.example",
    "--find-links ./wheels",
    "-f './my wheels'",
    "--no-index",
    "--no-binary :all:",
    "--only-binary=:all:",
    "--prefer-binary",
    "--pre",
    "--require-hashes",
    "--use-feature=fast-deps",
]
harmless_options = st.lists(st.sampled_from(_HARMLESS), min_size=1, max_size=3).map(" ".join)

noise = st.one_of(comment_lines, _indent, harmless_options).map(lambda line: Block((line,)))


# ------------------------------------------------------------------ one requirement


@st.composite
def _spelled(draw: st.DrawFn, name: str) -> str:
    """Another spelling with the same PEP 503 name."""
    parts = [draw(st.sampled_from([p, p.title(), p.upper()])) for p in name.split("-")]
    return "".join(
        part if i == 0 else draw(st.sampled_from(["-", "_", ".", "-_"])) + part
        for i, part in enumerate(parts)
    )


_extras = st.sampled_from(["", "", "[socks]", "[bcrypt,argon2]", " [ socks , x ]"])
_space = st.sampled_from(["", "", " ", "  ", "\t"])
_markers = st.sampled_from(
    [
        "",
        "",
        '; python_version < "3.9"',
        " ;python_version>='3.8' and (sys_platform == 'win32' or extra == 'x')",
        " ; platform_system != 'Windows'",
    ]
)
_HASH = "--hash=sha256:" + "a1" * 32
_line_options = st.sampled_from(
    ["", "", f" {_HASH}", f" {_HASH} {_HASH}", ' --config-settings "a=b c"', " -C a=b"]
)


@st.composite
def _pinned(draw: st.DrawFn, name: str, version: str) -> str:
    space = draw(_space)
    start = draw(_spelled(name)) + draw(_extras) + draw(_space)
    pin = draw(
        st.sampled_from(
            [
                f"=={space}{version}",
                f"==={space}{version}",
                f"=={version}{space},{space}!=0.0.1",
                f">=0.0.1,=={version}",
                f"({space}=={version})",
            ]
        )
    )
    return start + pin + draw(_markers)


_ranges = st.sampled_from(
    ["", ">=1.0", "~=1.4.2", ">1, <2", "!=1.5", "==1.*", "<=2.0,>=1.0", "==1.0,==2.0", "(>=1.0)"]
)
_urls = st.sampled_from(
    [
        "https://files.example/pkg-1.0-py3-none-any.whl",
        "git+https://github.com/org/repo.git@v1.0",
        "git+ssh://git@github.com/org/repo.git",
        "file:///srv/wheels/pkg-1.0.tar.gz",
    ]
)
_paths = st.sampled_from(["./vendor/pkg", "../pkg", "/srv/pkg", "./pkg-1.0.tar.gz"])
_editable_flags = st.sampled_from(["-e ", "-e", "-e=", "--editable ", "--editable=", "--edit "])
_harmless_first = st.sampled_from(["", "", "--pre ", "-i https://pypi.org/simple --pre "])


@st.composite
def _unverifiable(draw: st.DrawFn, name: str) -> str:
    spelled = draw(_spelled(name))
    kind = draw(st.sampled_from(["range", "direct", "url", "editable"]))
    if kind == "range":
        return spelled + draw(_extras) + draw(_space) + draw(_ranges) + draw(_markers)
    if kind == "direct":
        return f"{spelled}{draw(_extras)} @ {draw(_urls)}"
    target = draw(st.one_of(_urls, _paths)) + "#"
    target += draw(st.sampled_from(["", "subdirectory=src&"])) + f"egg={spelled}"
    if kind == "url":
        return target
    return draw(_harmless_first) + draw(_editable_flags) + target


_files = st.sampled_from(["base.txt", "../dev/base.txt", "https://host.example/base.txt"])
_include_flags = st.sampled_from(
    [
        "-r ",
        "-r",
        "-r=",
        "--requirement ",
        "--requirement=",
        "--requirem ",
        "-c ",
        "-c",
        "--constraint ",
        "--constraint=",
        "--cons=",
    ]
)


@st.composite
def _only_warned(draw: st.DrawFn) -> tuple[str, tuple[str, ...]]:
    """A line that names no package, and what its warnings say."""
    kind = draw(st.sampled_from(["include", "url", "editable", "unknown"]))
    if kind == "url":
        return draw(st.one_of(_urls, _paths)), ("skipped URL or path requirement",)
    if kind == "unknown":
        name = draw(st.sampled_from(["--nope", "-z", "--process-dependency-links"]))
        return name + draw(st.sampled_from(["", " value"])), (f"unknown option '{name}'",)
    line = draw(_harmless_first)
    if kind == "editable":
        target = draw(st.one_of(_urls, _paths, st.just(".")))
        return line + draw(_editable_flags) + target, ("skipped editable install",)
    files = draw(st.lists(_files, min_size=1, max_size=2, unique=True))
    line += " ".join(draw(_include_flags) + file for file in files)
    return line, tuple(f"skipped include '{file}'" for file in files)


# After a requirement: text, and the warning it must give.
_after = st.sampled_from(
    [
        (" -r more.txt", "skipped include 'more.txt'"),
        (" -cmore.txt", "skipped include 'more.txt'"),
        (" -e ./x#egg=x", "ignored editable install after a requirement"),
        (" --global-option=x", "unknown option '--global-option'"),
    ]
)


@st.composite
def _laid_out(draw: st.DrawFn, text: str) -> tuple[str, ...]:
    """The logical line as physical lines, with continuations and comments."""
    text = draw(_indent) + text
    # A "#" would start a comment on the new line.
    places = [i for i in range(1, len(text)) if text[:i].strip() and text[i:].lstrip()[:1] != "#"]
    cuts = sorted(draw(st.sets(st.sampled_from(places), max_size=3))) if places else []
    lines = [text[a:b] for a, b in zip([0, *cuts], [*cuts, len(text)], strict=True)]
    # The comment can't end in a backslash here: pip would then drop the next line too.
    ending = draw(st.sampled_from(["", "", "comment", "comment line", "blank line"]))
    if ending == "comment":
        lines[-1] += "  #" + draw(_comment_text).rstrip("\\")
    elif ending == "comment line":
        lines.append(draw(comment_lines))
    elif ending == "blank line":
        lines.append(draw(_indent))
    return (*(f"{line}\\" for line in lines[:-1]), lines[-1])


@st.composite
def packages(draw: st.DrawFn, name_strategy: st.SearchStrategy[str] = names) -> Block:
    """One requirement that must be in the result."""
    name = draw(name_strategy)
    warnings: tuple[tuple[str, str], ...] = ()
    version: str | None = None
    if draw(st.booleans()):
        version = draw(st.sampled_from(KNOWN[name]))
        text = draw(_pinned(name, version)) + draw(_line_options)
        if draw(st.integers(0, 4)) == 0:
            more, warning = draw(_after)
            text += more
            warnings = (("", warning),)
    else:
        text = draw(_unverifiable(name))
    lines = draw(_laid_out(text))
    return Block(lines, Expected((((name, version), False),), warnings))


@st.composite
def warned(draw: st.DrawFn) -> Block:
    text, warnings = draw(_only_warned())
    return Block(draw(_laid_out(text)), Expected(warnings=tuple(("", w) for w in warnings)))


# Weighted towards packages.
_contents = st.one_of(packages(), packages(), warned())
contents = st.lists(_contents, max_size=6)
blocks = st.lists(st.one_of(_contents, noise), max_size=8)


@st.composite
def with_noise(draw: st.DrawFn, base: list[Block]) -> list[Block]:
    """The same blocks with comments, blank lines and harmless options between them."""
    result: list[Block] = []
    for block in base:
        result += [*draw(st.lists(noise, max_size=2)), block]
    return result + draw(st.lists(noise, max_size=2))


# ------------------------------------------------------------------ equal versions

# Each group is one version under PEP 440; the groups are all different.
EQUAL_VERSIONS = (
    ("1", "1.0", "1.0.0", "v1", "0!1.0"),
    ("1.0a1", "1.0.alpha-1", "1a01"),
    ("1.0.post1", "1.0-1"),
    ("1.0+cu118", "1+CU118"),
    ("1.0+cpu",),
    ("1.10", "1.10.0"),
    ("1.1",),
)
