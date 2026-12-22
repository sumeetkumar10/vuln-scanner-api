import codecs

import httpx
import pytest
from fastapi import FastAPI

from app.core.errors import ManifestParseError, UnsupportedFormatError
from app.parsers.base import Ecosystem, ParsedDependency, ParsedManifest, PinStatus
from app.parsers.registry import ParserRegistry, build_default_registry, default_registry
from tests.unit.parsers.conftest import ManifestLoader


@pytest.mark.parametrize(
    ("filename", "format_name"),
    [
        ("requirements.txt", "requirements.txt"),
        ("requirements-dev.txt", "requirements.txt"),
        ("dev-requirements.txt", "requirements.txt"),
        ("REQUIREMENTS.TXT", "requirements.txt"),
        ("constraints.txt", "requirements.txt"),
        ("project/sub/requirements.txt", "requirements.txt"),
        ("C:\\work\\requirements.txt", "requirements.txt"),
        ("package.json", "package.json"),
        ("package-lock.json", "package-lock.json"),
        ("npm-shrinkwrap.json", "package-lock.json"),
    ],
)
def test_detect_by_filename(filename: str, format_name: str) -> None:
    assert default_registry.detect(filename, "").format_name == format_name


@pytest.mark.parametrize(
    ("text", "format_name"),
    [
        ('{"lockfileVersion": 3, "packages": {}}', "package-lock.json"),
        ('{"dependencies": {"a": "1.0.0"}}', "package.json"),
        ('{"devDependencies": {"a": "1.0.0"}}', "package.json"),
    ],
)
def test_detect_by_content(text: str, format_name: str) -> None:
    assert default_registry.detect("upload.json", text).format_name == format_name
    assert default_registry.detect(None, text).format_name == format_name


@pytest.mark.parametrize(
    ("filename", "text"),
    [
        ("notes.txt", "requests==2.0"),  # plain text is never sniffed
        ("data.json", '{"name": "x"}'),
        ("data.json", "[1, 2]"),
        (None, "not json"),
        ("Pipfile.lock", "{}"),
    ],
)
def test_detect_unsupported(filename: str | None, text: str) -> None:
    with pytest.raises(UnsupportedFormatError, match="Could not detect"):
        default_registry.detect(filename, text)


def test_format_override_beats_filename() -> None:
    result = default_registry.parse(
        b'{"dependencies": {"a": "1.0.0"}}', filename="whatever.txt", format_name="package.json"
    )
    assert result.format_name == "package.json"


def test_unknown_format_override() -> None:
    with pytest.raises(UnsupportedFormatError, match=r"Unknown format 'Gemfile\.lock'"):
        default_registry.parse(b"", format_name="Gemfile.lock")


def test_parse_dedupes_with_runtime_winning(manifest_text: ManifestLoader) -> None:
    result = default_registry.parse(manifest_text.bytes("package.json"), filename="package.json")
    lodash = [d for d in result.dependencies if d.name == "lodash"]
    assert len(lodash) == 1
    assert lodash[0].is_dev is False


def test_parse_lockfile_dedupes_nested_copies(manifest_text: ManifestLoader) -> None:
    result = default_registry.parse(
        manifest_text.bytes("package-lock.json"), filename="package-lock.json"
    )
    keys = [d.dedupe_key for d in result.dependencies]
    assert len(keys) == len(set(keys))
    # semver@6.3.1 is installed twice (dev-only nested copy + runtime top-level) -> one runtime
    [semver] = [d for d in result.dependencies if d.name == "semver"]
    assert semver.is_dev is False
    # the alias and the real lodash have different versions, so both remain
    assert {d.version for d in result.dependencies if d.name == "lodash"} == {"4.17.20", "4.17.11"}


def test_parse_utf16_upload(manifest_text: ManifestLoader) -> None:
    content = codecs.BOM_UTF16_LE + manifest_text("requirements.txt").encode("utf-16-le")
    result = default_registry.parse(content, filename="requirements.txt")
    assert any(d.normalized_name == "django" for d in result.dependencies)


def test_parse_invalid_encoding() -> None:
    with pytest.raises(ManifestParseError):
        default_registry.parse(b"\xff\xfeA", filename="requirements.txt")  # odd-length UTF-16


LOCKFILE_V3 = b"""{"name": "app", "lockfileVersion": 3, "packages": {
    "": {"name": "app", "dependencies": {"lodash": "4.17.20"}},
    "node_modules/lodash": {"version": "4.17.20"}}}"""


@pytest.mark.parametrize(
    ("filename", "format_name"),
    [
        ("package.json", None),
        ("package.json", "package.json"),
        ("package-lock.json", "package.json"),  # the explicit format wins over the name
    ],
)
def test_lockfile_read_as_package_json_is_rejected(filename: str, format_name: str | None) -> None:
    with pytest.raises(ManifestParseError, match=r"this is a package-lock\.json"):
        default_registry.parse(LOCKFILE_V3, filename=filename, format_name=format_name)


def _nothing_checked(format_name: str) -> str:
    return f"no dependencies found in this {format_name}, so nothing was checked"


@pytest.mark.parametrize(
    ("format_name", "content"),
    [
        ("package.json", b"{}"),
        ("package.json", b'{"name": "app", "dependencies": {}}'),
        ("package-lock.json", b'{"lockfileVersion": 3, "packages": {}}'),
        ("package-lock.json", b'{"lockfileVersion": 3, "packages": {"": {"name": "app"}}}'),
        ("requirements.txt", b""),
        ("requirements.txt", b"# nothing yet\n\n   # django==3.2.0\n"),
    ],
)
def test_manifest_without_dependencies_gets_one_warning(format_name: str, content: bytes) -> None:
    result = default_registry.parse(content, filename=format_name)
    assert result.dependencies == []
    assert result.warnings == [_nothing_checked(format_name)]


def test_include_only_manifest_keeps_its_warning_and_gets_the_new_one() -> None:
    result = default_registry.parse(b"-r base.txt\n", filename="requirements.txt")
    assert result.dependencies == []
    assert result.warnings == [
        "line 1: skipped include 'base.txt' (only the uploaded file is scanned)",
        _nothing_checked("requirements.txt"),
    ]


@pytest.mark.parametrize(
    ("format_name", "content"),
    [
        ("package.json", b'{"dependencies": {"a": "^1.0.0"}}'),
        ("package-lock.json", b'{"lockfileVersion": 3, "packages": {"node_modules/a": {}}}'),
        ("requirements.txt", b"celery>=5.3\nsix\n"),
    ],
)
def test_only_unverifiable_dependencies_is_not_an_empty_manifest(
    format_name: str, content: bytes
) -> None:
    result = default_registry.parse(content, filename=format_name)
    assert result.dependencies
    assert all(d.pin_status is PinStatus.UNVERIFIABLE for d in result.dependencies)
    assert result.warnings == []


class _FakeGemfileLockParser:
    format_name: str = "Gemfile.lock"
    ecosystem: Ecosystem = Ecosystem.NPM  # any ecosystem; only wiring is under test
    filename_patterns: tuple[str, ...] = ("gemfile.lock",)

    def sniff(self, text: str) -> bool:
        return text.startswith("GEM\n")

    def parse(self, text: str) -> ParsedManifest:
        dep = ParsedDependency.pinned(
            name="rack",
            normalized_name="rack",
            ecosystem=self.ecosystem,
            version="2.2.8",
            raw_spec="rack (2.2.8)",
        )
        return ParsedManifest(self.format_name, self.ecosystem, [dep, dep])


def test_new_format_plugs_in() -> None:
    registry = build_default_registry()
    registry.register(_FakeGemfileLockParser())
    assert "Gemfile.lock" in registry.formats
    assert registry.detect("Gemfile.lock", "").format_name == "Gemfile.lock"
    assert registry.detect("x", "GEM\nremote").format_name == "Gemfile.lock"
    [dep] = registry.parse(b"GEM\n").dependencies  # deduped by the registry
    assert dep.pin_status is PinStatus.PINNED


class _EmptyParser(_FakeGemfileLockParser):
    def __init__(self) -> None:
        self.warnings = ["parser warning"]

    def parse(self, text: str) -> ParsedManifest:
        return ParsedManifest(self.format_name, self.ecosystem, [], self.warnings)


def test_new_format_gets_the_empty_manifest_warning() -> None:
    registry = ParserRegistry()
    parser = _EmptyParser()
    registry.register(parser)
    for _ in range(2):  # the parser's own list isn't changed, so warnings don't pile up
        result = registry.parse(b"GEM\n")
        assert result.warnings == ["parser warning", _nothing_checked("Gemfile.lock")]
    assert parser.warnings == ["parser warning"]


def test_duplicate_registration_rejected() -> None:
    registry = ParserRegistry()
    registry.register(_FakeGemfileLockParser())
    with pytest.raises(ValueError, match="already registered"):
        registry.register(_FakeGemfileLockParser())


@pytest.mark.parametrize(
    ("content", "kwargs", "status"),
    [
        (b"{}", {"filename": "unknown.bin"}, 415),
        (b"", {"format_name": "nope"}, 415),
        (b"{bad", {"filename": "package.json"}, 422),
        (b'{"lockfileVersion": 1}', {"filename": "package-lock.json"}, 422),
        (b"\xc3\x28", {"filename": "requirements.txt"}, 422),
    ],
)
async def test_parser_errors_map_to_http_status(
    app: FastAPI,
    client: httpx.AsyncClient,
    content: bytes,
    kwargs: dict[str, str],
    status: int,
) -> None:
    @app.get("/parse")
    async def parse() -> None:
        default_registry.parse(content, **kwargs)

    resp = await client.get("/parse")
    assert resp.status_code == status
    assert resp.headers["content-type"] == "application/problem+json"
    assert resp.json()["status"] == status
