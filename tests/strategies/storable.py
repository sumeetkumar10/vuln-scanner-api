"""What PostgreSQL accepts, written independently of ``check_storable``."""

from app.parsers.base import ParsedManifest, PinStatus

# An index row can have 2704 bytes. 32 of them are for headers and the scan id.
_INDEX_BYTES = 2704 - 32


def assert_storable(manifest: ParsedManifest) -> None:
    """The columns, constraints and index of ``scan_dependencies``, and the warnings of a scan."""
    keys = set()
    for dep in manifest.dependencies:
        assert (dep.pin_status is PinStatus.PINNED) == (dep.version is not None)
        assert (dep.pin_status is PinStatus.UNVERIFIABLE) == (dep.unverifiable_reason is not None)
        keys.add((dep.normalized_name, dep.version))
        assert _bytes(dep.normalized_name) + _bytes(dep.version or "") <= _INDEX_BYTES
        for text in (dep.name, dep.raw_spec, dep.unverifiable_reason or ""):
            _bytes(text)
    assert len(keys) == len(manifest.dependencies)
    for warning in manifest.warnings:
        _bytes(warning)


def _bytes(text: str) -> int:
    assert "\0" not in text
    return len(text.encode("utf-8"))  # raises for a lone surrogate
