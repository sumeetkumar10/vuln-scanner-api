from pathlib import Path

import pytest

MANIFESTS = Path(__file__).resolve().parents[2] / "fixtures" / "manifests"


@pytest.fixture
def manifest_text() -> "ManifestLoader":
    return ManifestLoader()


class ManifestLoader:
    def __call__(self, name: str) -> str:
        return (MANIFESTS / name).read_text(encoding="utf-8")

    def bytes(self, name: str) -> bytes:
        return (MANIFESTS / name).read_bytes()
