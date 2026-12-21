import tomllib
from pathlib import Path

import httpx
from fastapi import FastAPI

import app as app_package

PYPROJECT = Path(__file__).resolve().parents[2] / "pyproject.toml"


def _pyproject_version() -> str:
    with PYPROJECT.open("rb") as f:
        version = tomllib.load(f)["project"]["version"]
    assert isinstance(version, str)
    return version


def test_package_version_is_pyproject_version() -> None:
    # Fails if the installed metadata is stale (run `uv sync`) or the 0.0.0 fallback is used.
    assert app_package.__version__ == _pyproject_version()


async def test_openapi_version_is_package_version(app: FastAPI, client: httpx.AsyncClient) -> None:
    assert app.version == app_package.__version__
    resp = await client.get("/openapi.json")
    assert resp.json()["info"]["version"] == _pyproject_version()
