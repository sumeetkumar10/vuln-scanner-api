"""The API description lists the errors that the API really returns."""

import httpx
import pytest

from app.core.types import JsonObject

PROBLEM = "application/problem+json"


@pytest.fixture
async def paths(client: httpx.AsyncClient) -> JsonObject:
    resp = await client.get("/openapi.json")
    paths: JsonObject = resp.json()["paths"]
    return paths


def test_post_lists_400(paths: JsonObject) -> None:
    responses = paths["/api/v1/scans"]["post"]["responses"]
    assert list(responses["400"]["content"]) == [PROBLEM]


def test_get_422_is_problem_json(paths: JsonObject) -> None:
    responses = paths["/api/v1/scans/{scan_id}"]["get"]["responses"]
    assert list(responses["422"]["content"]) == [PROBLEM]


async def test_the_described_errors_are_what_the_api_returns(client: httpx.AsyncClient) -> None:
    no_boundary = {"Content-Type": "multipart/form-data"}
    bad_form = await client.post("/api/v1/scans", content=b"x", headers=no_boundary)
    assert (bad_form.status_code, bad_form.headers["content-type"]) == (400, PROBLEM)
