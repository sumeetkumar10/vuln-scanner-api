"""Read-only access to the committed OSV fixtures (never fetches)."""

import json
from pathlib import Path
from typing import Any

from app.core.types import JsonObject

OSV_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "osv"


def load_osv(relative: str) -> Any:  # Any: fixture JSON may be an object or a list
    return json.loads((OSV_FIXTURES / relative).read_text(encoding="utf-8"))


def load_vuln(vuln_id: str) -> JsonObject:
    record: JsonObject = load_osv(f"vulns/{vuln_id}.json")
    return record


def load_synthetic(vuln_id: str) -> JsonObject:
    """Hand-written records in fixtures/osv/synthetic/ (documented in the README)."""
    record: JsonObject = load_osv(f"synthetic/{vuln_id}.json")
    return record
