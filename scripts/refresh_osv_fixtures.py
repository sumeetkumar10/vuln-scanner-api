"""Refresh the real OSV fixtures in tests/fixtures/osv/ (manual, one-off).

Tests and CI never run this; they only read the committed files. Run it deliberately:

    uv run python scripts/refresh_osv_fixtures.py

then review the diff and update the fetch date in tests/fixtures/osv/README.md.
Only GHSA (GitHub Advisory Database) and PYSEC (PyPA Advisory Database) records
are fetched, because both sources are CC-BY 4.0 (see the README).
"""

import json
import sys
from pathlib import Path

import httpx

OSV = "https://api.osv.dev"
USER_AGENT = "osv-fixture-fetch/1.0"
OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "osv"

# Real querybatch captured for packages used in tests/fixtures/manifests.
QUERYBATCH = [
    ("PyPI", "requests", "2.31.0"),
    ("npm", "lodash", "4.17.20"),
    ("npm", "minimist", "1.2.5"),
    ("PyPI", "flask-login", "0.6.2"),  # no known vulnerabilities: empty result
]

# Records needed beyond the querybatch IDs, with what each one exercises.
EXTRA_IDS = {
    "GHSA-462w-v97r-4m45": "jinja2; CVSS v3 and v4 vectors; alias of PYSEC-2019-217",
    "PYSEC-2019-217": "jinja2; no severity at all; alias of GHSA-462w-v97r-4m45",
    "PYSEC-2026-1471": "jinja2; CVSS v4 vector only",
    "PYSEC-2021-66": "jinja2; aliases include a non-OSV (SNYK) id",
    "GHSA-27h2-hvpr-p74q": "jsonwebtoken; withdrawn advisory",
}

ALLOWED_PREFIXES = ("GHSA-", "PYSEC-")


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> int:
    with httpx.Client(base_url=OSV, headers={"User-Agent": USER_AGENT}, timeout=30) as http:
        queries = [
            {"package": {"ecosystem": eco, "name": name}, "version": version}
            for eco, name, version in QUERYBATCH
        ]
        batch = http.post("/v1/querybatch", json={"queries": queries})
        batch.raise_for_status()
        batch_json = batch.json()
        if any(r.get("next_page_token") for r in batch_json["results"]):
            print("unexpected pagination in captured querybatch", file=sys.stderr)
            return 1
        _write(OUT / "querybatch" / "real_request.json", {"queries": queries})
        _write(OUT / "querybatch" / "real_response.json", batch_json)

        ids = [v["id"] for r in batch_json["results"] for v in r.get("vulns", [])]
        ids += list(EXTRA_IDS)
        for vuln_id in dict.fromkeys(ids):
            if not vuln_id.startswith(ALLOWED_PREFIXES):
                print(f"refusing {vuln_id}: only GHSA/PYSEC (CC-BY 4.0) records", file=sys.stderr)
                return 1
            resp = http.get(f"/v1/vulns/{vuln_id}")
            resp.raise_for_status()
            _write(OUT / "vulns" / f"{vuln_id}.json", resp.json())
            print("fetched", vuln_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
