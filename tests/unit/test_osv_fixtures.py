"""Consistency checks on the committed OSV fixtures (offline)."""

from tests.osv_fixtures import OSV_FIXTURES, load_osv, load_synthetic, load_vuln


def test_every_querybatch_id_has_a_record() -> None:
    response = load_osv("querybatch/real_response.json")
    ids = {v["id"] for r in response["results"] for v in r.get("vulns", [])}
    assert ids
    for vuln_id in ids:
        assert load_vuln(vuln_id)["id"] == vuln_id


def test_only_cc_by_sources_are_committed() -> None:
    names = [p.stem for p in (OSV_FIXTURES / "vulns").glob("*.json")]
    assert names
    assert all(n.startswith(("GHSA-", "PYSEC-")) for n in names)


def test_expected_edge_cases_present() -> None:
    assert load_vuln("GHSA-27h2-hvpr-p74q").get("withdrawn")
    assert "severity" not in load_vuln("PYSEC-2019-217")
    assert [s["type"] for s in load_vuln("PYSEC-2026-1471")["severity"]] == ["CVSS_V4"]


def test_synthetic_records_are_marked_and_documented() -> None:
    readme = (OSV_FIXTURES / "README.md").read_text(encoding="utf-8")
    names = [p.stem for p in (OSV_FIXTURES / "synthetic").glob("*.json")]
    assert names
    for name in names:
        assert name.startswith("SYNTH-")
        assert load_synthetic(name)["id"] == name
        assert f"`{name}.json`" in readme
