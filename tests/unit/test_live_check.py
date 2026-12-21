"""Offline tests for scripts/live_check.py (the weekly workflow runs it against real OSV)."""

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from app.core.types import ScanStatus, Severity, SeveritySource
from app.parsers.base import PinStatus
from app.schemas.scan import FindingOut, PackageReport, ScanReport, SeverityCounts, Summary
from scripts.live_check import (
    CANARY,
    CANARY_MANIFEST,
    Expectation,
    canary_problems,
    duplicate_alias_problems,
    main,
    self_scan_problems,
    summary_markdown,
)


def finding(
    vuln_id: str,
    aliases: list[str],
    severity: Severity = Severity.CRITICAL,
    fix_available: bool | None = True,
) -> FindingOut:
    return FindingOut(
        id=vuln_id,
        aliases=aliases,
        summary="s",
        severity=severity,
        severity_source=SeveritySource.CVSS,
        cvss_score=9.8,
        cvss_vector=None,
        cvss_version=None,
        fixed_versions=["9.9"],
        last_affected=[],
        recommended_fix="9.9" if fix_available else None,
        fix_available=fix_available,
        major_upgrade=False,
        url=f"https://osv.dev/vulnerability/{vuln_id}",
    )


def package(
    name: str,
    version: str | None = "1.0",
    findings: list[FindingOut] | None = None,
    unverifiable_reason: str | None = None,
) -> PackageReport:
    return PackageReport(
        name=name,
        version=version,
        raw_spec=f"{name}=={version}",
        pin_status=PinStatus.UNVERIFIABLE if unverifiable_reason else PinStatus.PINNED,
        unverifiable_reason=unverifiable_reason,
        is_dev=False,
        recommended_version=None,
        major_upgrade=None,
        unresolved_findings=0,
        findings=findings or [],
    )


def report(*packages: PackageReport, status: ScanStatus = ScanStatus.COMPLETED) -> ScanReport:
    completed = status == ScanStatus.COMPLETED
    return ScanReport(
        id=uuid.uuid4(),
        status=status,
        error=None if completed else "OSV unavailable",
        filename="requirements.txt",
        format="requirements.txt",
        ecosystem="PyPI",
        created_at=datetime(2026, 12, 21, tzinfo=UTC),
        completed_at=datetime(2026, 12, 21, tzinfo=UTC) if completed else None,
        warnings=[],
        summary=Summary(
            total_packages=len(packages),
            vulnerable_packages=sum(bool(p.findings) for p in packages),
            unverifiable_packages=sum(p.unverifiable_reason is not None for p in packages),
            findings_by_severity=SeverityCounts(
                critical=0, high=0, medium=0, low=0, none=0, unknown=0
            ),
        )
        if completed
        else None,
        packages=list(packages) if completed else [],
    )


def healthy_canary() -> ScanReport:
    return report(
        package("PyYAML", "5.3.1", [finding("GHSA-8q59-q68h-6hv4", ["CVE-2020-14343"])]),
        package(
            "Django",
            "3.2.0",
            [
                finding("GHSA-xpfp-f569-q3p2", ["CVE-2021-35042", "PYSEC-2021-109"]),
                finding("GHSA-2gwj-7jmv-h26r", ["CVE-2022-28346", "PYSEC-2022-190"]),
                finding("GHSA-68w8-qjq3-2gfm", ["CVE-2021-33203"], Severity.MEDIUM),
            ],
        ),
    )


# ----------------------------------------------------------------- self-scan


def test_clean_self_scan() -> None:
    assert self_scan_problems(report(package("fastapi"), package("httpx"))) == []


def test_any_runtime_finding_fails_the_self_scan() -> None:
    low = finding("GHSA-aaaa", ["CVE-1"], Severity.LOW, fix_available=None)
    problems = self_scan_problems(report(package("idna", "3.6", [low])))
    assert problems == ["idna 3.6: GHSA-aaaa (low), fix: none"]


def test_unknown_severity_finding_fails_the_self_scan() -> None:
    unknown = finding("PYSEC-1", [], Severity.UNKNOWN, fix_available=None)
    assert len(self_scan_problems(report(package("x", "1", [unknown])))) == 1


def test_unverifiable_runtime_dependency_fails_the_self_scan() -> None:
    pkg = package("weird", None, unverifiable_reason="version range >=1")
    assert self_scan_problems(report(pkg)) == ["weird: unverifiable (version range >=1)"]


@pytest.mark.parametrize("status", [ScanStatus.FAILED, ScanStatus.PENDING])
def test_incomplete_scan_is_never_clean(status: ScanStatus) -> None:
    for problems in (
        self_scan_problems(report(status=status)),
        canary_problems(report(status=status), CANARY),
    ):
        assert len(problems) == 1
        assert f"is {status}" in problems[0]


# -------------------------------------------------------------------- canary


def test_healthy_canary() -> None:
    assert canary_problems(healthy_canary(), CANARY) == []


def test_canary_matches_package_names_case_insensitively() -> None:
    exp = (Expectation("PyYaml", "CVE-2020-14343", Severity.HIGH),)
    assert canary_problems(healthy_canary(), exp) == []


def test_canary_missing_advisory() -> None:
    exp = (Expectation("django", "CVE-2099-0001", Severity.HIGH),)
    assert canary_problems(healthy_canary(), exp) == [
        "Django 3.2.0: CVE-2099-0001 is no longer reported"
    ]


def test_canary_missing_package() -> None:
    exp = (Expectation("requests", "CVE-2023-32681", Severity.MEDIUM),)
    assert canary_problems(healthy_canary(), exp) == ["requests: missing from the report"]


def test_canary_severity_below_expected() -> None:
    exp = (Expectation("django", "CVE-2021-33203", Severity.HIGH),)
    assert canary_problems(healthy_canary(), exp) == [
        "Django: CVE-2021-33203 is medium, expected at least high"
    ]


@pytest.mark.parametrize("fix_available", [False, None])
def test_canary_requires_a_confirmed_fix(fix_available: bool | None) -> None:
    r = report(
        package(
            "PyYAML",
            "5.3.1",
            [finding("GHSA-8q59", ["CVE-2020-14343"], fix_available=fix_available)],
        )
    )
    exp = (Expectation("pyyaml", "CVE-2020-14343", Severity.HIGH),)
    assert canary_problems(r, exp) == [
        f"PyYAML: CVE-2020-14343 has fix_available={fix_available}, expected true"
    ]


def test_canary_finds_the_advisory_by_its_own_id_too() -> None:
    exp = (Expectation("pyyaml", "GHSA-8q59-q68h-6hv4", Severity.HIGH),)
    assert canary_problems(healthy_canary(), exp) == []


def test_duplicate_alias_group_is_reported() -> None:
    # The GHSA and PYSEC copies of one advisory reported as two findings.
    r = report(
        package(
            "PyYAML",
            "5.3.1",
            [
                finding("GHSA-8q59-q68h-6hv4", ["CVE-2020-14343", "PYSEC-2021-142"]),
                finding("PYSEC-2021-142", ["CVE-2020-14343", "GHSA-8q59-q68h-6hv4"]),
            ],
        )
    )
    problems = duplicate_alias_problems(r)
    assert problems
    assert all("not de-duplicated" in p for p in problems)
    assert canary_problems(r, CANARY[:1]) == problems


def test_same_alias_in_different_packages_is_not_a_duplicate() -> None:
    r = report(
        package("a", "1", [finding("GHSA-1", ["CVE-1"])]),
        package("b", "1", [finding("GHSA-1", ["CVE-1"])]),
    )
    assert duplicate_alias_problems(r) == []


def test_canary_covers_every_manifest_package() -> None:
    names = {line.split("==")[0].lower() for line in CANARY_MANIFEST.splitlines()}
    assert names == {e.package for e in CANARY}


# ----------------------------------------------------------------------- CLI


def test_summary_markdown() -> None:
    text = summary_markdown("Canary", healthy_canary(), ["x broke"])
    assert text.startswith("### Canary\n\n2 packages, 2 vulnerable, 0 unverifiable.")
    assert text.endswith("- x broke\n")
    assert summary_markdown("Canary", report(), []).endswith("No problems.\n")


def api(*reports: ScanReport) -> tuple[httpx.Client, list[bytes]]:
    """A client whose POSTs return the given reports in order; records uploaded bodies."""
    queue = list(reports)
    uploads: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/scans"
        uploads.append(request.content)
        return httpx.Response(201, json=json.loads(queue.pop(0).model_dump_json()))

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://api")
    return client, uploads


def test_cli_canary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    client, uploads = api(healthy_canary())
    assert main(["canary"], client=client) == 0
    assert b"PyYAML==5.3.1" in uploads[0]
    assert "### Live-OSV canary" in summary.read_text()


def test_cli_canary_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    client, _ = api(report(package("PyYAML", "5.3.1"), package("Django", "3.2.0")))
    assert main(["canary"], client=client) == 1


def test_cli_self_scan_gates_runtime_only(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    (tmp_path / "runtime.txt").write_text("fastapi==1.0\n")
    (tmp_path / "dev.txt").write_text("pytest==1.0\n")
    vulnerable_dev = report(package("pytest", "1.0", [finding("GHSA-d", ["CVE-9"])]))
    client, uploads = api(report(package("fastapi")), vulnerable_dev)
    args = [
        "self-scan",
        "--runtime",
        str(tmp_path / "runtime.txt"),
        "--dev",
        str(tmp_path / "dev.txt"),
    ]
    assert main(args, client=client) == 0  # a dev finding is reported, not gated
    assert len(uploads) == 2


def test_cli_self_scan_fails_on_runtime_finding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    (tmp_path / "runtime.txt").write_text("idna==3.6\n")
    client, _ = api(report(package("idna", "3.6", [finding("GHSA-i", ["CVE-8"])])))
    assert main(["self-scan", "--runtime", str(tmp_path / "runtime.txt")], client=client) == 1


def test_cli_api_error_is_raised(tmp_path: Path) -> None:
    client = httpx.Client(
        transport=httpx.MockTransport(lambda _: httpx.Response(502, text="bad gateway")),
        base_url="http://api",
    )
    with pytest.raises(RuntimeError, match="returned 502"):
        main(["canary"], client=client)
