"""Live checks against the real OSV.dev, run weekly by .github/workflows/live-osv.yml.

PR CI never calls OSV; this does, through a running instance of the API:

    uv run python scripts/live_check.py --base-url http://127.0.0.1:8000 \\
        self-scan --runtime runtime.txt --dev dev.txt
    uv run python scripts/live_check.py --base-url http://127.0.0.1:8000 canary

``self-scan`` scans our own dependencies (``uv export`` output). It fails on any runtime
finding (whatever its severity, ``unknown`` included) and on any unverifiable runtime
dependency (the export is fully pinned, so that would be a parser bug). Dev dependencies
are reported, not gated.

``canary`` scans packages with well-known advisories and fails if any of them is no longer
reported with at least the expected severity and a confirmed fix, or if two findings of a
package share an alias (broken de-duplication). It checks advisory aliases, never counts,
because counts grow as advisories are published.
"""

import argparse
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import httpx
from packaging.utils import canonicalize_name

from app.core.types import ScanStatus, Severity
from app.schemas.scan import PackageReport, ScanReport

TIMEOUT = httpx.Timeout(120.0)  # the API's own OSV deadline is 60 s by default


@dataclass(frozen=True)
class Expectation:
    package: str
    alias: str  # a CVE id: stable across GHSA / PYSEC copies of the same advisory
    min_severity: Severity


CANARY_MANIFEST = "PyYAML==5.3.1\nDjango==3.2.0\n"
CANARY: tuple[Expectation, ...] = (
    # Arbitrary code execution in full_load / FullLoader; fixed in 5.4.
    Expectation("pyyaml", "CVE-2020-14343", Severity.HIGH),
    # SQL injection in QuerySet.order_by(); fixed in 3.2.5.
    Expectation("django", "CVE-2021-35042", Severity.HIGH),
    # SQL injection in QuerySet.annotate()/aggregate()/extra(); fixed in 3.2.13.
    Expectation("django", "CVE-2022-28346", Severity.HIGH),
)


def _finding_label(pkg: PackageReport, finding_id: str, severity: str) -> str:
    return f"{pkg.name} {pkg.version}: {finding_id} ({severity})"


def completion_problems(report: ScanReport) -> list[str]:
    if report.status != ScanStatus.COMPLETED or report.summary is None:
        return [f"scan {report.id} is {report.status}: {report.error or 'no error given'}"]
    return []


def self_scan_problems(report: ScanReport) -> list[str]:
    problems = completion_problems(report)
    if problems:
        return problems
    for pkg in report.packages:
        if pkg.unverifiable_reason is not None:
            problems.append(f"{pkg.name}: unverifiable ({pkg.unverifiable_reason})")
        problems.extend(
            _finding_label(pkg, f.id, f.severity) + f", fix: {f.recommended_fix or 'none'}"
            for f in pkg.findings
        )
    return problems


def duplicate_alias_problems(report: ScanReport) -> list[str]:
    problems: list[str] = []
    for pkg in report.packages:
        seen: dict[str, str] = {}
        for finding in pkg.findings:
            for name in {finding.id, *finding.aliases}:
                if name in seen and seen[name] != finding.id:
                    problems.append(
                        f"{pkg.name}: {seen[name]} and {finding.id} share {name} "
                        "(not de-duplicated)"
                    )
                seen.setdefault(name, finding.id)
    return problems


def canary_problems(report: ScanReport, expectations: Sequence[Expectation]) -> list[str]:
    problems = completion_problems(report)
    if problems:
        return problems
    packages = {canonicalize_name(p.name): p for p in report.packages}
    for exp in expectations:
        pkg = packages.get(canonicalize_name(exp.package))
        if pkg is None:
            problems.append(f"{exp.package}: missing from the report")
            continue
        finding = next((f for f in pkg.findings if exp.alias in {f.id, *f.aliases}), None)
        if finding is None:
            problems.append(f"{pkg.name} {pkg.version}: {exp.alias} is no longer reported")
            continue
        if finding.severity.rank < exp.min_severity.rank:
            problems.append(
                f"{pkg.name}: {exp.alias} is {finding.severity}, expected at least "
                f"{exp.min_severity}"
            )
        if finding.fix_available is not True:
            problems.append(
                f"{pkg.name}: {exp.alias} has fix_available={finding.fix_available}, expected true"
            )
    return problems + duplicate_alias_problems(report)


def summary_markdown(title: str, report: ScanReport, problems: Sequence[str]) -> str:
    lines = [f"### {title}", ""]
    if report.summary is not None:
        s = report.summary
        counts = s.findings_by_severity
        lines += [
            f"{s.total_packages} packages, {s.vulnerable_packages} vulnerable, "
            f"{s.unverifiable_packages} unverifiable. Findings: critical {counts.critical}, "
            f"high {counts.high}, medium {counts.medium}, low {counts.low}, "
            f"none {counts.none}, unknown {counts.unknown}.",
            "",
        ]
    lines += [f"- {p}" for p in problems] if problems else ["No problems."]
    return "\n".join(lines) + "\n"


def scan(client: httpx.Client, filename: str, content: bytes) -> ScanReport:
    resp = client.post("/api/v1/scans", files={"file": (filename, content, "text/plain")})
    if resp.status_code != httpx.codes.CREATED:
        raise RuntimeError(f"POST /api/v1/scans returned {resp.status_code}: {resp.text}")
    return ScanReport.model_validate_json(resp.content)


def _report(markdown: str) -> None:
    print(markdown)
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as f:
            f.write(markdown + "\n")


def main(argv: Sequence[str] | None = None, client: httpx.Client | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live OSV checks for vuln-scanner-api.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    sub = parser.add_subparsers(dest="command", required=True)
    self_scan = sub.add_parser("self-scan", help="scan our own uv export output")
    self_scan.add_argument("--runtime", type=Path, required=True)
    self_scan.add_argument("--dev", type=Path)
    sub.add_parser("canary", help="known advisories must still be reported")
    args = parser.parse_args(argv)

    client = client or httpx.Client(base_url=args.base_url, timeout=TIMEOUT)
    with client:
        if args.command == "self-scan":
            report = scan(client, "requirements.txt", args.runtime.read_bytes())
            problems = self_scan_problems(report)
            _report(summary_markdown("Self-scan: runtime dependencies (gating)", report, problems))
            if args.dev is not None:
                dev = scan(client, "requirements.txt", args.dev.read_bytes())
                dev_findings = self_scan_problems(dev)
                _report(
                    summary_markdown("Self-scan: dev dependencies (report only)", dev, dev_findings)
                )
        else:
            report = scan(client, "requirements.txt", CANARY_MANIFEST.encode())
            problems = canary_problems(report, CANARY)
            _report(summary_markdown("Live-OSV canary", report, problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
