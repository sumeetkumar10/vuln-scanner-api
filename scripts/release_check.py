"""Release checks: pyproject.toml is the single version source, CHANGELOG.md must match it.

CI runs ``check`` on every push and PR. The release workflow runs ``tag`` and ``notes``:

    uv run python scripts/release_check.py check
    uv run python scripts/release_check.py tag v1.0.0 --image ghcr.io/owner/repo
    uv run python scripts/release_check.py notes 1.0.0

``check`` validates CHANGELOG.md (Keep a Changelog layout) and requires the newest released
section to be the pyproject version, so a version bump and its changelog entry land in the
same PR. ``tag`` also requires the tag to be exactly ``v`` + that version and prints
``key=value`` lines for ``$GITHUB_OUTPUT``. ``notes`` prints a version's changelog section.
"""

import argparse
import datetime as dt
import re
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parents[1]
UNRELEASED = "Unreleased"

_HEADING_RE = re.compile(r"^## \[(?P<name>[^\]]+)\](?: - (?P<date>\S+))?\s*$")
_LINK_DEF_RE = re.compile(r"^\[(?P<name>[^\]]+)\]: (?P<url>https://\S+)\s*$")


class ReleaseCheckError(Exception):
    """One or more release checks failed; ``errors`` lists them all."""

    def __init__(self, errors: Sequence[str]) -> None:
        super().__init__("\n".join(errors))
        self.errors = list(errors)


@dataclass(frozen=True)
class Section:
    name: str  # "Unreleased" or a version
    date: str | None
    body: str  # text between this heading and the next, link definitions removed


@dataclass(frozen=True)
class Changelog:
    sections: list[Section]
    links: set[str] = field(default_factory=set)

    @property
    def released(self) -> list[Section]:
        return [s for s in self.sections if s.name != UNRELEASED]

    def get(self, version: str) -> Section | None:
        return next((s for s in self.sections if s.name == version), None)


def read_project_version(pyproject: Path) -> str:
    with pyproject.open("rb") as f:
        data = tomllib.load(f)
    project = data.get("project")
    version = project.get("version") if isinstance(project, dict) else None
    if not isinstance(version, str):
        raise ReleaseCheckError([f"{pyproject.name}: [project] version is missing"])
    return version


def parse_changelog(text: str) -> Changelog:
    sections: list[Section] = []
    links: set[str] = set()
    current: tuple[str, str | None] | None = None
    body: list[str] = []

    def close() -> None:
        if current is not None:
            sections.append(Section(current[0], current[1], "\n".join(body).strip()))

    for line in text.splitlines():
        if heading := _HEADING_RE.match(line):
            close()
            current = (heading["name"], heading["date"])
            body = []
        elif link := _LINK_DEF_RE.match(line):
            links.add(link["name"])
        elif current is not None:
            body.append(line)
    close()
    return Changelog(sections, links)


def _parse_version(name: str) -> Version | None:
    """A normalized PEP 440 version with exactly MAJOR.MINOR.PATCH and no epoch, else None.

    Three components keep the floating image tags distinct (1.0 would yield "1.0" twice);
    an epoch ("1!2.0.0") can't appear in an image tag.
    """
    try:
        version = Version(name)
    except InvalidVersion:
        return None
    if str(version) != name or len(version.release) != 3 or version.epoch:
        return None
    return version


def validate_changelog(changelog: Changelog, project_version: str) -> list[str]:
    """Every problem found, so one CI run reports them all."""
    errors: list[str] = []
    if _parse_version(project_version) is None:
        errors.append(
            f"pyproject version {project_version!r} is not a normalized MAJOR.MINOR.PATCH version"
        )
    elif Version(project_version).local is not None:
        errors.append(f"pyproject version {project_version!r} has a local part (not a valid tag)")

    if not changelog.sections or changelog.sections[0].name != UNRELEASED:
        errors.append(f"CHANGELOG.md: the first section must be '## [{UNRELEASED}]'")
    if sum(s.name == UNRELEASED for s in changelog.sections) > 1:
        errors.append(f"CHANGELOG.md: more than one '## [{UNRELEASED}]' section")

    previous: Version | None = None
    for section in changelog.released:
        version = _parse_version(section.name)
        if version is None:
            errors.append(
                f"CHANGELOG.md: [{section.name}] is not a normalized MAJOR.MINOR.PATCH version"
            )
            continue
        if section.date is None:
            errors.append(f"CHANGELOG.md: [{section.name}] has no release date")
        else:
            try:
                dt.date.fromisoformat(section.date)
            except ValueError:
                errors.append(
                    f"CHANGELOG.md: [{section.name}] date {section.date!r} is not YYYY-MM-DD"
                )
        if not section.body:
            errors.append(f"CHANGELOG.md: [{section.name}] is empty")
        if previous is not None and version >= previous:
            errors.append(
                f"CHANGELOG.md: [{section.name}] must come after newer versions "
                "(newest first, no duplicates)"
            )
        previous = version

    for section in changelog.sections:
        if section.name not in changelog.links:
            errors.append(f"CHANGELOG.md: no link definition '[{section.name}]: https://...'")

    released = changelog.released
    if released and released[0].name != project_version:
        errors.append(
            f"CHANGELOG.md: newest release is [{released[0].name}] but pyproject.toml says "
            f"{project_version}; bump the version and date its section in the same PR"
        )
    return errors


def check_tag(
    tag: str, changelog: Changelog, project_version: str, *, dry_run: bool = False
) -> list[str]:
    """A dry run (no release) doesn't need the version's changelog section yet."""
    errors = validate_changelog(changelog, project_version)
    if tag != f"v{project_version}":
        errors.append(
            f"tag {tag!r} does not match pyproject version (expected 'v{project_version}')"
        )
    if not dry_run and changelog.get(project_version) is None:
        errors.append(f"CHANGELOG.md has no [{project_version}] section")
    return errors


def image_tags(image: str, version: str) -> list[str]:
    """Final releases also move X.Y, X (not for 0.x) and latest; others get the exact tag only.

    ``check`` guarantees the released version is the newest in the changelog, so moving
    ``latest`` never goes backwards.
    """
    v = Version(version)
    tags = [version]
    if not (v.is_prerelease or v.is_postrelease or v.is_devrelease):
        tags.append(f"{v.major}.{v.minor}")
        if v.major > 0:
            tags.append(str(v.major))
        tags.append("latest")
    return [f"{image}:{t}" for t in tags]


def release_notes(changelog: Changelog, version: str) -> str:
    section = changelog.get(version)
    if section is None:
        raise ReleaseCheckError([f"CHANGELOG.md has no [{version}] section"])
    return section.body


def _load(root: Path) -> tuple[Changelog, str]:
    version = read_project_version(root / "pyproject.toml")
    changelog = parse_changelog((root / "CHANGELOG.md").read_text(encoding="utf-8"))
    return changelog, version


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description="Release checks for vuln-scanner-api.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="validate CHANGELOG.md against pyproject.toml")
    tag_cmd = sub.add_parser("tag", help="validate a release tag; print outputs")
    tag_cmd.add_argument("tag")
    tag_cmd.add_argument("--image", required=True, help="image name without a tag")
    tag_cmd.add_argument("--dry-run", action="store_true", help="don't require a changelog section")
    notes_cmd = sub.add_parser("notes", help="print a version's changelog section")
    notes_cmd.add_argument("version")
    args = parser.parse_args(argv)

    try:
        changelog, version = _load(root)
        if args.command == "check":
            errors = validate_changelog(changelog, version)
            if errors:
                raise ReleaseCheckError(errors)
            print(f"ok: version {version}, CHANGELOG.md is consistent")
        elif args.command == "tag":
            errors = check_tag(args.tag, changelog, version, dry_run=args.dry_run)
            if errors:
                raise ReleaseCheckError(errors)
            prerelease = Version(version).is_prerelease or Version(version).is_devrelease
            print(f"version={version}")
            print(f"prerelease={str(prerelease).lower()}")
            print(f"image-tags={','.join(image_tags(args.image, version))}")
        else:
            print(release_notes(changelog, args.version))
    except ReleaseCheckError as exc:
        for error in exc.errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
