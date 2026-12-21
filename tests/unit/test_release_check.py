from pathlib import Path

import pytest

from scripts.release_check import (
    ReleaseCheckError,
    check_tag,
    image_tags,
    main,
    parse_changelog,
    read_project_version,
    release_notes,
    validate_changelog,
)

REPO = "https://github.com/o/r"
IMAGE = "ghcr.io/o/r"


def changelog(*sections: str, links: tuple[str, ...] | None = None) -> str:
    """Build a CHANGELOG.md; by default every section gets a link definition."""
    names = [s.split("]")[0].removeprefix("## [") for s in sections]
    link_names = names if links is None else links
    defs = "\n".join(f"[{n}]: {REPO}/compare/x...y" for n in link_names)
    return "# Changelog\n\nIntro.\n\n" + "\n\n".join(sections) + "\n\n" + defs + "\n"


UNRELEASED = "## [Unreleased]\n\n### Added\n\n- Next thing."
V100 = "## [1.0.0] - 2026-12-22\n\n### Added\n\n- First release."
V090 = "## [0.9.0] - 2026-12-01\n\n### Added\n\n- Beta."


def errors_for(text: str, version: str) -> list[str]:
    return validate_changelog(parse_changelog(text), version)


# ------------------------------------------------------------------- parsing


def test_parse_sections_dates_and_links() -> None:
    log = parse_changelog(changelog(UNRELEASED, V100))
    assert [(s.name, s.date) for s in log.sections] == [
        ("Unreleased", None),
        ("1.0.0", "2026-12-22"),
    ]
    assert log.links == {"Unreleased", "1.0.0"}
    assert log.sections[1].body == "### Added\n\n- First release."


def test_link_definitions_are_not_part_of_the_last_body() -> None:
    log = parse_changelog(changelog(UNRELEASED, V100))
    assert "https://" not in log.sections[-1].body


def test_read_project_version(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "1.2.3"\n')
    assert read_project_version(tmp_path / "pyproject.toml") == "1.2.3"


def test_read_project_version_missing(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\n')
    with pytest.raises(ReleaseCheckError, match="version is missing"):
        read_project_version(tmp_path / "pyproject.toml")


# ---------------------------------------------------------------- validation


def test_unreleased_only_is_valid_before_the_first_release() -> None:
    assert errors_for(changelog(UNRELEASED), "0.1.0") == []


def test_released_changelog_matching_pyproject_is_valid() -> None:
    assert errors_for(changelog(UNRELEASED, V100, V090), "1.0.0") == []


def test_release_candidate_then_final_release() -> None:
    # The v1.0.0 procedure (docs/PLAN.md): release 1.0.0rc1, then 1.0.0 above it.
    rc = "## [1.0.0rc1] - 2026-12-22\n\n- Candidate."
    assert errors_for(changelog(UNRELEASED, rc), "1.0.0rc1") == []
    final = "## [1.0.0] - 2026-12-23\n\n- First release."
    assert errors_for(changelog(UNRELEASED, final, rc), "1.0.0") == []
    assert check_tag("v1.0.0", parse_changelog(changelog(UNRELEASED, final, rc)), "1.0.0") == []


def test_newest_release_must_be_the_pyproject_version() -> None:
    # Version bumped without a changelog section, and the reverse.
    assert any(
        "pyproject.toml says 1.0.1" in e for e in errors_for(changelog(UNRELEASED, V100), "1.0.1")
    )
    assert any(
        "newest release is [1.0.0]" in e for e in errors_for(changelog(UNRELEASED, V100), "0.9.0")
    )


def test_unreleased_must_come_first() -> None:
    errors = errors_for(changelog(V100, UNRELEASED), "1.0.0")
    assert any("first section must be" in e for e in errors)


def test_duplicate_unreleased() -> None:
    errors = errors_for(changelog(UNRELEASED, UNRELEASED), "0.1.0")
    assert any("more than one" in e for e in errors)


@pytest.mark.parametrize(
    ("heading", "message"),
    [
        ("## [1.0.0]", "has no release date"),
        ("## [1.0.0] - 2026-13-01", "is not YYYY-MM-DD"),
        ("## [1.0.0] - 22/12/2026", "is not YYYY-MM-DD"),
    ],
)
def test_release_needs_a_valid_iso_date(heading: str, message: str) -> None:
    text = changelog(UNRELEASED, f"{heading}\n\n- First release.")
    assert any(message in e for e in errors_for(text, "1.0.0"))


@pytest.mark.parametrize("name", ["1.0", "1.0.0.0", "1!1.0.0", "v1.0.0", "1.0.0-rc.1", "banana"])
def test_section_names_must_be_normalized_versions(name: str) -> None:
    text = changelog(UNRELEASED, f"## [{name}] - 2026-12-22\n\n- x")
    assert any("not a normalized MAJOR.MINOR.PATCH version" in e for e in errors_for(text, name))


def test_empty_release_section() -> None:
    text = changelog(UNRELEASED, "## [1.0.0] - 2026-12-22\n")
    assert any("[1.0.0] is empty" in e for e in errors_for(text, "1.0.0"))


def test_releases_newest_first_without_duplicates() -> None:
    assert any("newest first" in e for e in errors_for(changelog(UNRELEASED, V090, V100), "0.9.0"))
    assert any("newest first" in e for e in errors_for(changelog(UNRELEASED, V100, V100), "1.0.0"))


def test_every_section_needs_a_link_definition() -> None:
    text = changelog(UNRELEASED, V100, links=("Unreleased",))
    assert errors_for(text, "1.0.0") == ["CHANGELOG.md: no link definition '[1.0.0]: https://...'"]


@pytest.mark.parametrize(
    ("version", "message"),
    [("1.0", "not a normalized"), ("1.0.0+local", "local part")],
)
def test_pyproject_version_must_be_a_valid_tag(version: str, message: str) -> None:
    assert any(message in e for e in errors_for(changelog(UNRELEASED), version))


def test_all_errors_are_reported_together() -> None:
    text = changelog(V100.replace(" - 2026-12-22", ""), links=())
    assert len(errors_for(text, "1.0.0")) == 3  # Unreleased missing, no date, no link


# ---------------------------------------------------------------------- tags


def test_tag_matches() -> None:
    assert check_tag("v1.0.0", parse_changelog(changelog(UNRELEASED, V100)), "1.0.0") == []


@pytest.mark.parametrize("tag", ["1.0.0", "v1.0", "v1.0.1", "v1.0.0-rc.1", "V1.0.0"])
def test_tag_must_be_v_plus_pyproject_version(tag: str) -> None:
    errors = check_tag(tag, parse_changelog(changelog(UNRELEASED, V100)), "1.0.0")
    assert errors == [f"tag {tag!r} does not match pyproject version (expected 'v1.0.0')"]


def test_tag_without_a_changelog_section() -> None:
    # Before the first release: the changelog itself is valid, but there is nothing to release.
    errors = check_tag("v0.1.0", parse_changelog(changelog(UNRELEASED)), "0.1.0")
    assert errors == ["CHANGELOG.md has no [0.1.0] section"]


def test_dry_run_tag_needs_no_changelog_section() -> None:
    log = parse_changelog(changelog(UNRELEASED))
    assert check_tag("v0.1.0", log, "0.1.0", dry_run=True) == []
    # Everything else is still checked.
    assert check_tag("v0.2.0", log, "0.1.0", dry_run=True) == [
        "tag 'v0.2.0' does not match pyproject version (expected 'v0.1.0')"
    ]


def test_cli_tag_dry_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = write_repo(tmp_path, "0.1.0", changelog(UNRELEASED))
    assert main(["tag", "v0.1.0", "--image", IMAGE], root=root) == 1
    assert main(["tag", "v0.1.0", "--image", IMAGE, "--dry-run"], root=root) == 0
    assert "version=0.1.0" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("version", "tags"),
    [
        ("1.2.3", ["1.2.3", "1.2", "1", "latest"]),
        ("0.4.1", ["0.4.1", "0.4", "latest"]),  # no bare "0" tag
        ("1.1.0rc1", ["1.1.0rc1"]),
        ("1.1.0.dev2", ["1.1.0.dev2"]),
        ("1.0.0.post1", ["1.0.0.post1"]),
    ],
)
def test_image_tags(version: str, tags: list[str]) -> None:
    assert image_tags(IMAGE, version) == [f"{IMAGE}:{t}" for t in tags]


# --------------------------------------------------------------------- notes


def test_release_notes_are_the_section_body() -> None:
    log = parse_changelog(changelog(UNRELEASED, V100, V090))
    assert release_notes(log, "1.0.0") == "### Added\n\n- First release."


def test_release_notes_for_a_missing_version() -> None:
    with pytest.raises(ReleaseCheckError, match=r"no \[2.0.0\] section"):
        release_notes(parse_changelog(changelog(UNRELEASED)), "2.0.0")


# ----------------------------------------------------------------------- CLI


def write_repo(root: Path, version: str, text: str) -> Path:
    (root / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{version}"\n')
    (root / "CHANGELOG.md").write_text(text)
    return root


def test_cli_tag_prints_outputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = write_repo(tmp_path, "1.0.0", changelog(UNRELEASED, V100))
    assert main(["tag", "v1.0.0", "--image", IMAGE], root=root) == 0
    assert capsys.readouterr().out.splitlines() == [
        "version=1.0.0",
        "prerelease=false",
        f"image-tags={IMAGE}:1.0.0,{IMAGE}:1.0,{IMAGE}:1,{IMAGE}:latest",
    ]


def test_cli_tag_prerelease(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = "## [1.1.0rc1] - 2026-12-30\n\n- Candidate."
    root = write_repo(tmp_path, "1.1.0rc1", changelog(UNRELEASED, rc, V100))
    assert main(["tag", "v1.1.0rc1", "--image", IMAGE], root=root) == 0
    assert "prerelease=true" in capsys.readouterr().out


def test_cli_tag_mismatch_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = write_repo(tmp_path, "1.0.0", changelog(UNRELEASED, V100))
    assert main(["tag", "v1.0.1", "--image", IMAGE], root=root) == 1
    captured = capsys.readouterr()
    assert captured.out == ""  # nothing reaches $GITHUB_OUTPUT on failure
    assert "error: tag 'v1.0.1' does not match" in captured.err


def test_cli_check_reports_every_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = write_repo(tmp_path, "1.0.0", changelog(V100.replace(" - 2026-12-22", ""), links=()))
    assert main(["check"], root=root) == 1
    assert capsys.readouterr().err.count("error: ") == 3


def test_cli_notes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = write_repo(tmp_path, "1.0.0", changelog(UNRELEASED, V100))
    assert main(["notes", "1.0.0"], root=root) == 0
    assert capsys.readouterr().out == "### Added\n\n- First release.\n"


def test_this_repository_passes_check(capsys: pytest.CaptureFixture[str]) -> None:
    # Runs in CI on every PR: CHANGELOG.md and pyproject.toml stay consistent.
    assert main(["check"]) == 0, capsys.readouterr().err
