from pathlib import Path

import pytest

from scripts.check_uv_pin import ROOT, check, dockerfile_uv_version, main, setup_uv_steps

DIGEST = "a" * 64
SUM = "5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9"
OTHER_SUM = "b" * 64

DOCKERFILE = f"""\
# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:{DIGEST} AS uv
FROM python:3.12-slim@sha256:{DIGEST} AS build
COPY --from=uv /uv /usr/local/bin/uv
"""

PYPROJECT = '[project]\nname = "x"\nversion = "0.1.0"\n'


def workflow(*steps: str) -> str:
    body = "\n".join(steps)
    return f"name: W\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n{body}\n"


def setup_uv(
    version: str | None = '"0.14.0"',
    checksum: str | None = f'"{SUM}"',
    require: str | None = "true",
    extra: str = "          enable-cache: false  # comment\n",
) -> str:
    lines = [
        "      - uses: astral-sh/setup-uv@" + "c" * 40 + "  # v10.4.2",
        "        with:",
        "          # uv pin comment",
    ]
    if version is not None:
        lines.append(f"          version: {version}")
    if checksum is not None:
        lines.append(f"          checksum: {checksum}")
    if require is not None:
        lines.append(f"          require-checksums: {require}")
    return "\n".join(lines) + "\n" + extra.rstrip("\n")


RUN = "      - run: uv sync --locked"
LOC = ".github/workflows/w0.yml:7"


def make_repo(
    root: Path,
    *workflows: str,
    dockerfile: str = DOCKERFILE,
    pyproject: str = PYPROJECT,
) -> Path:
    (root / "Dockerfile").write_text(dockerfile)
    (root / "pyproject.toml").write_text(pyproject)
    wf_dir = root / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    for i, text in enumerate(workflows):
        (wf_dir / f"w{i}.yml").write_text(text)
    return root


# ---------------------------------------------------------------- Dockerfile


def test_dockerfile_uv_version() -> None:
    assert dockerfile_uv_version(DOCKERFILE) == "0.14.0"


@pytest.mark.parametrize(
    "line",
    [
        "FROM ghcr.io/astral-sh/uv:0.14.0 AS uv",  # no digest
        f"FROM ghcr.io/astral-sh/uv:latest@sha256:{DIGEST} AS uv",  # not a version
        f"FROM ghcr.io/astral-sh/uv@sha256:{DIGEST} AS uv",  # digest only
    ],
)
def test_dockerfile_uv_image_must_be_pinned_by_version_and_digest(line: str) -> None:
    with pytest.raises(ValueError, match="exactly one uv image"):
        dockerfile_uv_version(f"{line}\nFROM python:3.12-slim\n")


def test_dockerfile_with_two_uv_images_is_rejected() -> None:
    second = f"FROM ghcr.io/astral-sh/uv:0.13.0@sha256:{DIGEST} AS uv2\n"
    with pytest.raises(ValueError, match="exactly one uv image"):
        dockerfile_uv_version(DOCKERFILE + second)


# ---------------------------------------------------------------- workflows


def test_setup_uv_steps_reads_inputs_and_stops_at_next_step() -> None:
    text = workflow(setup_uv(), RUN, "        with:\n          version: '9.9.9'")
    [step] = setup_uv_steps(text, "w.yml")
    assert step.location == "w.yml:7"
    assert step.inputs == {
        "version": "0.14.0",
        "checksum": SUM,
        "require-checksums": "true",
        "enable-cache": "false",
    }


def test_setup_uv_steps_finds_every_step() -> None:
    text = workflow(setup_uv(), RUN, setup_uv(version="'0.13.0'"))
    assert [s.inputs["version"] for s in setup_uv_steps(text, "w.yml")] == ["0.14.0", "0.13.0"]


def test_setup_uv_step_without_with_block_has_no_inputs() -> None:
    text = workflow("      - uses: astral-sh/setup-uv@" + "c" * 40, RUN)
    [step] = setup_uv_steps(text, "w.yml")
    assert step.inputs == {}


# ---------------------------------------------------------------- check


def test_consistent_repo_passes(tmp_path: Path) -> None:
    root = make_repo(tmp_path, workflow(setup_uv(), RUN), workflow(setup_uv()))
    assert check(root) == []
    assert main([], root=root) == 0


def test_this_repository_passes() -> None:
    assert check(ROOT) == []


def test_version_mismatch_with_dockerfile_fails(tmp_path: Path) -> None:
    # A Dependabot bump of the uv image alone must fail until the workflows follow.
    root = make_repo(tmp_path, workflow(setup_uv(version='"0.13.12"')))
    [error] = check(root)
    assert "w0.yml:7" in error
    assert "'0.13.12'" in error
    assert "'0.14.0'" in error


def test_missing_version_fails(tmp_path: Path) -> None:
    root = make_repo(tmp_path, workflow(setup_uv(version=None)))
    [error] = check(root)
    assert "version is None" in error


@pytest.mark.parametrize("require", [None, "false"])
def test_require_checksums_must_be_true(tmp_path: Path, require: str | None) -> None:
    root = make_repo(tmp_path, workflow(setup_uv(require=require)))
    assert check(root) == [f"{LOC}: setup-uv needs require-checksums: true"]


@pytest.mark.parametrize("checksum", [None, '"abc"', '""'])
def test_checksum_must_be_a_sha256(tmp_path: Path, checksum: str | None) -> None:
    root = make_repo(tmp_path, workflow(setup_uv(checksum=checksum)))
    assert check(root) == [f"{LOC}: setup-uv needs checksum: <sha256 of the archive>"]


def test_checksums_must_match_across_steps(tmp_path: Path) -> None:
    root = make_repo(tmp_path, workflow(setup_uv()), workflow(setup_uv(checksum=f'"{OTHER_SUM}"')))
    [error] = check(root)
    assert "different checksums" in error


def test_required_version_in_pyproject_fails(tmp_path: Path) -> None:
    pyproject = PYPROJECT + '\n[tool.uv]\nrequired-version = "==0.14.0"\n'
    root = make_repo(tmp_path, workflow(setup_uv()), pyproject=pyproject)
    [error] = check(root)
    assert "required-version" in error
    assert "Dependabot" in error


def test_no_setup_uv_steps_fails(tmp_path: Path) -> None:
    root = make_repo(tmp_path, workflow(RUN))
    assert check(root) == ["no astral-sh/setup-uv steps found in .github/workflows/"]


def test_bad_dockerfile_fails_and_main_reports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(tmp_path, workflow(setup_uv()), dockerfile="FROM python:3.12-slim\n")
    assert main([], root=root) == 1
    assert "exactly one uv image" in capsys.readouterr().err
