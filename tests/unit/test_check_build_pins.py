from pathlib import Path

import pytest

from scripts.check_build_pins import ROOT, check, main

SHA = "@sha256:" + "a" * 64
BUILDKIT = f"moby/buildkit:v0.35.2{SHA}"
SCANNER = f"docker/buildkit-syft-scanner:1.13.0{SHA}"

DOCKERFILE = f"""\
# Base images are pinned.
FROM ghcr.io/astral-sh/uv:0.14.3{SHA} AS uv
FROM --platform=linux/amd64 python:3.12-slim{SHA} AS builder
COPY --from=uv /uv /usr/local/bin/uv
FROM builder AS runtime
COPY --from=0 /uv /uv
COPY --from=builder \\
    /app /app
"""

BUILD_SYSTEM = """\
[build-system]
requires = ["uv_build>=0.14.0,<0.15"]
build-backend = "uv_build"
"""


def setup_buildx(driver_opts: str | None = f"image={BUILDKIT}") -> str:
    step = f"      - uses: docker/setup-buildx-action@{'c' * 40}  # v4.4.1\n        with:\n"
    if driver_opts is not None:
        step += f"          driver-opts: {driver_opts}\n"
    return step + "          cache-binary: false\n"


def build_push(sbom: str | None = f"generator={SCANNER}") -> str:
    step = (
        "      - name: Build\n"
        f"        uses: docker/build-push-action@{'d' * 40}  # v7.4.0\n"
        "        with:\n"
        "          context: .\n"
        "          provenance: mode=max\n"
    )
    return step + (f"          sbom: {sbom}\n" if sbom is not None else "")


def release(*steps: str, job: str = "") -> str:
    return (
        "name: Release\n"
        "on: push\n"
        "jobs:\n"
        "  image:\n"
        "    runs-on: ubuntu-latest\n"
        f"{job}"
        "    outputs:\n"
        "      image: ${{ steps.release.outputs.image }}\n"
        "    steps:\n" + "".join(steps)
    )


GOOD_RELEASE = release(setup_buildx(), build_push())


def make_repo(
    root: Path,
    *,
    dockerfile: str = DOCKERFILE,
    build_system: str = BUILD_SYSTEM,
    workflow: str = GOOD_RELEASE,
) -> Path:
    (root / "Dockerfile").write_text(dockerfile)
    (root / "pyproject.toml").write_text(build_system)
    workflows = root / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "release.yml").write_text(workflow)
    return root


def test_pinned_repo_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = make_repo(tmp_path)
    assert check(root) == []
    assert main([], root=root) == 0
    assert "OK" in capsys.readouterr().out


def test_this_repository_passes() -> None:
    assert check(ROOT) == []


def test_main_reports_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = make_repo(tmp_path, dockerfile=DOCKERFILE + "FROM alpine:3\n")
    assert main([], root=root) == 1
    assert "alpine:3" in capsys.readouterr().err


# ---------------------------------------------------------------- build backend


@pytest.mark.parametrize(
    "build_system",
    [
        "",  # no [build-system]: installers fall back to setuptools
        '[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n',
        BUILD_SYSTEM.replace('"uv_build"', '"hatchling.build"'),
        BUILD_SYSTEM.replace('0.15"]', '0.15", "wheel"]'),  # a second download
        BUILD_SYSTEM + 'backend-path = ["."]\n',  # a backend from the source tree
    ],
)
def test_build_backend_must_be_uv_build(tmp_path: Path, build_system: str) -> None:
    [error] = check(make_repo(tmp_path, build_system=build_system))
    assert "uv_build" in error


@pytest.mark.parametrize(
    "requirement",
    [
        "uv_build",
        "uv_build>=0.14.0",  # no upper limit
        "uv_build>=0.13.0,<0.15",  # an older series too
        "uv_build>=0.14.0,<0.16",  # a newer series too
        "uv_build>=0.13.0,<0.14",  # the previous series: the bundled copy isn't used
        "uv_build>=0.14.4,<0.15",  # newer than the image's uv 0.14.3
        "uv_build>=0.14.0,<0.15,!=0.14.3",
        "uv_build @ https://example.com/uv_build.whl",
        "not a requirement!",
    ],
)
def test_uv_build_must_be_limited_to_our_uv_series(tmp_path: Path, requirement: str) -> None:
    build_system = BUILD_SYSTEM.replace("uv_build>=0.14.0,<0.15", requirement)
    [error] = check(make_repo(tmp_path, build_system=build_system))
    assert "uv_build>=0.14.0,<0.15" in error


# ---------------------------------------------------------------- Dockerfile


@pytest.mark.parametrize(
    ("line", "image"),
    [
        ("FROM python:3.12-slim AS x", "python:3.12-slim"),
        ("FROM python", "python"),
        ("from --platform=linux/amd64 python:3.12", "python:3.12"),
        ("FROM \\\n  python:3.12", "python:3.12"),
        ("FROM python@sha256:abc", "python@sha256:abc"),
        ("FROM ${BASE}", "${BASE}"),
        ("COPY --from=busybox:1 /bin/sh /sh", "busybox:1"),
        ("COPY --chown=1:1 --from=busybox /bin/sh /sh", "busybox"),
        ("RUN --mount=type=bind,from=busybox:1,target=/b true", "busybox:1"),
        ("RUN --mount=type=bind,target=/b,from=busybox:1 \\\n  true", "busybox:1"),
    ],
)
def test_dockerfile_image_without_digest_fails(tmp_path: Path, line: str, image: str) -> None:
    [error] = check(make_repo(tmp_path, dockerfile=f"{DOCKERFILE}{line}\n"))
    assert error.startswith("Dockerfile:9: ")
    assert repr(image) in error


@pytest.mark.parametrize(
    "line",
    ["FROM scratch", "# FROM python:3.12", "COPY --from=Builder /a /b", "RUN echo --from=x"],
)
def test_dockerfile_lines_that_pull_nothing_pass(tmp_path: Path, line: str) -> None:
    assert check(make_repo(tmp_path, dockerfile=f"{DOCKERFILE}{line}\n")) == []


@pytest.mark.parametrize(
    "line",
    [
        "# syntax=docker/dockerfile:1.7",
        "#syntax = docker/dockerfile:1",
        "# SYNTAX=docker/dockerfile",
        "// syntax=docker/dockerfile:1",
    ],
)
def test_syntax_line_without_digest_fails(tmp_path: Path, line: str) -> None:
    [error] = check(make_repo(tmp_path, dockerfile=f"{line}\n{DOCKERFILE}"))
    assert error.startswith("Dockerfile:1: ")
    assert "syntax" in error


def test_syntax_line_with_digest_passes(tmp_path: Path) -> None:
    dockerfile = f"# syntax=docker/dockerfile:1.29.0{SHA}\n{DOCKERFILE}"
    assert check(make_repo(tmp_path, dockerfile=dockerfile)) == []


# ---------------------------------------------------------------- release.yml images


@pytest.mark.parametrize(
    "step",
    [
        "      - uses: docker://alpine\n",
        "      - uses: docker://alpine:3.20\n",
        "      - run: docker run --rm alpine true\n",
        "      - run: |\n          docker run --rm \\\n            alpine true\n",
        "      - run: docker pull alpine\n",
        "      - run: docker buildx create --use\n",
        "      - run: docker buildx build --attest type=sbom .\n",
        "      - run: docker buildx build --sbom=true .\n",
        "      - run: scan ghcr.io/aquasecurity/trivy:0.77.0\n",
        "      - env:\n          BUILDKIT_SYNTAX: docker/dockerfile:1\n        run: make\n",
    ],
)
def test_release_step_with_image_without_digest_fails(tmp_path: Path, step: str) -> None:
    [error] = check(make_repo(tmp_path, workflow=release(setup_buildx(), build_push(), step)))
    assert error.startswith(".github/workflows/release.yml:")
    assert "digest" in error


@pytest.mark.parametrize(
    "job",
    [
        "    container: node:22\n",
        "    container: ${{ vars.IMAGE }}\n",
        "    container:\n      image: node:22\n",
        "    services:\n      db:\n        image: postgres\n",
    ],
)
def test_release_job_image_without_digest_fails(tmp_path: Path, job: str) -> None:
    workflow = release(setup_buildx(), build_push(), job=job)
    [error] = check(make_repo(tmp_path, workflow=workflow))
    assert "digest" in error


def test_release_images_with_digest_pass(tmp_path: Path) -> None:
    workflow = release(
        setup_buildx(),
        build_push(),
        f"      - uses: docker://alpine:3.20{SHA}\n",
        f"      - run: docker run --rm alpine:3.20{SHA} true  # not alpine/x:latest\n",
        '      - run: cosign verify "$IMAGE@$DIGEST" --issuer https://token.example.com\n',
        job=f"    container:\n      image: node:22{SHA}\n",
    )
    assert check(make_repo(tmp_path, workflow=workflow)) == []


# ---------------------------------------------------------------- setup-buildx and SBOM steps


@pytest.mark.parametrize(
    "driver_opts",
    [
        None,
        "network=host",
        "image=moby/buildkit",
        f"image=moby/buildkit{SHA}",  # no version
        f"image=moby/buildkit:buildx-stable-1{SHA}",  # not a version
        f"image=example/buildkit:v0.35.2{SHA}",
        "|",
    ],
)
def test_setup_buildx_without_pin_fails(tmp_path: Path, driver_opts: str | None) -> None:
    workflow = release(setup_buildx(driver_opts), build_push())
    [error] = check(make_repo(tmp_path, workflow=workflow))
    assert "release.yml:9: setup-buildx" in error


@pytest.mark.parametrize(
    "sbom",
    [
        None,
        "true",
        "generator=docker/buildkit-syft-scanner",
        f"generator=docker/buildkit-syft-scanner{SHA}",
        f"generator=docker/buildkit-syft-scanner:stable-1{SHA}",
        f"generator=example/scanner:1.13.0{SHA}",
    ],
)
def test_sbom_step_without_pin_fails(tmp_path: Path, sbom: str | None) -> None:
    [error] = check(make_repo(tmp_path, workflow=release(setup_buildx(), build_push(sbom))))
    assert "release.yml:14: build-push" in error


def test_buildkit_and_scanner_tags_without_digest_fail(tmp_path: Path) -> None:
    workflow = release(
        setup_buildx("image=moby/buildkit:v0.35.2"),
        build_push("generator=docker/buildkit-syft-scanner:1.13.0"),
    )
    errors = check(make_repo(tmp_path, workflow=workflow))
    assert any("setup-buildx" in e for e in errors)
    assert any("build-push" in e for e in errors)


def test_every_step_and_workflow_is_checked(tmp_path: Path) -> None:
    root = make_repo(tmp_path, workflow=GOOD_RELEASE + setup_buildx(None) + build_push("true"))
    (root / ".github" / "workflows" / "other.yaml").write_text(release(setup_buildx(None)))
    errors = check(root)
    assert [e.split(": ")[0] for e in errors] == [
        ".github/workflows/other.yaml:9",
        ".github/workflows/release.yml:19",
        ".github/workflows/release.yml:23",
    ]


@pytest.mark.parametrize(
    "step",
    [
        f"      - uses: 'docker/setup-buildx-action@{'c' * 40}'\n",
        f"      - uses: Docker/Setup-Buildx-Action@{'c' * 40}\n",
        f"      - {{uses: docker/setup-buildx-action@{'c' * 40}}}\n",
        f'      - "uses": docker/setup-buildx-action@{"c" * 40}\n',
    ],
)
def test_other_spellings_of_a_step_are_not_missed(tmp_path: Path, step: str) -> None:
    errors = check(make_repo(tmp_path, workflow=release(setup_buildx(), build_push(), step)))
    assert len(errors) == 1
    assert "setup-buildx" in errors[0]


def test_steps_must_use_the_same_pins(tmp_path: Path) -> None:
    # Otherwise the dry run would test another builder than the release uses.
    other = "@sha256:" + "b" * 64
    workflow = GOOD_RELEASE + setup_buildx(f"image=moby/buildkit:v0.35.1{other}")
    [error] = check(make_repo(tmp_path, workflow=workflow))
    assert "different BuildKit images" in error


def test_release_without_the_steps_fails(tmp_path: Path) -> None:
    # A renamed file or action must not turn the check off.
    errors = check(make_repo(tmp_path, workflow=release("      - run: make\n")))
    assert len(errors) == 2
    root = tmp_path / "no-release"
    root.mkdir()
    make_repo(root)
    (root / ".github" / "workflows" / "release.yml").unlink()
    assert any("release.yml" in e for e in check(root))
