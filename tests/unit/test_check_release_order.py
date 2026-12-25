"""The workflow check: no tag without a signed and verified digest, no release without tags.

Each test changes the real release.yml in one place. ``edit`` fails if the text isn't there, so
a test can't pass because the workflow has changed.
"""

from pathlib import Path

import pytest

from scripts.check_release_order import RELEASE, ROOT, check, main

WORKFLOW = (ROOT / RELEASE).read_text()
OUTPUTS = (
    "outputs: type=image,name=${{ needs.verify.outputs.image }},"
    "push-by-digest=true,name-canonical=true,push=true"
)
TAG_PERMISSIONS = "      contents: read\n      packages: write  # add tags in GHCR\n"
TAG_NEEDS = "    needs: [verify, image]\n"
RELEASE_NEEDS = "    needs: [verify, image, tags]\n"
SIGN = "      - name: Sign the image by digest\n"
VERIFY = "      - name: Verify the signature, provenance and SBOM\n"
PUBLISH = "      - name: Add the tags to the signed digest and check them\n"
SIGN_RUN = '        run: cosign sign --yes "$IMAGE@$DIGEST"\n'


def edit(old: str, new: str, text: str = WORKFLOW) -> str:
    assert text.count(old) == 1, f"{old!r} is in the workflow {text.count(old)} times"
    return text.replace(old, new)


def errors(text: str) -> str:
    return "\n".join(check(text))


def test_this_repository_passes(capsys: pytest.CaptureFixture[str]) -> None:
    assert check(WORKFLOW) == []
    assert main([]) == 0
    assert "OK" in capsys.readouterr().out


def test_main_reports_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / RELEASE).parent.mkdir(parents=True)
    (tmp_path / RELEASE).write_text(edit(TAG_NEEDS, "    needs: verify\n"))
    assert main([], root=tmp_path) == 1
    assert "error: " in capsys.readouterr().err


# ------------------------------------------------------------------ build by digest


@pytest.mark.parametrize(
    "tags",
    [
        "tags: ghcr.io/o/r:latest",
        "tags: ${{ needs.verify.outputs.image-tags }}",
        "tags: |\n            ghcr.io/o/r:1\n            ghcr.io/o/r:latest",
        '"tags": ghcr.io/o/r:latest',
    ],
)
def test_build_step_with_tags_fails(tags: str) -> None:
    assert check(edit(f"          {OUTPUTS}\n", f"          {OUTPUTS}\n          {tags}\n"))


@pytest.mark.parametrize(
    "outputs",
    [
        "push: true",
        OUTPUTS.replace("push-by-digest=true,", ""),
        OUTPUTS.replace("push-by-digest=true", "push-by-digest=false"),
        OUTPUTS.replace("outputs.image }}", "outputs.image }}:latest"),
        OUTPUTS + "\n          push: true",
    ],
)
def test_build_that_doesnt_push_by_digest_only_fails(outputs: str) -> None:
    assert "digest" in errors(edit(OUTPUTS, outputs))


def test_dry_run_that_pushes_fails() -> None:
    assert "dry-run" in errors(edit("push: false", "push: true"))


def test_dry_run_with_tags_fails() -> None:
    text = edit("push: false\n", "push: false\n          tags: ghcr.io/o/r:latest\n")
    assert "tags" in errors(text)


# ------------------------------------------------------------------- sign and verify


def step(name_line: str) -> str:
    """The whole step that starts with this line."""
    start = WORKFLOW.index(name_line)
    lines = WORKFLOW[start:].splitlines(keepends=True)
    end = next(
        (i for i, line in enumerate(lines[1:], 1) if line.startswith("      - ") or line == "\n"),
        len(lines),
    )
    return "".join(lines[:end])


@pytest.mark.parametrize("name_line", [SIGN, VERIFY])
def test_missing_step_fails(name_line: str) -> None:
    assert check(edit(step(name_line), ""))


def test_verify_before_sign_fails() -> None:
    sign, verify = step(SIGN), step(VERIFY)
    assert "order" in errors(edit(sign + verify, verify + sign))


@pytest.mark.parametrize("name_line", [SIGN, VERIFY, PUBLISH])
@pytest.mark.parametrize("line", ["if: always()", "if: false", "continue-on-error: true"])
def test_step_that_can_be_skipped_or_fail_silently_fails(name_line: str, line: str) -> None:
    assert line.split(":")[0] in errors(edit(name_line, f"{name_line}        {line}\n"))


@pytest.mark.parametrize(
    "run",
    [
        '        run: cosign sign --yes "$IMAGE@$DIGEST" || true\n',
        '        run: cosign sign --yes "$IMAGE:latest"\n',
        '        run: echo cosign sign --yes "$IMAGE@$DIGEST"\n',
    ],
)
def test_sign_command_must_be_exact(run: str) -> None:
    assert "sign" in errors(edit(SIGN_RUN, run))


def test_verify_without_set_e_fails() -> None:
    verify = step(VERIFY)
    changed = edit("          set -euo pipefail\n", "", verify)
    assert "set -euo pipefail" in errors(edit(verify, changed))


def test_signing_another_digest_fails() -> None:
    sign = step(SIGN)
    changed = edit("steps.build.outputs.digest", "steps.other.outputs.digest", sign)
    assert "digest" in errors(edit(sign, changed))


def test_digest_output_must_come_from_the_verify_step() -> None:
    text = edit(
        "      digest: ${{ steps.verified.outputs.digest }}\n",
        "      digest: ${{ steps.build.outputs.digest }}\n",
    )
    assert "digest" in errors(text)


# ------------------------------------------------------------------------- tag job


@pytest.mark.parametrize("needs", ["", "    needs: verify\n", "    needs: [verify, dry-run]\n"])
def test_tagging_without_the_signing_job_fails(needs: str) -> None:
    assert "tags: needs" in errors(edit(TAG_NEEDS, needs))


@pytest.mark.parametrize(
    "line",
    ["if: always()", "if: ${{ !cancelled() }}", "if: failure()", "continue-on-error: true"],
)
@pytest.mark.parametrize("needs", [TAG_NEEDS, RELEASE_NEEDS])
def test_job_that_runs_after_a_failure_fails(needs: str, line: str) -> None:
    assert line.split(":")[0] in errors(edit(needs, f"{needs}    {line}\n"))


def test_signing_job_that_hides_a_failure_fails() -> None:
    needs = "    needs: verify\n"
    assert "continue-on-error" in errors(edit(needs, f"{needs}    continue-on-error: true\n"))


@pytest.mark.parametrize(
    "extra", ["      id-token: write\n", "      contents: write\n", "      actions: read\n"]
)
def test_tag_job_with_more_permissions_fails(extra: str) -> None:
    changed = (
        TAG_PERMISSIONS.replace("      contents: read\n", extra)
        if "contents" in extra
        else TAG_PERMISSIONS + extra
    )
    assert "permissions" in errors(edit(TAG_PERMISSIONS, changed))


def test_workflow_wide_permissions_fail() -> None:
    assert "permissions" in errors(edit("permissions: {}", "permissions: write-all"))


def test_tagging_another_digest_fails() -> None:
    publish = step(PUBLISH)
    changed = edit("needs.image.outputs.digest", "needs.verify.outputs.digest", publish)
    assert "digest" in errors(edit(publish, changed))


@pytest.mark.parametrize(
    "command",
    [
        "docker push ghcr.io/o/r:latest",
        "docker tag a b",
        'docker buildx imagetools create -t "$IMAGE:latest" "$IMAGE@$DIGEST"',
        "docker buildx build --push -t ghcr.io/o/r:latest .",
        "docker build -t x .",
        "crane tag x latest",
        "uv run python scripts/publish_tags.py --image x",
    ],
)
def test_tagging_anywhere_else_fails(command: str) -> None:
    # Before the signature, in the job that can write packages.
    assert "tag" in errors(edit(SIGN, f"      - run: {command}\n{SIGN}"))


def test_new_job_that_can_write_packages_fails() -> None:
    job = (
        "  extra:\n    runs-on: ubuntu-latest\n    permissions:\n      packages: write\n"
        "    steps:\n      - run: echo hi\n\n"
    )
    assert "extra" in errors(edit("  tags:\n", f"{job}  tags:\n"))


# --------------------------------------------------------------------- release job


def test_release_before_the_tags_fails() -> None:
    assert "release: needs" in errors(edit(RELEASE_NEEDS, "    needs: [verify, image]\n"))


def test_release_created_in_another_job_fails() -> None:
    command = "      - run: gh release create v1 --verify-tag\n"
    assert "gh release" in errors(edit(PUBLISH, command + PUBLISH))


# ------------------------------------------------------------ YAML it can't read


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("  tags:\n", "  tags: &anchor\n"),
        (TAG_NEEDS, TAG_NEEDS + "    <<: *other\n"),
        (TAG_NEEDS, TAG_NEEDS + TAG_NEEDS),  # duplicate key
        (TAG_NEEDS, TAG_NEEDS + '    "if": always()\n'),
        (TAG_PERMISSIONS, TAG_PERMISSIONS + "\tid-token: write\n"),
    ],
)
def test_yaml_that_the_check_cant_read_is_an_error(old: str, new: str) -> None:
    assert check(edit(old, new))


@pytest.mark.parametrize("job", ["image", "tags", "release"])
def test_missing_job_fails(job: str) -> None:
    assert check(edit(f"  {job}:\n", f"  {job}2:\n"))
