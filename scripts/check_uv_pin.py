"""uv pin check: the Docker image and every CI job use the same uv version.

CI runs it on every push and PR:

    uv run python scripts/check_uv_pin.py

The version comes from the Dockerfile's ``ghcr.io/astral-sh/uv:X.Y.Z@sha256:...`` image.
Every ``astral-sh/setup-uv`` step in ``.github/workflows/`` must set ``version`` to that
version, ``require-checksums: true`` and a ``checksum`` (the release's x86_64 Linux archive;
the same in every step, as all jobs run on ubuntu-latest). The checksum can't be verified
offline: a wrong one fails setup-uv itself, so a bump can't slip through with a stale value.

``pyproject.toml`` must not set ``[tool.uv] required-version``: Dependabot relocks with its
own bundled uv and fails on any mismatch, which would stop its uv updates (security updates
included).
"""

import argparse
import re
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_DOCKER_UV_RE = re.compile(
    r"^FROM\s+ghcr\.io/astral-sh/uv:(?P<version>\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}\b",
    re.MULTILINE,
)
_DOCKER_UV_ANY_RE = re.compile(r"^FROM\s+\S*astral-sh/uv\b", re.MULTILINE)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ActionStep:
    location: str  # "path:line" of the `uses:` line
    inputs: dict[str, str]


def dockerfile_uv_version(text: str) -> str:
    """The uv version of the Dockerfile's uv image; it must be pinned by version and digest."""
    matches = [m["version"] for m in _DOCKER_UV_RE.finditer(text)]
    if len(matches) != 1 or len(_DOCKER_UV_ANY_RE.findall(text)) != 1:
        raise ValueError(
            "Dockerfile must have exactly one uv image, pinned as "
            "ghcr.io/astral-sh/uv:X.Y.Z@sha256:<digest>"
        )
    return matches[0]


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _scalar(raw: str) -> str:
    """A plain YAML scalar value: trailing comment and surrounding quotes removed."""
    value = raw.strip()
    if value[:1] in {'"', "'"}:
        end = value.find(value[0], 1)
        return value[1:end] if end > 0 else value
    return value.split(" #", 1)[0].strip()


def setup_uv_steps(text: str, path: str) -> list[ActionStep]:
    """Every setup-uv step in a workflow, with its ``with:`` inputs."""
    return action_steps(text, path, "astral-sh/setup-uv")


def action_steps(text: str, path: str, action: str) -> list[ActionStep]:
    """Every ``uses: <action>@...`` step in a workflow, with its ``with:`` inputs."""
    uses_re = re.compile(rf"^\s*(?:-\s+)?uses:\s*{re.escape(action)}@")
    lines = text.splitlines()
    steps: list[ActionStep] = []
    for i, line in enumerate(lines):
        if not uses_re.match(line):
            continue
        # Column of the step's keys (`uses`, `with`, ...), after any "- ".
        key_col = line.index("uses:")
        inputs: dict[str, str] = {}
        j = i + 1
        while j < len(lines):
            current = lines[j]
            stripped = current.strip()
            if not stripped or stripped.startswith("#"):
                j += 1
                continue
            if _indent(current) < key_col or (
                _indent(current) == key_col - 2 and stripped.startswith("- ")
            ):
                break  # next step or end of the steps list
            if _indent(current) == key_col and stripped == "with:":
                j += 1
                while j < len(lines):
                    entry = lines[j]
                    entry_stripped = entry.strip()
                    if entry_stripped and not entry_stripped.startswith("#"):
                        if _indent(entry) <= key_col:
                            break
                        key, sep, value = entry_stripped.partition(":")
                        if sep:
                            inputs[key.strip()] = _scalar(value)
                    j += 1
                continue
            j += 1
        steps.append(ActionStep(location=f"{path}:{i + 1}", inputs=inputs))
    return steps


def check(root: Path) -> list[str]:
    """All uv pin errors in the repository at ``root``; empty if the pin is consistent."""
    errors: list[str] = []
    try:
        version = dockerfile_uv_version((root / "Dockerfile").read_text())
    except ValueError as exc:
        return [str(exc)]

    pyproject = tomllib.loads((root / "pyproject.toml").read_text())
    if "required-version" in pyproject.get("tool", {}).get("uv", {}):
        errors.append(
            "pyproject.toml: remove [tool.uv] required-version; Dependabot's own uv fails on "
            "it. uv is pinned in the Dockerfile and the setup-uv steps instead."
        )

    steps: list[ActionStep] = []
    workflows = root / ".github" / "workflows"
    for wf in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        steps += setup_uv_steps(wf.read_text(), wf.relative_to(root).as_posix())
    if not steps:
        errors.append("no astral-sh/setup-uv steps found in .github/workflows/")

    checksums: set[str] = set()
    for step in steps:
        got = step.inputs.get("version")
        if got != version:
            errors.append(
                f"{step.location}: setup-uv version is {got!r}, the Dockerfile uv image is "
                f"{version!r}; bump them together"
            )
        if step.inputs.get("require-checksums") != "true":
            errors.append(f"{step.location}: setup-uv needs require-checksums: true")
        checksum = step.inputs.get("checksum", "")
        if not _SHA256_RE.match(checksum):
            errors.append(f"{step.location}: setup-uv needs checksum: <sha256 of the archive>")
        else:
            checksums.add(checksum)
    if len(checksums) > 1:
        errors.append(
            "setup-uv steps use different checksums for the same uv version: "
            + ", ".join(sorted(checksums))
        )
    return errors


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description="Check that uv is pinned consistently.")
    parser.parse_args(argv)
    errors = check(root)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if not errors:
        print("uv pin OK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
