"""Build pin check: a release build downloads no third-party code by name or tag alone.

CI runs it on every push and PR:

    uv run python scripts/check_build_pins.py

It checks that:

- ``pyproject.toml`` builds with ``uv_build``, limited to the series of the Dockerfile's uv
  image. uv then uses the copy inside its own binary and downloads no build backend.
- every image in the Dockerfile has a digest, and so has a ``# syntax`` line if there is one.
- every image in ``release.yml`` has a digest.
- every ``docker/setup-buildx-action`` step pins BuildKit, and every
  ``docker/build-push-action`` step pins the SBOM generator, by version and digest and to the
  same image in all steps.

Workflows are read line by line, without a YAML parser. A pin written in a form that this
script can't read is an error, never skipped. The digests themselves can't be checked offline;
a wrong one fails the pull.
"""

import argparse
import re
import sys
import tomllib
from collections.abc import Iterator, Sequence
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import Version

from scripts.check_uv_pin import action_steps, dockerfile_uv_version

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ".github/workflows/release.yml"

_DIGEST = r"@sha256:[0-9a-f]{64}(?![0-9a-f])"
_HAS_DIGEST_RE = re.compile(rf"^[^\s@]+{_DIGEST}$")

# action → (input, exact value, what it pins, example)
_PINNED_INPUTS = {
    "docker/setup-buildx-action": (
        "driver-opts",
        re.compile(rf"^image=moby/buildkit:v\d+\.\d+\.\d+{_DIGEST}$"),
        "BuildKit images",
        "image=moby/buildkit:vX.Y.Z@sha256:<digest>",
    ),
    "docker/build-push-action": (
        "sbom",
        re.compile(rf"^generator=docker/buildkit-syft-scanner:\d+\.\d+\.\d+{_DIGEST}$"),
        "SBOM generators",
        "generator=docker/buildkit-syft-scanner:X.Y.Z@sha256:<digest>",
    ),
}

_SYNTAX_RE = re.compile(r"^\s*(?:#|//)\s*syntax\s*=\s*(?P<image>\S*)", re.IGNORECASE)

# `name/name:tag`, with an optional registry in front. URLs and paths don't match.
_TAGGED_IMAGE_RE = re.compile(
    rf"(?<![\w./@$}}-])[\w.-]+(?:/[\w.-]+)+:\w[\w.-]*(?P<digest>{_DIGEST})?"
)
_IMAGE_KEY_RE = re.compile(r"^\s*(?:-\s+)?(?:image|container):\s*(?P<image>\S.*)")
_DOCKER_ACTION_RE = re.compile(r"\bdocker://(?P<image>[^\s\"']+)")
# These pull an image that may be named without a "/" or a tag, or a default one.
_DOCKER_PULL_RE = re.compile(
    r"\bdocker\s+(?:(?:container\s+|image\s+)?(?:run|pull|create)|buildx\s+create)\b"
    r"|--sbom\b|\btype=sbom\b"
)


def build_backend_errors(pyproject: str, uv_version: str) -> list[str]:
    """The build backend must be the copy of uv_build that is inside our uv."""
    build_system = tomllib.loads(pyproject).get("build-system", {})
    uv = Version(uv_version)
    expected = f"uv_build>={uv.major}.{uv.minor}.0,<{uv.major}.{uv.minor + 1}"
    requires = build_system.get("requires", [])
    if (
        build_system.get("build-backend") == "uv_build"
        and "backend-path" not in build_system
        and len(requires) == 1
        and _in_uv_series(requires[0], uv)
    ):
        return []
    return [
        f'pyproject.toml: [build-system] must be build-backend = "uv_build" with requires = '
        f'["{expected}"], the series of the Dockerfile\'s uv {uv_version}; otherwise each '
        "build downloads an unpinned build backend"
    ]


def _in_uv_series(requirement: str, uv: Version) -> bool:
    """Whether it is ``uv_build>=X.Y.a,<X.Y+1`` for uv X.Y.z, with a <= z."""
    try:
        parsed = Requirement(requirement)
    except InvalidRequirement:
        return False
    if parsed.name.lower().replace("-", "_") != "uv_build" or parsed.url or parsed.marker:
        return False
    limits = {spec.operator: Version(spec.version) for spec in parsed.specifier}
    return (
        len(parsed.specifier) == 2
        and limits.keys() == {">=", "<"}
        and Version(f"{uv.major}.{uv.minor}") <= limits[">="] <= uv
        and limits["<"] == Version(f"{uv.major}.{uv.minor + 1}")
    )


def _instructions(dockerfile: str) -> Iterator[tuple[int, str]]:
    """Each Dockerfile instruction on one line, with the number of its first line."""
    start, parts = 0, list[str]()
    for number, line in enumerate(dockerfile.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue  # also allowed between continuation lines
        start = start if parts else number
        parts.append(stripped.removesuffix("\\").strip())
        if not stripped.endswith("\\"):
            yield start, " ".join(parts)
            parts = []
    if parts:
        yield start, " ".join(parts)


def dockerfile_errors(text: str) -> list[str]:
    """Every image the Dockerfile pulls must have a digest."""
    errors: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        syntax = _SYNTAX_RE.match(line)
        if syntax and not _HAS_DIGEST_RE.match(syntax["image"]):
            errors.append(
                f"Dockerfile:{number}: the syntax image {syntax['image']!r} has no digest; "
                "remove the line or pin it as docker/dockerfile:X.Y.Z@sha256:<digest>"
            )

    stages = {"scratch"}
    for number, instruction in _instructions(text):
        keyword, _, rest = instruction.partition(" ")
        words = rest.split()
        flags = [word for word in words if word.startswith("--")]
        images: list[str] = []
        match keyword.upper():
            case "FROM":
                names = [word for word in words if not word.startswith("--")]
                images = names[:1]
            case "COPY" | "ADD":
                images = [f.removeprefix("--from=") for f in flags if f.startswith("--from=")]
            case "RUN":
                mounts = [f.removeprefix("--mount=") for f in flags if f.startswith("--mount=")]
                options = [option for mount in mounts for option in mount.split(",")]
                images = [o.removeprefix("from=") for o in options if o.startswith("from=")]
        errors += [
            f"Dockerfile:{number}: image {image!r} has no digest (@sha256:...)"
            for image in images
            if not (_HAS_DIGEST_RE.match(image) or image.lower() in stages or image.isdigit())
        ]
        if keyword.upper() == "FROM" and len(names) == 3 and names[1].upper() == "AS":
            stages.add(names[2].lower())
    return errors


def _code_lines(workflow: str) -> Iterator[tuple[int, str]]:
    """Lines without comments; shell lines ending in a backslash are joined."""
    start, joined = 0, ""
    for number, line in enumerate(workflow.splitlines(), start=1):
        code = re.sub(r"(^|\s)#.*$", "", line).rstrip()
        start = start if joined else number
        joined += code.removesuffix("\\")
        if not code.endswith("\\"):
            yield start, joined
            joined = ""
    if joined:
        yield start, joined


def workflow_image_errors(text: str, path: str) -> list[str]:
    """Every image a workflow names must have a digest."""
    errors: list[str] = []
    for number, line in _code_lines(text):
        images = [m[0] for m in _TAGGED_IMAGE_RE.finditer(line) if not m["digest"]]
        for pattern in (_IMAGE_KEY_RE, _DOCKER_ACTION_RE):
            if match := pattern.search(line):
                image = match["image"].strip("\"'")
                # `image: ${{ steps.x.outputs.image }}` is a job output, not an image to pull.
                is_output = re.match(r"\$\{\{\s*(?:steps|needs)\.", image)
                if not is_output and not _HAS_DIGEST_RE.match(image):
                    images.append(image)
        if images:
            named = ", ".join(repr(image) for image in dict.fromkeys(images))
            errors.append(f"{path}:{number}: image without a digest (@sha256:...): {named}")
        elif _DOCKER_PULL_RE.search(line) and not re.search(_DIGEST, line):
            errors.append(
                f"{path}:{number}: this command pulls an image; name it with its digest "
                "(@sha256:...) on the same line"
            )
    return errors


def step_errors(workflows: dict[str, str]) -> list[str]:
    """Every setup-buildx and build-push step must pin the image it runs, to the same one."""
    errors: list[str] = []
    for action, (key, pinned_re, what, example) in _PINNED_INPUTS.items():
        short = action.removeprefix("docker/").removesuffix("-action")
        values: set[str] = set()
        for path, text in workflows.items():
            steps = action_steps(text, path, action)
            read = {step.location for step in steps}
            for step in steps:
                value = step.inputs.get(key, "")
                if pinned_re.match(value):
                    values.add(value)
                else:
                    errors.append(f"{step.location}: {short} needs {key}: {example}")
            for number, line in _code_lines(text):
                if f"{action}@" in line.lower() and f"{path}:{number}" not in read:
                    errors.append(
                        f"{path}:{number}: can't read this {short} step; write it as "
                        f"`uses: {action}@<sha>` on its own line, with {key}: {example}"
                    )
        if len(values) > 1:
            errors.append(f"steps use different {what}: " + ", ".join(sorted(values)))
        if f"{action}@" not in workflows.get(RELEASE, "").lower():
            errors.append(f"{RELEASE}: no {action} step found; update this check if it moved")
    return errors


def check(root: Path) -> list[str]:
    """All build pin errors in the repository at ``root``; empty if everything is pinned."""
    dockerfile = (root / "Dockerfile").read_text()
    errors: list[str] = []
    try:
        uv_version = dockerfile_uv_version(dockerfile)
    except ValueError as exc:
        errors.append(str(exc))
    else:
        errors += build_backend_errors((root / "pyproject.toml").read_text(), uv_version)
    errors += dockerfile_errors(dockerfile)

    folder = root / ".github" / "workflows"
    workflows = {
        file.relative_to(root).as_posix(): file.read_text()
        for file in sorted([*folder.glob("*.yml"), *folder.glob("*.yaml")])
    }
    errors += workflow_image_errors(workflows.get(RELEASE, ""), RELEASE)
    errors += step_errors(workflows)
    return errors


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description="Check that release builds are pinned.")
    parser.parse_args(argv)
    errors = check(root)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if not errors:
        print("build pins OK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
