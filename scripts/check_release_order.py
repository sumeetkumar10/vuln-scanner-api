"""Release order check: no tag before the signature is verified, no release before the tags.

CI runs it on every push and PR:

    uv run python scripts/check_release_order.py

It checks that in ``release.yml``:

- no build step has ``tags``; the ``image`` job pushes by digest only and the dry run doesn't push.
- ``image`` builds, signs and verifies the same digest, in that order, and its ``digest`` output
  comes from the verify step, so there is none if signing or verification failed.
- ``tags`` needs ``image``, and ``release`` needs ``tags``. None of these jobs or their steps has
  an ``if`` or ``continue-on-error``, which could run them after a failure or hide one.
- ``scripts/publish_tags.py`` runs only in ``tags``, and no other command adds an image tag.
- each job has exactly the permissions listed here; only ``image`` can sign (``id-token``).

The workflow is read by a small parser for the part of YAML that it uses. Anything else (anchors,
quoted keys, inline maps, tabs) is an error, never skipped.
"""

import argparse
import re
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ".github/workflows/release.yml"

type Yaml = str | list[Yaml] | dict[str, Yaml]
type Lines = list[tuple[int, str]]

_PERMISSIONS = {
    "dry-run": {"contents": "read"},
    "verify": {"contents": "read"},
    "image": {"contents": "read", "packages": "write", "id-token": "write"},
    "tags": {"contents": "read", "packages": "write"},
    "release": {"contents": "write"},
}
_NEEDS = {
    "image": {"verify"},
    "tags": {"verify", "image"},
    "release": {"verify", "image", "tags"},
}

_BUILD_ACTION = "docker/build-push-action@"
_IMAGE = "${{ needs.verify.outputs.image }}"
_PUSH_BY_DIGEST = f"type=image,name={_IMAGE},push-by-digest=true,name-canonical=true,push=true"
_BUILT_DIGEST = {"DIGEST": "${{ steps.build.outputs.digest }}"}
_SIGN = 'cosign sign --yes "$IMAGE@$DIGEST"'
_VERIFY = 'cosign verify "$IMAGE@$DIGEST" '
_VERIFIED = 'echo "digest=$DIGEST" >> "$GITHUB_OUTPUT"'
_PUBLISH = (
    "uv run --no-sync python scripts/publish_tags.py "
    '--image "$IMAGE" --version "$VERSION" --digest "$DIGEST"'
)
_PUBLISH_ENV = {
    "IMAGE": _IMAGE,
    "VERSION": "${{ needs.verify.outputs.version }}",
    "DIGEST": "${{ needs.image.outputs.digest }}",
}
_TAGGING_RE = re.compile(
    r"publish_tags|\bimagetools\s+create\b|\bcosign\s+copy\b|\b(?:crane|skopeo|oras|regctl)\b"
    r"|\bdocker\s+(?:image\s+|buildx\s+)?(?:build|bake|push|tag)\b"
)

_KEY_RE = re.compile(r"(?P<key>[\w-]+):(?:\s+(?P<value>.*))?")


# --------------------------------------------------------------------------- reading


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _is_content(line: str) -> bool:
    return bool(line.strip()) and not line.lstrip().startswith("#")


def _scalar(value: str, number: int) -> Yaml:
    if value == "{}":
        return {}
    if value.startswith("[") and value.endswith("]"):
        return [_scalar(item.strip(), number) for item in value[1:-1].split(",")]
    if value[:1] in {'"', "'"} and value.count(value[0]) == 2 and value.endswith(value[0]):
        return value[1:-1]
    if value.startswith(tuple("\"'[]{}&*!|>%@`")):
        raise ValueError(f"line {number}: can't read {value!r}")
    return value


def _value(value: str, block: Lines, number: int) -> Yaml:
    """The value of a key: on its line, or in the indented block below it."""
    value = re.sub(r"(^|\s)#.*$", "", value).strip()
    if value == "|":
        margin = min((_indent(line) for _, line in block if line.strip()), default=0)
        return "\n".join(line[margin:] for _, line in block).strip()
    if not any(_is_content(line) for _, line in block):
        return _scalar(value, number)
    if value:
        raise ValueError(f"line {number}: can't read a value that goes on below its line")
    return _parse(block)


def _entries(lines: Lines, indent: int) -> Iterator[Lines]:
    """Each line at this indentation, with the deeper lines below it."""
    entry: Lines = []
    for number, line in lines:
        if entry and (not line.strip() or _indent(line) > indent):
            entry.append((number, line))
        elif _is_content(line):
            if _indent(line) != indent:
                raise ValueError(f"line {number}: unexpected indentation")
            if entry:
                yield entry
            entry = [(number, line)]
    if entry:
        yield entry


def _parse(lines: Lines) -> Yaml:
    indent = next(_indent(line) for _, line in lines if _is_content(line))
    items: list[Yaml] = []
    mapping: dict[str, Yaml] = {}
    for (number, first), *block in _entries(lines, indent):
        text = first.strip()
        if text.startswith("- "):
            if _KEY_RE.fullmatch(text[2:].lstrip()):
                items.append(_parse([(number, first.replace("- ", "  ", 1)), *block]))
            else:
                items.append(_value(text[2:], block, number))
        elif (match := _KEY_RE.fullmatch(text)) and match["key"] not in mapping:
            mapping[match["key"]] = _value(match["value"] or "", block, number)
        else:
            raise ValueError(f"line {number}: can't read {text!r}, or it is a duplicate key")
        if items and mapping:
            raise ValueError(f"line {number}: a list and keys at the same indentation")
    return items or mapping


def _mapping(value: Yaml | None, what: str) -> dict[str, Yaml]:
    if not isinstance(value, dict):
        raise ValueError(f"{what} is missing or can't be read")
    return value


def _steps(job: dict[str, Yaml], name: str) -> list[dict[str, Yaml]]:
    steps = job.get("steps")
    if not isinstance(steps, list):
        raise ValueError(f"{name}: steps are missing or can't be read")
    return [_mapping(step, f"{name}: a step") for step in steps]


def _script(step: dict[str, Yaml]) -> str:
    """The step's shell script, with continued lines joined."""
    run = step.get("run", "")
    if not isinstance(run, str):
        raise ValueError("a run: can't be read")
    return run.replace("\\\n", " ")


# ----------------------------------------------------------------------------- rules


def _job_errors(name: str, job: dict[str, Yaml]) -> Iterator[str]:
    """Permissions, dependencies, and nothing that runs after a failure or hides one."""
    if job.get("permissions") != _PERMISSIONS.get(name):
        yield f"{name}: permissions must be exactly {_PERMISSIONS.get(name, 'those listed here')}"
    if name not in _NEEDS:
        return
    needs = job.get("needs", [])
    if missing := _NEEDS[name] - set(needs if isinstance(needs, list) else [needs]):
        yield f"{name}: needs must include {', '.join(sorted(missing))}"
    for where, keys in [("the job", job), *(("a step", step) for step in _steps(job, name))]:
        for key in ("if", "continue-on-error"):
            if key in keys:
                yield f"{name}: {where} has {key}; it could run after a failure or hide one"


def _build_errors(name: str, steps: list[dict[str, Yaml]]) -> Iterator[str]:
    """No tags on any build; pushed by digest only in ``image``, not pushed elsewhere."""
    for step in steps:
        if not str(step.get("uses", "")).lower().startswith(_BUILD_ACTION):
            continue
        inputs = _mapping(step.get("with"), f"{name}: with: of the build step")
        if "tags" in inputs:
            yield f"{name}: the build step has tags; only the tags job may add them"
        push = {key: inputs[key] for key in ("outputs", "push", "load") if key in inputs}
        if name == "image" and push != {"outputs": _PUSH_BY_DIGEST}:
            yield f"image: the build must push by digest only, with outputs: {_PUSH_BY_DIGEST}"
        if name != "image" and push != {"push": "false"}:
            yield f"{name}: the build must have push: false and no outputs"


def _image_errors(job: dict[str, Yaml]) -> Iterator[str]:
    """Build, sign and verify the same digest, and output it only then."""
    steps = _steps(job, "image")
    build = [i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith(_BUILD_ACTION)]
    sign = [i for i, s in enumerate(steps) if "cosign sign" in _script(s)]
    verify = [i for i, s in enumerate(steps) if s.get("id") == "verified"]
    if not len(build) == len(sign) == len(verify) == 1:
        yield "image: must have one build step, one cosign sign step and one step with id: verified"
        return
    if not build < sign < verify:
        yield "image: wrong order; it must build, then sign, then verify"
    if steps[build[0]].get("id") != "build" or any(
        steps[i].get("env") != _BUILT_DIGEST for i in (*sign, *verify)
    ):
        yield f"image: the sign and verify steps must use the digest of the build: {_BUILT_DIGEST}"
    if job.get("env") != {"IMAGE": _IMAGE}:
        yield f"image: env must be IMAGE: {_IMAGE}"
    if _script(steps[sign[0]]) != _SIGN:
        yield f"image: the sign step must run exactly: {_SIGN}"
    script = _script(steps[verify[0]])
    lines = script.splitlines()
    if (
        lines[0] != "set -euo pipefail"
        or not any(line.startswith(_VERIFY) for line in lines)
        or "||" in script
        or lines[-1] != _VERIFIED
    ):
        yield (
            "image: the verify step must start with set -euo pipefail, run "
            f"{_VERIFY.strip()}, have no ||, and end with: {_VERIFIED}"
        )
    if job.get("outputs") != {"digest": "${{ steps.verified.outputs.digest }}"}:
        yield "image: outputs must be only digest: ${{ steps.verified.outputs.digest }}"


def _command_errors(name: str, steps: list[dict[str, Yaml]]) -> Iterator[str]:
    """Tags are added by one step of ``tags``, and releases created only in ``release``."""
    publishing = [step for step in steps if name == "tags" and _script(step) == _PUBLISH]
    if name == "tags" and len(publishing) != 1:
        yield f"tags: one step must run exactly: {_PUBLISH}"
    if any(step.get("env") != _PUBLISH_ENV for step in publishing):
        yield f"tags: the image, version and digest must be: {_PUBLISH_ENV}"
    for step in steps:
        if step not in publishing and (match := _TAGGING_RE.search(_script(step))):
            yield f"{name}: {match[0]!r} can push or tag an image outside scripts/publish_tags.py"
        if name != "release" and "gh release" in _script(step):
            yield f"{name}: gh release must run only in the release job"


def check(text: str) -> list[str]:
    """All errors in this release workflow; empty if the order can't be bypassed."""
    errors: list[str] = []
    try:
        workflow = _mapping(_parse(list(enumerate(text.splitlines(), start=1))), "the workflow")
        jobs = _mapping(workflow.get("jobs"), "jobs")
        if workflow.get("permissions") != {}:
            errors.append("the workflow's own permissions must be {}")
        errors += [f"{name}: job not found" for name in _PERMISSIONS if name not in jobs]
        for name, value in jobs.items():
            job = _mapping(value, name)
            steps = _steps(job, name)
            errors += _job_errors(name, job)
            errors += _build_errors(name, steps)
            errors += _command_errors(name, steps)
            if name == "image":
                errors += _image_errors(job)
    except ValueError as exc:
        errors.append(str(exc))
    return [f"{RELEASE}: {error}" for error in errors]


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description="Check the order of the release workflow.")
    parser.parse_args(argv)
    errors = check((root / RELEASE).read_text())
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if not errors:
        print("release order OK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
