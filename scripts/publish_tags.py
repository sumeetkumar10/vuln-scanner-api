"""Add the release tags to an image that is already pushed, signed and verified by digest.

The ``tags`` job of the release workflow runs it, after the ``image`` job succeeded:

    uv run python scripts/publish_tags.py --image ghcr.io/owner/repo --version 1.0.0 \\
        --digest sha256:...

Nothing is rebuilt: each tag is written for the exact digest. The exact version comes first
and ``latest`` last (the order of ``release_check.image_tags``). Everything is looked up before
the first tag is written:

- If the exact version tag exists with another digest, it fails: a released version never
  changes. With the same digest it goes on, so a re-run finishes a half-done release.
- If X.Y, X or ``latest`` is at a newer version, it fails: a late re-run of an old release
  must not move it back.
- A tag counts as missing only if the registry says "not found"; any other error stops here.

Each tag is checked right after it is written, and all of them again at the end.
"""

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from subprocess import CompletedProcess

from packaging.version import InvalidVersion, Version

from scripts.release_check import image_tags

type Run = Callable[[Sequence[str]], CompletedProcess[str]]

_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_VERSION_LABEL = "org.opencontainers.image.version"


class PublishError(Exception):
    """The tags can't be added, or don't point to the signed digest."""


def _run(command: Sequence[str]) -> CompletedProcess[str]:
    # The command is a fixed list without a shell; docker comes from the runner's PATH.
    return subprocess.run(command, capture_output=True, text=True, check=False, timeout=120)  # noqa: S603


def _imagetools(run: Run, *args: str) -> CompletedProcess[str]:
    return run(["docker", "buildx", "imagetools", *args])


def lookup(ref: str, run: Run) -> str | None:
    """The digest that ``ref`` points to, or None if the registry says it doesn't exist."""
    result = _imagetools(run, "inspect", ref, "--format", "{{json .Manifest}}")
    if result.returncode != 0:
        if result.stderr.strip() == f"ERROR: {ref}: not found":
            return None
        raise PublishError(f"can't look up {ref}: {result.stderr.strip() or 'no error message'}")
    digest = json.loads(result.stdout).get("digest", "")
    if not _DIGEST_RE.fullmatch(digest):
        raise PublishError(f"can't look up {ref}: unexpected digest {digest!r}")
    return str(digest)


def image_version(ref: str, run: Run) -> Version:
    """The version label that the release build puts on every image."""
    result = _imagetools(run, "inspect", ref, "--format", "{{json .Image}}")
    if result.returncode != 0:
        raise PublishError(f"can't read the version of {ref}: {result.stderr.strip()}")
    labels = json.loads(result.stdout).get("config", {}).get("Labels") or {}
    try:
        return Version(labels.get(_VERSION_LABEL, ""))
    except InvalidVersion:
        raise PublishError(f"can't read the version of {ref}: no valid {_VERSION_LABEL}") from None


def _check(ref: str, digest: str, run: Run) -> None:
    found = lookup(ref, run)
    if found != digest:
        raise PublishError(f"{ref} points to {found or 'nothing'}, not to {digest}")


def publish(image: str, version: str, digest: str, run: Run = _run) -> None:
    """Point every tag of ``version`` to ``digest``, or raise PublishError."""
    if not _DIGEST_RE.fullmatch(digest):
        raise PublishError(f"{digest!r} is not a sha256 digest")
    source = f"{image}@{digest}"
    if lookup(source, run) != digest:
        raise PublishError(f"{source} isn't in the registry")

    exact, *floating = image_tags(image, version)
    current = {ref: lookup(ref, run) for ref in (exact, *floating)}
    if current[exact] not in (None, digest):
        raise PublishError(
            f"{exact} already exists with another digest, {current[exact]}. A released version "
            f"never changes; not tagging {digest}"
        )
    for ref in floating:
        if (old := current[ref]) not in (None, digest):
            old_version = image_version(f"{image}@{old}", run)
            if old_version > Version(version):
                raise PublishError(f"{ref} is already at {old_version}; not moving it to {version}")

    for ref, old in current.items():
        if old == digest:
            print(f"unchanged: {ref}")
            continue
        result = _imagetools(run, "create", "--tag", ref, source)
        if result.returncode != 0:
            raise PublishError(f"can't add {ref}: {result.stderr.strip()}")
        _check(ref, digest, run)
        print(f"added: {ref} (was {old or 'missing'})")

    for ref in current:
        _check(ref, digest, run)
        print(f"checked: {ref} -> {digest}")


def main(argv: Sequence[str] | None = None, run: Run = _run) -> int:
    parser = argparse.ArgumentParser(description="Tag a signed image by digest.")
    parser.add_argument("--image", required=True, help="image name without a tag")
    parser.add_argument("--version", required=True)
    parser.add_argument("--digest", required=True, help="the digest that was signed and verified")
    args = parser.parse_args(argv)
    try:
        publish(args.image, args.version, args.digest, run)
    except PublishError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
