"""publish_tags.py against an in-memory registry that behaves like `docker buildx imagetools`."""

import json
from collections.abc import Sequence
from subprocess import CompletedProcess

import pytest

from scripts.publish_tags import PublishError, main, publish

IMAGE = "ghcr.io/o/r"
SIGNED = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
FINAL_TAGS = ["1.2.3", "1.2", "1", "latest"]


class FakeRegistry:
    """Tags → digests; ``versions`` holds the version label of each digest's image."""

    def __init__(self, tags: dict[str, str] | None = None) -> None:
        self.tags = dict(tags or {})
        self.versions: dict[str, str | None] = {SIGNED: "1.2.3", OTHER: "1.2.2"}
        self.created: list[str] = []
        self.fail_create: str | None = None  # this tag can't be written
        self.wrong_create: str | None = None  # this tag ends up on another digest
        self.lookup_error: str | None = None

    def __call__(self, command: Sequence[str]) -> CompletedProcess[str]:
        assert list(command[:3]) == ["docker", "buildx", "imagetools"]
        match command[3:]:
            case ["inspect", ref, "--format", "{{json .Manifest}}"]:
                if self.lookup_error:
                    return self.failure(self.lookup_error)
                digest = self.resolve(ref)
                if digest is None:
                    return self.failure(f"ERROR: {ref}: not found")
                return self.success(json.dumps({"digest": digest}))
            case ["inspect", ref, "--format", "{{json .Image}}"]:
                version = self.versions[self.resolve(ref) or ""]
                labels = {"org.opencontainers.image.version": version} if version else None
                return self.success(json.dumps({"config": {"Labels": labels}}))
            case ["create", "--tag", ref, source]:
                tag = ref.removeprefix(f"{IMAGE}:")
                assert source == f"{IMAGE}@{SIGNED}"  # by digest, never from another tag
                if tag == self.fail_create:
                    return self.failure("ERROR: 503 Service Unavailable")
                self.created.append(tag)
                self.tags[tag] = OTHER if tag == self.wrong_create else SIGNED
                return self.success("")
            case _:
                raise AssertionError(f"unexpected command: {command}")

    def resolve(self, ref: str) -> str | None:
        if "@" in ref:
            digest = ref.split("@")[1]
            return digest if digest in self.versions else None
        return self.tags.get(ref.removeprefix(f"{IMAGE}:"))

    @staticmethod
    def success(stdout: str) -> CompletedProcess[str]:
        return CompletedProcess([], 0, stdout, "")

    @staticmethod
    def failure(stderr: str) -> CompletedProcess[str]:
        return CompletedProcess([], 1, "", stderr + "\n")


# --------------------------------------------------------------- order and tags


def test_final_release_adds_the_exact_version_first_and_latest_last() -> None:
    registry = FakeRegistry()
    publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.created == FINAL_TAGS
    assert registry.tags == dict.fromkeys(FINAL_TAGS, SIGNED)


def test_final_0x_release_has_no_major_tag() -> None:
    registry = FakeRegistry()
    publish(IMAGE, "0.4.1", SIGNED, registry)
    assert registry.created == ["0.4.1", "0.4", "latest"]


@pytest.mark.parametrize("version", ["1.3.0rc1", "1.3.0.dev2", "1.2.3.post1"])
def test_other_releases_get_only_their_exact_tag(version: str) -> None:
    before = {"1.2.2": OTHER, "1.2": OTHER, "1": OTHER, "latest": OTHER}
    registry = FakeRegistry(before)
    publish(IMAGE, version, SIGNED, registry)
    assert registry.created == [version]
    assert registry.tags == before | {version: SIGNED}


def test_floating_tags_move_from_the_previous_release() -> None:
    before = {"1.2.2": OTHER, "1.2": OTHER, "1": OTHER, "latest": OTHER}
    registry = FakeRegistry(before)
    publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.tags == {"1.2.2": OTHER} | dict.fromkeys(FINAL_TAGS, SIGNED)


# ------------------------------------------------------- existing tags and re-runs


def test_version_tag_with_another_digest_fails_and_changes_nothing() -> None:
    before = {"1.2.3": OTHER, "latest": OTHER}
    registry = FakeRegistry(before)
    with pytest.raises(PublishError, match=r"1\.2\.3 already exists with another digest"):
        publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.created == []
    assert registry.tags == before


@pytest.mark.parametrize("done", range(len(FINAL_TAGS) + 1))
def test_rerun_finishes_a_release_that_stopped_after_any_tag(done: int) -> None:
    registry = FakeRegistry(dict.fromkeys(FINAL_TAGS[:done], SIGNED))
    publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.created == FINAL_TAGS[done:]  # tags that are already right stay untouched
    assert registry.tags == dict.fromkeys(FINAL_TAGS, SIGNED)


def test_stop_halfway_then_rerun() -> None:
    registry = FakeRegistry()
    registry.fail_create = "1"
    with pytest.raises(PublishError, match="503"):
        publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.tags == {"1.2.3": SIGNED, "1.2": SIGNED}  # latest hasn't moved

    registry.fail_create = None
    publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.tags == dict.fromkeys(FINAL_TAGS, SIGNED)


def test_late_rerun_never_moves_a_floating_tag_back_to_an_older_version() -> None:
    # 1.2.3 stopped after its exact tag, 1.2.4 was released, then 1.2.3 is re-run.
    before = {"1.2.3": SIGNED, "1.2.4": OTHER, "1.2": OTHER, "1": OTHER, "latest": OTHER}
    registry = FakeRegistry(before)
    registry.versions[OTHER] = "1.2.4"
    with pytest.raises(PublishError, match=r"1\.2 is already at 1\.2\.4"):
        publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.tags == before


@pytest.mark.parametrize("label", [None, "banana"])
def test_floating_tag_on_an_image_of_unknown_version_fails(label: str | None) -> None:
    before = {"latest": OTHER}
    registry = FakeRegistry(before)
    registry.versions[OTHER] = label
    with pytest.raises(PublishError, match="can't read the version"):
        publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.tags == before


# ----------------------------------------------------------------- registry errors


@pytest.mark.parametrize(
    "error",
    [
        "ERROR: failed to authorize: 401 Unauthorized",
        "ERROR: unexpected status from HEAD request: 500 Internal Server Error",
        'ERROR: failed to do request: Head "https://ghcr.io/v2/": dial tcp: no such host',
        f"ERROR: {IMAGE}: not found",  # some other thing wasn't found
        "",
    ],
)
def test_a_failed_lookup_is_never_read_as_a_missing_tag(error: str) -> None:
    registry = FakeRegistry()
    registry.lookup_error = error or "\n"
    with pytest.raises(PublishError, match="can't look up"):
        publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.created == []


def test_signed_image_missing_from_the_registry_fails() -> None:
    registry = FakeRegistry()
    del registry.versions[SIGNED]
    with pytest.raises(PublishError, match="isn't in the registry"):
        publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.created == []


def test_a_tag_that_ends_up_on_another_digest_stops_the_release() -> None:
    registry = FakeRegistry()
    registry.wrong_create = "1.2.3"
    with pytest.raises(PublishError, match=r"1\.2\.3 points to sha256:b+, not to"):
        publish(IMAGE, "1.2.3", SIGNED, registry)
    assert registry.created == ["1.2.3"]  # latest never moves


def test_all_tags_are_checked_at_the_end() -> None:
    class MovedLater(FakeRegistry):
        """Something else moves the version tag while latest is being added."""

        def __call__(self, command: Sequence[str]) -> CompletedProcess[str]:
            result = super().__call__(command)
            if "create" in command and self.created[-1] == "latest":
                self.tags["1.2.3"] = OTHER
            return result

    with pytest.raises(PublishError, match=r"1\.2\.3 points to sha256:b+, not to"):
        publish(IMAGE, "1.2.3", SIGNED, MovedLater())


@pytest.mark.parametrize("digest", ["", "latest", "sha256:abc", SIGNED + "0", SIGNED.upper()])
def test_digest_must_be_complete(digest: str) -> None:
    # An empty job output (nothing was verified) must not become a tag or a default.
    registry = FakeRegistry()
    with pytest.raises(PublishError, match="not a sha256 digest"):
        publish(IMAGE, "1.2.3", digest, registry)
    assert registry.created == []


# ----------------------------------------------------------------------------- CLI

ARGS = ["--image", IMAGE, "--version", "1.2.3", "--digest", SIGNED]


def test_cli_prints_each_tag_with_its_digest(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(ARGS, run=FakeRegistry()) == 0
    out = capsys.readouterr().out
    assert [f"checked: {IMAGE}:{tag} -> {SIGNED}" in out for tag in FINAL_TAGS] == [True] * 4


def test_cli_reports_errors(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(ARGS, run=FakeRegistry({"1.2.3": OTHER})) == 1
    assert "error: " in capsys.readouterr().err
