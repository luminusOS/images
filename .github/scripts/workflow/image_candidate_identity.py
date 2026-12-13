"""Offline candidate identity checks; not an OCI, kernel, or release validator.

The caller must independently authorize the expectations and the signing key.
The attestation verifies candidate bytes, not that the workflow built the image.
"""

import hashlib
import json
import os
import re
import resource
import stat
import subprocess
import tempfile
from pathlib import Path

import release_pipeline
import verified_attestation_policy as policy

MAX_DOCUMENT = 4 * 1024 * 1024
CANDIDATE_PUBLIC_KEY = (
    Path(__file__).resolve().parents[3] / "shared/release/candidate.pub"
)


def _read(path, limit, *, dir_fd=None):
    fd = os.open(
        path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd
    )
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise ValueError("invalid input file")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if len(data) != before.st_size or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("input changed during read")
        return data


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _expectations(expected):
    fields = {
        "repository",
        "repository_id",
        "workflow",
        "source_sha",
        "source_ref",
        "run_id",
        "run_attempt",
        "image_digest",
        "candidate_key_sha256",
    }
    if type(expected) is not dict or set(expected) != fields:
        raise ValueError("invalid independent expectations")
    patterns = {
        "repository": r"[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*",
        "repository_id": r"[1-9][0-9]*",
        "workflow": r"\.github/workflows/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.ya?ml",
        "source_sha": r"[0-9a-f]{40}",
        "source_ref": r"refs/heads/[A-Za-z0-9._/-]+",
        "image_digest": r"sha256:[0-9a-f]{64}",
        "candidate_key_sha256": r"[0-9a-f]{64}",
    }
    for name, pattern in patterns.items():
        if (
            type(expected[name]) is not str
            or re.fullmatch(pattern, expected[name], re.ASCII) is None
        ):
            raise ValueError("invalid independent expectations")
    for name in ("run_id", "run_attempt"):
        if type(expected[name]) is not int or not 0 < expected[name] <= 2**63 - 1:
            raise ValueError("invalid independent expectations")
    workflow_uri = f"https://github.com/{expected['repository']}/{expected['workflow']}@{expected['source_ref']}"
    if not policy._valid_workflow_uri(workflow_uri):
        raise ValueError("invalid workflow URI")
    return workflow_uri


def _limit_output():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_DOCUMENT, MAX_DOCUMENT))


def verify_candidate(candidate, signature, bundle, *, expected):
    """Verify an offline bundle and signature against independently authorized inputs."""
    workflow_uri = _expectations(expected)
    data = _read(candidate, MAX_DOCUMENT)
    signature_data = _read(signature, MAX_DOCUMENT)
    bundle_data = _read(bundle, MAX_DOCUMENT)
    key_data = _read(CANDIDATE_PUBLIC_KEY, MAX_DOCUMENT)
    if hashlib.sha256(key_data).hexdigest() != expected["candidate_key_sha256"]:
        raise ValueError("candidate key does not match independent policy")
    digest = hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryDirectory(prefix="image-candidate-") as directory:
        root = Path(directory)
        paths = [
            root / name
            for name in (
                "candidate.json",
                "candidate.sig",
                "bundle.json",
                "candidate.pub",
            )
        ]
        for path, raw in zip(
            paths, (data, signature_data, bundle_data, key_data), strict=True
        ):
            path.write_bytes(raw)
            path.chmod(0o600)
        candidate_path, signature_path, bundle_path, key_path = paths
        subprocess.run(
            [
                "cosign",
                "verify-blob",
                "--insecure-ignore-tlog",
                "--key",
                str(key_path),
                "--signature",
                str(signature_path),
                str(candidate_path),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=180,
        )
        with tempfile.TemporaryFile(dir=root) as result:
            subprocess.run(
                [
                    "gh",
                    "attestation",
                    "verify",
                    str(candidate_path),
                    "--bundle",
                    str(bundle_path),
                    "--repo",
                    expected["repository"],
                    "--signer-workflow",
                    f"{expected['repository']}/{expected['workflow']}",
                    "--signer-digest",
                    expected["source_sha"],
                    "--source-digest",
                    expected["source_sha"],
                    "--source-ref",
                    expected["source_ref"],
                    "--deny-self-hosted-runners",
                    "--format",
                    "json",
                ],
                stdin=subprocess.DEVNULL,
                stdout=result,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=180,
                preexec_fn=_limit_output,
            )
            result.seek(0)
            verified = result.read(MAX_DOCUMENT + 1)
        policy.require_verified_attestation(
            verified,
            repository_id=expected["repository_id"],
            workflow_uri=workflow_uri,
            invocation_uri=f"https://github.com/{expected['repository']}/actions/runs/{expected['run_id']}/attempts/{expected['run_attempt']}",
            subject_name="candidate.json",
            subject_sha256=digest,
        )
    try:
        value = json.loads(
            data,
            object_pairs_hook=_unique,
            parse_constant=lambda _: (_ for _ in ()).throw(
                ValueError("invalid JSON constant")
            ),
        )
        if (
            type(value) is not dict
            or type(value.get("version")) is not int
            or value["version"] != 1
        ):
            raise ValueError("invalid candidate")
        kind = release_pipeline.release_kind(value)
        fields = release_pipeline.LEGACY_FIELDS | (
            {"release_kind"} if "release_kind" in value else set()
        )
        if kind == "image":
            fields |= {"published_base"}
        if set(value) != fields:
            raise ValueError("invalid candidate fields")
        if (
            release_pipeline.release_ref(value["channel"], value["fedora_version"])
            != expected["source_ref"]
        ):
            raise ValueError("candidate source ref mismatch")
        for name in ("repository", "source_sha", "run_id"):
            if (
                type(value.get(name)) is not type(expected[name])
                or value[name] != expected[name]
            ):
                raise ValueError("candidate identity mismatch")
        image = f"ghcr.io/{expected['repository'].split('/')[0].lower()}/luminusos-candidates@{expected['image_digest']}"
        if (
            type(value["images"]) is not dict
            or value["images"].get("workstation") != image
        ):
            raise ValueError("candidate image mismatch")
    except (KeyError, TypeError, UnicodeError, RecursionError) as exc:
        raise ValueError("invalid candidate") from exc
    return {"candidate_sha256": digest, "image_digest": expected["image_digest"]}
