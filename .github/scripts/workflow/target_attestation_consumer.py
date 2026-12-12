"""Verify a target attestation independently of image and module producer runs.

Expected values must come from independently trusted sources. The manifest must
be selected from authenticated OCI bytes. This does not inspect image layers or
independently prove kernel contents, authorize a release, or bypass STOP gates.
"""

import fcntl
import hashlib
import json
import os
import re
import resource
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

import hardware_relay_archive
import hardware_relay_contract
import verified_attestation_policy

MAX_BUNDLE = 4 * 1024 * 1024
WORKFLOW = "luminusOS/images/.github/workflows/nvidia-testing-target.yml"


def _limit_output():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_BUNDLE, MAX_BUNDLE))


def _sealed_file(stack, name, data):
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    stack.callback(os.close, fd)
    with os.fdopen(os.dup(fd), "wb") as stream:
        stream.write(data)
    fcntl.fcntl(fd, hardware_relay_archive.F_ADD_SEALS, hardware_relay_archive.SEALS)
    if (
        fcntl.fcntl(fd, hardware_relay_archive.F_GET_SEALS)
        & hardware_relay_archive.SEALS
        != hardware_relay_archive.SEALS
    ):
        raise ValueError("failed to seal target")
    os.lseek(fd, 0, os.SEEK_SET)
    return fd


def validate_target_expectations(*, target_run_id, target_run_attempt, workflow_sha):
    if (
        type(target_run_id) is not str
        or re.fullmatch(r"[1-9][0-9]{0,18}", target_run_id) is None
        or int(target_run_id) > hardware_relay_contract.MAX_GITHUB_ID
        or type(target_run_attempt) is not str
        or re.fullmatch(r"[1-9][0-9]{0,18}", target_run_attempt) is None
        or int(target_run_attempt) > hardware_relay_contract.MAX_GITHUB_ID
        or type(workflow_sha) is not str
        or re.fullmatch(r"[0-9a-f]{40}", workflow_sha) is None
    ):
        raise ValueError("invalid target verification input")


def verify_target(
    raw, bundle, *, expected_manifest, target_run_id, target_run_attempt, workflow_sha
):
    """Return the verified target claims, not independently inspected kernel facts."""
    validate_target_expectations(
        target_run_id=target_run_id,
        target_run_attempt=target_run_attempt,
        workflow_sha=workflow_sha,
    )
    if (
        type(bundle) is not bytes
        or not 0 < len(bundle) <= MAX_BUNDLE
        or type(expected_manifest) is not str
        or re.fullmatch(r"sha256:[0-9a-f]{64}", expected_manifest) is None
    ):
        raise ValueError("invalid target verification input")
    target = hardware_relay_contract.validate_untrusted_target(raw)
    claims = json.loads(target.canonical_json)
    if claims["manifest"] != expected_manifest:
        raise ValueError("target manifest mismatch")

    with ExitStack() as stack:
        target_fd = _sealed_file(stack, "target.json", raw)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        bundle_path = Path(directory) / "bundle.json"
        bundle_fd = os.open(bundle_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(bundle_fd, "wb") as stream:
            stream.write(bundle)
        with tempfile.TemporaryFile() as output:
            subprocess.run(
                [
                    "gh",
                    "attestation",
                    "verify",
                    f"/proc/self/fd/{target_fd}",
                    "--bundle",
                    str(bundle_path),
                    "--repo",
                    "luminusOS/images",
                    "--signer-workflow",
                    WORKFLOW,
                    "--signer-digest",
                    workflow_sha,
                    "--source-digest",
                    workflow_sha,
                    "--source-ref",
                    "refs/heads/main",
                    "--deny-self-hosted-runners",
                    "--format",
                    "json",
                ],
                stdout=output,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=180,
                preexec_fn=_limit_output,
                pass_fds=(target_fd,),
            )
            output.seek(0)
            result = output.read(MAX_BUNDLE + 1)
        verified_attestation_policy.require_verified_attestation(
            result,
            repository_id="1118572971",
            workflow_uri=f"https://github.com/{WORKFLOW}@refs/heads/main",
            invocation_uri=(
                "https://github.com/luminusOS/images/actions/runs/"
                f"{target_run_id}/attempts/{target_run_attempt}"
            ),
            subject_name="target.json",
            subject_sha256=hashlib.sha256(raw).hexdigest(),
        )
    return claims
