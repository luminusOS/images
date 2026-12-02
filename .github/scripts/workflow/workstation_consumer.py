"""Authenticate a privately transported Workstation archive before accepting OCI identity."""

import hashlib
import importlib.util
import os
import resource
import stat
import subprocess
import tempfile
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).with_name(name + ".py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


retention = load("workstation_retention")
policy = load("verified_attestation_policy")


def verify_with_gh(path, identity):
    def limit_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024, 4 * 1024 * 1024))

    with tempfile.TemporaryFile() as result:
        subprocess.run(
            [
                "gh",
                "attestation",
                "verify",
                str(path),
                "--repo",
                "luminusOS/images",
                "--signer-workflow",
                "luminusOS/images/.github/workflows/historical-core-acquisition.yml",
                "--signer-digest",
                identity["workflow_sha"],
                "--source-digest",
                identity["workflow_sha"],
                "--source-ref",
                "refs/heads/main",
                "--deny-self-hosted-runners",
                "--format",
                "json",
            ],
            stdout=result,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=180,
            preexec_fn=limit_output,
        )
        result.seek(0)
        return result.read(4 * 1024 * 1024 + 1)


def snapshot(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_nlink == 1
            and info.st_size == int(expected["archive_size"])
        ):
            raise ValueError("invalid private snapshot")
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        after = os.fstat(source.fileno())
        fingerprint = lambda s: (
            s.st_dev,
            s.st_ino,
            s.st_size,
            s.st_mtime_ns,
            s.st_ctime_ns,
        )
        if digest != expected["archive_sha256"] or fingerprint(info) != fingerprint(
            after
        ):
            raise ValueError("snapshot changed")
        return fingerprint(info)


def consume(env, *, client=None, verifier=verify_with_gh):
    identity, facts = retention.facts_for(env)
    if env.get("AUTHORIZED_WORKFLOW_SHA") != identity["workflow_sha"]:
        raise ValueError("unauthorized workflow revision")
    root = Path(env["RUNNER_TEMP"]) / "workstation-consumer"
    retention.transport.download_bytes(identity, facts, root, transport=client)
    path = root / "workstation-oci.zip"
    before = snapshot(path, facts)
    raw = verifier(path, identity)
    policy.require_verified_attestation(
        raw,
        repository_id="1118572971",
        workflow_uri="https://github.com/luminusOS/images/.github/workflows/historical-core-acquisition.yml@refs/heads/main",
        invocation_uri=f"https://github.com/luminusOS/images/actions/runs/{identity['run_id']}/attempts/{identity['run_attempt']}",
        subject_name="workstation-oci.zip",
        subject_sha256=facts["archive_sha256"],
    )
    if snapshot(path, facts) != before:
        raise ValueError("snapshot replaced")
    retention.transport.verify_packed(
        identity, root, facts, facts["manifest_digest"], root
    )
    if snapshot(path, facts) != before:
        raise ValueError("snapshot replaced")
    return {"manifest_digest": facts["manifest_digest"]}


def main():
    try:
        identity = consume(os.environ)
        print("workstation OCI manifest: " + identity["manifest_digest"])
        print("OCI identity only; kernel and devel are not verified")
    except Exception:  # noqa: BLE001 - CLI must not expose private exception details.
        raise SystemExit("private workstation consumer failed") from None


if __name__ == "__main__":
    main()
