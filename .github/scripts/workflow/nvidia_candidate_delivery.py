import hashlib
import json
import os
import re
import resource
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import hardware_relay_archive as archives
import hardware_relay_contract as contract
import nvidia_target_emitter as emitter
import nvidia_testing_publish
import release_chain
import target_attestation_consumer as attest
import testing_feature_policy as policy
from relay_transport import identifier

IMAGES = "luminusOS/images"
TARGET = policy.Producer(1118572971, IMAGES, attest.WORKFLOW + "@refs/heads/main")
PRODUCER = policy.producer_for("nvidia-driver")


def workflow_path(producer):
    return producer.workflow_ref.removeprefix(producer.repository + "/").removesuffix(
        "@refs/heads/main"
    )


def repository_matches(repo, producer):
    return (
        repo.get("id") == producer.repository_id
        and repo.get("full_name") == producer.repository
    )


def wait_for_run(api, producer, run_id, attempt, sha):
    deadline = time.monotonic() + (300 if producer == TARGET else 45 * 60)
    while True:
        run = api.run(run_id)
        if (
            run["id"] != run_id
            or run["run_attempt"] != attempt
            or run["head_sha"] != sha
            or run["head_branch"] != "main"
            or run["event"] != "workflow_dispatch"
            or run["path"] != workflow_path(producer)
            or not repository_matches(run["repository"], producer)
            or not repository_matches(run["head_repository"], producer)
        ):
            raise ValueError(f"unexpected workflow identity for run {run_id}")
        if run["status"] == "completed":
            if run["conclusion"] != "success":
                raise ValueError(f"unsuccessful workflow run {run_id}")
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(
                f"workflow run {run_id} still pending; inspect before retrying"
            )
        time.sleep(10)


def select_artifact(api, producer, run_id, sha, name, limit):
    page = api.api(f"actions/runs/{run_id}/artifacts?per_page=100")
    matches = [a for a in page["artifacts"] if a["name"] == name]
    if page["total_count"] != len(page["artifacts"]) or len(matches) != 1:
        raise ValueError(f"missing or ambiguous artifact {name}")
    item = matches[0]
    run = item["workflow_run"]
    if (
        item["expired"] is not False
        or type(item["id"]) is not int
        or not 0 < item["id"] <= contract.MAX_GITHUB_ID
        or type(item["size_in_bytes"]) is not int
        or not 0 < item["size_in_bytes"] <= limit
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", item["digest"])
        or run["id"] != run_id
        or run["repository_id"] != producer.repository_id
        or run["head_repository_id"] != producer.repository_id
        or run["head_sha"] != sha
        or run["head_branch"] != "main"
    ):
        raise ValueError(f"invalid artifact metadata for {name}")
    return item


def download(api, item, directory, limits):
    size = item["size_in_bytes"]

    def bound_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))

    with tempfile.TemporaryFile() as spool:
        subprocess.run(
            ["gh", "api", f"repos/{api.repository}/actions/artifacts/{item['id']}/zip"],
            check=True,
            stdout=spool,
            timeout=600,
            preexec_fn=bound_output,
        )
        spool.seek(0)
        if (
            os.fstat(spool.fileno()).st_size != size
            or "sha256:" + hashlib.file_digest(spool, "sha256").hexdigest()
            != item["digest"]
        ):
            raise ValueError("artifact download digest mismatch")
        with zipfile.ZipFile(spool) as archive:
            if sorted(archive.namelist()) != sorted(limits):
                raise ValueError("unexpected artifact members")
            for name, limit in limits.items():
                info = archive.getinfo(name)
                if (
                    info.orig_filename != name
                    or not 0 < info.file_size <= limit
                    or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)
                    or info.compress_type
                    not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                ):
                    raise ValueError("invalid artifact member")
                with (
                    archive.open(info) as source,
                    (directory / name).open("xb") as output,
                ):
                    shutil.copyfileobj(source, output, 1024 * 1024)
                    if output.tell() != info.file_size:
                        raise ValueError("truncated artifact member")


def artifact(api, producer, run_id, attempt, sha, prefix, limits, directory):
    wait_for_run(api, producer, run_id, attempt, sha)
    name = f"{prefix}-{run_id}-{attempt}"
    item = select_artifact(
        api, producer, run_id, sha, name, sum(limits.values()) + (1 << 20)
    )
    download(api, item, directory, limits)
    wait_for_run(api, producer, run_id, attempt, sha)


def frozen_target(api, run_id, attempt, sha, manifest):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        artifact(
            api,
            TARGET,
            run_id,
            attempt,
            sha,
            "nvidia-target",
            {
                "target.json": contract.MAX_DOCUMENT_BYTES,
                "target.bundle": attest.MAX_BUNDLE,
            },
            root,
        )
        raw = (root / "target.json").read_bytes()
        attest.verify_target(
            raw,
            (root / "target.bundle").read_bytes(),
            expected_manifest=manifest,
            target_run_id=str(run_id),
            target_run_attempt=str(attempt),
            workflow_sha=sha,
        )
        return raw


def kernel_url(raw):
    target = json.loads(contract.validate_untrusted_target(raw).canonical_json)
    return emitter.koji_url(emitter.target_core(target))


def report(message):
    print(message, flush=True)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        try:
            with open(path, "a", encoding="utf-8") as summary:
                print(message, file=summary)
        except OSError:
            print("Could not write the job summary", file=sys.stderr)


def dispatch(api, workflow, inputs):
    try:
        run_id = api.dispatch(workflow, inputs)
    except (subprocess.SubprocessError, OSError, ValueError, AttributeError):
        report(
            f"Dispatch uncertain: check https://github.com/{api.repository}/actions/workflows/{workflow} before starting a new request."
        )
        raise
    report(f"Requested https://github.com/{api.repository}/actions/runs/{run_id}")
    return run_id


def request(api, raw):
    if not repository_matches(api.api(""), PRODUCER):
        raise ValueError("unexpected producer repository")
    branch = api.api("branches/main")
    sha = branch["commit"]["sha"]
    if (
        branch["name"] != "main"
        or branch["protected"] is not True
        or not re.fullmatch(r"[0-9a-f]{40}", sha)
    ):
        raise ValueError("expected protected producer main")
    run_id = dispatch(
        api,
        Path(workflow_path(PRODUCER)).name,
        {
            "target_json": raw.decode("ascii"),
            "kernel_devel_url": kernel_url(raw),
            "dry_run": "false",
            "github_artifact": "true",
        },
    )
    return run_id, sha


def receive(api, run_id, sha, raw, destination):
    target = contract.validate_untrusted_target(raw)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        root = Path(temp)
        artifact(
            api,
            PRODUCER,
            run_id,
            1,
            sha,
            "nvidia-candidate",
            {
                "candidate.tar": contract.MAX_ARCHIVE_BYTES,
                "candidate.bundle": attest.MAX_BUNDLE,
            },
            root,
        )
        path = root / "candidate.tar"
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            stream.seek(0)
            manifest_hash = archives.manifest_hash(stream)
        claims = {
            "schema": 1,
            "target_sha256": target.sha256,
            "repository_id": PRODUCER.repository_id,
            "producer": {
                "repository": PRODUCER.repository,
                "workflow": workflow_path(PRODUCER),
                "commit": sha,
                "run_id": run_id,
                "attempt": 1,
            },
            "archive_size": path.stat().st_size,
            "archive_sha256": digest,
            "manifest_sha256": manifest_hash,
        }
        record = contract.validate_untrusted_record(
            json.dumps(claims, sort_keys=True, separators=(",", ":")).encode(), target
        )
        with archives.private_archive(
            path, target, record, max_size=contract.MAX_ARCHIVE_BYTES
        ) as candidate:
            attest.verify_subject(
                candidate.stream.fileno(),
                (root / "candidate.bundle").read_bytes(),
                repository_id=str(PRODUCER.repository_id),
                workflow=PRODUCER.workflow_ref.split("@")[0],
                workflow_sha=sha,
                run_id=run_id,
                attempt=1,
                name=path.name,
                sha256=candidate.sha256,
            )
        os.link(path, destination)
        return digest


def outputs(**values):
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="ascii") as stream:
        for name, value in values.items():
            if not str(value).isprintable():
                raise ValueError("invalid workflow output")
            print(f"{name}={value}", file=stream)


def main(action):
    env = os.environ
    images = release_chain.GitHub(IMAGES)
    producer = release_chain.GitHub(PRODUCER.repository)
    if action in {"candidate", "request"} and env["GITHUB_RUN_ATTEMPT"] != "1":
        report(
            "Retry stopped: check the destination workflow for an existing run. If there is none, start a fresh request."
        )
        raise ValueError("inspect the original dispatch before starting another run")
    if action == "candidate":
        dispatch(
            images,
            "nvidia-testing-candidate.yml",
            {
                "target_run_id": env["GITHUB_RUN_ID"],
                "target_run_attempt": env["GITHUB_RUN_ATTEMPT"],
                "image_digest": env["IMAGE_DIGEST"],
                "mode": env["MODE"],
            },
        )
    elif action == "target":
        raw = frozen_target(
            images,
            identifier(env["TARGET_RUN_ID"]),
            identifier(env["TARGET_RUN_ATTEMPT"]),
            env["GITHUB_SHA"],
            env["IMAGE_DIGEST"],
        )
        outputs(
            target_json=raw.decode("ascii"),
            kernel_devel_url=kernel_url(raw),
            version=json.loads(raw)["version"],
        )
    elif action == "request":
        run_id, sha = request(producer, env["TARGET_JSON"].encode("ascii"))
        outputs(run_id=run_id, sha=sha, workflow_ref=PRODUCER.workflow_ref)
    elif action == "verify":
        digest = receive(
            producer,
            identifier(env["PRODUCER_RUN_ID"]),
            env["PRODUCER_SHA"],
            env["TARGET_JSON"].encode("ascii"),
            Path(env["SCRATCH"]) / "candidate.tar",
        )
        outputs(archive_sha256=digest)
    elif action == "publish":
        nvidia_testing_publish.validate_bundle_identity(
            feature_id="nvidia-driver",
            version=env["VERSION"],
            kernel=env["KERNEL"],
            bundle_key=env["BUNDLE_KEY"],
            bundle_sha256=env["BUNDLE_SHA256"],
            image_digest=env["IMAGE_DIGEST"],
            revision=identifier(env["REVISION"]) if env["REVISION"] else None,
        )
        if not env["BUNDLE_KEY"].endswith(
            f"/{env['GITHUB_RUN_ID']}/{env['GITHUB_RUN_ATTEMPT']}/nvidia-testing-bundle.tar"
        ):
            report(
                "Retry stopped: check Publish testing feature for the staged bundle. If there is no matching run, dispatch it with the original staging summary."
            )
            raise ValueError("bundle belongs to another staging attempt")
        dispatch(
            images,
            "nvidia-testing-publish.yml",
            {
                "feature_id": "nvidia-driver",
                "bundle_key": env["BUNDLE_KEY"],
                "bundle_sha256": env["BUNDLE_SHA256"],
                "version": env["VERSION"],
                "kernel": env["KERNEL"],
                "image_digest": env["IMAGE_DIGEST"],
                "revision": env["REVISION"],
                "dry_run": "false",
            },
        )
    else:
        raise ValueError("unknown delivery step")


if __name__ == "__main__":
    main(sys.argv[1])
