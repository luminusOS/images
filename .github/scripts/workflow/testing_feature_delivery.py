import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

import hardware_relay_contract as contract
import image_candidate_identity
import nvidia_testing_publish as storage
import testing_feature_policy as policy
import testing_feature_publication as publication


def approved_files(env, root, digest, staging=None):
    path = root / "candidate.json"
    if staging:
        client, prefix = staging
        if (
            storage.get_object(
                client, f"{prefix}/candidate.json", contract.MAX_DOCUMENT_BYTES, path
            )
            != digest
        ):
            raise ValueError("missing or mismatched staged manifest")
    raw = image_candidate_identity._read(path, contract.MAX_DOCUMENT_BYTES)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("manifest differs from publication policy")
    manifest = contract.validate_manifest_contents(raw, feature_id=env["FEATURE_ID"])
    _, _, expected = policy.admission_for(env["ADMISSION_ID"])
    if manifest["producer"] != expected["producer"]:
        raise ValueError("manifest differs from approved producer")
    publication.check_target(env, manifest["target"])
    hashes = {}
    for name, claim in manifest["files"].items():
        path = root / name
        if staging:
            if (
                storage.get_object(client, f"{prefix}/{name}", claim["size"], path)
                != claim["sha256"]
                or path.stat().st_size != claim["size"]
            ):
                raise ValueError("missing or mismatched staged payload")
        else:
            info = path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_size != claim["size"]
                or storage.file_hash(path) != claim["sha256"]
            ):
                raise ValueError("payload differs from approved manifest")
        hashes[name] = claim["sha256"]
    hashes["candidate.json"] = digest
    return manifest, hashes


def upload(client, prefix, root, hashes):
    missing = []
    for name, digest in hashes.items():
        key = f"{prefix}/{name}"
        current = storage.get_object(client, key, (root / name).stat().st_size)
        if current is None:
            missing.append(name)
        elif current != digest:
            raise ValueError("immutable object conflict")
    for name in missing:
        storage.put_object(
            client, f"{prefix}/{name}", root / name, storage.content_type(name)
        )


def deliver(env, work, *, publish):
    if publication.select(env) != "feature":
        raise ValueError("expected an approved publication")
    feature = env["FEATURE_ID"]
    digest = policy.publication_for(env["ADMISSION_ID"])
    prefix = f"features/testing/{feature}/{digest}"
    staging = storage.client("FEATURE_STAGING_R2_", "luminusos-testing-features")
    if not publish:
        root = work / "outgoing"
        _, hashes = approved_files(env, root, digest)
        upload(staging, prefix, root, hashes)
        return

    root = work / "incoming"
    root.mkdir(mode=0o700)
    manifest, hashes = approved_files(env, root, digest, (staging, prefix))
    public = storage.client("R2_", "luminus-downloads")
    upload(public, prefix, root, hashes)
    return {
        "schema": 1,
        "channel": "testing",
        "dry_run": False,
        "feature_id": feature,
        "admission_id": env["ADMISSION_ID"],
        "manifest_sha256": digest,
        "target": manifest["target"],
        "producer": manifest["producer"],
        "objects": [
            {
                "key": f"{prefix}/{name}",
                "url": f"https://download.luminusos.org/{prefix}/{name}",
                "sha256": checksum,
            }
            for name, checksum in hashes.items()
        ],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("stage", "publish"))
    args = parser.parse_args()
    work = Path(os.environ["RUNNER_TEMP"]) / "feature-evidence"
    if args.action == "stage":
        deliver(os.environ, work, publish=False)
    else:
        work.mkdir(mode=0o700)
        receipt = deliver(os.environ, work, publish=True)
        (work / "receipt.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n"
        )


if __name__ == "__main__":
    main()
