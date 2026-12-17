import argparse
import json
import os
import re
import resource
import shutil
import subprocess
import tarfile
from contextlib import contextmanager
from pathlib import Path

import candidate_oci_snapshot as oci
import feature_boot_evidence
import hardware_relay_contract as contract
import hosted_feature_preflight as preflight
import local_verification_composition as verification
import relay_transport
import release_pipeline
import testing_feature_policy as policy
import testing_snapshot


def select(env):
    feature = env["FEATURE_ID"]
    admission = env["ADMISSION_ID"]
    policy.producer_for(feature)
    for name, key in (
        ("version", "VERSION"),
        ("manifest", "IMAGE_DIGEST"),
        ("kernel", "KERNEL"),
    ):
        if not re.fullmatch(contract.TARGET[name], env[key], re.ASCII):
            raise ValueError("invalid target identity")
    if ".." in env["KERNEL"] or env["DRY_RUN"] not in ("true", "false"):
        raise ValueError("invalid dispatch")
    if not admission:
        if feature != "nvidia-driver":
            raise ValueError("expected an approved admission")
        from nvidia_testing_publish import validate_bundle_identity

        revision = env["REVISION"]
        if revision and not re.fullmatch(r"[1-9][0-9]{0,5}", revision):
            raise ValueError("invalid revision")
        validate_bundle_identity(
            feature_id=feature,
            version=env["VERSION"],
            kernel=env["KERNEL"],
            bundle_key=env["BUNDLE_KEY"],
            bundle_sha256=env["BUNDLE_SHA256"],
            image_digest=env["IMAGE_DIGEST"],
            revision=int(revision) if revision else None,
        )
        return "nvidia"
    if any(env[k] for k in ("BUNDLE_KEY", "BUNDLE_SHA256", "REVISION")):
        raise ValueError("an admission cannot specify a bundle or revision")
    image, _, producer = preflight.validated_admission(admission)
    if producer["feature"] != feature:
        raise ValueError("feature differs from admission")
    if (
        image["repository"] != testing_snapshot.REPOSITORY
        or image["repository_id"] != str(testing_snapshot.REPOSITORY_ID)
        or image["source_ref"] != "refs/heads/main"
        or image["workflow"] != testing_snapshot.WORKFLOW
    ):
        raise ValueError("unexpected image producer")
    if env["DRY_RUN"] == "true":
        return "preview"
    policy.publication_for(admission)
    return "feature"


def limit_metadata():
    resource.setrlimit(resource.RLIMIT_FSIZE, (oci.MAX_DOCUMENT, oci.MAX_DOCUMENT))


def inspect_oci(path, digest, *, config=False):
    args = ["skopeo", "inspect", "--raw"]
    if config:
        args.append("--config")
    with path.open("xb") as stream:
        subprocess.run(
            [*args, f"docker://ghcr.io/luminusos/luminusos-candidates@{digest}"],
            check=True,
            timeout=90,
            stdout=stream,
            stdin=subprocess.DEVNULL,
            preexec_fn=limit_metadata,
        )


def download_oci(root, index, manifest):
    root.mkdir(mode=0o700)
    candidate = root / "workstation-oci.json"
    inspect_oci(candidate, index)
    selected = feature_boot_evidence.platform_manifest(root, index)
    if selected != manifest:
        raise ValueError("dispatch differs from approved platform")
    candidate.rename(root / "index.json")
    inspect_oci(root / "manifest.json", selected)
    oci.verify_snapshot(
        root / "index.json",
        root / "manifest.json",
        image_digest=index,
        target={"manifest": manifest},
    )
    inspect_oci(root / "config.json", manifest, config=True)


def download_evidence(env, work):
    if select(env) not in ("preview", "feature"):
        raise ValueError("expected an approved admission")
    image, target, _ = policy.admission_for(env["ADMISSION_ID"])
    run, attempt = image["run_id"], image["run_attempt"]
    target_run = int(target["target_run_id"])
    target_attempt = target["target_run_attempt"]
    image_dir = work / "image"
    release_pipeline.download(
        image["repository"],
        run,
        f"testing-feature-attestation-{run}-{attempt}",
        image_dir,
    )
    release_pipeline.download(
        image["repository"],
        target_run,
        f"testing-feature-target-{target_run}-{target_attempt}",
        work / "target",
    )
    download_oci(work / "oci", image["image_digest"], env["IMAGE_DIGEST"])
    root = work / "assembled"
    preflight.assemble(
        root,
        candidate=image_dir,
        attestation=image_dir,
        target=work / "target",
        oci=work / "oci",
    )
    return root


def check_target(env, target):
    if (
        target["manifest"] != env["IMAGE_DIGEST"]
        or target["version"] != env["VERSION"]
        or target["kernel"] != env["KERNEL"]
    ):
        raise ValueError("dispatch differs from target")


@contextmanager
def verified_feature(env, root):
    admission = env["ADMISSION_ID"]
    evidence = preflight.evidence_for(admission, root)
    target = json.loads(
        contract.validate_untrusted_target(evidence["target_raw"]).canonical_json
    )
    check_target(env, target)
    client = relay_transport.R2(env)
    with verification.open_authorized_relay(
        client, admission_id=admission, **evidence
    ) as result:
        if (
            result["feature"] != env["FEATURE_ID"]
            or json.loads(result["target_shape"].canonical_json) != target
        ):
            raise ValueError("authenticated identity mismatch")
        yield result["archive_fd"], json.loads(result["record_shape"].canonical_json)


def preview(env, root):
    if select(env) != "preview":
        raise ValueError("expected a read-only admission")
    with verified_feature(env, root) as (_, record):
        return {
            "feature_id": env["FEATURE_ID"],
            "admission_id": env["ADMISSION_ID"],
            "dry_run": True,
            "target_sha256": record["target_sha256"],
            "archive_sha256": record["archive_sha256"],
            "manifest_sha256": record["manifest_sha256"],
        }


def prepare(env, root, output):
    if select(env) != "feature":
        raise ValueError("expected an approved publication")
    digest = policy.publication_for(env["ADMISSION_ID"])
    files = policy.producer_for(env["FEATURE_ID"]).archive_files
    with verified_feature(env, root) as (fd, record):
        if record["manifest_sha256"] != digest:
            raise ValueError("manifest differs from publication policy")
        output.mkdir(mode=0o700)
        with (
            os.fdopen(os.dup(fd), "rb") as stream,
            tarfile.open(fileobj=stream, mode="r:") as archive,
        ):
            for name in ("candidate.json", *files):
                member = archive.next()
                if member is None or member.name != name or not member.isfile():
                    raise ValueError("unexpected feature archive member")
                with (
                    archive.extractfile(member) as source,
                    (output / name).open("xb") as dest,
                ):
                    shutil.copyfileobj(source, dest)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("select", "download", "preview", "prepare"))
    args = parser.parse_args()
    if args.action == "select":
        route = select(os.environ)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print(f"route={route}", file=output)
        return
    work = Path(os.environ["RUNNER_TEMP"]) / "feature-evidence"
    if args.action == "download":
        work.mkdir(mode=0o700)
        download_evidence(os.environ, work)
    else:
        env = dict(os.environ)
        for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            os.environ.pop(name, None)
        if args.action == "preview":
            print(json.dumps(preview(env, work / "assembled"), sort_keys=True))
        else:
            prepare(env, work / "assembled", work / "outgoing")


if __name__ == "__main__":
    main()
