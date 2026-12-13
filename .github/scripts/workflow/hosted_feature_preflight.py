import argparse
import os
from contextlib import ExitStack
from pathlib import Path

import hardware_relay_contract
import image_candidate_identity
import local_verification_composition
import relay_transport as nvidia_relay_consume
import target_attestation_consumer
import testing_feature_policy

FILES = (
    "candidate.json",
    "candidate.json.sig",
    "candidate.bundle",
    "index.json",
    "manifest.json",
    "config.json",
    "target.json",
    "target.bundle",
)

SOURCES = {
    "candidate": ("candidate.json", "candidate.json.sig"),
    "attestation": ("candidate.bundle",),
    "target": ("target.json", "target.bundle"),
    "oci": ("index.json", "manifest.json", "config.json"),
}


def artifact_coordinates(admission_id):
    image, target, _ = testing_feature_policy.admission_for(admission_id)
    coordinates = {
        "image_run_id": str(image["run_id"]),
        "image_attempt": str(image["run_attempt"]),
        "target_run_id": str(target["target_run_id"]),
        "target_attempt": str(target["target_run_attempt"]),
    }
    for value in coordinates.values():
        nvidia_relay_consume.identifier(value)
    return coordinates


def assemble(output, *, candidate, attestation, target, oci):
    sources = {
        "candidate": candidate,
        "attestation": attestation,
        "target": target,
        "oci": oci,
    }
    with ExitStack() as stack:
        directories = {}
        for group, path in sources.items():
            fd = os.open(
                path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
            stack.callback(os.close, fd)
            directories[group] = fd
        inputs = {
            name: image_candidate_identity._read(
                name, image_candidate_identity.MAX_DOCUMENT, dir_fd=directories[group]
            )
            for group, names in SOURCES.items()
            for name in names
        }
    root = Path(output)
    root.mkdir(mode=0o700)
    created = []
    try:
        for name, data in inputs.items():
            path = root / name
            fd = os.open(
                path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600
            )
            created.append(path)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
    except BaseException:
        for path in created:
            path.unlink()
        root.rmdir()
        raise


def _validated_admission(admission_id):
    image, target_expected, producer = testing_feature_policy.admission_for(
        admission_id
    )
    image_candidate_identity._expectations(image)
    target_attestation_consumer.validate_target_expectations(**target_expected)
    local_verification_composition.private_declaration_consumer.producer_expectations(
        producer
    )
    return image, target_expected, producer


def evidence_for(admission_id, directory):
    _validated_admission(admission_id)
    root = Path(directory)
    target = image_candidate_identity._read(
        root / "target.json", hardware_relay_contract.MAX_DOCUMENT_BYTES
    )
    bundle = image_candidate_identity._read(
        root / "target.bundle", target_attestation_consumer.MAX_BUNDLE
    )
    return {
        "candidate": root / "candidate.json",
        "signature": root / "candidate.json.sig",
        "candidate_bundle": root / "candidate.bundle",
        "index_path": root / "index.json",
        "manifest_path": root / "manifest.json",
        "config_path": root / "config.json",
        "target_raw": target,
        "target_bundle": bundle,
    }


def verify(admission_id, directory):
    evidence = evidence_for(admission_id, directory)
    return local_verification_composition.verify_authorized_image_target(
        admission_id, **evidence
    )


def verify_producer(admission_id, directory, client):
    evidence = evidence_for(admission_id, directory)
    with local_verification_composition.open_authorized_relay(
        client, admission_id=admission_id, **evidence
    ):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--admission-id", required=True)
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--producer", action="store_true")
    parser.add_argument("--select-artifacts", action="store_true")
    parser.add_argument("--assemble", action="store_true")
    args = parser.parse_args()
    if sum((args.producer, args.select_artifacts, args.assemble)) > 1:
        parser.error("select only one operation")
    if args.select_artifacts:
        _validated_admission(args.admission_id)
        coordinates = artifact_coordinates(args.admission_id)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.writelines(
                f"{name}={value}\n" for name, value in coordinates.items()
            )
    elif args.assemble:
        _validated_admission(args.admission_id)
        root = Path(args.evidence_dir)
        assemble(root / "assembled", **{name: root / name for name in SOURCES})
    elif args.producer:
        _validated_admission(args.admission_id)
        verify_producer(
            args.admission_id, args.evidence_dir, nvidia_relay_consume.R2(os.environ)
        )
    else:
        verify(args.admission_id, args.evidence_dir)


if __name__ == "__main__":
    main()
