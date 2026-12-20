import os
import re
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class Producer:
    repository_id: int
    repository: str
    workflow_ref: str
    archive_files: tuple[str, ...] = ()
    manifest_schema: int = 2


@dataclass(frozen=True)
class Admission:
    image_repository: str
    image_repository_id: str
    image_workflow: str
    image_source_sha: str
    image_source_ref: str
    image_run_id: int
    image_run_attempt: int
    image_digest: str
    candidate_key_sha256: str
    target_run_id: str
    target_run_attempt: str
    target_workflow_sha: str
    feature_id: str
    producer_commit: str
    producer_run_id: int
    producer_attempt: int


ADMISSIONS = {
    "snapd-50557676790-1": Admission(
        image_repository="luminusOS/images",
        image_repository_id="1118572971",
        image_workflow=".github/workflows/testing-feature-candidate.yml",
        image_source_sha="b4c15ad84245267b7cbb6b32b548f755e97d7884",
        image_source_ref="refs/heads/main",
        image_run_id=50073010371,
        image_run_attempt=2,
        image_digest="sha256:00668a31215d6ccd05ee9dbc5613e12e7b9e6aa7824347d4a972eaf20488be88",
        candidate_key_sha256="22ef08c90ac10e8a4d6d7e22e1ec5abf205b113a9d8bd0696d84c31f7d452d26",
        target_run_id="50081777409",
        target_run_attempt="1",
        target_workflow_sha="b4c15ad84245267b7cbb6b32b548f755e97d7884",
        feature_id="snapd",
        producer_commit="b25fe6e38aa8d3321a19ce88d699601141878cd0",
        producer_run_id=50557676790,
        producer_attempt=1,
    ),
}
PUBLICATIONS: dict[str, str] = {}


def admission_for(name):
    if type(name) is not str or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
        raise ValueError("invalid admission ID")
    try:
        admission = ADMISSIONS[name]
    except KeyError as error:
        raise ValueError("unapproved admission ID") from error
    if type(admission) is not Admission:
        raise ValueError("invalid admission policy")
    image = {
        "repository": admission.image_repository,
        "repository_id": admission.image_repository_id,
        "workflow": admission.image_workflow,
        "source_sha": admission.image_source_sha,
        "source_ref": admission.image_source_ref,
        "run_id": admission.image_run_id,
        "run_attempt": admission.image_run_attempt,
        "image_digest": admission.image_digest,
        "candidate_key_sha256": admission.candidate_key_sha256,
    }
    target = {
        "target_run_id": admission.target_run_id,
        "target_run_attempt": admission.target_run_attempt,
        "workflow_sha": admission.target_workflow_sha,
    }
    policy = producer_for(admission.feature_id)
    workflow_ref = policy.workflow_ref
    workflow, source_ref = workflow_ref.removeprefix(policy.repository + "/").rsplit(
        "@", 1
    )
    producer = {
        "repository_id": str(policy.repository_id),
        "producer": {
            "repository": policy.repository,
            "workflow": workflow,
            "commit": admission.producer_commit,
            "run_id": admission.producer_run_id,
            "attempt": admission.producer_attempt,
        },
        "feature": admission.feature_id,
        "source_ref": source_ref,
        "workflow_uri": "https://github.com/" + workflow_ref,
    }
    return image, target, producer


NVIDIA_FILES = (
    "nvidia.ko",
    "nvidia-drm.ko",
    "nvidia-modeset.ko",
    "nvidia-uvm.ko",
    "nvidia-runtime-620.70.06.tar.gz",
    "nvidia-firmware-ga10x-620.70.06.tar.gz",
    "source-and-notices.tar.gz",
)

PRODUCERS = {
    "nvidia-driver": Producer(
        repository_id=1474434141,
        repository="luminusOS/system-extensions",
        workflow_ref=(
            "luminusOS/system-extensions/"
            ".github/workflows/nvidia-open-handoff.yml@refs/heads/main"
        ),
        archive_files=NVIDIA_FILES,
        manifest_schema=1,
    ),
    "snapd": Producer(
        repository_id=1474434141,
        repository="luminusOS/system-extensions",
        workflow_ref=(
            "luminusOS/system-extensions/"
            ".github/workflows/feature-handoff.yml@refs/heads/main"
        ),
        archive_files=("inventory.json", "luminusos-snapd.raw", "snappy.pp.bz2"),
    ),
}


def producer_for(feature_id):
    if not isinstance(feature_id, str) or not re.fullmatch(
        r"[a-z0-9]+(?:-[a-z0-9]+)*", feature_id
    ):
        raise ValueError("invalid feature ID")
    try:
        return PRODUCERS[feature_id]
    except (KeyError, TypeError) as error:
        raise ValueError("unapproved feature ID") from error


def publication_for(admission_id):
    _, _, identity = admission_for(admission_id)
    feature = identity["feature"]
    producer = producer_for(feature)
    digest = PUBLICATIONS.get(admission_id)
    if type(digest) is not str or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("unapproved publication manifest")
    if feature == "nvidia-driver" or producer.manifest_schema != 2:
        raise ValueError("publication requires a schema 2 feature")
    names = producer.archive_files
    if (
        type(names) is not tuple
        or not 0 < len(names) <= 64
        or any(
            type(name) is not str
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", name)
            or name == "candidate.json"
            for name in names
        )
        or tuple(sorted(set(names))) != names
    ):
        raise ValueError("invalid public feature filenames")
    return digest


def require_workflow(feature_id, workflow_ref):
    if workflow_ref != producer_for(feature_id).workflow_ref:
        raise ValueError("producer workflow does not match feature policy")


def require_producer(feature_id, identity):
    producer = producer_for(feature_id)
    if (
        identity.get("repository_id") != str(producer.repository_id)
        or identity.get("repository") != producer.repository
        or identity.get("workflow_ref") != producer.workflow_ref
    ):
        raise ValueError("producer identity does not match feature policy")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("expected feature ID")
    require_workflow(sys.argv[1], os.environ["PRODUCER_WORKFLOW_REF"])
    producer = producer_for(sys.argv[1])
    print(f"{producer.repository_id}\t{producer.repository}")
