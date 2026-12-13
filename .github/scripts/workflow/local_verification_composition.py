"""Local verification composition; success does not authorize signing or release.

All three sets of expected identities must be independently authorized by the
caller. This does not inspect image layers or establish kernel contents.
"""

import fcntl
import hashlib
import json
import os
import re
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path

import candidate_oci_snapshot
import hardware_relay_archive
import hardware_relay_contract
import image_candidate_identity
import private_declaration_consumer
import relay_transport as nvidia_relay_consume
import target_attestation_consumer
import testing_feature_policy


def _canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _validate_authenticated_archive(fd, target, expected):
    """Derive consistency hashes only from the sealed, authenticated archive.

    The declaration authenticates the entire archive, not an external manifest
    digest. Producer and target identities remain independently authorized.
    """
    if (
        fcntl.fcntl(fd, hardware_relay_archive.F_GET_SEALS)
        & hardware_relay_archive.SEALS
        != hardware_relay_archive.SEALS
    ):
        raise ValueError("archive is not sealed")
    size = os.fstat(fd).st_size
    if not 0 < size <= hardware_relay_contract.MAX_ARCHIVE_BYTES:
        raise ValueError("invalid archive size")
    header = os.pread(fd, hardware_relay_archive.BLOCK, 0)
    if len(header) != hardware_relay_archive.BLOCK or not re.fullmatch(
        rb"[0-7]{11}\x00", header[124:136]
    ):
        raise ValueError("invalid manifest header")
    manifest_size = int(header[124:135], 8)
    if not 0 < manifest_size <= hardware_relay_contract.MAX_DOCUMENT_BYTES:
        raise ValueError("invalid manifest size")
    manifest = os.pread(fd, manifest_size, hardware_relay_archive.BLOCK)
    if len(manifest) != manifest_size:
        raise ValueError("truncated manifest")
    archive_hash = hashlib.sha256()
    offset = 0
    while offset < size:
        chunk = os.pread(fd, min(hardware_relay_archive.CHUNK, size - offset), offset)
        if not chunk:
            raise ValueError("truncated archive")
        archive_hash.update(chunk)
        offset += len(chunk)
    target_shape = hardware_relay_contract.validate_untrusted_target(_canonical(target))
    record = hardware_relay_contract.validate_untrusted_record(
        _canonical(
            {
                "schema": 1,
                "target_sha256": target_shape.sha256,
                "repository_id": int(expected["repository_id"]),
                "producer": expected["producer"],
                "archive_size": size,
                "archive_sha256": archive_hash.hexdigest(),
                "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            }
        ),
        target_shape,
    )
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), "rb") as stream:
        hardware_relay_archive.validate_archive(
            stream, target_shape, record, feature_id=expected["feature"]
        )
    os.lseek(fd, 0, os.SEEK_SET)
    return target_shape, record


def verify_image_target(
    *,
    candidate,
    signature,
    candidate_bundle,
    index_path,
    manifest_path,
    config_path,
    target_raw,
    target_bundle,
    image_expected,
    target_expected,
):
    if type(target_expected) is not dict or set(target_expected) != {
        "target_run_id",
        "target_run_attempt",
        "workflow_sha",
    }:
        raise ValueError("invalid target expectations")
    target_attestation_consumer.validate_target_expectations(**target_expected)
    candidate_identity = image_candidate_identity.verify_candidate(
        candidate, signature, candidate_bundle, expected=image_expected
    )
    manifest_bytes = candidate_oci_snapshot._read(manifest_path)
    provisional_manifest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
    oci_identity = candidate_oci_snapshot.verify_snapshot(
        index_path,
        manifest_path,
        image_digest=candidate_identity["image_digest"],
        target={"manifest": provisional_manifest},
    )
    verified_target = target_attestation_consumer.verify_target(
        target_raw,
        target_bundle,
        expected_manifest=oci_identity["manifest_digest"],
        **target_expected,
    )
    candidate_oci_snapshot.verify_platform_config(
        manifest_path, config_path, target=verified_target
    )
    return verified_target


def verify_authorized_image_target(admission_id, **evidence):
    if {"image_expected", "target_expected"} & evidence.keys():
        raise ValueError("expectations cannot be supplied by evidence")
    image_expected, target_expected, _ = testing_feature_policy.admission_for(
        admission_id
    )
    return verify_image_target(
        image_expected=image_expected, target_expected=target_expected, **evidence
    )


def verify_local(
    *,
    candidate,
    signature,
    candidate_bundle,
    index_path,
    manifest_path,
    config_path,
    target_raw,
    target_bundle,
    private_path,
    image_expected,
    target_expected,
    producer_expected,
):
    if type(producer_expected) is not dict or set(producer_expected) != {
        "repository_id",
        "producer",
        "feature",
        "source_ref",
        "workflow_uri",
    }:
        raise ValueError("invalid producer expectations")
    private_declaration_consumer.producer_expectations(producer_expected)
    testing_feature_policy.require_producer(
        producer_expected["feature"],
        {
            "repository_id": producer_expected["repository_id"],
            "repository": producer_expected["producer"]["repository"],
            "workflow_ref": producer_expected["workflow_uri"].removeprefix(
                "https://github.com/"
            ),
        },
    )
    verified_target = verify_image_target(
        candidate=candidate,
        signature=signature,
        candidate_bundle=candidate_bundle,
        index_path=index_path,
        manifest_path=manifest_path,
        config_path=config_path,
        target_raw=target_raw,
        target_bundle=target_bundle,
        image_expected=image_expected,
        target_expected=target_expected,
    )
    result = private_declaration_consumer.consume(
        private_path, {**producer_expected, "target": verified_target}
    )
    fd = result["archive_fd"]
    try:
        if type(fd) is not int or result["feature"] != producer_expected["feature"]:
            raise ValueError("invalid private consumer result")
        target_shape, record_shape = _validate_authenticated_archive(
            fd, verified_target, producer_expected
        )
        return {**result, "target_shape": target_shape, "record_shape": record_shape}
    except BaseException:
        if type(fd) is int:
            os.close(fd)
        raise


@contextmanager
def open_verified_local(**evidence):
    result = verify_local(**evidence)
    fd = result["archive_fd"]
    try:
        yield result
    finally:
        os.close(fd)


@contextmanager
def open_local_archive(**evidence):
    with open_verified_local(**evidence) as result:
        fd = result["archive_fd"]
        with (
            os.fdopen(os.dup(fd), "rb") as stream,
            tarfile.open(fileobj=stream, mode="r:") as archive,
        ):
            yield archive


@contextmanager
def open_verified_relay(client, *, producer_expected, **evidence):
    if type(producer_expected) is not dict or set(producer_expected) != {
        "repository_id",
        "producer",
        "feature",
        "source_ref",
        "workflow_uri",
    }:
        raise ValueError("invalid producer expectations")
    private_declaration_consumer.producer_expectations(producer_expected)
    producer = producer_expected["producer"]
    private_declaration_consumer.identity(
        producer, private_declaration_consumer.PRODUCER
    )
    repository_id = producer_expected["repository_id"]
    nvidia_relay_consume.identifier(repository_id)
    workflow_ref = f"{producer['repository']}/{producer['workflow']}@{producer_expected['source_ref']}"
    if producer_expected["workflow_uri"] != "https://github.com/" + workflow_ref:
        raise ValueError("invalid producer workflow")
    testing_feature_policy.require_producer(
        producer_expected["feature"],
        {
            "repository_id": repository_id,
            "repository": producer["repository"],
            "workflow_ref": workflow_ref,
        },
    )
    expected = {
        "repository_id": repository_id,
        "repository": producer["repository"],
        "workflow_ref": workflow_ref,
        "ref": producer_expected["source_ref"],
        "sha": producer["commit"],
        "run_id": str(producer["run_id"]),
        "run_attempt": str(producer["attempt"]),
    }
    for name in ("run_id", "run_attempt"):
        nvidia_relay_consume.identifier(expected[name])
    image_fields = (
        "candidate",
        "signature",
        "candidate_bundle",
        "index_path",
        "manifest_path",
        "config_path",
        "target_raw",
        "target_bundle",
        "image_expected",
        "target_expected",
    )
    verify_image_target(
        **{name: evidence[name] for name in image_fields if name in evidence}
    )
    prefix = f"private-envelopes/v1/{repository_id}/{expected['run_id']}/{expected['run_attempt']}"
    key = prefix + "/candidate.tar"
    receipt = nvidia_relay_consume.fetch_receipt(client, prefix + "/receipt.json")
    nvidia_relay_consume.validate_receipt(
        receipt, expected, key, private_declaration_consumer.ENVELOPE_LIMIT
    )
    with tempfile.TemporaryDirectory(prefix="private-relay-") as directory:
        path = Path(directory) / "envelope.tar"
        nvidia_relay_consume.fetch_archive(client, key, path, receipt, None)
        with open_verified_local(
            **evidence, producer_expected=producer_expected, private_path=path
        ) as result:
            yield result


@contextmanager
def open_relay_archive(client, *, producer_expected, **evidence):
    with (
        open_verified_relay(
            client, producer_expected=producer_expected, **evidence
        ) as result,
        os.fdopen(os.dup(result["archive_fd"]), "rb") as stream,
        tarfile.open(fileobj=stream, mode="r:") as archive,
    ):
        yield archive


@contextmanager
def open_authorized_relay(client, *, admission_id, **evidence):
    if {"image_expected", "target_expected", "producer_expected"} & evidence.keys():
        raise ValueError("expectations cannot be supplied by evidence")
    image_expected, target_expected, producer_expected = (
        testing_feature_policy.admission_for(admission_id)
    )
    with open_verified_relay(
        client,
        image_expected=image_expected,
        target_expected=target_expected,
        producer_expected=producer_expected,
        **evidence,
    ) as result:
        yield result


def require_signing_gate():
    raise ValueError("signing disabled pending independent gate")
