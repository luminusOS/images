"""Assemble an offline NVIDIA pair from independently authorized inputs.

Relay and receipt validation establish consistency, not provenance. Callers
must authenticate the expectations and the relay record independently.
Concurrent I/O failures during cleanup and rollback can leave temporary files
or a published bundle behind; SIGKILL or power loss can also prevent cleanup.
"""

import hashlib
import os
import shutil
import signal
import tarfile
import tempfile
from pathlib import Path

import hardware_relay_archive as relay
import hardware_relay_contract as contract
import m20_candidate_receipt as receipt
import nvidia_early as early
import nvidia_module_signer as signer
import nvidia_pair_manifest as pair

RUNTIME = f"nvidia-runtime-{early.DRIVER}.tar.gz"
FIRMWARE = f"nvidia-firmware-ga10x-{early.DRIVER}.tar.gz"
SOURCE = "source-and-notices.tar.gz"


def _private_file(path):
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        raise


def _copy(source, destination, limit):
    stream, size = early.open_regular(source, limit)
    digest = hashlib.sha256()
    copied = 0
    with stream, _private_file(destination) as output:
        while chunk := stream.read(1024 * 1024):
            copied += len(chunk)
            if copied > size:
                raise ValueError("input changed during copy")
            digest.update(chunk)
            output.write(chunk)
        if copied != size:
            raise ValueError("input changed during copy")
    return digest.hexdigest()


def build(
    *,
    archive,
    target,
    record,
    receipt_raw,
    expected_receipt,
    expected_version,
    runtime,
    expected_runtime_sha256,
    source,
    output,
    sign_file,
    key,
    cert,
    modinfo=None,
):
    output = Path(output)
    if not isinstance(expected_version, str) or not pair.VERSION_RE.fullmatch(
        expected_version
    ):
        raise ValueError("invalid expected version")
    if not isinstance(expected_runtime_sha256, str) or not early.SHA256_RE.fullmatch(
        expected_runtime_sha256
    ):
        raise ValueError("invalid expected runtime digest")
    identity = receipt.require_receipt(receipt_raw, expected=expected_receipt)
    if identity["platform"] != "linux/amd64":
        raise ValueError("unsupported platform")
    kernel = identity["kernel"]["release"]
    scratch = None
    staged = None
    published = False
    complete = False
    previous = signal.getsignal(signal.SIGTERM)

    def terminate(signum, _frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise InterruptedError(f"signal {signum}")

    signal.signal(signal.SIGTERM, terminate)
    try:
        with early.sigterm_blocked():
            scratch = Path(
                tempfile.mkdtemp(prefix=".nvidia-pipeline-", dir=output.parent)
            )
            scratch.chmod(0o700)
            staged = Path(tempfile.mkdtemp(prefix=".nvidia-stage-", dir=output.parent))
            staged.chmod(0o700)
        modules = scratch / "unsigned"
        modules.mkdir(mode=0o700)
        modules.chmod(0o700)
        with (
            relay.private_archive(
                archive, target, record, max_size=contract.MAX_ARCHIVE_BYTES
            ) as private,
            tarfile.open(fileobj=private.stream, mode="r:") as tar,
        ):
            candidate = contract.validate_untrusted_manifest(
                tar.extractfile("candidate.json").read(), target, record
            )
            target_data = candidate["target"]
            if (
                target_data["kernel"] != kernel
                or target_data["version"] != expected_version
                or target_data["manifest"] != identity["manifest_digest"]
                or target_data["kernel_devel_sha256"]
                != identity["kernel_devel"]["sha256"]
            ):
                raise ValueError("candidate identity mismatch")
            for name in (*signer.MODULES, FIRMWARE):
                destination = (
                    modules / name if name in signer.MODULES else scratch / name
                )
                with (
                    tar.extractfile(name) as input_stream,
                    _private_file(destination) as out,
                ):
                    shutil.copyfileobj(input_stream, out, 1024 * 1024)
        signed = scratch / "signed"
        signed_receipt = signer.sign_modules(
            source=modules,
            output=signed,
            sign_file=sign_file,
            key=key,
            cert=cert,
            kernel=kernel,
            modinfo=modinfo,
        )
        signed_hashes = {
            name: data["signed_sha256"]
            for name, data in signed_receipt["modules"].items()
        }
        early.build(signed, scratch / FIRMWARE, kernel, staged / "early.cpio.gz")
        early.verify_early_cpio_gz(
            staged / "early.cpio.gz",
            expected_kernel_release=kernel,
            expected_module_sha256=signed_hashes,
        )
        if (
            _copy(runtime, staged / "runtime.raw", pair.RUNTIME_LIMIT)
            != expected_runtime_sha256
        ):
            raise ValueError("runtime digest mismatch")
        if (
            _copy(source, staged / SOURCE, pair.SOURCE_LIMIT)
            != candidate["files"][SOURCE]["sha256"]
        ):
            raise ValueError("source digest mismatch")
        manifest = pair.build_pair_manifest(
            staged,
            version=expected_version,
            kernel_release=kernel,
            expected_module_sha256=signed_hashes,
        )
        manifest_path = staged / "pair-manifest.json"
        pair.write_pair_manifest(manifest, manifest_path)
        manifest_sha = hashlib.sha256(pair.manifest_bytes(manifest)).hexdigest()
        pair.verify_pair_bundle(
            manifest_path,
            staged,
            expected_manifest_sha256=manifest_sha,
            expected_version=expected_version,
            expected_kernel_release=kernel,
            expected_module_sha256=signed_hashes,
        )
        result = {
            **signed_receipt,
            "manifest_sha256": manifest_sha,
            "artifacts": {key: manifest[key]["sha256"] for key in pair.DEFAULT_NAMES},
        }
        shutil.rmtree(scratch)
        scratch = None
        with early.sigterm_blocked():
            if signal.SIGTERM in signal.sigpending():
                raise InterruptedError("SIGTERM before publication")
            signer._rename_noreplace(staged, output)
            published = True
            if signal.SIGTERM in signal.sigpending():
                raise InterruptedError("SIGTERM during publication")
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            pair.verify_pair_bundle(
                output / "pair-manifest.json",
                output,
                expected_manifest_sha256=manifest_sha,
                expected_version=expected_version,
                expected_kernel_release=kernel,
                expected_module_sha256=signed_hashes,
            )
            early.sync_directory(output.parent)
        complete = True
        return result
    finally:
        with early.sigterm_blocked():
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            try:
                try:
                    if published and not complete:
                        shutil.rmtree(output)
                finally:
                    try:
                        if scratch is not None and scratch.exists():
                            shutil.rmtree(scratch)
                    finally:
                        if not published and staged is not None and staged.exists():
                            shutil.rmtree(staged)
            finally:
                signal.signal(signal.SIGTERM, previous)
