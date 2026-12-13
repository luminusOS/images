"""Experimental local consumer. A successful result is not release authorization."""

import fcntl
import hashlib
import importlib.util
import json
import os
import re
import resource
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path

import hardware_relay_archive
import hardware_relay_contract

spec = importlib.util.spec_from_file_location(
    "verified_attestation_policy",
    Path(__file__).with_name("verified_attestation_policy.py"),
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

PAYLOAD_LIMIT = hardware_relay_contract.MAX_ARCHIVE_BYTES
DOCUMENT_LIMIT = 16 << 10
BUNDLE_LIMIT = 4 << 20
ENVELOPE_LIMIT = (
    (PAYLOAD_LIMIT + DOCUMENT_LIMIT + BUNDLE_LIMIT + 3 * 512 + 1024 + 10239)
    // 10240
    * 10240
)
PRODUCER = {
    "repository": r"[\w.-]+/[\w.-]+",
    "commit": r"[0-9a-f]{40}",
    "workflow": r"\.github/workflows/[\w.-]+\.ya?ml",
    "run_id": None,
    "attempt": None,
}
TARGET = {
    "version": r"(?:[0-9]+\.[0-9]{8}\.[0-9]+|45\.[0-9a-f]{12})",
    "manifest": r"sha256:[0-9a-f]{64}",
    "architecture": r"[a-z0-9_]+",
    "kernel": r"[A-Za-z0-9][A-Za-z0-9._+-]*",
    "kernel_devel_sha256": r"[0-9a-f]{64}",
}


def identity(value, fields):
    if type(value) is not dict or value.keys() != fields.keys():
        raise ValueError("invalid identity")
    for name, pattern in fields.items():
        item = value[name]
        if pattern is None:
            valid = (
                type(item) is int and 0 < item <= hardware_relay_contract.MAX_GITHUB_ID
            )
        else:
            valid = type(item) is str and re.fullmatch(pattern, item, re.ASCII)
        if not valid:
            raise ValueError("invalid identity")


def producer_expectations(expected):
    if type(expected) is not dict or expected.keys() != {
        "repository_id",
        "producer",
        "feature",
        "source_ref",
        "workflow_uri",
    }:
        raise ValueError("invalid expectations")
    identity(expected["producer"], PRODUCER)
    producer = expected["producer"]
    if (
        type(expected["repository_id"]) is not str
        or not re.fullmatch(r"[1-9][0-9]*", expected["repository_id"])
        or type(expected["feature"]) is not str
        or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", expected["feature"])
        or type(expected["source_ref"]) is not str
        or not re.fullmatch(r"refs/[A-Za-z0-9._/-]+", expected["source_ref"])
        or expected["workflow_uri"]
        != f"https://github.com/{producer['repository']}/{producer['workflow']}@{expected['source_ref']}"
        or not policy._valid_workflow_uri(expected["workflow_uri"])
    ):
        raise ValueError("invalid expectations")


def expectations(expected):
    if type(expected) is not dict or "target" not in expected:
        raise ValueError("invalid expectations")
    producer_expectations(
        {key: value for key, value in expected.items() if key != "target"}
    )
    identity(expected["target"], TARGET)


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def declaration(data, expected):
    def reject_constant(_value):
        raise ValueError("invalid JSON")

    try:
        value = json.loads(
            data, object_pairs_hook=unique, parse_constant=reject_constant
        )
        if type(value) is not dict or value.keys() != {
            "version",
            "nonce",
            "feature",
            "archive",
            "producer",
            "target",
        }:
            raise ValueError("invalid declaration")
        archive = value["archive"]
        if (
            type(value["version"]) is not int
            or value["version"] != 1
            or type(value["nonce"]) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", value["nonce"])
            or value["feature"] != expected["feature"]
            or value["producer"] != expected["producer"]
            or value["target"] != expected["target"]
            or type(archive) is not dict
            or archive.keys() != {"sha256", "size"}
            or type(archive["sha256"]) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", archive["sha256"])
            or type(archive["size"]) is not int
            or not 0 < archive["size"] <= PAYLOAD_LIMIT
            or archive["size"] % 10240
        ):
            raise ValueError("invalid declaration")
        identity(value["producer"], PRODUCER)
        identity(value["target"], TARGET)
        return value
    except (UnicodeError, RecursionError, TypeError, KeyError) as exc:
        raise ValueError("invalid declaration") from exc


def sealed_fd():
    return os.memfd_create("private-consumer", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)


def seal(fd):
    fcntl.fcntl(
        fd,
        hardware_relay_archive.F_ADD_SEALS,
        hardware_relay_archive.SEALS,
    )
    if (
        fcntl.fcntl(fd, hardware_relay_archive.F_GET_SEALS)
        & hardware_relay_archive.SEALS
        != hardware_relay_archive.SEALS
    ):
        raise ValueError("failed to seal snapshot")
    os.lseek(fd, 0, os.SEEK_SET)


def copy_exact(source, fd, size):
    digest = hashlib.sha256()
    while size:
        chunk = source.read(min(size, 1024 * 1024))
        if not chunk:
            raise ValueError("truncated input")
        digest.update(chunk)
        view = memoryview(chunk)
        while view:
            view = view[os.write(fd, view) :]
        size -= len(chunk)
    return digest.hexdigest()


def snapshot(path):
    source_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(source_fd, "rb") as source:
        fd = sealed_fd()
        try:
            before = os.fstat(source.fileno())
            if not (
                stat.S_ISREG(before.st_mode)
                and before.st_uid == os.geteuid()
                and stat.S_IMODE(before.st_mode) == 0o600
                and before.st_nlink == 1
                and 0 < before.st_size <= ENVELOPE_LIMIT
                and before.st_size % 10240 == 0
            ):
                raise ValueError("invalid private input")
            copy_exact(source, fd, before.st_size)
            after = os.fstat(source.fileno())
            attrs = (
                "st_dev",
                "st_ino",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
                "st_nlink",
            )
            if any(getattr(before, key) != getattr(after, key) for key in attrs):
                raise ValueError("input changed")
            seal(fd)
            return fd
        except BaseException:
            os.close(fd)
            raise


def members(fd):
    results = []
    try:
        with os.fdopen(os.dup(fd), "rb") as stream:
            for name, limit in (
                ("declaration.json", DOCUMENT_LIMIT),
                ("bundle.json", BUNDLE_LIMIT),
                ("candidate.tar", PAYLOAD_LIMIT),
            ):
                header = stream.read(512)
                if (
                    len(header) != 512
                    or header[257:263] != b"ustar\0"
                    or header[263:265] != b"00"
                ):
                    raise ValueError("invalid USTAR header")
                try:
                    info = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
                except (tarfile.HeaderError, UnicodeError) as exc:
                    raise ValueError("invalid USTAR header") from exc
                if (
                    info.name != name
                    or info.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or info.linkname
                    or info.uid != 0
                    or info.gid != 0
                    or info.mtime != 0
                    or info.mode != 0o600
                    or not 0 < info.size <= limit
                    or header[345:500].strip(b"\0")
                ):
                    raise ValueError("invalid USTAR member")
                part = sealed_fd()
                results.append(part)
                digest = copy_exact(stream, part, info.size)
                padding = stream.read(-info.size % 512)
                if padding != bytes(len(padding)) or len(padding) != -info.size % 512:
                    raise ValueError("invalid padding")
                seal(part)
                if name == "candidate.tar":
                    archive_digest, archive_size = digest, info.size
            end = stream.read(1024)
            if end != bytes(1024):
                raise ValueError("invalid USTAR end")
            while chunk := stream.read(1024 * 1024):
                if any(chunk):
                    raise ValueError("unexpected trailing data")
        return results, archive_digest, archive_size
    except BaseException:
        for part in results:
            os.close(part)
        raise


def verify_with_gh(declaration_fd, bundle_fd, expected):
    producer = expected["producer"]

    def limit_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (BUNDLE_LIMIT, BUNDLE_LIMIT))

    bundle = os.pread(bundle_fd, BUNDLE_LIMIT + 1, 0)
    if not 0 < len(bundle) <= BUNDLE_LIMIT:
        raise ValueError("invalid bundle size")
    with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as output:
        bundle_path = Path(directory) / "bundle.json"
        fd = os.open(bundle_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(bundle)
        subprocess.run(
            [
                "gh",
                "attestation",
                "verify",
                f"/proc/self/fd/{declaration_fd}",
                "--bundle",
                str(bundle_path),
                "--repo",
                producer["repository"],
                "--signer-workflow",
                f"{producer['repository']}/{producer['workflow']}",
                "--signer-digest",
                producer["commit"],
                "--source-digest",
                producer["commit"],
                "--source-ref",
                expected["source_ref"],
                "--deny-self-hosted-runners",
                "--format",
                "json",
            ],
            stdout=output,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=180,
            pass_fds=(declaration_fd,),
            preexec_fn=limit_output,
        )
        output.seek(0)
        return output.read(BUNDLE_LIMIT + 1)


def consume(path, expected):
    expectations(expected)
    outer = snapshot(path)
    parts = []
    try:
        parts, archive_digest, archive_size = members(outer)
        declaration_fd, bundle_fd, archive_fd = parts
        data = os.read(declaration_fd, DOCUMENT_LIMIT + 1)
        value = declaration(data, expected)
        if value["archive"] != {"sha256": archive_digest, "size": archive_size}:
            raise ValueError("archive mismatch")
        try:
            bundle = json.loads(
                os.read(bundle_fd, BUNDLE_LIMIT + 1),
                object_pairs_hook=unique,
                parse_constant=lambda _: (_ for _ in ()).throw(
                    ValueError("invalid JSON")
                ),
            )
            if type(bundle) is not dict:
                raise ValueError("invalid bundle")
        except (UnicodeError, RecursionError) as exc:
            raise ValueError("invalid bundle") from exc
        os.lseek(bundle_fd, 0, os.SEEK_SET)
        os.lseek(declaration_fd, 0, os.SEEK_SET)
        raw = verify_with_gh(declaration_fd, bundle_fd, expected)
        producer = expected["producer"]
        policy.require_verified_attestation(
            raw,
            repository_id=expected["repository_id"],
            workflow_uri=expected["workflow_uri"],
            invocation_uri=f"https://github.com/{producer['repository']}/actions/runs/{producer['run_id']}/attempts/{producer['attempt']}",
            subject_name="declaration.json",
            subject_sha256=hashlib.sha256(data).hexdigest(),
        )
        parts.remove(archive_fd)
        return {"feature": expected["feature"], "archive_fd": archive_fd}
    finally:
        os.close(outer)
        for part in parts:
            os.close(part)
