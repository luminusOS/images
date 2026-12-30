"""Offline consistency validation of the packer's untrusted USTAR byte stream.

This does not establish artifact authenticity, provenance or authorization.
Use private_archive to deliver validated bytes through a sealed descriptor.
The caller must enforce read deadlines and concurrency limits.
"""

import fcntl
import hashlib
import os
import re
import stat
import tarfile
from contextlib import contextmanager
from dataclasses import dataclass

import hardware_relay_contract as contract

BLOCK = tarfile.BLOCKSIZE
CHUNK = 64 * 1024
F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
F_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
F_SEAL_SEAL = getattr(fcntl, "F_SEAL_SEAL", 0x0001)
F_SEAL_SHRINK = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
F_SEAL_GROW = getattr(fcntl, "F_SEAL_GROW", 0x0004)
F_SEAL_WRITE = getattr(fcntl, "F_SEAL_WRITE", 0x0008)
SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE


def _require(condition):
    if not condition:
        raise ValueError("invalid untrusted hardware archive")


class _Reader:
    def __init__(self, stream, size):
        self.stream = stream
        self.limit = size
        self.size = 0
        self.digest = hashlib.sha256()

    def read_exact(self, size):
        _require(0 <= size <= CHUNK and self.size + size <= self.limit)
        parts = []
        remaining = size
        while remaining:
            data = self.stream.read(remaining)
            _require(type(data) is bytes and 0 < len(data) <= remaining)
            self.digest.update(data)
            self.size += len(data)
            remaining -= len(data)
            parts.append(data)
        return b"".join(parts)


def _header(name, size):
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o600
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = ""
    info.type = tarfile.REGTYPE
    return info.tobuf(format=tarfile.USTAR_FORMAT)


def _padding(reader, size):
    padding = (-size) % BLOCK
    if padding:
        _require(reader.read_exact(padding) == b"\0" * padding)


def _read_manifest(reader):
    header = reader.read_exact(BLOCK)
    size_field = header[124:136]
    _require(re.fullmatch(rb"[0-7]{11}\x00", size_field) is not None)
    manifest_size = int(size_field[:-1], 8)
    _require(0 < manifest_size <= contract.MAX_DOCUMENT_BYTES)
    _require(header == _header("candidate.json", manifest_size))
    manifest = reader.read_exact(manifest_size)
    _padding(reader, manifest_size)
    return manifest


def manifest_hash(stream):
    reader = _Reader(stream, contract.MAX_ARCHIVE_BYTES)
    return hashlib.sha256(_read_manifest(reader)).hexdigest()


def validate_archive(stream, target, record, *, feature_id="nvidia-driver"):
    """Validate packer bytes against claims, without extracting any member."""
    _require(type(record) is contract.ValidatedRecordShape)
    _require(
        record == contract.validate_untrusted_record(record.canonical_json, target)
    )
    record_value = contract._parse(record.canonical_json)
    reader = _Reader(stream, record_value["archive_size"])
    manifest = _read_manifest(reader)
    document = contract.validate_untrusted_manifest(
        manifest, target, record, feature_id=feature_id
    )
    members_size = sum(
        BLOCK + ((claim["size"] + BLOCK - 1) // BLOCK) * BLOCK
        for claim in document["files"].values()
    )
    expected_size = (
        (reader.size + members_size + 2 * BLOCK + contract.TAR_RECORD_BYTES - 1)
        // contract.TAR_RECORD_BYTES
        * contract.TAR_RECORD_BYTES
    )
    _require(expected_size == reader.limit)

    for name in contract.policy.producer_for(feature_id).archive_files:
        claim = document["files"][name]
        size = claim["size"]
        _require(reader.read_exact(BLOCK) == _header(name, size))
        member_hash = hashlib.sha256()
        remaining = size
        while remaining:
            data = reader.read_exact(min(remaining, CHUNK))
            member_hash.update(data)
            remaining -= len(data)
        _require(member_hash.hexdigest() == claim["sha256"])
        _padding(reader, size)

    final_size = (
        (reader.size + 2 * BLOCK + contract.TAR_RECORD_BYTES - 1)
        // contract.TAR_RECORD_BYTES
        * contract.TAR_RECORD_BYTES
    )
    _require(final_size == reader.limit)
    remaining = final_size - reader.size
    while remaining:
        data = reader.read_exact(min(remaining, CHUNK))
        _require(not any(data))
        remaining -= len(data)
    _require(reader.size == record_value["archive_size"])
    _require(reader.digest.hexdigest() == record_value["archive_sha256"])
    _require(stream.read(1) == b"")


@dataclass(frozen=True)
class PrivateArchive:
    stream: object
    sha256: str
    producer: dict


@contextmanager
def private_archive(path, target, record, *, max_size):
    """Yield sealed bytes, after validating a bounded private anonymous spool."""
    _require(type(record) is contract.ValidatedRecordShape)
    _require(type(max_size) is int and max_size > 0)
    claims = contract._parse(record.canonical_json)
    _require(type(claims["archive_size"]) is int)
    _require(claims["archive_size"] <= max_size)
    source = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        metadata = os.fstat(source)
        _require(stat.S_ISREG(metadata.st_mode))
        _require(metadata.st_size == claims["archive_size"])
        fd = os.memfd_create("hardware-relay", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        with os.fdopen(fd, "w+b", buffering=0) as spool:
            os.fchmod(spool.fileno(), 0o600)
            copied = 0
            while chunk := os.read(source, min(CHUNK, max_size - copied + 1)):
                copied += len(chunk)
                _require(copied <= max_size)
                _require(spool.write(chunk) == len(chunk))
            _require(copied == claims["archive_size"])
            fcntl.fcntl(spool.fileno(), F_ADD_SEALS, SEALS)
            _require(fcntl.fcntl(spool.fileno(), F_GET_SEALS) & SEALS == SEALS)
            spool.seek(0)
            validate_archive(spool, target, record)
            spool.seek(0)
            producer = {**claims["producer"], "repository_id": claims["repository_id"]}
            yield PrivateArchive(spool, claims["archive_sha256"], producer)
    finally:
        os.close(source)
