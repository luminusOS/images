"""Private byte transport only, not producer authentication or authorization.

The caller supplies a privately controlled, already verified OCI layout and
independently authorized run identity and manifest digest. The layout and ZIP
must not be modified concurrently, including by other same-UID processes.
Partial workspaces are retained on failure. This module grants no provenance.
"""

import hashlib
import importlib.util
import os
import re
import stat
import tempfile
import time
import zipfile
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "core_build_acquisition", Path(__file__).with_name("core_build_acquisition.py")
)
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
oci, require = core.oci, core.require
WORKSTATION_MAX_ZIP = 3_758_096_384


class WorkstationR2Transport(core.R2Transport):
    key_pattern = r"workstation-candidates/1118572971/[1-9][0-9]{0,19}/[1-9][0-9]{0,19}/[0-9a-f]{40}/workstation-oci\.zip"


def object_key(identity):
    require(
        type(identity) is dict
        and set(identity) == {"repository_id", "run_id", "run_attempt", "workflow_sha"}
        and identity["repository_id"] == "1118572971",
        "invalid workstation identity",
    )
    for field in ("run_id", "run_attempt"):
        require(
            type(identity[field]) is str
            and re.fullmatch(r"[1-9][0-9]{0,19}", identity[field]),
            "invalid run identity",
        )
    require(
        type(identity["workflow_sha"]) is str
        and re.fullmatch(r"[0-9a-f]{40}", identity["workflow_sha"]),
        "invalid workflow revision",
    )
    return (
        f"workstation-candidates/1118572971/{identity['run_id']}/"
        f"{identity['run_attempt']}/{identity['workflow_sha']}/workstation-oci.zip"
    )


def validate_facts(identity, facts):
    require(
        type(facts) is dict
        and set(facts)
        == {"object_key", "archive_sha256", "archive_size", "manifest_digest"}
        and facts["object_key"] == object_key(identity)
        and type(facts["archive_sha256"]) is str
        and re.fullmatch(r"[0-9a-f]{64}", facts["archive_sha256"])
        and type(facts["archive_size"]) is str
        and re.fullmatch(r"[1-9][0-9]{0,10}", facts["archive_size"])
        and int(facts["archive_size"]) <= WORKSTATION_MAX_ZIP
        and type(facts["manifest_digest"]) is str
        and re.fullmatch(r"sha256:[0-9a-f]{64}", facts["manifest_digest"]),
        "invalid workstation transport facts",
    )


def verified_members(root, expected_digest):
    require(
        oci.checked_image(root, "workstation")[0] == expected_digest,
        "manifest mismatch",
    )
    layout_raw = oci.contents(root, "oci-layout", oci.MAX_JSON_BYTES)
    layout = oci.document(layout_raw)
    oci.fields(layout, {"imageLayoutVersion"})
    require(layout["imageLayoutVersion"] == "1.0.0", "unsupported OCI layout")
    index_raw = oci.contents(root, "index.json", oci.MAX_JSON_BYTES)
    index = oci.document(index_raw)
    oci.fields(index, {"schemaVersion", "manifests"}, {"mediaType", "annotations"})
    require(
        type(index["schemaVersion"]) is int
        and index["schemaVersion"] == 2
        and index.get("mediaType", oci.INDEX) == oci.INDEX
        and type(index["manifests"]) is list
        and len(index["manifests"]) == 1,
        "invalid OCI index",
    )
    manifest_descriptor = index["manifests"][0]
    manifest = oci.blob(root, manifest_descriptor, {oci.MANIFEST}, json_blob=True)
    require(
        manifest_descriptor["digest"] == expected_digest
        and manifest_descriptor.get("annotations", {}).get(oci.REF) == "workstation",
        "manifest identity changed",
    )
    descriptors = [
        (manifest_descriptor, {oci.MANIFEST}),
        (manifest["config"], {oci.CONFIG}),
        *((layer, oci.LAYERS) for layer in manifest["layers"]),
    ]
    blobs = {}
    for descriptor, media_types in descriptors:
        oci.blob(root, descriptor, media_types)
        name = "blobs/sha256/" + descriptor["digest"][7:]
        if name in blobs:
            require(
                blobs[name][0]["size"] == descriptor["size"],
                "conflicting OCI descriptor sizes",
            )
        else:
            blobs[name] = (descriptor, media_types)
    return {"oci-layout": layout_raw, "index.json": index_raw}, blobs


def pack(identity, layout, output, expected_digest):
    key = object_key(identity)
    layout, output = oci.safe_path(layout), oci.safe_path(output)
    require(output != layout and layout not in output.parents, "output inside layout")
    with oci.directory(layout) as root, core.workspace(output) as destination:
        with core.r2_deadline(time.monotonic() + oci.DIFFID_TIMEOUT_SECONDS):
            oci.verify_diff_ids(root, "workstation", expected_digest)
        metadata, blobs = verified_members(root, expected_digest)
        members = len(metadata) + len(blobs)
        max_members = min(core.MAX_MEMBERS, core.pipeline.MAX_FILES)
        payload = sum(map(len, metadata.values())) + sum(
            descriptor["size"] for descriptor, _ in blobs.values()
        )
        max_payload = WORKSTATION_MAX_ZIP - 1024**2
        require(
            members <= max_members and payload <= max_payload,
            f"export budget exceeded: members={members}/{max_members} "
            f"payload_bytes={payload}/{max_payload}",
        )
        required = 2 * payload + 1024**2 + core.RESERVE
        usage = os.statvfs(destination)
        available = usage.f_bavail * usage.f_frsize
        require(
            available >= required,
            f"insufficient free disk space: required_bytes={required} available_bytes={available}",
        )
        with (
            oci.new_oci_file(destination, "workstation-oci.zip") as sink,
            zipfile.ZipFile(
                sink, "w", compression=zipfile.ZIP_STORED, allowZip64=True
            ) as archive,
        ):
            for name, raw in sorted(metadata.items()):
                archive.writestr(name, raw)
            for name, (descriptor, media_types) in sorted(blobs.items()):
                with archive.open(name, "w", force_zip64=True) as target:
                    oci.blob(root, descriptor, media_types, sink=target)
        descriptor = os.open(
            "workstation-oci.zip", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=destination
        )
        with os.fdopen(descriptor, "rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
            size = source.tell()
        facts = {
            "object_key": key,
            "archive_sha256": digest,
            "archive_size": str(size),
            "manifest_digest": expected_digest,
        }
        validate_facts(identity, facts)
        return facts


def verify_packed(identity, output, facts, expected_digest, scratch):
    validate_facts(identity, facts)
    require(facts["manifest_digest"] == expected_digest, "manifest mismatch")
    with oci.directory(oci.safe_path(output)) as root:
        descriptor = os.open(
            "workstation-oci.zip",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=root,
        )
        with os.fdopen(descriptor, "rb") as source:
            initial = os.fstat(source.fileno())
            require(
                stat.S_ISREG(initial.st_mode)
                and initial.st_uid == os.geteuid()
                and stat.S_IMODE(initial.st_mode) == 0o600
                and initial.st_nlink == 1
                and initial.st_size == int(facts["archive_size"]),
                "invalid packed archive",
            )
            with (
                tempfile.TemporaryDirectory(prefix=".zip-verify-", dir=scratch) as temp,
                oci.directory(Path(temp)) as layout,
                zipfile.ZipFile(source) as archive,
            ):
                core.zip_preflight(archive, initial.st_size, layout)
                core.extract_archive(archive, layout)
                with core.r2_deadline(time.monotonic() + oci.DIFFID_TIMEOUT_SECONDS):
                    oci.verify_diff_ids(layout, "workstation", expected_digest)
                metadata, blobs = verified_members(layout, expected_digest)
                require(
                    set(archive.namelist()) == set(metadata) | set(blobs),
                    "unreferenced ZIP member",
                )
            source.seek(0)
            checksum = hashlib.file_digest(source, "sha256").hexdigest()
            final = os.fstat(source.fileno())
            require(
                checksum == facts["archive_sha256"]
                and (
                    initial.st_dev,
                    initial.st_ino,
                    initial.st_size,
                    initial.st_mtime_ns,
                    initial.st_ctime_ns,
                )
                == (
                    final.st_dev,
                    final.st_ino,
                    final.st_size,
                    final.st_mtime_ns,
                    final.st_ctime_ns,
                ),
                "packed archive changed",
            )
            path_info = os.stat(
                "workstation-oci.zip", dir_fd=root, follow_symlinks=False
            )
            require(
                (path_info.st_dev, path_info.st_ino) == (final.st_dev, final.st_ino),
                "packed archive replaced",
            )


def upload(identity, facts, output, *, transport=None):
    validate_facts(identity, facts)
    transport = WorkstationR2Transport() if transport is None else transport
    with oci.directory(oci.safe_path(output)) as root:
        descriptor = os.open(
            "workstation-oci.zip", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=root
        )
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_size == int(facts["archive_size"]),
                "upload archive changed",
            )
            require(
                hashlib.file_digest(source, "sha256").hexdigest()
                == facts["archive_sha256"],
                "upload hash changed",
            )
            source.seek(0)
            transport.upload(facts["object_key"], source, facts)


def download_bytes(identity, facts, output, *, transport=None):
    validate_facts(identity, facts)
    transport = WorkstationR2Transport() if transport is None else transport
    with core.workspace(oci.safe_path(output)) as root:
        size = int(facts["archive_size"])
        core.require_space(root, size + core.RESERVE)
        with oci.new_oci_file(root, "workstation-oci.zip") as sink:
            checksum, count = hashlib.sha256(), 0
            deadline = time.monotonic() + core.R2_TRANSACTION_SECONDS
            stream = transport.stream(facts["object_key"], size, deadline)
            try:
                for chunk in stream:
                    require(
                        type(chunk) is bytes and time.monotonic() < deadline,
                        "invalid transport stream",
                    )
                    count += len(chunk)
                    require(count <= size, "archive exceeds size")
                    checksum.update(chunk)
                    sink.write(chunk)
            finally:
                stream.close()
            sink.flush()
            os.fsync(sink.fileno())
        require(
            count == size and checksum.hexdigest() == facts["archive_sha256"],
            "archive byte mismatch",
        )
    return dict(facts)


def download(identity, facts, output, *, transport=None):
    download_bytes(identity, facts, output, transport=transport)
    with oci.directory(oci.safe_path(output)) as root:
        size = int(facts["archive_size"])
        descriptor = os.open(
            "workstation-oci.zip", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=root
        )
        with os.fdopen(descriptor, "rb") as source, zipfile.ZipFile(source) as archive:
            core.zip_preflight(archive, size, root)
            os.mkdir("layout", mode=0o700, dir_fd=root)
            with oci.subdirectory(root, "layout") as layout:
                core.extract_archive(archive, layout)
                with core.r2_deadline(time.monotonic() + oci.DIFFID_TIMEOUT_SECONDS):
                    oci.verify_diff_ids(layout, "workstation", facts["manifest_digest"])
                metadata, blobs = verified_members(layout, facts["manifest_digest"])
                require(
                    set(archive.namelist()) == set(metadata) | set(blobs),
                    "unreferenced ZIP member",
                )
    return dict(facts)
