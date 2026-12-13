"""Bind local OCI metadata bytes to an already authenticated candidate digest.

This does not authenticate the candidate or prove the image's kernel contents.
"""

import hashlib
import json
import os
import re
import stat

MAX_DOCUMENT = 4 * 1024 * 1024
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def _read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_DOCUMENT:
            raise ValueError("invalid OCI snapshot file")
        data = stream.read(MAX_DOCUMENT + 1)
        after = os.fstat(stream.fileno())
        if len(data) != before.st_size or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("OCI snapshot changed during read")
        return data


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _document(data):
    def invalid_constant(_):
        raise ValueError("invalid JSON constant")

    try:
        value = json.loads(
            data, object_pairs_hook=_unique, parse_constant=invalid_constant
        )
        if (
            type(value) is not dict
            or type(value.get("schemaVersion")) is not int
            or value["schemaVersion"] != 2
        ):
            raise ValueError("invalid OCI document")
        return value
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid OCI document") from exc


def _digest(value):
    return (
        type(value) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None
    )


def _hash(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify_platform_config(manifest_path, config_path, *, target):
    if (
        type(target) is not dict
        or not _digest(target.get("manifest"))
        or target.get("architecture") != "x86_64"
        or type(target.get("version")) is not str
    ):
        raise ValueError("invalid target")
    manifest_bytes = _read(manifest_path)
    if _hash(manifest_bytes) != target["manifest"]:
        raise ValueError("manifest mismatch")
    manifest = _document(manifest_bytes)
    if manifest.get("mediaType") not in MANIFEST_TYPES:
        raise ValueError("unsupported manifest")
    config_bytes = _read(config_path)
    descriptor = manifest.get("config")
    if (
        type(descriptor) is not dict
        or descriptor.get("mediaType")
        not in {
            "application/vnd.oci.image.config.v1+json",
            "application/vnd.docker.container.image.v1+json",
        }
        or descriptor.get("digest") != _hash(config_bytes)
        or type(descriptor.get("size")) is not int
        or descriptor["size"] != len(config_bytes)
    ):
        raise ValueError("config descriptor mismatch")

    def invalid_constant(_):
        raise ValueError("invalid JSON constant")

    try:
        config = json.loads(
            config_bytes, object_pairs_hook=_unique, parse_constant=invalid_constant
        )
        if (
            type(config) is not dict
            or config.get("os") != "linux"
            or config.get("architecture") != "amd64"
            or type(config.get("config")) is not dict
            or type(config["config"].get("Labels")) is not dict
            or config["config"]["Labels"].get("org.opencontainers.image.version")
            != target["version"]
        ):
            raise ValueError("config claims mismatch")
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid config") from exc
    return {
        "config_digest": descriptor["digest"],
        "architecture": "x86_64",
        "version": target["version"],
    }


def verify_snapshot(index_path, manifest_path, *, image_digest, target):
    """Verify local bytes against trusted image digest and target manifest digest.

    Both inputs must already be authorized by the caller; the returned identity
    does not assert that the target kernel is present in the image.
    """
    if (
        not _digest(image_digest)
        or type(target) is not dict
        or not _digest(target.get("manifest"))
    ):
        raise ValueError("invalid expected digest")
    index_bytes = _read(index_path)
    manifest_bytes = _read(manifest_path)
    if _hash(index_bytes) != image_digest:
        raise ValueError("candidate digest mismatch")
    document = _document(index_bytes)
    manifest = _document(manifest_bytes)
    if manifest.get("mediaType") not in MANIFEST_TYPES:
        raise ValueError("unsupported manifest media type")
    manifest_digest = _hash(manifest_bytes)
    if manifest_digest != target["manifest"]:
        raise ValueError("target manifest mismatch")
    media_type = document.get("mediaType")
    if media_type in MANIFEST_TYPES:
        if index_bytes != manifest_bytes:
            raise ValueError("candidate manifest mismatch")
    elif media_type in INDEX_TYPES:
        descriptors = document.get("manifests")
        if type(descriptors) is not list or not descriptors:
            raise ValueError("invalid OCI index")
        selected = []
        for descriptor in descriptors:
            if (
                type(descriptor) is not dict
                or type(descriptor.get("mediaType")) is not str
                or not descriptor["mediaType"]
                or not _digest(descriptor.get("digest"))
                or type(descriptor.get("size")) is not int
                or not 0 < descriptor["size"] <= MAX_DOCUMENT
            ):
                raise ValueError("invalid descriptor")
            platform = descriptor.get("platform")
            if platform is not None and type(platform) is not dict:
                raise ValueError("invalid platform")
            if (
                platform
                and platform.get("os") == "linux"
                and platform.get("architecture") == "amd64"
            ):
                selected.append(descriptor)
        if len(selected) != 1:
            raise ValueError("expected exactly one linux/amd64 descriptor")
        descriptor = selected[0]
        if (
            descriptor.get("mediaType") != manifest.get("mediaType")
            or descriptor.get("digest") != manifest_digest
            or type(descriptor.get("size")) is not int
            or descriptor["size"] != len(manifest_bytes)
            or descriptor["platform"].get("variant", "") not in ("", "v1")
        ):
            raise ValueError("manifest descriptor mismatch")
    else:
        raise ValueError("unsupported candidate media type")
    return {"image_digest": image_digest, "manifest_digest": manifest_digest}
