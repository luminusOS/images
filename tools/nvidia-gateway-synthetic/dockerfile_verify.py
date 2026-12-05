import gzip
import hashlib
import json
import os
import tarfile

import verify

EXPECTED_CONFIG = {
    "Env": ["PATH=/fixture/bin", "M20_FIXTURE=public"],
    "Entrypoint": ["/fixture-entrypoint", "--synthetic"],
    "Labels": {"org.luminusos.fixture": "gateway-dockerfile"},
    "WorkingDir": "/fixture-work",
    "User": "12345:12345",
}


def verify_image(path, expected):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with (
        os.fdopen(fd, "rb") as source,
        tarfile.open(fileobj=source, mode="r:*") as archive,
    ):

        def read(name):
            member = archive.getmember(name)
            if not member.isfile():
                raise ValueError("archive member is not a regular file")
            return archive.extractfile(member).read()

        def blob(descriptor):
            digest = descriptor["digest"]
            if not digest.startswith("sha256:") or len(digest) != 71:
                raise ValueError("unsupported digest")
            data = read("blobs/sha256/" + digest[7:])
            verify.check_blob(data, descriptor)
            return data

        index = json.loads(read("index.json"))
        if len(index["manifests"]) != 1:
            raise ValueError("expected one manifest")
        manifest = json.loads(blob(index["manifests"][0]))
        config = json.loads(blob(manifest["config"]))
        if any(
            config["config"].get(key) != value for key, value in EXPECTED_CONFIG.items()
        ):
            raise ValueError("image configuration mismatch")
        rootfs = config["rootfs"]
        layers = manifest["layers"]
        if (
            rootfs["type"] != "layers"
            or len(rootfs["diff_ids"]) != len(layers)
            or not layers
        ):
            raise ValueError("invalid rootfs diff IDs")
        for layer, expected_diff in zip(layers, rootfs["diff_ids"], strict=True):
            data = blob(layer)
            media = layer["mediaType"]
            if media == "application/vnd.oci.image.layer.v1.tar+gzip":
                data = gzip.decompress(data)
            elif media != "application/vnd.oci.image.layer.v1.tar":
                raise ValueError("unsupported layer media type")
            if "sha256:" + hashlib.sha256(data).hexdigest() != expected_diff:
                raise ValueError("layer diff ID mismatch")
        verify.verify_archive(archive, expected)
