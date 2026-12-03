import hashlib
import io
import json
import re
import sys
import tarfile


class NonceMismatch(ValueError):
    pass


def check_blob(data, descriptor):
    actual = "sha256:" + hashlib.sha256(data).hexdigest()
    if descriptor["digest"] != actual or descriptor["size"] != len(data):
        raise ValueError("descriptor digest or size mismatch")


def verify(path, expected):
    with tarfile.open(path, "r:*") as archive:

        def read(name):
            member = archive.getmember(name)
            if not member.isfile():
                raise ValueError("archive member is not a regular file")
            return archive.extractfile(member).read()

        def blob(descriptor):
            digest = descriptor["digest"]
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                raise ValueError("unsupported digest")
            data = read("blobs/sha256/" + digest[7:])
            check_blob(data, descriptor)
            return data

        if json.loads(read("oci-layout"))["imageLayoutVersion"] != "1.0.0":
            raise ValueError("invalid OCI layout version")
        index = json.loads(read("index.json"))
        if index["schemaVersion"] != 2 or len(index["manifests"]) != 1:
            raise ValueError("expected one manifest")
        descriptor = index["manifests"][0]
        if descriptor.get("mediaType") != "application/vnd.oci.image.manifest.v1+json":
            raise ValueError("invalid manifest descriptor media type")
        if "platform" in descriptor:
            platform = descriptor["platform"]
            if platform.get("os") != "linux" or platform.get("architecture") != "amd64":
                raise ValueError("unexpected manifest platform")
        manifest = json.loads(blob(descriptor))
        if (
            manifest["schemaVersion"] != 2
            or manifest.get("mediaType") != "application/vnd.oci.image.manifest.v1+json"
        ):
            raise ValueError("invalid image manifest")
        if (
            manifest["config"].get("mediaType")
            != "application/vnd.oci.image.config.v1+json"
        ):
            raise ValueError("invalid config media type")
        config = json.loads(blob(manifest["config"]))
        if config.get("os") != "linux" or config.get("architecture") != "amd64":
            raise ValueError("unexpected image configuration platform")
        found = []
        for layer in manifest["layers"]:
            if layer.get("mediaType") not in (
                "application/vnd.oci.image.layer.v1.tar",
                "application/vnd.oci.image.layer.v1.tar+gzip",
            ):
                raise ValueError("unsupported layer media type")
            data = blob(layer)
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as content:
                for member in content:
                    if member.name.lstrip("./") == "nonce" and member.isfile():
                        found.append(content.extractfile(member).read())
        if len(found) != 1:
            raise ValueError("expected exactly one nonce")
        if hashlib.sha256(found[0]).hexdigest() != expected:
            raise NonceMismatch("exported nonce does not match measurement")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: verify.py OCI_ARCHIVE SHA256_HEX")
    try:
        verify(sys.argv[1], sys.argv[2])
    except (ValueError, KeyError, OSError, tarfile.TarError) as exc:
        sys.exit(f"verification failed: {exc}")
    print("synthetic OCI nonce and descriptor digests verified")
