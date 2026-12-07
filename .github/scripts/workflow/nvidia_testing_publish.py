import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import quote

import hardware_relay_contract as contract
import nvidia_testing_handoff as handoff

LIMITS = {
    "early.cpio.gz": 768 << 20,
    "runtime.raw": 2 << 30,
    "source-and-notices.tar.gz": 1 << 30,
    "pair-manifest.json": 64 << 10,
    "snapshot.json": 1 << 20,
    "SHA256SUMS": 1 << 20,
    "SHA256SUMS.gpg": 1 << 20,
    "binding.json": 1 << 20,
    "binding.json.gpg": 1 << 20,
}
MAX_BUNDLE_SIZE = (
    (sum(512 + ((size + 511) // 512) * 512 for size in LIMITS.values()) + 1024 + 10239)
    // 10240
    * 10240
)
NAMES = handoff.BUNDLE_NAMES
ORDER = (
    "early.cpio.gz",
    "runtime.raw",
    "source-and-notices.tar.gz",
    "pair-manifest.json",
    "snapshot.json",
    "binding.json",
    "binding.json.gpg",
    "SHA256SUMS",
    "SHA256SUMS.gpg",
)
EMPTY_HASH = hashlib.sha256(b"").hexdigest()


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def client(prefix, bucket):
    endpoint = os.environ[prefix + "ENDPOINT"]
    actual_bucket = os.environ[prefix + "BUCKET"]
    if actual_bucket != bucket:
        raise ValueError("invalid R2 bucket")
    return (
        endpoint,
        actual_bucket,
        os.environ[prefix + "ACCESS_KEY_ID"],
        os.environ[prefix + "SECRET_ACCESS_KEY"],
    )


def request(client_info, key, method, digest=EMPTY_HASH, size=0):
    endpoint, bucket, access, secret = client_info
    return handoff._r2_request(
        endpoint, bucket, key, access, secret, method, digest, size
    )


def download_bundle(client_info, key, destination, expected):
    connection, path, headers = request(client_info, key, "GET")
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("staging download rejected")
        digest = hashlib.sha256()
        size = 0
        with destination.open("xb") as output:
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > MAX_BUNDLE_SIZE:
                    raise ValueError("bundle too large")
                digest.update(chunk)
                output.write(chunk)
        if digest.hexdigest() != expected:
            raise ValueError("bundle digest mismatch")
    finally:
        connection.close()


def get_object(client_info, key, limit):
    connection, path, headers = request(client_info, key, "GET")
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        if response.status == 404:
            return None
        if response.status != 200:
            raise ValueError("public object read rejected")
        digest = hashlib.sha256()
        size = 0
        while chunk := response.read(1 << 20):
            size += len(chunk)
            if size > limit:
                raise ValueError("existing object too large")
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        connection.close()


def put_object(client_info, key, source, content_type):
    digest = file_hash(source)
    connection, path, headers = request(
        client_info, key, "PUT", digest, source.stat().st_size
    )
    headers["content-type"] = content_type
    headers["cache-control"] = "public, max-age=31536000, immutable"
    try:
        with source.open("rb") as stream:
            connection.request("PUT", path, body=stream, headers=headers)
            response = connection.getresponse()
            status = response.status
        if status in (409, 412):
            if get_object(client_info, key, source.stat().st_size) != digest:
                raise ValueError("immutable object conflict")
        elif status not in (200, 201):
            raise ValueError("public object upload rejected")
    finally:
        connection.close()


def extract(archive, destination):
    destination.mkdir(mode=0o700)
    seen = set()
    with tarfile.open(archive, "r:") as tar:
        for member in tar:
            if (
                member.name not in NAMES
                or member.name in seen
                or not member.isfile()
                or member.size <= 0
                or member.size > LIMITS[member.name]
            ):
                raise ValueError("invalid bundle member")
            seen.add(member.name)
            source = tar.extractfile(member)
            if source is None:
                raise ValueError("invalid bundle member")
            with source, (destination / member.name).open("xb") as output:
                shutil.copyfileobj(source, output, 1 << 20)
    if seen != NAMES:
        raise ValueError("missing bundle member")


def content_type(name):
    if name.endswith(".json"):
        return "application/json"
    if name.endswith(".gpg"):
        return "application/pgp-signature"
    if name.endswith(".gz"):
        return "application/gzip"
    if name == "SHA256SUMS":
        return "text/plain"
    return "application/octet-stream"


def validate_args(args):
    version = args.expected_version
    kernel = args.expected_kernel
    if (
        not re.fullmatch(contract.TARGET["version"], version, re.ASCII)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", kernel)
        or ".." in kernel
        or not re.fullmatch(r"[0-9a-f]{64}", args.expected_bundle_sha256)
        or not re.fullmatch(contract.TARGET["manifest"], args.expected_image_digest)
        or args.expected_arch != "x86_64"
        or not re.fullmatch(
            rf"nvidia-testing-bundles/{re.escape(version)}/{re.escape(kernel)}/[1-9][0-9]*/[1-9][0-9]*/nvidia-testing-bundle\.tar",
            args.bundle_key,
        )
    ):
        raise ValueError("invalid bundle identity")


def publish(args):
    validate_args(args)
    staging = client("NVIDIA_STAGING_R2_", "luminusos-testing-features")
    public = client("R2_", "luminus-downloads")
    with tempfile.TemporaryDirectory(prefix="nvidia-publication-") as temp:
        root = Path(temp)
        archive = root / "bundle.tar"
        download_bundle(staging, args.bundle_key, archive, args.expected_bundle_sha256)
        unpacked = root / "unpacked"
        extract(archive, unpacked)
        source = root / "source"
        source.mkdir(mode=0o700)
        for name in NAMES - {"binding.json", "binding.json.gpg"}:
            shutil.copyfile(unpacked / name, source / name)
        store = root / "store"
        store.mkdir(mode=0o700)
        home = root / "home"
        home.mkdir(mode=0o700)
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(home),
            "GNUPGHOME": str(home),
        }
        subprocess.run(
            [
                sys.executable,
                args.nvidia_pair,
                "publish",
                "--source",
                str(source),
                "--binding",
                str(unpacked / "binding.json"),
                "--binding-sig",
                str(unpacked / "binding.json.gpg"),
                "--keyring",
                args.keyring,
                "--store",
                str(store),
                "--expected-image-digest",
                args.expected_image_digest,
                "--expected-architecture",
                args.expected_arch,
                "--expected-kernel",
                args.expected_kernel,
                "--expected-version",
                args.expected_version,
            ],
            check=True,
            env=env,
        )
        verified = root / "verified"
        subprocess.run(
            [
                sys.executable,
                args.verify_pair,
                "--store",
                str(store),
                "--digest",
                args.expected_image_digest,
                "--kernel",
                args.expected_kernel,
                "--arch",
                args.expected_arch,
                "--keyring",
                args.keyring,
                "--snapshot-dir",
                str(verified),
            ],
            check=True,
            env=env,
        )
        binding = json.loads((verified / "binding.json").read_text())
        snapshot = json.loads((verified / "snapshot.json").read_text())
        if (
            binding["image_digest"] != args.expected_image_digest
            or binding["architecture"] != args.expected_arch
            or binding["version"] != args.expected_version
            or binding["kernel"] != args.expected_kernel
            or snapshot["channel"] != "testing-feature-staging"
        ):
            raise ValueError("verified identity mismatch")
        prefix = f"sysext/testing/nvidia/{args.expected_version}/{args.expected_kernel}/{args.expected_image_digest[7:]}"
        hashes = {name: file_hash(verified / name) for name in ORDER}
        for name in ORDER:
            existing = get_object(
                public, f"{prefix}/{name}", (verified / name).stat().st_size
            )
            if existing is not None and existing != hashes[name]:
                raise ValueError("immutable object conflict")
        if not args.dry_run:
            for name in ORDER:
                put_object(
                    public, f"{prefix}/{name}", verified / name, content_type(name)
                )
        receipt = {
            "channel": "testing",
            "dry_run": args.dry_run,
            "objects": [
                {
                    "key": f"{prefix}/{name}",
                    "url": "https://download.luminusos.org/"
                    + quote(f"{prefix}/{name}", safe="/"),
                    "sha256": hashes[name],
                }
                for name in ORDER
            ],
        }
        Path(args.receipt_out).write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n"
        )
        return receipt


def parse_args(argv=None):
    parser = argparse.ArgumentParser()
    for name in (
        "bundle-key",
        "expected-bundle-sha256",
        "expected-version",
        "expected-kernel",
        "expected-image-digest",
        "expected-arch",
        "keyring",
        "nvidia-pair",
        "verify-pair",
        "receipt-out",
    ):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main():
    try:
        publish(parse_args())
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError) as error:
        print(f"nvidia-testing-publish: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
