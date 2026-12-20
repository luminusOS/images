import argparse
import datetime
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
import nvidia_testing_binding as binding_mod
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
    "sysupdate-binding.json": 1 << 20,
    "sysupdate-binding.json.gpg": 1 << 20,
    "sysupdate-SHA256SUMS": 1 << 20,
    "sysupdate-SHA256SUMS.gpg": 1 << 20,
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
REVISION_ORDER = (
    "early.cpio.gz",
    "runtime.raw",
    "source-and-notices.tar.gz",
    "pair-manifest.json",
    "snapshot.json",
    "binding.json",
    "binding.json.gpg",
)
INDEX_ORDER = ("SHA256SUMS", "SHA256SUMS.gpg")
IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable"
INDEX_CACHE_CONTROL = "public, max-age=300"
EMPTY_HASH = hashlib.sha256(b"").hexdigest()
DEFAULT_CERT = (
    Path(__file__).resolve().parents[3]
    / "editions/workstation/files/system/usr/share/luminusos/secureboot/nvidia-module-signing.der"
)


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


def request(client_info, key, method, digest=EMPTY_HASH, size=0, *, if_match=None):
    endpoint, bucket, access, secret = client_info
    return handoff._r2_request(
        endpoint,
        bucket,
        key,
        access,
        secret,
        method,
        digest,
        size,
        if_match=if_match,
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


def get_object(client_info, key, limit, destination=os.devnull):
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
        with open(destination, "wb") as output:
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise ValueError("existing object too large")
                digest.update(chunk)
                output.write(chunk)
        return digest.hexdigest()
    finally:
        connection.close()


def read_index_object(client_info, key):
    connection, path, headers = request(client_info, key, "GET")
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        if response.status == 404:
            return None
        if response.status != 200:
            raise ValueError("published index read rejected")
        data = response.read(handoff.MAX_INDEX_BYTES + 1)
        etag = response.getheader("ETag")
        if len(data) > handoff.MAX_INDEX_BYTES or not etag:
            raise ValueError("invalid published index object")
        return data, etag
    finally:
        connection.close()


def put_status(client_info, key, source, content_type, *, cache_control, if_match):
    digest = file_hash(source)
    connection, path, headers = request(
        client_info,
        key,
        "PUT",
        digest,
        source.stat().st_size,
        if_match=if_match,
    )
    headers["content-type"] = content_type
    headers["cache-control"] = cache_control
    try:
        with source.open("rb") as stream:
            connection.request("PUT", path, body=stream, headers=headers)
            return connection.getresponse().status
    finally:
        connection.close()


def put_object(
    client_info,
    key,
    source,
    content_type,
    *,
    cache_control=IMMUTABLE_CACHE_CONTROL,
    if_match=None,
):
    status = put_status(
        client_info,
        key,
        source,
        content_type,
        cache_control=cache_control,
        if_match=if_match,
    )
    if status in (409, 412):
        digest = file_hash(source)
        if cache_control == INDEX_CACHE_CONTROL:
            current = read_index_object(client_info, key)
            if current is None or hashlib.sha256(current[0]).hexdigest() != digest:
                raise ValueError("published index changed during publication")
        elif get_object(client_info, key, source.stat().st_size) != digest:
            raise ValueError("immutable object conflict")
    elif status not in (200, 201):
        raise ValueError("public object upload rejected")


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
    if name.endswith("SHA256SUMS"):
        return "text/plain"
    return "application/octet-stream"


def validate_bundle_identity(
    *, feature_id, version, kernel, bundle_key, bundle_sha256, image_digest, revision
):
    if (
        feature_id != "nvidia-driver"
        or not re.fullmatch(contract.TARGET["version"], version, re.ASCII)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", kernel)
        or ".." in kernel
        or not re.fullmatch(r"[0-9a-f]{64}", bundle_sha256)
        or not re.fullmatch(contract.TARGET["manifest"], image_digest)
        or (revision is not None and not 1 <= revision <= 999999)
        or not re.fullmatch(
            rf"nvidia-testing-bundles/{re.escape(version)}/{re.escape(kernel)}/[1-9][0-9]*/[1-9][0-9]*/nvidia-testing-bundle\.tar",
            bundle_key,
        )
    ):
        raise ValueError("invalid bundle identity")


def validate_args(args):
    if (
        args.expected_arch != "x86_64"
        or args.expected_channel != handoff.DEFAULT_SYSUPDATE_CHANNEL
    ):
        raise ValueError("invalid bundle identity")
    validate_bundle_identity(
        feature_id=args.feature_id,
        version=args.expected_version,
        kernel=args.expected_kernel,
        bundle_key=args.bundle_key,
        bundle_sha256=args.expected_bundle_sha256,
        image_digest=args.expected_image_digest,
        revision=args.expected_revision,
    )


def verify_sysupdate(args, unpacked, source, verified, work, snapshot):
    members = work / "sysupdate"
    members.mkdir(mode=0o700)
    for name in handoff.SYSUPDATE_MEMBERS:
        shutil.copyfile(
            unpacked / name,
            members / name.removeprefix(handoff.SYSUPDATE_MEMBER_PREFIX),
        )
    cert_sha256 = binding_mod.cert_sha256(Path(args.cert))
    revision = args.expected_revision
    if revision is None:
        claimed = json.loads((members / "binding.json").read_bytes())
        revision = claimed.get("revision") if isinstance(claimed, dict) else None
    binding = binding_mod.verify_binding_v2(
        source,
        binding=members / "binding.json",
        binding_sig=members / "binding.json.gpg",
        keyring=args.keyring,
        channel=args.expected_channel,
        revision=revision,
        architecture=args.expected_arch,
        os_version_id=args.expected_version.split(".", 1)[0],
        module_signing_cert_sha256=cert_sha256,
    )
    files = {
        name: members / name
        if name.startswith(("binding.", "SHA256SUMS"))
        else verified / name
        for name in (*REVISION_ORDER, *INDEX_ORDER)
    }
    for name in handoff.SYSUPDATE_WRAPPED_NAMES:
        served = work / f"served-{name}"
        handoff.sysupdate_wrap(files[name], served)
        files[name] = served
    handoff._verify_detached_gpg(
        files["SHA256SUMS"],
        files["SHA256SUMS.gpg"],
        Path(args.keyring),
        work,
        expected_fingerprint=snapshot["gpg_key_fingerprint"],
    )
    best_before, revisions = handoff.parse_sysupdate_sums(
        files["SHA256SUMS"].read_bytes()
    )
    if best_before is None:
        raise ValueError("SHA256SUMS lacks BEST-BEFORE")
    if (
        datetime.date.fromisoformat(best_before)
        <= datetime.datetime.now(datetime.UTC).date()
    ):
        raise ValueError("SHA256SUMS BEST-BEFORE is expired")
    rev_dir = handoff.revision_dir_name(binding["driver_version"], binding["revision"])
    if revisions.get(rev_dir) != {
        name: file_hash(files[name]) for name in REVISION_ORDER
    }:
        raise ValueError("SHA256SUMS revision digest mismatch")
    prefix = handoff.sysupdate_prefix(
        args.expected_channel, args.expected_kernel, args.expected_arch, cert_sha256
    )
    return {
        "binding": binding,
        "files": files,
        "prefix": prefix,
        "revision_dir": rev_dir,
        "fingerprint": snapshot["gpg_key_fingerprint"],
        "keys": {
            name: f"{prefix}/{name}"
            if name in INDEX_ORDER
            else f"{prefix}/{rev_dir}/{name}"
            for name in (*REVISION_ORDER, *INDEX_ORDER)
        },
    }


def plan_index(public, update, keyring, work):
    live = {
        name: read_index_object(public, update["keys"][name]) for name in INDEX_ORDER
    }
    new = {name: update["files"][name].read_bytes() for name in INDEX_ORDER}
    live_sums, live_sig = live["SHA256SUMS"], live["SHA256SUMS.gpg"]
    # Identical sums with a stale or missing signature is our own interrupted
    # publication; its predecessor was already checked before it was written.
    if live_sums is None or live_sums[0] != new["SHA256SUMS"]:
        if live_sums is None:
            if live_sig is not None:
                raise ValueError("published index signature has no SHA256SUMS")
        else:
            stage = work / "live-index"
            stage.mkdir(mode=0o700)
            (stage / "SHA256SUMS").write_bytes(live_sums[0])
            (stage / "SHA256SUMS.gpg").write_bytes(live_sig[0] if live_sig else b"")
            try:
                handoff._verify_detached_gpg(
                    stage / "SHA256SUMS",
                    stage / "SHA256SUMS.gpg",
                    Path(keyring),
                    work,
                    expected_fingerprint=update["fingerprint"],
                )
            except ValueError as error:
                raise ValueError(
                    "published index does not verify; re-run the publisher with "
                    "the bundle that wrote it"
                ) from error
        handoff.check_index_successor(
            new["SHA256SUMS"],
            update["revision_dir"],
            live_sums[0] if live_sums else None,
        )
    return [
        (name, live[name][1] if live[name] else None)
        for name in INDEX_ORDER
        if live[name] is None or live[name][0] != new[name]
    ]


def plan_sysupdate(public, update, keyring, work):
    for name in REVISION_ORDER:
        source = update["files"][name]
        existing = get_object(public, update["keys"][name], source.stat().st_size)
        if existing is not None and existing != file_hash(source):
            raise ValueError("immutable object conflict")
    return plan_index(public, update, keyring, work)


def publish_sysupdate(public, update, writes):
    for name in REVISION_ORDER:
        put_object(
            public, update["keys"][name], update["files"][name], content_type(name)
        )
    for name, etag in writes:
        put_object(
            public,
            update["keys"][name],
            update["files"][name],
            content_type(name),
            cache_control=INDEX_CACHE_CONTROL,
            if_match=etag,
        )


def verify_legacy(args, source, bindings, work):
    """Run a legacy publication through the verifiers installed hosts use."""
    work.mkdir(mode=0o700)
    store = work / "store"
    store.mkdir(mode=0o700)
    home = work / "home"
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
            str(bindings / "binding.json"),
            "--binding-sig",
            str(bindings / "binding.json.gpg"),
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
    verified = work / "verified"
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
    return verified


def keep_publication(args, public, prefix, existing, work):
    """Accept what is already published only if hosts would accept it too."""
    published = work / "published"
    published.mkdir(mode=0o700)
    source = published / "source"
    source.mkdir()
    bindings = published / "bindings"
    bindings.mkdir()
    for name in ORDER:
        target = bindings if name.startswith("binding.") else source
        if (
            get_object(public, f"{prefix}/{name}", LIMITS[name], target / name)
            != (existing[name])
        ):
            raise ValueError("immutable object conflict")
    verify_legacy(args, source, bindings, published / "verification")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(
                "The legacy publication was kept: hosts that read it do not get "
                "this revision.\n"
            )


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
        for name in handoff.LEGACY_NAMES - {"binding.json", "binding.json.gpg"}:
            shutil.copyfile(unpacked / name, source / name)
        verified = verify_legacy(args, source, unpacked, root / "candidate")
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
        update = verify_sysupdate(args, unpacked, source, verified, root, snapshot)
        prefix = f"sysext/testing/nvidia/{args.expected_version}/{args.expected_kernel}/{args.expected_image_digest[7:]}"
        hashes = {name: file_hash(verified / name) for name in ORDER}
        writes = plan_sysupdate(public, update, args.keyring, root)
        existing = {
            name: get_object(public, f"{prefix}/{name}", LIMITS[name]) for name in ORDER
        }
        differs = any(
            digest not in (None, hashes[name]) for name, digest in existing.items()
        )
        # A later revision for the same image digest cannot replace the
        # insert-only legacy layout; a complete publication there stays as it is.
        legacy_kept = differs and None not in existing.values()
        if differs and not legacy_kept:
            raise ValueError("immutable object conflict")
        if legacy_kept:
            keep_publication(args, public, prefix, existing, root)
            hashes = existing
            print(
                f"nvidia-testing-publish: keeping the publication at {prefix}",
                file=sys.stderr,
            )
        if not args.dry_run:
            if not legacy_kept:
                for name in ORDER:
                    put_object(
                        public, f"{prefix}/{name}", verified / name, content_type(name)
                    )
            publish_sysupdate(public, update, writes)
        receipt = {
            "feature_id": args.feature_id,
            "channel": "testing",
            "dry_run": args.dry_run,
            "legacy_kept": legacy_kept,
            "objects": [
                {
                    "key": f"{prefix}/{name}",
                    "url": "https://download.luminusos.org/"
                    + quote(f"{prefix}/{name}", safe="/"),
                    "sha256": hashes[name],
                }
                for name in ORDER
            ],
            "sysupdate": {
                "prefix": update["prefix"],
                "revision_dir": update["revision_dir"],
                "driver_version": update["binding"]["driver_version"],
                "revision": update["binding"]["revision"],
                "module_signing_cert_sha256": update["binding"][
                    "module_signing_cert_sha256"
                ],
                "objects": [
                    {
                        "key": key,
                        "url": "https://download.luminusos.org/" + quote(key, safe="/"),
                        "sha256": file_hash(update["files"][name]),
                    }
                    for name, key in update["keys"].items()
                ],
            },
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
    parser.add_argument("--feature-id", default="nvidia-driver")
    parser.add_argument("--expected-channel", default=handoff.DEFAULT_SYSUPDATE_CHANNEL)
    parser.add_argument("--expected-revision", type=int)
    parser.add_argument("--cert", default=str(DEFAULT_CERT))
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
