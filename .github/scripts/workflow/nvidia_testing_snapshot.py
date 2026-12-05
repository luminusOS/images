"""Assemble and verify signed NVIDIA testing staging snapshots.

SHA256SUMS authenticates the payload and snapshot metadata. The signed execution
metadata is a claim by the signer, not independent proof of provenance.

Publication is rolled back on a sync error or SIGTERM after rename. A second
I/O failure during rollback, SIGKILL or power loss can prevent rollback or leave
a complete published snapshot despite an error; directory durability is then
indeterminate.
"""

import contextlib
import ctypes
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import nvidia_early as early
import nvidia_pair_manifest as pair

NAMES = (
    "early.cpio.gz",
    "runtime.raw",
    "source-and-notices.tar.gz",
    "pair-manifest.json",
)
ALL_NAMES = frozenset((*NAMES, "SHA256SUMS", "SHA256SUMS.gpg", "snapshot.json"))
META_KEYS = frozenset(("repository", "workflow", "sha", "run_id", "run_attempt"))


def _read(path, limit):
    stream, size = early.open_regular(path, limit)
    with stream:
        data = stream.read(limit + 1)
    if len(data) != size:
        raise ValueError("file changed while reading")
    return data


def _hash(path, limit):
    stream, size = early.open_regular(path, limit)
    digest = hashlib.sha256()
    count = 0
    with stream:
        while chunk := stream.read(1 << 20):
            count += len(chunk)
            digest.update(chunk)
    if count != size:
        raise ValueError("file changed while hashing")
    return {"filename": path.name, "size": size, "sha256": digest.hexdigest()}


def _fingerprint(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"(?:[0-9A-F]{40}|[0-9A-F]{64})", value
    ):
        raise ValueError("invalid fingerprint")
    return value


@contextlib.contextmanager
def _home(parent):
    home = None
    env = None
    try:
        with early.sigterm_blocked():
            home = tempfile.mkdtemp(prefix=".nvidia-gpg-", dir=parent)
            env = {
                "PATH": os.environ.get("PATH", os.defpath),
                "HOME": home,
                "GNUPGHOME": home,
            }
        yield env
    finally:
        if home is not None:
            with early.sigterm_blocked():
                try:
                    subprocess.run(
                        ["gpgconf", "--kill", "gpg-agent"],
                        env=env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                finally:
                    shutil.rmtree(home)


def _gpg(args, env, data=None):
    result = subprocess.run(
        ["gpg", "--batch", "--no-tty", *args],
        input=data,
        capture_output=True,
        env=env,
        check=False,
    )
    if result.returncode:
        raise ValueError("OpenPGP operation failed")
    return result.stdout


def _sign(directory, signing_key, fingerprint, passphrase):
    with _home(directory.parent) as env:
        _gpg(["--import"], env, signing_key)
        _gpg(
            [
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--local-user",
                fingerprint,
                "--output",
                str(directory / "SHA256SUMS.gpg"),
                "--detach-sign",
                str(directory / "SHA256SUMS"),
            ],
            env,
            passphrase.encode() + b"\n",
        )


def _verify_signature(directory, pubkey, fingerprint):
    with _home(directory.parent) as env:
        sums = _read(directory / "SHA256SUMS", 1 << 20)
        signature = _read(directory / "SHA256SUMS.gpg", 1 << 20)
        home = Path(env["GNUPGHOME"])
        (home / "SHA256SUMS").write_bytes(sums)
        (home / "SHA256SUMS.gpg").write_bytes(signature)
        _gpg(["--import"], env, _read(Path(pubkey), 4 << 20))
        status = _gpg(
            [
                "--status-fd",
                "1",
                "--verify",
                str(home / "SHA256SUMS.gpg"),
                str(home / "SHA256SUMS"),
            ],
            env,
        ).decode("ascii", "strict")
        signatures = [
            line.split()
            for line in status.splitlines()
            if line.startswith("[GNUPG:] VALIDSIG ")
        ]
        if (
            len(signatures) != 1
            or signatures[0][2] != fingerprint
            and signatures[0][-1] != fingerprint
            or any(
                line.split()[1]
                in {"EXPKEYSIG", "EXPSIG", "REVKEYSIG", "KEYEXPIRED", "SIGEXPIRED"}
                for line in status.splitlines()
                if line.startswith("[GNUPG:] ")
            )
        ):
            raise ValueError("OpenPGP operation failed: invalid or expired signer")
        return sums


def _limits():
    return {
        "early.cpio.gz": early.EARLY_COMPRESSED_LIMIT,
        "runtime.raw": pair.RUNTIME_LIMIT,
        "source-and-notices.tar.gz": pair.SOURCE_LIMIT,
        "pair-manifest.json": pair.MANIFEST_LIMIT,
    }


def _execution(execution):
    if not isinstance(execution, dict) or set(execution) != META_KEYS:
        raise ValueError("invalid execution metadata")
    if any(
        not isinstance(execution[k], str) or not execution[k] or len(execution[k]) > 512
        for k in ("repository", "workflow", "sha")
    ):
        raise ValueError("invalid execution metadata")
    if not re.fullmatch(r"[0-9a-f]{40}", execution["sha"]) or any(
        type(execution[k]) is not int or execution[k] < 1
        for k in ("run_id", "run_attempt")
    ):
        raise ValueError("invalid execution metadata")
    return execution


def _rename_noreplace(source, destination):
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.renameat2(
        -100, os.fsencode(source), -100, os.fsencode(destination), 1
    )
    if result:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(destination))


def build_nvidia_testing_snapshot(
    manifest_path,
    bundle_dir,
    output,
    *,
    signing_key,
    expected_gpg_pubkey_path,
    expected_gpg_fingerprint,
    execution,
    passphrase="",
):
    output = Path(output)
    fingerprint = _fingerprint(expected_gpg_fingerprint)
    _execution(execution)
    if not isinstance(signing_key, bytes) or not signing_key:
        raise ValueError("signing key must be nonempty bytes")
    with early.sigterm_guard():
        staged = None
        published = False
        try:
            manifest = pair.verify_pair_bundle(manifest_path, bundle_dir)
            if {manifest[k]["filename"] for k in pair.DEFAULT_NAMES} != set(NAMES[:3]):
                raise ValueError("unexpected artifact names")
            with early.sigterm_blocked():
                staged = Path(
                    tempfile.mkdtemp(prefix=".nvidia-snapshot-", dir=output.parent)
                )
            for name in NAMES:
                source = (
                    Path(manifest_path)
                    if name == "pair-manifest.json"
                    else Path(bundle_dir) / name
                )
                stream, _ = early.open_regular(source, _limits()[name])
                with stream, (staged / name).open("xb") as target:
                    shutil.copyfileobj(stream, target, 1 << 20)
            pair.verify_pair_bundle(
                staged / "pair-manifest.json",
                staged,
                expected_version=manifest["version"],
                expected_kernel_release=manifest["kernel_release"],
            )
            artifacts = [
                _hash(staged / name, _limits()[name]) for name in sorted(NAMES)
            ]
            doc = {
                "schema_version": 1,
                "channel": "testing-feature-staging",
                "feature": "nvidia",
                "version": manifest["version"],
                "kernel_release": manifest["kernel_release"],
                "driver_version": manifest["driver_version"],
                "artifacts": artifacts,
                "gpg_key_fingerprint": fingerprint,
                **execution,
            }
            (staged / "snapshot.json").write_text(
                json.dumps(doc, sort_keys=True, indent=2) + "\n"
            )
            signed_artifacts = sorted(
                [*artifacts, _hash(staged / "snapshot.json", 1 << 20)],
                key=lambda item: item["filename"],
            )
            sums = "".join(
                f"{entry['sha256']}  {entry['filename']}\n"
                for entry in signed_artifacts
            ).encode("ascii")
            (staged / "SHA256SUMS").write_bytes(sums)
            _sign(staged, signing_key, fingerprint, passphrase)
            verify_nvidia_testing_snapshot(
                staged,
                expected_gpg_pubkey_path=expected_gpg_pubkey_path,
                expected_gpg_fingerprint=fingerprint,
                expected_version=manifest["version"],
                expected_kernel_release=manifest["kernel_release"],
            )
            with early.sigterm_blocked():
                _rename_noreplace(staged, output)
                published = True
                early.sync_directory(output.parent)
            return doc
        except BaseException as error:
            if published:
                with early.sigterm_blocked():
                    try:
                        os.rename(output, staged)
                        published = False
                        early.sync_directory(output.parent)
                    except OSError as rollback_error:
                        error.add_note(f"publication rollback failed: {rollback_error}")
            raise
        finally:
            if staged is not None and not published:
                with early.sigterm_blocked():
                    shutil.rmtree(staged)


def verify_nvidia_testing_snapshot(
    snapshot_dir,
    *,
    expected_gpg_pubkey_path,
    expected_gpg_fingerprint,
    expected_version,
    expected_kernel_release,
    expected_module_sha256=None,
):
    with early.sigterm_guard():
        return _verify_nvidia_testing_snapshot(
            snapshot_dir,
            expected_gpg_pubkey_path=expected_gpg_pubkey_path,
            expected_gpg_fingerprint=expected_gpg_fingerprint,
            expected_version=expected_version,
            expected_kernel_release=expected_kernel_release,
            expected_module_sha256=expected_module_sha256,
        )


def _verify_nvidia_testing_snapshot(
    snapshot_dir,
    *,
    expected_gpg_pubkey_path,
    expected_gpg_fingerprint,
    expected_version,
    expected_kernel_release,
    expected_module_sha256,
):
    directory = Path(snapshot_dir)
    fingerprint = _fingerprint(expected_gpg_fingerprint)
    pair._check_identity(expected_version, expected_kernel_release, pair.DRIVER)
    if (
        directory.is_symlink()
        or not directory.is_dir()
        or {p.name for p in directory.iterdir()} != ALL_NAMES
    ):
        raise ValueError("unexpected snapshot directory listing")
    authenticated_sums = _verify_signature(
        directory, expected_gpg_pubkey_path, fingerprint
    )
    artifacts = [_hash(directory / name, _limits()[name]) for name in sorted(NAMES)]
    snapshot_data = _read(directory / "snapshot.json", 1 << 20)
    signed_artifacts = sorted(
        [
            *artifacts,
            {
                "filename": "snapshot.json",
                "size": len(snapshot_data),
                "sha256": hashlib.sha256(snapshot_data).hexdigest(),
            },
        ],
        key=lambda item: item["filename"],
    )
    sums = "".join(
        f"{entry['sha256']}  {entry['filename']}\n" for entry in signed_artifacts
    ).encode("ascii")
    if authenticated_sums != sums:
        raise ValueError("checksums mismatch")
    try:
        doc = json.loads(snapshot_data, object_pairs_hook=_unique)
    except (ValueError, UnicodeError) as error:
        raise ValueError("invalid snapshot JSON") from error
    keys = META_KEYS | {
        "schema_version",
        "channel",
        "feature",
        "version",
        "kernel_release",
        "driver_version",
        "artifacts",
        "gpg_key_fingerprint",
    }
    if (
        not isinstance(doc, dict)
        or set(doc) != keys
        or type(doc["schema_version"]) is not int
        or doc["schema_version"] != 1
        or doc["channel"] != "testing-feature-staging"
        or doc["feature"] != "nvidia"
        or doc["version"] != expected_version
        or doc["kernel_release"] != expected_kernel_release
        or doc["driver_version"] != pair.DRIVER
        or doc["artifacts"] != artifacts
        or doc["gpg_key_fingerprint"] != fingerprint
    ):
        raise ValueError("snapshot metadata mismatch")
    _execution({key: doc[key] for key in META_KEYS})
    with _verification_directory(directory.parent) as tmp:
        tmp = Path(tmp)
        for name in NAMES:
            stream, _ = early.open_regular(directory / name, _limits()[name])
            with stream, (tmp / name).open("xb") as target:
                shutil.copyfileobj(stream, target, 1 << 20)
        if [_hash(tmp / name, _limits()[name]) for name in sorted(NAMES)] != artifacts:
            raise ValueError("snapshot changed during verification")
        pair.verify_pair_bundle(
            tmp / "pair-manifest.json",
            tmp,
            expected_version=expected_version,
            expected_kernel_release=expected_kernel_release,
            expected_module_sha256=expected_module_sha256,
        )
    return doc


@contextlib.contextmanager
def _verification_directory(parent):
    path = None
    try:
        with early.sigterm_blocked():
            path = tempfile.mkdtemp(prefix=".nvidia-verify-", dir=parent)
        yield path
    finally:
        if path is not None:
            with early.sigterm_blocked():
                shutil.rmtree(path)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result
