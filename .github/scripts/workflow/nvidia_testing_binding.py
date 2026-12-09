import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import nvidia_early as early
import nvidia_pair_manifest as pair
import nvidia_testing_snapshot as snapshot

BINDING_NAMES = frozenset(("binding.json", "binding.json.gpg"))
V2_FILE_NAMES = (
    "early.cpio.gz",
    "runtime.raw",
    "source-and-notices.tar.gz",
    "pair-manifest.json",
    "snapshot.json",
)
MAX_CERT_SIZE = 1 << 20
LIMITS = {
    **snapshot._limits(),
    "snapshot.json": 1 << 20,
    "SHA256SUMS": 1 << 20,
    "SHA256SUMS.gpg": 1 << 20,
    "binding.json": 1 << 20,
    "binding.json.gpg": 1 << 20,
}


@contextlib.contextmanager
def gpg_home(parent):
    directory = None
    env = None
    try:
        with early.sigterm_blocked():
            directory = tempfile.mkdtemp(prefix=".binding-gpg-", dir=parent)
            env = {
                "PATH": os.environ.get("PATH", os.defpath),
                "HOME": directory,
                "GNUPGHOME": directory,
            }
            (Path(directory) / "gpg-agent.conf").write_text(
                "allow-loopback-pinentry\npinentry-program /bin/false\n"
            )
        yield env
    finally:
        if directory is not None:
            with early.sigterm_blocked():
                try:
                    subprocess.run(
                        ["gpgconf", "--homedir", directory, "--kill", "gpg-agent"],
                        env=env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=True,
                        timeout=10,
                    )
                finally:
                    shutil.rmtree(directory)


def gpg(args, env, data=None):
    result = subprocess.run(
        ["gpg", "--batch", "--yes", "--no-tty", "--pinentry-mode", "loopback", *args],
        input=data,
        env=env,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        raise ValueError("OpenPGP operation failed")
    return result.stdout


def verify_signature(directory, keyring, fingerprint, name):
    with gpg_home(directory.parent) as env:
        gpg(["--import"], env, snapshot._read(Path(keyring), 4 << 20))
        status = gpg(
            [
                "--status-fd",
                "1",
                "--verify",
                str(directory / (name + ".gpg")),
                str(directory / name),
            ],
            env,
        ).decode("ascii", "strict")
        lines = [
            line.split() for line in status.splitlines() if line.startswith("[GNUPG:] ")
        ]
        valid = [line for line in lines if len(line) > 2 and line[1] == "VALIDSIG"]
        if (
            len(valid) != 1
            or fingerprint not in (valid[0][2], valid[0][-1])
            or any(
                len(line) > 1
                and line[1]
                in {
                    "EXPKEYSIG",
                    "EXPSIG",
                    "REVKEYSIG",
                    "KEYEXPIRED",
                    "SIGEXPIRED",
                    "BADSIG",
                    "ERRSIG",
                    "NO_PUBKEY",
                }
                for line in lines
            )
        ):
            raise ValueError("invalid or expired signer")


def identity(image_digest, architecture):
    if (
        not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest)
        or architecture != "x86_64"
    ):
        raise ValueError("invalid image identity")


def copy_snapshot(source, target, names):
    source = Path(source)
    if (
        source.is_symlink()
        or not source.is_dir()
        or {p.name for p in source.iterdir()} != names
    ):
        raise ValueError("unexpected snapshot directory listing")
    for name in sorted(names):
        stream, _ = early.open_regular(source / name, LIMITS[name])
        with stream, (target / name).open("xb") as output:
            if os.fstat(stream.fileno()).st_nlink != 1:
                raise ValueError("hardlinked snapshot file")
            shutil.copyfileobj(stream, output, 1 << 20)
    if {p.name for p in source.iterdir()} != names:
        raise ValueError("snapshot directory changed")


def validate_snapshot(directory, keyring):
    doc = json.loads(
        snapshot._read(directory / "snapshot.json", 1 << 20),
        object_pairs_hook=snapshot._unique,
    )
    if not isinstance(doc, dict):
        raise TypeError("invalid snapshot")
    fingerprint = snapshot._fingerprint(doc.get("gpg_key_fingerprint"))
    verify_signature(directory, keyring, fingerprint, "SHA256SUMS")
    artifacts = [
        snapshot._hash(directory / name, LIMITS[name])
        for name in sorted(snapshot.NAMES)
    ]
    signed = sorted(
        [*artifacts, snapshot._hash(directory / "snapshot.json", 1 << 20)],
        key=lambda item: item["filename"],
    )
    sums = "".join(
        f"{item['sha256']}  {item['filename']}\n" for item in signed
    ).encode()
    if snapshot._read(directory / "SHA256SUMS", 1 << 20) != sums:
        raise ValueError("checksums mismatch")
    keys = snapshot.META_KEYS | {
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
        set(doc) != keys
        or type(doc["schema_version"]) is not int
        or doc["schema_version"] != 1
        or doc["channel"] != "testing-feature-staging"
        or doc["feature"] != "nvidia"
        or doc["driver_version"] != pair.DRIVER
        or doc["artifacts"] != artifacts
        or not all(
            isinstance(item, dict) and type(item.get("size")) is int
            for item in doc["artifacts"]
        )
    ):
        raise ValueError("snapshot metadata mismatch")
    snapshot._execution({key: doc[key] for key in snapshot.META_KEYS})
    with tempfile.TemporaryDirectory(
        prefix=".binding-pair-", dir=directory.parent
    ) as tmp:
        bundle = Path(tmp)
        for name in snapshot.NAMES:
            stream, _ = early.open_regular(directory / name, LIMITS[name])
            with stream, (bundle / name).open("xb") as output:
                shutil.copyfileobj(stream, output, 1 << 20)
        manifest = pair.verify_pair_bundle(
            bundle / "pair-manifest.json",
            bundle,
            expected_version=doc["version"],
            expected_kernel_release=doc["kernel_release"],
        )
        if any(type(manifest[name]["size"]) is not int for name in pair.DEFAULT_NAMES):
            raise ValueError("invalid manifest artifact size")
    return doc


def binding_document(directory, doc, image_digest, architecture):
    return {
        "schema": 1,
        "image_digest": image_digest,
        "architecture": architecture,
        "version": doc["version"],
        "kernel": doc["kernel_release"],
        "snapshot_sha256": snapshot._hash(directory / "snapshot.json", 1 << 20)[
            "sha256"
        ],
        "pair_manifest_sha256": snapshot._hash(
            directory / "pair-manifest.json", LIMITS["pair-manifest.json"]
        )["sha256"],
        "sha256sums_sha256": hashlib.sha256(
            snapshot._read(directory / "SHA256SUMS", 1 << 20)
        ).hexdigest(),
    }


def verify_binding(
    directory, *, binding, binding_sig, keyring, image_digest, architecture
):
    identity(image_digest, architecture)
    with (
        early.sigterm_guard(),
        tempfile.TemporaryDirectory(
            prefix=".binding-verify-", dir=Path(directory).parent
        ) as tmp,
    ):
        stage = Path(tmp)
        copy_snapshot(directory, stage, snapshot.ALL_NAMES)
        for source, name in (
            (binding, "binding.json"),
            (binding_sig, "binding.json.gpg"),
        ):
            stream, _ = early.open_regular(Path(source), LIMITS[name])
            with stream, (stage / name).open("xb") as output:
                if os.fstat(stream.fileno()).st_nlink != 1:
                    raise ValueError("hardlinked binding file")
                shutil.copyfileobj(stream, output, 1 << 20)
        doc = validate_snapshot(stage, keyring)
        verify_signature(stage, keyring, doc["gpg_key_fingerprint"], "binding.json")
        binding = json.loads(
            snapshot._read(stage / "binding.json", 1 << 20),
            object_pairs_hook=snapshot._unique,
        )
        expected = binding_document(stage, doc, image_digest, architecture)
        if (
            not isinstance(binding, dict)
            or type(binding.get("schema")) is not int
            or binding != expected
        ):
            raise ValueError("binding mismatch")
        return binding


def build_binding(
    directory,
    *,
    output_dir,
    keyring,
    image_digest,
    architecture,
    signing_key,
    passphrase="",
):
    identity(image_digest, architecture)
    if not isinstance(signing_key, bytes) or not signing_key:
        raise ValueError("invalid signing key")
    directory = Path(directory)
    output_dir = Path(output_dir)
    if (
        output_dir.is_symlink()
        or not output_dir.is_dir()
        or output_dir.resolve() == directory.resolve()
    ):
        raise ValueError("invalid output directory")
    if any(
        (output_dir / name).exists() or (output_dir / name).is_symlink()
        for name in BINDING_NAMES
    ):
        raise ValueError("binding output already exists")
    with (
        early.sigterm_guard(),
        tempfile.TemporaryDirectory(
            prefix=".binding-stage-", dir=directory.parent
        ) as tmp,
    ):
        stage = Path(tmp)
        copy_snapshot(directory, stage, snapshot.ALL_NAMES)
        doc = validate_snapshot(stage, keyring)
        binding = binding_document(stage, doc, image_digest, architecture)
        (stage / "binding.json").write_text(
            json.dumps(binding, sort_keys=True, indent=2) + "\n"
        )
        with gpg_home(stage) as env:
            gpg(["--import"], env, signing_key)
            gpg(
                [
                    "--passphrase-fd",
                    "0",
                    "--local-user",
                    doc["gpg_key_fingerprint"],
                    "--output",
                    str(stage / "binding.json.gpg"),
                    "--detach-sign",
                    str(stage / "binding.json"),
                ],
                env,
                passphrase.encode() + b"\n",
            )
        verify_signature(stage, keyring, doc["gpg_key_fingerprint"], "binding.json")
        for name in snapshot.ALL_NAMES:
            if snapshot._hash(directory / name, LIMITS[name]) != snapshot._hash(
                stage / name, LIMITS[name]
            ):
                raise ValueError("snapshot changed during binding")
        created = []
        try:
            for name in ("binding.json", "binding.json.gpg"):
                with early.sigterm_blocked():
                    output = (output_dir / name).open("xb")
                    created.append(output_dir / name)
                with output:
                    output.write((stage / name).read_bytes())
                    output.flush()
                    os.fsync(output.fileno())
            verify_binding(
                directory,
                binding=output_dir / "binding.json",
                binding_sig=output_dir / "binding.json.gpg",
                keyring=keyring,
                image_digest=image_digest,
                architecture=architecture,
            )
            early.sync_directory(output_dir)
        except BaseException:
            for path in reversed(created):
                path.unlink(missing_ok=True)
            raise
        return binding


def cert_sha256(cert_path):
    data = snapshot._read(Path(cert_path), MAX_CERT_SIZE)
    if not data:
        raise ValueError("empty module signing certificate")
    return hashlib.sha256(data).hexdigest()


def identity_v2(
    *,
    channel,
    revision,
    architecture,
    os_version_id,
    module_signing_cert_sha256,
):
    if (
        not isinstance(channel, str)
        or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", channel)
        or type(revision) is not int
        or not 1 <= revision <= 999999
        or architecture != "x86_64"
        or not isinstance(os_version_id, str)
        or not re.fullmatch(r"[0-9]{1,8}", os_version_id)
        or not isinstance(module_signing_cert_sha256, str)
        or not re.fullmatch(r"[0-9a-f]{64}", module_signing_cert_sha256)
    ):
        raise ValueError("invalid decoupled binding identity")


def binding_document_v2(
    directory,
    doc,
    *,
    channel,
    revision,
    architecture,
    os_version_id,
    module_signing_cert_sha256,
):
    identity_v2(
        channel=channel,
        revision=revision,
        architecture=architecture,
        os_version_id=os_version_id,
        module_signing_cert_sha256=module_signing_cert_sha256,
    )
    if doc["version"].split(".", 1)[0] != os_version_id:
        raise ValueError("snapshot version does not match os_version_id")
    return {
        "schema": 2,
        "channel": channel,
        "feature": "nvidia",
        "driver_version": doc["driver_version"],
        "revision": revision,
        "kernel": doc["kernel_release"],
        "architecture": architecture,
        "os_version_id": os_version_id,
        "module_signing_cert_sha256": module_signing_cert_sha256,
        "files": {
            name: snapshot._hash(directory / name, LIMITS[name])["sha256"]
            for name in sorted(V2_FILE_NAMES)
        },
    }


def verify_binding_v2(
    directory,
    *,
    binding,
    binding_sig,
    keyring,
    channel,
    revision,
    architecture,
    os_version_id,
    module_signing_cert_sha256,
):
    identity_v2(
        channel=channel,
        revision=revision,
        architecture=architecture,
        os_version_id=os_version_id,
        module_signing_cert_sha256=module_signing_cert_sha256,
    )
    with (
        early.sigterm_guard(),
        tempfile.TemporaryDirectory(
            prefix=".binding-verify-", dir=Path(directory).parent
        ) as tmp,
    ):
        stage = Path(tmp)
        copy_snapshot(directory, stage, snapshot.ALL_NAMES)
        for source, name in (
            (binding, "binding.json"),
            (binding_sig, "binding.json.gpg"),
        ):
            stream, _ = early.open_regular(Path(source), LIMITS[name])
            with stream, (stage / name).open("xb") as output:
                if os.fstat(stream.fileno()).st_nlink != 1:
                    raise ValueError("hardlinked binding file")
                shutil.copyfileobj(stream, output, 1 << 20)
        doc = validate_snapshot(stage, keyring)
        verify_signature(stage, keyring, doc["gpg_key_fingerprint"], "binding.json")
        parsed = json.loads(
            snapshot._read(stage / "binding.json", 1 << 20),
            object_pairs_hook=snapshot._unique,
        )
        expected = binding_document_v2(
            stage,
            doc,
            channel=channel,
            revision=revision,
            architecture=architecture,
            os_version_id=os_version_id,
            module_signing_cert_sha256=module_signing_cert_sha256,
        )
        if (
            not isinstance(parsed, dict)
            or type(parsed.get("schema")) is not int
            or type(parsed.get("revision")) is not int
            or parsed != expected
        ):
            raise ValueError("binding mismatch")
        return parsed


def build_binding_v2(
    directory,
    *,
    output_dir,
    keyring,
    channel,
    revision,
    architecture,
    os_version_id,
    module_signing_cert_sha256,
    signing_key,
    passphrase="",
):
    identity_v2(
        channel=channel,
        revision=revision,
        architecture=architecture,
        os_version_id=os_version_id,
        module_signing_cert_sha256=module_signing_cert_sha256,
    )
    if not isinstance(signing_key, bytes) or not signing_key:
        raise ValueError("invalid signing key")
    directory = Path(directory)
    output_dir = Path(output_dir)
    if (
        output_dir.is_symlink()
        or not output_dir.is_dir()
        or output_dir.resolve() == directory.resolve()
    ):
        raise ValueError("invalid output directory")
    if any(
        (output_dir / name).exists() or (output_dir / name).is_symlink()
        for name in BINDING_NAMES
    ):
        raise ValueError("binding output already exists")
    with (
        early.sigterm_guard(),
        tempfile.TemporaryDirectory(
            prefix=".binding-stage-", dir=directory.parent
        ) as tmp,
    ):
        stage = Path(tmp)
        copy_snapshot(directory, stage, snapshot.ALL_NAMES)
        doc = validate_snapshot(stage, keyring)
        binding = binding_document_v2(
            stage,
            doc,
            channel=channel,
            revision=revision,
            architecture=architecture,
            os_version_id=os_version_id,
            module_signing_cert_sha256=module_signing_cert_sha256,
        )
        (stage / "binding.json").write_text(
            json.dumps(binding, sort_keys=True, indent=2) + "\n"
        )
        with gpg_home(stage) as env:
            gpg(["--import"], env, signing_key)
            gpg(
                [
                    "--passphrase-fd",
                    "0",
                    "--local-user",
                    doc["gpg_key_fingerprint"],
                    "--output",
                    str(stage / "binding.json.gpg"),
                    "--detach-sign",
                    str(stage / "binding.json"),
                ],
                env,
                passphrase.encode() + b"\n",
            )
        verify_signature(stage, keyring, doc["gpg_key_fingerprint"], "binding.json")
        for name in snapshot.ALL_NAMES:
            if snapshot._hash(directory / name, LIMITS[name]) != snapshot._hash(
                stage / name, LIMITS[name]
            ):
                raise ValueError("snapshot changed during binding")
        created = []
        try:
            for name in ("binding.json", "binding.json.gpg"):
                with early.sigterm_blocked():
                    output = (output_dir / name).open("xb")
                    created.append(output_dir / name)
                with output:
                    output.write((stage / name).read_bytes())
                    output.flush()
                    os.fsync(output.fileno())
            verify_binding_v2(
                directory,
                binding=output_dir / "binding.json",
                binding_sig=output_dir / "binding.json.gpg",
                keyring=keyring,
                channel=channel,
                revision=revision,
                architecture=architecture,
                os_version_id=os_version_id,
                module_signing_cert_sha256=module_signing_cert_sha256,
            )
            early.sync_directory(output_dir)
        except BaseException:
            for path in reversed(created):
                path.unlink(missing_ok=True)
            raise
        return binding


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("build", "verify"):
        sub = commands.add_parser(command)
        for name in ("snapshot-dir", "image-digest", "architecture", "keyring"):
            sub.add_argument("--" + name, required=True)
        if command == "build":
            sub.add_argument("--output-dir", required=True)
            group = sub.add_mutually_exclusive_group(required=True)
            group.add_argument("--signing-key")
            group.add_argument("--signing-key-env")
        else:
            sub.add_argument("--binding", required=True)
            sub.add_argument("--binding-sig", required=True)
    args = parser.parse_args()
    try:
        common = {
            "keyring": args.keyring,
            "image_digest": args.image_digest,
            "architecture": args.architecture,
        }
        if args.command == "build":
            key = (
                snapshot._read(Path(args.signing_key), 4 << 20)
                if args.signing_key
                else os.environ[args.signing_key_env].encode()
            )
            result = build_binding(
                args.snapshot_dir,
                **common,
                output_dir=args.output_dir,
                signing_key=key,
                passphrase=os.environ.get("NVIDIA_GPG_PASSPHRASE", ""),
            )
        else:
            result = verify_binding(
                args.snapshot_dir,
                **common,
                binding=args.binding,
                binding_sig=args.binding_sig,
            )
        print(json.dumps(result, sort_keys=True))
    except (
        ValueError,
        TypeError,
        OSError,
        KeyError,
        UnicodeError,
        subprocess.SubprocessError,
    ) as error:
        print(f"nvidia-testing-binding: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
