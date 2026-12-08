import contextlib
import fcntl
import gzip
import hashlib
import inspect
import io
import json
import os
import runpy
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

PROGRAM = (
    Path(__file__).parents[1]
    / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-pair"
)


def test_mok_enrolled(tmp_path):
    cert = tmp_path / "cert.der"
    cert.write_bytes(b"certificate")
    mokutil = tmp_path / "mokutil"
    mokutil.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--sb-state" ]; then echo "SecureBoot enabled"; '
        'elif [ "$1" = "--test-key" ]; then echo "is already enrolled"; '
        "else exit 4; fi\n"
    )
    mokutil.chmod(0o755)
    result = subprocess.run(
        [str(PROGRAM), "check-mok", "--certificate", str(cert)],
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(result.stdout)["allow_activation"] is True


def test_mok_denies_other_states(tmp_path, sb_state, key_state, expected):
    cert = tmp_path / "cert.der"
    cert.write_bytes(b"certificate")
    mokutil = tmp_path / "mokutil"
    log = tmp_path / "calls"
    mokutil.write_text(
        "#!/bin/sh\n"
        f'echo "$1" >> "{log}"\n'
        f'if [ "$1" = "--sb-state" ]; then echo "{sb_state}"; '
        f'elif [ "$1" = "--test-key" ]; then echo "{key_state}"; '
        "else exit 4; fi\n"
    )
    mokutil.chmod(0o755)
    result = subprocess.run(
        [str(PROGRAM), "check-mok", "--certificate", str(cert)],
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(result.stdout)
    assert data["status"] == expected
    assert data["allow_activation"] is False
    if expected == "not_enrolled":
        assert data["instructions"]
    assert set(log.read_text().splitlines()) <= {"--sb-state", "--test-key"}


def test_mok_missing_tool_is_unavailable(tmp_path):
    cert = tmp_path / "cert.der"
    cert.write_bytes(b"certificate")
    result = subprocess.run(
        ["/usr/bin/python3", str(PROGRAM), "check-mok", "--certificate", str(cert)],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(result.stdout)
    assert data["status"] == "unavailable"
    assert data["allow_activation"] is False


def test_mok_command_failure_denies_activation(tmp_path, monkeypatch, failure):
    cert = tmp_path / "cert.der"
    cert.write_bytes(b"certificate")
    module = runpy.run_path(str(PROGRAM))

    def fail(*args, **kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(args[0], 10)
        return subprocess.CompletedProcess(args[0], 1, "", "error")

    monkeypatch.setattr(subprocess, "run", fail)
    result = module["check_mok"](cert)
    assert result["status"] == "error"
    assert result["allow_activation"] is False


def sha(data):
    return hashlib.sha256(data).hexdigest()


@contextlib.contextmanager
def signing(tmp_path, expired=False):
    home = tmp_path / "gpg"
    home.mkdir(mode=0o700)
    (home / "gpg-agent.conf").write_text(
        "allow-loopback-pinentry\npinentry-program /bin/false\n"
    )
    env = {
        key: value
        for key, value in os.environ.items()
        if key
        not in {"DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "GPG_TTY"}
    }
    env["GNUPGHOME"] = str(home)
    subprocess.run(
        [
            "gpg",
            *(["--faked-system-time", "20200101T000000"] if expired else []),
            "--batch",
            "--no-tty",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-generate-key",
            "Test Signer <test@example.org>",
            "ed25519",
            "sign",
            "30d" if expired else "0",
        ],
        env=env,
        capture_output=True,
        check=True,
    )
    keys = subprocess.run(
        ["gpg", "--batch", "--with-colons", "--list-keys"],
        env=env,
        capture_output=True,
        check=True,
        text=True,
    ).stdout
    fingerprint = next(
        line.split(":")[9] for line in keys.splitlines() if line.startswith("fpr:")
    )
    keyring = tmp_path / "public.gpg"
    keyring.write_bytes(
        subprocess.run(
            ["gpg", "--batch", "--export", fingerprint],
            env=env,
            capture_output=True,
            check=True,
        ).stdout
    )

    def sign(path):
        subprocess.run(
            [
                "gpg",
                *(["--faked-system-time", "20200102T000000"] if expired else []),
                "--batch",
                "--yes",
                "--detach-sign",
                "--output",
                str(path) + ".gpg",
                str(path),
            ],
            env=env,
            capture_output=True,
            check=True,
        )

    try:
        yield keyring, fingerprint, sign
    finally:
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, check=False)


def bundle(tmp_path, signing):
    keyring, fingerprint, sign = signing
    source = tmp_path / "snapshot"
    source.mkdir()
    runtime = bytearray(1152)
    runtime[1024:1028] = bytes.fromhex("e2e1f5e0")
    cpio_name = b"TRAILER!!!\0"
    cpio_fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(cpio_name), 0]
    cpio_header = b"070701" + b"".join(
        f"{field:08x}".encode("ascii") for field in cpio_fields
    )
    contents = {
        "early.cpio.gz": gzip.compress(cpio_header + cpio_name + b"\0" * 3),
        "runtime.raw": bytes(runtime),
        "source-and-notices.tar.gz": b"source",
    }
    entries = {
        name: {"filename": name, "size": len(data), "sha256": sha(data)}
        for name, data in contents.items()
    }
    manifest = {
        "schema_version": 1,
        "feature": "nvidia",
        "version": "45.20261125.1",
        "kernel_release": "6.12.0-test",
        "driver_version": "620.70.06",
        "early_cpio_gz": entries["early.cpio.gz"],
        "runtime_raw": entries["runtime.raw"],
        "source_and_notices_tar_gz": entries["source-and-notices.tar.gz"],
    }
    contents["pair-manifest.json"] = json.dumps(manifest).encode()
    artifacts = [
        {"filename": name, "size": len(data), "sha256": sha(data)}
        for name, data in sorted(contents.items())
    ]
    snapshot = {
        "schema_version": 1,
        "channel": "testing-feature-staging",
        "feature": "nvidia",
        "version": manifest["version"],
        "kernel_release": manifest["kernel_release"],
        "driver_version": manifest["driver_version"],
        "artifacts": artifacts,
        "gpg_key_fingerprint": fingerprint,
        "repository": "luminusOS/images",
        "workflow": "test",
        "sha": "a" * 40,
        "run_id": 1,
        "run_attempt": 1,
    }
    contents["snapshot.json"] = json.dumps(snapshot).encode()
    for name, data in contents.items():
        (source / name).write_bytes(data)
    (source / "SHA256SUMS").write_text(
        "".join(f"{sha(data)}  {name}\n" for name, data in sorted(contents.items()))
    )
    sign(source / "SHA256SUMS")
    digest = "sha256:" + "b" * 64
    binding = tmp_path / "binding.json"
    binding.write_text(
        json.dumps(
            {
                "schema": 1,
                "image_digest": digest,
                "architecture": "x86_64",
                "version": manifest["version"],
                "kernel": manifest["kernel_release"],
                "snapshot_sha256": sha(contents["snapshot.json"]),
                "pair_manifest_sha256": sha(contents["pair-manifest.json"]),
            }
        )
    )
    sign(binding)
    store = tmp_path / "store"
    store.mkdir()
    return {
        "source": source,
        "binding": binding,
        "keyring": keyring,
        "store": store,
        "digest": digest,
        "kernel": manifest["kernel_release"],
        "version": manifest["version"],
    }


def command(bundle):
    return [
        str(PROGRAM),
        "publish",
        "--source",
        str(bundle["source"]),
        "--binding",
        str(bundle["binding"]),
        "--binding-sig",
        str(bundle["binding"]) + ".gpg",
        "--keyring",
        str(bundle["keyring"]),
        "--store",
        str(bundle["store"]),
        "--expected-image-digest",
        bundle["digest"],
        "--expected-architecture",
        "x86_64",
        "--expected-kernel",
        bundle["kernel"],
        "--expected-version",
        bundle["version"],
    ]


def test_publish_valid_snapshot(bundle):
    result = subprocess.run(
        command(bundle), capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    target = bundle["store"] / bundle["digest"][7:] / bundle["kernel"]
    assert (target / "binding.json").read_bytes() == bundle["binding"].read_bytes()
    assert (target / "runtime.raw").read_bytes() == (
        bundle["source"] / "runtime.raw"
    ).read_bytes()
    assert target.stat().st_mode & 0o777 == 0o700


def test_publish_rejects_tampering(bundle, name):
    (bundle["source"] / name).write_bytes(b"tampered")
    result = subprocess.run(command(bundle), capture_output=True, check=False)
    assert result.returncode != 0
    assert not (bundle["store"] / bundle["digest"][7:] / bundle["kernel"]).exists()


def test_expired_key_rejected(bundle):
    verification = subprocess.run(
        [
            "gpg",
            "--batch",
            "--status-fd",
            "1",
            "--verify",
            str(bundle["source"] / "SHA256SUMS.gpg"),
            str(bundle["source"] / "SHA256SUMS"),
        ],
        env={**os.environ, "GNUPGHOME": str(bundle["source"].parent / "gpg")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert "[GNUPG:] EXPKEYSIG " in verification.stdout
    result = subprocess.run(
        command(bundle), capture_output=True, text=True, check=False
    )
    assert result.returncode != 0
    assert "signature invalid or expired" in result.stderr


def test_publish_rejects_wrong_expected_identity(bundle, field):
    args = command(bundle)
    args[args.index(field) + 1] = {
        "--expected-image-digest": "sha256:" + "c" * 64,
        "--expected-architecture": "aarch64",
        "--expected-kernel": "6.12.1-test",
        "--expected-version": "45.abcdef123456",
    }[field]
    result = subprocess.run(args, capture_output=True, check=False)
    assert result.returncode != 0


def test_publish_rejects_invalid_signatures(bundle, name):
    path = (
        (bundle["source"] / name)
        if name.startswith("SHA")
        else Path(str(bundle["binding"]) + ".gpg")
    )
    path.write_bytes(b"not a signature")
    result = subprocess.run(command(bundle), capture_output=True, check=False)
    assert result.returncode != 0


def test_publish_rejects_wrong_signing_key(bundle, tmp_path, name):
    home = tmp_path / "other-gpg"
    home.mkdir(mode=0o700)
    env = {**os.environ, "GNUPGHOME": str(home)}
    try:
        subprocess.run(
            [
                "gpg",
                "--batch",
                "--passphrase",
                "",
                "--quick-generate-key",
                "Other <other@example.org>",
                "ed25519",
                "sign",
                "0",
            ],
            env=env,
            capture_output=True,
            check=True,
        )
        path = bundle["source"] / name if name == "SHA256SUMS" else bundle["binding"]
        subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--detach-sign",
                "--output",
                str(path) + ".gpg",
                str(path),
            ],
            env=env,
            capture_output=True,
            check=True,
        )
        result = subprocess.run(command(bundle), capture_output=True, check=False)
        assert result.returncode != 0
    finally:
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=env, check=False)


def test_publish_restores_sigterm_handler(bundle):
    module = runpy.run_path(str(PROGRAM))
    parser = module["argparse"].Namespace(
        source=str(bundle["source"] / "missing"),
        binding=str(bundle["binding"]),
        binding_sig=str(bundle["binding"]) + ".gpg",
        keyring=str(bundle["keyring"]),
        store=str(bundle["store"]),
        expected_image_digest=bundle["digest"],
        expected_architecture="x86_64",
        expected_kernel=bundle["kernel"],
        expected_version=bundle["version"],
    )
    previous = signal.getsignal(signal.SIGTERM)
    with unittest.TestCase().assertRaises(OSError):
        module["publish"](parser)
    assert signal.getsignal(signal.SIGTERM) == previous


def test_publish_rejects_unsafe_directory(bundle, kind):
    source = bundle["source"]
    if kind == "extra":
        (source / "extra").write_bytes(b"extra")
    else:
        path = source / "runtime.raw"
        path.unlink()
        if kind == "symlink":
            path.symlink_to(source / "early.cpio.gz")
        else:
            os.link(source / "early.cpio.gz", path)
    result = subprocess.run(command(bundle), capture_output=True, check=False)
    assert result.returncode != 0


def test_publish_rejects_snapshot_swap(bundle, signing):
    _, _, sign = signing
    other = bundle["source"].parent / "other"
    shutil.copytree(bundle["source"], other)
    doc = json.loads((other / "snapshot.json").read_bytes())
    doc["repository"] = "other/image"
    (other / "snapshot.json").write_text(json.dumps(doc))
    names = [
        "early.cpio.gz",
        "pair-manifest.json",
        "runtime.raw",
        "snapshot.json",
        "source-and-notices.tar.gz",
    ]
    (other / "SHA256SUMS").write_text(
        "".join(f"{sha((other / name).read_bytes())}  {name}\n" for name in names)
    )
    sign(other / "SHA256SUMS")
    other_binding = bundle["source"].parent / "other-binding.json"
    other_doc = json.loads(bundle["binding"].read_text())
    other_doc["image_digest"] = "sha256:" + "c" * 64
    other_doc["architecture"] = "aarch64"
    other_doc["snapshot_sha256"] = sha((other / "snapshot.json").read_bytes())
    other_binding.write_text(json.dumps(other_doc))
    sign(other_binding)
    other_bundle = {
        **bundle,
        "source": other,
        "binding": other_binding,
        "digest": other_doc["image_digest"],
    }
    other_args = command(other_bundle)
    other_args[other_args.index("--expected-architecture") + 1] = "aarch64"
    assert subprocess.run(other_args, capture_output=True, check=False).returncode == 0
    bundle["source"] = other
    result = subprocess.run(
        command(bundle), capture_output=True, text=True, check=False
    )
    assert result.returncode != 0
    assert "binding hash mismatch" in result.stderr


def test_publish_concurrency(bundle):
    processes = [
        subprocess.Popen(
            command(bundle), stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        for _ in range(2)
    ]
    results = [process.communicate(timeout=30) for process in processes]
    assert sorted(process.returncode for process in processes) == [0, 1], results
    target = bundle["store"] / bundle["digest"][7:] / bundle["kernel"]
    assert (target / "snapshot.json").read_bytes() == (
        bundle["source"] / "snapshot.json"
    ).read_bytes()
    assert not list(bundle["store"].glob(".nvidia-pair-*"))


def test_publish_sigterm_waiting_for_lock(bundle):
    lock = bundle["store"] / ".nvidia-pair.lock"
    with lock.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        process = subprocess.Popen(
            command(bundle), stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                stage = list(bundle["store"].glob(".nvidia-pair-*"))
                if (
                    stage
                    and (stage[0] / "binding.json.gpg").exists()
                    and not list(stage[0].glob(".gpg-*"))
                ):
                    break
                time.sleep(0.02)
            else:
                raise AssertionError("staging did not start")
            process.send_signal(signal.SIGTERM)
            process.communicate(timeout=20)
            assert process.returncode != 0
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
    assert not list(bundle["store"].glob(".nvidia-pair-*"))
    assert not (bundle["store"] / bundle["digest"][7:] / bundle["kernel"]).exists()


def test_mok_fifo_returns_without_blocking(tmp_path):
    fifo = tmp_path / "certificate"
    os.mkfifo(fifo)
    result = subprocess.run(
        [str(PROGRAM), "check-mok", "--certificate", str(fifo)],
        capture_output=True,
        text=True,
        timeout=2,
        check=True,
    )
    assert json.loads(result.stdout)["allow_activation"] is False


def publish_args(module, bundle):
    return module["argparse"].Namespace(
        source=str(bundle["source"]),
        binding=str(bundle["binding"]),
        binding_sig=str(bundle["binding"]) + ".gpg",
        keyring=str(bundle["keyring"]),
        store=str(bundle["store"]),
        expected_image_digest=bundle["digest"],
        expected_architecture="x86_64",
        expected_kernel=bundle["kernel"],
        expected_version=bundle["version"],
    )


def replacement_args(module, bundle):
    args = publish_args(module, bundle)
    args.replace_invalid = True
    args.verify_helper = "/bin/false"
    target = bundle["store"] / bundle["digest"][7:] / bundle["kernel"]
    target.mkdir(parents=True)
    (target / "old").write_bytes(b"old invalid pair")
    return args, target


def test_replace_invalid_rolls_back_commit_fsync_failure(bundle, monkeypatch):
    module = runpy.run_path(str(PROGRAM))
    args, target = replacement_args(module, bundle)
    original_fsync = os.fsync
    failed = False

    def inject(fd):
        nonlocal failed
        if (
            not failed
            and (target / "binding.json").exists()
            and Path(f"/proc/self/fd/{fd}").resolve() == target.parent
        ):
            failed = True
            raise OSError("commit fsync failed")
        return original_fsync(fd)

    monkeypatch.setattr(os, "fsync", inject)
    with unittest.TestCase().assertRaisesRegex(OSError, "commit fsync failed"):
        module["publish"](args)
    assert failed
    assert (target / "old").read_bytes() == b"old invalid pair"
    assert not list(bundle["store"].glob(".nvidia-replaced-*"))
    assert not list(bundle["store"].glob(".nvidia-pair-*"))


def test_replace_invalid_backup_cleanup_failure_is_success(bundle, monkeypatch):
    module = runpy.run_path(str(PROGRAM))
    args, target = replacement_args(module, bundle)
    original_rmtree = shutil.rmtree

    def inject(path, *args, **kwargs):
        if Path(path).name.startswith(".nvidia-replaced-"):
            raise OSError("backup cleanup failed")
        return original_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", inject)
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        module["publish"](args)
    assert "backup cleanup failed" in err.getvalue()
    assert (target / "binding.json").read_bytes() == bundle["binding"].read_bytes()
    assert len(list(bundle["store"].glob(".nvidia-replaced-*"))) == 1


def test_replace_invalid_cleanup_fsync_failure_is_success(bundle, monkeypatch):
    module = runpy.run_path(str(PROGRAM))
    args, target = replacement_args(module, bundle)
    original_fsync = os.fsync
    failed = False

    def inject(fd):
        nonlocal failed
        if (
            not failed
            and (target / "binding.json").exists()
            and not list(bundle["store"].glob(".nvidia-replaced-*"))
            and Path(f"/proc/self/fd/{fd}").resolve() == bundle["store"]
        ):
            failed = True
            raise OSError("cleanup fsync failed")
        return original_fsync(fd)

    monkeypatch.setattr(os, "fsync", inject)
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        module["publish"](args)
    assert failed
    assert "cleanup fsync failed" in err.getvalue()
    assert (target / "binding.json").read_bytes() == bundle["binding"].read_bytes()


def test_publish_rolls_back_parent_fsync_failure(bundle, monkeypatch):
    module = runpy.run_path(str(PROGRAM))
    target = bundle["store"] / bundle["digest"][7:] / bundle["kernel"]
    original_fsync = os.fsync
    failed = False

    def inject(fd):
        nonlocal failed
        if (
            not failed
            and target.exists()
            and Path(f"/proc/self/fd/{fd}").resolve() == target.parent
        ):
            failed = True
            raise OSError("injected parent fsync failure")
        return original_fsync(fd)

    handler = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(os, "fsync", inject)
    with unittest.TestCase().assertRaisesRegex(
        OSError, "injected parent fsync failure"
    ):
        module["publish"](publish_args(module, bundle))
    assert failed
    assert not target.exists()
    assert not list(bundle["store"].glob(".nvidia-pair-*"))
    assert signal.getsignal(signal.SIGTERM) == handler


def test_publish_reports_publication_and_rollback_failures(bundle, monkeypatch):
    module = runpy.run_path(str(PROGRAM))
    target = bundle["store"] / bundle["digest"][7:] / bundle["kernel"]
    original_fsync = os.fsync

    def fail_sync(fd):
        if target.exists() and Path(f"/proc/self/fd/{fd}").resolve() == target.parent:
            raise OSError("publication fsync failed")
        original_fsync(fd)

    def fail_rollback(*args, **kwargs):
        raise OSError("rollback rename failed")

    monkeypatch.setattr(os, "fsync", fail_sync)
    monkeypatch.setattr(os, "rename", fail_rollback)
    handler = signal.getsignal(signal.SIGTERM)
    with unittest.TestCase().assertRaisesRegex(
        RuntimeError, "publication fsync failed.*rollback rename failed"
    ):
        module["publish"](publish_args(module, bundle))
    assert target.is_dir()
    assert signal.getsignal(signal.SIGTERM) == handler


def test_cleanup_failure_preserves_errors_and_restores_resources(
    bundle, monkeypatch, cleanup_exception
):
    module = runpy.run_path(str(PROGRAM))
    target = bundle["store"] / bundle["digest"][7:] / bundle["kernel"]
    original_fsync, original_open, original_close = os.fsync, os.open, os.close
    original_rmtree = shutil.rmtree
    handler = signal.getsignal(signal.SIGTERM)
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    opened = []
    closed = []
    failed = False

    def capture_open(path, flags, *args, **kwargs):
        fd = original_open(path, flags, *args, **kwargs)
        if flags & os.O_DIRECTORY or str(path) == ".nvidia-pair.lock":
            opened.append((str(path), fd))
        return fd

    def capture_close(fd):
        closed.append(fd)
        return original_close(fd)

    def fail_sync(fd):
        nonlocal failed
        if Path(f"/proc/self/fd/{fd}").resolve() == target.parent:
            if target.exists():
                failed = True
                raise OSError("publication fsync failed")
            if failed:
                raise OSError("rollback fsync failed")
        return original_fsync(fd)

    def fail_cleanup(path, *args, **kwargs):
        if Path(path).name.startswith(".nvidia-pair-"):
            raise cleanup_exception("stage cleanup failed")
        return original_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", capture_open)
    monkeypatch.setattr(os, "close", capture_close)
    monkeypatch.setattr(os, "fsync", fail_sync)
    monkeypatch.setattr(shutil, "rmtree", fail_cleanup)
    try:
        with unittest.TestCase().assertRaises(Exception) as raised:
            module["publish"](publish_args(module, bundle))
        message = str(raised.exception)
        assert "publication fsync failed" in message
        assert "rollback fsync failed" in message
        assert "stage cleanup failed" in message
        paths = {path for path, _ in opened}
        assert str(bundle["store"]) in paths
        assert str(bundle["source"]) in paths
        assert str(target.parent) in paths
        assert ".nvidia-pair.lock" in paths
        for path, fd in opened:
            if path in {
                str(bundle["store"]),
                str(bundle["source"]),
                str(target.parent),
                ".nvidia-pair.lock",
            }:
                assert fd in closed
        assert signal.getsignal(signal.SIGTERM) == handler
        assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == mask
    finally:
        signal.signal(signal.SIGTERM, handler)
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        for path, fd in opened:
            if (
                path in {str(bundle["store"]), str(bundle["source"])}
                and fd not in closed
            ):
                original_close(fd)


def test_publish_rolls_back_sigterm_after_rename(bundle, monkeypatch):
    module = runpy.run_path(str(PROGRAM))
    target = bundle["store"] / bundle["digest"][7:] / bundle["kernel"]
    namespace = module["publish"].__globals__
    if "rename_noreplace" in namespace:
        original = namespace["rename_noreplace"]

        def inject(*args):
            original(*args)
            os.kill(os.getpid(), signal.SIGTERM)

        monkeypatch.setitem(namespace, "rename_noreplace", inject)
    else:
        original = os.replace

        def inject(*args, **kwargs):
            original(*args, **kwargs)
            os.kill(os.getpid(), signal.SIGTERM)

        monkeypatch.setattr(os, "replace", inject)
    handler = signal.getsignal(signal.SIGTERM)
    with unittest.TestCase().assertRaises(InterruptedError):
        module["publish"](publish_args(module, bundle))
    assert not target.exists()
    assert not list(bundle["store"].glob(".nvidia-pair-*"))
    assert signal.getsignal(signal.SIGTERM) == handler


def test_publish_noreplace_rejects_noncooperating_creator(bundle, monkeypatch):
    module = runpy.run_path(str(PROGRAM))
    namespace = module["publish"].__globals__
    target = bundle["store"] / bundle["digest"][7:] / bundle["kernel"]
    if "rename_noreplace" in namespace:
        original = namespace["rename_noreplace"]

        def inject(*args):
            target.mkdir()
            return original(*args)

        monkeypatch.setitem(namespace, "rename_noreplace", inject)
    else:
        original = os.replace

        def inject(*args, **kwargs):
            target.mkdir()
            return original(*args, **kwargs)

        monkeypatch.setattr(os, "replace", inject)
    with unittest.TestCase().assertRaises(FileExistsError):
        module["publish"](publish_args(module, bundle))
    assert target.is_dir()
    assert list(target.iterdir()) == []
    assert not list(bundle["store"].glob(".nvidia-pair-*"))


class PatchScope:
    def __init__(self, stack):
        self.stack = stack

    def setattr(self, obj, name, value):
        self.stack.enter_context(mock.patch.object(obj, name, value))

    def setitem(self, mapping, name, value):
        self.stack.enter_context(mock.patch.dict(mapping, {name: value}))


class NvidiaPairRuntimeTests(unittest.TestCase):
    def run_case(self, case, *, expired=False, **values):
        with contextlib.ExitStack() as stack:
            tmp_path = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            parameters = inspect.signature(case).parameters
            arguments = dict(values)
            if "tmp_path" in parameters:
                arguments["tmp_path"] = tmp_path
            if "monkeypatch" in parameters:
                arguments["monkeypatch"] = PatchScope(stack)
            if "signing" in parameters or "bundle" in parameters:
                signer = stack.enter_context(signing(tmp_path, expired=expired))
                if "signing" in parameters:
                    arguments["signing"] = signer
                if "bundle" in parameters:
                    arguments["bundle"] = bundle(tmp_path, signer)
            case(**arguments)

    def test_mok_enrolled(self):
        self.run_case(test_mok_enrolled)

    def test_mok_denies_other_states(self):
        cases = [
            ("SecureBoot enabled", "is not enrolled", "not_enrolled"),
            ("SecureBoot disabled\nSecureBoot enabled", "", "error"),
            ("SecureBoot disabled\nSecureBoot enabled (enforced)", "", "error"),
            ("SecureBoot disabled\nunexpected line", "", "error"),
            ("SecureBoot enabled\nSecureBoot disabled", "", "error"),
            ("SecureBoot enabled\nPlatform is in Setup Mode", "", "error"),
            ("SecureBoot disabled\nSecureBoot disabled", "", "error"),
            ("", "", "error"),
            ("unknown", "is already enrolled", "error"),
        ]
        for sb_state, key_state, expected in cases:
            with self.subTest(expected=expected):
                self.run_case(
                    test_mok_denies_other_states,
                    sb_state=sb_state,
                    key_state=key_state,
                    expected=expected,
                )

    def test_disabled_secure_boot_allows_activation_without_testing_key(self):
        for state in (
            "SecureBoot disabled\n",
            "SecureBoot disabled\nPlatform is in Setup Mode\n",
        ):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                cert = Path(directory) / "certificate.der"
                cert.write_bytes(b"certificate")
                module = runpy.run_path(str(PROGRAM))
                response = subprocess.CompletedProcess(["mokutil"], 0, state, "")
                with mock.patch.object(subprocess, "run", return_value=response) as run:
                    result = module["check_mok"](cert)
                self.assertEqual(result["status"], "secure_boot_disabled")
                self.assertIs(result["allow_activation"], True)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args.args[0], ["mokutil", "--sb-state"])

    def test_mok_missing_tool_is_unavailable(self):
        self.run_case(test_mok_missing_tool_is_unavailable)

    def test_mok_command_failure_denies_activation(self):
        for failure in ("error", "timeout"):
            with self.subTest(failure=failure):
                self.run_case(
                    test_mok_command_failure_denies_activation, failure=failure
                )

    def test_publish_valid_snapshot(self):
        self.run_case(test_publish_valid_snapshot)

    def test_publish_rejects_tampering(self):
        for name in (
            "snapshot.json",
            "pair-manifest.json",
            "runtime.raw",
            "early.cpio.gz",
            "SHA256SUMS",
        ):
            with self.subTest(name=name):
                self.run_case(test_publish_rejects_tampering, name=name)

    def test_expired_key_rejected(self):
        self.run_case(test_expired_key_rejected, expired=True)

    def test_publish_rejects_wrong_expected_identity(self):
        for field in (
            "--expected-image-digest",
            "--expected-architecture",
            "--expected-kernel",
            "--expected-version",
        ):
            with self.subTest(field=field):
                self.run_case(test_publish_rejects_wrong_expected_identity, field=field)

    def test_publish_rejects_invalid_signatures(self):
        for name in ("SHA256SUMS.gpg", "binding.json.gpg"):
            with self.subTest(name=name):
                self.run_case(test_publish_rejects_invalid_signatures, name=name)

    def test_publish_rejects_wrong_signing_key(self):
        for name in ("SHA256SUMS", "binding.json"):
            with self.subTest(name=name):
                self.run_case(test_publish_rejects_wrong_signing_key, name=name)

    def test_publish_restores_sigterm_handler(self):
        self.run_case(test_publish_restores_sigterm_handler)

    def test_publish_rejects_unsafe_directory(self):
        for kind in ("extra", "symlink", "hardlink"):
            with self.subTest(kind=kind):
                self.run_case(test_publish_rejects_unsafe_directory, kind=kind)

    def test_publish_rejects_snapshot_swap(self):
        self.run_case(test_publish_rejects_snapshot_swap)

    def test_publish_concurrency(self):
        self.run_case(test_publish_concurrency)

    def test_publish_sigterm_waiting_for_lock(self):
        self.run_case(test_publish_sigterm_waiting_for_lock)

    def test_mok_fifo_returns_without_blocking(self):
        self.run_case(test_mok_fifo_returns_without_blocking)

    def test_publish_rolls_back_parent_fsync_failure(self):
        self.run_case(test_publish_rolls_back_parent_fsync_failure)

    def test_replace_invalid_rolls_back_commit_fsync_failure(self):
        self.run_case(test_replace_invalid_rolls_back_commit_fsync_failure)

    def test_replace_invalid_backup_cleanup_failure_is_success(self):
        self.run_case(test_replace_invalid_backup_cleanup_failure_is_success)

    def test_replace_invalid_cleanup_fsync_failure_is_success(self):
        self.run_case(test_replace_invalid_cleanup_fsync_failure_is_success)

    def test_publish_reports_publication_and_rollback_failures(self):
        self.run_case(test_publish_reports_publication_and_rollback_failures)

    def test_cleanup_failure_preserves_errors_and_restores_resources(self):
        for exception in (OSError, RuntimeError):
            with self.subTest(exception=exception.__name__):
                self.run_case(
                    test_cleanup_failure_preserves_errors_and_restores_resources,
                    cleanup_exception=exception,
                )

    def test_publish_rolls_back_sigterm_after_rename(self):
        self.run_case(test_publish_rolls_back_sigterm_after_rename)

    def test_publish_noreplace_rejects_noncooperating_creator(self):
        self.run_case(test_publish_noreplace_rejects_noncooperating_creator)
