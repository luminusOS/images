import contextlib
import hashlib
import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from test_nvidia_pair_manifest import KERNEL, VERSION, PairTestCase

snapshot = importlib.import_module("nvidia_testing_snapshot")
ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github/scripts/workflow/nvidia_testing_binding.py"
DIGEST = "sha256:" + "a" * 64


@contextlib.contextmanager
def safe_home(parent):
    with tempfile.TemporaryDirectory(dir=parent) as directory:
        home = Path(directory)
        (home / "gpg-agent.conf").write_text(
            "allow-loopback-pinentry\npinentry-program /bin/false\n"
        )
        env = {"PATH": os.defpath, "HOME": directory, "GNUPGHOME": directory}
        try:
            yield env
        finally:
            subprocess.run(
                ["gpgconf", "--kill", "gpg-agent"],
                env=env,
                capture_output=True,
                check=True,
            )


def safe_gpg(args, env, data=None):
    result = subprocess.run(
        ["gpg", "--batch", "--yes", "--no-tty", "--pinentry-mode", "loopback", *args],
        input=data,
        env=env,
        capture_output=True,
        check=True,
    )
    return result.stdout


class BindingTests(PairTestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.home_context = safe_home(cls.temp.name)
        cls.env = cls.home_context.__enter__()
        cls.addClassCleanup(cls.home_context.__exit__, None, None, None)
        safe_gpg(
            [
                "--passphrase",
                "",
                "--quick-generate-key",
                "Test <t@example.invalid>",
                "ed25519",
                "sign",
                "0",
            ],
            cls.env,
        )
        listing = safe_gpg(["--with-colons", "--list-secret-keys"], cls.env).decode()
        cls.fingerprint = next(
            line.split(":")[9]
            for line in listing.splitlines()
            if line.startswith("fpr:")
        )
        cls.secret = safe_gpg(["--export-secret-keys", cls.fingerprint], cls.env)
        cls.keyring = Path(cls.temp.name) / "public.pgp"
        cls.keyring.write_bytes(safe_gpg(["--export", cls.fingerprint], cls.env))
        cls.key = Path(cls.temp.name) / "secret.pgp"
        cls.key.write_bytes(cls.secret)

    def setUp(self):
        super().setUp()
        self.manifest_path = self.bundle / "pair-manifest.json"
        self.publish()
        self.output = self.root / "snapshot"
        self.binding_dir = self.root / "binding"
        self.binding_dir.mkdir()
        with (
            patch.object(snapshot, "_home", safe_home),
            patch.object(snapshot, "_gpg", safe_gpg),
        ):
            snapshot.build_nvidia_testing_snapshot(
                self.manifest_path,
                self.bundle,
                self.output,
                signing_key=self.secret,
                expected_gpg_pubkey_path=self.keyring,
                expected_gpg_fingerprint=self.fingerprint,
                execution={
                    "repository": "a/b",
                    "workflow": "test",
                    "sha": "a" * 40,
                    "run_id": 1,
                    "run_attempt": 1,
                },
            )

    def run_binding(self, command="build", digest=DIGEST):
        args = [
            sys.executable,
            str(SCRIPT),
            command,
            "--snapshot-dir",
            str(self.output),
            "--image-digest",
            digest,
            "--architecture",
            "x86_64",
            "--keyring",
            str(self.keyring),
        ]
        if command == "build":
            args += [
                "--signing-key",
                str(self.key),
                "--output-dir",
                str(self.binding_dir),
            ]
        else:
            args += [
                "--binding",
                str(self.binding_dir / "binding.json"),
                "--binding-sig",
                str(self.binding_dir / "binding.json.gpg"),
            ]
        return subprocess.run(args, capture_output=True, text=True, check=False)

    def test_roundtrip_and_real_host_verifier(self):
        result = self.run_binding()
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_binding("verify")
        self.assertEqual(result.returncode, 0, result.stderr)
        store = self.root / "store"
        store.mkdir()
        verifier = (
            ROOT / "editions/workstation/files/system/usr/libexec/luminusos/verify-pair"
        )
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        wrapper = bin_dir / "gpg"
        wrapper.write_text(
            "#!/bin/sh\nprintf 'allow-loopback-pinentry\\npinentry-program /bin/false\\n' > \"$GNUPGHOME/gpg-agent.conf\"\nexec "
            + str(shutil.which("gpg"))
            + ' --batch --yes --no-tty --pinentry-mode loopback "$@"\n'
        )
        wrapper.chmod(0o700)
        publisher = (
            ROOT / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-pair"
        )
        result = subprocess.run(
            [
                sys.executable,
                str(publisher),
                "publish",
                "--source",
                str(self.output),
                "--binding",
                str(self.binding_dir / "binding.json"),
                "--binding-sig",
                str(self.binding_dir / "binding.json.gpg"),
                "--keyring",
                str(self.keyring),
                "--store",
                str(store),
                "--expected-image-digest",
                DIGEST,
                "--expected-architecture",
                "x86_64",
                "--expected-kernel",
                KERNEL,
                "--expected-version",
                VERSION,
            ],
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": f"{bin_dir}:{os.defpath}"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run(
            [
                sys.executable,
                str(verifier),
                "--store",
                str(store),
                "--digest",
                DIGEST,
                "--kernel",
                KERNEL,
                "--arch",
                "x86_64",
                "--keyring",
                str(self.keyring),
                "--snapshot-dir",
                str(self.root / "verified"),
            ],
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": f"{bin_dir}:{os.defpath}"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_invalid_inputs(self):
        for case in ("digest", "signature", "snapshot", "extra", "symlink", "binding"):
            with self.subTest(case=case):
                if case == "signature":
                    path = self.output / "SHA256SUMS.gpg"
                    original = path.read_bytes()
                    path.write_bytes(b"invalid")
                elif case == "snapshot":
                    path = self.output / "snapshot.json"
                    original = path.read_bytes()
                    path.write_bytes(original + b" ")
                elif case in ("extra", "binding"):
                    path = self.output / (
                        "extra" if case == "extra" else "binding.json"
                    )
                    path.write_bytes(b"preexisting")
                elif case == "symlink":
                    path = self.output / "runtime.raw"
                    original = path.read_bytes()
                    path.unlink()
                    path.symlink_to(self.bundle / "runtime.raw")
                result = self.run_binding(digest="bad" if case == "digest" else DIGEST)
                self.assertNotEqual(result.returncode, 0)
                if case != "digest":
                    path.unlink()
                    if case in ("signature", "snapshot", "symlink"):
                        path.write_bytes(original)

    def test_rejects_tampered_binding(self):
        result = self.run_binding()
        self.assertEqual(result.returncode, 0, result.stderr)
        path = self.binding_dir / "binding.json"
        path.write_bytes(path.read_bytes() + b" ")
        self.assertNotEqual(self.run_binding("verify").returncode, 0)

    def test_rejects_hardlinked_snapshot_file(self):
        os.link(self.output / "runtime.raw", self.root / "hardlink")
        result = self.run_binding()
        self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_rejects_signed_float_snapshot_size(self):
        path = self.output / "snapshot.json"
        doc = json.loads(path.read_bytes())
        doc["artifacts"][0]["size"] = float(doc["artifacts"][0]["size"])
        path.write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n")
        sums = self.output / "SHA256SUMS"
        lines = sums.read_text().splitlines()
        sums.write_text(
            "".join(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  snapshot.json\n"
                if line.endswith("  snapshot.json")
                else line + "\n"
                for line in lines
            )
        )
        safe_gpg(
            [
                "--passphrase",
                "",
                "--local-user",
                self.fingerprint,
                "--output",
                str(self.output / "SHA256SUMS.gpg"),
                "--detach-sign",
                str(sums),
            ],
            self.env,
        )
        result = self.run_binding()
        self.assertNotEqual(result.returncode, 0, result.stderr)

    def test_rejects_existing_output_and_snapshot_alias(self):
        path = self.binding_dir / "binding.json"
        path.write_bytes(b"keep")
        self.assertNotEqual(self.run_binding().returncode, 0)
        self.assertEqual(path.read_bytes(), b"keep")
        path.unlink()
        alias = self.root / "alias"
        alias.symlink_to(self.output, target_is_directory=True)
        self.binding_dir = alias
        self.assertNotEqual(self.run_binding().returncode, 0)
        self.assertEqual({p.name for p in self.output.iterdir()}, snapshot.ALL_NAMES)

    def test_rejects_signed_float_manifest_size(self):
        manifest_path = self.output / "pair-manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        manifest["runtime_raw"]["size"] = float(manifest["runtime_raw"]["size"])
        manifest_path.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
        snapshot_path = self.output / "snapshot.json"
        doc = json.loads(snapshot_path.read_bytes())
        record = next(
            x for x in doc["artifacts"] if x["filename"] == manifest_path.name
        )
        record["size"] = manifest_path.stat().st_size
        record["sha256"] = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        snapshot_path.write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n")
        sums = self.output / "SHA256SUMS"
        files = (*snapshot.NAMES, "snapshot.json")
        sums.write_text(
            "".join(
                f"{hashlib.sha256((self.output / name).read_bytes()).hexdigest()}  {name}\n"
                for name in sorted(files)
            )
        )
        safe_gpg(
            [
                "--passphrase",
                "",
                "--local-user",
                self.fingerprint,
                "--output",
                str(self.output / "SHA256SUMS.gpg"),
                "--detach-sign",
                str(sums),
            ],
            self.env,
        )
        self.assertNotEqual(self.run_binding().returncode, 0)

    def test_sigterm_cleans_home_and_terminates_agent_for_build_and_verify(self):
        child = r"""
import os, signal, subprocess, sys
sys.path.insert(0, sys.argv[1])
import nvidia_testing_binding as b
real = b.gpg
def interrupt(args, env, data=None):
    real(args, env, data)
    p = subprocess.run(["gpg-connect-agent", "GETINFO pid", "/bye"], env=env,
                       capture_output=True, text=True, check=True)
    pid = next(line.split()[1] for line in p.stdout.splitlines() if line.startswith("D "))
    print(pid, env["GNUPGHOME"], flush=True)
    os.kill(os.getpid(), signal.SIGTERM)
b.gpg = interrupt
try:
    common = dict(keyring=sys.argv[3], image_digest=sys.argv[4], architecture="x86_64")
    if sys.argv[2] == "build":
        b.build_binding(sys.argv[5], output_dir=sys.argv[6], signing_key=open(sys.argv[7], "rb").read(), **common)
    else:
        b.verify_binding(sys.argv[5], binding=sys.argv[6]+"/binding.json",
                         binding_sig=sys.argv[6]+"/binding.json.gpg", **common)
except InterruptedError:
    sys.exit(0)
sys.exit(2)
"""
        built = False
        for mode in ("build", "verify"):
            if mode == "verify" and not built:
                result = self.run_binding()
                self.assertEqual(result.returncode, 0, result.stderr)
                built = True
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    child,
                    str(SCRIPT.parent),
                    mode,
                    str(self.keyring),
                    DIGEST,
                    str(self.output),
                    str(self.binding_dir),
                    str(self.key),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
                env={"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            pid, home = result.stdout.split()
            self.assertFalse(Path(home).exists())
            deadline = time.monotonic() + 5
            proc = Path("/proc") / pid / "stat"
            while (
                proc.exists()
                and proc.read_text().split()[2] != "Z"
                and time.monotonic() < deadline
            ):
                time.sleep(0.02)
            self.assertTrue(
                not proc.exists() or proc.read_text().split()[2] == "Z", pid
            )
            self.assertFalse(list(self.root.glob(".binding-*")))

    def test_v2_binding_build_verify_and_tamper_rejection(self):
        binding_mod = importlib.import_module("nvidia_testing_binding")
        cert = self.root / "module-signing.der"
        cert.write_bytes(b"test-cert-der-bytes")
        cert_hash = binding_mod.cert_sha256(cert)
        out_v2 = self.root / "binding-v2"
        out_v2.mkdir()
        os_version_id = VERSION.split(".", 1)[0]
        doc = binding_mod.build_binding_v2(
            self.output,
            output_dir=out_v2,
            keyring=self.keyring,
            channel="testing",
            revision=2,
            architecture="x86_64",
            os_version_id=os_version_id,
            module_signing_cert_sha256=cert_hash,
            signing_key=self.secret,
        )
        self.assertEqual(doc["schema"], 2)
        self.assertEqual(doc["channel"], "testing")
        self.assertEqual(doc["feature"], "nvidia")
        self.assertEqual(doc["driver_version"], "620.70.06")
        self.assertEqual(doc["revision"], 2)
        self.assertEqual(doc["kernel"], KERNEL)
        self.assertEqual(doc["architecture"], "x86_64")
        self.assertEqual(doc["os_version_id"], os_version_id)
        self.assertEqual(doc["module_signing_cert_sha256"], cert_hash)
        self.assertEqual(set(doc["files"]), set(binding_mod.V2_FILE_NAMES))

        verified = binding_mod.verify_binding_v2(
            self.output,
            binding=out_v2 / "binding.json",
            binding_sig=out_v2 / "binding.json.gpg",
            keyring=self.keyring,
            channel="testing",
            revision=2,
            architecture="x86_64",
            os_version_id=os_version_id,
            module_signing_cert_sha256=cert_hash,
        )
        self.assertEqual(verified, doc)

        with self.assertRaises(ValueError):
            binding_mod.verify_binding_v2(
                self.output,
                binding=out_v2 / "binding.json",
                binding_sig=out_v2 / "binding.json.gpg",
                keyring=self.keyring,
                channel="testing",
                revision=2,
                architecture="x86_64",
                os_version_id=os_version_id,
                module_signing_cert_sha256="f" * 64,
            )

        with self.assertRaises(ValueError):
            binding_mod.verify_binding_v2(
                self.output,
                binding=out_v2 / "binding.json",
                binding_sig=out_v2 / "binding.json.gpg",
                keyring=self.keyring,
                channel="testing",
                revision=3,
                architecture="x86_64",
                os_version_id=os_version_id,
                module_signing_cert_sha256=cert_hash,
            )
