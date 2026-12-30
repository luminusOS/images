import hashlib
import importlib
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / ".github/scripts/workflow")
)


class NvidiaModuleSignerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = importlib.import_module("nvidia_module_signer")
        cls.keys = tempfile.TemporaryDirectory()
        root = Path(cls.keys.name)
        for name in ("good", "wrong"):
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-keyout",
                    str(root / f"{name}.key"),
                    "-out",
                    str(root / f"{name}.pem"),
                    "-subj",
                    f"/CN={name}",
                    "-days",
                    "1",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-in",
                    str(root / f"{name}.pem"),
                    "-outform",
                    "DER",
                    "-out",
                    str(root / f"{name}.der"),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        (root / "index").write_text("")
        (root / "serial").write_text("01\n")
        (root / "ca.cnf").write_text(
            f"[ca]\ndefault_ca=local\n[local]\ndatabase={root}/index\n"
            f"serial={root}/serial\nnew_certs_dir={root}\n"
            "default_md=sha256\npolicy=policy\n[policy]\ncommonName=supplied\n"
        )
        subprocess.run(
            [
                "openssl",
                "req",
                "-new",
                "-key",
                str(root / "good.key"),
                "-subj",
                "/CN=expired",
                "-out",
                str(root / "expired.csr"),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "openssl",
                "ca",
                "-batch",
                "-notext",
                "-selfsign",
                "-config",
                str(root / "ca.cnf"),
                "-keyfile",
                str(root / "good.key"),
                "-in",
                str(root / "expired.csr"),
                "-startdate",
                "20200101000000Z",
                "-enddate",
                "20210101000000Z",
                "-out",
                str(root / "expired.pem"),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    @classmethod
    def tearDownClass(cls):
        cls.keys.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.modules = self.root / "modules"
        self.modules.mkdir()
        for name in self.s.MODULES:
            (self.modules / name).write_bytes(b"\x7fELF test module " + name.encode())
        self.sign = self.root / "sign-file"
        self.sign.write_text("""#!/usr/bin/env python3
import pathlib, struct, subprocess, sys, tempfile
_, alg, key, cert, module = sys.argv
with tempfile.TemporaryDirectory() as d:
    sig = pathlib.Path(d) / 'sig'
    pem = pathlib.Path(d) / 'cert.pem'
    subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', cert, '-out', str(pem)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(['openssl', 'cms', '-sign', '-binary', '-nocerts', '-noattr',
        '-md', alg, '-outform', 'DER', '-in', module, '-signer', str(pem),
        '-keyform', 'PEM', '-inkey', key, '-out', str(sig)], check=True,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p = pathlib.Path(module)
    data = sig.read_bytes()
    p.write_bytes(p.read_bytes() + data + struct.pack('>BBBBB3xI', 0, 0, 2, 0, 0, len(data)) + b'~Module signature appended~\\n')
""")
        self.sign.chmod(0o755)
        self.modinfo = self.root / "modinfo"
        self.modinfo.write_text("""#!/usr/bin/env python3
import pathlib, sys
signed = pathlib.Path(sys.argv[-1]).read_bytes().endswith(b'~Module signature appended~\\n')
if sys.argv[2] == 'vermagic':
    print('6.12.1-200.fc41.x86_64 SMP preempt mod_unload')
    sys.exit()
print(('good' if sys.argv[2] == 'signer' else 'sha512') if signed else '')
""")
        self.modinfo.chmod(0o755)
        self.key = Path(self.keys.name) / "good.key"
        self.cert = Path(self.keys.name) / "good.der"
        self.out = self.root / "out"

    def run_sign(self, **changes):
        args = {
            "source": self.modules,
            "output": self.out,
            "sign_file": self.sign,
            "key": self.key,
            "cert": self.cert,
            "modinfo": self.modinfo,
            "kernel": "6.12.1-200.fc41.x86_64",
        }
        args.update(changes)
        return self.s.sign_modules(**args)

    def test_happy_path_and_independent_cms_verification(self):
        receipt = self.run_sign()
        self.assertEqual(set(receipt["modules"]), set(self.s.MODULES))
        self.assertEqual(len(receipt["certificate_sha256"]), 64)
        for name in self.s.MODULES:
            self.s.verify_signed(
                (self.out / name).read_bytes(),
                (self.modules / name).read_bytes(),
                self.cert,
            )

    def test_rejects_signed_input(self):
        (self.modules / "nvidia.ko").write_bytes(b"x" + self.s.MAGIC)
        with self.assertRaises(ValueError):
            self.run_sign()

    def test_rejects_modinfo_signer_without_trailer(self):
        self.modinfo.write_text("#!/bin/sh\nprintf 'other signer\\n'\n")
        with self.assertRaises(ValueError):
            self.run_sign()

    def test_rejects_unexpected_cms_algorithm(self):
        script = self.sign.read_text().replace("'-md', alg,", "'-md', 'sha256',")
        self.sign.write_text(script)
        with self.assertRaises(ValueError):
            self.run_sign()
        self.assertFalse(self.out.exists())

    def test_rejects_empty_module(self):
        (self.modules / "nvidia.ko").write_bytes(b"")
        with self.assertRaises(ValueError):
            self.run_sign()

    def test_rejects_module_above_maximum(self):
        (self.modules / "nvidia.ko").write_bytes(b"x" * 65)
        with patch.object(self.s, "MAX_MODULE_SIZE", 64), self.assertRaises(ValueError):
            self.run_sign()
        self.assertFalse(self.out.exists())

    def test_modinfo_is_required_and_must_execute(self):
        with (
            patch.object(self.s.shutil, "which", return_value=None),
            self.assertRaises(ValueError),
        ):
            self.run_sign(modinfo=None)
        with self.assertRaises(ValueError):
            self.run_sign(modinfo=self.root / "missing-modinfo")
        self.modinfo.write_text("#!/bin/sh\nexit 1\n")
        with self.assertRaises(ValueError):
            self.run_sign()
        self.assertFalse(self.out.exists())

    def test_rejects_empty_signer_after_signing_and_cleans_staging(self):
        self.modinfo.write_text("""#!/usr/bin/env python3
import pathlib, sys
signed = pathlib.Path(sys.argv[-1]).read_bytes().endswith(b'~Module signature appended~\\n')
if sys.argv[2] == 'vermagic':
    print('6.12.1-200.fc41.x86_64 SMP')
    sys.exit()
print('sha512' if signed and sys.argv[2] == 'sig_hashalgo' else '')
""")
        with self.assertRaisesRegex(ValueError, "modinfo signature metadata mismatch"):
            self.run_sign()
        self.assertFalse(self.out.exists())
        self.assertFalse(
            any(p.name.startswith(".nvidia-sign-") for p in self.root.iterdir())
        )

    def test_rejects_wrong_hash_after_signing_and_cleans_staging(self):
        self.modinfo.write_text("""#!/usr/bin/env python3
import pathlib, sys
signed = pathlib.Path(sys.argv[-1]).read_bytes().endswith(b'~Module signature appended~\\n')
if sys.argv[2] == 'vermagic':
    print('6.12.1-200.fc41.x86_64 SMP')
    sys.exit()
print(('good' if sys.argv[2] == 'signer' else 'sha256') if signed else '')
""")
        with self.assertRaisesRegex(ValueError, "modinfo signature metadata mismatch"):
            self.run_sign()
        self.assertFalse(self.out.exists())
        self.assertFalse(
            any(p.name.startswith(".nvidia-sign-") for p in self.root.iterdir())
        )

    def test_pem_certificate_is_accepted_and_normalized(self):
        receipt = self.run_sign(cert=Path(self.keys.name) / "good.pem")
        self.assertEqual(
            receipt["certificate_sha256"],
            hashlib.sha256(self.cert.read_bytes()).hexdigest(),
        )
        self.s.verify_signed(
            (self.out / "nvidia.ko").read_bytes(),
            (self.modules / "nvidia.ko").read_bytes(),
            Path(self.keys.name) / "good.pem",
        )

    def test_rejects_invalid_pem_and_expired_certificate(self):
        invalid = self.root / "invalid.pem"
        invalid.write_text(
            "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"
        )
        expired = Path(self.keys.name) / "expired.pem"
        subprocess.run(
            ["openssl", "x509", "-in", str(expired), "-noout"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.assertNotEqual(
            subprocess.run(
                ["openssl", "x509", "-in", str(expired), "-checkend", "0", "-noout"],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode,
            0,
        )
        for cert in (invalid, expired):
            with self.subTest(cert=cert), self.assertRaises(ValueError):
                self.run_sign(cert=cert)
            self.assertFalse(self.out.exists())

    def test_sigterm_cleans_staging_and_terminates_signer(self):
        marker = self.root / "started"
        self.sign.write_text(
            "#!/usr/bin/env python3\n"
            "import os, pathlib, time\n"
            f"pathlib.Path({str(marker)!r}).write_text(str(os.getpid()))\n"
            "time.sleep(60)\n"
        )
        script = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "import nvidia_module_signer as s; "
            "s.sign_modules(source=sys.argv[2], output=sys.argv[3], "
            "sign_file=sys.argv[4], key=sys.argv[5], cert=sys.argv[6], modinfo=sys.argv[7], "
            "kernel='6.12.1-200.fc41.x86_64')"
        )
        process = subprocess.Popen(
            [
                sys.executable,
                "-c",
                script,
                str(Path(self.s.__file__).parent),
                str(self.modules),
                str(self.out),
                str(self.sign),
                str(self.key),
                str(self.cert),
                str(self.modinfo),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "TMPDIR": str(self.root),
            },
        )
        try:
            deadline = time.monotonic() + 10
            while (
                not marker.exists()
                and process.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.02)
            self.assertTrue(marker.exists(), "signer did not start")
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=5)
            self.assertNotEqual(process.returncode, 0)
            with self.assertRaises(ProcessLookupError):
                os.kill(int(marker.read_text()), 0)
            self.assertFalse(self.out.exists())
            self.assertFalse(
                any(
                    p.name.startswith(
                        (".nvidia-sign-", "nvidia-cert-", "nvidia-verify-")
                    )
                    for p in self.root.iterdir()
                )
            )
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    def test_restores_sigterm_handler_after_success_and_failure(self):
        previous = signal.getsignal(signal.SIGTERM)
        with self.assertRaises(ValueError):
            self.run_sign(modinfo=self.root / "missing")
        self.assertIs(signal.getsignal(signal.SIGTERM), previous)
        self.run_sign()
        self.assertIs(signal.getsignal(signal.SIGTERM), previous)

    def test_modinfo_executable_symlink_is_supported(self):
        link = self.root / "modinfo-link"
        link.symlink_to(self.modinfo)
        self.run_sign(modinfo=link)
        self.assertTrue(self.out.is_dir())

    def test_modinfo_multicall_symlink_preserves_argv0(self):
        backend = self.root / "modinfo-backend"
        self.modinfo.rename(backend)
        kmod = self.root / "kmod"
        kmod.write_text(
            '#!/bin/sh\n[ "${0##*/}" = modinfo ] || exit 1\n'
            'exec "$(dirname "$0")/modinfo-backend" "$@"\n'
        )
        kmod.chmod(0o755)
        self.modinfo.symlink_to(kmod.name)
        self.run_sign()
        self.assertTrue(self.out.is_dir())

    def test_rejects_tampered_module_and_signature_and_wrong_certificate(self):
        self.run_sign()
        original = (self.modules / "nvidia.ko").read_bytes()
        signed = (self.out / "nvidia.ko").read_bytes()
        cms = self.root / "signature.der"
        cms.write_bytes(signed[len(original) : -len(self.s.MAGIC) - self.s.HEADER.size])
        asn1 = subprocess.check_output(
            ["openssl", "asn1parse", "-inform", "DER", "-in", str(cms)], text=True
        )
        octets = re.findall(
            r"^\s*(\d+):d=\d+\s+hl=\s*(\d+)\s+l=\s*(\d+)\s+prim:\s+OCTET STRING",
            asn1,
            re.MULTILINE,
        )
        self.assertTrue(octets)
        self.assertIn("OCTET STRING", asn1.splitlines()[-1])
        offset, header, length = map(int, octets[-1])
        self.assertGreater(length, 1)
        signature_offset = len(original) + offset + header + length // 2
        tampered_cms = bytearray(cms.read_bytes())
        tampered_cms[offset + header + length // 2] ^= 1
        cms.write_bytes(tampered_cms)
        subprocess.run(
            ["openssl", "cms", "-cmsout", "-inform", "DER", "-in", str(cms), "-noout"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        public_pem = Path(self.keys.name) / "good.pem"
        self.assertNotEqual(
            subprocess.run(
                [
                    "openssl",
                    "cms",
                    "-verify",
                    "-binary",
                    "-inform",
                    "DER",
                    "-in",
                    str(cms),
                    "-content",
                    str(self.modules / "nvidia.ko"),
                    "-certfile",
                    str(public_pem),
                    "-CAfile",
                    str(public_pem),
                    "-nointern",
                    "-purpose",
                    "any",
                    "-out",
                    os.devnull,
                ],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode,
            0,
        )
        for data, cert in (
            (bytes([signed[0] ^ 1]) + signed[1:], self.cert),
            (
                signed[:signature_offset]
                + bytes([signed[signature_offset] ^ 1])
                + signed[signature_offset + 1 :],
                self.cert,
            ),
            (signed, Path(self.keys.name) / "wrong.der"),
        ):
            with (
                self.subTest(cert=cert, offset=len(data)),
                self.assertRaises(ValueError),
            ):
                self.s.verify_signed(data, original, cert)

    def test_rejects_mismatched_key(self):
        with self.assertRaises(ValueError):
            self.run_sign(key=Path(self.keys.name) / "wrong.key")
        self.assertFalse(self.out.exists())

    def test_rejects_symlink_missing_and_extra(self):
        target = self.modules / "nvidia.ko"
        for mode in ("symlink", "missing", "extra"):
            with self.subTest(mode=mode):
                if mode == "symlink":
                    target.unlink()
                    target.symlink_to(self.key)
                elif mode == "missing":
                    target.unlink()
                else:
                    target.write_bytes(b"ELF")
                    (self.modules / "extra.ko").write_bytes(b"extra")
                with self.assertRaises(ValueError):
                    self.run_sign()
                self.assertFalse(self.out.exists())
        self.assertFalse(
            any(p.name.startswith(".nvidia-sign-") for p in self.root.iterdir())
        )

    def test_cleans_staging_after_signing_failure(self):
        self.sign.write_text("#!/bin/sh\nexit 1\n")
        with self.assertRaises(ValueError):
            self.run_sign()
        self.assertFalse(self.out.exists())
        self.assertFalse(
            any(p.name.startswith(".nvidia-sign-") for p in self.root.iterdir())
        )
