import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CERTIFICATE = (
    ROOT / "editions/workstation/files/system/usr/share/luminusos/secureboot/"
    "nvidia-module-signing.der"
)
PROGRAM = ROOT / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-pair"
EXPECTED_SHA256 = "2ca997dfbf07eb866a9ff4bfde37c3980243712f02e399420aea38c6acb9eebc"


class NvidiaMokCertificateTests(unittest.TestCase):
    def test_certificate_is_public_regular_file_with_expected_hash(self) -> None:
        self.assertTrue(stat.S_ISREG(CERTIFICATE.lstat().st_mode))
        data = CERTIFICATE.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), EXPECTED_SHA256)
        self.assertNotIn(b"PRIVATE KEY", data)

    def test_certificate_has_expected_x509_properties(self) -> None:
        result = subprocess.run(
            [
                "openssl",
                "x509",
                "-inform",
                "DER",
                "-in",
                str(CERTIFICATE),
                "-noout",
                "-text",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertRegex(
            result.stdout,
            r"Subject:.*\bCN\s*=\s*LuminusOS NVIDIA Module Signing Staging(?:[ \t]*,|[ \t]*\n)",
        )
        self.assertIn("Public Key Algorithm: rsaEncryption", result.stdout)
        self.assertIn("Public-Key: (4096 bit)", result.stdout)
        self.assertIn("Signature Algorithm: sha512WithRSAEncryption", result.stdout)
        self.assertIn("CA:FALSE", result.stdout)
        self.assertIn("Digital Signature", result.stdout)

    def test_check_mok_returns_real_certificate_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            mokutil = Path(directory) / "mokutil"
            mokutil.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "--sb-state" ]; then echo "SecureBoot enabled"; '
                'elif [ "$1" = "--test-key" ]; then echo "is already enrolled"; '
                "else exit 4; fi\n",
                encoding="utf-8",
            )
            mokutil.chmod(0o755)
            result = subprocess.run(
                [
                    sys.executable,
                    str(PROGRAM),
                    "check-mok",
                    "--certificate",
                    str(CERTIFICATE),
                ],
                env={
                    **os.environ,
                    "PATH": f"{directory}{os.pathsep}{os.environ.get('PATH', '')}",
                },
                check=True,
                capture_output=True,
                text=True,
            )
        output = json.loads(result.stdout)
        self.assertEqual(output["fingerprint_sha256"], EXPECTED_SHA256)
        self.assertEqual(output["status"], "enrolled")
        self.assertTrue(output["allow_activation"])


if __name__ == "__main__":
    unittest.main()
