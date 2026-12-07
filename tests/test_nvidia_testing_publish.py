import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github/scripts/workflow"))
import nvidia_testing_publish as publish
from test_nvidia_pair_runtime import bundle, signing


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.signing = signing(self.root)
        self.keyring, self.fingerprint, self.sign = self.signing.__enter__()
        self.addCleanup(self.signing.__exit__, None, None, None)
        fixture = bundle(self.root, (self.keyring, self.fingerprint, self.sign))
        self.source = fixture["source"]
        self.binding = fixture["binding"]
        self.digest = fixture["digest"]
        self.files = {p.name: p.read_bytes() for p in self.source.iterdir()}
        self.files["binding.json"] = self.binding.read_bytes()
        self.files["binding.json.gpg"] = Path(str(self.binding) + ".gpg").read_bytes()
        self.objects = {}
        self.puts = []
        self.env = {
            "NVIDIA_STAGING_R2_ENDPOINT": "https://stage.example",
            "NVIDIA_STAGING_R2_BUCKET": "luminusos-testing-features",
            "NVIDIA_STAGING_R2_ACCESS_KEY_ID": "access",
            "NVIDIA_STAGING_R2_SECRET_ACCESS_KEY": "secret",
            "R2_ENDPOINT": "https://public.example",
            "R2_BUCKET": "luminus-downloads",
            "R2_ACCESS_KEY_ID": "access",
            "R2_SECRET_ACCESS_KEY": "secret",
        }

    def run_publish(self, files=None, dry_run=False, digest=None, members=None):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as tar:
            for name, data in (files or self.files).items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            for info, data in members or []:
                tar.addfile(info, io.BytesIO(data))
        data = archive.getvalue()
        args = publish.parse_args(
            [
                "--bundle-key",
                "nvidia-testing-bundles/45.20261125.1/6.12.0-test/1/1/nvidia-testing-bundle.tar",
                "--expected-bundle-sha256",
                digest or hashlib.sha256(data).hexdigest(),
                "--expected-version",
                "45.20261125.1",
                "--expected-kernel",
                "6.12.0-test",
                "--expected-image-digest",
                self.digest,
                "--expected-arch",
                "x86_64",
                "--keyring",
                str(self.keyring),
                "--nvidia-pair",
                str(
                    ROOT
                    / "editions/workstation/files/system/usr/libexec/luminusos/nvidia-pair"
                ),
                "--verify-pair",
                str(
                    ROOT
                    / "editions/workstation/files/system/usr/lib/dracut/modules.d/95luminus-nvidia/verify-pair"
                ),
                "--receipt-out",
                str(self.root / "receipt.json"),
            ]
            + (["--dry-run"] if dry_run else [])
        )

        def download(client, key, dest, expected):
            dest.write_bytes(data)
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError("bundle digest mismatch")

        def get(client, key, limit):
            data = self.objects.get(key)
            return hashlib.sha256(data).hexdigest() if data is not None else None

        def put(client, key, path, content_type):
            self.puts.append(key)
            self.objects[key] = path.read_bytes()

        with (
            mock.patch.dict(os.environ, self.env),
            mock.patch.object(publish, "download_bundle", side_effect=download),
            mock.patch.object(publish, "get_object", side_effect=get),
            mock.patch.object(publish, "put_object", side_effect=put),
        ):
            return publish.publish(args)

    def test_happy_path(self):
        result = self.run_publish()
        prefix = f"sysext/testing/nvidia/45.20261125.1/6.12.0-test/{self.digest[7:]}/"
        self.assertEqual(set(self.puts), {prefix + name for name in self.files})
        self.assertEqual(
            self.puts[-2:], [prefix + "SHA256SUMS", prefix + "SHA256SUMS.gpg"]
        )
        self.assertEqual(len(result["objects"]), 9)

    def test_wrong_digest(self):
        with self.assertRaises(ValueError):
            self.run_publish(digest="0" * 64)
        self.assertFalse(self.puts)

    def test_wrong_channel(self):
        files = self.files.copy()
        snapshot = json.loads(files["snapshot.json"])
        snapshot["channel"] = "stable"
        files["snapshot.json"] = json.dumps(snapshot).encode()
        sums = "".join(
            f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n"
            for name in sorted(
                (
                    "early.cpio.gz",
                    "runtime.raw",
                    "source-and-notices.tar.gz",
                    "pair-manifest.json",
                    "snapshot.json",
                )
            )
        ).encode()
        files["SHA256SUMS"] = sums
        sums_path = self.root / "new-sums"
        sums_path.write_bytes(sums)
        self.sign(sums_path)
        files["SHA256SUMS.gpg"] = Path(str(sums_path) + ".gpg").read_bytes()
        binding = json.loads(files["binding.json"])
        binding["snapshot_sha256"] = hashlib.sha256(files["snapshot.json"]).hexdigest()
        binding_path = self.root / "new-binding"
        binding_path.write_text(json.dumps(binding))
        self.sign(binding_path)
        files["binding.json"] = binding_path.read_bytes()
        files["binding.json.gpg"] = Path(str(binding_path) + ".gpg").read_bytes()
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            self.run_publish(files)
        self.assertFalse(self.puts)

    def test_bad_signature(self):
        files = self.files.copy()
        files["binding.json.gpg"] = b"invalid"
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_publish(files)
        self.assertFalse(self.puts)

    def test_extra_missing_and_traversal(self):
        for name in ("extra", "../escape", "missing"):
            with self.subTest(name=name):
                files = self.files.copy()
                if name == "missing":
                    del files["binding.json"]
                else:
                    files[name] = b"x"
                with self.assertRaises(ValueError):
                    self.run_publish(files)
                self.assertFalse(self.puts)

    def test_symlink_member_rejected(self):
        files = self.files.copy()
        del files["binding.json"]
        info = tarfile.TarInfo("binding.json")
        info.type = tarfile.SYMTYPE
        info.linkname = "../outside"
        with self.assertRaises(ValueError):
            self.run_publish(files, members=[(info, b"")])
        self.assertFalse(self.puts)

    def test_existing_conflict(self):
        prefix = f"sysext/testing/nvidia/45.20261125.1/6.12.0-test/{self.digest[7:]}/"
        self.objects[prefix + "SHA256SUMS"] = b"conflict"
        with self.assertRaises(ValueError):
            self.run_publish()
        self.assertFalse(self.puts)

    def test_dry_run(self):
        self.run_publish(dry_run=True)
        self.assertFalse(self.puts)

    def test_workflow_hardening(self):
        workflow = (ROOT / ".github/workflows/nvidia-testing-publish.yml").read_text()
        self.assertIn("environment: testing-publish", workflow)
        self.assertIn("R2_BUCKET: luminus-downloads", workflow)
        self.assertIn("refs/heads/main", workflow)
        self.assertIn("github.repository_id == '1118572971'", workflow)
        self.assertNotIn("environment: stable", workflow)
        lines = workflow.splitlines()
        for index, line in enumerate(lines):
            if not re.match(r"^\s+(?:-\s+)?run:", line):
                continue
            script = line.split("run:", 1)[1].strip()
            if script == "|":
                block = []
                for following in lines[index + 1 :]:
                    if following and not following.startswith("          "):
                        break
                    block.append(following[10:])
                script = "\n".join(block)
            self.assertNotIn("${{ inputs.", script)
            subprocess.run(["bash", "-n"], input=script, text=True, check=True)

    def test_invalid_bundle_key_rejected(self):
        with self.assertRaises(ValueError):
            publish.validate_args(
                publish.parse_args(
                    [
                        "--bundle-key",
                        "nvidia-testing-bundles/45.20261125.1/6.12.0-test/../1/nvidia-testing-bundle.tar",
                        "--expected-bundle-sha256",
                        "0" * 64,
                        "--expected-version",
                        "45.20261125.1",
                        "--expected-kernel",
                        "6.12.0-test",
                        "--expected-image-digest",
                        self.digest,
                        "--expected-arch",
                        "x86_64",
                        "--keyring",
                        str(self.keyring),
                        "--nvidia-pair",
                        "pair",
                        "--verify-pair",
                        "verify",
                        "--receipt-out",
                        "receipt",
                    ]
                )
            )

    def test_bounded_download_and_hash(self):
        class Connection:
            def request(self, *args, **kwargs):
                pass

            def getresponse(self):
                response = io.BytesIO(b"bundle")
                response.status = 200
                return response

            def close(self):
                pass

        with mock.patch.object(
            publish, "request", return_value=(Connection(), "/", {})
        ):
            with (
                mock.patch.object(publish, "MAX_BUNDLE_SIZE", 5),
                self.assertRaisesRegex(ValueError, "too large"),
            ):
                publish.download_bundle(None, "key", self.root / "large", "0" * 64)
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                publish.download_bundle(None, "key", self.root / "bad", "0" * 64)
            destination = self.root / "good"
            publish.download_bundle(
                None, "key", destination, hashlib.sha256(b"bundle").hexdigest()
            )
            self.assertEqual(destination.read_bytes(), b"bundle")

    def test_conditional_put_rejects_racing_conflict(self):
        class Connection:
            def request(self, method, path, body, headers):
                self.headers = headers

            def getresponse(self):
                return type("Response", (), {"status": 412})()

            def close(self):
                pass

        source = self.root / "object"
        source.write_bytes(b"new")
        connection = Connection()
        with (
            mock.patch.object(
                publish,
                "request",
                return_value=(connection, "/", {"if-none-match": "*"}),
            ),
            mock.patch.object(publish, "get_object", return_value="0" * 64),
            self.assertRaisesRegex(ValueError, "conflict"),
        ):
            publish.put_object(None, "key", source, "text/plain")
        self.assertEqual(connection.headers["if-none-match"], "*")
        self.assertEqual(
            connection.headers["cache-control"], "public, max-age=31536000, immutable"
        )

    def test_runtime_member_size_boundaries(self):
        for size in ((513 << 20), (2 << 30), (2 << 30) + 1):
            with self.subTest(size=size):
                archive = self.root / f"runtime-{size}.tar"
                with archive.open("wb") as stream:
                    for name in sorted(publish.NAMES):
                        member = tarfile.TarInfo(name)
                        member.size = size if name == "runtime.raw" else 1
                        stream.write(member.tobuf(format=tarfile.USTAR_FORMAT))
                        if name == "runtime.raw":
                            stream.seek((member.size + 511) // 512 * 512, os.SEEK_CUR)
                        else:
                            stream.write(b"x" + bytes(511))
                    stream.write(bytes(10240))
                output = self.root / f"extract-{size}"
                with mock.patch.object(publish.shutil, "copyfileobj") as copy:
                    if size > 2 << 30:
                        with self.assertRaisesRegex(
                            ValueError, "invalid bundle member"
                        ):
                            publish.extract(archive, output)
                    else:
                        publish.extract(archive, output)
                        self.assertEqual(copy.call_count, len(publish.NAMES))

    def test_streaming_put_over_http(self):
        received = {}

        class Handler(BaseHTTPRequestHandler):
            def do_PUT(self):
                received["headers"] = self.headers
                remaining = int(self.headers["Content-Length"])
                digest = hashlib.sha256()
                while remaining:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    digest.update(chunk)
                received["remaining"] = remaining
                received["digest"] = digest.hexdigest()
                self.send_response(200)
                self.end_headers()

            def log_message(self, format, *args):
                pass

        source = self.root / "large-object"
        block = bytes(range(256)) * 4096
        with source.open("wb") as stream:
            for _ in range(8):
                stream.write(block)
        expected = publish.file_hash(source)
        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            client = (
                f"http://127.0.0.1:{server.server_port}",
                "luminus-downloads",
                "key",
                "secret",
            )
            publish.put_object(
                client, "testing/runtime.raw", source, "application/octet-stream"
            )
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
        headers = received["headers"]
        self.assertEqual(int(headers["Content-Length"]), source.stat().st_size)
        self.assertEqual(headers["x-amz-content-sha256"], expected)
        self.assertEqual(headers["If-None-Match"], "*")
        self.assertEqual(
            headers["Cache-Control"], "public, max-age=31536000, immutable"
        )
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        self.assertEqual(received["remaining"], 0)
        self.assertEqual(received["digest"], expected)


if __name__ == "__main__":
    unittest.main()
