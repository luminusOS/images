import gzip
import hashlib
import http.server
import importlib.util
import io
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

import test_hardware_relay_archive as archive_tests
from test_m20_candidate_receipt import example
from test_nvidia_pair_manifest import KERNEL, VERSION, PairTestCase

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / ".github/scripts/workflow/nvidia_testing_handoff.py"
spec = importlib.util.spec_from_file_location("nvidia_testing_handoff", MODULE)
handoff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handoff)


class WorkflowHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / ".github/workflows/nvidia-testing-candidate.yml").read_text()
        cls.jobs = {}
        for match in re.finditer(
            r"(?m)^  (sign-modules|stage-snapshot):\n"
            r"((?:(?!^  [a-z][a-z-]*:\n).*\n)*)",
            cls.text,
        ):
            cls.jobs[match.group(1)] = match.group(2)

    def test_fedora_signer_is_isolated_and_pinned(self):
        job = self.jobs["sign-modules"]
        image = (
            "registry.fedoraproject.org/fedora@sha256:"
            "9a25fbd290b867469a9da1ba235b81a41fdde57e007532efb25c34ccde0442ed"
        )
        self.assertGreaterEqual(job.count(image), 3)
        self.assertLess(job.index("docker pull"), job.index('> "$SCRATCH/signing.key"'))
        self.assertIn('--sign-file "$SCRATCH/sign-file-wrapper"', job)
        for flag in (
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--rm",
        ):
            self.assertGreaterEqual(job.count(flag), 2)
        self.assertIn("not found", job)
        self.assertIn('/lib64/ld-linux-x86-64.so.2 --list "${SCRATCH}/sign-file"', job)

    def test_run_blocks_are_valid_bash(self):
        blocks = re.findall(
            r"(?m)^        run: \|\n((?:          .*\n|[ \t]*\n)*)", self.text
        )
        inline = re.findall(r"(?m)^        run: (?!\|)(.+)$", self.text)
        self.assertTrue(blocks)
        for script in [*(textwrap.dedent(block) for block in blocks), *inline]:
            with self.subTest(script=script[:80]):
                result = subprocess.run(
                    ["bash", "-n"],
                    input=script,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_permissions_environments_and_guards(self):
        self.assertRegex(self.text, r"(?m)^permissions: \{\}$")
        self.assertEqual(set(self.jobs), {"sign-modules", "stage-snapshot"})
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                guard = re.search(r"(?m)^    if: (.+)$", job)
                self.assertIsNotNone(guard)
                for condition in (
                    "github.repository == 'luminusOS/images'",
                    "github.repository_id == '1118572971'",
                    "github.ref == 'refs/heads/main'",
                    "github.event_name == 'workflow_dispatch'",
                ):
                    self.assertIn(condition, guard.group(1).split(" && "))
                self.assertRegex(job, r"(?m)^    permissions:\n      contents: read$")
                self.assertRegex(
                    job,
                    r"(?m)^      - name: Remove [^\n]*scratch\n"
                    r"        if: always\(\)$",
                )
        self.assertIn(
            "    environment: testing-nvidia-module-signing\n",
            self.jobs["sign-modules"],
        )
        self.assertIn(
            "    environment: testing-feature-staging\n", self.jobs["stage-snapshot"]
        )
        self.assertIn("    needs: sign-modules\n", self.jobs["stage-snapshot"])

    def test_actions_and_attestation(self):
        actions = re.findall(r"(?m)^\s*(?:- )?uses: (.+)$", self.text)
        self.assertTrue(actions)
        for action in actions:
            with self.subTest(action=action):
                self.assertRegex(action, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
        self.assertIn(
            "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
            actions,
        )
        attestation = self.text.split("      - name: Attest public receipt\n", 1)[1]
        attestation = attestation.split("      - name:", 1)[0]
        self.assertIn(
            "subject-path: ${{ steps.scratch.outputs.path }}/receipt.json", attestation
        )
        self.assertIn("push-to-registry: false", attestation)
        self.assertIn("create-storage-record: false", attestation)
        for forbidden in ("upload-artifact", "cache", "stable", "nvidia-open-signing"):
            self.assertNotIn(forbidden, self.text.lower())

    def test_producer_and_digest_contract(self):
        self.assertIn("--expected-repository-id 1474434141", self.text)
        self.assertIn("--expected-repository luminusOS/hardware-support", self.text)
        self.assertIn(
            "luminusOS/hardware-support/.github/workflows/nvidia-open-handoff.yml@refs/heads/main",
            self.text,
        )
        self.assertIn(
            "EXPECTED_ARCHIVE_SHA256: ${{ inputs.expected_archive_sha256 }}", self.text
        )
        for name in (
            "image_receipt_json",
            "expected_receipt_json",
            "manifest_sha256",
            "expected_archive_sha256",
        ):
            self.assertRegex(
                self.text, rf"(?m)^      {name}:\n(?:.*\n)*?        required: false$"
            )

    def test_derived_receipt_uses_verified_rpm_and_target(self):
        import hardware_relay_contract as contract
        import m20_kernel_devel_rpm as rpm
        import nvidia_target_emitter as emitter
        import test_hardware_relay_contract as fixtures

        source = self.text.split("          python3 - <<'PY'\n", 1)[1].split(
            "\n          PY", 1
        )[0]
        source = textwrap.dedent(source)
        target = fixtures.target()
        metadata = {
            "nevra": {
                "name": "kernel-devel",
                "epoch": "0",
                "version": "7.3.4",
                "release": "300.fc45",
                "arch": "x86_64",
            },
            "sha256": target["kernel_devel_sha256"],
            "gpg_fingerprint": emitter.FEDORA_FINGERPRINT,
        }

        @contextmanager
        def verified(path, **kwargs):
            self.assertEqual(kwargs["expected_sha256"], target["kernel_devel_sha256"])
            self.assertEqual(kwargs["expected_release"], target["kernel"])
            self.assertEqual(kwargs["expected_fingerprint"], emitter.FEDORA_FINGERPRINT)
            self.assertEqual(kwargs["expected_core"]["arch"], target["architecture"])
            yield metadata, path

        class Process:
            stdout = io.BytesIO()

            def wait(self):
                return 0

        def extract(*args, **kwargs):
            kwargs["stdout"].write(b"sign-file")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            script = root / "verify.py"
            script.write_text(source)
            (root / "target.json").write_bytes(fixtures.encoded(target))
            (root / "image-receipt.json").write_bytes(b"")
            (root / "expected-receipt.json").write_bytes(b"")
            env = {
                "SCRATCH": temp,
                "EXPECTED_VERSION": target["version"],
                "GITHUB_REPOSITORY_ID": "1118572971",
                "GITHUB_REPOSITORY": "luminusOS/images",
                "GITHUB_SHA": "a" * 40,
                "GITHUB_RUN_ID": "1",
                "GITHUB_RUN_ATTEMPT": "1",
            }
            with (
                patch.dict(os.environ, env),
                patch.object(rpm, "verified_kernel_devel_rpm", verified),
                patch.object(subprocess, "Popen", return_value=Process()),
                patch.object(subprocess, "run", side_effect=extract),
            ):
                runpy.run_path(str(script))
            receipt = json.loads((root / "image-receipt.json").read_bytes())
            self.assertEqual(receipt["manifest_digest"], target["manifest"])
            self.assertEqual(receipt["kernel_devel"], metadata)
            self.assertEqual(receipt["kernel"]["release"], target["kernel"])
            self.assertEqual(
                (root / "image-receipt.json").read_bytes(),
                (root / "expected-receipt.json").read_bytes(),
            )
            self.assertEqual(
                contract.validate_untrusted_target(fixtures.encoded(target)).sha256,
                hashlib.sha256(fixtures.encoded(target)).hexdigest(),
            )
            (root / "expected-receipt.json").write_bytes(b"")
            with (
                patch.dict(os.environ, env),
                self.assertRaisesRegex(ValueError, "both image receipts"),
            ):
                runpy.run_path(str(script))
            (root / "image-receipt.json").write_bytes(b"")
            with (
                patch.dict(os.environ, {**env, "EXPECTED_VERSION": "45.ffffffffffff"}),
                self.assertRaisesRegex(ValueError, "target version mismatch"),
            ):
                runpy.run_path(str(script))

    def test_run_blocks_are_valid_bash_and_do_not_interpolate_inputs(self):
        lines = self.text.splitlines()
        scripts = []
        for index, line in enumerate(lines):
            match = re.match(r"^(\s*)(?:- )?run: (.*)$", line)
            if not match:
                continue
            indent, command = match.groups()
            if command == "|":
                block = []
                for candidate in lines[index + 1 :]:
                    if candidate and len(candidate) - len(candidate.lstrip()) <= len(
                        indent
                    ):
                        break
                    block.append(candidate)
                script = "\n".join(item[10:] if item else "" for item in block)
            else:
                script = command
            scripts.append(script)
            with self.subTest(line=index + 1):
                self.assertNotRegex(script, r"\$\{\{\s*inputs\.")
                self.assertNotRegex(script, r"(?m)\bsudo\b[^\n]*\s>")
                result = subprocess.run(
                    ["bash", "-n"],
                    input=script,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(scripts)


@contextmanager
def r2_server():
    class Handler(http.server.BaseHTTPRequestHandler):
        data = b""
        status = 200
        received_headers = None
        received_path = None
        uploaded_paths: ClassVar[set[str]] = set()
        objects: ClassVar[dict[str, bytes]] = {}

        def do_PUT(self):
            type(self).received_headers = self.headers
            type(self).received_path = self.path
            if (
                self.headers.get("If-None-Match") != "*"
                or self.path in type(self).uploaded_paths
            ):
                self.send_response(412)
                self.end_headers()
                return
            type(self).data = self.rfile.read(int(self.headers["Content-Length"]))
            if type(self).status in (200, 201):
                type(self).uploaded_paths.add(self.path)
            self.send_response(type(self).status)
            self.end_headers()

        def do_GET(self):
            if type(self).objects and self.path not in type(self).objects:
                self.send_response(404)
                self.end_headers()
                return
            data = type(self).objects.get(self.path, type(self).data)
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", Handler
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


class R2Tests(unittest.TestCase):
    def test_upload_is_conditional_and_rejects_existing_object(self):
        with tempfile.TemporaryDirectory() as temp, r2_server() as (endpoint, handler):
            path = Path(temp) / "input"
            path.write_bytes(b"payload")
            args = (
                endpoint,
                "luminusos-testing-features",
                "test/file",
                path,
                "id",
                "secret",
            )
            handoff.upload_r2_immutable(*args)
            self.assertEqual(handler.received_headers["If-None-Match"], "*")
            self.assertEqual(
                handler.received_headers["x-amz-content-sha256"],
                hashlib.sha256(b"payload").hexdigest(),
            )
            self.assertEqual(handler.data, b"payload")
            handler.status = 412
            with self.assertRaises(ValueError):
                handoff.upload_r2_immutable(*args)
            with self.assertRaises(ValueError):
                handoff.upload_r2_immutable(
                    endpoint, "other-bucket", "test/file", path, "id", "secret"
                )
            with self.assertRaises(ValueError):
                handoff.upload_r2_immutable(
                    endpoint,
                    "luminusos-testing-features",
                    "test/../file",
                    path,
                    "id",
                    "secret",
                )

    def test_download_rejects_wrong_hash_and_size(self):
        with tempfile.TemporaryDirectory() as temp, r2_server() as (endpoint, handler):
            handler.data = b"payload"
            root = Path(temp)
            digest = hashlib.sha256(handler.data).hexdigest()
            args = (endpoint, "luminusos-testing-features", "test/file")
            for index, (expected_hash, expected_size) in enumerate(
                ((digest, 6), (digest, 8), ("0" * 64, 7))
            ):
                destination = root / str(index)
                with self.assertRaises(ValueError):
                    handoff.download_r2_verified(
                        *args, destination, expected_hash, expected_size, "id", "secret"
                    )
                self.assertFalse(destination.exists())
            destination = root / "valid"
            handoff.download_r2_verified(*args, destination, digest, 7, "id", "secret")
            self.assertEqual(destination.read_bytes(), handler.data)
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)


class ArchiveTests(unittest.TestCase):
    def test_bundle_round_trip_is_deterministic(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            hashes = {}
            for name in handoff.BUNDLE_NAMES:
                data = name.encode()
                (source / name).write_bytes(data)
                hashes[name] = hashlib.sha256(data).hexdigest()
            first, second = root / "first.tar", root / "second.tar"
            handoff.pack_archive(source, first, handoff.BUNDLE_NAMES)
            handoff.pack_archive(source, second, handoff.BUNDLE_NAMES)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            handoff.extract_archive(first, root / "out", hashes)
            self.assertEqual({p.name for p in (root / "out").iterdir()}, set(hashes))

    def test_round_trip_and_hash_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            hashes = {}
            for name in handoff.SIGNED_NAMES:
                data = name.encode()
                (source / name).write_bytes(data)
                hashes[name] = hashlib.sha256(data).hexdigest()
            archive = root / "pair.tar"
            handoff.pack_archive(source, archive, handoff.SIGNED_NAMES)
            output = root / "output"
            handoff.extract_archive(archive, output, hashes)
            self.assertEqual({p.name for p in output.iterdir()}, set(hashes))
            hashes["runtime.raw"] = "0" * 64
            with self.assertRaises(ValueError):
                handoff.extract_archive(archive, root / "bad", hashes)

    def test_rejects_symlink_and_traversal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, kind in [
                ("../escape", tarfile.REGTYPE),
                ("runtime.raw", tarfile.SYMTYPE),
            ]:
                archive = root / "bad.tar"
                with tarfile.open(archive, "w") as tar:
                    entry = tarfile.TarInfo(name)
                    entry.type = kind
                    entry.linkname = "elsewhere"
                    tar.addfile(entry, io.BytesIO(b""))
                hashes = dict.fromkeys(handoff.SIGNED_NAMES, "0" * 64)
                with self.assertRaises(ValueError):
                    handoff.extract_archive(archive, root / "out", hashes)

    def test_rejects_link_even_when_all_names_present(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "bad.tar"
            hashes = {}
            with tarfile.open(archive, "w") as tar:
                for name in sorted(handoff.SIGNED_NAMES):
                    entry = tarfile.TarInfo(name)
                    if name == "runtime.raw":
                        entry.type = tarfile.SYMTYPE
                        entry.linkname = "early.cpio.gz"
                        tar.addfile(entry)
                    else:
                        entry.size = 1
                        tar.addfile(entry, io.BytesIO(b"x"))
                    hashes[name] = hashlib.sha256(b"x").hexdigest()
            with self.assertRaises(ValueError):
                handoff.extract_archive(archive, root / "out", hashes)

    def test_public_outputs_reject_newlines(self):
        with self.assertRaises(ValueError):
            handoff.output_line("version", "valid\ninjected=value")

    def test_certificate(self):
        handoff.verify_certificate(
            ROOT
            / "editions/workstation/files/system/usr/share/luminusos/secureboot/nvidia-module-signing.der"
        )

    def test_certificate_rejects_wrong_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            certificate = Path(temp) / "certificate.der"
            certificate.write_bytes(b"not the trusted certificate")
            with self.assertRaisesRegex(ValueError, "certificate digest mismatch"):
                handoff.verify_certificate(certificate)

    def test_runtime_symlinks_cannot_escape(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "runtime.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                entry = tarfile.TarInfo("usr/lib64/libcuda.so")
                entry.type = tarfile.SYMTYPE
                entry.linkname = "../../../etc/passwd"
                tar.addfile(entry)
            with self.assertRaises(ValueError):
                handoff.prepare_runtime(
                    archive, root / "tree", root / "runtime.raw", "45.abcdef123456"
                )

    def test_runtime_transitive_symlinks(self):
        cases = (
            (
                [
                    ("usr/lib64/libcuda.so", "libcuda.so.1"),
                    ("usr/lib64/libcuda.so.1", "libcuda.so.620.70.06"),
                ],
                True,
            ),
            ([("usr/b", "."), ("usr/a", "b/../../escape")], False),
            ([("usr/b", "."), ("usr/a", "b/../../usr/escape")], False),
            ([("usr/a", "b"), ("usr/b", "a")], False),
            ([(f"usr/l{i}", f"l{i + 1}") for i in range(17)], False),
        )
        for links, valid in cases:
            with self.subTest(links=links), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                archive = root / "runtime.tar.gz"
                with tarfile.open(archive, "w:gz") as tar:
                    for name, target in links:
                        entry = tarfile.TarInfo(name)
                        entry.type = tarfile.SYMTYPE
                        entry.linkname = target
                        tar.addfile(entry)

                def mkfs(args, **kwargs):
                    Path(args[3]).write_bytes(
                        b"\0" * 1024 + bytes.fromhex("e2e1f5e0") + b"\0" * 124
                    )

                with patch.object(handoff.subprocess, "run", side_effect=mkfs):
                    if valid:
                        handoff.prepare_runtime(
                            archive,
                            root / "tree",
                            root / "runtime.raw",
                            "45.abcdef123456",
                        )
                    else:
                        with self.assertRaises(ValueError):
                            handoff.prepare_runtime(
                                archive,
                                root / "tree",
                                root / "runtime.raw",
                                "45.abcdef123456",
                            )

    def test_runtime_release_and_mkfs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "runtime.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                entry = tarfile.TarInfo("usr/lib64/libcuda.so.620.70.06")
                entry.size = 3
                tar.addfile(entry, io.BytesIO(b"lib"))
                link = tarfile.TarInfo("usr/lib64/libcuda.so")
                link.type = tarfile.SYMTYPE
                link.linkname = "libcuda.so.620.70.06"
                tar.addfile(link)

            def fake_mkfs(args, **kwargs):
                self.assertEqual(args[:3], ["mkfs.erofs", "--quiet", "-zlz4hc"])
                Path(args[3]).write_bytes(
                    b"\0" * 1024 + bytes.fromhex("e2e1f5e0") + b"\0" * 124
                )

            with patch.object(handoff.subprocess, "run", side_effect=fake_mkfs):
                handoff.prepare_runtime(
                    archive, root / "tree", root / "runtime.raw", "45.abcdef123456"
                )
            release = (
                root
                / "tree/usr/lib/extension-release.d/extension-release.luminus-nvidia"
            )
            self.assertEqual(
                release.read_text(),
                "ID=fedora\nVERSION_ID=45\nSYSEXT_LEVEL=45.abcdef123456\nARCHITECTURE=x86_64\nEXTENSION_RELOAD_MANAGER=1\n",
            )

    def test_canonical_runtime_wrapper_and_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "nvidia-runtime-620.70.06.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                wrapper = "nvidia-runtime-620.70.06"
                for name, data in (
                    (f"{wrapper}/.build-info", b"{}"),
                    (f"{wrapper}/SHA256SUMS", b""),
                    (f"{wrapper}/usr/lib64/libcuda.so", b"lib"),
                ):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    tar.addfile(entry, io.BytesIO(data))

            def mkfs(args, **kwargs):
                Path(args[3]).write_bytes(
                    b"\0" * 1024 + bytes.fromhex("e2e1f5e0") + b"\0" * 124
                )

            with patch.object(handoff.subprocess, "run", side_effect=mkfs):
                handoff.prepare_runtime(
                    archive, root / "tree", root / "out", "45.abcdef123456"
                )
            self.assertEqual((root / "tree/usr/lib64/libcuda.so").read_bytes(), b"lib")
            self.assertFalse((root / "tree/.build-info").exists())


class SignStageTests(unittest.TestCase):
    def test_sign_and_stage_real_pipeline(self):
        import nvidia_testing_pipeline as pipeline
        import test_nvidia_testing_pipeline as pipeline_tests

        pipeline_tests.PipelineTests.setUpClass()
        self.addCleanup(pipeline_tests.PipelineTests.tearDownClass)
        fixture = pipeline_tests.PipelineTests("runTest")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        root = fixture.root
        key = root / "rsa.key"
        pem = root / "rsa.pem"
        cert = root / "rsa.der"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key),
                "-out",
                str(pem),
                "-subj",
                "/CN=good",
                "-days",
                "1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        key.chmod(0o600)
        subprocess.run(
            ["openssl", "x509", "-in", str(pem), "-outform", "DER", "-out", str(cert)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        runtime = io.BytesIO()
        with tarfile.open(fileobj=runtime, mode="w:gz") as tar:
            entry = tarfile.TarInfo("usr/lib64/libcuda.so.620.70.06")
            entry.size = 3
            tar.addfile(entry, io.BytesIO(b"lib"))
            for name, target in (
                ("libcuda.so", "libcuda.so.1"),
                ("libcuda.so.1", "libcuda.so.620.70.06"),
            ):
                entry = tarfile.TarInfo("usr/lib64/" + name)
                entry.type = tarfile.SYMTYPE
                entry.linkname = target
                tar.addfile(entry)
        fixture.files["nvidia-runtime-620.70.06.tar.gz"] = runtime.getvalue()
        fixture.write_archive()
        archive = fixture.archive.read_bytes()
        prefix = "candidates/7/12/1"
        relay_receipt = {
            "schema": 1,
            "archive_key": prefix + "/candidate.tar",
            "archive_sha256": archive_tests.digest(archive),
            "archive_size": len(archive),
            "jti": "test",
            "received_at": 1796604606,
            "repository_id": "7",
            "repository": "owner/repo",
            "workflow_ref": "owner/repo/.github/workflows/test.yml@refs/heads/main",
            "ref": "refs/heads/main",
            "sha": "c" * 40,
            "run_id": "12",
            "run_attempt": "1",
        }
        (root / "target").write_bytes(
            archive_tests.canonical(fixture.archive_fixture.target)
        )
        (root / "receipt").write_text(json.dumps(fixture.receipt))
        output = root / "github-output"
        output.touch()
        args = [
            "sign-and-stage",
            "--target-json",
            str(root / "target"),
            "--image-receipt-json",
            str(root / "receipt"),
            "--expected-image-receipt-json",
            str(root / "receipt"),
            "--expected-repository-id",
            "7",
            "--expected-repository",
            "owner/repo",
            "--expected-workflow-ref",
            relay_receipt["workflow_ref"],
            "--expected-ref",
            "refs/heads/main",
            "--expected-sha",
            "c" * 40,
            "--expected-run-id",
            "12",
            "--expected-run-attempt",
            "1",
            "--expected-manifest-sha256",
            archive_tests.digest(fixture.archive_fixture.manifest),
            "--expected-version",
            "45.abcdef123456",
            "--sign-file",
            str(fixture.fixture.sign),
            "--key-file",
            str(key),
            "--cert",
            str(cert),
            "--github-output",
            str(output),
            "--run-id",
            "99",
            "--run-attempt",
            "2",
        ]
        real_mkfs = shutil.which("mkfs.erofs") is not None
        if not real_mkfs:
            mkfs = root / "mkfs.erofs"
            mkfs.write_text(
                "#!/usr/bin/env python3\nimport pathlib,sys\n"
                "pathlib.Path(sys.argv[3]).write_bytes(b'\\0'*1024 + "
                "bytes.fromhex('e2e1f5e0') + b'\\0'*124)\n"
            )
            mkfs.chmod(0o755)
        with r2_server() as (endpoint, handler):
            handler.objects = {
                f"/private-bucket/{prefix}/candidate.tar": archive,
                f"/private-bucket/{prefix}/receipt.json": archive_tests.canonical(
                    relay_receipt, newline=True
                ),
            }
            env = {
                "PATH": str(root) + os.pathsep + os.environ.get("PATH", os.defpath),
                "NVIDIA_RELAY_R2_ENDPOINT": endpoint,
                "NVIDIA_RELAY_R2_BUCKET": "private-bucket",
                "NVIDIA_RELAY_R2_ACCESS_KEY_ID": "id",
                "NVIDIA_RELAY_R2_SECRET_ACCESS_KEY": "secret",
                "NVIDIA_STAGING_R2_BUCKET": "luminusos-testing-features",
                "NVIDIA_STAGING_R2_ACCESS_KEY_ID": "id",
                "NVIDIA_STAGING_R2_SECRET_ACCESS_KEY": "secret",
            }
            with (
                patch.dict(os.environ, env),
                patch.object(
                    handoff,
                    "CERTIFICATE_SHA256",
                    archive_tests.digest(cert.read_bytes()),
                ),
            ):
                handoff.main(args)
            self.assertEqual(
                handler.received_path,
                "/luminusos-testing-features/nvidia-signed-staging/99/2/signed-pair.tar",
            )
            with tarfile.open(fileobj=io.BytesIO(handler.data)) as tar:
                self.assertEqual(set(tar.getnames()), handoff.SIGNED_NAMES)
                files = {item.name: tar.extractfile(item).read() for item in tar}
            values = dict(
                line.split("=", 1) for line in output.read_text().splitlines()
            )
            self.assertEqual(
                values["signed_pair_sha256"], archive_tests.digest(handler.data)
            )
            self.assertEqual(values["signed_pair_size"], str(len(handler.data)))
            for name, field in (
                ("early.cpio.gz", "early_sha256"),
                ("runtime.raw", "runtime_sha256"),
                (pipeline.SOURCE, "source_sha256"),
                ("pair-manifest.json", "pair_manifest_sha256"),
            ):
                self.assertEqual(values[field], archive_tests.digest(files[name]))
            self.assertEqual(files["runtime.raw"][1024:1028], bytes.fromhex("e2e1f5e0"))
            image = root / "verified-runtime.raw"
            image.write_bytes(files["runtime.raw"])
            if real_mkfs and shutil.which("dump.erofs"):
                subprocess.run(
                    [
                        "dump.erofs",
                        "--path=/usr/lib64/libcuda.so.620.70.06",
                        str(image),
                    ],
                    check=True,
                    capture_output=True,
                )
            if real_mkfs and shutil.which("fsck.erofs"):
                extracted = root / "erofs-extracted"
                subprocess.run(
                    ["fsck.erofs", f"--extract={extracted}", str(image)],
                    check=True,
                    capture_output=True,
                )
                self.assertEqual(
                    (extracted / "usr/lib64/libcuda.so").read_bytes(), b"lib"
                )
            early = root / "verified-early.cpio.gz"
            early.write_bytes(files["early.cpio.gz"])
            pipeline.early.verify_early_cpio_gz(
                early, expected_kernel_release=fixture.receipt["kernel"]["release"]
            )
            data = gzip.decompress(files["early.cpio.gz"])
            offset = 0
            verified = set()
            while offset < len(data):
                header = data[offset : offset + 110]
                self.assertEqual(header[:6], b"070701")
                size = int(header[54:62], 16)
                namesize = int(header[94:102], 16)
                start = offset + 110
                name = data[start : start + namesize - 1].decode()
                content = (start + namesize + 3) & ~3
                module = name.rsplit("/", 1)[-1]
                if module in pipeline.signer.MODULES:
                    pipeline.signer.verify_signed(
                        data[content : content + size], fixture.files[module], cert
                    )
                    verified.add(module)
                offset = (content + size + 3) & ~3
                if name == "TRAILER!!!":
                    break
            self.assertEqual(verified, set(pipeline.signer.MODULES))
            self.assertIsInstance(json.loads(files["pair-manifest.json"]), dict)

    def test_sign_and_stage_end_to_end(self):
        import nvidia_testing_pipeline as pipeline

        fixture = archive_tests.ArchiveTests("runTest")
        fixture.setUp()
        identity = example()
        fixture.target.update(
            version="45.abcdef123456",
            kernel=identity["kernel"]["release"],
            manifest=identity["manifest_digest"],
            kernel_devel_sha256=identity["kernel_devel"]["sha256"],
        )
        runtime = io.BytesIO()
        with tarfile.open(fileobj=runtime, mode="w:gz") as tar:
            entry = tarfile.TarInfo("usr/lib/test")
            entry.size = 3
            tar.addfile(entry, io.BytesIO(b"lib"))
        fixture.files["nvidia-runtime-620.70.06.tar.gz"] = runtime.getvalue()
        fixture.target_shape = pipeline.contract.validate_untrusted_target(
            archive_tests.canonical(fixture.target)
        )
        fixture.manifest = archive_tests.canonical(
            {
                "schema": 1,
                "target": fixture.target,
                "producer": fixture.producer,
                "files": {
                    name: {"size": len(data), "sha256": archive_tests.digest(data)}
                    for name, data in fixture.files.items()
                },
            },
            newline=True,
        )
        archive = fixture.archive()
        prefix = "candidates/7/12/1"
        relay_receipt = {
            "schema": 1,
            "archive_key": prefix + "/candidate.tar",
            "archive_sha256": archive_tests.digest(archive),
            "archive_size": len(archive),
            "jti": "test",
            "received_at": 1796604606,
            "repository_id": "7",
            "repository": "owner/repo",
            "workflow_ref": "owner/repo/.github/workflows/test.yml@refs/heads/main",
            "ref": "refs/heads/main",
            "sha": "c" * 40,
            "run_id": "12",
            "run_attempt": "1",
        }
        with tempfile.TemporaryDirectory() as temp, r2_server() as (endpoint, handler):
            root = Path(temp)
            handler.objects = {
                f"/private-bucket/{prefix}/candidate.tar": archive,
                f"/private-bucket/{prefix}/receipt.json": archive_tests.canonical(
                    relay_receipt, newline=True
                ),
            }
            (root / "target").write_bytes(archive_tests.canonical(fixture.target))
            (root / "receipt").write_text(json.dumps(identity))
            key = root / "key"
            key.write_bytes(b"private")
            key.chmod(0o600)
            output = root / "output"
            output.touch()
            cert = (
                ROOT
                / "editions/workstation/files/system/usr/share/luminusos/secureboot/nvidia-module-signing.der"
            )
            args = [
                "sign-and-stage",
                "--target-json",
                str(root / "target"),
                "--image-receipt-json",
                str(root / "receipt"),
                "--expected-image-receipt-json",
                str(root / "receipt"),
                "--expected-repository-id",
                "7",
                "--expected-repository",
                "owner/repo",
                "--expected-workflow-ref",
                relay_receipt["workflow_ref"],
                "--expected-ref",
                "refs/heads/main",
                "--expected-sha",
                "c" * 40,
                "--expected-run-id",
                "12",
                "--expected-run-attempt",
                "1",
                "--expected-manifest-sha256",
                archive_tests.digest(fixture.manifest),
                "--expected-version",
                "45.abcdef123456",
                "--sign-file",
                str(root / "sign-file"),
                "--key-file",
                str(key),
                "--cert",
                str(cert),
                "--github-output",
                str(output),
                "--run-id",
                "99",
                "--run-attempt",
                "2",
            ]
            env = {
                "NVIDIA_RELAY_R2_ENDPOINT": endpoint,
                "NVIDIA_RELAY_R2_BUCKET": "private-bucket",
                "NVIDIA_RELAY_R2_ACCESS_KEY_ID": "relay-id",
                "NVIDIA_RELAY_R2_SECRET_ACCESS_KEY": "relay-secret",
                "NVIDIA_STAGING_R2_BUCKET": "luminusos-testing-features",
                "NVIDIA_STAGING_R2_ACCESS_KEY_ID": "stage-id",
                "NVIDIA_STAGING_R2_SECRET_ACCESS_KEY": "stage-secret",
            }

            def mkfs(command, **kwargs):
                release = (
                    Path(command[4])
                    / "usr/lib/extension-release.d/extension-release.luminus-nvidia"
                )
                self.assertIn("SYSEXT_LEVEL=45.abcdef123456", release.read_text())
                Path(command[3]).write_bytes(
                    b"\0" * 1024 + bytes.fromhex("e2e1f5e0") + b"\0" * 124
                )

            def build(**kwargs):
                self.assertEqual(kwargs["expected_receipt"], identity)
                self.assertEqual(
                    kwargs["expected_runtime_sha256"],
                    archive_tests.digest(kwargs["runtime"].read_bytes()),
                )
                kwargs["output"].mkdir()
                for name in handoff.SIGNED_NAMES:
                    data = (
                        kwargs["runtime"].read_bytes()
                        if name == "runtime.raw"
                        else (
                            kwargs["source"].read_bytes()
                            if name == pipeline.SOURCE
                            else name.encode()
                        )
                    )
                    (kwargs["output"] / name).write_bytes(data)

            with (
                patch.dict(os.environ, env),
                patch.object(handoff.subprocess, "run", side_effect=mkfs),
                patch.object(pipeline, "build", side_effect=build),
            ):
                handoff.main(args)
            self.assertEqual(handler.received_headers["If-None-Match"], "*")
            self.assertEqual(
                handler.received_path,
                "/luminusos-testing-features/nvidia-signed-staging/99/2/signed-pair.tar",
            )
            with tarfile.open(fileobj=io.BytesIO(handler.data)) as tar:
                self.assertEqual(set(tar.getnames()), handoff.SIGNED_NAMES)
                files = {member.name: tar.extractfile(member).read() for member in tar}
            values = dict(
                line.split("=", 1) for line in output.read_text().splitlines()
            )
            self.assertEqual(
                values,
                {
                    "signed_pair_key": "nvidia-signed-staging/99/2/signed-pair.tar",
                    "signed_pair_sha256": archive_tests.digest(handler.data),
                    "signed_pair_size": str(len(handler.data)),
                    "early_sha256": archive_tests.digest(files["early.cpio.gz"]),
                    "runtime_sha256": archive_tests.digest(files["runtime.raw"]),
                    "source_sha256": archive_tests.digest(files[pipeline.SOURCE]),
                    "pair_manifest_sha256": archive_tests.digest(
                        files["pair-manifest.json"]
                    ),
                    "version": "45.abcdef123456",
                    "kernel": identity["kernel"]["release"],
                    "image_digest": identity["manifest_digest"],
                },
            )
            bad_cert = root / "bad.der"
            bad_cert.write_bytes(b"bad")
            bad_args = args.copy()
            bad_args[bad_args.index("--cert") + 1] = str(bad_cert)
            with self.assertRaisesRegex(ValueError, "certificate digest"):
                handoff.main(bad_args)
            key.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "private key permissions"):
                handoff.main(args)


class SnapshotHandoffTests(PairTestCase):
    def test_snapshot_and_bundle_end_to_end(self):
        self.manifest_path = self.bundle / "pair-manifest.json"
        self.publish()
        archive = self.root / "signed-pair.tar"
        handoff.pack_archive(self.bundle, archive, handoff.SIGNED_NAMES)
        hashes = {
            name: hashlib.sha256((self.bundle / name).read_bytes()).hexdigest()
            for name in handoff.SIGNED_NAMES
        }
        home = self.root / "gpg"
        home.mkdir(mode=0o700)
        (home / "gpg-agent.conf").write_text(
            "allow-loopback-pinentry\npinentry-program /bin/false\n"
        )
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(home),
            "GNUPGHOME": str(home),
        }

        def gpg(*args):
            return subprocess.run(
                [
                    "gpg",
                    "--batch",
                    "--yes",
                    "--no-tty",
                    "--pinentry-mode",
                    "loopback",
                    *args,
                ],
                env=env,
                capture_output=True,
                check=True,
            ).stdout

        try:
            gpg(
                "--passphrase",
                "",
                "--quick-generate-key",
                "Test <test@example.invalid>",
                "ed25519",
                "sign",
                "0",
            )
            listing = gpg("--with-colons", "--list-secret-keys").decode()
            fingerprint = next(
                line.split(":")[9]
                for line in listing.splitlines()
                if line.startswith("fpr:")
            )
            secret = gpg("--armor", "--export-secret-keys", fingerprint).decode()
            keyring = self.root / "public.pgp"
            keyring.write_bytes(gpg("--export", fingerprint))
            output = self.root / "github-output"
            receipt = self.root / "receipt.json"
            with r2_server() as (endpoint, handler):
                handler.data = archive.read_bytes()
                env.update(
                    {
                        "TESTING_FEATURE_R2_ENDPOINT": endpoint,
                        "TESTING_FEATURE_R2_BUCKET": "luminusos-testing-features",
                        "TESTING_FEATURE_R2_ACCESS_KEY_ID": "test-id",
                        "TESTING_FEATURE_R2_SECRET_ACCESS_KEY": "test-secret",
                        "TESTING_FEATURE_OPENPGP_KEY": secret,
                        "TESTING_FEATURE_OPENPGP_PASSPHRASE": "",
                        "TESTING_FEATURE_OPENPGP_FINGERPRINT": fingerprint,
                    }
                )
                argv = [
                    sys.executable,
                    str(MODULE),
                    "snapshot-and-bundle",
                    "--signed-key",
                    "nvidia-signed-staging/1/1/signed-pair.tar",
                    "--signed-sha256",
                    hashlib.sha256(handler.data).hexdigest(),
                    "--signed-size",
                    str(len(handler.data)),
                    "--early-sha256",
                    hashes["early.cpio.gz"],
                    "--runtime-sha256",
                    hashes["runtime.raw"],
                    "--source-sha256",
                    hashes["source-and-notices.tar.gz"],
                    "--manifest-sha256",
                    hashes["pair-manifest.json"],
                    "--image-digest",
                    "sha256:" + "a" * 64,
                    "--version",
                    VERSION,
                    "--kernel",
                    KERNEL,
                    "--repository",
                    "a/b",
                    "--workflow",
                    "test",
                    "--sha",
                    "a" * 40,
                    "--run-id",
                    "1",
                    "--run-attempt",
                    "1",
                    "--keyring",
                    str(keyring),
                    "--receipt-out",
                    str(receipt),
                    "--github-output",
                    str(output),
                ]
                subprocess.run(
                    argv, env=env, capture_output=True, text=True, check=True
                )
                self.assertEqual(handler.received_headers["If-None-Match"], "*")
                self.assertEqual(
                    handler.received_path,
                    f"/luminusos-testing-features/nvidia-testing-bundles/{VERSION}/{KERNEL}/1/1/nvidia-testing-bundle.tar",
                )
                with tarfile.open(fileobj=io.BytesIO(handler.data)) as tar:
                    self.assertEqual(set(tar.getnames()), handoff.BUNDLE_NAMES)
                    files = {item.name: tar.extractfile(item).read() for item in tar}
                data = json.loads(receipt.read_text())
                self.assertEqual(
                    data["bundle_sha256"], hashlib.sha256(handler.data).hexdigest()
                )
                self.assertEqual(data["bundle_size"], len(handler.data))
                self.assertEqual(
                    data["artifacts"],
                    {
                        name: hashlib.sha256(value).hexdigest()
                        for name, value in files.items()
                    },
                )
                self.assertEqual(
                    {name: data["artifacts"][name] for name in handoff.SIGNED_NAMES},
                    hashes,
                )
                self.assertEqual(data["image_digest"], "sha256:" + "a" * 64)
                self.assertEqual(data["version"], VERSION)
                self.assertEqual(data["kernel"], KERNEL)
                self.assertEqual(
                    data["bundle_key"], handler.received_path.split("/", 2)[2]
                )
                self.assertNotIn(secret, receipt.read_text())
                self.assertEqual(
                    output.read_text(),
                    f"bundle_key={data['bundle_key']}\n"
                    f"bundle_sha256={data['bundle_sha256']}\n"
                    f"bundle_size={data['bundle_size']}\n",
                )
                self.assertNotIn(secret, output.read_text())
        finally:
            subprocess.run(
                ["gpgconf", "--kill", "gpg-agent"],
                env=env,
                capture_output=True,
                check=True,
            )


if __name__ == "__main__":
    unittest.main()
