import contextlib
import datetime
import gzip
import hashlib
import http.server
import io
import json
import os
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape

from test_nvidia_pair_manifest import KERNEL, VERSION, PairTestCase

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github/scripts/workflow"))
import nvidia_early as early
import nvidia_pair_manifest as pair
import nvidia_testing_handoff as handoff
import nvidia_testing_publish as publish

LIBEXEC = ROOT / "editions/workstation/files/system/usr/libexec/luminusos"
IMAGE_DIGEST = "sha256:" + "a" * 64
OTHER_IMAGE_DIGEST = "sha256:" + "b" * 64
STAGING = "/luminusos-testing-features/"
PUBLIC = "/luminus-downloads/"
SYSUPDATE_BIN = Path("/usr/lib/systemd/systemd-sysupdate")


class FakeR2:
    """S3 subset with the conditional PutObject semantics documented for R2."""

    def __init__(self):
        self.objects = {}
        self.puts = []
        self.gets = []
        self.failing = set()
        self.before_put = {}
        self.page_size = 1000
        self.ignore_if_match = False

    @staticmethod
    def etag(data):
        return '"' + hashlib.md5(data, usedforsecurity=False).hexdigest() + '"'

    @contextlib.contextmanager
    def serve(self):
        store = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self, status, data=b"", etag=None):
                self.send_response(status)
                if etag:
                    self.send_header("ETag", etag)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def list_objects(self, bucket, query):
                prefix = f"/{bucket}/{query.get('prefix', [''])[0]}"
                keys = sorted(
                    path.removeprefix(f"/{bucket}/")
                    for path in store.objects
                    if path.startswith(prefix)
                )
                start = int(query.get("continuation-token", ["0"])[0])
                end = start + store.page_size
                body = "".join(
                    f"<Contents><Key>{escape(key)}</Key></Contents>"
                    for key in keys[start:end]
                )
                if end < len(keys):
                    body += (
                        "<IsTruncated>true</IsTruncated>"
                        f"<NextContinuationToken>{end}</NextContinuationToken>"
                    )
                else:
                    body += "<IsTruncated>false</IsTruncated>"
                self.reply(
                    200,
                    (
                        '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/'
                        f'2006-03-01/">{body}</ListBucketResult>'
                    ).encode(),
                )

            def do_GET(self):
                url = urlsplit(self.path)
                store.gets.append(url.path)
                if url.query:
                    self.list_objects(url.path.strip("/"), parse_qs(url.query))
                    return
                data = store.objects.get(self.path)
                if data is None:
                    self.reply(404)
                else:
                    self.reply(200, data, store.etag(data))

            def do_PUT(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                headers = {k.lower(): v for k, v in self.headers.items()}
                if self.path in store.before_put:
                    store.before_put.pop(self.path)()
                if self.path in store.failing:
                    self.reply(500)
                    return
                current = store.objects.get(self.path)
                if_match = headers.get("if-match")
                if headers.get("if-none-match") == "*" and current is not None:
                    self.reply(412)
                    return
                if (
                    if_match is not None
                    and not store.ignore_if_match
                    and (current is None or store.etag(current) != if_match)
                ):
                    self.reply(412)
                    return
                store.objects[self.path] = body
                store.puts.append((self.path, headers))
                self.reply(200)

            def log_message(self, format, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


def pack(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def unpack(data):
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        return {item.name: tar.extractfile(item).read() for item in tar}


class PipelineCase(PairTestCase):
    """Bundles come from the real candidate pipeline and a throwaway key."""

    def setUp(self):
        super().setUp()
        self.manifest_path = self.bundle / "pair-manifest.json"
        self.publish()
        archive = self.root / "signed-pair.tar"
        handoff.pack_archive(self.bundle, archive, handoff.SIGNED_NAMES)
        self.signed = archive.read_bytes()
        home = self.root / "gpg"
        home.mkdir(mode=0o700)
        (home / "gpg-agent.conf").write_text(
            "allow-loopback-pinentry\npinentry-program /bin/false\n"
        )
        self.gpg_env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(home),
            "GNUPGHOME": str(home),
        }
        self.addCleanup(
            subprocess.run,
            ["gpgconf", "--kill", "gpg-agent"],
            env=self.gpg_env,
            capture_output=True,
            check=False,
        )
        self.gpg(
            "--passphrase",
            "",
            "--quick-generate-key",
            "Test <test@example.invalid>",
            "ed25519",
            "sign",
            "0",
        )
        listing = self.gpg("--with-colons", "--list-secret-keys").decode()
        self.fingerprint = next(
            line.split(":")[9]
            for line in listing.splitlines()
            if line.startswith("fpr:")
        )
        self.secret = self.gpg(
            "--armor", "--export-secret-keys", self.fingerprint
        ).decode()
        self.keyring = self.root / "public.pgp"
        self.keyring.write_bytes(self.gpg("--export", self.fingerprint))
        self.r2 = FakeR2()
        self.runs = 0
        self.cert_sha256 = handoff.CERTIFICATE_SHA256
        self.prefix = handoff.sysupdate_prefix(
            "testing", KERNEL, "x86_64", self.cert_sha256
        )

    def gpg(self, *args):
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
            env=self.gpg_env,
            capture_output=True,
            check=True,
        ).stdout

    def sign(self, data):
        path = self.root / "to-sign"
        path.write_bytes(data)
        self.gpg(
            "--passphrase", "", "--output", f"{path}.gpg", "--detach-sign", str(path)
        )
        return Path(f"{path}.gpg").read_bytes()

    def candidate(self, revision=None, *, image_digest=IMAGE_DIGEST, index=True):
        self.runs += 1
        staging = FakeR2()
        staging.objects[f"{STAGING}nvidia-signed-staging/1/1/signed-pair.tar"] = (
            self.signed
        )
        output = self.root / f"candidate-{self.runs}"
        output.mkdir()
        cdn = FakeR2()
        cdn.objects = {
            "/" + path.removeprefix(PUBLIC): data
            for path, data in self.r2.objects.items()
            if path.startswith(PUBLIC)
        }
        with staging.serve() as endpoint, cdn.serve() as base_url:
            env = {
                "TESTING_FEATURE_R2_ENDPOINT": endpoint,
                "TESTING_FEATURE_R2_BUCKET": "luminusos-testing-features",
                "TESTING_FEATURE_R2_ACCESS_KEY_ID": "test-id",
                "TESTING_FEATURE_R2_SECRET_ACCESS_KEY": "test-secret",
                "TESTING_FEATURE_OPENPGP_KEY": self.secret,
                "TESTING_FEATURE_OPENPGP_PASSPHRASE": "",
                "TESTING_FEATURE_OPENPGP_FINGERPRINT": self.fingerprint,
            }
            argv = [
                "snapshot-and-bundle",
                "--signed-key",
                "nvidia-signed-staging/1/1/signed-pair.tar",
                "--signed-sha256",
                hashlib.sha256(self.signed).hexdigest(),
                "--signed-size",
                str(len(self.signed)),
                "--image-digest",
                image_digest,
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
                str(self.runs),
                "--run-attempt",
                "1",
                "--keyring",
                str(self.keyring),
                "--receipt-out",
                str(output / "receipt.json"),
                "--github-output",
                str(output / "github-output"),
            ]
            for option, name in (
                ("--early-sha256", "early.cpio.gz"),
                ("--runtime-sha256", "runtime.raw"),
                ("--source-sha256", "source-and-notices.tar.gz"),
                ("--manifest-sha256", "pair-manifest.json"),
            ):
                argv += [
                    option,
                    hashlib.sha256((self.bundle / name).read_bytes()).hexdigest(),
                ]
            if revision is not None:
                argv += ["--revision", str(revision)]
            if index:
                argv += ["--existing-index-base-url", base_url]
            with mock.patch.dict(os.environ, env):
                handoff.main(argv)
        (data,) = (
            value
            for path, value in staging.objects.items()
            if path.endswith("nvidia-testing-bundle.tar")
        )
        return data

    def args(
        self, endpoint, data, *, revision=None, image_digest=IMAGE_DIGEST, extra=()
    ):
        key = f"nvidia-testing-bundles/{VERSION}/{KERNEL}/1/1/nvidia-testing-bundle.tar"
        self.r2.objects[STAGING + key] = data
        return publish.parse_args(
            [
                "--bundle-key",
                key,
                "--expected-bundle-sha256",
                hashlib.sha256(data).hexdigest(),
                "--expected-version",
                VERSION,
                "--expected-kernel",
                KERNEL,
                "--expected-image-digest",
                image_digest,
                "--expected-arch",
                "x86_64",
                *([] if revision is None else ["--expected-revision", str(revision)]),
                "--keyring",
                str(self.keyring),
                "--nvidia-pair",
                str(LIBEXEC / "nvidia-pair"),
                "--verify-pair",
                str(LIBEXEC / "verify-pair"),
                "--receipt-out",
                str(self.root / "publication.json"),
                *extra,
            ]
        )

    def run_publish(self, data, **kwargs):
        with self.r2.serve() as endpoint:
            env = {
                "NVIDIA_STAGING_R2_ENDPOINT": endpoint,
                "NVIDIA_STAGING_R2_BUCKET": "luminusos-testing-features",
                "NVIDIA_STAGING_R2_ACCESS_KEY_ID": "stage-key",
                "NVIDIA_STAGING_R2_SECRET_ACCESS_KEY": "stage-secret",
                "R2_ENDPOINT": endpoint,
                "R2_BUCKET": "luminus-downloads",
                "R2_ACCESS_KEY_ID": "pub-key",
                "R2_SECRET_ACCESS_KEY": "pub-secret",
            }
            args = self.args(endpoint, data, **kwargs)
            with mock.patch.dict(os.environ, env):
                return publish.publish(args)

    def public(self, name):
        return self.r2.objects.get(f"{PUBLIC}{self.prefix}/{name}")

    def index(self):
        return self.public("SHA256SUMS"), self.public("SHA256SUMS.gpg")

    def verify_pair(self, store, verified, *identity):
        subprocess.run(
            [
                sys.executable,
                str(LIBEXEC / "verify-pair"),
                "--store",
                str(store),
                "--kernel",
                KERNEL,
                "--arch",
                "x86_64",
                "--keyring",
                str(self.keyring),
                "--snapshot-dir",
                str(verified),
                *identity,
            ],
            check=True,
            capture_output=True,
        )

    def published_revisions(self):
        return set(handoff.parse_sysupdate_sums(self.public("SHA256SUMS"))[1])

    def public_puts(self):
        return [item for item in self.r2.puts if item[0].startswith(PUBLIC)]


class HostCompatibilityTests(PipelineCase):
    def legacy_objects(self):
        prefix = f"{PUBLIC}sysext/testing/nvidia/{VERSION}/{KERNEL}/{'a' * 64}/"
        return {
            path.removeprefix(prefix): data
            for path, data in self.r2.objects.items()
            if path.startswith(prefix)
        }

    def test_older_hosts_still_accept_the_legacy_publication(self):
        receipt = self.run_publish(self.candidate())
        served = self.legacy_objects()
        self.assertEqual(set(served), handoff.LEGACY_NAMES)
        self.assertEqual(receipt["feature_id"], "nvidia-driver")
        self.assertEqual(len(receipt["objects"]), 9)
        self.assertEqual(json.loads(served["binding.json"])["schema"], 1)
        store = self.root / "legacy-store"
        directory = store / IMAGE_DIGEST[7:] / KERNEL
        directory.mkdir(parents=True)
        for name, data in served.items():
            (directory / name).write_bytes(data)
        self.verify_pair(store, self.root / "legacy-verified", "--digest", IMAGE_DIGEST)

    # The publisher wraps compressed files for systemd-sysupdate, which strips
    # one compression layer on download.
    def test_host_loads_a_published_sysupdate_revision(self):
        self.run_publish(self.candidate())
        revision = "rev_620.70.06-1"
        store = self.root / "host-store"
        directory = store / KERNEL / revision
        directory.mkdir(parents=True)
        for name in handoff.REVISION_NAMES:
            data = self.r2.objects[f"{PUBLIC}{self.prefix}/{revision}/{name}"]
            if data.startswith(b"\x1f\x8b"):
                data = gzip.decompress(data)
            (directory / name).write_bytes(data)
        verified = self.root / "host-verified"
        self.verify_pair(
            store,
            verified,
            "--revision",
            revision,
            "--channel",
            "testing",
            "--os-version-id",
            VERSION.split(".")[0],
            "--certificate",
            str(publish.DEFAULT_CERT),
        )
        loader = runpy.run_path(str(LIBEXEC / "load-pair"))
        manifest_digest = hashlib.sha256(
            (verified / "pair-manifest.json").read_bytes()
        ).hexdigest()
        early, _early_sha, _runtime_sha, driver = loader["snapshot"](
            mock.Mock(
                snapshot_dir=str(verified),
                digest=manifest_digest,
                revision=revision,
                kernel=KERNEL,
            )
        )
        self.assertIn("nvidia.ko", loader["unpack"](early, KERNEL, driver))


@unittest.skipUnless(SYSUPDATE_BIN.is_file(), "systemd-sysupdate not installed")
class InstalledRevisionTests(PipelineCase):
    def setUp(self):
        super().setUp()
        version = subprocess.check_output([str(SYSUPDATE_BIN), "--version"], text=True)
        if int(version.split()[1].split(".")[0]) < 262:
            self.skipTest("host driver features require systemd 262 or later")
        self.run_publish(self.candidate(1))
        self.host = self.root / "workstation"
        definitions = self.host / "usr/lib/sysupdate.d"
        definitions.mkdir(parents=True)
        templates = (
            ROOT
            / "editions/workstation/files/system/usr/share/luminusos/nvidia-sysupdate"
        )
        snapd = (
            ROOT / "editions/workstation/snapd/root/usr/lib/sysupdate.d/snapd.feature"
        )
        (definitions / snapd.name).write_bytes(snapd.read_bytes())
        server = self.enterContext(self.r2.serve())
        for source in (*templates.glob("*.feature"), *templates.glob("*.transfer")):
            text = source.read_text().replace(
                "https://download.luminusos.org/", server + PUBLIC
            )
            (definitions / source.name).write_text(text.replace("%v", KERNEL))
        self.sysupdate("enable-feature", "nvidia-driver")

    def sysupdate(self, *args, keyring=None, error_pattern=None):
        result = subprocess.run(
            [str(SYSUPDATE_BIN), f"--root={self.host}", "--json=short", *args],
            env={
                **os.environ,
                "LC_ALL": "C",
                "SYSTEMD_OPENPGP_KEYRING": str(keyring or self.keyring),
                "SYSTEMD_SYSUPDATE_VERIFY_FRESHNESS": "1",
            },
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if error_pattern is not None:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertRegex(result.stderr, error_pattern)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("has unexpected value", result.stderr)
        return result.stdout

    def publish_driver_update(self, driver):
        inputs = self.root / "inputs"
        with (
            mock.patch.object(early, "DRIVER", driver),
            mock.patch.object(pair, "DRIVER", driver),
        ):
            self.manifest_path.unlink()
            archive = self.bundle / "early.cpio.gz"
            archive.unlink()
            early.build(inputs / "modules", inputs / "firmware", KERNEL, archive)
            pair.write_pair_manifest(
                self.build(driver_version=driver), self.manifest_path
            )
            signed = self.root / "updated-pair.tar"
            handoff.pack_archive(self.bundle, signed, handoff.SIGNED_NAMES)
            self.signed = signed.read_bytes()
            return self.run_publish(self.candidate())

    def test_reuse_and_rollback_on_one_kernel(self):
        self.sysupdate("update")
        self.r2.gets.clear()
        self.sysupdate("update")
        self.assertFalse([path for path in self.r2.gets if "/rev_" in path])
        self.run_publish(self.candidate(2), revision=2)
        self.sysupdate("update")
        receipt = self.publish_driver_update("625.12.34")
        self.assertTrue(receipt["legacy_kept"])
        self.sysupdate("update")
        local = json.loads(self.sysupdate("--offline", "list"))
        self.assertEqual(local["all"], ["625.12.34-1", "620.70.06-2"])
        self.assertEqual(len(self.published_revisions()), 3)
        store = self.host / "var/lib/luminusos/nvidia/sysupdate"
        candidates = runpy.run_path(str(LIBEXEC / "nvidia-handoff-activate"))[
            "candidate_revisions"
        ]
        pin = self.root / "pin"
        pin.write_text("rev_620.70.06-1\n")
        self.assertEqual(
            candidates(store, KERNEL, pin),
            [f"rev_{version}" for version in local["all"]],
        )
        pin.write_text("rev_620.70.06-2\n")
        self.assertEqual(candidates(store, KERNEL, pin), ["rev_620.70.06-2"])
        for version in local["all"]:
            self.verify_pair(
                store,
                self.root / f"verified-{version}",
                "--revision",
                f"rev_{version}",
                "--channel",
                "testing",
                "--os-version-id",
                VERSION.split(".")[0],
                "--certificate",
                str(publish.DEFAULT_CERT),
            )

    def test_snapd_selection_and_driver_pin_are_independent(self):
        def enabled(feature):
            return json.loads(self.sysupdate("features", feature))["enabled"]

        self.assertFalse(enabled("snapd"))
        self.sysupdate("enable-feature", "snapd")
        self.assertTrue(enabled("nvidia-driver"))
        self.sysupdate("update")
        pin = self.host / "etc/luminusos/nvidia-driver.pin"
        pin.parent.mkdir(parents=True)
        pin.write_text("rev_620.70.06-1\n")
        cmdline = self.root / "cmdline"
        cmdline.write_text("quiet\n")
        modprobe = self.host / "run/modprobe.d"
        subprocess.run(
            [str(LIBEXEC / "nvidia-select")],
            env={
                **os.environ,
                "NVIDIA_ROOT": str(self.host),
                "NVIDIA_CMDLINE_PATH": str(cmdline),
                "NVIDIA_MODPROBE_DIR": str(modprobe),
            },
            check=True,
        )
        self.assertIn(
            "blacklist nouveau", (modprobe / "luminusos-nvidia.conf").read_text()
        )
        for revision in (2, 3):
            self.run_publish(self.candidate(revision), revision=revision)
            self.sysupdate("update")
        local = json.loads(self.sysupdate("--offline", "list"))
        self.assertEqual(local["all"], ["620.70.06-3", "620.70.06-1"])
        self.sysupdate("disable-feature", "nvidia-driver")
        self.assertFalse(enabled("nvidia-driver"))
        self.assertTrue(enabled("snapd"))

    def test_foreign_signer_and_expired_index_are_unusable(self):
        self.sysupdate("list")
        channel_keyring = (
            ROOT / "editions/workstation/sysext/testing-feature-staging.pgp"
        )
        self.assertGreater(channel_keyring.stat().st_size, 0)
        self.sysupdate(
            "update",
            keyring=channel_keyring,
            error_pattern="(?i)signature verification failed",
        )
        path = f"{PUBLIC}{self.prefix}/SHA256SUMS"
        today = datetime.datetime.now(datetime.UTC).date()
        sums = re.sub(
            rb"BEST-BEFORE-[0-9-]+",
            f"BEST-BEFORE-{today}".encode(),
            self.r2.objects[path],
        )
        self.r2.objects[path] = sums
        self.r2.objects[path + ".gpg"] = self.sign(sums)
        self.sysupdate("update", error_pattern="(?i)best before.*out-of-date")
        self.assertFalse(list(self.host.rglob("binding.json")))


class SysupdateIndexSafetyTests(PipelineCase):
    def assert_rejected(self, data, pattern, **kwargs):
        before = self.index()
        with self.assertRaisesRegex(ValueError, pattern):
            self.run_publish(data, **kwargs)
        self.assertEqual(self.index(), before)

    def test_layout_ordering_and_conditional_headers(self):
        receipt = self.run_publish(self.candidate())
        sysupdate = [
            (path.removeprefix(PUBLIC + self.prefix + "/"), headers)
            for path, headers in self.public_puts()
            if path.startswith(PUBLIC + "sysupdate/")
        ]
        self.assertEqual(
            [name for name, _headers in sysupdate],
            [f"rev_620.70.06-1/{name}" for name in publish.REVISION_ORDER]
            + list(publish.INDEX_ORDER),
        )
        for name, headers in sysupdate:
            self.assertEqual(headers["if-none-match"], "*")
            self.assertEqual(
                headers["cache-control"],
                publish.INDEX_CACHE_CONTROL
                if name in publish.INDEX_ORDER
                else publish.IMMUTABLE_CACHE_CONTROL,
            )
        binding = json.loads(self.public("rev_620.70.06-1/binding.json"))
        self.assertEqual(binding["schema"], 2)
        self.assertEqual(receipt["sysupdate"]["prefix"], self.prefix)
        self.assertEqual(len(receipt["sysupdate"]["objects"]), 9)

    def test_published_objects_survive_the_download_decompression(self):
        self.run_publish(self.candidate())
        binding = json.loads(self.public("rev_620.70.06-1/binding.json"))
        for name, digest in binding["files"].items():
            with self.subTest(name=name):
                data = self.public(f"rev_620.70.06-1/{name}")
                if name in handoff.SYSUPDATE_WRAPPED_NAMES:
                    data = gzip.decompress(data)
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)

    def test_second_revision_replaces_index_with_if_match(self):
        self.run_publish(self.candidate(1))
        etags = [FakeR2.etag(data) for data in self.index()]
        self.r2.puts.clear()
        self.run_publish(
            self.candidate(2, image_digest=OTHER_IMAGE_DIGEST),
            revision=2,
            image_digest=OTHER_IMAGE_DIGEST,
        )
        index_puts = [
            headers
            for path, headers in self.public_puts()
            if path.startswith(f"{PUBLIC}{self.prefix}/SHA256SUMS")
        ]
        self.assertEqual([h.get("if-match") for h in index_puts], etags)
        for headers in index_puts:
            self.assertNotIn("if-none-match", headers)
            self.assertIn("if-match", headers["authorization"])
        self.assertEqual(
            self.published_revisions(), {"rev_620.70.06-1", "rev_620.70.06-2"}
        )
        if SYSUPDATE_BIN.is_file():
            self.assertEqual(self.sysupdate_list(), ["620.70.06-2", "620.70.06-1"])

    def sysupdate_list(self):
        definitions = self.root / "definitions"
        definitions.mkdir()
        target = self.root / "target"
        target.mkdir()
        with self.r2.serve() as endpoint:
            for number, name in enumerate(publish.REVISION_ORDER, start=10):
                (definitions / f"{number}-{name}.transfer").write_text(
                    "[Transfer]\nMinVersion=0\n\n"
                    f"[Source]\nType=url-file\nPath={endpoint}{PUBLIC}{self.prefix}\n"
                    f"MatchPattern=rev_@v/{name}\n\n"
                    f"[Target]\nType=regular-file\nPath={target}\n"
                    f"MatchPattern=@v_{name}\n"
                )
            listed = subprocess.run(
                [
                    str(SYSUPDATE_BIN),
                    f"--definitions={definitions}",
                    "--verify=yes",
                    "--json=short",
                    "list",
                ],
                env={**os.environ, "SYSTEMD_OPENPGP_KEYRING": str(self.keyring)},
                capture_output=True,
                text=True,
                check=True,
            )
        return json.loads(listed.stdout)["all"]

    def test_candidates_built_before_either_was_published(self):
        first = self.candidate(1)
        second = self.candidate(2, image_digest=OTHER_IMAGE_DIGEST)
        self.run_publish(first)
        self.assert_rejected(
            second,
            "drops a published revision",
            revision=2,
            image_digest=OTHER_IMAGE_DIGEST,
        )
        self.assertIsNone(self.public("rev_620.70.06-2/runtime.raw"))

    def test_republishing_an_older_bundle(self):
        first = self.candidate(1)
        self.run_publish(first)
        self.run_publish(
            self.candidate(2, image_digest=OTHER_IMAGE_DIGEST),
            revision=2,
            image_digest=OTHER_IMAGE_DIGEST,
        )
        self.assert_rejected(first, "drops a published revision")

    def test_rerun_of_the_identical_bundle(self):
        data = self.candidate()
        self.run_publish(data)
        before = dict(self.r2.objects)
        self.r2.puts.clear()
        self.run_publish(data)
        self.assertEqual(self.public_puts(), [])
        self.assertEqual(self.r2.objects, before)

    def test_one_differing_file_leaves_the_index_alone(self):
        data = self.candidate()
        self.r2.objects[f"{PUBLIC}{self.prefix}/rev_620.70.06-1/runtime.raw"] = (
            b"different"
        )
        self.assert_rejected(data, "immutable object conflict")
        self.assertEqual(self.index(), (None, None))

    def test_interrupted_first_index_write_is_recovered_by_rerun(self):
        data = self.candidate()
        signature = f"{PUBLIC}{self.prefix}/SHA256SUMS.gpg"
        self.r2.failing.add(signature)
        with self.assertRaisesRegex(ValueError, "upload rejected"):
            self.run_publish(data)
        self.assertIsNotNone(self.public("SHA256SUMS"))
        self.assertIsNone(self.public("SHA256SUMS.gpg"))
        self.r2.failing.clear()
        self.run_publish(data)
        self.assertIsNotNone(self.public("SHA256SUMS.gpg"))

    def test_interrupted_index_update_blocks_others_and_is_recovered(self):
        self.run_publish(self.candidate(1))
        second = self.candidate(2, image_digest=OTHER_IMAGE_DIGEST)
        third = self.candidate(3, image_digest="sha256:" + "c" * 64)
        old_signature = self.public("SHA256SUMS.gpg")
        signature = f"{PUBLIC}{self.prefix}/SHA256SUMS.gpg"
        self.r2.failing.add(signature)
        with self.assertRaisesRegex(ValueError, "upload rejected"):
            self.run_publish(second, revision=2, image_digest=OTHER_IMAGE_DIGEST)
        self.r2.failing.clear()
        self.assertEqual(self.public("SHA256SUMS.gpg"), old_signature)
        self.assert_rejected(
            third,
            "does not verify",
            revision=3,
            image_digest="sha256:" + "c" * 64,
        )
        self.run_publish(second, revision=2, image_digest=OTHER_IMAGE_DIGEST)
        self.assertNotEqual(self.public("SHA256SUMS.gpg"), old_signature)

    def test_live_index_from_an_unknown_signer_is_not_replaced(self):
        data = self.candidate()
        self.r2.objects[f"{PUBLIC}{self.prefix}/SHA256SUMS"] = b"foreign"
        self.r2.objects[f"{PUBLIC}{self.prefix}/SHA256SUMS.gpg"] = b"foreign"
        self.assert_rejected(data, "does not verify")

    def test_index_created_concurrently_is_not_overwritten(self):
        data = self.candidate()
        path = f"{PUBLIC}{self.prefix}/SHA256SUMS"
        self.r2.before_put[path] = lambda: self.r2.objects.__setitem__(path, b"other")
        with self.assertRaisesRegex(ValueError, "changed during publication"):
            self.run_publish(data)
        self.assertEqual(self.index(), (b"other", None))

    def test_index_updated_concurrently_is_not_overwritten(self):
        self.run_publish(self.candidate(1))
        second = self.candidate(2, image_digest=OTHER_IMAGE_DIGEST)
        path = f"{PUBLIC}{self.prefix}/SHA256SUMS"
        self.r2.before_put[path] = lambda: self.r2.objects.__setitem__(path, b"other")
        with self.assertRaisesRegex(ValueError, "changed during publication"):
            self.run_publish(second, revision=2, image_digest=OTHER_IMAGE_DIGEST)
        self.assertEqual(self.public("SHA256SUMS"), b"other")

    def test_only_the_testing_channel(self):
        with self.assertRaisesRegex(ValueError, "invalid bundle identity"):
            self.run_publish(self.candidate(), extra=("--expected-channel", "stable"))
        self.assertEqual(self.public_puts(), [])

    def replace_index(self, data, change):
        files = unpack(data)
        sums = change(files["sysupdate-SHA256SUMS"])
        files["sysupdate-SHA256SUMS"] = sums
        files["sysupdate-SHA256SUMS.gpg"] = self.sign(sums)
        return pack(files)

    def test_best_before_is_required_and_unexpired(self):
        data = self.candidate()
        today = datetime.datetime.now(datetime.UTC).date().isoformat().encode()
        for change, pattern in (
            (lambda sums: sums.split(b"\n", 1)[1], "lacks BEST-BEFORE"),
            (
                lambda sums: re.sub(
                    rb"BEST-BEFORE-[0-9-]+", b"BEST-BEFORE-" + today, sums
                ),
                "is expired",
            ),
            (
                lambda sums: re.sub(
                    rb"BEST-BEFORE-[0-9-]+", b"BEST-BEFORE-2020-01-01", sums
                ),
                "is expired",
            ),
        ):
            with self.subTest(pattern=pattern):
                with self.assertRaisesRegex(ValueError, pattern):
                    self.run_publish(self.replace_index(data, change))
                self.assertEqual(self.public_puts(), [])

    def test_earlier_expiry_does_not_replace_a_later_one(self):
        data = self.candidate()
        self.run_publish(data)
        earlier = datetime.datetime.now(datetime.UTC).date() + datetime.timedelta(1)
        stale = self.replace_index(
            data,
            lambda sums: re.sub(
                rb"BEST-BEFORE-[0-9-]+",
                f"BEST-BEFORE-{earlier.isoformat()}".encode(),
                sums,
            ),
        )
        self.assert_rejected(stale, "expires before")


class RevisionSelectionTests(PipelineCase):
    def test_a_new_image_on_the_same_kernel_takes_the_next_revision(self):
        self.run_publish(self.candidate())
        receipt = self.run_publish(
            self.candidate(image_digest=OTHER_IMAGE_DIGEST),
            image_digest=OTHER_IMAGE_DIGEST,
        )
        self.assertEqual(receipt["sysupdate"]["revision"], 2)
        self.assertEqual(
            self.published_revisions(), {"rev_620.70.06-1", "rev_620.70.06-2"}
        )

    def test_next_revision_is_counted_per_driver_version(self):
        sums = handoff.merge_sysupdate_sums(
            "rev_620.70.06-7", dict.fromkeys(handoff.REVISION_NAMES, "1" * 64)
        )
        self.assertEqual(handoff.next_revision("620.70.06", sums), 8)
        self.assertEqual(handoff.next_revision("620.80", sums), 1)
        self.assertEqual(handoff.next_revision("620.70.06", None), 1)

    def test_the_publisher_still_checks_an_explicit_revision(self):
        data = self.candidate()
        with self.assertRaises(ValueError):
            self.run_publish(data, revision=2)
        self.assertEqual(self.public_puts(), [])


class LegacyPublicationOrderTests(PipelineCase):
    def legacy_objects(self, image_digest):
        prefix = f"{PUBLIC}sysext/testing/nvidia/{VERSION}/{KERNEL}/{image_digest[7:]}/"
        return {
            path.removeprefix(prefix): data
            for path, data in self.r2.objects.items()
            if path.startswith(prefix)
        }

    def test_a_rejected_index_leaves_no_legacy_publication(self):
        first = self.candidate()
        second = self.candidate(image_digest=OTHER_IMAGE_DIGEST)
        self.run_publish(first)
        with self.assertRaises(ValueError):
            self.run_publish(second, image_digest=OTHER_IMAGE_DIGEST)
        self.assertEqual(self.legacy_objects(OTHER_IMAGE_DIGEST), {})

    def test_second_revision_for_the_same_image_digest(self):
        self.run_publish(self.candidate())
        legacy = self.legacy_objects(IMAGE_DIGEST)
        receipt = self.run_publish(self.candidate())
        self.assertEqual(self.legacy_objects(IMAGE_DIGEST), legacy)
        self.assertEqual(
            self.published_revisions(), {"rev_620.70.06-1", "rev_620.70.06-2"}
        )
        self.assertTrue(receipt["legacy_kept"])
        self.assertEqual(
            {
                item["key"].rsplit("/", 1)[1]: item["sha256"]
                for item in receipt["objects"]
            },
            {name: hashlib.sha256(data).hexdigest() for name, data in legacy.items()},
        )

    def test_a_kept_publication_must_verify(self):
        self.run_publish(self.candidate())
        second = self.candidate()
        self.r2.objects[
            f"{PUBLIC}sysext/testing/nvidia/{VERSION}/{KERNEL}/{'a' * 64}/runtime.raw"
        ] = b"tampered"
        index = self.index()
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            self.run_publish(second)
        self.assertEqual(self.index(), index)

    def test_keeping_a_publication_is_reported_in_the_job_summary(self):
        self.run_publish(self.candidate())
        summary = self.root / "summary"
        with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
            self.run_publish(self.candidate())
        self.assertIn("legacy publication was kept", summary.read_text())

    def test_an_incomplete_legacy_publication_is_still_a_conflict(self):
        self.run_publish(self.candidate())
        second = self.candidate()
        del self.r2.objects[
            f"{PUBLIC}sysext/testing/nvidia/{VERSION}/{KERNEL}/{'a' * 64}/SHA256SUMS.gpg"
        ]
        index = self.index()
        with self.assertRaisesRegex(ValueError, "immutable object conflict"):
            self.run_publish(second)
        self.assertEqual(self.index(), index)


class RecoveryTests(PipelineCase):
    """The procedures in docs/nvidia-testing-publication.md."""

    def test_a_removed_index_is_rebuilt_from_a_higher_revision(self):
        self.run_publish(self.candidate())
        self.run_publish(self.candidate())
        for name in publish.INDEX_ORDER:
            del self.r2.objects[f"{PUBLIC}{self.prefix}/{name}"]
        self.run_publish(self.candidate(3))
        self.assertEqual(self.published_revisions(), {"rev_620.70.06-3"})

    def test_a_removed_index_cannot_reuse_an_orphaned_revision(self):
        self.run_publish(self.candidate())
        for name in publish.INDEX_ORDER:
            del self.r2.objects[f"{PUBLIC}{self.prefix}/{name}"]
        with self.assertRaisesRegex(ValueError, "immutable object conflict"):
            self.run_publish(self.candidate())


class PublishValidationTests(PipelineCase):
    def setUp(self):
        super().setUp()
        self.files = unpack(self.candidate())

    def assert_nothing_published(self, files, **kwargs):
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            self.run_publish(pack(files), **kwargs)
        self.assertEqual(self.public_puts(), [])

    def test_bad_signatures(self):
        for name in (
            "binding.json.gpg",
            "sysupdate-binding.json.gpg",
            "sysupdate-SHA256SUMS.gpg",
        ):
            with self.subTest(name=name):
                self.assert_nothing_published({**self.files, name: b"invalid"})

    def test_wrong_revision(self):
        self.assert_nothing_published(self.files, revision=2)

    def test_wrong_certificate(self):
        other = self.root / "other.der"
        other.write_bytes(b"different-certificate")
        self.assert_nothing_published(self.files, extra=("--cert", str(other)))

    def test_extra_missing_and_traversal(self):
        for name in ("extra", "../escape", "missing"):
            with self.subTest(name=name):
                files = dict(self.files)
                if name == "missing":
                    del files["sysupdate-binding.json"]
                else:
                    files[name] = b"x"
                self.assert_nothing_published(files)

    def test_symlink_member(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            info = tarfile.TarInfo("binding.json")
            info.type = tarfile.SYMTYPE
            info.linkname = "../outside"
            tar.addfile(info)
        with self.assertRaisesRegex(ValueError, "invalid bundle member"):
            self.run_publish(buffer.getvalue())

    def test_dry_run(self):
        self.run_publish(pack(self.files), extra=("--dry-run",))
        self.assertEqual(self.public_puts(), [])


class PublishUnitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_invalid_bundle_key_rejected(self):
        argv = []
        for name, value in (
            (
                "bundle-key",
                f"nvidia-testing-bundles/{VERSION}/{KERNEL}/../1/nvidia-testing-bundle.tar",
            ),
            ("expected-bundle-sha256", "0" * 64),
            ("expected-version", VERSION),
            ("expected-kernel", KERNEL),
            ("expected-image-digest", IMAGE_DIGEST),
            ("expected-arch", "x86_64"),
            ("keyring", "keyring"),
            ("nvidia-pair", "pair"),
            ("verify-pair", "verify"),
            ("receipt-out", "receipt"),
        ):
            argv += [f"--{name}", value]
        with self.assertRaisesRegex(ValueError, "invalid bundle identity"):
            publish.validate_args(publish.parse_args(argv))

    def test_image_digest_is_required(self):
        with (
            contextlib.redirect_stderr(io.StringIO()) as stderr,
            self.assertRaises(SystemExit),
        ):
            publish.parse_args([])
        self.assertIn("--expected-image-digest", stderr.getvalue())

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
        source = self.root / "large-object"
        source.write_bytes(bytes(range(256)) * 32768)
        store = FakeR2()
        with store.serve() as endpoint:
            publish.put_object(
                (endpoint, "luminus-downloads", "key", "secret"),
                "testing/runtime.raw",
                source,
                "application/octet-stream",
            )
        ((_path, headers),) = store.puts
        self.assertEqual(int(headers["content-length"]), source.stat().st_size)
        self.assertEqual(headers["x-amz-content-sha256"], publish.file_hash(source))
        self.assertEqual(headers["if-none-match"], "*")
        self.assertEqual(headers["cache-control"], publish.IMMUTABLE_CACHE_CONTROL)

    def test_workflow_hardening(self):
        workflow = (ROOT / ".github/workflows/nvidia-testing-publish.yml").read_text()
        self.assertIn("environment: testing-publish", workflow)
        self.assertIn("R2_BUCKET: luminus-downloads", workflow)
        self.assertIn("refs/heads/main", workflow)
        self.assertIn("github.repository_id == '1118572971'", workflow)
        self.assertNotIn("environment: stable", workflow)
        self.assertIn("revision:", workflow)
        self.assertRegex(
            workflow,
            r"(?m)^      image_digest:\n(?:        .*\n)*?        required: true$",
        )
        self.assertIn('--expected-image-digest "$IMAGE_DIGEST"', workflow)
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


if __name__ == "__main__":
    unittest.main()
