import datetime
import os
import re
import shutil
import subprocess
import unittest
from unittest import mock

from test_nvidia_testing_publish import (
    OTHER_IMAGE_DIGEST,
    PUBLIC,
    ROOT,
    FakeR2,
    PipelineCase,
    handoff,
    publish,
)

# isort: split
# The module above puts the workflow scripts on sys.path.
import nvidia_testing_refresh as refresh

WORKFLOW = ROOT / ".github/workflows/nvidia-testing-index-refresh.yml"


def today(days=0):
    return datetime.datetime.now(datetime.UTC).date() + datetime.timedelta(days)


class RefreshCase(PipelineCase):
    def setUp(self):
        super().setUp()
        self.run_publish(self.candidate())
        self.run_publish(
            self.candidate(image_digest=OTHER_IMAGE_DIGEST),
            image_digest=OTHER_IMAGE_DIGEST,
        )
        self.set_best_before(today(3))
        self.staged = self.root / "refresh"
        self.r2.puts.clear()

    def index_path(self, name):
        return f"{PUBLIC}{self.prefix}/{name}"

    def set_best_before(self, date):
        sums = re.sub(
            rb"BEST-BEFORE-[0-9-]+",
            f"BEST-BEFORE-{date.isoformat()}".encode(),
            self.public("SHA256SUMS"),
        )
        self.r2.objects[self.index_path("SHA256SUMS")] = sums
        self.r2.objects[self.index_path("SHA256SUMS.gpg")] = self.sign(sums)

    def best_before(self):
        return handoff.parse_sysupdate_sums(self.public("SHA256SUMS"))[0]

    def environment(self, endpoint):
        return {
            "R2_ENDPOINT": endpoint,
            "R2_BUCKET": "luminus-downloads",
            "R2_ACCESS_KEY_ID": "pub-key",
            "R2_SECRET_ACCESS_KEY": "pub-secret",
        }

    def run_refresh(self, command, *args, signer=False):
        cdn = FakeR2()
        cdn.objects = {
            "/" + path.removeprefix(PUBLIC): data
            for path, data in self.r2.objects.items()
            if path.startswith(PUBLIC)
        }
        with self.r2.serve() as endpoint, cdn.serve() as base_url:
            env = self.environment(endpoint)
            if signer:
                env = {
                    "TESTING_FEATURE_OPENPGP_KEY": self.secret,
                    "TESTING_FEATURE_OPENPGP_PASSPHRASE": "",
                    "TESTING_FEATURE_OPENPGP_FINGERPRINT": self.fingerprint,
                }
                args = (*args, "--base-url", base_url)
            with mock.patch.dict(os.environ, env):
                return refresh.run([command, *args])

    def list(self):
        return self.run_refresh("list")

    def sign_indexes(self, *args, prefixes=None):
        return self.run_refresh(
            "sign",
            "--prefixes",
            " ".join(prefixes or [self.prefix]),
            "--keyring",
            str(self.keyring),
            "--output",
            str(self.staged),
            *args,
            signer=True,
        )

    def apply(self):
        return self.run_refresh(
            "apply",
            "--input",
            str(self.staged),
            "--keyring",
            str(self.keyring),
        )


class RefreshTests(RefreshCase):
    def test_list_follows_pagination_and_returns_index_prefixes(self):
        self.r2.page_size = 2
        other = "sysupdate/testing/nvidia/7.0.0-1.fc45.x86_64/x86-64/" + "0" * 16
        self.r2.objects[f"{PUBLIC}{other}/SHA256SUMS"] = b"x"
        self.r2.objects[f"{PUBLIC}sysupdate/stable/nvidia/k/x86-64/c/SHA256SUMS"] = b"x"
        self.assertEqual(self.list(), sorted([self.prefix, other]))

    def test_refresh_normalizes_the_legacy_expiry_marker(self):
        sums = self.public("SHA256SUMS").replace(
            handoff.EMPTY_SHA256.encode(), handoff.ZERO_HASH.encode(), 1
        )
        self.r2.objects[self.index_path("SHA256SUMS")] = sums
        self.r2.objects[self.index_path("SHA256SUMS.gpg")] = self.sign(sums)
        self.sign_indexes()
        self.apply()
        self.assertIn(
            handoff.best_before_line(today(30)).encode(), self.public("SHA256SUMS")
        )

    def test_only_the_expiry_changes_and_writes_are_conditional(self):
        before = self.public("SHA256SUMS")
        etags = [FakeR2.etag(data) for data in self.index()]
        revisions = handoff.parse_sysupdate_sums(before)[1]
        self.sign_indexes()
        self.apply()
        self.assertEqual(self.best_before(), today(30).isoformat())
        self.assertEqual(
            handoff.parse_sysupdate_sums(self.public("SHA256SUMS"))[1], revisions
        )
        puts = self.public_puts()
        self.assertEqual([h["if-match"] for _path, h in puts], etags)
        for _path, headers in puts:
            self.assertEqual(headers["cache-control"], publish.INDEX_CACHE_CONTROL)
        handoff._verify_detached_gpg(
            self.write("sums", self.public("SHA256SUMS")),
            self.write("sums.gpg", self.public("SHA256SUMS.gpg")),
            self.keyring,
            self.root,
            expected_fingerprint=self.fingerprint,
        )

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_an_index_that_does_not_verify_is_not_signed(self):
        self.r2.objects[self.index_path("SHA256SUMS.gpg")] = b"foreign"
        with self.assertRaisesRegex(ValueError, "signature invalid"):
            self.sign_indexes()

    def test_a_broken_index_does_not_keep_the_others_from_refreshing(self):
        broken = "sysupdate/testing/nvidia/7.0.0-1.fc45.x86_64/x86-64/" + "0" * 16
        with self.assertRaisesRegex(ValueError, "published index is missing"):
            self.sign_indexes(prefixes=[broken, self.prefix])
        self.apply()
        self.assertEqual(self.best_before(), today(30).isoformat())

    def test_an_expired_index_needs_an_explicit_override(self):
        self.set_best_before(today(0))
        with self.assertRaisesRegex(ValueError, "expired"):
            self.sign_indexes()
        shutil.rmtree(self.staged)
        with self.assertRaisesRegex(ValueError, "expired"):
            self.sign_indexes("--allow-expired", "sysupdate/testing/nvidia/other")
        shutil.rmtree(self.staged)
        self.sign_indexes("--allow-expired", self.prefix)
        self.apply()
        self.assertEqual(self.best_before(), today(30).isoformat())

    def test_a_staged_renewal_cannot_be_applied_after_expiry(self):
        self.sign_indexes()
        with (
            mock.patch.object(refresh, "today", return_value=today(30)),
            self.assertRaisesRegex(ValueError, "expired"),
        ):
            self.apply()
        self.assertEqual(self.public_puts(), [])

    def test_an_index_moved_under_another_prefix_is_not_signed(self):
        for kernel, cert in (
            ("9.9.9-1.fc45.x86_64", self.prefix.rsplit("/", 1)[1]),
            (self.prefix.split("/")[3], "f" * 16),
        ):
            moved = f"sysupdate/testing/nvidia/{kernel}/x86-64/{cert}"
            for path, data in list(self.r2.objects.items()):
                if path.startswith(f"{PUBLIC}{self.prefix}/"):
                    self.r2.objects[path.replace(self.prefix, moved, 1)] = data
            with (
                self.subTest(prefix=moved),
                self.assertRaisesRegex(ValueError, "is not under this prefix"),
            ):
                self.sign_indexes(prefixes=[moved])
            shutil.rmtree(self.staged)

    def test_an_index_older_than_the_stored_revisions_is_not_renewed(self):
        self.sign_indexes()
        self.r2.objects[self.index_path("rev_620.70.06-9/runtime.raw")] = b"unlisted"
        index = self.index()
        with self.assertRaisesRegex(ValueError, "unlisted newer revision"):
            self.apply()
        self.assertEqual(self.index(), index)

    def test_one_stalled_index_does_not_stop_the_others(self):
        broken = "sysupdate/testing/nvidia/7.0.0-1.fc45.x86_64/x86-64/" + "0" * 16
        real = refresh.sign_index

        def stall(args, prefix, destination, work):
            if prefix == broken:
                raise subprocess.TimeoutExpired("gpg", 30)
            return real(args, prefix, destination, work)

        with (
            mock.patch.object(refresh, "sign_index", stall),
            self.assertRaisesRegex(ValueError, "timed out"),
        ):
            self.sign_indexes(prefixes=[broken, self.prefix])
        self.apply()
        self.assertEqual(self.best_before(), today(30).isoformat())

    def test_a_later_expiry_is_never_shortened(self):
        self.set_best_before(today(90))
        self.assertEqual(self.sign_indexes(), [])

    def test_a_store_that_ignores_if_match_is_detected_before_writing(self):
        self.sign_indexes()
        before = self.index()
        self.r2.ignore_if_match = True
        with self.assertRaisesRegex(ValueError, "does not enforce If-Match"):
            self.apply()
        self.assertEqual(self.index(), before)

    def test_a_publication_between_signing_and_applying_wins(self):
        self.sign_indexes()
        self.run_publish(self.candidate())
        published = self.index()
        with self.assertRaisesRegex(ValueError, "revisions changed"):
            self.apply()
        self.assertEqual(self.index(), published)

    def test_a_concurrent_write_is_not_overwritten(self):
        self.sign_indexes()
        path = self.index_path("SHA256SUMS")
        calls = []

        def replace():
            calls.append(None)
            if len(calls) == 1:
                self.r2.before_put[path] = replace
            else:
                self.r2.objects[path] = b"other"

        self.r2.before_put[path] = replace
        with self.assertRaisesRegex(ValueError, "changed during publication"):
            self.apply()
        self.assertEqual(self.public("SHA256SUMS"), b"other")

    def test_an_interrupted_refresh_completes_on_rerun(self):
        self.sign_indexes()
        signature = self.index_path("SHA256SUMS.gpg")
        old = self.public("SHA256SUMS.gpg")
        self.r2.failing.add(signature)
        with self.assertRaisesRegex(ValueError, "upload rejected"):
            self.apply()
        self.assertEqual(self.public("SHA256SUMS.gpg"), old)
        self.r2.failing.clear()
        self.apply()
        self.assertNotEqual(self.public("SHA256SUMS.gpg"), old)

    def test_a_staged_index_with_other_revisions_is_rejected(self):
        self.sign_indexes()
        (staged,) = self.staged.glob("*/SHA256SUMS")
        sums = b"".join(
            line
            for line in staged.read_bytes().splitlines(True)
            if b"rev_620.70.06-1/" not in line
        )
        staged.write_bytes(sums)
        staged.with_name("SHA256SUMS.gpg").write_bytes(self.sign(sums))
        with self.assertRaisesRegex(ValueError, "revisions changed"):
            self.apply()
        self.assertEqual(self.public_puts(), [])

    def test_a_staged_index_with_a_bad_signature_is_rejected(self):
        self.sign_indexes()
        (staged,) = self.staged.glob("*/SHA256SUMS.gpg")
        staged.write_bytes(b"foreign")
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.public_puts(), [])

    def test_only_testing_index_prefixes_are_accepted(self):
        for prefix in (
            "sysupdate/stable/nvidia/k/x86-64/" + "0" * 16,
            "sysupdate/testing/nvidia/../x86-64/" + "0" * 16,
            "sysext/testing/nvidia/k/x86-64/" + "0" * 16,
        ):
            with (
                self.subTest(prefix=prefix),
                self.assertRaisesRegex(ValueError, "invalid index prefix"),
            ):
                self.sign_indexes(prefixes=[prefix])


class RefreshWorkflowTests(unittest.TestCase):
    def jobs(self):
        text = WORKFLOW.read_text()
        body = text.split("\njobs:\n", 1)[1]
        parts = re.split(r"(?m)^  ([a-z-]+):\n", body)
        return dict(zip(parts[1::2], parts[2::2]))

    def test_the_signing_key_and_the_bucket_writer_never_share_a_job(self):
        jobs = self.jobs()
        self.assertEqual(set(jobs), {"list", "sign", "apply"})
        for name, job in jobs.items():
            with self.subTest(job=name):
                self.assertIn("github.repository_id == '1118572971'", job)
                self.assertIn("github.ref == 'refs/heads/main'", job)
                signer = name == "sign"
                self.assertEqual("TESTING_FEATURE_OPENPGP_KEY" in job, signer)
                self.assertEqual("R2_SECRET_ACCESS_KEY" in job, not signer)
                self.assertIn(
                    "environment: testing-feature-staging"
                    if signer
                    else "environment: testing-publish",
                    job,
                )
        # A job waiting for approval holds its group, so it must not share the
        # one that publishes images and drivers.
        self.assertNotIn("group: image-publication", jobs["apply"])
        self.assertIn("group: nvidia-index-refresh", jobs["apply"])
        self.assertNotIn("vars.", jobs["apply"])
        self.assertIn("needs.sign.outputs.signed == 'true'", jobs["apply"])

    def test_scheduled_and_shell_scripts_are_valid(self):
        text = WORKFLOW.read_text()
        self.assertIn("schedule:", text)
        self.assertNotIn("environment: stable", text)
        lines = text.splitlines()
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
