import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github/scripts/workflow"))

import testing_feature_delivery as delivery
import testing_feature_policy as policy
from test_nvidia_testing_publish import PUBLIC, STAGING, FakeR2
from test_testing_feature_publication import (
    APPROVED,
    DISPATCH,
    PRODUCER,
    canonical,
    sha,
)


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work = self.temp / "feature-evidence"
        self.outgoing = self.work / "outgoing"
        self.outgoing.mkdir(parents=True)
        self.store = FakeR2()
        endpoint = self.enterContext(self.store.serve())
        self.release = DISPATCH | {"DRY_RUN": "false"}
        self.enterContext(
            patch.dict(
                os.environ,
                self.release
                | {
                    "RUNNER_TEMP": str(self.temp),
                    "FEATURE_STAGING_R2_ENDPOINT": endpoint,
                    "FEATURE_STAGING_R2_BUCKET": "luminusos-testing-features",
                    "FEATURE_STAGING_R2_ACCESS_KEY_ID": "stage-id",
                    "FEATURE_STAGING_R2_SECRET_ACCESS_KEY": "stage-secret",
                },
                clear=True,
            )
        )
        self.public = {
            "R2_ENDPOINT": endpoint,
            "R2_BUCKET": "luminus-downloads",
            "R2_ACCESS_KEY_ID": "public-id",
            "R2_SECRET_ACCESS_KEY": "public-secret",
        }
        self.enterContext(patch.dict(policy.PRODUCERS, {"snapd": PRODUCER}))
        self.enterContext(patch.dict(policy.ADMISSIONS, {"approved": APPROVED}))
        self.enterContext(patch.dict(policy.PUBLICATIONS, {}, clear=True))
        _, _, expected = policy.admission_for("approved")
        self.files = {name: name.encode() for name in PRODUCER.archive_files}
        self.manifest = {
            "schema": 2,
            "feature_id": "snapd",
            "producer": expected["producer"],
            "target": {
                "version": DISPATCH["VERSION"],
                "architecture": "x86_64",
                "manifest": DISPATCH["IMAGE_DIGEST"],
                "kernel": DISPATCH["KERNEL"],
                "kernel_devel_sha256": "b" * 64,
            },
            "files": {
                k: {"size": len(v), "sha256": sha(v)} for k, v in self.files.items()
            },
        }
        self.approve()

    def approve(self):
        raw = canonical(self.manifest) + b"\n"
        policy.PUBLICATIONS["approved"] = sha(raw)
        self.prefix = f"features/testing/{self.manifest['feature_id']}/{sha(raw)}/"
        self.files["candidate.json"] = raw
        for name, data in self.files.items():
            (self.outgoing / name).write_bytes(data)

    def stage(self):
        with patch.object(sys, "argv", ["delivery", "stage"]):
            delivery.main()

    def publish(self):
        with (
            tempfile.TemporaryDirectory(dir=self.temp) as temp,
            patch.dict(os.environ, self.public | {"RUNNER_TEMP": temp}),
            patch.object(sys, "argv", ["delivery", "publish"]),
        ):
            delivery.main()
            return json.loads(
                (Path(temp) / "feature-evidence/receipt.json").read_bytes()
            )

    def test_separate_runners_publish_only_the_approved_files_and_retry_without_writes(
        self,
    ):
        (self.outgoing / "declaration.json").write_bytes(b"private")
        self.stage()
        self.assertEqual(
            self.store.objects,
            {STAGING + self.prefix + name: data for name, data in self.files.items()},
        )
        receipt = self.publish()
        self.assertEqual(receipt["feature_id"], "snapd")
        self.assertEqual(receipt["admission_id"], "approved")
        self.assertEqual(receipt["manifest_sha256"], sha(self.files["candidate.json"]))
        self.assertEqual(receipt["target"], self.manifest["target"])
        self.assertEqual(receipt["producer"], self.manifest["producer"])
        self.assertNotIn("secret", str(receipt))
        self.assertNotIn("declaration.json", str(receipt))
        self.assertEqual(
            receipt["objects"],
            [
                {
                    "key": self.prefix + name,
                    "url": "https://download.luminusos.org/" + self.prefix + name,
                    "sha256": sha(data),
                }
                for name, data in self.files.items()
            ],
        )
        self.assertEqual(
            [path for path, _ in self.store.puts],
            [
                bucket + self.prefix + name
                for bucket in (STAGING, PUBLIC)
                for name in self.files
            ],
        )
        for path, headers in self.store.puts:
            self.assertEqual(headers["if-none-match"], "*")
            self.assertEqual(
                headers["x-amz-content-sha256"], sha(self.store.objects[path])
            )
            self.assertIn(
                "stage-id" if path.startswith(STAGING) else "public-id",
                headers["authorization"],
            )
        self.stage()
        self.assertEqual(self.publish(), receipt)
        self.assertEqual(len(self.store.puts), 2 * len(self.files))

    def test_another_recipe_uses_the_same_jobs_and_a_distinct_namespace(self):
        self.stage()
        self.publish()
        first = self.prefix
        policy.PRODUCERS["demo"] = replace(PRODUCER, archive_files=("demo-1.raw",))
        policy.ADMISSIONS["approved"] = replace(APPROVED, feature_id="demo")
        os.environ["FEATURE_ID"] = "demo"
        self.files = {"demo-1.raw": b"demo"}
        self.manifest["feature_id"] = "demo"
        self.manifest["files"] = {"demo-1.raw": {"size": 4, "sha256": sha(b"demo")}}
        self.approve()
        self.stage()
        receipt = self.publish()
        self.assertEqual(receipt["feature_id"], "demo")
        self.assertIn("/demo-1.raw", receipt["objects"][0]["url"])
        self.assertIn(PUBLIC + first + "candidate.json", self.store.objects)
        self.assertIn(PUBLIC + self.prefix + "candidate.json", self.store.objects)

    def test_unapproved_dispatch_cannot_open_storage(self):
        for change in (
            {"DRY_RUN": "true"},
            {"ADMISSION_ID": "unknown"},
            {"FEATURE_ID": "nvidia-driver"},
        ):
            with (
                self.subTest(change=change),
                patch.dict(os.environ, change),
                patch.object(delivery.storage, "client") as client,
            ):
                for operation in (self.stage, self.publish):
                    with self.assertRaises(ValueError):
                        operation()
                client.assert_not_called()
        policy.PUBLICATIONS.clear()
        with patch.object(delivery.storage, "client") as client:
            with self.assertRaises(ValueError):
                self.publish()
            client.assert_not_called()

    def test_stage_rejects_mismatched_identity_and_local_payload_before_any_put(self):
        for field, value in (
            ("kernel", "another"),
            ("version", "45.20261212.2"),
            ("manifest", "sha256:" + "1" * 64),
        ):
            with (
                self.subTest(field=field),
                patch.dict(self.manifest["target"], {field: value}),
            ):
                self.approve()
                with self.assertRaisesRegex(ValueError, "dispatch differs"):
                    self.stage()
        with patch.dict(self.manifest["producer"], {"attempt": 7}):
            self.approve()
            with self.assertRaisesRegex(ValueError, "approved producer"):
                self.stage()
        self.approve()
        payload = self.outgoing / "snappy.pp.bz2"
        payload.write_bytes(b"x" * payload.stat().st_size)
        with self.assertRaisesRegex(ValueError, "payload"):
            self.stage()
        payload.unlink()
        payload.symlink_to(self.outgoing / "inventory.json")
        with self.assertRaisesRegex(ValueError, "payload"):
            self.stage()
        self.assertEqual(self.store.puts, [])

    def test_public_job_rechecks_every_staged_file_before_opening_public_bucket(self):
        self.stage()
        for name in self.files:
            key = STAGING + self.prefix + name
            data = self.store.objects[key]
            with (
                self.subTest(name=name),
                patch.dict(self.public, {"R2_BUCKET": "wrong-bucket"}),
            ):
                self.store.objects[key] = b"x" * len(data)
                with self.assertRaisesRegex(ValueError, "mismatched staged"):
                    self.publish()
                del self.store.objects[key]
                with self.assertRaisesRegex(ValueError, "missing"):
                    self.publish()
                self.store.objects[key] = data
        with (
            patch.dict(os.environ, {"KERNEL": "different"}),
            self.assertRaisesRegex(ValueError, "dispatch differs"),
        ):
            self.publish()
        self.assertFalse(any(path.startswith(PUBLIC) for path in self.store.objects))

    def test_immutable_conflict_prevents_even_earlier_uploads(self):
        self.stage()
        key = PUBLIC + self.prefix + "snappy.pp.bz2"
        self.store.objects[key] = b"x"
        with self.assertRaisesRegex(ValueError, "immutable object conflict"):
            self.publish()
        self.assertEqual(self.store.objects[key], b"x")
        self.assertFalse(any(path.startswith(PUBLIC) for path, _ in self.store.puts))

    def test_truncated_staging_object_fails_even_when_its_hash_matches(self):
        self.manifest["files"]["inventory.json"]["size"] += 1
        self.approve()
        self.store.objects.update(
            {STAGING + self.prefix + name: data for name, data in self.files.items()}
        )
        with self.assertRaisesRegex(ValueError, "mismatched staged payload"):
            self.publish()
        self.assertEqual(self.store.puts, [])

    def test_partial_write_has_no_public_manifest_and_can_resume(self):
        self.stage()
        key = PUBLIC + self.prefix + "snappy.pp.bz2"
        self.store.failing.add(key)
        with self.assertRaisesRegex(ValueError, "upload rejected"):
            self.publish()
        self.assertNotIn(PUBLIC + self.prefix + "candidate.json", self.store.objects)
        self.store.failing.clear()
        self.publish()
        self.assertEqual(
            [path for path, _ in self.store.puts if path.startswith(PUBLIC)],
            [PUBLIC + self.prefix + name for name in self.files],
        )
