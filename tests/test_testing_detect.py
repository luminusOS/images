import importlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT / ".github/scripts/workflow"), *sys.path]):
    detect = importlib.import_module("testing_detect")

BASE = "sha256:" + "1" * 64
INDEX = "sha256:" + "2" * 64
VERSION = "45.20261229.1"
TAG = "testing-" + VERSION


class TestingDetectTests(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.temp)
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "GITHUB_REPOSITORY": "luminusOS/images",
                    "GITHUB_EVENT_NAME": "schedule",
                    "FORCE": "",
                },
                clear=True,
            )
        )
        self.git("init", "-q", "-b", "main")
        source = self.commit("editions/workstation/Containerfile")
        self.evidence = {
            "source": {"commit": source},
            "images": {
                "workstation": "ghcr.io/luminusos/luminusos-candidates@" + INDEX
            },
        }
        self.released = self.enterContext(
            patch.object(detect, "released", return_value=True)
        )
        self.proof = self.enterContext(
            patch.object(
                detect.published_base,
                "release_evidence",
                return_value=(TAG, self.evidence, "a" * 64),
            )
        )

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", self.root, *args], text=True
        ).strip()

    def commit(self, path):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("build input")
        self.git("add", path)
        self.git(
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "Fixture",
        )
        return self.git("rev-parse", "HEAD")

    def decision(self, *, live=BASE, built=VERSION, index=INDEX):
        return detect.should_build("45", live, BASE, built, index, root=self.root)

    def test_unchanged_base_still_builds_snap_client_changes(self):
        self.assertFalse(self.decision())
        self.commit("docs/notes.md")
        self.commit("tests/test_build.py")
        self.commit("editions/workstation/Containerfile.installer")
        self.commit("editions/workstation/files/installer/etc/sirius/distro.toml")
        self.commit("editions/workstation/Containerfile.private-kernel")
        self.commit("editions/workstation/private-kernel-guard.py")
        self.assertFalse(self.decision())
        self.commit("editions/workstation/snapd/var-home.patch")
        self.assertTrue(self.decision())
        self.proof.assert_called_with("luminusOS/images", "testing", "45")

    def test_relevant_inputs_including_deletions(self):
        for name in (
            "editions/core/Containerfile",
            "shared/trust/key",
            "config/versions.env",
            ".dockerignore",
            "shared/scripts/build.py",
            "shared/rpm-keys/fedora",
            "shared/flatpaks/apps",
            "editions/workstation/files/system/etc/example",
        ):
            with self.subTest(name=name):
                self.commit(name)
                self.assertTrue(self.decision())
                self.evidence["source"]["commit"] = self.git("rev-parse", "HEAD")
        self.git("rm", "-q", "editions/core/Containerfile")
        self.commit("docs/change.md")
        self.assertTrue(self.decision())

    def test_manual_force_base_change_and_unreleased_retry_keep_their_paths(self):
        self.assertTrue(self.decision(live="sha256:" + "3" * 64))
        with patch.dict(
            os.environ, {"GITHUB_EVENT_NAME": "workflow_dispatch", "FORCE": "true"}
        ):
            self.assertTrue(self.decision())
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "workflow_dispatch"}):
            self.assertFalse(self.decision())
        self.released.return_value = False
        self.assertTrue(self.decision())
        self.proof.assert_not_called()

    def test_bad_identity_or_unavailable_history_never_looks_unchanged(self):
        for commit in ("HEAD", "0" * 40, None):
            with (
                self.subTest(commit=commit),
                self.assertRaises((ValueError, subprocess.CalledProcessError)),
            ):
                self.evidence["source"]["commit"] = commit
                self.decision()
        self.evidence["source"]["commit"] = self.git("rev-parse", "HEAD")
        for change in (
            {"built": "45.20261228.1"},
            {"built": "../../fake"},
            {"index": BASE},
            {"index": ""},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.decision(**change)
        self.proof.side_effect = ValueError("invalid signature")
        with self.assertRaisesRegex(ValueError, "invalid signature"):
            self.decision()

    def test_only_scheduled_detection_uses_full_history_and_cosign(self):
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/auto-testing.yml").read_text()
        )
        steps = workflow["jobs"]["check"]["steps"]
        checkout = next(
            step
            for step in steps
            if step.get("uses", "").startswith("actions/checkout@")
        )
        self.assertFalse(checkout["with"]["persist-credentials"])
        self.assertEqual(
            checkout["with"]["fetch-depth"],
            "${{ github.event_name == 'schedule' && '0' || '1' }}",
        )
        cosign = next(
            step
            for step in steps
            if step.get("uses", "").startswith("sigstore/cosign-installer@")
        )
        self.assertEqual(cosign["if"], "github.event_name == 'schedule'")
        check = next(step for step in steps if step.get("id") == "check")
        self.assertIn("testing_detect.py", check["run"])
        self.assertLess(steps.index(cosign), steps.index(check))
        self.assertEqual(
            set(workflow.get("on", workflow.get(True))),
            {"schedule", "workflow_dispatch"},
        )
