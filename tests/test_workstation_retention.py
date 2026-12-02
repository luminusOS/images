import hashlib
import importlib.util
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import yaml
from test_release_pipeline import core_oci_sample

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github/scripts/workflow/workstation_retention.py"


def load_script():
    spec = importlib.util.spec_from_file_location("workstation_retention", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MemoryR2:
    def __init__(self):
        self.objects = {}

    def upload(self, key, source, facts):
        if key in self.objects:
            raise ValueError("object exists")
        self.objects[key] = source.read()

    def stream(self, key, size, deadline):
        yield self.objects[key]


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.env = {
            "GITHUB_REPOSITORY": "luminusOS/images",
            "GITHUB_REPOSITORY_ID": "1118572971",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW_REF": "luminusOS/images/.github/workflows/historical-core-acquisition.yml@refs/heads/main",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_WORKFLOW_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "2",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_TEMP": str(self.parent),
        }

    def test_upload_and_isolated_readback_verify_actual_bytes(self):
        module = load_script()
        identity = module.identity(self.env)
        layout = self.parent / "source"
        layout.mkdir(mode=0o700)
        files, digest = core_oci_sample()
        index = json.loads(files["index.json"])
        index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"] = (
            "workstation"
        )
        files["index.json"] = json.dumps(index).encode()
        for name, data in files.items():
            path = layout / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        packed = module.pack_path(self.env)
        facts = module.transport.pack(identity, layout, packed, digest)
        env = {**self.env, "WORKSTATION_FACTS": json.dumps(facts)}
        store = MemoryR2()
        module.upload(env, client=store)
        module.download(env, client=store)
        subject = module.subject_path(env)
        self.assertEqual(
            subject.read_bytes(), (packed / "workstation-oci.zip").read_bytes()
        )
        self.assertEqual(facts["manifest_digest"], digest)
        (packed / "workstation-oci.zip").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            module.upload(env, client=MemoryR2())

    def test_rejects_cross_attempt_and_corruption_before_attestation(self):
        module = load_script()
        identity = module.identity(self.env)
        facts = {
            "object_key": module.transport.object_key(identity),
            "archive_sha256": "a" * 64,
            "archive_size": "3",
            "manifest_digest": "sha256:" + "b" * 64,
        }
        store = MemoryR2()
        store.objects[facts["object_key"]] = b"bad"
        env = {**self.env, "WORKSTATION_FACTS": json.dumps(facts)}
        with self.assertRaises(ValueError):
            module.download({**env, "GITHUB_RUN_ATTEMPT": "3"}, client=store)
        with self.assertRaises(ValueError):
            module.download(env, client=store)

    def test_readback_rejects_matching_hash_with_invalid_zip(self):
        module = load_script()
        identity = module.identity(self.env)
        content = b"not a zip"
        facts = {
            "object_key": module.transport.object_key(identity),
            "archive_sha256": hashlib.sha256(content).hexdigest(),
            "archive_size": str(len(content)),
            "manifest_digest": "sha256:" + "b" * 64,
        }
        store = MemoryR2()
        store.objects[facts["object_key"]] = content
        with self.assertRaises(zipfile.BadZipFile):
            module.download(
                {**self.env, "WORKSTATION_FACTS": json.dumps(facts)}, client=store
            )

    def test_identity_and_facts_fail_closed(self):
        module = load_script()
        for key, value in (
            ("GITHUB_REPOSITORY", "attacker/images"),
            ("GITHUB_WORKFLOW_SHA", "b" * 40),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("GITHUB_RUN_ATTEMPT", "0"),
        ):
            with self.subTest(key=key), self.assertRaises((ValueError, KeyError)):
                module.identity({**self.env, key: value})
        with mock.patch.object(module.transport, "upload") as upload:
            with self.assertRaises((ValueError, KeyError)):
                module.upload({**self.env, "WORKSTATION_FACTS": "{}"})
            upload.assert_not_called()

    def test_workflow_runs_readback_in_distinct_job_before_attestation(self):
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/historical-core-acquisition.yml").read_text()
        )
        jobs = workflow["jobs"]
        build = jobs["acquire"]
        reader = jobs["workstation-attest"]
        self.assertIn("acquire", reader["needs"])
        steps = build["steps"]
        pack = next(i for i, s in enumerate(steps) if s.get("id") == "private-pack")
        writer = next(i for i, s in enumerate(steps) if s.get("id") == "private-upload")
        self.assertGreater(writer, pack)
        self.assertNotIn("WORKSTATION_R2_WRITER", json.dumps(steps[pack]))
        self.assertIn("WORKSTATION_R2_WRITER", json.dumps(steps[writer]))
        self.assertEqual(reader["permissions"]["attestations"], "write")
        read_steps = reader["steps"]
        download = next(
            i for i, s in enumerate(read_steps) if s.get("id") == "readback"
        )
        attest = next(i for i, s in enumerate(read_steps) if s.get("id") == "attest")
        self.assertGreater(attest, download)
        action = read_steps[attest]
        self.assertEqual(
            action["uses"], "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
        )
        self.assertEqual(
            action["with"]["subject-path"],
            "${{ runner.temp }}/workstation-readback/workstation-oci.zip",
        )
        self.assertNotIn("upload-artifact", json.dumps(workflow))

    def test_pinned_script_closure_matches_both_transport_steps(self):
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/historical-core-acquisition.yml").read_text()
        )
        jobs = workflow["jobs"]
        writer = next(
            s for s in jobs["acquire"]["steps"] if s.get("id") == "private-upload"
        )
        reader = next(
            s for s in jobs["workstation-attest"]["steps"] if s.get("id") == "readback"
        )
        for name in (
            "workstation_retention",
            "historical_workstation_executor",
            "historical_core_acquire",
            "workstation_transport",
            "core_build_acquisition",
            "core_build_binding",
            "release_pipeline",
            "oci_layout",
        ):
            path = f".github/scripts/workflow/{name}.py"
            digest = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
            for step in (writer, reader):
                self.assertIn(f"{digest}  {path}", step["run"])


if __name__ == "__main__":
    unittest.main()
