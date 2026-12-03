import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from test_release_pipeline import core_oci_sample
from test_workstation_retention import MemoryR2, load_script

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github/scripts/workflow/workstation_consumer.py"


def load_consumer():
    spec = importlib.util.spec_from_file_location("workstation_consumer", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ConsumerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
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
            "RUNNER_TEMP": str(self.root),
            "AUTHORIZED_WORKFLOW_SHA": "a" * 40,
        }
        retention = load_script()
        self.identity = retention.identity(self.env)
        layout = self.root / "source"
        layout.mkdir(mode=0o700)
        files, self.digest = core_oci_sample()
        index = json.loads(files["index.json"])
        index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"] = (
            "workstation"
        )
        files["index.json"] = json.dumps(index).encode()
        for name, data in files.items():
            target = layout / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        packed = self.root / "packed"
        self.facts = retention.transport.pack(
            self.identity, layout, packed, self.digest
        )
        self.store = MemoryR2()
        retention.transport.upload(
            self.identity, self.facts, packed, transport=self.store
        )
        self.env["WORKSTATION_FACTS"] = json.dumps(self.facts)

    def verified(self, path, identity):
        return json.dumps(
            [
                {
                    "verificationResult": {
                        "signature": {
                            "certificate": {
                                "issuer": "https://token.actions.githubusercontent.com",
                                "sourceRepositoryIdentifier": "1118572971",
                                "runInvocationURI": "https://github.com/luminusOS/images/actions/runs/123/attempts/2",
                                "buildSignerURI": "https://github.com/luminusOS/images/.github/workflows/historical-core-acquisition.yml@refs/heads/main",
                            }
                        },
                        "statement": {
                            "_type": "https://in-toto.io/Statement/v1",
                            "predicateType": "https://slsa.dev/provenance/v1",
                            "subject": [
                                {
                                    "name": "workstation-oci.zip",
                                    "digest": {"sha256": self.facts["archive_sha256"]},
                                }
                            ],
                        },
                    }
                }
            ]
        ).encode()

    def test_accepts_authenticated_same_snapshot(self):
        result = load_consumer().consume(
            self.env, client=self.store, verifier=self.verified
        )
        self.assertEqual(result, {"manifest_digest": self.digest})

    def test_rejects_replaced_snapshot_after_verification(self):
        def replace(path, identity):
            result = self.verified(path, identity)
            path.unlink()
            path.write_bytes(b"bad")
            return result

        with self.assertRaises(ValueError):
            load_consumer().consume(self.env, client=self.store, verifier=replace)

    def test_rejects_changed_snapshot_after_verification(self):
        def modify(path, identity):
            result = self.verified(path, identity)
            with path.open("r+b") as stream:
                stream.write(b"bad")
            return result

        with self.assertRaises(ValueError):
            load_consumer().consume(self.env, client=self.store, verifier=modify)

    def test_rejects_unauthorized_revision_and_certificate_identity(self):
        with self.assertRaises(ValueError):
            load_consumer().consume(
                {**self.env, "AUTHORIZED_WORKFLOW_SHA": "b" * 40},
                client=self.store,
                verifier=self.verified,
            )

        def wrong(path, identity):
            return self.verified(path, identity).replace(b"/attempts/2", b"/attempts/3")

        with self.assertRaises(ValueError):
            load_consumer().consume(self.env, client=self.store, verifier=wrong)

    def test_rejects_mutated_transport(self):
        self.store.objects[self.facts["object_key"]] = b"bad"
        with self.assertRaises(ValueError):
            load_consumer().consume(self.env, client=self.store, verifier=self.verified)

    def test_invalid_attestation_never_opens_zip(self):
        module = load_consumer()
        with (
            patch.object(zipfile, "ZipFile", wraps=zipfile.ZipFile) as parser,
            patch.object(module.retention.transport.core, "zip_preflight") as preflight,
            patch.object(module.retention.transport.oci, "verify_diff_ids") as oci,
        ):
            with self.assertRaises(ValueError):
                module.consume(self.env, client=self.store, verifier=lambda *_: b"[]")
            parser.assert_not_called()
            preflight.assert_not_called()
            oci.assert_not_called()

    def test_cli_hides_private_name_from_corrupt_zip_exception(self):
        path = self.root / "corrupted.zip"
        sensitive = "private-sensitive-image-name"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(sensitive, "content")
        raw = path.read_bytes()
        path.write_bytes(raw.replace(sensitive.encode(), b"x" * len(sensitive), 1))
        with (
            zipfile.ZipFile(path) as archive,
            self.assertRaisesRegex(zipfile.BadZipFile, sensitive),
        ):
            archive.read(sensitive)

        program = """
import importlib.util
import sys
import zipfile
spec = importlib.util.spec_from_file_location("consumer", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
def parse_corrupt(_env):
    with zipfile.ZipFile(sys.argv[2]) as archive:
        archive.read(sys.argv[3])
module.consume = parse_corrupt
module.main()
"""
        result = subprocess.run(
            [sys.executable, "-c", program, str(SCRIPT), str(path), sensitive],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "private workstation consumer failed\n")
        self.assertNotIn(sensitive, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stdout + result.stderr)


class WorkflowTests(unittest.TestCase):
    def test_consumer_is_separate_post_attest_job_with_independent_revision(self):
        import yaml

        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/historical-core-acquisition.yml").read_text()
        )
        job = workflow["jobs"]["workstation-consumer"]
        self.assertIn("workstation-attest", job["needs"])
        self.assertIn("acquire", job["needs"])
        self.assertEqual(job["environment"], "workstation-candidate-reader")
        self.assertEqual(
            job["permissions"], {"contents": "read", "attestations": "read"}
        )
        step = next(step for step in job["steps"] if step.get("id") == "consume")
        self.assertIn(
            "vars.WORKSTATION_AUTHORIZED_WORKFLOW_SHA",
            step["env"]["AUTHORIZED_WORKFLOW_SHA"],
        )
        self.assertIn("workstation_consumer.py", step["run"])
        self.assertIn(
            "WORKSTATION_R2_READER_ACCESS_KEY_ID", step["env"]["R2_ACCESS_KEY_ID"]
        )
        self.assertNotIn("WORKSTATION_R2_WRITER", json.dumps(job))


class VerifierCommandTests(unittest.TestCase):
    def test_gh_verifies_local_archive_with_pinned_signer_and_source(self):
        from unittest.mock import patch

        module = load_consumer()

        def run(command, **kwargs):
            self.assertEqual(
                command[:4],
                ["gh", "attestation", "verify", "/private/workstation-oci.zip"],
            )
            for flag, value in [
                ("--repo", "luminusOS/images"),
                ("--signer-digest", "a" * 40),
                ("--source-digest", "a" * 40),
                ("--source-ref", "refs/heads/main"),
            ]:
                self.assertEqual(command[command.index(flag) + 1], value)
            self.assertIn("--deny-self-hosted-runners", command)
            kwargs["stdout"].write(b"[]")

        with patch.object(module.subprocess, "run", side_effect=run):
            self.assertEqual(
                module.verify_with_gh(
                    Path("/private/workstation-oci.zip"), {"workflow_sha": "a" * 40}
                ),
                b"[]",
            )
