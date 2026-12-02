import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "workflow_pack", ROOT / ".github/scripts/workflow/historical_workstation_export.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class WorkflowPackTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "GITHUB_REPOSITORY": "luminusOS/images",
            "GITHUB_REPOSITORY_ID": "1118572971",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW_REF": "luminusOS/images/.github/workflows/historical-core-acquisition.yml@refs/heads/main",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_WORKFLOW_SHA": "b" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "2",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_TEMP": "/private",
        }
        self.identity = {
            "repository_id": "1118572971",
            "run_id": "123",
            "run_attempt": "2",
            "workflow_sha": "b" * 40,
        }

    def test_uses_exact_github_context_and_propagates_pack_facts(self):
        facts = {"test": "facts"}
        with mock.patch.object(module, "export_and_pack", return_value=facts) as pack:
            self.assertIs(module.workflow_pack(self.env, ROOT), facts)
        pack.assert_called_once_with(self.env, ROOT, self.identity)

    def test_rejects_invalid_context_before_build(self):
        changes = {
            "GITHUB_REPOSITORY": "evil/images",
            "GITHUB_REPOSITORY_ID": "1",
            "GITHUB_REF": "refs/heads/other",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_WORKFLOW_REF": "evil",
            "GITHUB_SHA": "bad",
            "GITHUB_WORKFLOW_SHA": "bad",
            "GITHUB_RUN_ID": "0",
            "GITHUB_RUN_ATTEMPT": "0",
            "RUNNER_ENVIRONMENT": "self-hosted",
        }
        with mock.patch.object(module, "export_and_pack") as pack:
            for key, value in changes.items():
                with self.subTest(key=key), self.assertRaises((ValueError, KeyError)):
                    module.workflow_pack({**self.env, key: value}, ROOT)
            pack.assert_not_called()

    def test_outputs_are_written_only_after_validated_success(self):
        facts = {
            "object_key": module.transport.object_key(self.identity),
            "archive_sha256": "c" * 64,
            "archive_size": "42",
            "manifest_digest": "sha256:" + "d" * 64,
        }
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github-output"
            output.touch()
            env = {**self.env, "GITHUB_OUTPUT": str(output)}
            with mock.patch.object(module, "workflow_pack", return_value=facts):
                module.workflow_pack_to_output(env, ROOT)
            self.assertEqual(
                output.read_text(),
                "".join(f"{key}={value}\n" for key, value in facts.items()),
            )
            output.write_text("")
            with (
                mock.patch.object(module, "workflow_pack", side_effect=RuntimeError),
                self.assertRaises(RuntimeError),
            ):
                module.workflow_pack_to_output(env, ROOT)
            self.assertEqual(output.read_text(), "")
            with (
                mock.patch.object(module, "workflow_pack", return_value={}),
                self.assertRaises(ValueError),
            ):
                module.workflow_pack_to_output(env, ROOT)
            self.assertEqual(output.read_text(), "")

    def test_local_pack_and_retention_are_separate_opt_ins(self):
        text = (ROOT / ".github/workflows/historical-core-acquisition.yml").read_text()
        self.assertIn("private_pack:", text)
        self.assertIn("if: ${{ inputs.private_pack }}", text)
        self.assertIn("if: ${{ !inputs.private_pack }}", text)
        self.assertIn("workflow-pack", text)
        self.assertIn("private_retain:", text)
        self.assertIn("if: inputs.private_pack && inputs.private_retain", text)


if __name__ == "__main__":
    unittest.main()
