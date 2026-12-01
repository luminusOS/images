import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_oci_layout import sample

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "historical_workstation_executor",
    ROOT / ".github/scripts/workflow/historical_workstation_executor.py",
)
executor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(executor)


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = {
            "RUNNER_TEMP": str(self.root),
            "GITHUB_REPOSITORY": "luminusOS/images",
            "GITHUB_REPOSITORY_ID": "1118572971",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_WORKFLOW_REF": "luminusOS/images/.github/workflows/historical-core-acquisition.yml@refs/heads/main",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "2",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "R2_SECRET_ACCESS_KEY": "never-forward",
            "GH_TOKEN": "never-forward",
            "PATH": "/usr/bin:/bin",
        }

    def acquire(self, context, output):
        output.mkdir(mode=0o700)
        _, digest = sample(output / "layout")
        original = executor.historical.FACTS["manifest_digest"]
        self.addCleanup(
            executor.historical.FACTS.__setitem__, "manifest_digest", original
        )
        executor.historical.FACTS["manifest_digest"] = digest
        with executor.oci.directory(output / "layout") as root:
            diff_ids = executor.oci.verify_diff_ids(root, "core", digest)
            index = executor.oci.document(
                executor.oci.contents(root, "index.json", executor.oci.MAX_JSON_BYTES)
            )
            manifest = executor.oci.blob(
                root, index["manifests"][0], {executor.oci.MANIFEST}, json_blob=True
            )
        summary = {
            "kind": "authenticated-private-core-handoff",
            **executor.historical.FACTS,
            **executor.historical.POLICY,
            "production_ready": False,
            "runtime_verified": False,
            "release_authorized": False,
        }
        receipt = {
            "schema_version": 1,
            **summary,
            "layout": {
                "path": "layout",
                "manifest_digest": digest,
                "config_digest": manifest["config"]["digest"],
                "diff_ids": diff_ids,
                "os": "linux",
                "architecture": "amd64",
                "reference": "core",
            },
            "verification": executor.CHECKS,
        }
        raw = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
        (output / "acquisition-receipt.json").write_bytes(raw)
        return {
            **summary,
            "acquisition_receipt": {
                "path": "acquisition-receipt.json",
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            },
        }

    def test_acquire_records_and_reports_historical_limits(self):
        with (
            mock.patch.object(executor.historical, "acquire", side_effect=self.acquire),
            mock.patch("builtins.print") as output,
        ):
            executor.acquire(self.env)
        state = json.loads((executor.workspace(self.env) / "state.json").read_text())
        self.assertEqual(state["consumer_verification"], executor.HISTORICAL_PROFILE)
        self.assertIn("historical-testing-manifest-v1", str(output.call_args))
        self.assertIn("not_evaluated", str(output.call_args))

    def test_missing_or_changed_historical_limit_blocks_build(self):
        for profile in (None, {"profile": "historical-testing-manifest-v1"}):
            with self.subTest(profile=profile):
                self.prepare()
                state_path = executor.workspace(self.env) / "state.json"
                state = json.loads(state_path.read_text())
                state["consumer_verification"] = profile
                state_path.write_text(json.dumps(state))
                with (
                    mock.patch.object(executor.subprocess, "run") as run,
                    self.assertRaises(ValueError),
                ):
                    executor.build(self.env, ROOT)
                run.assert_not_called()
                executor.cleanup(self.env)

    def prepare(self):
        with mock.patch.object(
            executor.historical, "acquire", side_effect=self.acquire
        ):
            executor.acquire(self.env)

    def test_failed_acquisition_never_produces_buildable_state(self):
        with (
            mock.patch.object(executor.historical, "acquire", side_effect=ValueError),
            self.assertRaises(ValueError),
        ):
            executor.acquire(self.env)
        self.assertFalse((executor.workspace(self.env) / "state.json").exists())

    def test_exact_layout_only_and_credential_free_cacheonly(self):
        self.prepare()
        calls = []

        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, executor.BUILD_TREE)

        with mock.patch.object(executor.subprocess, "run", side_effect=run):
            executor.build(self.env, ROOT)
        commands = [call[0] for call in calls]
        archive = next(cmd for cmd in commands if "archive" in cmd)
        self.assertEqual(archive[-1], "811d9e5e0e6b299a0bf205f23b4b281c741dba0d")
        self.assertNotEqual(archive[-1], self.env["GITHUB_SHA"])
        create = next(
            cmd for cmd in commands if cmd[:3] == ["docker", "buildx", "create"]
        )
        self.assertIn(
            "image=moby/buildkit@sha256:7583a0667093d941826bcd1d2878d6a360dfd08a82c93e6d6a6f6cce78801e12",
            create,
        )
        build = next(
            cmd for cmd in commands if cmd[:3] == ["docker", "buildx", "build"]
        )
        self.assertIn("--output=type=cacheonly", build)
        self.assertTrue(
            any("=oci-layout://" in arg and "@sha256:" in arg for arg in build)
        )
        self.assertFalse(any(arg in build for arg in ("--push", "--load", "--tag")))
        self.assertFalse(any(arg.startswith("--cache-to") for arg in build))
        self.assertFalse(any("skip_flatpaks" in arg for arg in build))
        self.assertIn(
            f"fedora_bootc_base=registry.fedoraproject.org/fedora-bootc@{executor.historical.BASE_MANIFEST}",
            build,
        )
        self.assertFalse(any("docker-image://" in arg for arg in build))
        for _, kwargs in calls:
            self.assertNotIn("R2_SECRET_ACCESS_KEY", kwargs["env"])
            self.assertNotIn("GH_TOKEN", kwargs["env"])
        self.assertEqual(commands[-1][:3], ["docker", "buildx", "rm"])
        self.assertNotIn("--keep-state", commands[-1])

    def test_bad_digest_prevents_every_build_command(self):
        self.prepare()
        state_path = executor.workspace(self.env) / "state.json"
        state = json.loads(state_path.read_text())
        state["summary"]["manifest_digest"] = "sha256:" + "f" * 64
        state_path.write_text(json.dumps(state))
        with mock.patch.object(executor.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                executor.build(self.env, ROOT)
            run.assert_not_called()

    def test_wrong_input_tree_prevents_builder_creation(self):
        self.prepare()
        with (
            mock.patch.object(
                executor.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, "0" * 40),
            ) as run,
            self.assertRaisesRegex(ValueError, "tree mismatch"),
        ):
            executor.build(self.env, ROOT)
        self.assertFalse(
            any(call.args[0][0] == "docker" for call in run.call_args_list)
        )

    def test_other_consumer_attempt_is_rejected(self):
        self.prepare()
        changed = dict(self.env, GITHUB_RUN_ATTEMPT="3")
        with self.assertRaises((ValueError, OSError)):
            executor.build(changed, ROOT)

    def test_receipt_state_from_other_consumer_attempt_is_rejected(self):
        self.prepare()
        state_path = executor.workspace(self.env) / "state.json"
        state = json.loads(state_path.read_text())
        state["reader"]["GITHUB_RUN_ATTEMPT"] = "1"
        state_path.write_text(json.dumps(state))
        with mock.patch.object(executor.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                executor.build(self.env, ROOT)
            run.assert_not_called()

    def test_failed_build_removes_builder(self):
        self.prepare()
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            if argv[:3] == ["docker", "buildx", "build"]:
                raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 0, executor.BUILD_TREE)

        with (
            mock.patch.object(executor.subprocess, "run", side_effect=run),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            executor.build(self.env, ROOT)
        self.assertEqual(calls[-1][:3], ["docker", "buildx", "rm"])
        self.assertEqual(sum(c[:3] == ["docker", "buildx", "build"] for c in calls), 1)

    def test_tampered_receipt_refuses_before_cli(self):
        self.prepare()
        receipt = executor.workspace(self.env) / "acquired/acquisition-receipt.json"
        receipt.write_bytes(receipt.read_bytes() + b" ")
        with mock.patch.object(executor.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                executor.build(self.env, ROOT)
            run.assert_not_called()

    def test_altered_layout_refuses_before_cli(self):
        self.prepare()
        index = executor.workspace(self.env) / "acquired/layout/index.json"
        index.write_bytes(b'{"manifests":[]}')
        with mock.patch.object(executor.subprocess, "run") as run:
            with self.assertRaises((ValueError, IndexError)):
                executor.build(self.env, ROOT)
            run.assert_not_called()

    def test_main_acquisition_failure_does_not_launch_build(self):
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            mock.patch.object(sys, "argv", ["executor", "acquire"]),
            mock.patch.object(executor.historical, "acquire", side_effect=ValueError),
            mock.patch.object(
                executor.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, executor.BUILD_TREE),
            ) as run,
        ):
            with self.assertRaises(ValueError):
                executor.main()
            run.assert_not_called()

    def test_main_build_has_no_reader_credentials(self):
        self.prepare()
        with (
            mock.patch.dict(os.environ, self.env, clear=True),
            mock.patch.object(sys, "argv", ["executor", "build"]),
            mock.patch.object(
                executor.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, executor.BUILD_TREE),
            ) as run,
        ):
            executor.main()
        self.assertTrue(
            any(
                c.args[0][:3] == ["docker", "buildx", "build"]
                for c in run.call_args_list
            )
        )
        for call in run.call_args_list:
            self.assertNotIn("R2_SECRET_ACCESS_KEY", call.kwargs["env"])
            self.assertNotIn("GH_TOKEN", call.kwargs["env"])

    def test_entrypoint_executes_fake_cli_and_tears_down(self):
        self.prepare()
        fake = self.root / "bin"
        fake.mkdir()
        log = self.root / "cli.jsonl"
        script = (
            "#!/usr/bin/python3\n"
            "import json, os, sys\n"
            f"with open({str(log)!r}, 'a') as f:\n"
            "    f.write(json.dumps({'argv': sys.argv, 'env': dict(os.environ)}) + '\\n')\n"
            f"if 'rev-parse' in sys.argv: print({executor.BUILD_TREE!r})\n"
        )
        for name in ("docker", "git", "tar"):
            tool = fake / name
            tool.write_text(script)
            tool.chmod(0o700)
        env = dict(self.env, PATH=str(fake))
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(sys, "argv", ["executor", "build"]),
        ):
            executor.main()
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        builds = [c for c in calls if c["argv"][1:3] == ["buildx", "build"]]
        self.assertEqual(len(builds), 1)
        self.assertIn("--output=type=cacheonly", builds[0]["argv"])
        self.assertEqual(calls[-1]["argv"][1:3], ["buildx", "rm"])
        for call in calls:
            self.assertNotIn("R2_SECRET_ACCESS_KEY", call["env"])
            self.assertNotIn("GH_TOKEN", call["env"])

    def test_cleanup_deletes_workspace_even_when_builder_removal_fails(self):
        self.prepare()
        (executor.workspace(self.env) / "builder").touch()
        with (
            mock.patch.object(
                executor.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(1, "docker"),
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            executor.cleanup(self.env)
        self.assertFalse(executor.workspace(self.env).exists())

    def test_cleanup_removes_only_current_private_workspace(self):
        self.prepare()
        other = self.root / "unrelated"
        other.mkdir()
        executor.cleanup(self.env)
        self.assertFalse(executor.workspace(self.env).exists())
        self.assertTrue(other.exists())


if __name__ == "__main__":
    unittest.main()
