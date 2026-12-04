import pathlib
import shlex
import unittest

import yaml

WORKFLOW = (
    pathlib.Path(__file__).resolve().parents[1]
    / ".github/workflows/nvidia-gateway-synthetic.yml"
)


class NvidiaGatewaySyntheticWorkflowTests(unittest.TestCase):
    def test_go_flags_apply_from_job_start_through_download_and_tests(self):
        workflow = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
        job = workflow["jobs"]["synthetic"]
        self.assertEqual(job["env"]["GOFLAGS"], "-mod=readonly -modcacherw")

        step = next(
            step
            for step in job["steps"]
            if step.get("name") == "Run synthetic controls"
        )
        self.assertNotIn("GOFLAGS", step.get("env", {}))
        script = step["run"]
        self.assertNotIn("GOFLAGS=", script)
        self.assertIn(
            'export GOMODCACHE="$root/go-mod" GOCACHE="$root/go-cache"', script
        )
        self.assertIn('export HOME="$root/home" GOTOOLCHAIN=local GOWORK=off', script)
        commands = [
            shlex.split(line) for line in script.splitlines() if line.startswith("go ")
        ]
        self.assertEqual(
            commands,
            [
                ["go", "version"],
                ["go", "mod", "download"],
                ["go", "mod", "verify"],
                ["go", "test", "-race", "-cover", "./..."],
                ["go", "vet", "./..."],
                ["go", "build", "-o", "$root/synthetic-gateway", "."],
            ],
        )


if __name__ == "__main__":
    unittest.main()
