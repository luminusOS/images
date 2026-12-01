import os
import pathlib
import subprocess
import tempfile
import unittest

import yaml

WORKFLOW = (
    pathlib.Path(__file__).resolve().parents[1]
    / ".github/workflows/buildx-synthetic.yml"
)


class BuildxSyntheticWorkflowTests(unittest.TestCase):
    def test_child_dockerfile_is_exact_without_single_quoted_expansion(self):
        workflow = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
        script = workflow["jobs"]["synthetic"]["steps"][0]["run"]
        lines = [
            line
            for line in script.splitlines()
            if line.startswith("printf ")
            and "ARG core_image" in line
            and ' > "$root/child-src/Dockerfile"' in line
        ]
        self.assertEqual(len(lines), 1)
        self.assertNotIn("'ARG core_image\\nFROM ${core_image}", lines[0])

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "child-src").mkdir()
            subprocess.run(
                ["bash", "-eu", "-c", lines[0]],
                env={**os.environ, "root": directory},
                check=True,
            )
            self.assertEqual(
                (root / "child-src/Dockerfile").read_bytes(),
                b"ARG core_image\nFROM ${core_image}\nCOPY child.txt /child.txt\n",
            )


if __name__ == "__main__":
    unittest.main()
