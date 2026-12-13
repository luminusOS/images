import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKSTATION = ROOT / "editions/workstation"
SYSUPDATE = "/usr/lib/systemd/systemd-sysupdate"


class NonDriverDiscoveryTests(unittest.TestCase):
    def test_btop_recipe_discovered_in_disposable_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sandbox = [
                "bwrap",
                "--unshare-all",
                "--die-with-parent",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--ro-bind",
                str(ROOT),
                "/source",
                "--bind",
                str(root),
                "/work",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                "--dir",
                "/run",
                "--",
            ]
            env = {"PATH": "/usr/bin:/bin", "HOME": "/work", "LC_ALL": "C"}
            generation = subprocess.run(
                [
                    *sandbox,
                    "bash",
                    "/source/editions/workstation/sysext/feature-manifest.sh",
                    "generate",
                    "/source/tests/fixtures/optional-feature-recipes",
                    "/work/generated",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
                env=env,
            )
            self.assertEqual(generation.returncode, 0, generation.stderr)
            definitions = root / "usr/lib/sysupdate.d"
            definitions.mkdir(parents=True)
            shutil.copyfile(
                root / "generated/usr/lib/luminusos/sysupdate-discovery/btop.feature",
                definitions / "btop.feature",
            )
            probe = WORKSTATION / "files/system/usr/lib/luminusos/sysupdate-discovery"
            for source in probe.iterdir():
                if source.is_file():
                    shutil.copyfile(source, definitions / source.name)
            base = [*sandbox, SYSUPDATE, "--root=/work", "--offline", "--json=short"]
            listed = subprocess.run(
                [*base, "features"],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
                env=env,
            )
            self.assertEqual(listed.returncode, 0, listed.stderr)
            self.assertIn("btop", json.loads(listed.stdout)["features"])
            detail = subprocess.run(
                [*base, "features", "btop"],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
                env=env,
            )
            self.assertEqual(detail.returncode, 0, detail.stderr)
            feature = json.loads(detail.stdout)
            self.assertEqual(feature["id"], "btop")
            self.assertEqual(feature["description"], "Interactive resource monitor")
            self.assertFalse(feature["enabled"])
