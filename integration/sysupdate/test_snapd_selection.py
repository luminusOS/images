import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

WORKSTATION = Path(__file__).resolve().parents[2] / "editions/workstation"
NVIDIA = WORKSTATION / "files/system/usr/share/luminusos/nvidia-sysupdate"
SNAPD = WORKSTATION / "snapd/root/usr/lib/sysupdate.d"
SYSUPDATE = "/usr/lib/systemd/systemd-sysupdate"


class SnapdSelectionTests(unittest.TestCase):
    def test_snapd_opt_in_does_not_enable_driver_transfers(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for source in (NVIDIA, SNAPD):
                for pattern in ("*.feature", "*.transfer"):
                    for path in source.glob(pattern):
                        shutil.copyfile(path, root / path.name)

            def features(*names):
                result = subprocess.run(
                    [
                        SYSUPDATE,
                        "--offline",
                        f"--definitions={root}",
                        "--json=short",
                        "features",
                        *names,
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                )
                return json.loads(result.stdout)

            self.assertEqual(set(features()["features"]), {"nvidia-driver", "snapd"})
            self.assertIs(features("snapd")["enabled"], False)
            driver = features("nvidia-driver")
            self.assertIs(driver["enabled"], False)
            override = root / "snapd.feature.d/50-systemd-sysupdate-enabled.conf"
            override.parent.mkdir()
            for switch, expected in (("yes", True), ("no", False)):
                override.write_text(f"[Feature]\nEnabled={switch}\n")
                self.assertIs(features("snapd")["enabled"], expected)
                self.assertEqual(features("nvidia-driver"), driver)
