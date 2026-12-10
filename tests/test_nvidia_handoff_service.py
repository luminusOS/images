import configparser
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYSTEM = ROOT / "editions/workstation/files/system"
UNIT_DIR = SYSTEM / "usr/lib/systemd/system"
NAME = "luminusos-nvidia-handoff.service"
UNIT = UNIT_DIR / NAME
ENABLEMENT = SYSTEM / "etc/systemd/system/multi-user.target.wants" / NAME


class NvidiaHandoffServiceTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue(UNIT.is_file())
        self.text = UNIT.read_text()
        self.config = configparser.ConfigParser(interpolation=None, strict=True)
        self.config.optionxform = str
        self.config.read_string(self.text)

    def test_unit_permissions_and_syntax(self):
        self.assertEqual(stat.S_IMODE(UNIT.stat().st_mode), 0o644)
        self.assertEqual(set(self.config.sections()), {"Unit", "Service", "Install"})
        self.assertLessEqual(
            set(self.config["Unit"]),
            {"Description", "RequiresMountsFor", "After", "Before"},
        )
        self.assertEqual(
            self.config["Unit"]["RequiresMountsFor"], "/var/lib/luminusos/nvidia"
        )
        self.assertLessEqual(
            set(self.config["Service"]),
            {
                "Type",
                "RemainAfterExit",
                "ExecStart",
                "ExecStopPost",
                "NoNewPrivileges",
                "RuntimeDirectory",
                "RuntimeDirectoryMode",
                "RuntimeDirectoryPreserve",
                "TimeoutStartSec",
            },
        )
        self.assertEqual(set(self.config["Install"]), {"WantedBy"})
        self.assertNotIn("/usr/lib/sysupdate.d", self.text)

    def test_boot_order(self):
        after = set(self.config["Unit"]["After"].split())
        before = set(self.config["Unit"]["Before"].split())
        self.assertTrue(
            {
                "local-fs.target",
                "systemd-udevd.service",
                "systemd-sysext.service",
                "luminusos-sysext-activate.service",
            }
            <= after
        )
        self.assertTrue(
            {
                "display-manager.service",
                "luminusos-features.target",
                "luminusos-sysext-units.service",
                "multi-user.target",
            }
            <= before
        )
        self.assertNotIn("ConditionPathExists", self.config["Unit"])

    def test_timeout_runs_the_nouveau_fallback(self):
        service = self.config["Service"]
        self.assertEqual(
            service["ExecStopPost"], service["ExecStart"] + " --after-stop"
        )

    def test_runtime_command(self):
        service = self.config["Service"]
        self.assertEqual(service["Type"], "oneshot")
        self.assertEqual(service["RemainAfterExit"], "yes")
        command = service["ExecStart"]
        self.assertEqual(command, "/usr/libexec/luminusos/nvidia-handoff-activate")
        executable = SYSTEM / command.lstrip("/")
        self.assertTrue(executable.is_file())
        self.assertTrue(os.access(executable, os.X_OK))
        script = executable.read_text()
        for path in (
            "/run/luminusos-nvidia-handoff",
            "/run/extensions",
            "/var/lib/luminusos/nvidia/sysupdate",
        ):
            self.assertIn(path, script)
        self.assertIn("partial-load-failed.json", script)
        self.assertIn('"systemd-sysext"', script)

    def test_enablement_matches_workstation(self):
        self.assertEqual(self.config["Install"]["WantedBy"], "multi-user.target")
        peer = configparser.ConfigParser(interpolation=None)
        peer.read(UNIT_DIR / "luminusos-sysext-units.service")
        self.assertEqual(peer["Install"]["WantedBy"], "multi-user.target")
        self.assertTrue(ENABLEMENT.is_symlink())
        self.assertEqual(os.readlink(ENABLEMENT), f"/usr/lib/systemd/system/{NAME}")

    def test_timeout_and_weak_enablement(self):
        timeout = self.config["Service"]["TimeoutStartSec"]
        self.assertRegex(timeout, r"^[0-9]+s$")
        self.assertLessEqual(60, int(timeout[:-1]))
        self.assertLessEqual(int(timeout[:-1]), 240)
        self.assertTrue(ENABLEMENT.is_symlink())
        requires = SYSTEM / "etc/systemd/system/multi-user.target.requires" / NAME
        self.assertFalse(requires.is_symlink())
        self.assertNotIn("Requires", self.config["Unit"])

    def test_empty_runtime_directory_allows_handoff(self):
        service = self.config["Service"]
        self.assertEqual(service["RuntimeDirectory"], "extensions")
        self.assertEqual(service["RuntimeDirectoryMode"], "0755")
        self.assertEqual(service["RuntimeDirectoryPreserve"], "yes")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = root / "run"
            run.mkdir()
            extensions = run / service["RuntimeDirectory"]
            handoff = run / "handoff"
            handoff.mkdir()
            store = root / "store"
            revision = "rev_620.70.06-1"
            kernel = "6.12.1"
            image = bytearray(1152)
            image[1024:1028] = bytes.fromhex("e2e1f5e0")
            image_hash = hashlib.sha256(image).hexdigest()
            source = store / kernel / revision
            source.mkdir(parents=True)
            (source / "runtime.raw").write_bytes(image)
            (handoff / "handoff.json").write_text(
                json.dumps(
                    {
                        "revision": revision,
                        "kernel": kernel,
                        "driver": "620.70.06",
                        "runtime_sha256": image_hash,
                        "early_sha256": "b" * 64,
                        "status": "loaded",
                    }
                )
            )
            self.assertFalse(extensions.exists())
            extensions.mkdir(mode=int(service["RuntimeDirectoryMode"], 8))
            extensions.chmod(int(service["RuntimeDirectoryMode"], 8))
            self.assertEqual(stat.S_IMODE(extensions.stat().st_mode), 0o755)
            self.assertEqual(list(extensions.iterdir()), [])
            fake_sysext = root / "sysext"
            fake_sysext.write_text(
                "#!/usr/bin/python3\n"
                "import json, sys\n"
                "if sys.argv[1:] == ['status', '--json=short']:\n"
                "    print(json.dumps([{'hierarchy': '/usr', 'extensions': ['luminus-nvidia'], 'since': None}]))\n"
            )
            fake_sysext.chmod(0o755)
            result = subprocess.run(
                [
                    str(SYSTEM / service["ExecStart"].lstrip("/")),
                    "--handoff-dir",
                    str(handoff),
                    "--extensions-dir",
                    str(extensions),
                    "--store",
                    str(store),
                    "--booted-kernel",
                    kernel,
                    "--ldconfig-cmd",
                    "/bin/true",
                    "--sysext-cmd",
                    str(fake_sysext),
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((extensions / "luminus-nvidia.raw").read_bytes(), image)
            self.assertEqual(json.loads(result.stdout)["status"], "activated")
            record = json.loads((handoff / "runtime-activated.json").read_text())
            self.assertEqual(record["runtime_sha256"], image_hash)


if __name__ == "__main__":
    unittest.main()
