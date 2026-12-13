import json
import importlib.machinery
import importlib.util
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SYSUPDATE = "/usr/lib/systemd/systemd-sysupdate"


class SysupdateAssociationTest(unittest.TestCase):
    def test_generated_transfer_belongs_to_its_feature(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            sandbox = [
                "bwrap", "--unshare-all", "--die-with-parent",
                "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
                "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                "--ro-bind", str(ROOT), "/source", "--bind", tmp, "/work",
                "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
                "--dir", "/run", "--",
            ]
            version = subprocess.run(
                [*sandbox, SYSUPDATE, "--version"],
                env={"PATH": "/usr/bin:/bin", "HOME": "/work", "LC_ALL": "C"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(version.returncode, 0, version.stderr)
            match = re.match(r"systemd (\d+)", version.stdout)
            self.assertIsNotNone(match, f"Unrecognized systemd version: {version.stdout}")
            self.assertGreaterEqual(int(match.group(1)), 257, "systemd 257 or later is required")
            print(version.stdout.splitlines()[0])
            result = subprocess.run(
                [*sandbox, "/usr/bin/bash",
                 "/source/editions/workstation/sysext/feature-manifest.sh", "generate",
                 "/source/tests/fixtures/sysupdate-association", "/work"],
                env={"PATH": "/usr/bin:/bin", "HOME": "/work", "LC_ALL": "C"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            loader = importlib.machinery.SourceFileLoader(
                "sysext_association",
                str(ROOT / "editions/workstation/files/system/usr/libexec/luminusos/sysext"),
            )
            spec = importlib.util.spec_from_loader(loader.name, loader)
            runtime = importlib.util.module_from_spec(spec)
            loader.exec_module(runtime)
            runtime.TEMPLATES = str(Path(tmp, "usr/lib/luminusos/sysupdate"))
            definitions = Path(tmp, "usr/lib/sysupdate.d")
            definitions.mkdir(parents=True)
            nvidia = ROOT / "editions/workstation/files/system/usr/share/luminusos/nvidia-sysupdate"
            control = Path(tmp, "nvidia-control")
            control.mkdir()
            for path in nvidia.iterdir():
                if path.is_file() and (path.suffix == ".transfer" or path.suffix == ".feature"):
                    shutil.copyfile(path, control / path.name)
            feature = Path(tmp, "usr/lib/luminusos/sysupdate-discovery/testservice.feature")
            (definitions / feature.name).write_bytes(feature.read_bytes())
            transfer = definitions / "50-testservice.transfer"
            rendered = runtime.render_transfer("testservice", "1", "/var/lib/fixture",
                                               "https://example.invalid")
            transfer.write_text(rendered)
            base = [*sandbox, SYSUPDATE, "--root=/work", "--offline", "--json=short"]

            def run(*args):
                return subprocess.run(
                    [*base, *args], env={"PATH": "/usr/bin:/bin", "HOME": "/work", "LC_ALL": "C"},
                    capture_output=True, text=True, timeout=10,
                )

            runtime_base = [
                *sandbox, SYSUPDATE, "--definitions=/work/usr/lib/sysupdate.d",
                "--offline", "--json=short",
            ]
            def runtime_run(*args):
                result = subprocess.run(
                    [*runtime_base, *args],
                    env={"PATH": "/usr/bin:/bin", "HOME": "/work", "LC_ALL": "C"},
                    capture_output=True, text=True, timeout=10,
                )
                print(f"--definitions {' '.join(args)}: rc={result.returncode} "
                      f"stdout={result.stdout.strip()} stderr={result.stderr.strip()}")
                return result

            selected = runtime_run("features")
            self.assertEqual(selected.returncode, 0, selected.stderr)
            self.assertEqual(json.loads(selected.stdout)["features"], ["testservice"])
            nvidia_detail = subprocess.run(
                [*sandbox, SYSUPDATE, "--definitions=/work/nvidia-control", "--offline",
                 "--json=short", "features", "nvidia-driver"],
                env={"PATH": "/usr/bin:/bin", "HOME": "/work", "LC_ALL": "C"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(nvidia_detail.returncode, 0, nvidia_detail.stderr)
            nvidia_transfers = json.loads(nvidia_detail.stdout)["transfers"]
            self.assertEqual(len(nvidia_transfers), 7)
            self.assertTrue(all("nvidia-driver" in name for name in nvidia_transfers))
            print(f"NVIDIA control: {nvidia_detail.stdout.strip()}")

            disabled = run("features", "testservice")
            self.assertEqual(disabled.returncode, 0, disabled.stderr)
            detail = json.loads(disabled.stdout)
            self.assertFalse(detail["enabled"])
            self.assertEqual(detail["transfers"], ["50-testservice"])
            runtime_detail = runtime_run("features", "testservice")
            self.assertEqual(runtime_detail.returncode, 0, runtime_detail.stderr)
            self.assertFalse(json.loads(runtime_detail.stdout)["enabled"])
            self.assertEqual(json.loads(runtime_detail.stdout)["transfers"], ["50-testservice"])
            disabled_list = run("list")
            self.assertNotEqual(disabled_list.returncode, 0)
            self.assertIn("No transfer definitions found", disabled_list.stderr)
            runtime_disabled = runtime_run("list")
            self.assertNotEqual(runtime_disabled.returncode, 0)
            self.assertIn("No transfer definitions found", runtime_disabled.stderr)
            generated_feature = feature.read_text()
            (definitions / feature.name).write_text(generated_feature + "Enabled=yes\n")
            enabled = run("features", "testservice")
            self.assertTrue(json.loads(enabled.stdout)["enabled"])
            runtime_enabled = runtime_run("features", "testservice")
            self.assertEqual(runtime_enabled.returncode, 0, runtime_enabled.stderr)
            self.assertTrue(json.loads(runtime_enabled.stdout)["enabled"])
            self.assertEqual(json.loads(runtime_enabled.stdout)["transfers"], ["50-testservice"])
            enabled_list = run("list")
            self.assertEqual(enabled_list.returncode, 0, enabled_list.stderr)
            self.assertEqual(json.loads(enabled_list.stdout)["all"], [])
            runtime_list = runtime_run("list")
            self.assertEqual(runtime_list.returncode, 0, runtime_list.stderr)
            self.assertEqual(json.loads(runtime_list.stdout)["all"], [])

            (definitions / feature.name).write_text(generated_feature)
            transfer.write_text(rendered.replace("Features=testservice\n", ""))
            unassociated = run("features", "testservice")
            self.assertEqual(json.loads(unassociated.stdout).get("transfers", []), [])
            runtime_unassociated_detail = runtime_run("features", "testservice")
            self.assertEqual(runtime_unassociated_detail.returncode, 0, runtime_unassociated_detail.stderr)
            self.assertFalse(json.loads(runtime_unassociated_detail.stdout)["enabled"])
            self.assertEqual(json.loads(runtime_unassociated_detail.stdout).get("transfers", []), [])
            unassociated_list = run("list")
            self.assertEqual(unassociated_list.returncode, 0, unassociated_list.stderr)
            self.assertEqual(json.loads(unassociated_list.stdout)["all"], [])
            runtime_unassociated = runtime_run("list")
            self.assertEqual(runtime_unassociated.returncode, 0, runtime_unassociated.stderr)
            self.assertEqual(json.loads(runtime_unassociated.stdout)["all"], [])


if __name__ == "__main__":
    unittest.main()
