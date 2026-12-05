import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = (
    ROOT / "editions/workstation/files/system/usr/lib/dracut/modules.d/95luminus-nvidia"
)


class InitramfsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sysroot = self.root / "sysroot"
        self.sysroot.mkdir()
        (self.sysroot / "ostree/repo").mkdir(parents=True)
        self.fake = self.root / "ostree"
        self.fake.write_text(
            "#!/bin/sh\n"
            'case "$*" in *--print-metadata-key=ostree.manifest\\ *) '
            'test -f "$MANIFEST" || exit 1; cat "$MANIFEST"; exit;; esac\n'
            'case "$*" in\n'
            "  *aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*) "
            'cat "$METADATA_A" ;;\n'
            "  *bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb*) "
            'cat "$METADATA_B" ;;\n'
            "  *) exit 1 ;;\n"
            "esac\n"
        )
        self.fake.chmod(0o755)
        self.env = dict(os.environ)
        self.manifest = self.root / "manifest"
        self.manifest.write_text(
            '\'{"mediaType":"application/vnd.oci.image.manifest.v1+json",'
            '"config":{},"layers":[]}\'\n'
        )
        self.env["MANIFEST"] = str(self.manifest)
        for char in "ab":
            metadata = self.root / char
            metadata.write_text("'sha256:" + char * 64 + "'\n")
            self.env[f"METADATA_{char.upper()}"] = str(metadata)
            deployment = self.sysroot / f"ostree/deploy/test/deploy/{char * 64}.0"
            deployment.mkdir(parents=True)
            boot = self.sysroot / f"ostree/boot.1/test/{char * 64}"
            boot.mkdir(parents=True)
            (boot / "0").symlink_to(deployment)
        self.devices = self.root / "pci/devices"
        self.devices.mkdir(parents=True)
        (self.devices.parent / "drivers_probe").write_text("")
        self.state = self.root / "run/state"
        self.state.parent.mkdir()
        self.store = self.root / "store"
        self.opt = self.root / "opt-in"
        self.store.mkdir()
        self.opt.touch()
        for bdf, vendor, cls in (
            ("0000:00:02.0", "0x8086", "0x030000"),
            ("0000:01:00.0", "0x10de", "0x030000"),
            ("0000:02:00.0", "0x10de", "0x030200"),
            ("0000:01:00.1", "0x10de", "0x040300"),
        ):
            dev = self.devices / bdf
            dev.mkdir()
            (dev / "vendor").write_text(vendor + "\n")
            (dev / "class").write_text(cls + "\n")
            (dev / "driver_override").write_text("\n")

    def resolve(self, cmdline):
        return subprocess.run(
            [
                str(MODULE / "resolve-deployment"),
                "--sysroot",
                str(self.sysroot),
                "--cmdline",
                cmdline,
                "--ostree",
                str(self.fake),
            ],
            env=self.env,
            text=True,
            capture_output=True,
            check=False,
        )

    def selector(self, char):
        return f"ostree=/ostree/boot.1/test/{char * 64}/0"

    def gate(self, action, extra=(), env=None):
        return subprocess.run(
            [
                str(MODULE / "probe-gate"),
                action,
                "--sysfs",
                str(self.devices),
                "--state-dir",
                str(self.state),
                "--inert-store",
                str(self.store),
                "--opt-in",
                str(self.opt),
                "--release-retries",
                "2",
                "--retry-delay",
                "0",
                *extra,
            ],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def override(self, bdf):
        return (self.devices / bdf / "driver_override").read_text()

    def test_distinct_deployments(self):
        for char in "ab":
            result = self.resolve(self.selector(char))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "sha256:" + char * 64 + "\n")

    def test_invalid_selectors(self):
        for cmdline in (
            "quiet",
            self.selector("a") + " " + self.selector("b"),
            "ostree=/../x",
        ):
            with self.subTest(cmdline=cmdline):
                result = self.resolve(cmdline)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_kernel_command_line_quoted_values(self):
        quoted = self.selector("a").replace("=", '="', 1) + '"'
        result = self.resolve(f'foo="a ostree=/bad" foo_ostree=/bad {quoted}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "sha256:" + "a" * 64 + "\n")

    def test_kernel_command_line_does_not_split_quoted_other_values(self):
        result = self.resolve('foo="a ostree=/bad"')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_deployment_symlink_escape(self):
        outside = self.root / "outside"
        outside.mkdir()
        selector = self.sysroot / f"ostree/boot.1/test/{'a' * 64}/0"
        selector.unlink()
        selector.symlink_to(outside)
        result = self.resolve(self.selector("a"))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_invalid_metadata(self):
        for value in (
            "",
            "'sha256:" + "a" * 64 + "'\n'sha256:" + "b" * 64 + "'",
            "'sha256:" + "A" * 64 + "'",
        ):
            (self.root / "a").write_text(value)
            result = self.resolve(self.selector("a"))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")

    def test_manifest_platform_and_index(self):
        for media in (
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ):
            self.manifest.write_text(
                f"""'{{"mediaType":"{media}","config":{{}},"layers":[]}}'\n"""
            )
            self.assertEqual(self.resolve(self.selector("a")).returncode, 0)
        for value in (
            '\'{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}\'\n',
            '\'{"config":{},"layers":[],"manifests":[]}\'\n',
        ):
            self.manifest.write_text(value)
            result = self.resolve(self.selector("a"))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        self.manifest.unlink()
        self.assertNotEqual(self.resolve(self.selector("a")).returncode, 0)

    def test_hold_release_only_nvidia_display(self):
        result = self.gate("hold")
        self.assertEqual(result.returncode, 0, result.stderr)
        for bdf in ("0000:01:00.0", "0000:02:00.0"):
            self.assertNotEqual(self.override(bdf).strip(), "")
        for bdf in ("0000:00:02.0", "0000:01:00.1"):
            self.assertEqual(self.override(bdf), "\n")
        result = self.gate("release")
        self.assertEqual(result.returncode, 0, result.stderr)
        for bdf in ("0000:01:00.0", "0000:02:00.0"):
            self.assertEqual(self.override(bdf).strip(), "")
        self.assertIn(
            (self.devices.parent / "drivers_probe").read_text().strip(),
            ("0000:01:00.0", "0000:02:00.0"),
        )
        self.assertFalse(self.state.exists())
        self.assertFalse((self.root / "etc").exists())

    def test_absent_opt_in_or_store(self):
        for missing in (self.opt, self.store):
            if missing.is_dir():
                missing.rmdir()
            else:
                missing.unlink()
            self.assertEqual(self.gate("hold").returncode, 0)
            self.assertEqual(self.override("0000:01:00.0"), "\n")
            if missing == self.opt:
                missing.touch()
            else:
                missing.mkdir()

    def test_partial_hold_rollback(self):
        (self.devices / "0000:02:00.0/driver_override").unlink()
        result = self.gate("hold")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.override("0000:01:00.0").strip(), "")
        self.assertFalse(self.state.exists())

    def test_bound_driver_rolls_back_previous_devices(self):
        (self.devices / "0000:02:00.0/driver").mkdir()
        result = self.gate("hold")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hold", result.stderr.lower())
        self.assertEqual(self.override("0000:01:00.0").strip(), "")
        self.assertFalse(self.state.exists())

    def test_rollback_failure_is_reported(self):
        (self.devices / "0000:02:00.0/driver").mkdir()
        probe = self.devices.parent / "drivers_probe"
        probe.unlink()
        probe.mkdir()
        result = self.gate("hold")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hold", result.stderr.lower())
        self.assertIn("rollback", result.stderr.lower())
        self.assertTrue((self.state / "release-failed").is_file())

    def test_release_persistent_failure_records_remaining_bdfs(self):
        self.assertEqual(self.gate("hold").returncode, 0)
        override = self.devices / "0000:02:00.0/driver_override"
        override.unlink()
        override.mkdir()
        result = self.gate("release")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.state / "0000:01:00.0").exists())
        self.assertTrue((self.state / "0000:02:00.0").exists())
        self.assertEqual((self.state / "release-failed").read_text(), "0000:02:00.0\n")

    def test_release_retry_recovers(self):
        self.assertEqual(self.gate("hold").returncode, 0)
        probe = self.devices.parent / "drivers_probe"
        probe.unlink()
        probe.mkdir()
        bindir = self.root / "bin"
        bindir.mkdir()
        sleep = bindir / "sleep"
        sleep.write_text(f'#!/bin/sh\nrmdir "{probe}"\n: > "{probe}"\n')
        sleep.chmod(0o755)
        env = dict(os.environ, PATH=f"{bindir}:" + os.environ["PATH"])
        result = self.gate("release", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.state.exists())

    def test_status_is_read_only(self):
        result = self.gate("status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0000:01:00.0 available", result.stdout)
        self.assertIn("0000:02:00.0 available", result.stdout)
        self.assertNotIn("0000:00:02.0", result.stdout)
        self.assertNotIn("0000:01:00.1", result.stdout)
        self.assertFalse(self.state.exists())

    def test_symlink_device_rejected_and_rolled_back(self):
        (self.devices / "0000:03:00.0").symlink_to(
            self.devices / "0000:01:00.0", target_is_directory=True
        )
        result = self.gate("hold")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.override("0000:01:00.0").strip(), "")
        self.assertEqual(self.override("0000:02:00.0").strip(), "")

    def test_shell_syntax(self):
        for name in ("module-setup.sh", "resolve-deployment", "probe-gate"):
            subprocess.run(["bash", "-n", str(MODULE / name)], check=True)


if __name__ == "__main__":
    unittest.main()
