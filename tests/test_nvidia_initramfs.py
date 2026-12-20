import os
import re
import runpy
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYSTEM = ROOT / "editions/workstation/files/system"
DRACUT_DROPIN = SYSTEM / "usr/lib/dracut/dracut.conf.d/90-luminusos-nouveau.conf"
SELECT = SYSTEM / "usr/libexec/luminusos/nvidia-select"
UNIT = SYSTEM / "usr/lib/systemd/system/luminusos-nvidia-select.service"
ACTIVATOR = "usr/libexec/luminusos/nvidia-handoff-activate"
CONF_LINES = [
    "blacklist nouveau",
    "options nvidia_drm modeset=1",
    "options nvidia NVreg_PreserveVideoMemoryAllocations=1",
]


FEATURE = SYSTEM / "usr/share/luminusos/nvidia-sysupdate/nvidia-driver.feature"


class RealRootSelectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.host = self.root / "host"
        self.component = self.host / "etc/sysupdate.nvidia.component.d"
        self.dropins = self.host / "etc/sysupdate.d/nvidia-driver.feature.d"
        self.migrated = self.dropins / "50-systemd-sysupdate-enabled.conf"
        self.feature = self.host / "usr/lib/sysupdate.d/nvidia-driver.feature"
        self.feature.parent.mkdir(parents=True)
        self.feature.write_text(FEATURE.read_text())
        self.modprobe_dir = self.root / "modprobe.d"
        self.conf = self.modprobe_dir / "luminusos-nvidia.conf"

    def write(self, path, text):
        path = self.host / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def dropin(self, value, base="etc", name="50-systemd-sysupdate-enabled.conf"):
        self.write(
            f"{base}/sysupdate.d/nvidia-driver.feature.d/{name}",
            f"[Feature]\nEnabled={value}\n",
        )

    def legacy(self, value):
        self.write(
            "etc/sysupdate.nvidia.component.d/50-enabled.conf",
            f"[Component]\nEnabled={value}\n",
        )

    def run_select(self, cmdline="quiet\n", returncode=0):
        (self.root / "cmdline").write_text(cmdline)
        env = os.environ | {
            "NVIDIA_CMDLINE_PATH": str(self.root / "cmdline"),
            "NVIDIA_ROOT": str(self.host),
            "NVIDIA_MODPROBE_DIR": str(self.modprobe_dir),
        }
        result = subprocess.run(
            [str(SELECT)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, returncode, result.stderr)
        return result

    def assert_selected(self):
        self.assertEqual(self.conf.read_text().splitlines(), CONF_LINES)
        self.assertEqual(stat.S_IMODE(self.conf.stat().st_mode), 0o644)

    def test_script_is_executable_and_valid_shell(self):
        self.assertTrue(os.access(SELECT, os.X_OK))
        subprocess.run(["bash", "-n", str(SELECT)], check=True)

    def test_unit_runs_before_udev_and_is_pulled_in_by_sysinit(self):
        unit = UNIT.read_text()
        self.assertIn("Before=systemd-udevd.service systemd-udev-trigger.service", unit)
        self.assertIn("Before=systemd-modules-load.service", unit)
        self.assertIn("After=systemd-remount-fs.service ostree-remount.service", unit)
        self.assertIn("ExecStart=/usr/libexec/luminusos/nvidia-select\n", unit)
        wants = UNIT.parent / "sysinit.target.wants" / UNIT.name
        self.assertEqual(wants.resolve(), UNIT.resolve())
        self.assertFalse((SYSTEM / "usr/lib/systemd/system-generators").exists())

    def test_updatectl_enable_selects_nvidia(self):
        self.dropin("yes")
        result = self.run_select()
        self.assert_selected()
        self.assertEqual(result.stderr, "")

    def test_disabled_by_default_and_removes_stale_conf(self):
        self.modprobe_dir.mkdir()
        self.conf.write_text("blacklist nouveau\n")
        self.run_select()
        self.assertFalse(self.conf.exists())
        self.assertFalse(self.migrated.exists())

    def pin_dropins(self):
        return sorted((self.host / "run/sysupdate.d").glob("*/50-luminusos-pin.conf"))

    def test_a_pin_is_protected_from_updatectl(self):
        self.write(
            "usr/lib/sysupdate.d/50-nvidia-driver-a.transfer",
            "[Transfer]\nFeatures=nvidia-driver\n",
        )
        self.write(
            "usr/lib/sysupdate.d/50-nvidia-driver-tools.transfer",
            "[Transfer]\nFeatures=nvidia-driver-tools\n",
        )
        self.write("usr/lib/sysupdate.d/50-other.transfer", "[Transfer]\n")
        self.write("etc/luminusos/nvidia-driver.pin", "rev_620.70.06-1\n")
        self.run_select()
        found = self.pin_dropins()
        self.assertEqual(
            [p.parent.name for p in found], ["50-nvidia-driver-a.transfer.d"]
        )
        self.assertEqual(
            found[0].read_text(), "[Transfer]\nProtectVersion=620.70.06-1\n"
        )

    def test_an_invalid_pin_writes_nothing(self):
        self.write(
            "usr/lib/sysupdate.d/50-nvidia-driver-a.transfer",
            "[Transfer]\nFeatures=nvidia-driver\n",
        )
        for content in ("", "620.70.06-1\n", "rev_620.70.06-1 *\n"):
            with self.subTest(content=content):
                self.write("etc/luminusos/nvidia-driver.pin", content)
                self.run_select()
                self.assertEqual(self.pin_dropins(), [])

    def test_feature_precedence_follows_sysupdate(self):
        for dropins, enabled in (
            ((("yes", "etc", "50-a.conf"),), True),
            ((("yes", "run", "50-a.conf"),), True),
            ((("yes", "usr/lib", "50-a.conf"), ("no", "etc", "50-a.conf")), False),
            ((("no", "usr/lib", "50-a.conf"), ("yes", "run", "50-a.conf")), True),
            ((("yes", "etc", "10-a.conf"), ("no", "usr/lib", "90-b.conf")), False),
            ((("yes", "etc", "10-a.conf"), ("maybe", "etc", "90-b.conf")), True),
        ):
            with self.subTest(dropins=dropins):
                for path in self.host.rglob("*.conf"):
                    path.unlink()
                for value, base, name in dropins:
                    self.dropin(value, base, name)
                self.run_select()
                self.assertEqual(self.conf.exists(), enabled)

    def test_feature_file_override_and_mask(self):
        self.write("etc/sysupdate.d/nvidia-driver.feature", "[Feature]\nEnabled=yes\n")
        self.run_select()
        self.assert_selected()
        override = self.host / "etc/sysupdate.d/nvidia-driver.feature"
        override.unlink()
        override.symlink_to("/dev/null")
        self.dropin("yes")
        self.run_select()
        self.assertFalse(self.conf.exists())

    def test_image_without_the_feature_keeps_nouveau(self):
        self.feature.unlink()
        self.legacy("yes")
        self.run_select("quiet luminusos.nvidia=1\n")
        self.assertFalse(self.conf.exists())
        self.assertTrue((self.component / "50-enabled.conf").exists())
        self.assertFalse(self.migrated.exists())

    def test_component_opt_in_migrates_to_updatectl(self):
        for value, word, enabled in (("yes", "yes", True), ("off", "no", False)):
            with self.subTest(value=value):
                self.migrated.unlink(missing_ok=True)
                self.legacy(value)
                result = self.run_select()
                self.assertEqual(self.conf.exists(), enabled)
                self.assertEqual(
                    self.migrated.read_text(), f"[Feature]\nEnabled={word}\n"
                )
                self.assertEqual(stat.S_IMODE(self.migrated.stat().st_mode), 0o644)
                self.assertFalse(self.component.exists())
                self.assertIn("migrated", result.stderr)

    def test_updatectl_choice_wins_over_legacy_opt_in(self):
        self.dropin("no")
        self.legacy("yes")
        result = self.run_select("quiet luminusos.nvidia=1\n")
        self.assertFalse(self.conf.exists())
        self.assertEqual(self.migrated.read_text(), "[Feature]\nEnabled=no\n")
        self.assertEqual(result.stderr, "")

    def test_unsaved_migration_still_honors_the_opt_in(self):
        self.legacy("yes")
        self.dropins.parent.parent.mkdir(parents=True, exist_ok=True)
        self.dropins.parent.write_text("not a directory")
        result = self.run_select()
        self.assert_selected()
        self.assertIn("cannot migrate", result.stderr)
        self.assertTrue((self.component / "50-enabled.conf").exists())

    def test_component_disable_overrides_the_kernel_argument(self):
        self.legacy("no")
        self.run_select("quiet luminusos.nvidia=1\n")
        self.assertFalse(self.conf.exists())
        self.assertEqual(self.migrated.read_text(), "[Feature]\nEnabled=no\n")

    def test_component_without_a_valid_value_is_not_migrated(self):
        for value in ("", "maybe"):
            with self.subTest(value=value):
                self.legacy(value)
                result = self.run_select("quiet luminusos.nvidia=1\n")
                self.assertFalse(self.conf.exists())
                self.assertFalse(self.migrated.exists())
                self.assertIn("no valid Enabled=", result.stderr)

    def test_legacy_kernel_argument_migrates_once(self):
        for cmdline, enabled in (
            ('quiet other="foo luminusos.nvidia=1 bar"', False),
            ("quiet\tluminusos.nvidia=1\tsplash", True),
            ("quiet\nluminusos.nvidia=1\rsplash", True),
            ("luminusos.nvidia=1 quiet", True),
            ("quiet luminusos.nvidia=1", True),
            ("xluminusos.nvidia=1", False),
            ("luminusos.nvidia=10", False),
            ('luminusos.nvidia="1"', False),
            ('"luminusos.nvidia=1"', False),
            ('other="foo luminusos.nvidia=1', False),
        ):
            with self.subTest(cmdline=cmdline):
                self.migrated.unlink(missing_ok=True)
                self.run_select(cmdline + "\n")
                self.assertEqual(self.conf.exists(), enabled)
                self.assertEqual(self.migrated.exists(), enabled)

    def test_safe_mode_overrides_every_trigger(self):
        self.dropin("yes")
        self.modprobe_dir.mkdir()
        self.conf.write_text("blacklist nouveau\n")
        self.run_select("quiet luminusos.nvidia=1 luminusos.safe-mode=1\n")
        self.assertFalse(self.conf.exists())

    def test_directory_and_file_get_the_policy_label(self):
        script = SELECT.read_text()
        self.assertIn('mkdir -Z -m 0755 -- "$modprobe_dir"', script)
        self.assertLess(
            script.index('relabel "$modprobe_dir"'),
            script.index('mktemp "$modprobe_dir/'),
        )
        self.assertIn('relabel "$conf_path"', script)

    def test_output_path_is_the_activator_default(self):
        script = SELECT.read_text()
        directory = re.search(r"NVIDIA_MODPROBE_DIR:-([^}]+)}", script).group(1)
        name = re.search(r"conf_path=\$modprobe_dir/(\S+)", script).group(1)
        activator = runpy.run_path(str(SYSTEM / ACTIVATOR))
        self.assertEqual(f"{directory}/{name}", activator["DEFAULT_MODPROBE_CONF"])

    def test_symlink_modprobe_dir_is_rejected(self):
        self.dropin("yes")
        real = self.root / "real"
        real.mkdir()
        self.modprobe_dir.symlink_to(real, target_is_directory=True)
        result = self.run_select(returncode=1)
        self.assertIn("failed", result.stderr)
        self.assertEqual(list(real.iterdir()), [])


class InitramfsContentTests(unittest.TestCase):
    def test_dracut_omits_nouveau(self):
        result = subprocess.run(
            [
                "bash",
                "-c",
                'omit_drivers=; source "$1"; echo "$omit_drivers"',
                "test",
                str(DRACUT_DROPIN),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(result.stdout.split(), ["nouveau"])

    def test_initrd_carries_no_nvidia_module(self):
        self.assertFalse(
            (SYSTEM / "usr/lib/dracut/modules.d/95luminus-nvidia").exists()
        )

    def test_image_builds_assert_the_initramfs_and_the_select_unit(self):
        for name in ("Containerfile", "Containerfile.private-kernel"):
            with self.subTest(name=name):
                recipe = (ROOT / "editions/workstation" / name).read_text()
                verify = recipe[recipe.rindex("RUN set -eux") :]
                self.assertIn(
                    'initrd_files="$(lsinitrd /usr/lib/modules/*/initramfs.img)"',
                    verify,
                )
                self.assertIn("grep -q '/nouveau\\.ko'", verify)
                self.assertIn(
                    "sysinit.target.wants/luminusos-nvidia-select.service", verify
                )

    def test_initramfs_rebuild_sees_dropin(self):
        containerfile = (ROOT / "editions/workstation/Containerfile").read_text()
        rebuild = containerfile.index("/scripts/rebuild-initramfs.py")
        self.assertGreater(
            rebuild, containerfile.index("COPY editions/workstation/files/system/ /")
        )
        self.assertGreater(rebuild, containerfile.index("gnome-shell \\\n"))
        self.assertGreater(rebuild, containerfile.index("isolated_feature_keyring"))
        private = (
            ROOT / "editions/workstation/Containerfile.private-kernel"
        ).read_text()
        self.assertLess(
            private.index(str(DRACUT_DROPIN.relative_to(ROOT))),
            private.index(
                "/scripts/rebuild-initramfs.py",
                private.index("COPY editions/workstation/files/system/etc/plymouth"),
            ),
        )


if __name__ == "__main__":
    unittest.main()
