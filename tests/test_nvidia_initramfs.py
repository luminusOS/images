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


class RealRootSelectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.component = self.root / "sysupdate.nvidia.component.d"
        self.component.mkdir()
        self.marker = self.root / "enabled"
        self.modprobe_dir = self.root / "modprobe.d"
        self.conf = self.modprobe_dir / "luminusos-nvidia.conf"

    def dropin(self, text, name="50-enabled.conf"):
        (self.component / name).write_text(text)

    def enable(self, value="yes"):
        self.dropin(f"[Component]\nEnabled={value}\n")

    def run_select(self, cmdline="quiet\n", returncode=0):
        (self.root / "cmdline").write_text(cmdline)
        env = os.environ | {
            "NVIDIA_CMDLINE_PATH": str(self.root / "cmdline"),
            "NVIDIA_COMPONENT_DIR": str(self.component),
            "NVIDIA_MARKER": str(self.marker),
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
        self.assertIn("ExecStart=/usr/libexec/luminusos/nvidia-select\n", unit)
        wants = UNIT.parent / "sysinit.target.wants" / UNIT.name
        self.assertEqual(wants.resolve(), UNIT.resolve())
        self.assertFalse((SYSTEM / "usr/lib/systemd/system-generators").exists())

    def test_component_dropin_enables_without_kernel_argument(self):
        self.enable()
        result = self.run_select()
        self.assert_selected()
        self.assertEqual(result.stderr, "")

    def test_disabled_by_default_and_removes_stale_conf(self):
        self.modprobe_dir.mkdir()
        self.conf.write_text("blacklist nouveau\n")
        self.run_select()
        self.assertFalse(self.conf.exists())

    def test_explicit_disable_overrides_legacy_triggers(self):
        self.enable("no")
        self.marker.touch()
        result = self.run_select("quiet luminusos.nvidia=1\n")
        self.assertFalse(self.conf.exists())
        self.assertEqual(result.stderr, "")

    def test_dropin_parsing(self):
        for files, enabled in (
            ({"a.conf": "[Component]\nEnabled=true\n"}, True),
            ({"a.conf": "[Component]\n  Enabled = On  \n"}, True),
            ({"a.conf": "[Component]\nEnabled=yes\nEnabled=no\n"}, False),
            (
                {
                    "10-a.conf": "[Component]\nEnabled=no\n",
                    "50-b.conf": "[Component]\nEnabled=yes",
                },
                True,
            ),
            (
                {
                    "50-a.conf": "[Component]\nEnabled=yes\n",
                    "90-b.conf": "[Component]\nEnabled=no\n",
                },
                False,
            ),
            (
                {
                    "50-a.conf": "[Component]\nEnabled=yes\n",
                    "90-b.conf": "[Component]\nEnabled=maybe\n",
                },
                True,
            ),
            ({"a.disabled": "[Component]\nEnabled=yes\n"}, False),
        ):
            with self.subTest(files=files):
                for path in self.component.iterdir():
                    path.unlink()
                for name, text in files.items():
                    self.dropin(text, name)
                self.run_select()
                self.assertEqual(self.conf.exists(), enabled)

    def test_dropin_without_a_valid_value_selects_nouveau_over_the_karg(self):
        for text in (
            "",
            "[Component]\n",
            "[Component]\nEnabled=maybe\n",
            "[Component]\nEnabled=\n",
            "Enabled=yes\n",
            "# [Component]\n[Other]\nEnabled=yes\n",
            "[Component]\n#Enabled=yes\n;Enabled=yes\n",
        ):
            with self.subTest(text=text):
                self.dropin(text)
                result = self.run_select("quiet luminusos.nvidia=1\n")
                self.assertFalse(self.conf.exists())
                self.assertIn("no valid Enabled=", result.stderr)

    def test_legacy_kernel_argument_migrates_and_logs_deprecation(self):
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
                result = self.run_select(cmdline + "\n")
                self.assertEqual(self.conf.exists(), enabled)
                self.assertEqual("deprecated" in result.stderr, enabled)

    def test_var_marker_alone_does_not_select_nvidia(self):
        self.marker.touch()
        result = self.run_select()
        self.assertFalse(self.conf.exists())
        self.assertEqual(result.stderr, "")

    def test_safe_mode_overrides_every_trigger(self):
        self.enable()
        self.marker.touch()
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
        self.enable()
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
