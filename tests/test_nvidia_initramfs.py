import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = (
    ROOT / "editions/workstation/files/system/usr/lib/dracut/modules.d/95luminus-nvidia"
)
GENERATOR = (
    ROOT
    / "editions/workstation/files/system/usr/lib/systemd/system-generators/luminusos-nvidia-generator"
)


class EarlyBootGeneratorTests(unittest.TestCase):
    def run_generator(
        self,
        cmdline_text,
        modprobe_dir=None,
        *,
        missing_cmdline=False,
        in_initrd=True,
    ):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        cmdline = root / "cmdline"
        if not missing_cmdline:
            cmdline.write_text(cmdline_text)
        initrd_release = root / "initrd-release"
        if in_initrd:
            initrd_release.write_text("ID=fedora\n")
        target_dir = modprobe_dir or (root / "modprobe.d")
        env = os.environ | {
            "NVIDIA_INITRD_RELEASE": str(initrd_release),
            "NVIDIA_CMDLINE_PATH": str(cmdline),
            "NVIDIA_MODPROBE_DIR": str(target_dir),
        }
        result = subprocess.run(
            [str(GENERATOR), str(root), str(root), str(root)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return result, target_dir / "luminusos-nvidia.conf"

    def test_generator_is_executable_and_valid_shell(self):
        self.assertTrue(GENERATOR.is_file())
        self.assertTrue(os.access(GENERATOR, os.X_OK))
        subprocess.run(["bash", "-n", str(GENERATOR)], check=True)
        subprocess.run(["bash", "-n", str(MODULE / "module-setup.sh")], check=True)

    def test_module_installs_only_generator_without_heavy_runtime(self):
        result = subprocess.run(
            [
                "bash",
                "-c",
                'source "$1"; check',
                "test",
                str(MODULE / "module-setup.sh"),
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        setup = (MODULE / "module-setup.sh").read_text()
        self.assertIn(
            "/usr/lib/systemd/system-generators/luminusos-nvidia-generator", setup
        )
        for removed in (
            "python3",
            "gpg",
            "ostree",
            "probe-gate",
            "resolve-deployment",
            "nvidia-initramfs-run",
            "pre-udev",
            "pre-pivot",
        ):
            self.assertNotIn(removed, setup)
        self.assertEqual({p.name for p in MODULE.iterdir()}, {"module-setup.sh"})

    def test_initramfs_rebuild_after_overlay_and_desktop_packages(self):
        containerfile = (ROOT / "editions/workstation/Containerfile").read_text()
        rebuild = containerfile.index("/scripts/rebuild-initramfs.py")
        self.assertGreater(
            rebuild, containerfile.index("COPY editions/workstation/files/system/ /")
        )
        self.assertGreater(rebuild, containerfile.index("gnome-shell \\\n"))
        self.assertGreater(rebuild, containerfile.index("isolated_feature_keyring"))

    def test_kernel_token_boundaries_and_quotes(self):
        for cmdline, enabled in (
            ("quiet", False),
            ('quiet other="foo luminusos.nvidia=1 bar"', False),
            ("quiet\tluminusos.nvidia=1\tsplash", True),
            ("quiet\nluminusos.nvidia=1\rsplash", True),
            ("luminusos.nvidia=1 quiet", True),
            ("quiet luminusos.nvidia=1 splash", True),
            ("quiet luminusos.nvidia=1", True),
            ("xluminusos.nvidia=1", False),
            ("luminusos.nvidia=10", False),
            ('luminusos.nvidia="1"', False),
            ('"luminusos.nvidia=1"', False),
            ('other="foo luminusos.nvidia=1', False),
        ):
            with self.subTest(cmdline=cmdline):
                result, conf = self.run_generator(cmdline + "\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(conf.exists(), enabled)
                if enabled:
                    self.assertEqual(stat.S_IMODE(conf.stat().st_mode), 0o644)
                    self.assertEqual(
                        conf.read_text().splitlines(),
                        [
                            "blacklist nouveau",
                            "options nvidia_drm modeset=1",
                            "options nvidia NVreg_PreserveVideoMemoryAllocations=1",
                        ],
                    )

    def test_safe_mode_overrides_nvidia_and_removes_stale_conf(self):
        with tempfile.TemporaryDirectory() as directory:
            modprobe_dir = Path(directory) / "modprobe.d"
            modprobe_dir.mkdir()
            stale = modprobe_dir / "luminusos-nvidia.conf"
            stale.write_text("blacklist nouveau\n")
            result, conf = self.run_generator(
                "quiet luminusos.nvidia=1 luminusos.safe-mode=1\n",
                modprobe_dir=modprobe_dir,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(conf.exists())

    def test_real_root_skips_generator_without_resurrecting_blacklist(self):
        result, conf = self.run_generator("quiet luminusos.nvidia=1\n", in_initrd=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(conf.exists())

    def test_symlink_modprobe_dir_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            link = root / "link"
            link.symlink_to(real, target_is_directory=True)
            result, _ = self.run_generator(
                "quiet luminusos.nvidia=1\n", modprobe_dir=link
            )
            self.assertEqual(result.returncode, 0)
            self.assertIn("failed", result.stderr)
            self.assertEqual(list(real.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
