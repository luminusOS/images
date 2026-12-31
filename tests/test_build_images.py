import argparse
import importlib.util
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
SPEC = importlib.util.spec_from_file_location(
    "build_images", ROOT / "tools/build-images.py"
)
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)


def args():
    return argparse.Namespace(
        base="fedora@sha256:abc",
        fedora="45",
        tag="testing-45.20261105",
        version="45.20261105",
        name="LuminusOS",
        pretty="Luminus OS",
        core="localhost/luminusos:tag",
        workstation="localhost/luminusos-workstation:tag",
        installer="localhost/luminusos-workstation:tag-iso",
        target="ghcr.io/luminusos/luminusos-workstation:testing-45",
        sirius_version="1.0.4",
        sirius_rpm_version="1.0.3",
        skip_flatpaks="0",
        force_core="0",
    )


class BuildImageTests(unittest.TestCase):
    def test_core_build_squashes_and_writes_stamp(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(build, "test_directory", return_value=Path(tmp)),
            patch.object(build, "stamp", return_value="stamp"),
            patch.object(build, "run") as run,
        ):
            build.core(args())
            self.assertIn("distro_version=45.20261105", run.call_args_list[0].args[0])
            self.assertIn("tools/squash-image.py", run.call_args_list[1].args[0])
            self.assertEqual((Path(tmp) / "last-core-stamp").read_text(), "stamp\n")

    def test_installer_refuses_unowned_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            payload = directory / "payload.oci"
            payload.mkdir()
            (payload / "unrelated").write_text("safe")
            with (
                patch.object(build, "test_directory", return_value=directory),
                patch.object(build.subprocess, "run") as inspect,
                patch.object(build, "run") as run,
            ):
                inspect.return_value.returncode = 0
                with self.assertRaises(ValueError):
                    build.installer(args())
                run.assert_not_called()
            self.assertEqual((payload / "unrelated").read_text(), "safe")

    def test_install_refuses_unowned_disk_before_packaging(self):
        spec = importlib.util.spec_from_file_location(
            "install_qemu", ROOT / "tools/install-qemu.py"
        )
        install = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(install)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "shared").mkdir()
            (root / "shared/bootc-image-builder.toml").touch()
            (root / ".test").mkdir()
            disk = root / ".test/install-disk.qcow2"
            disk.write_bytes(b"keep")
            with (
                patch.object(install, "ROOT", root),
                patch.object(sys, "argv", ["install-qemu.py", "localhost/image:tag"]),
                patch.object(install, "run") as run,
                self.assertRaises(ValueError),
            ):
                install.main()
            run.assert_not_called()
            self.assertEqual(disk.read_bytes(), b"keep")

    def test_install_stages_the_disk_and_preserves_the_previous_one_on_failure(self):
        spec = importlib.util.spec_from_file_location(
            "install_qemu", ROOT / "tools/install-qemu.py"
        )
        install = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(install)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "shared/bootc-image-builder.toml"
            config.parent.mkdir()
            config.touch()
            disk = root / ".test/install-disk.qcow2"
            disk.parent.mkdir()
            disk.write_bytes(b"original")
            marker = disk.parent / ".install-disk-owned"
            install.record_owned_file(disk, marker, "luminusos-install-disk")
            source = "localhost/luminusos-workstation:development"
            target = "ghcr.io/luminusos/luminusos-workstation:testing-45"
            outcome = "busy"

            def run(command):
                if command[:2] == ["sudo", "chown"]:
                    return
                if command[0] == "qemu-img":
                    self.assertEqual(command[1:4], ["check", "-f", "qcow2"])
                    self.assertEqual(Path(command[4]).name, disk.name)
                    self.assertNotEqual(Path(command[4]), disk)
                    if outcome == "truncated":
                        raise subprocess.CalledProcessError(1, command)
                    return
                self.assertEqual(Path(command[1]).name, "package-artifact.py")
                self.assertEqual(command[2:4], ["qcow2", source])
                self.assertEqual(command[command.index("--blueprint") + 1], str(config))
                self.assertEqual(
                    command[command.index("--bootc-target-ref") + 1], target
                )
                self.assertEqual(disk.read_bytes(), b"original")
                result = Path(command[command.index("--output-dir") + 1]) / command[4]
                if outcome == "symlink":
                    result.symlink_to(config)
                elif outcome == "truncated":
                    result.write_bytes(b"QFI\xfb")
                else:
                    result.write_bytes(b"QFI\xfb" + b"\0" * 100)
                if outcome == "failure":
                    raise subprocess.CalledProcessError(1, command)

            with (
                patch.object(install, "ROOT", root),
                patch.dict(os.environ, {"IMAGES_TARGET": target}),
                patch.object(sys, "argv", ["install-qemu.py", source]),
                patch.object(install, "run", side_effect=run) as launcher,
            ):
                from qemu_security import locked_state, state_path

                with (
                    locked_state(state_path(disk.parent, disk)),
                    self.assertRaisesRegex(ValueError, "already in use"),
                ):
                    install.main()
                launcher.assert_not_called()
                for outcome in ("failure", "symlink", "truncated"):
                    with (
                        self.subTest(outcome=outcome),
                        self.assertRaises((subprocess.CalledProcessError, ValueError)),
                    ):
                        install.main()
                    self.assertEqual(disk.read_bytes(), b"original")
                    self.assertTrue(
                        install.is_owned_file(disk, marker, "luminusos-install-disk")
                    )
                outcome = "success"
                replace = Path.replace
                for destination in (disk, marker):

                    def interrupt_after(src, dst, *, stop=destination):
                        replace(src, dst)
                        if dst == stop:
                            signal.raise_signal(signal.SIGINT)

                    with (
                        self.subTest(interruption=destination.name),
                        patch.object(Path, "replace", interrupt_after),
                        self.assertRaises(KeyboardInterrupt),
                    ):
                        install.main()
                    self.assertEqual(disk.read_bytes(), b"original")
                    self.assertTrue(
                        install.is_owned_file(disk, marker, "luminusos-install-disk")
                    )
                install.main()
                self.assertTrue(disk.read_bytes().startswith(b"QFI\xfb"))
                self.assertTrue(
                    install.is_owned_file(disk, marker, "luminusos-install-disk")
                )
                self.assertEqual(
                    set(disk.parent.iterdir()), {disk, marker, disk.parent / "qemu-vms"}
                )
                disk.unlink()
                marker.write_bytes(b"foreign data")
                launcher.reset_mock()
                with self.assertRaisesRegex(ValueError, "orphan"):
                    install.main()
                launcher.assert_not_called()
                self.assertEqual(marker.read_bytes(), b"foreign data")


if __name__ == "__main__":
    unittest.main()
