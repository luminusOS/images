#!/usr/bin/env python3
import argparse
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

from qemu_common import is_owned_file, owned_file_identity, record_owned_file
from qemu_security import locked_state, state_path

ROOT = Path(__file__).resolve().parents[1]


def run(command):
    isolated = not sys.stdin.isatty()
    process = subprocess.Popen(command, start_new_session=isolated)
    try:
        code = process.wait()
    except BaseException:
        try:
            if isolated:
                os.killpg(process.pid, signal.SIGTERM)
            else:
                process.terminate()
            process.wait(timeout=10)
        except ProcessLookupError:
            process.wait()
        except subprocess.TimeoutExpired:
            if isolated:
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            process.wait()
        raise
    if code:
        raise subprocess.CalledProcessError(code, command)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    args = parser.parse_args()
    config = ROOT / "shared/bootc-image-builder.toml"
    if config.is_symlink() or not config.is_file():
        raise ValueError(
            f"Missing {config}; copy the example and set a test-user password or SSH key"
        )
    test_dir = ROOT / ".test"
    if test_dir.is_symlink():
        raise ValueError("refusing to use symlinked .test directory")
    test_dir.mkdir(exist_ok=True)
    disk = test_dir / "install-disk.qcow2"
    with locked_state(state_path(test_dir, disk)):
        install_disk(args.image, config, disk)
    print("Installation complete. Boot with: just qemu run")


def install_disk(image, config, disk):
    marker = disk.parent / ".install-disk-owned"
    label = "luminusos-install-disk"

    def current_disk():
        if (
            disk.is_symlink()
            or marker.is_symlink()
            or (marker.exists() and not marker.is_file())
        ):
            raise ValueError("invalid install disk or ownership marker")
        if not disk.exists():
            if marker.exists():
                raise ValueError(f"Refusing to overwrite orphan marker: {marker}")
            return None
        if not is_owned_file(disk, marker, label):
            raise ValueError(f"Refusing to replace unowned disk: {disk}")
        return owned_file_identity(disk, label)

    previous = current_disk()
    with tempfile.TemporaryDirectory(dir=disk.parent, prefix=".install-") as tmp:
        result = Path(tmp) / disk.name
        run(
            [
                sys.executable,
                str(ROOT / "tools/package-artifact.py"),
                "qcow2",
                image,
                result.name,
                "--output-dir",
                tmp,
                "--blueprint",
                str(config),
                "--bootc-target-ref",
                os.environ["IMAGES_TARGET"],
            ]
        )
        if result.is_symlink() or not result.is_file() or result.stat().st_nlink != 1:
            raise ValueError(f"Expected output disk not found: {result}")
        run(
            [
                "sudo",
                "chown",
                "--no-dereference",
                f"{os.getuid()}:{os.getgid()}",
                str(result),
            ]
        )
        with result.open("rb") as stream:
            if stream.read(4) != b"QFI\xfb":
                raise ValueError("image-builder did not produce a qcow2 disk")
        staged_marker = Path(tmp) / marker.name
        record_owned_file(result, staged_marker, label)
        if current_disk() != previous:
            raise ValueError("install disk changed during packaging")
        backup = Path(tmp) / "previous.qcow2"
        old_marker = Path(tmp) / "previous-marker"
        if previous:
            os.link(disk, backup)
            os.link(marker, old_marker)
        old_mask = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM}
        )
        try:
            result.replace(disk)
            staged_marker.replace(marker)
        except BaseException:
            if previous:
                os.replace(backup, disk)
                os.replace(old_marker, marker)
            else:
                if not result.exists():
                    disk.unlink(missing_ok=True)
                if not staged_marker.exists():
                    marker.unlink(missing_ok=True)
            raise
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)


if __name__ == "__main__":
    previous = signal.signal(
        signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt())
    )
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"install-qemu: {error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
    finally:
        signal.signal(signal.SIGTERM, previous)
