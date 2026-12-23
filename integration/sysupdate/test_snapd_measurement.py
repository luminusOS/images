import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "editions/workstation/snapd/root/usr/libexec/luminusos/snapd"


class SnapdMeasurementTests(unittest.TestCase):
    def test_nvidia_metadata_is_only_visible_in_the_merged_tree(self):
        probe = r"""
import subprocess
from pathlib import Path
from unittest import TestCase

import reconcile

Path("/usr/lib").mkdir(exist_ok=True)
Path("/usr/lib/os-release").touch()
Path("/usr/.systemd-sysext").mkdir()
Path("/usr/.systemd-sysext/extensions").write_text("luminus-nvidia\n")
metadata = Path("/merged/extension-release.d")
metadata.mkdir(parents=True)
Path("/merged/os-release").touch()
(metadata / "extension-release.luminus-nvidia").touch()
subprocess.run(["mount", "--bind", "/merged", "/usr/lib"], check=True)
reconcile.TOOLS = Path("/tmp")
Path("/tmp/cli.py").write_text('''
import sys
from pathlib import Path
root = Path(sys.argv[sys.argv.index("--root") + 1]) if "--root" in sys.argv else Path("/")
assert (root / "usr/lib/os-release").is_file()
assert not (root / "usr/lib/extension-release.d").exists()
assert Path("/usr/lib/extension-release.d/extension-release.luminus-nvidia").is_file()
Path(sys.argv[sys.argv.index("--output") + 1]).touch()
''')
request = Path("/tmp/request.json")
labels = Path("/tmp/labels.json")
reconcile.measure(request, labels)
assert labels.exists()
assert not Path("/tmp/base/usr").exists()
assert Path("/usr/lib/extension-release.d/extension-release.luminus-nvidia").is_file()
(metadata / "extension-release.luminusos-snapd").symlink_to("/missing")
with TestCase().assertRaisesRegex(ValueError, "conflicting snapd"):
    reconcile.measure(request, labels)
"""
        mounts = []
        for path in ("/usr/bin", "/usr/lib64"):
            mounts.extend(["--ro-bind", path, path])
        subprocess.run(
            [
                "bwrap",
                "--unshare-all",
                "--die-with-parent",
                "--uid",
                "0",
                "--gid",
                "0",
                "--cap-add",
                "CAP_SYS_ADMIN",
                *mounts,
                "--ro-bind",
                str(RUNTIME / "reconcile.py"),
                "/reconcile.py",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--symlink",
                "usr/bin",
                "/bin",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                "--chdir",
                "/",
                "--clearenv",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "/usr/bin/python3",
                "-B",
                "-",
            ],
            input=probe,
            text=True,
            check=True,
            timeout=20,
        )
