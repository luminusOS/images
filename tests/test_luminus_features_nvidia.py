import contextlib
import importlib.machinery
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "editions/workstation/files/system/usr/libexec/luminusos/sysext"


def load():
    loader = importlib.machinery.SourceFileLoader("features_nvidia", str(PROGRAM))
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_loader(loader.name, loader)
    )
    loader.exec_module(module)
    return module


class NvidiaFeaturesTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.module = load()
        self.module.discovery = lambda: [
            {"id": "dummy", "suggested": True, "description": "Dummy"}
        ]
        self.module.read_selection = list
        self.module.MARKER = str(Path(temp.name) / "activated")
        self.feature = Path(temp.name) / "nvidia-driver.feature"
        self.feature.touch()
        self.module.NVIDIA_FEATURE = str(self.feature)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.module.features_cli(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_list_no_longer_manages_nvidia(self):
        code, out, _ = self.run_cli("list")
        self.assertEqual(code, 0)
        self.assertEqual(out, "dummy\tdisabled suggested\tDummy\n")

    def test_nvidia_requests_point_to_updatectl(self):
        for command in ("enable", "disable"):
            with self.subTest(command=command):
                code, _, err = self.run_cli(command, "nvidia")
                self.assertEqual(code, 2)
                self.assertIn(f"sudo updatectl {command} nvidia-driver --now", err)

    def test_images_without_the_feature_do_not_suggest_updatectl(self):
        self.feature.unlink()
        code, _, err = self.run_cli("enable", "nvidia")
        self.assertEqual(code, 2)
        self.assertIn("only available on testing images", err)
        self.assertNotIn("updatectl", err)


if __name__ == "__main__":
    unittest.main()
