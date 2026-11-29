import importlib.util
import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "editions/workstation/private-kernel-guard.py"
spec = importlib.util.spec_from_file_location("private_kernel_guard", PATH)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

NAMES = (
    "kernel",
    "kernel-core",
    "kernel-modules",
    "kernel-modules-core",
    "kernel-modules-extra",
)
RELEASE = "7.3.6-300.fc45.x86_64"
ROWS = "".join(f"{name}|0|7.3.6|300.fc45|x86_64\n" for name in NAMES)


class GuardTests(unittest.TestCase):
    def result(self, stdout):
        return subprocess.CompletedProcess([], 0, stdout=stdout)

    def test_exact_set_passes(self):
        with patch.object(guard.subprocess, "run", return_value=self.result(ROWS)):
            guard.check_packages()

    def test_missing_duplicate_wrong_epoch_or_mixed_are_rejected(self):
        cases = [
            ROWS.replace(ROWS.splitlines(keepends=True)[0], ""),
            ROWS + ROWS.splitlines(keepends=True)[0],
            ROWS.replace("kernel|0|", "kernel|1|"),
            ROWS + "kernel-core|0|7.3.7|300.fc45|x86_64\n",
            ROWS + "kernel-debug|0|7.3.6|300.fc45|x86_64\n",
        ]
        for rows in cases:
            with (
                self.subTest(rows=rows),
                patch.object(guard.subprocess, "run", return_value=self.result(rows)),
                self.assertRaises(ValueError),
            ):
                guard.check_packages()

    def test_transaction_rechecks_and_does_not_run_if_precheck_fails(self):
        with (
            patch.object(guard, "selection", side_effect=ValueError),
            patch.object(guard.subprocess, "run") as run,
        ):
            with self.assertRaises(ValueError):
                guard.transaction(["dnf", "install", "x"])
            run.assert_not_called()
        with (
            patch.object(guard, "selection", side_effect=[None, ValueError]),
            patch.object(guard.subprocess, "run") as run,
        ):
            with self.assertRaises(ValueError):
                guard.transaction(["dnf", "install", "x"])
            self.assertEqual(run.call_count, 1)

    def test_transaction_orders_checks_around_mocked_command(self):
        events = []
        with (
            patch.object(
                guard, "selection", side_effect=lambda: events.append("check")
            ),
            patch.object(
                guard.subprocess,
                "run",
                side_effect=lambda *a, **kw: events.append("dnf"),
            ),
        ):
            guard.transaction(["dnf", "install", "x"])
        self.assertEqual(events, ["check", "dnf", "check"])

    def test_rpm_failure_is_not_ignored(self):
        with (
            patch.object(
                guard.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(1, "rpm"),
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            guard.check_packages()

    def test_selection_rejects_fallback_multiple_or_wrong_kernel(self):
        cases = [
            ([], [RELEASE]),
            ([{"version": RELEASE, "has_kernel": True}], [RELEASE, "old"]),
            ([{"version": "old", "has_kernel": True}], [RELEASE]),
            ([{"version": RELEASE, "has_kernel": True}] * 2, [RELEASE]),
        ]
        for entries, modules in cases:
            with (
                self.subTest(entries=entries, modules=modules),
                self.assertRaises(ValueError),
            ):
                guard.validate_selection(json.dumps(entries), modules)
        guard.validate_selection(
            json.dumps([{"version": RELEASE, "has_kernel": True}]), [RELEASE]
        )

    def test_private_recipe_guards_each_payload_install_and_rebuild(self):
        text = (ROOT / "editions/workstation/Containerfile.private-kernel").read_text()
        payload = text.split("FROM ${core_image}", 1)[1]
        installs = [line for line in payload.splitlines() if "dnf -y " in line]
        self.assertEqual(len(installs), 8)
        self.assertIn("/guard/private-kernel-guard.py bootstrap dnf", installs[0])
        for line in installs[1:]:
            self.assertIn("/guard/private-kernel-guard.py transaction dnf", line)
        self.assertIn(
            "/guard/private-kernel-guard.py selection && \\\n"
            "    env PYTHONHOME=/opt/python LD_LIBRARY_PATH=/opt/python/lib64 "
            "/opt/python/bin/python3 /scripts/rebuild-initramfs.py",
            payload,
        )


if __name__ == "__main__":
    unittest.main()
