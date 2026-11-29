import importlib.util
import json
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "private_kernel_guard_r2",
    ROOT / "editions/workstation/private-kernel-guard.py",
)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

VERSION = "7.3.6-300.fc45.x86_64"
NAMES = (
    "kernel",
    "kernel-core",
    "kernel-modules",
    "kernel-modules-core",
    "kernel-modules-extra",
)
ROWS = "".join(f"{name}|0|7.3.6|300.fc45|x86_64\n" for name in NAMES)
FOUR = "".join(
    line
    for line in ROWS.splitlines(keepends=True)
    if not line.startswith("kernel-modules-extra|")
)
ENTRY = [{"version": VERSION, "has_kernel": True}]


class BootstrapTests(unittest.TestCase):
    def test_private_bootstrap_enables_local_package_signature_checks(self):
        containerfile = (
            ROOT / "editions/workstation/Containerfile.private-kernel"
        ).read_text()
        bootstrap = containerfile.split("private-kernel-guard.py bootstrap ", 1)[
            1
        ].split(" &&", 1)[0]
        self.assertIn("--setopt=localpkg_gpgcheck=1", bootstrap)

    def run_case(self, before, after, bootstrap=True):
        states = [before, after]
        calls = []
        self.calls = calls

        def run(command, **kwargs):
            calls.append(command[0])
            if command[0] == "dnf":
                states.pop(0)
                return subprocess.CompletedProcess(command, 0)
            if command[0] == "rpm":
                return subprocess.CompletedProcess(command, 0, stdout=states[0][0])
            if command[0] == "kernel-install":
                output = states[0][1]
                if isinstance(output, BaseException):
                    raise output
                return subprocess.CompletedProcess(
                    command, 0, stdout=json.dumps(output)
                )
            raise AssertionError(command)

        with (
            patch.object(guard.subprocess, "run", side_effect=run),
            patch.object(guard, "Path") as module_path,
        ):
            module_path.return_value.iterdir.side_effect = lambda: [
                SimpleNamespace(name=name) for name in states[0][2]
            ]
            if bootstrap:
                guard.bootstrap(["dnf", "install"])
            else:
                guard.transaction(["dnf", "install"])
        return calls

    def test_empty_bootstrap_then_exact_selected_kernel(self):
        calls = self.run_case(("", [], []), (ROWS, ENTRY, [VERSION]))
        self.assertEqual(
            calls, ["rpm", "kernel-install", "dnf", "rpm", "kernel-install"]
        )

    def test_installed_exact_bootstrap_is_also_permitted(self):
        self.run_case((ROWS, ENTRY, [VERSION]), (ROWS, ENTRY, [VERSION]))

    def test_four_exact_packages_require_pinned_selection_and_complete_poststate(self):
        calls = self.run_case((FOUR, ENTRY, [VERSION]), (ROWS, ENTRY, [VERSION]))
        self.assertEqual(
            calls, ["rpm", "kernel-install", "dnf", "rpm", "kernel-install"]
        )

    def test_four_packages_reject_invalid_selection_and_invalid_poststate(self):
        for entries, modules in (
            ([], [VERSION]),
            (ENTRY, []),
            (ENTRY * 2, [VERSION]),
            ([{"version": "old", "has_kernel": True}], [VERSION]),
            (FileNotFoundError("kernel-install"), [VERSION]),
        ):
            with (
                self.subTest(entries=entries, modules=modules),
                self.assertRaises((ValueError, FileNotFoundError)),
            ):
                self.run_case((FOUR, entries, modules), (ROWS, ENTRY, [VERSION]))
            self.assertNotIn("dnf", self.calls)
        with self.assertRaises(ValueError):
            self.run_case((FOUR, ENTRY, [VERSION]), (FOUR, ENTRY, [VERSION]))

    def test_later_transaction_rejects_four_packages(self):
        with self.assertRaises(ValueError):
            self.run_case((FOUR, ENTRY, [VERSION]), (ROWS, ENTRY, [VERSION]), False)
        self.assertNotIn("dnf", self.calls)

    def test_other_incomplete_duplicate_mixed_and_extra_sets_are_rejected(self):
        for rows in (
            ROWS.replace(ROWS.splitlines(keepends=True)[0], ""),
            FOUR + FOUR.splitlines(keepends=True)[0],
            FOUR.replace("|7.3.6|", "|7.3.7|", 1),
            FOUR + "kernel-debug|0|7.3.6|300.fc45|x86_64\n",
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.run_case((rows, ENTRY, [VERSION]), (ROWS, ENTRY, [VERSION]))
            self.assertNotIn("dnf", self.calls)

    def test_bootstrap_rejects_nonempty_or_unknown_selection_without_dnf(self):
        for before in (
            ("", ENTRY, []),
            ("", [], [VERSION]),
            ("", FileNotFoundError("kernel-install"), []),
            (ROWS.splitlines(keepends=True)[0], [], []),
        ):
            with (
                self.subTest(before=before),
                self.assertRaises((ValueError, FileNotFoundError)),
            ):
                self.run_case(before, (ROWS, ENTRY, [VERSION]))
            self.assertNotIn("dnf", self.calls)

    def test_bootstrap_rejects_wrong_post_selection(self):
        with self.assertRaises(ValueError):
            self.run_case(("", [], []), (ROWS, [], [VERSION]))

    def test_bootstrap_rejects_partial_post_inventory(self):
        with self.assertRaises(ValueError):
            self.run_case(
                ("", [], []), (ROWS.splitlines(keepends=True)[0], ENTRY, [VERSION])
            )

    def test_later_transaction_rejects_wrong_selection_before_or_after(self):
        with self.assertRaises(ValueError):
            self.run_case((ROWS, [], [VERSION]), (ROWS, ENTRY, [VERSION]), False)
        self.assertNotIn("dnf", self.calls)
        with self.assertRaises(ValueError):
            self.run_case((ROWS, ENTRY, [VERSION]), (ROWS, [], [VERSION]), False)


if __name__ == "__main__":
    unittest.main()
