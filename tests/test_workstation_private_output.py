import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SENTINEL = "private-kernel-guard-sentinel"


class PrivateOutputTests(unittest.TestCase):
    def test_private_commands_do_not_log_output_or_exception_details(self):
        script = r"""
import importlib.util, sys, traceback
from pathlib import Path
root, kind, outcome, captured, sentinel = sys.argv[1:]
path = Path(root) / '.github/scripts/workflow' / (
    'historical_workstation_executor.py' if kind == 'executor'
    else 'historical_workstation_export.py')
spec = importlib.util.spec_from_file_location('under_test', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
code = ("import sys,time; print(sys.argv[1],flush=True); "
        "print(sys.argv[1],file=sys.stderr,flush=True); "
        + ("time.sleep(2)" if outcome == 'timeout'
           else "sys.exit(" + ('1' if outcome == 'failure' else '0') + ")"))
argv = [sys.executable, '-c', code, sentinel]
if outcome == 'spawn':
    argv = ['/missing/' + sentinel]
try:
    if kind == 'executor':
        module.private_run(argv, check=True, capture_output=captured == 'yes',
                           text=True, timeout=0.2)
    else:
        module.run_command(argv, check=True, capture_output=captured == 'yes',
                           text=True, timeout=0.2)
except Exception as exc:
    assert sentinel not in repr(exc)
    assert exc.__context__ is None
    traceback.print_exception(exc)
    if outcome == 'success':
        raise
else:
    if outcome != 'success':
        raise RuntimeError('failure was not propagated')
"""
        for kind in ("executor", "export"):
            for outcome in ("success", "failure", "timeout", "spawn"):
                for captured in ("yes", "no"):
                    with self.subTest(kind=kind, outcome=outcome, captured=captured):
                        result = subprocess.run(
                            [
                                sys.executable,
                                "-c",
                                script,
                                str(ROOT),
                                kind,
                                outcome,
                                captured,
                                SENTINEL,
                            ],
                            capture_output=True,
                            text=True,
                            timeout=5,
                            check=False,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertNotIn(SENTINEL, result.stdout + result.stderr)
                        if outcome != "success":
                            self.assertIn("private command", result.stderr)


if __name__ == "__main__":
    unittest.main()
