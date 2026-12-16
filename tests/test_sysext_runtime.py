"""Unit tests for the shipped hardware-feature runtime that need no VM."""

import contextlib
import importlib.machinery
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNTIME = os.path.join(
    ROOT, "editions/workstation/files/system/usr/libexec/luminusos/sysext"
)


def load():
    loader = importlib.machinery.SourceFileLoader("luminusos_sysext", RUNTIME)
    mod = importlib.util.module_from_spec(
        importlib.util.spec_from_loader(loader.name, loader)
    )
    loader.exec_module(mod)
    return mod


def staged(version):
    return {"version": version, "digest": "sha256:" + version[-1] * 64}


def superseded_staged_build_stops_pulling(tmp):
    m = load()
    m.RUN = tmp
    old, new = staged("45.1"), staged("45.2")
    status = {"current": old}
    pulls = []

    def pull_one(cfg, unit_cg, ident, fid, entry):
        pulls.append((ident["version"], fid))
        status["current"] = new
        txdir = tempfile.mkdtemp(dir=tmp)
        path = os.path.join(txdir, "f.raw")
        Path(path).touch()
        return "tx", txdir, os.path.join(tmp, "nocg"), path, False

    m.pull_one = pull_one
    m.flock = lambda *a, **k: contextlib.nullcontext()
    m.reap_incoming = lambda: None
    m.pending_features = lambda ident, repair: (["a", "b"], None)
    m.fetch_descriptor = lambda cfg, ident, work: {
        "features": {f: {"expanded_budget_mib": 1} for f in ("a", "b")}
    }
    m.admission_ok = lambda cfg, budget: None
    m.count_builds = lambda: 0
    m.try_bootc_status = lambda: {"status": {"staged": status["current"]}}
    m.target_identity = lambda st, which: st["status"]["staged"]
    m.read_selection = lambda: ["a", "b"]
    m.commit = Mock()
    m.fsync_path = lambda p: None
    m.log = lambda msg: None
    m.note_failure = lambda msg: None
    cfg = {"max_builds": 4}
    rc = m.reconcile(cfg, "cg", old, ["a", "b"], "staged")
    return rc, pulls, m.commit


class SysextRuntimeTests(unittest.TestCase):
    def test_snapd_status_reports_actual_socket_and_selection(self):
        runtime = load()
        runtime.read_selection = list
        runtime.discovery = list
        runtime.merged_managed = set
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            runtime.SNAPD_FEATURE = path / "snapd.feature"
            runtime.SNAPD_FEATURE.touch()
            runtime.SNAPD_SOCKET = path / "snapd.socket"
            runtime.SNAPD_IMAGE = path / "luminusos-snapd.raw"
            runtime.MARKER = path / "marker"
            runtime.STATUS = path / "status"
            runtime.CONFLICTS = path / "conflicts"
            runtime.INVALID = path / "invalid"
            with patch.object(runtime.subprocess, "run") as call:
                call.return_value.stdout = '{"id":"snapd","enabled":false}'
                self.assertEqual(runtime.snapd_status(), "disabled")
                call.return_value.stdout = '{"id":"snapd","enabled":true}'
                self.assertEqual(runtime.snapd_status(), "pending")
                runtime.SNAPD_IMAGE.touch()
                runtime.SNAPD_SOCKET.touch()
                with patch("builtins.print") as show:
                    self.assertEqual(runtime.features_cli(["list"]), 0)
                    self.assertIn("snapd\tactive", show.call_args.args[0])
                    self.assertEqual(runtime.features_cli(["status"]), 0)
                    self.assertEqual(show.call_args.args[0], "snapd\tactive")
                call.return_value.stdout = '{"id":"snapd","enabled":false}'
                self.assertEqual(runtime.snapd_status(), "pending removal")
                call.return_value.stdout = '{"id":"other","enabled":true}'
                self.assertEqual(runtime.snapd_status(), "unknown")
                call.side_effect = OSError()
                self.assertEqual(runtime.snapd_status(), "unknown")

    def test_snapd_selection_does_not_request_a_driver_update(self):
        runtime = load()
        with tempfile.TemporaryDirectory() as tmp:
            selection = Path(tmp) / "snapd.feature"
            runtime.SNAPD_FEATURE = str(selection)
            with patch.object(runtime.subprocess, "run") as call:
                self.assertEqual(runtime.features_cli(["enable", "snapd"]), 2)
                call.assert_not_called()
                selection.touch()
                for action in ("enable", "disable"):
                    self.assertEqual(runtime.features_cli([action, "snapd"]), 0)
                    self.assertEqual(
                        call.call_args_list[-2].args[0], ["updatectl", action, "snapd"]
                    )
                    self.assertEqual(
                        call.call_args.args[0],
                        ["systemctl", "start", "luminusos-snapd.service"],
                    )

    def test_superseded_staged_build_stops_pulling(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, pulls, commit = superseded_staged_build_stops_pulling(tmp)
        self.assertEqual(rc, 0)
        self.assertEqual(pulls, [("45.1", "a")])
        commit.assert_not_called()
