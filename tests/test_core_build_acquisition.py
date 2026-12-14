import contextlib
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from test_oci_layout import base_metadata_fixture
from test_release_pipeline import core_oci_sample

MODULE = (
    Path(__file__).resolve().parents[1]
    / ".github/scripts/workflow/core_build_acquisition.py"
)
if MODULE.exists():
    spec = importlib.util.spec_from_file_location("core_build_acquisition", MODULE)
    acquisition = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(acquisition)
else:
    acquisition = None

BASE = "repos/luminusOS/images/actions/"
SOURCE = "a" * 40
JOB_NAME = "Validate image builds / Build core image"


class Fixture:
    def __init__(self):
        self.calls = []
        self.counts = {}
        self.after = {}
        self.files, self.digest = core_oci_sample()
        repo = {"id": 1118572971, "full_name": "luminusOS/images"}
        self.run = {
            "id": 12,
            "run_attempt": 1,
            "head_sha": SOURCE,
            "head_branch": "pr-branch",
            "path": ".github/workflows/build-containers.yml",
            "repository": repo,
            "head_repository": repo.copy(),
            "status": "completed",
            "conclusion": "success",
            "event": "pull_request",
        }
        self.steps = [
            {
                "number": n,
                "name": name,
                "status": "completed",
                "conclusion": "success",
                "started_at": f"2026-11-11T20:10:{n * 10:02}Z",
                "completed_at": f"2026-11-11T20:10:{n * 10 + 5:02}Z",
            }
            for n, name in enumerate(
                (
                    "Build core",
                    "Export built core OCI layout",
                    "Upload built core OCI layout",
                ),
                1,
            )
        ]
        self.job = {
            "id": 90,
            "run_id": 12,
            "run_attempt": 1,
            "head_sha": SOURCE,
            "name": JOB_NAME,
            "status": "completed",
            "conclusion": "success",
            "steps": self.steps,
        }
        self.pages = [{"total_count": 1, "jobs": [self.job]}]
        self.artifact = {
            "id": 10,
            "name": "core-oci",
            "expired": False,
            "expires_at": "2099-01-01T00:00:00Z",
            "workflow_run": {
                "id": 12,
                "repository_id": 1118572971,
                "head_repository_id": 1118572971,
                "head_sha": SOURCE,
                "head_branch": "pr-branch",
            },
        }
        self.export = (
            "\ufeff2026-11-11T20:10:20.1Z ##[group]Run export\n"
            "2026-11-11T20:10:20.2Z \x1b[36;1mexport command\x1b[0m\n"
            "2026-11-11T20:10:20.3Z ##[endgroup]\n"
            "2026-11-11T20:10:21.1Z "
            + json.dumps(
                {
                    "manifest_digest": self.digest,
                    "skopeo_version": "skopeo version 1.21.0-dev",
                }
            )
            + "\n"
        ).encode()
        self.repack()

    def repack(self, entries=None):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for name, raw in self.files.items() if entries is None else entries:
                archive.writestr(name, raw)
        self.archive = stream.getvalue()
        self.artifact.update(
            size_in_bytes=len(self.archive),
            digest="sha256:" + hashlib.sha256(self.archive).hexdigest(),
        )
        self.upload = (
            "\ufeff2026-11-11T20:10:31.1Z SHA256 digest of uploaded artifact zip is "
            + self.artifact["digest"][7:]
            + "\n"
            "2026-11-11T20:10:31.2Z Artifact core-oci successfully finalized. Artifact ID 10\n"
            f"2026-11-11T20:10:32.1Z Artifact core-oci has been successfully uploaded! Final size is {len(self.archive)} bytes. Artifact ID is 10\n"
        ).encode()

    def stream(self, endpoint, limit, deadline):
        self.calls.append(endpoint)
        self.counts[endpoint] = self.counts.get(endpoint, 0) + 1
        if self.counts[endpoint] > 1 and endpoint in self.after:
            value = self.after[endpoint]
        elif endpoint == BASE + "runs/12":
            value = self.run
        elif endpoint.startswith(BASE + "runs/12/attempts/1/jobs?per_page=100&page="):
            page = int(endpoint.rsplit("=", 1)[1])
            value = (
                self.pages[page - 1]
                if page <= len(self.pages)
                else {"total_count": 1, "jobs": []}
            )
        elif endpoint == BASE + "artifacts/10":
            value = self.artifact
        elif endpoint == BASE + "artifacts/10/zip":
            value = self.archive
        elif endpoint == BASE + f"jobs/90/steps/{self.steps[1]['number']}/logs":
            value = self.export
        elif endpoint == BASE + f"jobs/90/steps/{self.steps[2]['number']}/logs":
            value = self.upload
        else:
            raise AssertionError("unexpected endpoint: " + endpoint)
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        for offset in range(0, len(raw), 127):
            yield raw[offset : offset + 127]


class AcquisitionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name) / "acquired"
        self.fixture = Fixture()
        self.failure_index = 0

    def acquire(self, **pins):
        self.assertIsNotNone(
            acquisition, "local acquisition adapter is not implemented"
        )
        policy = acquisition.Policy(
            **(
                {
                    "run_id": 12,
                    "run_attempt": 1,
                    "job_id": 90,
                    "source_sha": SOURCE,
                    "artifact_id": 10,
                    "workflow": ".github/workflows/build-containers.yml",
                    "job_name": JOB_NAME,
                }
                | pins
            )
        )
        return acquisition.acquire(policy, self.output, transport=self.fixture)

    def rejected(self):
        with self.assertRaises((ValueError, OSError, TimeoutError, zipfile.BadZipFile)):
            self.acquire()
        if self.output.exists():
            self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
            self.assertFalse((self.output / "core-build.json").exists())
            self.assertFalse((self.output / "acquisition.json").exists())
        self.failure_index += 1
        self.output = Path(self.tmp.name) / f"failure-{self.failure_index}"

    def test_small_actual_oci_archive_passes_without_authority(self):
        result = self.acquire()
        self.assertEqual(result["kind"], "local-core-acquisition")
        self.assertEqual(result["core_digest"], self.fixture.digest)
        self.assertTrue(result["archive_bytes_verified"])
        for flag in (
            "production_ready",
            "observations_authenticated",
            "runtime_verified",
        ):
            self.assertIs(result[flag], False)
        self.assertEqual(
            result["step_logs"][0]["raw_sha256"],
            hashlib.sha256(self.fixture.export).hexdigest(),
        )
        self.assertTrue((self.output / "layout/index.json").is_file())
        self.assertFalse((self.output / "core-build.json").exists())

    def test_exact_metadata_identity_types_and_step_success(self):
        mutations = [
            ("run", "id", 13),
            ("run", "run_attempt", True),
            ("run", "head_sha", "b" * 40),
            ("run", "path", ".github/workflows/other.yml"),
            ("run", "conclusion", "failure"),
            ("job", "id", True),
            ("job", "run_id", 13),
            ("job", "run_attempt", 2),
            ("job", "head_sha", "b" * 40),
            ("job", "name", "Other job"),
            ("job", "status", "in_progress"),
            ("artifact", "id", True),
            ("artifact", "name", "core-image"),
            ("artifact", "expired", True),
            ("artifact", "expired", 0),
            ("artifact", "expires_at", "2000-01-01T00:00:00Z"),
            ("artifact", "size_in_bytes", True),
            ("artifact", "digest", "sha256:" + "A" * 64),
        ]
        for target, key, value in mutations:
            with self.subTest(target=target, key=key):
                self.fixture = Fixture()
                getattr(self.fixture, target)[key] = value
                self.rejected()
        for field in ("repository", "head_repository"):
            for key, value in [("id", True), ("full_name", "attacker/images")]:
                self.fixture = Fixture()
                self.fixture.run[field][key] = value
                self.rejected()
        for key, value in [
            ("id", 13),
            ("repository_id", 1),
            ("head_repository_id", True),
            ("head_sha", "b" * 40),
            ("head_branch", "other"),
        ]:
            self.fixture = Fixture()
            self.fixture.artifact["workflow_run"][key] = value
            self.rejected()
        for key, value in [
            ("number", True),
            ("name", "other"),
            ("conclusion", "skipped"),
            ("completed_at", "not-a-time"),
        ]:
            self.fixture = Fixture()
            self.fixture.steps[1][key] = value
            self.rejected()

    def test_policy_cannot_enable_authority_or_inject_endpoint(self):
        for pins in (
            {"run_id": True},
            {"artifact_id": "../other"},
            {"job_id": 91},
            {"source_sha": "x"},
            {"workflow": "https://evil.invalid"},
            {"run_attempt": 2},
        ):
            with (
                self.subTest(pins=pins),
                self.assertRaises((ValueError, AssertionError)),
            ):
                self.acquire(**pins)
            self.failure_index += 1
            self.output = Path(self.tmp.name) / f"failure-{self.failure_index}"
        with self.assertRaises(TypeError):
            self.acquire(production_ready=True)

    def test_pagination_rejects_duplicates_ambiguity_and_incomplete_pages(self):
        for kind in ("duplicate", "ambiguous", "missing", "steps", "count"):
            self.fixture = Fixture()
            if kind in ("duplicate", "ambiguous"):
                other = copy.deepcopy(self.fixture.job)
                if kind == "ambiguous":
                    other["id"] += 1
                self.fixture.pages[0] = {
                    "total_count": 2,
                    "jobs": [self.fixture.job, other],
                }
            elif kind == "missing":
                self.fixture.pages[0]["total_count"] = 101
            elif kind == "steps":
                self.fixture.steps.append(copy.deepcopy(self.fixture.steps[-1]))
            else:
                self.fixture.pages[0]["total_count"] = True
            with self.subTest(kind=kind):
                self.rejected()

    def test_complete_pagination_and_metadata_refresh(self):
        others = [
            dict(self.fixture.job, id=100 + n, name=f"other {n}") for n in range(100)
        ]
        self.fixture.pages = [
            {"total_count": 101, "jobs": others},
            {"total_count": 101, "jobs": [self.fixture.job]},
        ]
        self.acquire()
        self.assertEqual(
            self.fixture.calls.count(
                BASE + "runs/12/attempts/1/jobs?per_page=100&page=2"
            ),
            2,
        )

    def test_step_numbers_are_selected_from_api_not_fixture_constants(self):
        for step, number in zip(self.fixture.steps, (9, 10, 11), strict=True):
            step["number"] = number
        result = self.acquire()
        self.assertEqual([item["number"] for item in result["step_logs"]], [10, 11])
        self.assertIn(BASE + "jobs/90/steps/11/logs", self.fixture.calls)

    def test_default_acquisition_uses_its_own_transport(self):
        with mock.patch.object(
            acquisition, "GhTransport", return_value=self.fixture
        ) as transport:
            policy = acquisition.Policy(
                12,
                1,
                90,
                SOURCE,
                10,
                ".github/workflows/build-containers.yml",
                JOB_NAME,
            )
            result = acquisition.acquire(policy, self.output)
        transport.assert_called_once_with()
        self.assertFalse(result["observations_authenticated"])

    def test_pagination_total_cannot_change_and_duplicate_ids_cross_pages_fail(self):
        for total, identity in [(102, 90), (101, 100)]:
            self.fixture = Fixture()
            others = [
                dict(self.fixture.job, id=100 + n, name=f"other {n}")
                for n in range(100)
            ]
            selected = dict(self.fixture.job, id=identity)
            self.fixture.pages = [
                {"total_count": 101, "jobs": others},
                {"total_count": total, "jobs": [selected]},
            ]
            self.rejected()

    def test_after_job_steps_cannot_change(self):
        changed = copy.deepcopy(self.fixture.pages[0])
        changed["jobs"][0]["steps"][2]["number"] = 4
        self.fixture.after[BASE + "runs/12/attempts/1/jobs?per_page=100&page=1"] = (
            changed
        )
        self.rejected()

    def test_private_destination_and_symlink_parent(self):
        self.acquire()
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        alternate = Path(self.tmp.name) / "linked"
        alternate.symlink_to(self.output, target_is_directory=True)
        self.output = alternate / "nested"
        with self.assertRaises(OSError):
            self.acquire()
        self.assertFalse(self.output.exists())

    def test_failure_restores_prior_alarm_handler(self):
        import signal

        handler = signal.getsignal(signal.SIGALRM)
        self.fixture.archive = b"bad"
        self.rejected()
        self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_changed_metadata_after_download_is_rejected(self):
        for endpoint, original, key, value in [
            ("artifacts/10", self.fixture.artifact, "expired", True),
            ("artifacts/10", self.fixture.artifact, "digest", "sha256:" + "0" * 64),
            ("runs/12", self.fixture.run, "head_sha", "b" * 40),
        ]:
            self.fixture = Fixture()
            self.fixture.after[BASE + endpoint] = dict(original, **{key: value})
            self.rejected()

    def test_upload_rejects_echo_conflicts_truncation_controls_and_bad_encoding(self):
        original = self.fixture.upload
        bad = [
            b"\xef\xbb\xbf" + original,
            original.replace(b"SHA256", b"echo SHA256"),
            original + original.lstrip(b"\xef\xbb\xbf"),
            original.splitlines(keepends=True)[0],
            original.replace(b"ID is 10", b"ID is 11"),
            original + b"\xff",
            original.replace(b"SHA256", b"\x1b[0mSHA256"),
            original + b"\x00",
            original.replace(b"2026-11-11T20:10:31.1Z", b"20:10:31Z"),
            original.replace(b"2026-11-11T20:10:31.1Z", b"2026-11-11T20:10:21.1Z"),
            original.replace(
                b"SHA256", b"##[group]echo\n2026-11-11T20:10:31.1Z SHA256"
            ),
        ]
        for raw in bad:
            with self.subTest(case=bad.index(raw)):
                self.fixture = Fixture()
                self.fixture.upload = raw
                self.rejected()

    def test_export_requires_unique_complete_ungrouped_json_and_narrow_sgr(self):
        original = self.fixture.export
        for raw in [
            original.replace(
                self.fixture.digest.encode(), ("sha256:" + "0" * 64).encode()
            ),
            original + original.splitlines(keepends=True)[-1],
            original.replace(b'{"manifest_digest"', b'echo {"manifest_digest"'),
            original.replace(b"##[endgroup]", b"command"),
            original.replace(b"\x1b[36;1m", b"\x1b[2J"),
            original.rsplit(b"\n", 2)[0] + b"\n",
        ]:
            self.fixture = Fixture()
            self.fixture.export = raw
            self.rejected()

    def test_bounded_raw_logs_and_zip_bytes(self):
        self.assertIsNotNone(
            acquisition, "local acquisition adapter is not implemented"
        )
        with mock.patch.object(acquisition, "MAX_LOG", 100):
            self.rejected()
        for raw in [
            self.fixture.archive[:-1],
            self.fixture.archive + b"x",
            b"x" * len(self.fixture.archive),
        ]:
            self.fixture = Fixture()
            self.fixture.archive = raw
            self.rejected()

    def test_corrupt_blob_fails_even_with_matching_zip_hash(self):
        blob = next(name for name in self.fixture.files if name.startswith("blobs/"))
        self.fixture.files[blob] += b"corrupt"
        self.fixture.repack()
        self.rejected()

    def test_zip_preflight_rejects_unsafe_colliding_and_special_members(self):
        special = zipfile.ZipInfo("evil")
        special.create_system = 3
        special.external_attr = (stat.S_IFLNK | 0o777) << 16
        cases = [
            [("../evil", b"x")],
            [("/evil", b"x")],
            [("a//b", b"x")],
            [("a/./b", b"x")],
            [("a\\b", b"x")],
            [("a", b"x"), ("a/b", b"x")],
            [("a", b"x"), ("a/", b"")],
            [(special, b"target")],
        ]
        for entries in cases:
            with self.subTest(case=cases.index(entries)):
                self.fixture = Fixture()
                self.fixture.repack(entries)
                self.rejected()

    def test_zip_member_expansion_and_disk_caps(self):
        self.assertIsNotNone(
            acquisition, "local acquisition adapter is not implemented"
        )
        for constant, value in [
            ("MAX_MEMBERS", 1),
            ("MAX_EXPANDED", 1),
            ("DISK_BUDGET", 1),
        ]:
            with (
                self.subTest(constant=constant),
                mock.patch.object(acquisition, constant, value),
            ):
                self.rejected()

    def test_zip_path_depth_is_bounded_before_extraction(self):
        self.fixture.files["/".join(["nested"] * 17) + "/extra"] = b"x"
        self.fixture.repack()
        self.rejected()

    def test_encrypted_zip_is_rejected_before_extraction(self):
        raw = bytearray(self.fixture.archive)
        raw[raw.index(b"PK\x03\x04") + 6] |= 1
        raw[raw.index(b"PK\x01\x02") + 8] |= 1
        old = self.fixture.artifact["digest"][7:]
        digest = hashlib.sha256(raw).hexdigest()
        self.fixture.archive = bytes(raw)
        self.fixture.artifact["digest"] = "sha256:" + digest
        self.fixture.upload = self.fixture.upload.replace(old.encode(), digest.encode())
        self.rejected()

    def test_exact_duplicate_member_is_rejected(self):
        entries = list(self.fixture.files.items()) + [
            ("index.json", self.fixture.files["index.json"])
        ]
        with self.assertWarns(UserWarning):
            self.fixture.repack(entries)
        self.rejected()

    def test_injected_transport_cannot_ignore_deadline_or_claim_authority(self):
        with (
            mock.patch.object(acquisition.time, "monotonic", return_value=1),
            self.assertRaisesRegex(ValueError, "deadline"),
        ):
            acquisition.receive(self.fixture, "runs/12", 1024, 0)

    def test_existing_destination_is_never_overwritten_or_cleaned(self):
        self.output.mkdir()
        sentinel = self.output / "archive.zip.part"
        sentinel.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            self.acquire()
        self.assertEqual(sentinel.read_bytes(), b"keep")

    def test_transport_failure_retains_private_partial_without_success(self):
        self.assertIsNotNone(
            acquisition, "local acquisition adapter is not implemented"
        )

        def failing(endpoint, limit, deadline):
            if endpoint.endswith("/zip"):
                yield b"partial"
                raise TimeoutError("bounded transport timeout")
            yield from Fixture.stream(self.fixture, endpoint, limit, deadline)

        self.fixture.stream = failing
        retained = self.output
        self.rejected()
        self.assertEqual((retained / "archive.zip.part").read_bytes(), b"partial")

    def test_round1_ancestor_rename_between_parent_validation_and_creation(self):
        parent = Path(self.tmp.name) / "parent"
        parent.mkdir(mode=0o700)
        self.output = parent / "acquired"
        moved = Path(self.tmp.name) / "moved-parent"
        mkdir = os.mkdir
        fired = False

        def replace_parent(path, *args, **kwargs):
            nonlocal fired
            if Path(path).name == "acquired" and not fired:
                fired = True
                parent.rename(moved)
                mkdir(parent, 0o700)
                (parent / "sentinel").write_bytes(b"victim")
            return mkdir(path, *args, **kwargs)

        with mock.patch.object(acquisition.os, "mkdir", side_effect=replace_parent):
            result = self.acquire()
        self.assertTrue(result["archive_bytes_verified"])
        self.assertEqual(list(parent.iterdir()), [parent / "sentinel"])
        self.assertEqual((parent / "sentinel").read_bytes(), b"victim")
        self.assertTrue((moved / "acquired/layout/index.json").is_file())

    def test_round1_output_rename_before_download_never_writes_replacement(self):
        moved = Path(self.tmp.name) / "moved-output"
        stream = self.fixture.stream
        fired = False

        def replace_output(endpoint, limit, deadline):
            nonlocal fired
            if endpoint.endswith("/steps/3/logs") and not fired:
                fired = True
                self.output.rename(moved)
                self.output.mkdir(mode=0o700)
                (self.output / "sentinel").write_bytes(b"victim")
            yield from stream(endpoint, limit, deadline)

        self.fixture.stream = replace_output
        result = self.acquire()
        self.assertFalse(result["production_ready"])
        self.assertEqual(list(self.output.iterdir()), [self.output / "sentinel"])
        self.assertEqual((self.output / "sentinel").read_bytes(), b"victim")
        self.assertTrue((moved / "layout/index.json").is_file())

    def test_round1_output_rename_during_extraction_stays_on_open_descriptors(self):
        moved = Path(self.tmp.name) / "moved-extraction"
        opened = zipfile.ZipFile.open
        fired = False

        def replace_output(archive, *args, **kwargs):
            nonlocal fired
            if not fired:
                fired = True
                self.output.rename(moved)
                (self.output / "layout/blobs/sha256").mkdir(parents=True)
                (self.output / "sentinel").write_bytes(b"victim")
            return opened(archive, *args, **kwargs)

        with mock.patch.object(zipfile.ZipFile, "open", replace_output):
            result = self.acquire()
        self.assertTrue(result["oci_layout_verified"])
        self.assertEqual(
            [
                p.relative_to(self.output).as_posix()
                for p in self.output.rglob("*")
                if p.is_file()
            ],
            ["sentinel"],
        )
        self.assertTrue((moved / "layout/index.json").is_file())

    def test_round1_failed_acquisition_never_recursively_deletes(self):
        self.fixture.archive = b"partial"
        with mock.patch.object(shutil, "rmtree", wraps=shutil.rmtree) as removed:
            with self.assertRaises(ValueError):
                self.acquire()
            removed.assert_not_called()
        self.assertEqual((self.output / "archive.zip.part").read_bytes(), b"partial")
        self.assertFalse((self.output / "core-build.json").exists())

    def test_round1_parent_writable_by_other_users_is_not_adopted(self):
        parent = Path(self.tmp.name) / "shared-parent"
        parent.mkdir(mode=0o700)
        parent.chmod(0o777)
        self.output = parent / "acquired"
        with self.assertRaisesRegex(ValueError, "private.*parent"):
            self.acquire()
        self.assertFalse(self.output.exists())

    def test_round1_symlink_substitution_before_initial_open_is_rejected(self):
        victim = Path(self.tmp.name) / "victim"
        victim.mkdir(mode=0o700)
        (victim / "sentinel").write_bytes(b"victim")
        moved = Path(self.tmp.name) / "original-created-directory"
        mkdir = os.mkdir
        fired = False

        def substitute(path, *args, **kwargs):
            nonlocal fired
            result = mkdir(path, *args, **kwargs)
            if Path(path).name == "acquired" and not fired:
                fired = True
                self.output.rename(moved)
                self.output.symlink_to(victim, target_is_directory=True)
            return result

        with (
            mock.patch.object(acquisition.os, "mkdir", side_effect=substitute),
            self.assertRaises(OSError),
        ):
            self.acquire()
        self.assertEqual(list(victim.iterdir()), [victim / "sentinel"])
        self.assertEqual((victim / "sentinel").read_bytes(), b"victim")
        self.assertFalse(list(moved.iterdir()))

    def test_round1_crc_failure_retains_partials_without_success(self):
        raw = bytearray(self.fixture.archive)
        raw[raw.index(b"core payload")] ^= 1
        old = self.fixture.artifact["digest"][7:]
        digest = hashlib.sha256(raw).hexdigest()
        self.fixture.archive = bytes(raw)
        self.fixture.artifact["digest"] = "sha256:" + digest
        self.fixture.upload = self.fixture.upload.replace(old.encode(), digest.encode())
        with self.assertRaises(zipfile.BadZipFile):
            self.acquire()
        self.assertTrue((self.output / "archive.verified.zip").is_file())
        self.assertFalse((self.output / "core-build.json").exists())

    def test_round1_file_creation_is_exclusive_nofollow_and_private(self):
        opened = os.open
        calls = []

        def observe(path, flags, mode=0o777, *, dir_fd=None):
            if path == "archive.zip.part":
                calls.append((flags, mode, dir_fd))
            return opened(path, flags, mode, dir_fd=dir_fd)

        with mock.patch.object(acquisition.os, "open", side_effect=observe):
            self.acquire()
        self.assertEqual(len(calls), 1)
        flags, mode, parent = calls[0]
        required = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        self.assertEqual(flags & required, required)
        self.assertEqual(mode, 0o600)
        self.assertIs(type(parent), int)
        self.assertEqual(
            stat.S_IMODE((self.output / "archive.verified.zip").stat().st_mode), 0o600
        )

    def test_round1_replacement_survives_transport_failure(self):
        moved = Path(self.tmp.name) / "retained-failed-output"
        stream = self.fixture.stream

        def fail_after_rename(endpoint, limit, deadline):
            if endpoint.endswith("/zip"):
                self.output.rename(moved)
                self.output.mkdir(mode=0o700)
                (self.output / "sentinel").write_bytes(b"victim")
                yield b"partial"
                raise TimeoutError("transport deadline exceeded")
            yield from stream(endpoint, limit, deadline)

        self.fixture.stream = fail_after_rename
        with self.assertRaises(TimeoutError):
            self.acquire()
        self.assertEqual(list(self.output.iterdir()), [self.output / "sentinel"])
        self.assertEqual((self.output / "sentinel").read_bytes(), b"victim")
        self.assertEqual((moved / "archive.zip.part").read_bytes(), b"partial")

    def test_clarification_root_owned_trusted_parent_is_allowed(self):
        parent = self.output.parent.stat()
        fstat = os.fstat

        def root_owner(descriptor):
            info = fstat(descriptor)
            if (info.st_dev, info.st_ino) == (parent.st_dev, parent.st_ino):
                values = list(info)
                values[4] = 0
                return os.stat_result(values)
            return info

        with mock.patch.object(acquisition.os, "fstat", side_effect=root_owner):
            result = self.acquire()
        self.assertFalse(result["production_ready"])

    def test_clarification_created_output_ownership_and_privacy_are_verified(self):
        fstat = os.fstat
        for kind in ("owner", "permissions"):
            with self.subTest(kind=kind):
                self.output = Path(self.tmp.name) / f"created-{kind}"
                self.fixture = Fixture()

                def invalid_output(descriptor, kind=kind):
                    info = fstat(descriptor)
                    if self.output.exists():
                        target = self.output.stat()
                        if (info.st_dev, info.st_ino) == (target.st_dev, target.st_ino):
                            values = list(info)
                            if kind == "owner":
                                values[4] = os.geteuid() + 1
                            else:
                                values[0] = stat.S_IFDIR | 0o755
                            return os.stat_result(values)
                    return info

                with (
                    mock.patch.object(
                        acquisition.os, "fstat", side_effect=invalid_output
                    ),
                    self.assertRaisesRegex(
                        ValueError, "private owned output directory"
                    ),
                ):
                    self.acquire()
                self.assertFalse(self.fixture.calls)


class GhTransportTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(
            acquisition, "local acquisition adapter is not implemented"
        )

    def child(self, code):
        original = subprocess.Popen
        children = []

        def spawn(args, **kwargs):
            child = original(["/usr/bin/python3", "-c", code], **kwargs)
            children.append(child)
            return child

        return mock.patch.object(
            acquisition.subprocess, "Popen", side_effect=spawn
        ), children

    def test_fixed_host_safe_environment_and_raw_stream(self):
        patch, children = self.child("import sys; sys.stdout.buffer.write(b'raw')")
        with (
            patch as spawn,
            mock.patch.dict(
                os.environ,
                {"GH_DEBUG": "api", "GH_HOST": "evil.invalid", "GH_REPO": "evil/repo"},
            ),
        ):
            raw = b"".join(
                acquisition.GhTransport().stream(
                    BASE + "artifacts/10", 10, time.monotonic() + 3
                )
            )
        self.assertEqual(raw, b"raw")
        args, kwargs = spawn.call_args
        self.assertIn("--hostname", args[0])
        self.assertEqual(args[0][args[0].index("--hostname") + 1], "github.com")
        self.assertNotIn("GH_DEBUG", kwargs["env"])
        self.assertNotIn("GH_HOST", kwargs["env"])
        self.assertNotIn("GH_REPO", kwargs["env"])
        self.assertIsNotNone(children[0].returncode)

    def test_timeout_excess_and_error_are_sanitized_and_reaped(self):
        for code, cap, seconds in [
            ("import time; time.sleep(30)", 10, 0.02),
            ("print('oversized output')", 1, 3),
            ("import sys; sys.stderr.write('SECRET signedURL'); sys.exit(1)", 10, 3),
        ]:
            patch, children = self.child(code)
            with patch, self.assertRaises((ValueError, TimeoutError)) as caught:
                list(
                    acquisition.GhTransport().stream(
                        BASE + "artifacts/10", cap, time.monotonic() + seconds
                    )
                )
            self.assertNotIn("SECRET", str(caught.exception))
            self.assertIsNotNone(children[0].returncode)

    def test_transport_rejects_generic_and_cross_repository_urls(self):
        for endpoint in (
            "https://evil.invalid",
            "repos/evil/images/actions/artifacts/10",
            BASE + "artifacts/10?token=x",
            BASE + "../other",
        ):
            with self.assertRaises(ValueError):
                list(
                    acquisition.GhTransport().stream(endpoint, 10, time.monotonic() + 1)
                )


class PrivateHandoffTests(unittest.TestCase):
    def receipt_acquire(self, output, *, native_error=None, attempts=None):
        with (
            mock.patch.object(
                acquisition,
                "private_attempt",
                side_effect=attempts,
                return_value=({}, []),
            ),
            mock.patch.object(
                acquisition.R2Transport,
                "stream",
                side_effect=lambda *args: (chunk for chunk in [self.fixture.archive]),
            ),
            mock.patch.object(acquisition, "verify_native", side_effect=native_error),
        ):
            return acquisition.acquire_private(self.checked(), self.facts, output)

    def test_receipt_binds_verified_layout_and_authenticated_identity(self):
        output = self.parent / "receipt"
        with mock.patch.object(
            acquisition.oci, "verify_diff_ids", wraps=acquisition.oci.verify_diff_ids
        ) as verify:
            result = self.receipt_acquire(output)
        self.assertEqual(verify.call_count, 1)
        raw = (output / "acquisition-receipt.json").read_bytes()
        receipt = json.loads(raw)
        self.assertEqual(
            result["acquisition_receipt"],
            {
                "path": "acquisition-receipt.json",
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size_bytes": len(raw),
            },
        )
        self.assertEqual(receipt["schema_version"], 1)
        for field, value in {**self.checked(), **self.facts}.items():
            self.assertEqual(receipt[field], value)
            self.assertEqual(result[field], value)
        self.assertEqual(receipt["kind"], "authenticated-private-core-handoff")
        for field in ("production_ready", "runtime_verified", "release_authorized"):
            self.assertIs(receipt[field], False)
        manifest = json.loads(
            self.fixture.files["blobs/sha256/" + self.fixture.digest.split(":")[1]]
        )
        config = json.loads(
            self.fixture.files[
                "blobs/sha256/" + manifest["config"]["digest"].split(":")[1]
            ]
        )
        self.assertEqual(
            receipt["layout"],
            {
                "path": "layout",
                "manifest_digest": self.fixture.digest,
                "config_digest": manifest["config"]["digest"],
                "diff_ids": config["rootfs"]["diff_ids"],
                "os": "linux",
                "architecture": "amd64",
                "reference": "core",
            },
        )
        self.assertEqual(
            receipt["verification"],
            {
                "archive": "completed",
                "oci": "completed",
                "diff_ids": "completed",
                "base_prefix": "completed",
                "attempt": "completed",
                "private_handoff_attestation": "completed",
                "upstream_signature": "not_evaluated",
                "vulnerability_policy": "not_evaluated",
                "vulnerability_scan": "not_run",
                "vm": "not_run",
            },
        )
        self.assertEqual(
            (output / "acquisition-receipt.json").stat().st_mode & 0o777, 0o600
        )
        self.assertNotIn("acquisition_receipt", receipt)

    def test_receipt_is_absent_on_native_or_attempt_failure(self):
        for name, kwargs in (
            ("native", {"native_error": ValueError("native rejected")}),
            ("attempt", {"attempts": [({}, []), ({"changed": True}, [])]}),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.receipt_acquire(self.parent / name, **kwargs)
            self.assertFalse((self.parent / name / "acquisition-receipt.json").exists())
            self.assertTrue((self.parent / name / "core-oci.zip").exists())

    def test_stale_receipt_removed_without_deleting_partial_workspace(self):
        output = self.parent / "stale"
        output.mkdir(mode=0o700)
        marker = output / "acquisition-receipt.json"
        marker.write_text("stale")
        partial = output / "core-oci.zip"
        partial.write_bytes(b"retained partial")
        with self.assertRaises((ValueError, OSError)):
            self.receipt_acquire(output)
        self.assertFalse(marker.exists())
        self.assertEqual(partial.read_bytes(), b"retained partial")

    def test_unsafe_receipt_aliases_rejected_before_cleanup(self):
        for alias in ("symlink", "hardlink", "directory"):
            with self.subTest(alias=alias):
                output = self.parent / alias
                output.mkdir(mode=0o700)
                archive = output / "core-oci.zip"
                archive.write_bytes(b"input")
                marker = output / "acquisition-receipt.json"
                if alias == "symlink":
                    marker.symlink_to(archive)
                elif alias == "hardlink":
                    os.link(archive, marker)
                else:
                    marker.mkdir()
                with self.assertRaises((ValueError, OSError)):
                    self.receipt_acquire(output)
                self.assertTrue(marker.exists())
                self.assertEqual(archive.read_bytes(), b"input")

    def test_invalid_facts_do_not_invalidate_stale_marker(self):
        output = self.parent / "invalid"
        output.mkdir(mode=0o700)
        marker = output / "acquisition-receipt.json"
        marker.write_text("unrelated")
        self.facts["unexpected"] = "value"
        with self.assertRaises(ValueError):
            self.receipt_acquire(output)
        self.assertEqual(marker.read_text(), "unrelated")

    def test_receipt_replace_failure_cleans_stage_and_keeps_archive(self):
        output = self.parent / "replace-failure"
        with (
            mock.patch.object(
                acquisition.os, "replace", side_effect=OSError("replace failed")
            ),
            self.assertRaises(OSError),
        ):
            self.receipt_acquire(output)
        self.assertEqual({p.name for p in output.iterdir()}, {"layout", "core-oci.zip"})

    def test_receipt_staging_is_private_exclusive_and_no_follow(self):
        output = self.parent / "stage"
        opened = []
        original_open = os.open

        def observe(name, flags, mode=0o777, *, dir_fd=None):
            if str(name).startswith(".acquisition-receipt-"):
                opened.append((flags, mode))
            return original_open(name, flags, mode, dir_fd=dir_fd)

        with mock.patch.object(acquisition.os, "open", side_effect=observe):
            self.receipt_acquire(output)
        self.assertEqual(len(opened), 1)
        flags, mode = opened[0]
        self.assertEqual(mode, 0o600)
        for flag in (os.O_CREAT, os.O_EXCL, os.O_NOFOLLOW):
            self.assertTrue(flags & flag)
        self.assertFalse(flags & os.O_TRUNC)

    def test_staging_collision_never_truncates_or_unlinks_hardlinked_input(self):
        output = self.parent / "collision"
        archive = self.parent / "unrelated-input"
        archive.write_bytes(b"never truncate")
        original_replace = acquisition.oci.new_oci_file

        @contextlib.contextmanager
        def collide(root, name):
            if name.startswith(".acquisition-receipt-"):
                os.link(archive, name, dst_dir_fd=root)
            with original_replace(root, name) as stream:
                yield stream

        with (
            mock.patch.object(acquisition.oci, "new_oci_file", side_effect=collide),
            self.assertRaises(FileExistsError),
        ):
            self.receipt_acquire(output)
        self.assertEqual(archive.read_bytes(), b"never truncate")
        self.assertFalse((output / "acquisition-receipt.json").exists())
        self.assertEqual(archive.stat().st_nlink, 2)

    def test_initial_attempt_failure_does_not_create_workspace(self):
        output = self.parent / "initial-attempt"
        with (
            mock.patch.object(
                acquisition,
                "private_attempt",
                side_effect=ValueError("attempt rejected"),
            ),
            self.assertRaisesRegex(ValueError, "attempt rejected"),
        ):
            acquisition.acquire_private(self.checked(), self.facts, output)
        self.assertFalse(output.exists())

    def test_receipt_not_visible_until_native_and_second_attempt_complete(self):
        output = self.parent / "publication-order"
        marker = output / "acquisition-receipt.json"

        def check_absent(*args):
            self.assertFalse(marker.exists())
            return ({}, [])

        with (
            mock.patch.object(
                acquisition, "private_attempt", side_effect=check_absent
            ) as attempt,
            mock.patch.object(
                acquisition.R2Transport,
                "stream",
                return_value=(chunk for chunk in [self.fixture.archive]),
            ),
            mock.patch.object(acquisition, "verify_native", side_effect=check_absent),
        ):
            acquisition.acquire_private(self.checked(), self.facts, output)
        self.assertEqual(attempt.call_count, 2)
        self.assertTrue(marker.is_file())

    def test_receipt_write_failure_removes_only_its_stage(self):
        output = self.parent / "write-failure"
        original_file = acquisition.oci.new_oci_file

        @contextlib.contextmanager
        def fail_write(root, name):
            with original_file(root, name) as stream:
                if name.startswith(".acquisition-receipt-"):
                    wrapped = mock.Mock(wraps=stream)
                    wrapped.write.side_effect = OSError("write failed")
                    yield wrapped
                else:
                    yield stream

        with (
            mock.patch.object(acquisition.oci, "new_oci_file", side_effect=fail_write),
            self.assertRaisesRegex(OSError, "write failed"),
        ):
            self.receipt_acquire(output)
        self.assertEqual({p.name for p in output.iterdir()}, {"layout", "core-oci.zip"})

    def test_unsafe_output_paths_do_not_remove_markers(self):
        output = self.parent / "existing"
        output.mkdir(mode=0o700)
        marker = output / "acquisition-receipt.json"
        marker.write_text("input")
        alias = self.parent / "alias"
        alias.symlink_to(output, target_is_directory=True)
        for path in (alias, self.parent / "unused/../existing"):
            with self.subTest(path=path), self.assertRaises((ValueError, OSError)):
                self.receipt_acquire(path)
            self.assertEqual(marker.read_text(), "input")
        output.chmod(0o755)
        with self.assertRaises(ValueError):
            self.receipt_acquire(output)
        self.assertEqual(marker.read_text(), "input")

    def test_receipt_cli_output_failure_invalidates_published_receipt(self):
        output = self.parent / "cli-failed-output"
        with (
            mock.patch.dict(
                os.environ,
                {
                    "CORE_HANDOFF_POLICY": json.dumps(self.policy),
                    "CORE_HANDOFF_CONTEXT": json.dumps(self.context),
                    "CORE_HANDOFF_FACTS": json.dumps(self.facts),
                },
            ),
            mock.patch.object(
                acquisition.sys,
                "argv",
                ["core_build_acquisition.py", "acquire", "--output", str(output)],
            ),
            mock.patch.object(acquisition, "private_attempt", return_value=({}, [])),
            mock.patch.object(
                acquisition.R2Transport,
                "stream",
                return_value=(chunk for chunk in [self.fixture.archive]),
            ),
            mock.patch.object(acquisition, "verify_native"),
            mock.patch("builtins.print", side_effect=OSError("stdout failed")),
            self.assertRaises(OSError),
        ):
            acquisition.private_main()
        self.assertFalse((output / "acquisition-receipt.json").exists())
        self.assertTrue((output / "layout/index.json").is_file())

    def test_acquire_cli_prints_receipt_descriptor(self):
        output = self.parent / "cli-receipt"
        stdout = io.StringIO()
        with (
            mock.patch.dict(
                os.environ,
                {
                    "CORE_HANDOFF_POLICY": json.dumps(self.policy),
                    "CORE_HANDOFF_CONTEXT": json.dumps(self.context),
                    "CORE_HANDOFF_FACTS": json.dumps(self.facts),
                },
            ),
            mock.patch.object(
                acquisition.sys,
                "argv",
                ["core_build_acquisition.py", "acquire", "--output", str(output)],
            ),
            mock.patch.object(acquisition, "private_attempt", return_value=({}, [])),
            mock.patch.object(
                acquisition.R2Transport,
                "stream",
                return_value=(chunk for chunk in [self.fixture.archive]),
            ),
            mock.patch.object(acquisition, "verify_native"),
            contextlib.redirect_stdout(stdout),
        ):
            self.assertEqual(acquisition.private_main(), 0)
        self.assertEqual(
            json.loads(stdout.getvalue())["acquisition_receipt"]["path"],
            "acquisition-receipt.json",
        )

    def test_download_cli_keeps_exact_five_string_transport_outputs(self):
        output = self.parent / "cli-download"
        stdout = io.StringIO()
        with (
            mock.patch.dict(
                os.environ,
                {
                    "CORE_HANDOFF_POLICY": json.dumps(self.policy),
                    "CORE_HANDOFF_CONTEXT": json.dumps(self.context),
                    "CORE_HANDOFF_FACTS": json.dumps(self.facts),
                    "GITHUB_OUTPUT": str(self.parent / "github-output"),
                },
            ),
            mock.patch.object(
                acquisition.sys,
                "argv",
                ["core_build_acquisition.py", "download", "--output", str(output)],
            ),
            mock.patch.object(acquisition, "private_attempt", return_value=({}, [])),
            mock.patch.object(
                acquisition.R2Transport,
                "stream",
                return_value=(chunk for chunk in [self.fixture.archive]),
            ),
            contextlib.redirect_stdout(stdout),
        ):
            self.assertEqual(acquisition.private_main(), 0)
        self.assertEqual(json.loads(stdout.getvalue()), self.facts)
        self.assertEqual(
            dict(
                line.split("=", 1)
                for line in (self.parent / "github-output").read_text().splitlines()
            ),
            self.facts,
        )
        self.assertFalse((output / "acquisition-receipt.json").exists())
        nested = dict(
            self.facts, acquisition_receipt={"path": "acquisition-receipt.json"}
        )
        with self.assertRaisesRegex(ValueError, "invalid producer outputs"):
            acquisition.private_facts(self.checked(), nested)

    def test_tooling_relationship_rejected_before_stale_receipt_cleanup(self):
        output = self.parent / "tooling"
        output.mkdir(mode=0o700)
        marker = output / "acquisition-receipt.json"
        marker.write_text("protected input")
        fake_script = output / ".github/scripts/workflow/core_build_acquisition.py"
        with (
            mock.patch.object(acquisition, "__file__", str(fake_script)),
            self.assertRaisesRegex(ValueError, "separate from trusted tooling"),
        ):
            self.receipt_acquire(output)
        self.assertEqual(marker.read_text(), "protected input")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent = Path(self.tmp.name)
        self.fixture = Fixture()
        sample_config = next(
            json.loads(value)
            for name, value in self.fixture.files.items()
            if name.startswith("blobs/") and b'"rootfs"' in value
        )
        self.base_raw = base_metadata_fixture(sample_config["rootfs"]["diff_ids"])
        self.base_manifest_digest = (
            "sha256:" + hashlib.sha256(self.base_raw[1]).hexdigest()
        )
        self.base_responses = {
            ("manifests", "45"): self.base_raw[0],
            ("manifests", self.base_manifest_digest): self.base_raw[1],
            (
                "blobs",
                "sha256:" + hashlib.sha256(self.base_raw[2]).hexdigest(),
            ): self.base_raw[2],
        }
        reader = mock.Mock()
        reader.get.side_effect = lambda kind, digest, deadline: self.base_responses[
            kind, digest
        ]
        self.base_reader = reader
        patcher = mock.patch.object(
            acquisition, "FedoraMetadataTransport", return_value=reader
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.policy = {
            "repository": "luminusOS/images",
            "repository_id": "1118572971",
            "producer_sha": "b" * 40,
            "source_sha": SOURCE,
            "caller_ref": "refs/heads/main",
            "caller_workflow": ".github/workflows/build-containers.yml",
            "fedora": "45",
            "base_digest": self.base_manifest_digest,
            "actions_sha256": hashlib.sha256(
                b"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                b"actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6\n"
            ).hexdigest(),
        }
        self.context = {
            "repository": "luminusOS/images",
            "repository_id": "1118572971",
            "sha": SOURCE,
            "ref": "refs/heads/main",
            "event_name": "workflow_dispatch",
            "workflow_ref": "luminusOS/images/.github/workflows/build-containers.yml@refs/heads/main",
            "producer_ref": "luminusOS/images/.github/workflows/private-core-producer.yml@"
            + "b" * 40,
            "producer_sha": "b" * 40,
            "run_id": "12",
            "run_attempt": "1",
            "runner_environment": "github-hosted",
        }
        self.fixture.files["core-handoff-policy.json"] = json.dumps(
            dict(self.policy, run_id="12", run_attempt="1"),
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        self.fixture.repack()
        self.facts = {
            "policy_sha256": hashlib.sha256(
                json.dumps(self.policy, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
            "archive_sha256": hashlib.sha256(self.fixture.archive).hexdigest(),
            "archive_size": str(len(self.fixture.archive)),
            "manifest_digest": self.fixture.digest,
            "object_key": f"core-candidates/1118572971/12/1/{SOURCE}/core-oci.zip",
        }

    def checked(self):
        return acquisition.private_policy(self.policy, self.context)

    def test_legacy_combined_producer_identity_is_rejected(self):
        context = dict(
            self.context,
            producer_ref="luminusOS/images/.github/workflows/containers.yml@"
            + "b" * 40,
        )
        with self.assertRaises(ValueError):
            acquisition.private_policy(self.policy, context)

    def test_independent_policy_binds_producer_source_and_recipe(self):
        policy = self.checked()
        self.assertEqual(acquisition.private_key(policy), self.facts["object_key"])
        for key in self.policy:
            changed = dict(self.policy, **{key: "wrong"})
            with self.subTest(key=key), self.assertRaises(ValueError):
                acquisition.private_policy(changed, self.context)
        for key in self.context:
            if key in ("run_id", "run_attempt"):
                value = "../1"
            else:
                value = "wrong"
            with self.subTest(context=key), self.assertRaises(ValueError):
                acquisition.private_policy(
                    self.policy, dict(self.context, **{key: value})
                )
        for event in ("pull_request", "pull_request_target", "push", "schedule"):
            with self.assertRaises(ValueError):
                acquisition.private_policy(
                    self.policy, dict(self.context, event_name=event)
                )
        with self.assertRaises(ValueError):
            acquisition.private_policy({}, self.context)

    def download(self, facts=None, payload=None):
        class Reader:
            def stream(reader, key, limit, deadline):
                self.assertEqual(key, self.facts["object_key"])
                yield self.fixture.archive if payload is None else payload

        return acquisition.private_download(
            self.checked(),
            facts or self.facts,
            self.parent / "received",
            transport=Reader(),
        )

    def test_actual_private_archive_is_checked_before_attesting(self):
        result = self.download()
        self.assertEqual(result["manifest_digest"], self.fixture.digest)
        self.assertEqual(stat.S_IMODE((self.parent / "received").stat().st_mode), 0o700)
        self.assertEqual(
            (self.parent / "received/core-oci.zip").read_bytes(), self.fixture.archive
        )

    def test_valid_but_different_base_policy_cannot_claim_the_producer_archive(self):
        changed = dict(self.policy, base_digest="sha256:" + "d" * 64)
        policy = acquisition.private_policy(changed, self.context)
        with self.assertRaisesRegex(ValueError, "policy"):
            acquisition.private_facts(policy, self.facts)

    def test_forged_policy_output_cannot_replace_archive_embedded_producer_policy(self):
        policy = acquisition.private_policy(
            dict(self.policy, base_digest="sha256:" + "d" * 64), self.context
        )
        facts = dict(
            self.facts, policy_sha256=acquisition.private_policy_sha256(policy)
        )
        with (
            mock.patch.object(
                acquisition.R2Transport,
                "stream",
                return_value=(chunk for chunk in [self.fixture.archive]),
            ),
            self.assertRaisesRegex(ValueError, "policy"),
        ):
            acquisition.private_download(policy, facts, self.parent / "forged-policy")

    def test_archive_digest_size_manifest_and_key_are_not_candidate_authority(self):
        for field, value in (
            ("archive_sha256", "0" * 64),
            ("archive_size", "1"),
            ("manifest_digest", "sha256:" + "0" * 64),
            ("object_key", "../core-oci.zip"),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.download(dict(self.facts, **{field: value}))
            if (self.parent / "received").exists():
                shutil.rmtree(self.parent / "received")
        with self.assertRaises(ValueError):
            self.download(payload=self.fixture.archive[:-1])

    def test_oci_corruption_cannot_be_attested_even_with_correct_archive_hash(self):
        self.fixture.files["blobs/sha256/" + self.fixture.digest[7:]] = b"broken"
        self.fixture.repack()
        self.facts.update(
            archive_sha256=hashlib.sha256(self.fixture.archive).hexdigest(),
            archive_size=str(len(self.fixture.archive)),
        )
        with self.assertRaises(ValueError):
            self.download()

    def test_native_verifier_uses_standard_identity_constraints_and_exact_attempt(self):
        calls = []
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": "core-oci.zip",
                    "digest": {"sha256": self.facts["archive_sha256"]},
                }
            ],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "runDetails": {
                    "metadata": {
                        "invocationId": "https://github.com/luminusOS/images/actions/runs/12/attempts/1"
                    }
                }
            },
        }

        def command(argv):
            calls.append(argv)
            return json.dumps(
                [{"verificationResult": {"statement": statement}}]
            ).encode()

        policy = self.checked()
        acquisition.verify_native(
            policy, self.parent / "core-oci.zip", self.facts, command=command
        )
        argv = calls[0]
        for flag, value in (
            ("--repo", "luminusOS/images"),
            ("--signer-digest", "b" * 40),
            ("--source-digest", SOURCE),
            ("--source-ref", "refs/heads/main"),
            ("--format", "json"),
            (
                "--signer-workflow",
                "luminusOS/images/.github/workflows/private-core-producer.yml",
            ),
        ):
            self.assertEqual(argv[argv.index(flag) + 1], value)
        self.assertIn("--deny-self-hosted-runners", argv)
        for target, key, value in (
            (statement, "predicateType", "other"),
            (statement["subject"][0]["digest"], "sha256", "0" * 64),
            (
                statement["predicate"]["runDetails"]["metadata"],
                "invocationId",
                "https://github.com/luminusOS/images/actions/runs/12/attempts/2",
            ),
        ):
            old = target[key]
            target[key] = value
            with self.assertRaises(ValueError):
                acquisition.verify_native(
                    policy, self.parent / "core-oci.zip", self.facts, command=command
                )
            target[key] = old

    def test_workflow_private_route_has_no_legacy_byte_or_host_source_path(self):
        import yaml

        root = MODULE.parents[3]
        workflow = yaml.safe_load(
            (root / ".github/workflows/private-core-producer.yml").read_text()
        )
        jobs = workflow["jobs"]
        self.assertEqual(set(jobs), {"private-core", "private-core-attest"})
        build, attest = jobs["private-core"], jobs["private-core-attest"]
        self.assertEqual(build["environment"], "core-candidate-writer")
        self.assertEqual(attest["environment"], "core-candidate-reader")
        self.assertNotIn("id-token", build["permissions"])
        self.assertEqual(attest["permissions"]["id-token"], "write")
        self.assertNotIn("packages", attest["permissions"])
        for job in (build, attest):
            self.assertIn("workflow_dispatch", job["if"])
            self.assertEqual(
                job["steps"][0]["name"], "Validate independent operator policy"
            )
            for step in job["steps"]:
                self.assertNotIn("secrets: inherit", json.dumps(step))
                if "uses" in step:
                    self.assertRegex(step["uses"], r"@[0-9a-f]{40}$")
                if step.get("uses", "").startswith("actions/checkout@"):
                    self.assertIs(step["with"]["persist-credentials"], False)
        text = json.dumps([build, attest])
        for forbidden in (
            "upload-artifact",
            "cache-to",
            "cache-from",
            "sign_candidates",
            "docker push",
            "source/.github/scripts",
        ):
            self.assertNotIn(forbidden, text)
        native = next(
            s
            for s in attest["steps"]
            if s.get("uses", "").startswith("actions/attest@")
        )
        self.assertIn("core-oci.zip", native["with"]["subject-path"])
        self.assertNotIn("subject-digest", native["with"])
        self.assertIs(native["with"]["push-to-registry"], False)

    def test_pack_uses_actual_oci_bytes_and_roundtrips_private_download(self):
        layout = self.parent / "exported"
        layout.mkdir(mode=0o700)
        for name, raw in self.fixture.files.items():
            if name == "core-handoff-policy.json":
                continue
            target = layout / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        self.facts = acquisition.private_pack(
            self.checked(), layout, self.parent / "packed"
        )
        self.fixture.archive = (self.parent / "packed/core-oci.zip").read_bytes()
        self.assertEqual(
            self.facts["archive_sha256"],
            hashlib.sha256(self.fixture.archive).hexdigest(),
        )
        self.assertEqual(self.download()["manifest_digest"], self.fixture.digest)

    def test_private_zip_retains_accepted_traversal_and_symlink_defenses(self):
        self.fixture.repack([("../escape", b"not code")])
        self.facts.update(
            archive_sha256=hashlib.sha256(self.fixture.archive).hexdigest(),
            archive_size=str(len(self.fixture.archive)),
        )
        with self.assertRaises(ValueError):
            self.download()
        self.assertFalse((self.parent / "escape").exists())

    def attempt_fixture(self):
        run = dict(
            self.fixture.run,
            path=self.policy["caller_workflow"],
            head_branch="main",
            event="workflow_dispatch",
        )
        jobs = [
            dict(self.fixture.job, id=90 + n, name="Caller / " + name)
            for n, name in enumerate(
                ("Private core producer", "Private core attestation")
            )
        ]

        def command(argv):
            if argv[-1].endswith("/jobs?per_page=100&page=1"):
                return json.dumps({"total_count": len(jobs), "jobs": jobs}).encode()
            self.assertTrue(argv[-1].endswith("/runs/12/attempts/1"))
            return json.dumps(run).encode()

        return run, jobs, command

    def test_authenticated_api_rejects_wrong_attempt_run_source_repo_and_job_outcome(
        self,
    ):
        run, jobs, command = self.attempt_fixture()
        acquisition.private_attempt(self.checked(), command=command)
        for target, key, value in (
            (run, "id", 13),
            (run, "run_attempt", 2),
            (run, "head_sha", "d" * 40),
            (run, "event", "pull_request"),
            (run, "head_branch", "other"),
            (run, "conclusion", "failure"),
            (run["repository"], "id", 4),
            (jobs[0], "conclusion", "skipped"),
            (jobs[1], "conclusion", "failure"),
            (jobs[0], "run_attempt", 2),
            (jobs[1], "head_sha", "d" * 40),
        ):
            old = target[key]
            target[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                acquisition.private_attempt(self.checked(), command=command)
            target[key] = old
        jobs.append(dict(jobs[0], id=99))
        with self.assertRaises(ValueError):
            acquisition.private_attempt(self.checked(), command=command)

    def test_consumer_in_active_run_requires_completed_producer_and_attester(self):
        run, jobs, command = self.attempt_fixture()
        run.update(status="in_progress", conclusion=None)
        acquisition.private_attempt(self.checked(), command=command)
        jobs[1].update(status="in_progress", conclusion=None)
        with self.assertRaises(ValueError):
            acquisition.private_attempt(self.checked(), command=command)
        acquisition.private_attempt(self.checked(), completed=False, command=command)

    def test_precheckout_bootstraps_match_policy_and_reject_before_any_action(self):
        import yaml

        workflow = yaml.safe_load(
            (
                MODULE.parents[3] / ".github/workflows/private-core-producer.yml"
            ).read_text()
        )
        for job_name in ("private-core", "private-core-attest"):
            step = workflow["jobs"][job_name]["steps"][0]
            code = step["run"].split("\n", 1)[1].rsplit("\nPY", 1)[0]
            env = {
                "PATH": os.environ["PATH"],
                **step["env"],
                "CORE_HANDOFF_POLICY": json.dumps(self.policy),
                "CORE_HANDOFF_CONTEXT": json.dumps(self.context),
                "CORE_HANDOFF_JOB": json.dumps(
                    {
                        "workflow_sha": self.context["producer_sha"],
                        "workflow_ref": self.context["producer_ref"],
                    }
                ),
                "CORE_RUNNER_ENVIRONMENT": "github-hosted",
                "GITHUB_ENV": str(self.parent / "github-env"),
                "GITHUB_OUTPUT": str(self.parent / "github-output"),
            }
            passed = subprocess.run(
                ["python3", "-c", code], env=env, capture_output=True, check=False
            )
            self.assertEqual(passed.returncode, 0, passed.stderr)
            for key in self.policy:
                failed = subprocess.run(
                    ["python3", "-c", code],
                    env=dict(
                        env,
                        CORE_HANDOFF_POLICY=json.dumps(
                            dict(self.policy, **{key: "wrong"})
                        ),
                    ),
                    capture_output=True,
                    check=False,
                )
                self.assertNotEqual(failed.returncode, 0, key)

    def test_writer_only_enters_transport_after_builder_shutdown(self):
        import yaml

        workflow = yaml.safe_load(
            (
                MODULE.parents[3] / ".github/workflows/private-core-producer.yml"
            ).read_text()
        )
        job = workflow["jobs"]["private-core"]
        self.assertNotIn("R2_", json.dumps(job.get("env", {})))
        steps = job["steps"]
        writer = [i for i, step in enumerate(steps) if "WRITER" in json.dumps(step)]
        self.assertEqual(writer, [len(steps) - 1])
        self.assertIn("systemctl stop docker.service docker.socket", steps[-2]["run"])
        self.assertNotIn("continue-on-error", steps[-2])
        self.assertNotIn("READER", json.dumps(job))
        self.assertNotIn("WRITER", json.dumps(workflow["jobs"]["private-core-attest"]))
        self.assertIs(
            workflow[True]["workflow_call"]["inputs"]["private_core_handoff"][
                "default"
            ],
            False,
        )

    def test_new_command_withholds_credentials_and_reaps_failed_verifier(self):
        patch, children = GhTransportTests.child(
            self, "import sys; sys.stderr.write('SECRET'); sys.exit(1)"
        )
        with patch, self.assertRaises(ValueError) as caught:
            acquisition.bounded_command(["gh", "attestation", "verify", "archive"])
        self.assertNotIn("SECRET", str(caught.exception))
        self.assertIsNotNone(children[0].returncode)
        patch, children = GhTransportTests.child(self, "print('output')")
        with (
            patch as spawn,
            mock.patch.dict(
                os.environ, {"GH_DEBUG": "api", "R2_SECRET_ACCESS_KEY": "SECRET"}
            ),
        ):
            self.assertEqual(
                acquisition.bounded_command(["gh", "api", "endpoint"]), b"output\n"
            )
        self.assertNotIn("GH_DEBUG", spawn.call_args.kwargs["env"])
        self.assertNotIn("R2_SECRET_ACCESS_KEY", spawn.call_args.kwargs["env"])

    def test_native_command_failure_cannot_become_authenticated_handoff(self):
        def failed(argv):
            raise ValueError("SECRET from verifier stderr")

        with self.assertRaisesRegex(
            ValueError, "Native gh verification failed"
        ) as caught:
            acquisition.verify_native(
                self.checked(), self.parent / "core-oci.zip", self.facts, command=failed
            )
        self.assertNotIn("SECRET", str(caught.exception))
        with (
            mock.patch.object(acquisition, "private_attempt", return_value=({}, [])),
            mock.patch.object(
                acquisition.R2Transport,
                "stream",
                return_value=(chunk for chunk in [self.fixture.archive]),
            ),
            mock.patch.object(
                acquisition,
                "verify_native",
                side_effect=ValueError("wrong native identity"),
            ),
            self.assertRaisesRegex(ValueError, "wrong native identity"),
        ):
            acquisition.acquire_private(
                self.checked(), self.facts, self.parent / "rejected"
            )

    def test_separate_authenticated_result_never_grants_release_or_vm_authority(self):
        with (
            mock.patch.object(
                acquisition, "private_attempt", return_value=({}, [])
            ) as api,
            mock.patch.object(
                acquisition.R2Transport,
                "stream",
                return_value=(chunk for chunk in [self.fixture.archive]),
            ),
            mock.patch.object(acquisition, "verify_native") as verify,
        ):
            result = acquisition.acquire_private(
                self.checked(), self.facts, self.parent / "handoff"
            )
        self.assertEqual(api.call_count, 2)
        verify.assert_called_once()
        self.assertEqual(result["kind"], "authenticated-private-core-handoff")
        for field in ("production_ready", "runtime_verified", "release_authorized"):
            self.assertIs(result[field], False)

    def test_new_command_limits_output_and_time_without_leaking_stderr(self):
        patch, children = GhTransportTests.child(
            self, "print('oversized SECRET output')"
        )
        with (
            patch,
            mock.patch.object(acquisition, "MAX_JSON", 1),
            self.assertRaises(ValueError) as caught,
        ):
            acquisition.bounded_command(["gh", "attestation", "verify", "archive"])
        self.assertNotIn("SECRET", str(caught.exception))
        self.assertIsNotNone(children[0].returncode)
        patch, children = GhTransportTests.child(self, "import time; time.sleep(30)")
        with (
            patch,
            mock.patch.object(acquisition.time, "monotonic", side_effect=[0, 181]),
            self.assertRaises(ValueError),
        ):
            acquisition.bounded_command(["gh", "attestation", "verify", "archive"])
        self.assertIsNotNone(children[0].returncode)

    def test_build_only_runs_trusted_host_command_without_credentials_or_entitlements(
        self,
    ):
        source = self.parent / "source"
        recipe = source / "editions/core/Containerfile"
        recipe.parent.mkdir(parents=True)
        recipe.write_text(
            "ARG base=registry.fedoraproject.org/fedora-bootc:45\n"
            "FROM scratch AS ctx-scripts\n"
            "FROM ${base} AS python-tools\n"
            "FROM ${base}\n"
        )
        tooling_file = (
            self.parent
            / "trusted-tooling/.github/scripts/workflow/core_build_acquisition.py"
        )
        env = {
            "GITHUB_WORKSPACE": str(self.parent),
            "CORE_HANDOFF_POLICY": json.dumps(self.policy),
            "CORE_HANDOFF_CONTEXT": json.dumps(self.context),
        }
        argv = [
            "core_build_acquisition.py",
            "build",
            "--output",
            str(self.parent / "layout"),
        ]
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(acquisition, "__file__", str(tooling_file)),
            mock.patch.object(acquisition.sys, "argv", argv),
            mock.patch.object(
                acquisition, "bounded_command", return_value=SOURCE.encode()
            ),
            mock.patch.object(acquisition.subprocess, "run") as run,
            mock.patch.object(acquisition.oci, "export_layout") as export,
        ):
            self.assertEqual(acquisition.private_main(), 0)
            args, kwargs = run.call_args
            self.assertEqual(args[0][:3], ["docker", "buildx", "build"])
            self.assertEqual(args[0][-1], str(source))
            self.assertIn(
                "base=registry.fedoraproject.org/fedora-bootc:45@"
                + self.policy["base_digest"],
                args[0],
            )
            self.assertEqual(
                self.base_reader.get.call_args_list[0].args[:2],
                ("manifests", "45"),
            )
            self.assertEqual(
                self.base_reader.get.call_args_list[1].args[:2],
                ("manifests", self.policy["base_digest"]),
            )
            self.assertLess(
                self.base_reader.get.call_args_list[0].args[2],
                self.base_reader.get.call_args_list[1].args[2] + 1,
            )
            for forbidden in (
                "--allow",
                "--secret",
                "--ssh",
                "--push",
                "--cache-to",
                "--cache-from",
                "--privileged",
            ):
                self.assertNotIn(forbidden, args[0])
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            export.assert_called_once()
            run.reset_mock()
            with mock.patch.dict(
                os.environ, {"R2_SECRET_ACCESS_KEY": "must-not-enter-build"}
            ):
                self.assertEqual(acquisition.private_main(), 1)
                run.assert_not_called()

    def test_build_refuses_unapproved_child_before_invoking_builder(self):
        source = self.parent / "source"
        recipe = source / "editions/core/Containerfile"
        recipe.parent.mkdir(parents=True)
        recipe.write_text(
            "ARG base=registry.fedoraproject.org/fedora-bootc:45\n"
            "FROM scratch AS ctx-scripts\n"
            "FROM ${base} AS python-tools\n"
            "FROM ${base}\n"
        )
        tooling_file = (
            self.parent
            / "trusted-tooling/.github/scripts/workflow/core_build_acquisition.py"
        )
        env = {
            "GITHUB_WORKSPACE": str(self.parent),
            "CORE_HANDOFF_POLICY": json.dumps(
                dict(self.policy, base_digest="sha256:" + "f" * 64)
            ),
            "CORE_HANDOFF_CONTEXT": json.dumps(self.context),
        }
        output = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(acquisition, "__file__", str(tooling_file)),
            mock.patch.object(
                acquisition.sys,
                "argv",
                [
                    "core_build_acquisition.py",
                    "build",
                    "--output",
                    str(self.parent / "layout"),
                ],
            ),
            mock.patch.object(
                acquisition, "bounded_command", return_value=SOURCE.encode()
            ),
            mock.patch.object(acquisition.subprocess, "run") as run,
            contextlib.redirect_stderr(output),
        ):
            self.assertEqual(acquisition.private_main(), 1)
            run.assert_not_called()
            self.assertEqual(
                output.getvalue().strip(),
                "Private core build failed at stage=approved_base_resolution phase=index_fetch_verify",
            )
            self.assertEqual(
                self.base_reader.get.call_args_list[0].args[:2], ("manifests", "45")
            )

    def private_build_cli(self):
        source = self.parent / "source"
        recipe = source / "editions/core/Containerfile"
        recipe.parent.mkdir(parents=True, exist_ok=True)
        recipe.write_text(
            "ARG base=registry.fedoraproject.org/fedora-bootc:45\n"
            "FROM scratch AS ctx-scripts\n"
            "FROM ${base} AS python-tools\n"
            "FROM ${base}\n"
        )
        tooling_file = (
            self.parent
            / "trusted-tooling/.github/scripts/workflow/core_build_acquisition.py"
        )
        env = {
            "GITHUB_WORKSPACE": str(self.parent),
            "CORE_HANDOFF_POLICY": json.dumps(self.policy),
            "CORE_HANDOFF_CONTEXT": json.dumps(self.context),
        }
        argv = [
            "core_build_acquisition.py",
            "build",
            "--output",
            str(self.parent / "layout"),
        ]
        return source, tooling_file, env, argv

    def test_build_cli_reports_safe_base_phases(self):
        source, tooling_file, env, argv = self.private_build_cli()
        marker = "PLANTED_PRIVATE_DIAGNOSTIC_SECRET"
        cases = (
            ("recipe_guard", "recipe"),
            ("index_fetch_verify", "index"),
            ("index_fetch_verify", "index_bind"),
            ("child_manifest_fetch_bind", "manifest"),
            ("child_manifest_fetch_bind", "manifest_bind"),
            ("config_fetch", "config"),
            ("config_bind_diffid_parse", "parse"),
        )
        for phase, failure in cases:
            with self.subTest(phase=phase):
                output = io.StringIO()
                recipe = source / "editions/core/Containerfile"
                original_recipe = recipe.read_text()
                if failure == "recipe":
                    recipe.write_text(marker)

                def get(kind, reference, deadline, failure=failure):
                    if (failure, kind, reference) == ("index", "manifests", "45"):
                        raise ValueError(marker)
                    if (
                        failure == "manifest"
                        and kind == "manifests"
                        and reference != "45"
                    ):
                        raise ValueError(marker)
                    if failure == "config" and kind == "blobs":
                        raise ValueError(marker)
                    return self.base_responses[kind, reference]

                with (
                    mock.patch.dict(os.environ, env, clear=True),
                    mock.patch.object(acquisition, "__file__", str(tooling_file)),
                    mock.patch.object(acquisition.sys, "argv", argv),
                    mock.patch.object(
                        acquisition, "bounded_command", return_value=SOURCE.encode()
                    ),
                    mock.patch.object(self.base_reader, "get", side_effect=get),
                    mock.patch.object(
                        acquisition.oci,
                        "base_manifest_binding",
                        side_effect=ValueError(marker)
                        if failure == "index_bind"
                        else None,
                        wraps=acquisition.oci.base_manifest_binding,
                    ),
                    mock.patch.object(
                        acquisition.oci,
                        "base_manifest_config",
                        side_effect=ValueError(marker)
                        if failure == "manifest_bind"
                        else None,
                        wraps=acquisition.oci.base_manifest_config,
                    ),
                    mock.patch.object(
                        acquisition.oci,
                        "base_diff_ids_for_child",
                        side_effect=ValueError(marker) if failure == "parse" else None,
                        wraps=acquisition.oci.base_diff_ids_for_child,
                    ),
                    mock.patch.object(acquisition.subprocess, "run") as run,
                    contextlib.redirect_stderr(output),
                ):
                    self.assertEqual(acquisition.private_main(), 1)
                    run.assert_not_called()
                recipe.write_text(original_recipe)
                self.assertEqual(
                    output.getvalue().strip(),
                    f"Private core build failed at stage=approved_base_resolution phase={phase}",
                )
                self.assertNotIn(marker, output.getvalue())

    def test_build_failure_rejects_unlisted_phase(self):
        output = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            contextlib.redirect_stderr(output),
        ):
            acquisition.private_build_failure(
                "approved_base_resolution", ValueError("secret"), "secret"
            )
        self.assertEqual(
            output.getvalue().strip(),
            "Private core build failed at stage=approved_base_resolution",
        )

    def test_build_cli_reports_fixed_preflight_stage_without_path_or_secret(self):
        _, tooling_file, env, argv = self.private_build_cli()
        marker = "PLANTED_PRIVATE_DIAGNOSTIC_SECRET"
        env["GITHUB_WORKSPACE"] = str(self.parent / marker)
        output = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(acquisition, "__file__", str(tooling_file)),
            mock.patch.object(acquisition.sys, "argv", argv),
            contextlib.redirect_stderr(output),
            mock.patch.object(acquisition.subprocess, "run") as run,
        ):
            self.assertEqual(acquisition.private_main(), 1)
        self.assertEqual(
            output.getvalue().strip(),
            "Private core build failed at stage=tooling_path_guard",
        )
        self.assertNotIn(marker, output.getvalue())
        run.assert_not_called()

    def test_build_cli_announces_entry_before_policy_validation(self):
        result = subprocess.run(
            [
                acquisition.sys.executable,
                str(MODULE),
                "build",
                "--output",
                str(self.parent / "layout"),
            ],
            capture_output=True,
            text=True,
            env={"GITHUB_ACTIONS": "true", "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(
            result.stdout.splitlines(),
            [
                "::notice::Private core build CLI entered",
                "::error::Private core build failed at stage=policy_validation",
            ],
        )
        self.assertEqual(result.stderr, "")

    def test_build_cli_reports_only_bounded_buildx_exit_status(self):
        _, tooling_file, env, argv = self.private_build_cli()
        env["GITHUB_ACTIONS"] = "true"
        marker = "PLANTED_PRIVATE_DIAGNOSTIC_SECRET"
        failure = subprocess.CalledProcessError(
            37,
            ["docker", "buildx", "build"],
            output=marker,
            stderr=marker,
        )
        output, errors = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(acquisition, "__file__", str(tooling_file)),
            mock.patch.object(acquisition.sys, "argv", argv),
            mock.patch.object(
                acquisition, "bounded_command", return_value=SOURCE.encode()
            ),
            mock.patch.object(
                acquisition.subprocess, "run", side_effect=failure
            ) as run,
            mock.patch.object(acquisition.oci, "export_layout") as export,
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            self.assertEqual(acquisition.private_main(), 1)
        self.assertEqual(
            output.getvalue().splitlines(),
            [
                "::notice::Private core build CLI entered",
                "::error::Private core build failed at stage=buildx exit_code=37",
            ],
        )
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(run.call_args.kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)
        export.assert_not_called()

    def test_build_cli_withholds_unexpected_failure_details(self):
        _, tooling_file, env, argv = self.private_build_cli()
        env["GITHUB_ACTIONS"] = "true"
        output, errors = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(acquisition, "__file__", str(tooling_file)),
            mock.patch.object(acquisition.sys, "argv", argv),
            mock.patch.object(
                acquisition, "bounded_command", return_value=SOURCE.encode()
            ),
            mock.patch.object(
                acquisition,
                "load_base_diff_ids",
                side_effect=RuntimeError("PLANTED_PRIVATE_DIAGNOSTIC_SECRET"),
            ),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            self.assertEqual(acquisition.private_main(), 1)
        self.assertEqual(
            output.getvalue().splitlines(),
            [
                "::notice::Private core build CLI entered",
                "::error::Private core build failed at stage=unknown",
            ],
        )
        self.assertEqual(errors.getvalue(), "")

    def test_build_cli_reports_oci_export_stage_without_exception_details(self):
        _, tooling_file, env, argv = self.private_build_cli()
        output = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(acquisition, "__file__", str(tooling_file)),
            mock.patch.object(acquisition.sys, "argv", argv),
            mock.patch.object(
                acquisition, "bounded_command", return_value=SOURCE.encode()
            ),
            mock.patch.object(acquisition.subprocess, "run"),
            mock.patch.object(
                acquisition.oci,
                "export_layout",
                side_effect=OSError("PLANTED_PRIVATE_DIAGNOSTIC_SECRET"),
            ),
            contextlib.redirect_stderr(output),
        ):
            self.assertEqual(acquisition.private_main(), 1)
        self.assertEqual(
            output.getvalue().strip(),
            "Private core build failed at stage=oci_export",
        )
        self.assertNotIn("PLANTED_PRIVATE_DIAGNOSTIC_SECRET", output.getvalue())

    def test_build_cli_success_keeps_existing_build_and_export_calls(self):
        _, tooling_file, env, argv = self.private_build_cli()
        env["GITHUB_ACTIONS"] = "true"
        output, errors = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(acquisition, "__file__", str(tooling_file)),
            mock.patch.object(acquisition.sys, "argv", argv),
            mock.patch.object(
                acquisition, "bounded_command", return_value=SOURCE.encode()
            ),
            mock.patch.object(acquisition.subprocess, "run") as run,
            mock.patch.object(acquisition.oci, "export_layout") as export,
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            self.assertEqual(acquisition.private_main(), 0)
        self.assertEqual(
            output.getvalue(), "::notice::Private core build CLI entered\n"
        )
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(
            run.call_args.args[0][:4],
            [
                "docker",
                "buildx",
                "build",
                "--builder",
            ],
        )
        self.assertEqual(run.call_args.kwargs["check"], True)
        self.assertEqual(run.call_args.kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)
        export.assert_called_once_with(
            "private-core:handoff",
            Path(self.parent / "layout"),
            "core",
            docker_host="unix:///var/run/docker.sock",
        )

    def test_core_recipe_maps_every_base_from_to_pinned_build_argument(self):
        recipe = (
            Path(__file__).resolve().parents[1] / "editions/core/Containerfile"
        ).read_bytes()
        reference = (
            "registry.fedoraproject.org/fedora-bootc:45@" + self.policy["base_digest"]
        )
        acquisition.verify_core_base_recipe(recipe, reference)
        for changed in (
            recipe.replace(
                b"FROM ${base}", b"FROM registry.fedoraproject.org/fedora-bootc:45", 1
            ),
            recipe.replace(b"FROM ${base}", b"FROM ${other}", 1),
        ):
            with self.assertRaises(ValueError):
                acquisition.verify_core_base_recipe(changed, reference)

    def test_r2_absolute_deadline_interrupts_blocking_transaction(self):
        for stage in ("endheaders", "getresponse", "read", "send"):
            with self.subTest(stage=stage):
                connection = mock.Mock()
                response = connection.getresponse.return_value
                response.status = 200
                response.getheader.return_value = self.facts["archive_size"]
                response.read.side_effect = [self.fixture.archive, b""]
                progress = []

                def trickle(
                    *args, progress=progress, stage=stage, response=response, **kwargs
                ):
                    until = time.monotonic() + 0.35
                    while time.monotonic() < until:
                        time.sleep(0.005)
                        progress.append(b"x")
                    return self.fixture.archive if stage == "read" else response

                target = response if stage == "read" else connection
                getattr(target, stage).side_effect = trickle
                handler = signal.getsignal(signal.SIGALRM)
                started = time.monotonic()
                with (
                    mock.patch.dict(
                        os.environ,
                        {
                            "R2_ACCESS_KEY_ID": "a" * 32,
                            "R2_SECRET_ACCESS_KEY": "b" * 64,
                        },
                    ),
                    mock.patch.object(
                        acquisition.http.client,
                        "HTTPSConnection",
                        return_value=connection,
                    ),
                    mock.patch.object(
                        acquisition, "R2_TRANSACTION_SECONDS", 0.1, create=True
                    ),
                    self.assertRaisesRegex(
                        TimeoutError, "^R2 transaction deadline exceeded$"
                    ),
                ):
                    if stage == "send":
                        acquisition.R2Transport().upload(
                            self.facts["object_key"],
                            io.BytesIO(self.fixture.archive),
                            self.facts,
                        )
                    else:
                        list(
                            acquisition.R2Transport().stream(
                                self.facts["object_key"],
                                len(self.fixture.archive),
                                started + 0.1,
                            )
                        )
                self.assertLess(time.monotonic() - started, 0.3)
                self.assertTrue(progress)
                connection.close.assert_called_once()
                self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
                self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_r2_deadline_interrupts_connection_construction(self):
        def blocked_connection(*args, **kwargs):
            time.sleep(0.35)
            return mock.Mock()

        handler = signal.getsignal(signal.SIGALRM)
        with (
            mock.patch.dict(
                os.environ,
                {
                    "R2_ACCESS_KEY_ID": "a" * 32,
                    "R2_SECRET_ACCESS_KEY": "b" * 64,
                },
            ),
            mock.patch.object(
                acquisition.http.client,
                "HTTPSConnection",
                side_effect=blocked_connection,
            ),
            self.assertRaisesRegex(TimeoutError, "^R2 transaction deadline exceeded$"),
        ):
            list(
                acquisition.R2Transport().stream(
                    self.facts["object_key"],
                    len(self.fixture.archive),
                    time.monotonic() + 0.1,
                )
            )
        self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_r2_rejects_expired_deadline_before_connection_or_upload(self):
        with (
            mock.patch.dict(
                os.environ,
                {
                    "R2_ACCESS_KEY_ID": "a" * 32,
                    "R2_SECRET_ACCESS_KEY": "b" * 64,
                },
            ),
            mock.patch.object(acquisition.http.client, "HTTPSConnection") as connect,
        ):
            for method in ("GET", "PUT"):
                with self.subTest(method=method):
                    source = mock.Mock()
                    request = acquisition.R2Transport().request(
                        method,
                        self.facts["object_key"],
                        self.facts["archive_sha256"],
                        source=source,
                        deadline=time.monotonic() - 1,
                    )
                    with self.assertRaisesRegex(
                        TimeoutError, "^R2 transaction deadline exceeded$"
                    ):
                        next(request)
                    source.read.assert_not_called()
            connect.assert_not_called()

    def test_r2_rejects_active_or_nested_alarm_without_clobbering(self):
        handler = signal.getsignal(signal.SIGALRM)
        signal.setitimer(signal.ITIMER_REAL, 10, 10)
        try:
            with (
                self.assertRaisesRegex(ValueError, "unoccupied main-thread timer"),
                acquisition.r2_deadline(time.monotonic() + 1),
            ):
                self.fail("active alarm accepted")
            remaining, interval = signal.getitimer(signal.ITIMER_REAL)
            self.assertGreater(remaining, 9)
            self.assertEqual(interval, 10)
            self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        with acquisition.r2_deadline(time.monotonic() + 10):
            active_handler = signal.getsignal(signal.SIGALRM)
            with (
                self.assertRaisesRegex(ValueError, "unoccupied main-thread timer"),
                acquisition.r2_deadline(time.monotonic() + 1),
            ):
                self.fail("nested alarm accepted")
            self.assertEqual(signal.getsignal(signal.SIGALRM), active_handler)
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0], 9)
        self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_r2_rejects_worker_thread_without_changing_main_timer(self):
        failures = []

        def worker():
            try:
                with acquisition.r2_deadline(time.monotonic() + 1):
                    failures.append("worker accepted")
            except ValueError as error:
                failures.append(str(error))

        handler = signal.getsignal(signal.SIGALRM)
        thread = acquisition.threading.Thread(target=worker)
        thread.start()
        thread.join(timeout=1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(
            failures, ["R2 transaction requires an unoccupied main-thread timer"]
        )
        self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_r2_fixed_endpoint_conditional_put_and_private_get_no_redirect(self):
        connection = mock.Mock()
        response = connection.getresponse.return_value
        response.status = 200
        response.getheader.return_value = self.facts["archive_size"]
        response.read.side_effect = [self.fixture.archive, b""]
        with (
            mock.patch.dict(
                os.environ,
                {"R2_ACCESS_KEY_ID": "a" * 32, "R2_SECRET_ACCESS_KEY": "b" * 64},
            ),
            mock.patch.object(
                acquisition.http.client, "HTTPSConnection", return_value=connection
            ) as connect,
        ):
            reader = acquisition.R2Transport()
            self.assertEqual(
                b"".join(
                    reader.stream(
                        self.facts["object_key"],
                        len(self.fixture.archive),
                        time.monotonic() + 3,
                    )
                ),
                self.fixture.archive,
            )
            connect.assert_called_with(acquisition.R2_HOST, timeout=30)
            connection.putrequest.assert_called_with(
                "GET",
                "/luminus-images-staging/" + self.facts["object_key"],
                skip_host=True,
                skip_accept_encoding=True,
            )
            reader.upload(
                self.facts["object_key"], io.BytesIO(self.fixture.archive), self.facts
            )
            connection.putheader.assert_any_call("if-none-match", "*")
            connection.send.assert_called_with(self.fixture.archive)
            response.status = 302
            with self.assertRaisesRegex(ValueError, "response withheld"):
                list(
                    reader.stream(
                        self.facts["object_key"],
                        len(self.fixture.archive),
                        time.monotonic() + 3,
                    )
                )
            for key in (
                "../archive",
                "https://evil.invalid/archive",
                self.facts["object_key"] + "?token=x",
            ):
                with self.assertRaises(ValueError):
                    list(reader.stream(key, 1, time.monotonic() + 3))
        self.assertTrue(connection.close.called)

    def test_private_diff_id_verification_has_a_transaction_timer(self):
        original = acquisition.oci.verify_diff_ids
        handler = signal.getsignal(signal.SIGALRM)

        def verify(*args):
            remaining, interval = signal.getitimer(signal.ITIMER_REAL)
            self.assertGreater(remaining, 0)
            self.assertLessEqual(remaining, acquisition.oci.DIFFID_TIMEOUT_SECONDS)
            self.assertEqual(interval, 0)
            return original(*args)

        with mock.patch.object(acquisition.oci, "verify_diff_ids", side_effect=verify):
            self.download()
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM), handler)

    def test_private_diff_id_verification_never_replaces_an_active_timer(self):
        handler = signal.getsignal(signal.SIGALRM)
        signal.setitimer(signal.ITIMER_REAL, 10)
        try:
            with self.assertRaisesRegex(ValueError, "unoccupied main-thread timer"):
                self.download()
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0], 0)
            self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)

    def test_private_download_rejects_forged_diff_ids_with_all_hashes_recomputed(self):
        files = self.fixture.files
        index = json.loads(files["index.json"])
        manifest = json.loads(files["blobs/sha256/" + self.fixture.digest[7:]])
        config = json.loads(files["blobs/sha256/" + manifest["config"]["digest"][7:]])
        config["rootfs"]["diff_ids"] = ["sha256:" + "0" * 64]

        def replace_blob(value, descriptor):
            raw = json.dumps(value).encode()
            digest = hashlib.sha256(raw).hexdigest()
            files["blobs/sha256/" + digest] = raw
            descriptor.update(digest="sha256:" + digest, size=len(raw))

        replace_blob(config, manifest["config"])
        replace_blob(manifest, index["manifests"][0])
        files["index.json"] = json.dumps(index).encode()
        self.fixture.repack()
        facts = dict(
            self.facts,
            manifest_digest=index["manifests"][0]["digest"],
            archive_size=str(len(self.fixture.archive)),
            archive_sha256=hashlib.sha256(self.fixture.archive).hexdigest(),
        )
        with self.assertRaisesRegex(ValueError, "decompressed OCI diff_id mismatch"):
            self.download(facts)

    def test_private_download_validates_real_gzip_diff_ids(self):
        files = self.fixture.files
        index = json.loads(files["index.json"])
        manifest = json.loads(files["blobs/sha256/" + self.fixture.digest[7:]])
        layer = manifest["layers"][0]
        raw = gzip.compress(files["blobs/sha256/" + layer["digest"][7:]], mtime=0)
        digest = hashlib.sha256(raw).hexdigest()
        files["blobs/sha256/" + digest] = raw
        layer.update(
            digest="sha256:" + digest,
            size=len(raw),
            mediaType="application/vnd.oci.image.layer.v1.tar+gzip",
        )
        raw = json.dumps(manifest).encode()
        digest = hashlib.sha256(raw).hexdigest()
        files["blobs/sha256/" + digest] = raw
        index["manifests"][0].update(digest="sha256:" + digest, size=len(raw))
        files["index.json"] = json.dumps(index).encode()
        self.fixture.repack()
        facts = dict(
            self.facts,
            manifest_digest="sha256:" + digest,
            archive_size=str(len(self.fixture.archive)),
            archive_sha256=hashlib.sha256(self.fixture.archive).hexdigest(),
        )
        self.assertEqual(self.download(facts), facts)

    def test_policy_base_must_match_real_core_prefix_not_embedded_claims(self):
        raw = base_metadata_fixture(["sha256:" + "f" * 64])
        self.policy["base_digest"] = "sha256:" + hashlib.sha256(raw[1]).hexdigest()
        self.fixture.files["core-handoff-policy.json"] = json.dumps(
            dict(self.policy, run_id="12", run_attempt="1"),
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        self.fixture.repack()
        self.facts.update(
            policy_sha256=acquisition.private_policy_sha256(self.checked()),
            archive_sha256=hashlib.sha256(self.fixture.archive).hexdigest(),
            archive_size=str(len(self.fixture.archive)),
        )
        responses = {
            ("manifests", "45"): raw[0],
            ("manifests", "sha256:" + hashlib.sha256(raw[1]).hexdigest()): raw[1],
            ("blobs", "sha256:" + hashlib.sha256(raw[2]).hexdigest()): raw[2],
        }
        reader = mock.Mock()
        reader.get.side_effect = lambda kind, digest, deadline: responses[kind, digest]
        with (
            mock.patch.object(
                acquisition, "FedoraMetadataTransport", create=True, return_value=reader
            ),
            self.assertRaisesRegex(ValueError, "Fedora base diff_ids prefix mismatch"),
        ):
            self.download()

    def test_independent_base_prefix_survives_recompression_but_not_core_rewrites(self):
        base_payloads = [b"first base layer", b"second base layer"]
        base_ids = [
            "sha256:" + hashlib.sha256(value).hexdigest() for value in base_payloads
        ]
        raw = base_metadata_fixture(base_ids)
        self.policy["base_digest"] = "sha256:" + hashlib.sha256(raw[1]).hexdigest()
        self.base_responses.clear()
        self.base_responses.update(
            {
                ("manifests", "45"): raw[0],
                ("manifests", self.policy["base_digest"]): raw[1],
                ("blobs", "sha256:" + hashlib.sha256(raw[2]).hexdigest()): raw[2],
            }
        )
        original_parent = self.parent
        cases = {
            "short": base_payloads[:1],
            "reordered": base_payloads[::-1],
            "mismatch": [b"replacement layer", base_payloads[1]],
            "recompressed": [*base_payloads, b"core addition"],
        }
        for case, payloads in cases.items():
            with self.subTest(case=case):
                self.parent = original_parent / case
                self.parent.mkdir()
                files, original_digest = core_oci_sample()
                index = json.loads(files["index.json"])
                manifest = json.loads(files["blobs/sha256/" + original_digest[7:]])
                config = json.loads(
                    files["blobs/sha256/" + manifest["config"]["digest"][7:]]
                )
                config["rootfs"]["diff_ids"] = [
                    "sha256:" + hashlib.sha256(value).hexdigest() for value in payloads
                ]

                def store(value, files=files):
                    digest = "sha256:" + hashlib.sha256(value).hexdigest()
                    files["blobs/sha256/" + digest[7:]] = value
                    return {"digest": digest, "size": len(value)}

                manifest["layers"] = []
                for payload in payloads:
                    compressed = gzip.compress(payload, mtime=12345)
                    self.assertNotEqual(
                        hashlib.sha256(compressed).digest(),
                        hashlib.sha256(gzip.compress(payload, mtime=0)).digest(),
                    )
                    manifest["layers"].append(
                        dict(
                            store(compressed),
                            mediaType="application/vnd.oci.image.layer.v1.tar+gzip",
                        )
                    )
                manifest["config"].update(store(json.dumps(config).encode()))
                index["manifests"][0].update(store(json.dumps(manifest).encode()))
                files["index.json"] = json.dumps(index).encode()
                files["core-handoff-policy.json"] = json.dumps(
                    dict(self.policy, run_id="12", run_attempt="1"),
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode()
                self.fixture.files = files
                self.fixture.repack()
                facts = dict(
                    self.facts,
                    policy_sha256=acquisition.private_policy_sha256(self.checked()),
                    archive_sha256=hashlib.sha256(self.fixture.archive).hexdigest(),
                    archive_size=str(len(self.fixture.archive)),
                    manifest_digest=index["manifests"][0]["digest"],
                )
                with mock.patch.object(
                    acquisition.oci,
                    "verify_diff_ids",
                    wraps=acquisition.oci.verify_diff_ids,
                ) as verify:
                    if case == "recompressed":
                        self.assertEqual(self.download(facts), facts)
                    else:
                        with self.assertRaisesRegex(
                            ValueError, "Fedora base diff_ids prefix mismatch"
                        ):
                            self.download(facts)
                    verify.assert_called_once()
                    if case == "recompressed":
                        verify.reset_mock()
                        self.facts = facts
                        result = self.receipt_acquire(self.parent / "authenticated")
                        verify.assert_called_once()
                        receipt = json.loads(
                            (
                                self.parent
                                / "authenticated"
                                / result["acquisition_receipt"]["path"]
                            ).read_bytes()
                        )
                        self.assertEqual(
                            receipt["layout"]["diff_ids"], config["rootfs"]["diff_ids"]
                        )
                        self.assertEqual(
                            receipt["layout"]["config_digest"],
                            manifest["config"]["digest"],
                        )


class FedoraMetadataTransportTests(unittest.TestCase):
    def setUp(self):
        self.digest = "sha256:" + "a" * 64
        self.cdn_path = "/v2/fedora-bootc/blobs/" + self.digest
        self.location = "https://cdn.registry.fedoraproject.org" + self.cdn_path
        self.responses = []
        self.connections = []
        self.pending = []
        patcher = mock.patch.object(
            acquisition.http.client, "HTTPSConnection", side_effect=self.connect
        )
        self.factory = patcher.start()
        self.addCleanup(patcher.stop)

    def response(self, body=b"{}", status=200, headers=None):
        response = mock.Mock()
        response.status = status
        response.getheaders.return_value = (
            headers
            if headers is not None
            else [
                ("Content-Type", "application/octet-stream"),
                ("Content-Length", str(len(body))),
            ]
        )
        stream = io.BytesIO(body)
        response.read.side_effect = stream.read
        self.responses.append(response)
        self.pending.append(response)
        return response

    def connect(self, *args, **kwargs):
        self.assertTrue(self.pending, "unexpected extra connection")
        connection = mock.Mock()
        connection.getresponse.return_value = self.pending.pop(0)
        self.connections.append(connection)
        return connection

    def get(self, kind="blobs", deadline=None):
        return acquisition.FedoraMetadataTransport().get(
            kind, self.digest, time.monotonic() + 60 if deadline is None else deadline
        )

    def assert_closed(self):
        for response in self.responses:
            response.close.assert_called_once_with()
        for connection in self.connections:
            connection.close.assert_called_once_with()

    def test_fixed_digest_endpoint_anonymous_default_tls_no_proxy(self):
        self.response()
        with mock.patch.dict(
            os.environ,
            {
                "HTTPS_PROXY": "http://attacker.invalid",
                "GH_TOKEN": "secret",
                "R2_SECRET_ACCESS_KEY": "secret",
            },
        ):
            self.assertEqual(self.get(), b"{}")
        args, kwargs = self.factory.call_args
        self.assertEqual(args, ("registry.fedoraproject.org",))
        self.assertEqual(set(kwargs), {"timeout"})
        self.assertGreater(kwargs["timeout"], 0)
        self.assertLessEqual(kwargs["timeout"], 15)
        method, path = self.connections[0].request.call_args.args
        self.assertEqual(
            (method, path), ("GET", "/v2/fedora-bootc/blobs/" + self.digest)
        )
        self.assertEqual(
            set(self.connections[0].request.call_args.kwargs["headers"]),
            {"Accept", "Accept-Encoding"},
        )
        self.assert_closed()

    def test_only_config_can_redirect_once_with_fresh_anonymous_headers(self):
        self.response(
            status=302,
            headers=[("Location", self.location), ("Set-Cookie", "secret")],
        )
        self.response()
        self.assertEqual(self.get(), b"{}")
        self.assertEqual(
            self.factory.call_args.args, ("cdn.registry.fedoraproject.org",)
        )
        self.assertEqual(
            self.connections[-1].request.call_args.args, ("GET", self.cdn_path)
        )
        self.assertEqual(
            self.connections[-1].request.call_args.kwargs,
            self.connections[-2].request.call_args.kwargs,
        )
        self.assert_closed()

    def test_redirect_boundary_rejects_other_hosts_paths_schemes_ports_and_authorities(
        self,
    ):
        locations = [
            self.location.replace("https:", "http:"),
            self.location.replace(
                "cdn.registry.fedoraproject.org", "registry.fedoraproject.org"
            ),
            self.location.replace(
                "cdn.registry.fedoraproject.org",
                "cdn.registry.fedoraproject.org.attacker.invalid",
            ),
            self.location.replace(
                "cdn.registry.fedoraproject.org", "user@cdn.registry.fedoraproject.org"
            ),
            self.location.replace(
                "cdn.registry.fedoraproject.org", "cdn.registry.fedoraproject.org:444"
            ),
            self.location.replace(
                "cdn.registry.fedoraproject.org", "cdn.registry.fedoraproject.org:443"
            ),
            self.location.replace("/blobs/", "/other/"),
            self.location.replace("/blobs/", "/blobs/../"),
            self.location + "?opaque=secret-signature",
            self.location + "?",
            self.location + "#fragment",
            self.location + "#",
            self.location + "\n",
            "/relative",
            "//cdn.registry.fedoraproject.org" + self.cdn_path,
            self.location[:-1] + "b",
            "https://cdn.registry.fedoraproject.org%2f.attacker.invalid"
            + self.cdn_path,
        ]
        for location in locations:
            with self.subTest(location=location):
                count = len(self.connections)
                self.response(status=302, headers=[("Location", location)])
                with self.assertRaises(ValueError) as error:
                    self.get()
                self.assertNotIn("secret-signature", str(error.exception))
                self.assertEqual(len(self.connections), count + 1)
        self.assert_closed()

    def test_manifest_redirects_and_cdn_further_redirects_rejected(self):
        self.response(status=302, headers=[("Location", self.location)])
        with self.assertRaises(ValueError):
            self.get("manifests")
        self.assertEqual(len(self.connections), 1)
        self.response(status=302, headers=[("Location", self.location)])
        self.response(status=302, headers=[("Location", self.location)])
        with self.assertRaises(ValueError):
            self.get()
        self.assertEqual(len(self.connections), 3)
        self.assert_closed()

    def test_auth_statuses_other_redirects_and_missing_duplicate_locations_rejected(
        self,
    ):
        for status, headers in [
            (code, []) for code in (301, 303, 307, 308, 401, 403, 404, 500)
        ] + [(302, []), (302, [("Location", self.location)] * 2)]:
            with self.subTest(status=status, headers=headers):
                self.response(status=status, headers=headers)
                with self.assertRaises(ValueError):
                    self.get()
        self.assert_closed()

    def test_lengths_caps_truncation_and_encodings(self):
        media = ("Content-Type", "application/octet-stream")
        cases = [
            (b"{}", [media, ("Content-Length", value)])
            for value in ("0", "-1", "abc", "1048577", "3", "1")
        ]
        cases += [
            (b"{}", [media, ("Content-Length", "2"), ("Content-Length", "2")]),
            (b"{}", [media, ("Content-Encoding", "gzip")]),
            (b"{}", [("Content-Type", "text/html")]),
            (b"", [media]),
            (b"x" * (1048576 + 1), [media]),
        ]
        for body, headers in cases:
            with self.subTest(length=len(body), headers=headers):
                self.response(body, headers=headers)
                with self.assertRaises(ValueError):
                    self.get()
        self.assert_closed()

    def test_chunked_without_length_and_exact_cap(self):
        for size in (2, 1048576):
            self.response(
                b"x" * size, headers=[("Content-Type", "application/octet-stream")]
            )
            self.assertEqual(len(self.get()), size)
        self.assert_closed()

    def test_ambiguous_or_unsupported_transfer_framing_rejected(self):
        for framing in (
            [("Transfer-Encoding", "chunked"), ("Content-Length", "2")],
            [("Transfer-Encoding", "gzip")],
            [("Transfer-Encoding", "chunked")] * 2,
        ):
            self.response(
                headers=[("Content-Type", "application/octet-stream"), *framing]
            )
            with self.assertRaises(ValueError):
                self.get()
        self.assert_closed()

    def test_absolute_chain_alarm_interrupts_connect_headers_and_drip_reads(self):
        raw = base_metadata_fixture(["sha256:" + "a" * 64])
        expected = "sha256:" + hashlib.sha256(raw[0]).hexdigest()
        handler = signal.getsignal(signal.SIGALRM)
        for phase in ("connect", "headers", "read"):
            with self.subTest(phase=phase):
                response = self.response(
                    raw[0], headers=[("Content-Type", acquisition.oci.INDEX)]
                )

                def blocked(*args, **kwargs):
                    time.sleep(0.3)
                    return b"x"

                if phase == "connect":
                    self.factory.side_effect = blocked
                elif phase == "headers":
                    original = self.connect

                    def headers_blocked(*args, original=original, **kwargs):
                        connection = original(*args, **kwargs)
                        connection.getresponse.side_effect = blocked
                        return connection

                    self.factory.side_effect = headers_blocked
                else:
                    self.factory.side_effect = self.connect
                    response.read.side_effect = blocked
                start = time.monotonic()
                with (
                    mock.patch.object(acquisition, "BASE_METADATA_SECONDS", 0.05),
                    self.assertRaises(ValueError),
                ):
                    acquisition.load_base_diff_ids(expected)
                self.assertLess(time.monotonic() - start, 0.25)
                if phase != "connect":
                    self.connections[-1].close.assert_called_once()
                if phase == "read":
                    response.close.assert_called_once()
                self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
                self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
                self.pending.clear()
                self.factory.side_effect = self.connect

    def test_deadline_before_connection_and_during_read_closes_everything(self):
        with self.assertRaises(ValueError):
            self.get(deadline=time.monotonic() - 1)
        self.factory.assert_not_called()
        response = self.response()
        response.read.side_effect = TimeoutError("opaque=secret-signature")
        with self.assertRaises(ValueError) as error:
            self.get()
        self.assertNotIn("secret-signature", str(error.exception))
        self.assert_closed()

    def test_failures_in_request_headers_body_and_close_do_not_leak_query(self):
        for phase in ("request", "getresponse", "read", "close"):
            with self.subTest(phase=phase):
                response = self.response(
                    status=302, headers=[("Location", self.location)]
                )
                final = self.response()
                if phase in ("read", "close"):
                    getattr(final, phase).side_effect = OSError("secret-signature")
                else:
                    original = self.connect

                    def failing(*args, original=original, phase=phase, **kwargs):
                        connection = original(*args, **kwargs)
                        if args[0] == "cdn.registry.fedoraproject.org":
                            getattr(connection, phase).side_effect = OSError(
                                "secret-signature"
                            )
                        return connection

                    self.factory.side_effect = failing
                with self.assertRaises(ValueError) as error:
                    self.get()
                self.assertNotIn("secret-signature", str(error.exception))
                response.close.assert_called_once()
                self.connections[-1].close.assert_called_once()
                self.pending.clear()
                self.factory.side_effect = self.connect

    def test_invalid_operation_or_digest_never_connects(self):
        for kind, digest in (
            ("tags", self.digest),
            ("blobs", "latest"),
            ("blobs", "sha256:" + "a" * 64 + "/../"),
        ):
            with self.assertRaises(ValueError):
                acquisition.FedoraMetadataTransport().get(
                    kind, digest, time.monotonic() + 60
                )
        self.factory.assert_not_called()

    def test_three_metadata_objects_share_one_absolute_deadline_and_timer(self):
        ids = ["sha256:" + "a" * 64]
        raw = base_metadata_fixture(ids)
        reader = mock.Mock()
        calls = []

        def get(kind, digest, deadline):
            position = len(calls)
            calls.append((kind, digest, deadline))
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0], 0)
            return raw[position]

        reader.get.side_effect = get
        before = time.monotonic()
        self.assertEqual(
            acquisition.load_base_diff_ids(
                "sha256:" + hashlib.sha256(raw[1]).hexdigest(), transport=reader
            ),
            ids,
        )
        self.assertEqual(
            [call[0] for call in calls], ["manifests", "manifests", "blobs"]
        )
        self.assertEqual(
            [call[1] for call in calls],
            [
                "45",
                "sha256:" + hashlib.sha256(raw[1]).hexdigest(),
                "sha256:" + hashlib.sha256(raw[2]).hexdigest(),
            ],
        )
        self.assertEqual(len({call[2] for call in calls}), 1)
        self.assertGreaterEqual(calls[0][2], before + 60)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_full_chain_permits_only_three_registry_gets_and_one_config_cdn_get(self):
        ids = ["sha256:" + "a" * 64]
        raw = base_metadata_fixture(ids)
        config_hex = hashlib.sha256(raw[2]).hexdigest()
        path = f"/v2/fedora-bootc/blobs/sha256:{config_hex}"
        self.response(raw[0], headers=[("Content-Type", acquisition.oci.INDEX)])
        self.response(raw[1], headers=[("Content-Type", acquisition.oci.MANIFEST)])
        self.response(
            status=302,
            headers=[
                (
                    "Location",
                    "https://cdn.registry.fedoraproject.org" + path,
                )
            ],
        )
        self.response(raw[2])
        self.assertEqual(
            acquisition.load_base_diff_ids(
                "sha256:" + hashlib.sha256(raw[1]).hexdigest()
            ),
            ids,
        )
        self.assertEqual(
            [call.args for call in self.factory.call_args_list],
            [("registry.fedoraproject.org",)] * 3
            + [("cdn.registry.fedoraproject.org",)],
        )
        self.assertEqual(
            [connection.request.call_args.args for connection in self.connections[:3]],
            [
                (
                    "GET",
                    "/v2/fedora-bootc/"
                    + (
                        "manifests/45"
                        if n == 0
                        else "manifests/sha256:" + hashlib.sha256(raw[1]).hexdigest()
                        if n == 1
                        else "blobs/sha256:" + hashlib.sha256(raw[2]).hexdigest()
                    ),
                )
                for n in range(3)
            ],
        )
        self.assert_closed()

    def test_bad_index_stops_chain_without_requesting_builder_claims(self):
        reader = mock.Mock()
        reader.get.return_value = b"{}"
        with self.assertRaises(ValueError):
            acquisition.load_base_diff_ids(self.digest, transport=reader)
        reader.get.assert_called_once()


if __name__ == "__main__":
    unittest.main()
