import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import yaml
from test_identity_attestation_matrix import verifier_output
from test_private_declaration_consumer import package

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github/scripts/workflow"))

import testing_feature_policy as policy
import testing_feature_publication as publication

WORKFLOWS = ROOT / ".github/workflows"
PRODUCER = policy.Producer(
    1474434141,
    "luminusOS/system-extensions",
    "luminusOS/system-extensions/.github/workflows/feature-handoff.yml@refs/heads/main",
    ("inventory.json", "luminusos-snapd.raw", "snappy.pp.bz2"),
)
APPROVED = policy.Admission(
    image_repository="luminusOS/images",
    image_repository_id="1118572971",
    image_workflow=".github/workflows/testing-feature-candidate.yml",
    image_source_sha="a" * 40,
    image_source_ref="refs/heads/main",
    image_run_id=11,
    image_run_attempt=2,
    image_digest="sha256:" + "b" * 64,
    candidate_key_sha256="c" * 64,
    target_run_id="22",
    target_run_attempt="3",
    target_workflow_sha="d" * 40,
    feature_id="snapd",
    producer_commit="e" * 40,
    producer_run_id=33,
    producer_attempt=4,
)
DISPATCH = {
    "FEATURE_ID": "snapd",
    "ADMISSION_ID": "approved",
    "DRY_RUN": "true",
    "VERSION": "45.20261210.2",
    "KERNEL": "7.3.8-300.fc45.x86_64",
    "IMAGE_DIGEST": "sha256:" + "f" * 64,
    "BUNDLE_KEY": "",
    "BUNDLE_SHA256": "",
    "REVISION": "",
}


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(policy.PRODUCERS, {"snapd": PRODUCER}))
        self.enterContext(patch.dict(policy.ADMISSIONS, {"approved": APPROVED}))
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_legacy_route_only_accepts_nvidia_bundles(self):
        legacy = DISPATCH | {
            "FEATURE_ID": "nvidia-driver",
            "ADMISSION_ID": "",
            "DRY_RUN": "false",
            "BUNDLE_KEY": "nvidia-testing-bundles/45.20261210.2/7.3.8-300.fc45.x86_64/3/4/nvidia-testing-bundle.tar",
            "BUNDLE_SHA256": "c" * 64,
        }
        self.assertEqual(publication.select(legacy), "nvidia")
        for change in (
            {"FEATURE_ID": "snapd"},
            {"FEATURE_ID": "NVIDIA-DRIVER"},
            {"BUNDLE_SHA256": ""},
            {"BUNDLE_KEY": ""},
            {"BUNDLE_KEY": "unrelated/bundle"},
            {"BUNDLE_SHA256": "wrong"},
            {"REVISION": "9999999"},
            {"ADMISSION_ID": "approved"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                publication.select(legacy | change)

    def test_selector_cli_emits_only_a_validated_route(self):
        output = self.temp / "outputs"
        env = DISPATCH | {
            "GITHUB_OUTPUT": str(output),
            "FEATURE_ID": "nvidia-driver",
            "ADMISSION_ID": "",
            "BUNDLE_KEY": "nvidia-testing-bundles/45.20261210.2/7.3.8-300.fc45.x86_64/3/4/nvidia-testing-bundle.tar",
            "BUNDLE_SHA256": "c" * 64,
        }
        for feature in ("nvidia-driver", "snapd", "nvidia-driver\nroute=preview"):
            with self.subTest(feature=feature):
                output.write_bytes(b"")
                result = subprocess.run(
                    [sys.executable, "-B", publication.__file__, "select"],
                    env=env | {"FEATURE_ID": feature},
                    timeout=15,
                    capture_output=True,
                    check=False,
                )
                allowed = feature == "nvidia-driver"
                self.assertEqual(result.returncode == 0, allowed, result.stderr)
                self.assertEqual(
                    output.read_text(), "route=nvidia\n" if allowed else ""
                )

    def test_preview_keeps_relay_credentials_out_of_verifier_processes(self):
        env = DISPATCH | {
            "RUNNER_TEMP": str(self.temp),
            "AWS_ACCESS_KEY_ID": "read-only",
            "AWS_SECRET_ACCESS_KEY": "test",
            "AWS_SESSION_TOKEN": "session",
        }

        def verify(settings, root):
            self.assertEqual(root, self.temp / "feature-evidence" / "assembled")
            for name in (
                "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY",
                "AWS_SESSION_TOKEN",
            ):
                self.assertNotIn(name, os.environ)
                self.assertEqual(settings[name], env[name])
            return {"dry_run": True}

        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(sys, "argv", ["publish", "preview"]),
            patch.object(publication, "preview", side_effect=verify) as preview,
            patch("sys.stdout", io.StringIO()),
        ):
            publication.main()
            preview.assert_called_once()

    def test_feature_and_approval_must_match_before_fetch(self):
        self.assertEqual(publication.select(DISPATCH), "preview")
        for change in (
            {"ADMISSION_ID": ""},
            {"FEATURE_ID": "nvidia-driver"},
            {"FEATURE_ID": "unknown"},
            {"ADMISSION_ID": "approved\nmode=nvidia"},
            {"DRY_RUN": "false"},
            {"DRY_RUN": "1"},
            {"REVISION": "1"},
            {"BUNDLE_KEY": "key"},
            {"BUNDLE_SHA256": "c" * 64},
            {"IMAGE_DIGEST": "sha256:bad"},
            {"KERNEL": "../x"},
            {"VERSION": "wrong"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                publication.select(DISPATCH | change)

    def test_only_a_reviewed_schema_two_manifest_can_be_published(self):
        release = DISPATCH | {"DRY_RUN": "false"}
        for digest in (None, "", "c" * 63, "C" * 64, "c" * 64 + "\n"):
            with (
                self.subTest(digest=digest),
                patch.dict(policy.PUBLICATIONS, {"approved": digest}),
                self.assertRaises(ValueError),
            ):
                publication.select(release)
        with patch.dict(policy.PUBLICATIONS, {"approved": "f" * 64}):
            self.assertEqual(publication.select(release), "feature")
            self.assertEqual(publication.select(DISPATCH), "preview")
            for change in (
                {"FEATURE_ID": "nvidia-driver"},
                {"ADMISSION_ID": "other"},
                {"BUNDLE_KEY": "other"},
                {"BUNDLE_SHA256": "a" * 64},
                {"REVISION": "4"},
            ):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    publication.select(release | change)
            for names in (
                (),
                ("../file",),
                ("dir/file",),
                ("x", "x"),
                ("z", "a"),
                ("demo+1.raw",),
                ("x" * 101,),
                tuple(f"item-{i:02}" for i in range(65)),
                ("candidate.json",),
            ):
                with (
                    self.subTest(names=names),
                    patch.dict(
                        policy.PRODUCERS,
                        {"snapd": replace(PRODUCER, archive_files=names)},
                    ),
                    self.assertRaises(ValueError),
                ):
                    publication.select(release)
            policy.ADMISSIONS["approved"] = replace(
                APPROVED, feature_id="nvidia-driver"
            )
            with self.assertRaises(ValueError):
                publication.select(release | {"FEATURE_ID": "nvidia-driver"})

    def test_unapproved_attempt_never_gets_downloads_or_relay(self):
        with (
            patch.dict(policy.ADMISSIONS, {}, clear=True),
            patch.object(publication, "download_evidence") as fetch,
            patch.object(publication.relay_transport, "R2") as r2,
        ):
            with self.assertRaises(ValueError):
                publication.preview(DISPATCH, self.temp)
            fetch.assert_not_called()
            r2.assert_not_called()

    def test_fetch_selects_the_authorized_attempts_only(self):
        seen = []
        artifacts = {
            "testing-feature-attestation-11-2": (
                "candidate.json",
                "candidate.json.sig",
                "candidate.bundle",
            ),
            "testing-feature-target-22-3": ("target.json", "target.bundle"),
        }

        def download(repository, run, name, dest):
            seen.append((repository, run, name))
            dest.mkdir()
            for file in artifacts[name]:
                (dest / file).write_bytes(file.encode())

        def metadata(root, index, manifest):
            self.assertEqual(index, APPROVED.image_digest)
            self.assertEqual(manifest, DISPATCH["IMAGE_DIGEST"])
            root.mkdir()
            for name in publication.preflight.SOURCES["oci"]:
                (root / name).write_bytes(b"oci")

        with (
            patch.object(
                publication.release_pipeline, "download", side_effect=download
            ),
            patch.object(publication, "download_oci", side_effect=metadata),
        ):
            root = publication.download_evidence(DISPATCH, self.temp)
        self.assertEqual(
            {p.name for p in root.iterdir()}, set(publication.preflight.FILES)
        )
        for files in artifacts.values():
            for file in files:
                self.assertEqual((root / file).read_bytes(), file.encode())
        self.assertEqual(
            seen,
            [
                ("luminusOS/images", 11, "testing-feature-attestation-11-2"),
                ("luminusOS/images", 22, "testing-feature-target-22-3"),
            ],
        )

    def test_incomplete_image_attestation_cannot_use_the_full_candidate(self):
        def download(repository, run, name, dest):
            dest.mkdir()
            files = (
                ("candidate.bundle",) if run == 11 else ("target.json", "target.bundle")
            )
            for file in files:
                (dest / file).write_bytes(b"evidence")

        with (
            patch.object(
                publication.release_pipeline, "download", side_effect=download
            ) as fetch,
            patch.object(
                publication, "download_oci", side_effect=lambda root, *_: root.mkdir()
            ),
            self.assertRaises(FileNotFoundError) as missing,
        ):
            publication.download_evidence(DISPATCH, self.temp)
        self.assertEqual(missing.exception.filename, "candidate.json")
        self.assertNotIn(
            "testing-feature-candidate-2",
            [call.args[2] for call in fetch.call_args_list],
        )
        self.assertFalse((self.temp / "assembled").exists())

    def test_cross_target_rejected_before_using_relay(self):
        for name in publication.preflight.FILES:
            (self.temp / name).write_bytes(b"{}")
        (self.temp / "target.json").write_bytes(
            canonical(
                {
                    "version": DISPATCH["VERSION"],
                    "architecture": "x86_64",
                    "manifest": DISPATCH["IMAGE_DIGEST"],
                    "kernel": DISPATCH["KERNEL"],
                    "kernel_devel_sha256": "a" * 64,
                }
            )
        )
        for field, other in (
            ("VERSION", "45.20261211.1"),
            ("KERNEL", "7.3.9-300.fc45.x86_64"),
            ("IMAGE_DIGEST", "sha256:" + "c" * 64),
        ):
            with (
                self.subTest(field=field),
                patch.object(publication.relay_transport, "R2") as client,
            ):
                with self.assertRaisesRegex(ValueError, "dispatch differs"):
                    publication.preview(DISPATCH | {field: other}, self.temp)
                client.assert_not_called()

    def test_verifies_both_archive_schemas_without_a_write_client(self):
        for feature in ("nvidia-driver", "snapd"):
            with self.subTest(feature=feature):
                self.check_envelope(feature)

    def test_prepares_only_reviewed_files_from_the_authenticated_archive(self):
        self.check_envelope("snapd", release=True)

    def test_snapd_requires_the_full_producer_recipe(self):
        for missing in PRODUCER.archive_files:
            with (
                self.subTest(missing=missing),
                self.assertRaisesRegex(
                    ValueError, "invalid untrusted hardware relay document"
                ),
            ):
                self.check_envelope("snapd", missing=missing)

    def check_envelope(self, feature, *, missing=None, release=False):
        entry = policy.producer_for(feature)
        config = canonical(
            {
                "os": "linux",
                "architecture": "amd64",
                "config": {
                    "Labels": {"org.opencontainers.image.version": DISPATCH["VERSION"]}
                },
            }
        )
        manifest = canonical(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "size": len(config),
                    "digest": "sha256:" + sha(config),
                },
            }
        )
        image_digest = "sha256:" + sha(manifest)
        policy.ADMISSIONS["approved"] = replace(
            APPROVED,
            feature_id=feature,
            image_digest=image_digest,
            producer_run_id=77,
            producer_attempt=3,
        )
        image, _, producer = policy.admission_for("approved")
        target = {
            "version": DISPATCH["VERSION"],
            "architecture": "x86_64",
            "manifest": image_digest,
            "kernel": DISPATCH["KERNEL"],
            "kernel_devel_sha256": "a" * 64,
        }
        documents = {
            "config.json": config,
            "manifest.json": manifest,
            "index.json": manifest,
            "target.json": canonical(target),
        }
        for name in publication.preflight.FILES:
            (self.temp / name).write_bytes(documents.get(name, b"{}"))
        files = {name: name.encode() for name in entry.archive_files if name != missing}
        claim = {
            "schema": entry.manifest_schema,
            "producer": producer["producer"],
            "target": target,
            "files": {k: {"size": len(v), "sha256": sha(v)} for k, v in files.items()},
        }
        if entry.manifest_schema == 2:
            claim["feature_id"] = feature
        candidate = canonical(claim) + b"\n"
        archive = package(members=[("candidate.json", candidate), *files.items()])
        declaration = canonical(
            {
                "version": 1,
                "feature": feature,
                "nonce": "a" * 64,
                "target": target,
                "producer": producer["producer"],
                "archive": {"sha256": sha(archive), "size": len(archive)},
            }
        )
        envelope = package(
            members=[
                ("declaration.json", declaration),
                ("bundle.json", b"{}"),
                ("candidate.tar", archive),
            ]
        )
        prefix = f"private-envelopes/v1/{entry.repository_id}/77/3/"
        receipt = (
            canonical(
                {
                    "schema": 1,
                    "archive_key": prefix + "candidate.tar",
                    "archive_sha256": sha(envelope),
                    "archive_size": len(envelope),
                    "jti": "synthetic",
                    "received_at": 1,
                    "repository_id": str(entry.repository_id),
                    "repository": entry.repository,
                    "workflow_ref": entry.workflow_ref,
                    "ref": "refs/heads/main",
                    "sha": APPROVED.producer_commit,
                    "run_id": "77",
                    "run_attempt": "3",
                }
            )
            + b"\n"
        )
        objects = {prefix + "receipt.json": receipt, prefix + "candidate.tar": envelope}
        attested = verifier_output(entry.repository)
        verified = attested[0]["verificationResult"]
        verified["signature"]["certificate"]["buildSignerURI"] = producer[
            "workflow_uri"
        ]
        verified["statement"]["subject"][0]["digest"]["sha256"] = sha(declaration)
        dispatch = DISPATCH | {"IMAGE_DIGEST": image_digest, "FEATURE_ID": feature}
        with (
            patch.object(publication.relay_transport, "R2", autospec=True) as r2,
            patch.object(
                publication.preflight.image_candidate_identity,
                "verify_candidate",
                return_value=image,
            ),
            patch.object(
                publication.preflight.target_attestation_consumer,
                "verify_target",
                return_value=target,
            ),
            patch.object(
                publication.verification.private_declaration_consumer,
                "verify_with_gh",
                return_value=canonical(attested),
            ),
        ):
            r2.return_value.get.side_effect = lambda key: io.BytesIO(objects[key])
            result = publication.preview(dispatch, self.temp)
            self.assertEqual(
                result,
                {
                    "admission_id": "approved",
                    "feature_id": feature,
                    "dry_run": True,
                    "archive_sha256": sha(archive),
                    "manifest_sha256": sha(candidate),
                    "target_sha256": sha(canonical(target)),
                },
            )
            self.assertEqual(r2.return_value.get.call_count, 2)
            if release:
                outgoing = self.temp / "outgoing"
                publish = dispatch | {"DRY_RUN": "false"}
                with patch.dict(policy.PUBLICATIONS, {"approved": "0" * 64}):
                    with self.assertRaisesRegex(ValueError, "publication policy"):
                        publication.prepare(publish, self.temp, outgoing)
                    self.assertFalse(outgoing.exists())
                with patch.dict(policy.PUBLICATIONS, {"approved": sha(candidate)}):
                    with self.assertRaises(ValueError):
                        publication.prepare(dispatch, self.temp, outgoing)
                    publication.prepare(publish, self.temp, outgoing)
                    self.assertEqual(
                        {path.name: path.read_bytes() for path in outgoing.iterdir()},
                        {"candidate.json": candidate, **files},
                    )
            objects[prefix + "candidate.tar"] = envelope[:-1] + b"x"
            with self.assertRaises(ValueError):
                publication.preview(dispatch, self.temp)
            if release:
                with patch.dict(policy.PUBLICATIONS, {"approved": sha(candidate)}):
                    with self.assertRaises(ValueError):
                        publication.prepare(publish, self.temp, self.temp / "bad")
                    self.assertFalse((self.temp / "bad").exists())

    def test_only_the_platform_selected_by_the_index_can_be_downloaded(self):
        manifest = canonical(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
            }
        )
        expected = "sha256:" + sha(manifest)
        index = canonical(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": expected,
                        "size": len(manifest),
                        "platform": {"os": "linux", "architecture": "amd64"},
                    }
                ],
            }
        )
        approved = "sha256:" + sha(index)
        looked_up = []

        def inspect(path, digest, *, config=False):
            looked_up.append((digest, config))
            path.write_bytes(index if digest == approved else manifest)

        with patch.object(publication, "inspect_oci", side_effect=inspect):
            with self.assertRaises(ValueError):
                publication.download_oci(
                    self.temp / "wrong", approved, DISPATCH["IMAGE_DIGEST"]
                )
            self.assertEqual(looked_up, [(approved, False)])
            looked_up.clear()
            publication.download_oci(self.temp / "correct", approved, expected)
            self.assertEqual(
                looked_up, [(approved, False), (expected, False), (expected, True)]
            )

    def test_mismatched_platform_digest_stops_before_config(self):
        index = b"{}"

        def inspect_data(path, *args):
            path.write_bytes(index)

        with (
            patch.object(
                publication, "inspect_oci", side_effect=inspect_data
            ) as inspect,
            self.assertRaises(ValueError),
        ):
            publication.download_oci(
                self.temp / "oci",
                "sha256:" + hashlib.sha256(index).hexdigest(),
                DISPATCH["IMAGE_DIGEST"],
            )
        self.assertEqual(inspect.call_count, 1)


class WorkflowTests(unittest.TestCase):
    def workflow(self, name):
        return yaml.load((WORKFLOWS / name).read_text(), Loader=yaml.BaseLoader)

    def test_only_publish_jobs_have_public_write_capabilities(self):
        workflow = self.workflow("nvidia-testing-publish.yml")
        inputs = workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["feature_id"]["default"], "nvidia-driver")
        self.assertIn("admission_id", inputs)
        self.assertEqual(workflow["permissions"], {})
        jobs = workflow["jobs"]
        self.assertEqual(jobs["publish"]["environment"], "testing-publish")
        self.assertIn("needs.select.outputs.route == 'nvidia'", jobs["publish"]["if"])
        self.assertIn("needs.select.outputs.route == 'preview'", jobs["preview"]["if"])
        for name in ("select", "preview"):
            job = jobs[name]
            self.assertNotIn("write", job["permissions"].values())
            for forbidden in (
                "secrets.R2_",
                "STAGING_R2",
                "SIGNING_PRIVATE_KEY",
                "OPENPGP",
                "testing-publish",
            ):
                self.assertNotIn(forbidden, str(job))
        self.assertNotIn("secrets.", str(jobs["select"]))
        self.assertIn('--feature-id "$FEATURE_ID"', str(jobs["publish"]))
        self.assertEqual(jobs["preview"]["environment"], "testing-feature-admission")
        self.assertEqual(jobs["preview"]["needs"], "select")
        self.assertEqual(jobs["publish"]["needs"], "select")
        stage = jobs["stage"]
        release = jobs["publish-feature"]
        self.assertEqual(stage["needs"], "select")
        self.assertEqual(stage["if"], "needs.select.outputs.route == 'feature'")
        self.assertEqual(stage["environment"], "testing-feature-transfer")
        self.assertEqual(stage["permissions"], jobs["preview"]["permissions"])
        for forbidden in (
            "secrets.R2_",
            "OPENPGP",
            "SIGNING_PRIVATE_KEY",
            "luminus-downloads",
        ):
            self.assertNotIn(forbidden, str(stage))
        prepare, transfer = stage["steps"][-3:-1]
        self.assertIn("testing_feature_publication.py prepare", prepare["run"])
        self.assertNotIn("TESTING_FEATURE_R2_", str(prepare))
        self.assertIn("testing_feature_delivery.py stage", transfer["run"])
        self.assertNotIn("RELAY", str(transfer))
        self.assertNotIn("GH_TOKEN", str(transfer))
        self.assertEqual(release["needs"], ["select", "stage"])
        for guard in (
            "needs.select.outputs.route == 'feature'",
            "needs.stage.result == 'success'",
            "refs/heads/main",
            "1118572971",
            "workflow_dispatch",
        ):
            self.assertIn(guard, release["if"])
        self.assertEqual(release["environment"], "testing-publish")
        self.assertEqual(release["concurrency"], jobs["publish"]["concurrency"])
        self.assertEqual(release["permissions"], jobs["publish"]["permissions"])
        self.assertNotIn("RELAY", str(release))
        self.assertNotIn("OPENPGP", str(release))
        self.assertIn("testing_feature_delivery.py publish", str(release))
        self.assertEqual(
            release["steps"][2]["with"]["subject-path"],
            "${{ runner.temp }}/feature-evidence/receipt.json",
        )
        self.assertIn("receipt.json", release["steps"][3]["with"]["path"])
        for name in ("stage", "publish-feature"):
            self.assertEqual(jobs[name]["steps"][-1]["if"], "always()")
            self.assertNotIn("actions/download-artifact", str(jobs[name]))
        for job in jobs.values():
            for step in job["steps"]:
                if "run" in step:
                    self.assertNotIn("${{ inputs.", step["run"])
                    subprocess.run(
                        ["bash", "-n"], input=step["run"], text=True, check=True
                    )
                if "uses" in step:
                    self.assertRegex(step["uses"], r"@[a-f0-9]{40}$")

    def test_only_public_attestation_material_is_added_to_artifacts(self):
        for workflow, job, prefix, files in (
            (
                "testing-feature-candidate.yml",
                "attest-candidate",
                "testing-feature-attestation",
                {"candidate.json", "candidate.json.sig", "candidate.bundle"},
            ),
            (
                "nvidia-testing-target.yml",
                "target",
                "testing-feature-target",
                {"target.json", "target.bundle"},
            ),
        ):
            with self.subTest(workflow=workflow):
                steps = self.workflow(workflow)["jobs"][job]["steps"]
                upload = next(
                    s
                    for s in steps
                    if s.get("uses", "").startswith("actions/upload-artifact@")
                )
                self.assertEqual(
                    upload["with"]["name"],
                    prefix + "-${{ github.run_id }}-${{ github.run_attempt }}",
                )
                paths = [Path(p) for p in upload["with"]["path"].splitlines()]
                self.assertEqual({p.name for p in paths}, files)
                self.assertEqual(len({p.parent for p in paths}), 1)
                self.assertEqual(upload["with"]["if-no-files-found"], "error")
