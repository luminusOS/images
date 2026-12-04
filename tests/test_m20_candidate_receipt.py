import copy
import importlib.util
import json
import unittest
from pathlib import Path

MODULE = (
    Path(__file__).resolve().parents[1]
    / ".github/scripts/workflow/m20_candidate_receipt.py"
)
spec = importlib.util.spec_from_file_location("m20_candidate_receipt", MODULE)
receipt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receipt)


def example():
    return {
        "schema": 1,
        "execution": {
            "repository_id": "123",
            "repository": "luminusOS/images",
            "workflow": ".github/workflows/build.yml",
            "revision": "a" * 40,
            "run": "456",
            "attempt": "2",
        },
        "platform": "linux/amd64",
        "manifest_digest": "sha256:" + "b" * 64,
        "kernel": {
            "release": "6.12.1-200.fc41.x86_64",
            "core": {
                "name": "kernel-core",
                "epoch": "0",
                "version": "6.12.1",
                "release": "200.fc41",
                "arch": "x86_64",
            },
        },
        "kernel_devel": {
            "nevra": {
                "name": "kernel-devel",
                "epoch": "0",
                "version": "6.12.1",
                "release": "200.fc41",
                "arch": "x86_64",
            },
            "sha256": "c" * 64,
            "gpg_fingerprint": "D" * 40,
        },
    }


def validate(value, expected=None):
    return receipt.require_receipt(
        json.dumps(value).encode(), expected=expected or example()
    )


class ReceiptTests(unittest.TestCase):
    def test_accepts_exact_independently_expected_receipt(self):
        self.assertEqual(validate(example()), example())

    def test_missing_or_invalid_fields_rejected(self):
        for key in example():
            value = example()
            del value[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(value)
        for section, key, wrong in [
            ("execution", "run", "0"),
            ("execution", "attempt", "02"),
            ("execution", "revision", "x" * 40),
            ("kernel_devel", "sha256", "c" * 63),
            ("kernel_devel", "gpg_fingerprint", "D" * 39),
        ]:
            value = example()
            value[section][key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(value, copy.deepcopy(value))

    def test_different_run_attempt_and_manifest_rejected(self):
        for key, changed in [("run", "457"), ("attempt", "3")]:
            value = example()
            value["execution"][key] = changed
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(value)
        value = example()
        value["manifest_digest"] = "sha256:" + "f" * 64
        with self.assertRaises(ValueError):
            validate(value)

    def test_nevra_mismatch_rejected_even_if_expected_matches(self):
        for key, changed in [
            ("name", "other"),
            ("epoch", "1"),
            ("version", "7"),
            ("release", "9"),
            ("arch", "aarch64"),
        ]:
            value = example()
            value["kernel_devel"]["nevra"][key] = changed
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(value, copy.deepcopy(value))

    def test_rejects_duplicate_keys(self):
        with self.assertRaises(ValueError):
            receipt.require_receipt(b'{"schema":1,"schema":1}', expected=example())

    def test_changed_rpm_hash_rejected(self):
        value = example()
        value["kernel_devel"]["sha256"] = "e" * 64
        with self.assertRaises(ValueError):
            validate(value)

    def test_missing_nested_fields_rejected(self):
        for section in ("execution", "kernel", "kernel_devel"):
            for key in example()[section]:
                value = example()
                del value[section][key]
                with (
                    self.subTest(section=section, key=key),
                    self.assertRaises(ValueError),
                ):
                    validate(value)
        for section, key in (("kernel", "core"), ("kernel_devel", "nevra")):
            for field in example()[section][key]:
                value = example()
                del value[section][key][field]
                with (
                    self.subTest(section=section, field=field),
                    self.assertRaises(ValueError),
                ):
                    validate(value)

    def test_rejects_bad_platform_or_kernel_release(self):
        for field, value in (
            ("platform", "linux/arm64"),
            ("manifest_digest", "sha256:" + "F" * 64),
        ):
            candidate = example()
            candidate[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(candidate, copy.deepcopy(candidate))
        candidate = example()
        candidate["kernel"]["release"] = "6.12.1-200.fc41.aarch64"
        with self.assertRaises(ValueError):
            validate(candidate, copy.deepcopy(candidate))
