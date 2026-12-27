#!/usr/bin/env python3
"""Unit tests for validate_fixtures.py (Python standard library only)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

import validate_fixtures


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _build_minimal_corpus(root: Path) -> None:
    wire = {
        "schema_version": 1,
        "synthetic": True,
        "case_id": "sample_ok",
        "operation": "zones_list",
        "region": "Global",
        "credential_scope": "Session(Global)",
        "request": {
            "method": "POST",
            "url": "https://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list",
            "headers": {"Origin": "https://www.icloud.com"},
            "body": {},
        },
        "response": {
            "http_status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": {"zones": [{"zoneID": {"zoneName": "PrimarySync"}}]},
        },
    }
    expected = {
        "schema_version": 1,
        "synthetic": True,
        "case_id": "sample_ok",
        "operation": "zones_list",
        "status": "ok",
        "output": {"success": True, "ready": True},
    }
    manifest = {
        "schema_version": 1,
        "corpus_synthetic": True,
        "live_compatibility_verified": False,
        "notes": "Minimal synthetic test corpus.",
        "cases": [
            {
                "case_id": "sample_ok",
                "operation": "zones_list",
                "expected_status": "ok",
                "request_response_file": "fixtures/compatibility/sample_ok.wire.json",
                "expected_output_file": "fixtures/compatibility/sample_ok.expected.json",
                "evidence_source": "go-core/photos.go:CheckPrimaryZone",
                "evidence_type": "compatibility_verified",
                "notes": "Sample test case.",
            }
        ],
    }
    _write_json(root / "fixtures/compatibility/sample_ok.wire.json", wire)
    _write_json(root / "fixtures/compatibility/sample_ok.expected.json", expected)
    _write_json(root / "manifest.json", manifest)


class ValidateFixturesTests(unittest.TestCase):
    def test_real_repository_corpus_is_valid(self) -> None:
        real_root = Path(__file__).resolve().parent
        errors = validate_fixtures.validate_corpus(real_root)
        self.assertEqual(errors, [], f"Real corpus failed validation: {errors}")

    def test_minimal_valid_corpus_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            self.assertEqual(validate_fixtures.validate_corpus(root), [])

    def test_malformed_json_in_manifest_and_fixture_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            (root / "fixtures/compatibility/sample_ok.wire.json").write_text(
                "{not valid json", encoding="utf-8"
            )
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("invalid JSON" in e for e in errors), errors)

            (root / "manifest.json").write_text("{broken", encoding="utf-8")
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("manifest.json: invalid JSON" in e for e in errors), errors)

    def test_duplicate_case_id_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            manifest_path = root / "manifest.json"
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
            m["cases"].append(dict(m["cases"][0]))
            _write_json(manifest_path, m)
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("duplicate case_id" in e for e in errors), errors)

    def test_path_traversal_and_absolute_paths_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            secret = root.parent / "outside.json"
            secret.write_text("{}", encoding="utf-8")
            try:
                for bad_path in (
                    "../outside.json",
                    "fixtures/compatibility/../../../outside.json",
                    str(secret),
                    "fixtures\\compatibility\\sample_ok.wire.json",
                ):
                    m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
                    m["cases"][0]["request_response_file"] = bad_path
                    _write_json(root / "manifest.json", m)
                    errors = validate_fixtures.validate_corpus(root)
                    self.assertTrue(len(errors) > 0, f"Expected error for {bad_path}")
            finally:
                if secret.exists():
                    secret.unlink()

    def test_symlink_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "corpus"
            _build_minimal_corpus(root)
            outside = outer / "escaped.json"
            _write_json(outside, {"schema_version": 1, "synthetic": True})
            link = root / "fixtures/compatibility/escape.wire.json"
            os.symlink(outside, link)

            m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
            m["cases"][0]["request_response_file"] = "fixtures/compatibility/escape.wire.json"
            _write_json(root / "manifest.json", m)
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("escapes fixtures root" in e for e in errors), errors)

    def test_unreferenced_fixture_file_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            _write_json(root / "fixtures/compatibility/orphan.wire.json", {"orphan": True})
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(
                any("unreferenced fixture file: fixtures/compatibility/orphan.wire.json" in e for e in errors),
                errors,
            )

    def test_cookie_free_request_rejects_session_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            wire_path = root / "fixtures/compatibility/sample_ok.wire.json"
            wire = json.loads(wire_path.read_text(encoding="utf-8"))
            wire["credential_scope"] = "CookieFree"
            wire["request"]["headers"] = {"Origin": "https://www.icloud.com", "Cookie": "X=Y"}
            _write_json(wire_path, wire)
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("CookieFree request must not include headers" in e for e in errors), errors)

    def test_error_outcome_schema_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
            m["cases"][0]["expected_status"] = "error"
            _write_json(root / "manifest.json", m)

            exp_path = root / "fixtures/compatibility/sample_ok.expected.json"
            exp = json.loads(exp_path.read_text(encoding="utf-8"))
            exp["status"] = "error"
            exp["output"] = {"success": False}
            exp["error"] = {"errorCode": "INVENTED_CODE", "httpStatus": 500, "retryable": False}
            _write_json(exp_path, exp)
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("invalid error.errorCode" in e for e in errors), errors)

    def test_proposal_in_compatibility_dir_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
            m["cases"][0]["evidence_type"] = "proposal"
            _write_json(root / "manifest.json", m)
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("must live under fixtures/proposals/" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
