#!/usr/bin/env python3
"""Unit tests for validate_fixtures.py (Python standard library only)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def test_invalid_utf8_in_manifest_and_fixture_is_rejected_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            (root / "fixtures/compatibility/sample_ok.wire.json").write_bytes(b"\xff\xfe\xfd")
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("invalid UTF-8" in e for e in errors), errors)

            (root / "manifest.json").write_bytes(b"\x80\x81\x82")
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("manifest.json: invalid UTF-8" in e for e in errors), errors)

    def test_bool_and_non_int_schema_version_rejected_everywhere(self) -> None:
        for bad_ver in (True, False, "1", [1], {"v": 1}, None):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _build_minimal_corpus(root)
                m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
                m["schema_version"] = bad_ver
                _write_json(root / "manifest.json", m)
                errors = validate_fixtures.validate_corpus(root)
                self.assertTrue(
                    any("manifest.json: schema_version must be integer 1" in e for e in errors),
                    f"manifest bad_ver={bad_ver!r}: {errors}",
                )

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _build_minimal_corpus(root)
                wp = root / "fixtures/compatibility/sample_ok.wire.json"
                w = json.loads(wp.read_text(encoding="utf-8"))
                w["schema_version"] = bad_ver
                _write_json(wp, w)
                errors = validate_fixtures.validate_corpus(root)
                self.assertTrue(
                    any("schema_version must be integer 1" in e for e in errors),
                    f"wire bad_ver={bad_ver!r}: {errors}",
                )

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _build_minimal_corpus(root)
                ep = root / "fixtures/compatibility/sample_ok.expected.json"
                e_doc = json.loads(ep.read_text(encoding="utf-8"))
                e_doc["schema_version"] = bad_ver
                _write_json(ep, e_doc)
                errors = validate_fixtures.validate_corpus(root)
                self.assertTrue(
                    any("schema_version must be integer 1" in e for e in errors),
                    f"expected bad_ver={bad_ver!r}: {errors}",
                )

    def test_invalid_unhashable_and_wrong_types_in_manifest_never_crash(self) -> None:
        bad_values = (["list"], {"obj": 1}, None, True, False, 123)
        for field in ("operation", "expected_status", "evidence_type"):
            for bad_val in bad_values:
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _build_minimal_corpus(root)
                    m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
                    m["cases"][0][field] = bad_val
                    _write_json(root / "manifest.json", m)
                    errors = validate_fixtures.validate_corpus(root)
                    self.assertTrue(
                        any(f"{field} must be a string" in e for e in errors),
                        f"manifest {field}={bad_val!r}: {errors}",
                    )

    def test_invalid_unhashable_and_wrong_types_in_wire_never_crash(self) -> None:
        bad_values = (["list"], {"obj": 1}, None, True, False, 42)
        for field in ("region", "credential_scope", "case_id", "operation"):
            for bad_val in bad_values:
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _build_minimal_corpus(root)
                    wp = root / "fixtures/compatibility/sample_ok.wire.json"
                    w = json.loads(wp.read_text(encoding="utf-8"))
                    w[field] = bad_val
                    _write_json(wp, w)
                    errors = validate_fixtures.validate_corpus(root)
                    self.assertTrue(
                        any(f"{field} must be a string" in e for e in errors),
                        f"wire {field}={bad_val!r}: {errors}",
                    )

        for bad_val in bad_values:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _build_minimal_corpus(root)
                wp = root / "fixtures/compatibility/sample_ok.wire.json"
                w = json.loads(wp.read_text(encoding="utf-8"))
                w["request"]["method"] = bad_val
                _write_json(wp, w)
                errors = validate_fixtures.validate_corpus(root)
                self.assertTrue(
                    any("request.method must be a string" in e for e in errors),
                    f"wire request.method={bad_val!r}: {errors}",
                )

    def test_invalid_unhashable_and_wrong_types_in_expected_error_never_crash(self) -> None:
        bad_values = (["list"], {"obj": 1}, None, True, False, 99)
        for field in ("errorCode", "violation"):
            for bad_val in bad_values:
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _build_minimal_corpus(root)
                    m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
                    m["cases"][0]["expected_status"] = "policy_violation"
                    m["cases"][0]["evidence_type"] = "proposal"
                    m["cases"][0]["request_response_file"] = "fixtures/proposals/sample_ok.wire.json"
                    m["cases"][0]["expected_output_file"] = "fixtures/proposals/sample_ok.expected.json"
                    _write_json(root / "manifest.json", m)

                    wp = root / "fixtures/compatibility/sample_ok.wire.json"
                    ep = root / "fixtures/compatibility/sample_ok.expected.json"
                    w = json.loads(wp.read_text(encoding="utf-8"))
                    w["request"]["url"] = "https://evil-icloud.com/bad"
                    w["response"] = None
                    e_doc = json.loads(ep.read_text(encoding="utf-8"))
                    e_doc["status"] = "policy_violation"
                    e_doc["output"] = {"success": False}
                    e_doc["error"] = {
                        "errorCode": "POLICY_VIOLATION",
                        "violation": "UntrustedHost",
                        "httpStatus": 0,
                        "retryable": False,
                    }
                    e_doc["error"][field] = bad_val
                    wp.unlink()
                    ep.unlink()
                    _write_json(root / "fixtures/proposals/sample_ok.wire.json", w)
                    _write_json(root / "fixtures/proposals/sample_ok.expected.json", e_doc)

                    errors = validate_fixtures.validate_corpus(root)
                    self.assertTrue(
                        any(f"error.{field} must be a string" in e for e in errors),
                        f"expected error.{field}={bad_val!r}: {errors}",
                    )

    def test_session_scope_must_match_region(self) -> None:
        for region, bad_scope in (
            ("Global", "Session(MainlandChina)"),
            ("MainlandChina", "Session(Global)"),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _build_minimal_corpus(root)
                wp = root / "fixtures/compatibility/sample_ok.wire.json"
                w = json.loads(wp.read_text(encoding="utf-8"))
                w["region"] = region
                w["credential_scope"] = bad_scope
                _write_json(wp, w)
                errors = validate_fixtures.validate_corpus(root)
                self.assertTrue(
                    any("does not match region" in e for e in errors),
                    f"region={region}, scope={bad_scope}: {errors}",
                )

    def test_cookie_free_rejects_all_credential_and_origin_headers_case_insensitively(self) -> None:
        forbidden_samples = (
            "Cookie",
            "cookie",
            "Origin",
            "ORIGIN",
            "Referer",
            "referer",
            "Authorization",
            "authorization",
            "Proxy-Authorization",
            "proxy-authorization",
            "X-Apple-Session-Token",
            "x-apple-webauth-token",
            "X-iCloud-Custom-Auth",
            "x-icloud-dsid",
        )
        for header_name in forbidden_samples:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _build_minimal_corpus(root)
                wp = root / "fixtures/compatibility/sample_ok.wire.json"
                w = json.loads(wp.read_text(encoding="utf-8"))
                w["credential_scope"] = "CookieFree"
                w["request"]["headers"] = {"Accept": "*/*", header_name: "FAKE_VALUE"}
                _write_json(wp, w)
                errors = validate_fixtures.validate_corpus(root)
                self.assertTrue(
                    any("CookieFree request must not include headers" in e for e in errors),
                    f"header {header_name!r} was not rejected: {errors}",
                )

    def test_offline_url_scheme_host_region_and_path_validation(self) -> None:
        cases = (
            (
                "http://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list",
                "InsecureScheme",
            ),
            (
                "https://evil-icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list",
                "UntrustedHost",
            ),
            (
                "https://p99-ckdatabasews.icloud.com.cn/database/1/com.apple.photos.cloud/production/private/zones/list",
                "WrongRegion",
            ),
            (
                "https://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list#section",
                "Fragment",
            ),
            (
                "https://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list#",
                "Fragment",
            ),
            (
                "https://p99-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/records/query",
                "is not allowed for operation",
            ),
        )
        for bad_url, expected_fragment in cases:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _build_minimal_corpus(root)
                wp = root / "fixtures/compatibility/sample_ok.wire.json"
                w = json.loads(wp.read_text(encoding="utf-8"))
                w["request"]["url"] = bad_url
                _write_json(wp, w)
                errors = validate_fixtures.validate_corpus(root)
                self.assertTrue(
                    any(expected_fragment in e for e in errors),
                    f"bad_url={bad_url!r}: {errors}",
                )

    def test_policy_violation_proposal_requires_matching_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
            m["cases"][0]["expected_status"] = "policy_violation"
            m["cases"][0]["evidence_type"] = "proposal"
            m["cases"][0]["request_response_file"] = "fixtures/proposals/sample_ok.wire.json"
            m["cases"][0]["expected_output_file"] = "fixtures/proposals/sample_ok.expected.json"
            _write_json(root / "manifest.json", m)

            wp_old = root / "fixtures/compatibility/sample_ok.wire.json"
            ep_old = root / "fixtures/compatibility/sample_ok.expected.json"
            w = json.loads(wp_old.read_text(encoding="utf-8"))
            e_doc = json.loads(ep_old.read_text(encoding="utf-8"))
            wp_old.unlink()
            ep_old.unlink()

            w["response"] = None
            e_doc["status"] = "policy_violation"
            e_doc["output"] = {"success": False}
            e_doc["error"] = {
                "errorCode": "POLICY_VIOLATION",
                "violation": "WrongRegion",
                "httpStatus": 0,
                "retryable": False,
            }

            # 1. Valid URL in a policy_violation proposal must fail.
            _write_json(root / "fixtures/proposals/sample_ok.wire.json", w)
            _write_json(root / "fixtures/proposals/sample_ok.expected.json", e_doc)
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("policy_violation case has a valid URL" in e for e in errors), errors)

            # 2. Mismatched violation (UntrustedHost vs expected WrongRegion) must fail.
            w["request"]["url"] = "https://evil-icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list"
            _write_json(root / "fixtures/proposals/sample_ok.wire.json", w)
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(any("does not match expected violation" in e for e in errors), errors)

            # 3. Matching WrongRegion URL must pass.
            w["request"]["url"] = "https://p99-ckdatabasews.icloud.com.cn/database/1/com.apple.photos.cloud/production/private/zones/list"
            _write_json(root / "fixtures/proposals/sample_ok.wire.json", w)
            self.assertEqual(validate_fixtures.validate_corpus(root), [])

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

    def test_path_traversal_and_containment_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            secret = root.parent / "outside.json"
            secret.write_text("{}", encoding="utf-8")
            try:
                for bad_path in (
                    "../outside.json",
                    "fixtures/compatibility/../../../outside.json",
                    "fixtures/./compatibility/sample_ok.wire.json",
                    str(secret),
                    "~/outside.json",
                    "C:/outside.json",
                    "fixtures\\compatibility\\sample_ok.wire.json",
                    "fixtures/compatibility/sample_ok.wire.txt",
                    "fixtures/compatibility/sample\x00ok.wire.json",
                    "fixtures/compatibility/sample\nok.wire.json",
                    ["fixtures/compatibility/sample_ok.wire.json"],
                    None,
                ):
                    m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
                    m["cases"][0]["request_response_file"] = bad_path
                    _write_json(root / "manifest.json", m)
                    errors = validate_fixtures.validate_corpus(root)
                    self.assertTrue(len(errors) > 0, f"Expected error for {bad_path!r}")
            finally:
                if secret.exists():
                    secret.unlink()

    def test_embedded_nul_and_symlink_loop_return_deterministic_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)

            # Embedded NUL in JSON-encoded path string must not raise ValueError.
            m = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
            m["cases"][0]["request_response_file"] = "fixtures/compatibility/a\x00b.wire.json"
            _write_json(root / "manifest.json", m)
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(
                any("disallowed control or NUL character" in e for e in errors),
                errors,
            )

            # Symlink loop (ELOOP / RuntimeError / OSError from resolve) must return deterministic error.
            loop_a = root / "fixtures/compatibility/loop_a.wire.json"
            loop_b = root / "fixtures/compatibility/loop_b.wire.json"
            os.symlink(loop_b, loop_a)
            os.symlink(loop_a, loop_b)
            m["cases"][0]["request_response_file"] = "fixtures/compatibility/loop_a.wire.json"
            _write_json(root / "manifest.json", m)
            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(
                any("is invalid or does not exist" in e for e in errors),
                errors,
            )

    def test_unreferenced_symlink_loop_dir_and_fifo_are_rejected_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "corpus"
            _build_minimal_corpus(root)

            # Unreferenced symlink loop must never raise RuntimeError(ELOOP) during enumeration.
            loop_a = root / "fixtures/compatibility/unreg_loop_a.wire.json"
            loop_b = root / "fixtures/compatibility/unreg_loop_b.wire.json"
            os.symlink(loop_b, loop_a)
            os.symlink(loop_a, loop_b)

            # Unreferenced symlink directory pointing outside corpus must not be traversed.
            outside_dir = outer / "outside_dir"
            outside_dir.mkdir()
            _write_json(outside_dir / "secret.json", {"secret": True})
            os.symlink(outside_dir, root / "fixtures/compatibility/escape_dir")

            # Non-regular file (FIFO) under fixtures must be rejected deterministically.
            fifo_path = root / "fixtures/compatibility/pipe.wire.json"
            if hasattr(os, "mkfifo"):
                os.mkfifo(fifo_path)

            errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(
                any("unsafe symlink under fixtures: fixtures/compatibility/unreg_loop_a.wire.json" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("unsafe symlink directory under fixtures: fixtures/compatibility/escape_dir" in e for e in errors),
                errors,
            )
            self.assertFalse(
                any("secret.json" in e for e in errors),
                f"validator followed symlink directory outside corpus: {errors}",
            )
            if hasattr(os, "mkfifo"):
                self.assertTrue(
                    any("non-regular file under fixtures: fixtures/compatibility/pipe.wire.json" in e for e in errors),
                    errors,
                )

    def test_enumeration_resolve_runtime_error_is_reported_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_minimal_corpus(root)
            orig_resolve = Path.resolve

            def flaky_resolve(self: Path, strict: bool = False) -> Path:
                if self.name == "sample_ok.wire.json" and strict:
                    raise RuntimeError("Symlink loop from simulated ELOOP")
                return orig_resolve(self, strict=strict)

            with mock.patch.object(Path, "resolve", flaky_resolve):
                errors = validate_fixtures.validate_corpus(root)
            self.assertTrue(
                any("unresolvable fixture file: fixtures/compatibility/sample_ok.wire.json" in e for e in errors),
                errors,
            )

    def test_fixtures_root_symlink_and_non_directory_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            outside_fixtures = outer / "outside_fixtures"
            _write_json(
                outside_fixtures / "compatibility/sample_ok.wire.json",
                {"schema_version": 1, "synthetic": True},
            )
            _write_json(
                outside_fixtures / "compatibility/secret_outside.json",
                {"secret": True},
            )

            root = outer / "corpus"
            root.mkdir()
            os.symlink(outside_fixtures, root / "fixtures")
            _write_json(
                root / "manifest.json",
                {
                    "schema_version": 1,
                    "corpus_synthetic": True,
                    "live_compatibility_verified": False,
                    "notes": "Test corpus with symlinked fixtures root.",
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
                },
            )

            errors = validate_fixtures.validate_corpus(root)
            self.assertEqual(errors, ["fixtures root must not be a symlink"])

            # Non-directory regular file at fixtures/ must also be rejected before walking.
            (root / "fixtures").unlink()
            (root / "fixtures").write_text("not a dir", encoding="utf-8")
            errors = validate_fixtures.validate_corpus(root)
            self.assertEqual(errors, ["fixtures root must be a directory"])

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
            self.assertTrue(any("unsupported error.errorCode" in e for e in errors), errors)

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
