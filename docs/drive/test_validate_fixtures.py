#!/usr/bin/env python3
"""Unit and adversarial mutation tests for docs/drive/validate_fixtures.py."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import validate_fixtures as vf

CONTRACT_ROOT = Path(__file__).resolve().parent


class DriveFixtureValidatorTests(unittest.TestCase):
    def _copy_corpus(self) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="drive_contract_test_"))
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        dest = tmp / "drive"
        shutil.copytree(CONTRACT_ROOT, dest)
        return dest

    def test_real_corpus_passes(self) -> None:
        count = vf.validate_contract_dir(CONTRACT_ROOT)
        self.assertGreaterEqual(count, 35)

    def test_rejects_malformed_json(self) -> None:
        root = self._copy_corpus()
        (root / "manifest.json").write_text("{not valid json", encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "invalid JSON"):
            vf.validate_contract_dir(root)

    def test_rejects_duplicate_json_keys(self) -> None:
        root = self._copy_corpus()
        wire_file = root / "fixtures/compatibility/list_folder_empty.wire.json"
        raw = wire_file.read_text(encoding="utf-8")
        dup = raw.replace('"region": "Global",', '"region": "Global",\n  "region": "Global",', 1)
        wire_file.write_text(dup, encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "duplicate JSON key"):
            vf.validate_contract_dir(root)

    def test_rejects_duplicate_case_id(self) -> None:
        root = self._copy_corpus()
        mpath = root / "manifest.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        m["cases"].append(dict(m["cases"][0]))
        mpath.write_text(json.dumps(m), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "Duplicate case_id"):
            vf.validate_contract_dir(root)

    def test_rejects_path_traversal(self) -> None:
        root = self._copy_corpus()
        mpath = root / "manifest.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        m["cases"][0]["request_response_file"] = "../README.md"
        mpath.write_text(json.dumps(m), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "path traversal"):
            vf.validate_contract_dir(root)

    def test_rejects_symlink_in_fixtures(self) -> None:
        root = self._copy_corpus()
        target = root / "fixtures/compatibility/list_folder_empty.wire.json"
        backup = target.read_text(encoding="utf-8")
        outside = root / "outside.json"
        outside.write_text(backup, encoding="utf-8")
        target.unlink()
        os.symlink(outside, target)
        with self.assertRaisesRegex(vf.ValidationError, "symlink not permitted"):
            vf.validate_contract_dir(root)

    def test_rejects_unreferenced_orphan_fixture(self) -> None:
        root = self._copy_corpus()
        (root / "fixtures/adversarial/orphan.json").write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "Unreferenced files"):
            vf.validate_contract_dir(root)

    def test_rejects_cookie_leak_on_ok_cdn_fixture(self) -> None:
        root = self._copy_corpus()
        wire_file = root / "fixtures/compatibility/cdn_download_200_ok.wire.json"
        data = json.loads(wire_file.read_text(encoding="utf-8"))
        data["request"]["headers"]["Origin"] = "https://www.icloud.com"
        wire_file.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "CookieLeakOnCdn"):
            vf.validate_contract_dir(root)

    def test_rejects_cross_region_url_on_ok_fixture(self) -> None:
        root = self._copy_corpus()
        wire_file = root / "fixtures/compatibility/list_folder_empty.wire.json"
        data = json.loads(wire_file.read_text(encoding="utf-8"))
        data["request"]["url"] = "https://p203-drivews.icloud.com.cn/retrieveItemDetailsInFolders"
        wire_file.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "WrongRegion"):
            vf.validate_contract_dir(root)

    def test_rejects_untrusted_host_on_ok_fixture(self) -> None:
        root = self._copy_corpus()
        wire_file = root / "fixtures/compatibility/list_folder_empty.wire.json"
        data = json.loads(wire_file.read_text(encoding="utf-8"))
        data["request"]["url"] = "https://evil-icloud.com/retrieveItemDetailsInFolders"
        wire_file.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "UntrustedHost"):
            vf.validate_contract_dir(root)

    def test_rejects_non_synthetic_dsid(self) -> None:
        root = self._copy_corpus()
        wire_file = root / "fixtures/compatibility/session_validate_drive_global.wire.json"
        data = json.loads(wire_file.read_text(encoding="utf-8"))
        data["response"]["body"]["dsInfo"]["dsid"] = "20118126497"
        wire_file.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "non-synthetic DSID"):
            vf.validate_contract_dir(root)

    def test_rejects_real_apple_auth_cookie_name(self) -> None:
        root = self._copy_corpus()
        wire_file = root / "fixtures/compatibility/list_folder_empty.wire.json"
        data = json.loads(wire_file.read_text(encoding="utf-8"))
        data["request"]["headers"]["Cookie"] = "X-APPLE-WEBAUTH-TOKEN=fake"
        wire_file.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "Apple webauth cookie token"):
            vf.validate_contract_dir(root)

    def test_rejects_display_name_as_filesystem_path(self) -> None:
        root = self._copy_corpus()
        exp_file = root / "fixtures/adversarial/list_folder_unicode_special_names.expected.json"
        data = json.loads(exp_file.read_text(encoding="utf-8"))
        data["page"]["items"][0]["display_name_is_filesystem_path"] = True
        exp_file.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "display_name_is_filesystem_path must be false"):
            vf.validate_contract_dir(root)

    def test_rejects_missing_pinned_sha_in_evidence(self) -> None:
        root = self._copy_corpus()
        mpath = root / "manifest.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        m["cases"][0]["evidence_source"] = "go-core/drive.go:1-10"
        mpath.write_text(json.dumps(m), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "must match '<path>:<lines>@<40-hex-sha>'"):
            vf.validate_contract_dir(root)

    def test_rejects_mismatched_sha_in_evidence(self) -> None:
        root = self._copy_corpus()
        mpath = root / "manifest.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        m["cases"][0]["evidence_source"] = "go-core/drive.go:1-10@" + ("0" * 40)
        mpath.write_text(json.dumps(m), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "does not match pinned source_commit_sha"):
            vf.validate_contract_dir(root)

    def test_rejects_nonexistent_path_in_evidence(self) -> None:
        root = self._copy_corpus()
        mpath = root / "manifest.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        sha = m["source_commit_sha"]
        m["cases"][0]["evidence_source"] = f"go-core/does_not_exist.go:1-5@{sha}"
        mpath.write_text(json.dumps(m), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "referenced file does not exist"):
            vf.validate_contract_dir(root)

    def test_rejects_path_traversal_in_evidence(self) -> None:
        root = self._copy_corpus()
        mpath = root / "manifest.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        sha = m["source_commit_sha"]
        m["cases"][0]["evidence_source"] = f"../outside.go:1-5@{sha}"
        mpath.write_text(json.dumps(m), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "path traversal"):
            vf.validate_contract_dir(root)

    def test_rejects_out_of_bounds_line_range_in_evidence(self) -> None:
        root = self._copy_corpus()
        mpath = root / "manifest.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        sha = m["source_commit_sha"]
        m["cases"][0]["evidence_source"] = f"go-core/drive.go:1-999999@{sha}"
        mpath.write_text(json.dumps(m), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "invalid line range"):
            vf.validate_contract_dir(root)

    def test_rejects_reversed_and_zero_line_range_in_evidence(self) -> None:
        root = self._copy_corpus()
        mpath = root / "manifest.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        sha = m["source_commit_sha"]
        m["cases"][0]["evidence_source"] = f"go-core/drive.go:20-10@{sha}"
        mpath.write_text(json.dumps(m), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "invalid line range"):
            vf.validate_contract_dir(root)

        m["cases"][0]["evidence_source"] = f"go-core/drive.go:0-5@{sha}"
        mpath.write_text(json.dumps(m), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "invalid line range"):
            vf.validate_contract_dir(root)

    def test_rejects_abbreviated_path_in_contract_md(self) -> None:
        root = self._copy_corpus()
        cpath = root / "CONTRACT.md"
        cpath.write_text(
            cpath.read_text(encoding="utf-8") + "\nSee `app/.../DriveItemMapper.kt:1-5`.\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(vf.ValidationError, "abbreviated path"):
            vf.validate_contract_dir(root)

    def test_rejects_wrong_retrieve_item_details_request_shape(self) -> None:
        root = self._copy_corpus()
        wire_file = root / "fixtures/compatibility/retrieve_item_details_folder.wire.json"
        data = json.loads(wire_file.read_text(encoding="utf-8"))
        data["request"]["body"] = [{"drivewsid": "FOLDER::com.apple.CloudDocs::SYNTH-FOLDER-0001"}]
        wire_file.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "wrapped"):
            vf.validate_contract_dir(root)

    def test_rejects_200_on_resumed_download_marked_ok(self) -> None:
        root = self._copy_corpus()
        wire_file = root / "fixtures/compatibility/cdn_download_206_partial_ok.wire.json"
        data = json.loads(wire_file.read_text(encoding="utf-8"))
        data["response"]["http_status"] = 200
        wire_file.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "must have HTTP 206"):
            vf.validate_contract_dir(root)

    def test_rejects_self_cycle_in_ok_expected_item(self) -> None:
        root = self._copy_corpus()
        exp_file = root / "fixtures/compatibility/list_folder_nested.expected.json"
        data = json.loads(exp_file.read_text(encoding="utf-8"))
        data["page"]["items"][0]["parent_id"] = data["page"]["items"][0]["id"]
        exp_file.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(vf.ValidationError, "self-cycle"):
            vf.validate_contract_dir(root)


if __name__ == "__main__":
    unittest.main()
