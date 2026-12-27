#!/usr/bin/env python3
"""Deterministic validator for synthetic Photos read-only protocol fixtures.

Uses Python standard library only. Performs zero network I/O.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ALLOWED_OPERATIONS = frozenset(
    {
        "session_validate",
        "zones_list",
        "records_query_library",
        "records_changes_photos",
        "records_lookup_urls",
        "records_lookup_metadata",
        "records_lookup_locations",
        "records_query_recently_deleted",
        "records_query_albums",
        "records_query_album_assets",
        "records_query_smart_album",
        "records_changes_collections",
        "records_query_counts",
        "cdn_media_download",
    }
)

ALLOWED_STATUSES = frozenset({"ok", "error", "policy_violation"})
ALLOWED_EVIDENCE_TYPES = frozenset(
    {"compatibility_verified", "prior_observation", "proposal"}
)
ALLOWED_REGIONS = frozenset({"Global", "MainlandChina"})
ALLOWED_SCOPES = frozenset(
    {"Session(Global)", "Session(MainlandChina)", "CookieFree"}
)
ALLOWED_HTTP_METHODS = frozenset({"GET", "POST"})

ALLOWED_ERROR_CODES = frozenset(
    {
        "AUTH_EXPIRED",
        "NOT_FOUND",
        "RATE_LIMITED",
        "TIMEOUT",
        "NETWORK",
        "PARSE",
        "ZONE_MISSING",
        "UNKNOWN",
        "CANCELLED",
        "CONFLICT",
        "QUOTA_EXCEEDED",
        "POLICY_VIOLATION",
    }
)

ALLOWED_POLICY_VIOLATIONS = frozenset(
    {
        "Malformed",
        "InsecureScheme",
        "UserInfo",
        "Fragment",
        "Port",
        "UntrustedHost",
        "WrongRegion",
        "RedirectLimit",
    }
)

REQUIRED_CASE_KEYS = (
    "case_id",
    "operation",
    "expected_status",
    "request_response_file",
    "expected_output_file",
    "evidence_source",
    "evidence_type",
    "notes",
)

FORBIDDEN_COOKIE_FREE_HEADERS = frozenset({"cookie", "origin", "referer"})


def _load_json(path: Path, label: str, errors: list[str]) -> Any | None:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        errors.append(f"{label}: failed to read file: {exc}")
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        errors.append(f"{label}: invalid JSON at line {exc.lineno} col {exc.colno}: {exc.msg}")
        return None


def _resolve_contained_fixture(
    root: Path, fixtures_root: Path, rel_path: Any, label: str, errors: list[str]
) -> Path | None:
    if not isinstance(rel_path, str) or not rel_path.strip():
        errors.append(f"{label}: path must be a non-empty string")
        return None

    # Reject absolute paths, backslashes, drive prefixes, and parent traversals lexically first.
    if (
        rel_path.startswith("/")
        or rel_path.startswith("~")
        or "\\" in rel_path
        or ":" in rel_path
    ):
        errors.append(f"{label}: path {rel_path!r} must be a safe relative POSIX path")
        return None

    parts = Path(rel_path).parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        errors.append(f"{label}: path {rel_path!r} contains disallowed traversal segment")
        return None

    if not rel_path.endswith(".json"):
        errors.append(f"{label}: path {rel_path!r} must end with .json")
        return None

    candidate = root / rel_path
    try:
        resolved_root = root.resolve(strict=True)
        resolved_fixtures = fixtures_root.resolve(strict=True)
        resolved_candidate = candidate.resolve(strict=True)
    except OSError:
        errors.append(f"{label}: referenced file {rel_path!r} does not exist")
        return None

    # Ensure resolved path (after following any symlinks) stays inside fixtures_root and root.
    if not resolved_candidate.is_relative_to(resolved_root) or not resolved_candidate.is_relative_to(
        resolved_fixtures
    ):
        errors.append(f"{label}: path {rel_path!r} escapes fixtures root")
        return None

    if not resolved_candidate.is_file():
        errors.append(f"{label}: path {rel_path!r} is not a regular file")
        return None

    return resolved_candidate


def _validate_wire_fixture(
    doc: Any, case: dict[str, Any], label: str, errors: list[str]
) -> None:
    if not isinstance(doc, dict):
        errors.append(f"{label}: wire fixture root must be a JSON object")
        return

    if doc.get("schema_version") != 1:
        errors.append(f"{label}: schema_version must be 1")
    if doc.get("synthetic") is not True:
        errors.append(f"{label}: synthetic must be true")
    if doc.get("case_id") != case["case_id"]:
        errors.append(f"{label}: case_id mismatch with manifest")
    if doc.get("operation") != case["operation"]:
        errors.append(f"{label}: operation mismatch with manifest")

    region = doc.get("region")
    if region not in ALLOWED_REGIONS:
        errors.append(f"{label}: invalid region {region!r}")

    scope = doc.get("credential_scope")
    if scope not in ALLOWED_SCOPES:
        errors.append(f"{label}: invalid credential_scope {scope!r}")

    req = doc.get("request")
    if not isinstance(req, dict):
        errors.append(f"{label}: request must be a JSON object")
    else:
        if req.get("method") not in ALLOWED_HTTP_METHODS:
            errors.append(f"{label}: request.method must be one of {sorted(ALLOWED_HTTP_METHODS)}")
        if not isinstance(req.get("url"), str) or not req["url"].strip():
            errors.append(f"{label}: request.url must be a non-empty string")
        headers = req.get("headers")
        if not isinstance(headers, dict):
            errors.append(f"{label}: request.headers must be a JSON object")
        elif scope == "CookieFree":
            bad_headers = sorted(
                k for k in headers if isinstance(k, str) and k.lower() in FORBIDDEN_COOKIE_FREE_HEADERS
            )
            if bad_headers:
                errors.append(
                    f"{label}: CookieFree request must not include headers {bad_headers}"
                )

    resp = doc.get("response")
    if case["expected_status"] == "policy_violation":
        if resp is not None:
            errors.append(f"{label}: policy_violation case must have response=null (blocked before network)")
    else:
        if not isinstance(resp, dict):
            errors.append(f"{label}: response must be a JSON object")
        else:
            status = resp.get("http_status")
            if not isinstance(status, int) or isinstance(status, bool) or not (100 <= status <= 599):
                errors.append(f"{label}: response.http_status must be an integer HTTP status code")
            if not isinstance(resp.get("headers"), dict):
                errors.append(f"{label}: response.headers must be a JSON object")
            if "body" not in resp and "raw_body" not in resp:
                errors.append(f"{label}: response must contain 'body' or 'raw_body'")


def _validate_expected_fixture(
    doc: Any, case: dict[str, Any], label: str, errors: list[str]
) -> None:
    if not isinstance(doc, dict):
        errors.append(f"{label}: expected fixture root must be a JSON object")
        return

    if doc.get("schema_version") != 1:
        errors.append(f"{label}: schema_version must be 1")
    if doc.get("synthetic") is not True:
        errors.append(f"{label}: synthetic must be true")
    if doc.get("case_id") != case["case_id"]:
        errors.append(f"{label}: case_id mismatch with manifest")
    if doc.get("operation") != case["operation"]:
        errors.append(f"{label}: operation mismatch with manifest")

    expected_status = case["expected_status"]
    if doc.get("status") != expected_status:
        errors.append(f"{label}: status {doc.get('status')!r} does not match manifest {expected_status!r}")

    output = doc.get("output")
    if not isinstance(output, dict):
        errors.append(f"{label}: output must be a JSON object")
        return

    success = output.get("success")
    if not isinstance(success, bool):
        errors.append(f"{label}: output.success must be a boolean")

    if expected_status == "ok":
        if success is not True:
            errors.append(f"{label}: ok case must have output.success=true")
        if "error" in doc and doc["error"] is not None:
            errors.append(f"{label}: ok case must not carry an error object")
    else:
        if success is not False:
            errors.append(f"{label}: {expected_status} case must have output.success=false")
        err_obj = doc.get("error")
        if not isinstance(err_obj, dict):
            errors.append(f"{label}: {expected_status} case must include an error object")
            return
        code = err_obj.get("errorCode")
        if code not in ALLOWED_ERROR_CODES:
            errors.append(f"{label}: invalid error.errorCode {code!r}")
        http_status = err_obj.get("httpStatus")
        if not isinstance(http_status, int) or isinstance(http_status, bool) or http_status < 0:
            errors.append(f"{label}: error.httpStatus must be a non-negative integer")
        if not isinstance(err_obj.get("retryable"), bool):
            errors.append(f"{label}: error.retryable must be a boolean")
        if expected_status == "policy_violation":
            if code != "POLICY_VIOLATION":
                errors.append(f"{label}: policy_violation case must use errorCode='POLICY_VIOLATION'")
            if err_obj.get("violation") not in ALLOWED_POLICY_VIOLATIONS:
                errors.append(f"{label}: invalid error.violation {err_obj.get('violation')!r}")


def validate_corpus(root: Path) -> list[str]:
    """Validate manifest.json and all fixtures under root. Returns sorted error messages."""
    errors: list[str] = []
    manifest_path = root / "manifest.json"
    fixtures_root = root / "fixtures"

    if not fixtures_root.is_dir():
        errors.append(f"fixtures directory missing at {fixtures_root}")
        return sorted(errors)

    manifest = _load_json(manifest_path, "manifest.json", errors)
    if manifest is None:
        return sorted(errors)

    if not isinstance(manifest, dict):
        errors.append("manifest.json: root must be a JSON object")
        return sorted(errors)

    if manifest.get("schema_version") != 1:
        errors.append("manifest.json: schema_version must be 1")
    if manifest.get("corpus_synthetic") is not True:
        errors.append("manifest.json: corpus_synthetic must be true")
    if manifest.get("live_compatibility_verified") is not False:
        errors.append("manifest.json: live_compatibility_verified must be false")
    if not isinstance(manifest.get("notes"), str) or not manifest["notes"].strip():
        errors.append("manifest.json: notes must be a non-empty string")

    cases = manifest.get("cases")
    if not isinstance(cases, list) or len(cases) == 0:
        errors.append("manifest.json: cases must be a non-empty array")
        return sorted(errors)

    seen_ids: set[str] = set()
    referenced_files: set[Path] = set()

    for idx, case in enumerate(cases):
        label = f"manifest.cases[{idx}]"
        if not isinstance(case, dict):
            errors.append(f"{label}: case entry must be a JSON object")
            continue

        missing = [k for k in REQUIRED_CASE_KEYS if k not in case]
        if missing:
            errors.append(f"{label}: missing required keys {missing}")
            continue

        case_id = case["case_id"]
        if not isinstance(case_id, str) or not case_id.strip():
            errors.append(f"{label}: case_id must be a non-empty string")
            continue
        label = f"case[{case_id}]"

        if case_id in seen_ids:
            errors.append(f"{label}: duplicate case_id")
            continue
        seen_ids.add(case_id)

        if case["operation"] not in ALLOWED_OPERATIONS:
            errors.append(f"{label}: unsupported operation {case['operation']!r}")
        if case["expected_status"] not in ALLOWED_STATUSES:
            errors.append(f"{label}: unsupported expected_status {case['expected_status']!r}")
        if case["evidence_type"] not in ALLOWED_EVIDENCE_TYPES:
            errors.append(f"{label}: unsupported evidence_type {case['evidence_type']!r}")
        if not isinstance(case["evidence_source"], str) or not case["evidence_source"].strip():
            errors.append(f"{label}: evidence_source must be a non-empty string")
        if not isinstance(case["notes"], str) or not case["notes"].strip():
            errors.append(f"{label}: notes must be a non-empty string")

        expected_prefix = (
            "fixtures/compatibility/"
            if case["evidence_type"] == "compatibility_verified"
            else "fixtures/proposals/"
        )
        for field_name in ("request_response_file", "expected_output_file"):
            rel_val = case[field_name]
            if isinstance(rel_val, str) and not rel_val.startswith(expected_prefix):
                errors.append(
                    f"{label}.{field_name}: {case['evidence_type']} fixture must live under {expected_prefix}"
                )

        wire_path = _resolve_contained_fixture(
            root, fixtures_root, case["request_response_file"], f"{label}.request_response_file", errors
        )
        exp_path = _resolve_contained_fixture(
            root, fixtures_root, case["expected_output_file"], f"{label}.expected_output_file", errors
        )

        if wire_path is not None:
            referenced_files.add(wire_path)
            wire_doc = _load_json(wire_path, f"{label}.wire", errors)
            if wire_doc is not None:
                _validate_wire_fixture(wire_doc, case, f"{label}.wire", errors)

        if exp_path is not None:
            referenced_files.add(exp_path)
            exp_doc = _load_json(exp_path, f"{label}.expected", errors)
            if exp_doc is not None:
                _validate_expected_fixture(exp_doc, case, f"{label}.expected", errors)

    # Check for unreferenced files anywhere under fixtures/.
    actual_files: set[Path] = set()
    for dirpath, _dirnames, filenames in os.walk(fixtures_root):
        for fname in sorted(filenames):
            actual_files.add((Path(dirpath) / fname).resolve())

    unreferenced = sorted(actual_files - referenced_files)
    resolved_root = root.resolve()
    for orphan in unreferenced:
        try:
            rel = orphan.relative_to(resolved_root).as_posix()
        except ValueError:
            rel = str(orphan)
        errors.append(f"unreferenced fixture file: {rel}")

    return sorted(errors)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate synthetic Photos protocol manifest and fixtures."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Path to the photos protocol directory containing manifest.json and fixtures/.",
    )
    args = parser.parse_args(argv)
    errors = validate_corpus(args.root)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"Validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1

    manifest = json.loads((args.root / "manifest.json").read_text(encoding="utf-8"))
    print(
        f"OK: validated {len(manifest['cases'])} synthetic cases "
        f"(live_compatibility_verified={manifest['live_compatibility_verified']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
