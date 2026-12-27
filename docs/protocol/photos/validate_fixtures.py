#!/usr/bin/env python3
"""Deterministic schema and policy validator for synthetic Photos protocol fixtures.

Validates manifest/fixture JSON syntax, UTF-8 encoding, strict field types,
relative path containment, CookieFree header hygiene, and offline URL/region/path
rules without contacting Apple or executing Go/Rust parsers.

Uses Python standard library only. Performs zero network I/O.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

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

TRUSTED_APPLE_SUFFIXES = (
    "icloud.com",
    "icloud.com.cn",
    "icloud-content.com",
    "icloud-content.com.cn",
    "apple.com",
    "mzstatic.com",
)

CDN_CONTENT_SUFFIXES = (
    "icloud-content.com",
    "icloud-content.com.cn",
)

REGION_SESSION_SUFFIX = {
    "Global": "icloud.com",
    "MainlandChina": "icloud.com.cn",
}

FORBIDDEN_COOKIE_FREE_HEADERS = frozenset(
    {
        "cookie",
        "origin",
        "referer",
        "authorization",
        "proxy-authorization",
    }
)
FORBIDDEN_COOKIE_FREE_PREFIXES = ("x-apple-", "x-icloud-")

CK_PRIVATE_PREFIX = "/database/1/com.apple.photos.cloud/production/private"
OPERATION_ALLOWED_PATHS: dict[str, frozenset[str]] = {
    "session_validate": frozenset({"/setup/ws/1/validate", "/setup/ws/1/accountLogin"}),
    "zones_list": frozenset({f"{CK_PRIVATE_PREFIX}/zones/list"}),
    "records_query_library": frozenset({f"{CK_PRIVATE_PREFIX}/records/query"}),
    "records_query_recently_deleted": frozenset({f"{CK_PRIVATE_PREFIX}/records/query"}),
    "records_query_albums": frozenset({f"{CK_PRIVATE_PREFIX}/records/query"}),
    "records_query_album_assets": frozenset({f"{CK_PRIVATE_PREFIX}/records/query"}),
    "records_query_smart_album": frozenset({f"{CK_PRIVATE_PREFIX}/records/query"}),
    "records_changes_photos": frozenset({f"{CK_PRIVATE_PREFIX}/records/changes"}),
    "records_changes_collections": frozenset({f"{CK_PRIVATE_PREFIX}/records/changes"}),
    "records_lookup_urls": frozenset({f"{CK_PRIVATE_PREFIX}/records/lookup"}),
    "records_lookup_metadata": frozenset({f"{CK_PRIVATE_PREFIX}/records/lookup"}),
    "records_lookup_locations": frozenset({f"{CK_PRIVATE_PREFIX}/records/lookup"}),
    "records_query_counts": frozenset(
        {
            f"{CK_PRIVATE_PREFIX}/internal/records/query/batch",
            f"{CK_PRIVATE_PREFIX}/records/query",
        }
    ),
}


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_schema_version(doc: dict[str, Any], label: str, errors: list[str]) -> None:
    version = doc.get("schema_version")
    if not _is_exact_int(version) or version != 1:
        errors.append(f"{label}: schema_version must be integer 1")


def _check_str_member(
    value: Any,
    allowed: frozenset[str],
    label: str,
    field: str,
    errors: list[str],
) -> str | None:
    if not isinstance(value, str):
        errors.append(f"{label}: {field} must be a string")
        return None
    if value not in allowed:
        errors.append(f"{label}: unsupported {field} {value!r}")
        return None
    return value


def _check_str_equals(
    value: Any,
    expected: str,
    label: str,
    field: str,
    errors: list[str],
) -> bool:
    if not isinstance(value, str):
        errors.append(f"{label}: {field} must be a string")
        return False
    if value != expected:
        errors.append(f"{label}: {field} {value!r} does not match manifest {expected!r}")
        return False
    return True


def _load_json(path: Path, label: str, errors: list[str]) -> Any | None:
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        errors.append(f"{label}: failed to read file: {exc}")
        return None
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"{label}: invalid UTF-8: {exc}")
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

    # Reject control characters / embedded NUL, absolute paths, backslashes, and drive prefixes lexically first.
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in rel_path):
        errors.append(f"{label}: path {rel_path!r} contains disallowed control or NUL character")
        return None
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

    try:
        candidate = root / rel_path
        resolved_root = root.resolve(strict=True)
        resolved_fixtures = fixtures_root.resolve(strict=True)
        resolved_candidate = candidate.resolve(strict=True)
    except (OSError, ValueError, RuntimeError):
        errors.append(f"{label}: referenced file {rel_path!r} is invalid or does not exist")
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


def _matches_suffix(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def _valid_dns_name(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in label):
            return False
    return True


def _has_ambiguous_url_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() or ch == "\\" for ch in raw)


def _evaluate_url_policy(raw_url: str, scope: str) -> tuple[str | None, str | None, str | None]:
    """Mirror rust-core/crates/icloud-policy offline URL validation.

    Returns (violation, host, path). violation is None when URL passes policy.
    """
    if not raw_url or _has_ambiguous_url_chars(raw_url):
        return "Malformed", None, None

    if "://" not in raw_url:
        return "Malformed", None, None

    scheme, rest = raw_url.split("://", 1)
    if scheme.lower() != "https":
        return "InsecureScheme", None, None

    authority = rest
    for sep in ("/", "?", "#"):
        if sep in authority:
            authority = authority.split(sep, 1)[0]
    if not authority:
        return "Malformed", None, None
    if "@" in authority:
        return "UserInfo", None, None
    if "%" in authority or not authority.isascii():
        return "Malformed", None, None

    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return "Malformed", None, None

    if parsed.scheme.lower() != "https":
        return "InsecureScheme", None, None
    if parsed.username is not None or parsed.password is not None:
        return "UserInfo", None, None
    if parsed.fragment or "#" in raw_url:
        return "Fragment", None, None
    try:
        port = parsed.port
    except ValueError:
        return "Malformed", None, None
    if port is not None and port != 443:
        return "Port", None, None

    host = (parsed.hostname or "").lower()
    if not _valid_dns_name(host) or not any(_matches_suffix(host, s) for s in TRUSTED_APPLE_SUFFIXES):
        return "UntrustedHost", host or None, parsed.path

    if scope == "Session(Global)" and not _matches_suffix(host, REGION_SESSION_SUFFIX["Global"]):
        return "WrongRegion", host, parsed.path
    if scope == "Session(MainlandChina)" and not _matches_suffix(
        host, REGION_SESSION_SUFFIX["MainlandChina"]
    ):
        return "WrongRegion", host, parsed.path

    return None, host, parsed.path


def _is_forbidden_cookie_free_header(name: str) -> bool:
    lower = name.lower()
    if lower in FORBIDDEN_COOKIE_FREE_HEADERS:
        return True
    return any(lower.startswith(prefix) for prefix in FORBIDDEN_COOKIE_FREE_PREFIXES)


def _validate_request_url(
    raw_url: str,
    operation: str | None,
    scope: str | None,
    expected_status: str | None,
    expected_violation: str | None,
    label: str,
    errors: list[str],
) -> None:
    if scope is None:
        return

    violation, host, path = _evaluate_url_policy(raw_url, scope)

    if expected_status == "policy_violation":
        # Deliberate invalid policy proposal: URL must trigger a policy violation matching expected.error.violation.
        if violation is None:
            errors.append(f"{label}: policy_violation case has a valid URL {raw_url!r}")
        elif expected_violation is not None and violation != expected_violation:
            errors.append(
                f"{label}: URL policy violation {violation!r} does not match expected violation {expected_violation!r}"
            )
        return

    if violation is not None:
        errors.append(f"{label}: request.url violates offline URL policy ({violation})")
        return

    if operation is None or host is None or path is None:
        return

    if operation == "cdn_media_download":
        if not any(_matches_suffix(host, s) for s in CDN_CONTENT_SUFFIXES):
            errors.append(f"{label}: cdn_media_download host {host!r} must be under icloud-content.com[.cn]")
        if not path.startswith("/") or len(path) < 2:
            errors.append(f"{label}: cdn_media_download request.url must have a non-empty path")
    else:
        allowed_paths = OPERATION_ALLOWED_PATHS.get(operation)
        if allowed_paths is not None and path not in allowed_paths:
            errors.append(
                f"{label}: request.url path {path!r} is not allowed for operation {operation!r}"
            )


def _validate_wire_fixture(
    doc: Any,
    case: dict[str, Any],
    operation: str | None,
    expected_status: str | None,
    expected_violation: str | None,
    label: str,
    errors: list[str],
) -> None:
    if not isinstance(doc, dict):
        errors.append(f"{label}: wire fixture root must be a JSON object")
        return

    _check_schema_version(doc, label, errors)
    if doc.get("synthetic") is not True:
        errors.append(f"{label}: synthetic must be true")
    _check_str_equals(doc.get("case_id"), case["case_id"], label, "case_id", errors)
    if operation is not None:
        _check_str_equals(doc.get("operation"), operation, label, "operation", errors)

    region = _check_str_member(doc.get("region"), ALLOWED_REGIONS, label, "region", errors)
    scope = _check_str_member(
        doc.get("credential_scope"), ALLOWED_SCOPES, label, "credential_scope", errors
    )

    if region is not None and scope is not None and scope.startswith("Session("):
        expected_scope = f"Session({region})"
        if scope != expected_scope:
            errors.append(
                f"{label}: credential_scope {scope!r} does not match region {region!r} (expected {expected_scope!r})"
            )

    req = doc.get("request")
    if not isinstance(req, dict):
        errors.append(f"{label}: request must be a JSON object")
    else:
        _check_str_member(req.get("method"), ALLOWED_HTTP_METHODS, label, "request.method", errors)
        url_val = req.get("url")
        if not isinstance(url_val, str) or not url_val.strip():
            errors.append(f"{label}: request.url must be a non-empty string")
        else:
            _validate_request_url(
                url_val,
                operation,
                scope,
                expected_status,
                expected_violation,
                label,
                errors,
            )

        headers = req.get("headers")
        if not isinstance(headers, dict):
            errors.append(f"{label}: request.headers must be a JSON object")
        else:
            for k, v in headers.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    errors.append(f"{label}: request.headers keys and values must be strings")
                    break
            if scope == "CookieFree":
                bad_headers = sorted(
                    k for k in headers if isinstance(k, str) and _is_forbidden_cookie_free_header(k)
                )
                if bad_headers:
                    errors.append(
                        f"{label}: CookieFree request must not include headers {bad_headers}"
                    )

    resp = doc.get("response")
    if expected_status == "policy_violation":
        if resp is not None:
            errors.append(
                f"{label}: policy_violation case must have response=null (blocked before network)"
            )
    elif expected_status is not None:
        if not isinstance(resp, dict):
            errors.append(f"{label}: response must be a JSON object")
        else:
            status = resp.get("http_status")
            if not _is_exact_int(status) or not (100 <= status <= 599):
                errors.append(f"{label}: response.http_status must be an integer HTTP status code")
            resp_headers = resp.get("headers")
            if not isinstance(resp_headers, dict):
                errors.append(f"{label}: response.headers must be a JSON object")
            else:
                for k, v in resp_headers.items():
                    if not isinstance(k, str) or not isinstance(v, str):
                        errors.append(f"{label}: response.headers keys and values must be strings")
                        break
            has_body = "body" in resp
            has_raw_body = "raw_body" in resp
            if not has_body and not has_raw_body:
                errors.append(f"{label}: response must contain 'body' or 'raw_body'")
            if has_raw_body and not isinstance(resp.get("raw_body"), str):
                errors.append(f"{label}: response.raw_body must be a string")


def _validate_expected_fixture(
    doc: Any,
    case: dict[str, Any],
    operation: str | None,
    expected_status: str | None,
    label: str,
    errors: list[str],
) -> str | None:
    """Validate expected fixture. Returns validated policy violation string when applicable."""
    if not isinstance(doc, dict):
        errors.append(f"{label}: expected fixture root must be a JSON object")
        return None

    _check_schema_version(doc, label, errors)
    if doc.get("synthetic") is not True:
        errors.append(f"{label}: synthetic must be true")
    _check_str_equals(doc.get("case_id"), case["case_id"], label, "case_id", errors)
    if operation is not None:
        _check_str_equals(doc.get("operation"), operation, label, "operation", errors)

    if expected_status is not None:
        _check_str_equals(doc.get("status"), expected_status, label, "status", errors)

    output = doc.get("output")
    if not isinstance(output, dict):
        errors.append(f"{label}: output must be a JSON object")
        return None

    success = output.get("success")
    if not isinstance(success, bool):
        errors.append(f"{label}: output.success must be a boolean")

    if expected_status == "ok":
        if success is not True:
            errors.append(f"{label}: ok case must have output.success=true")
        if "error" in doc and doc["error"] is not None:
            errors.append(f"{label}: ok case must not carry an error object")
        return None

    if expected_status in ("error", "policy_violation"):
        if success is not False:
            errors.append(f"{label}: {expected_status} case must have output.success=false")
        err_obj = doc.get("error")
        if not isinstance(err_obj, dict):
            errors.append(f"{label}: {expected_status} case must include an error object")
            return None
        code = _check_str_member(
            err_obj.get("errorCode"), ALLOWED_ERROR_CODES, label, "error.errorCode", errors
        )
        http_status = err_obj.get("httpStatus")
        if not _is_exact_int(http_status) or http_status < 0:
            errors.append(f"{label}: error.httpStatus must be a non-negative integer")
        if not isinstance(err_obj.get("retryable"), bool):
            errors.append(f"{label}: error.retryable must be a boolean")
        if expected_status == "policy_violation":
            if code is not None and code != "POLICY_VIOLATION":
                errors.append(f"{label}: policy_violation case must use errorCode='POLICY_VIOLATION'")
            return _check_str_member(
                err_obj.get("violation"),
                ALLOWED_POLICY_VIOLATIONS,
                label,
                "error.violation",
                errors,
            )

    return None


def validate_corpus(root: Path) -> list[str]:
    """Validate manifest.json and all fixtures under root. Returns sorted error messages."""
    errors: list[str] = []
    manifest_path = root / "manifest.json"
    fixtures_root = root / "fixtures"

    try:
        fixtures_lstat = os.lstat(fixtures_root)
    except (OSError, RuntimeError, ValueError):
        errors.append(f"fixtures directory missing at {fixtures_root}")
        return sorted(errors)

    if stat.S_ISLNK(fixtures_lstat.st_mode):
        errors.append("fixtures root must not be a symlink")
        return sorted(errors)
    if not stat.S_ISDIR(fixtures_lstat.st_mode):
        errors.append("fixtures root must be a directory")
        return sorted(errors)

    try:
        resolved_root = root.resolve(strict=True)
        resolved_fixtures = fixtures_root.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        errors.append(f"failed to resolve fixtures root: {exc}")
        return sorted(errors)

    if not resolved_fixtures.is_relative_to(resolved_root) or resolved_fixtures == resolved_root:
        errors.append("fixtures root must be contained within corpus root")
        return sorted(errors)

    manifest = _load_json(manifest_path, "manifest.json", errors)
    if manifest is None:
        return sorted(errors)

    if not isinstance(manifest, dict):
        errors.append("manifest.json: root must be a JSON object")
        return sorted(errors)

    _check_schema_version(manifest, "manifest.json", errors)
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

        operation = _check_str_member(
            case["operation"], ALLOWED_OPERATIONS, label, "operation", errors
        )
        expected_status = _check_str_member(
            case["expected_status"], ALLOWED_STATUSES, label, "expected_status", errors
        )
        evidence_type = _check_str_member(
            case["evidence_type"], ALLOWED_EVIDENCE_TYPES, label, "evidence_type", errors
        )
        if not isinstance(case["evidence_source"], str) or not case["evidence_source"].strip():
            errors.append(f"{label}: evidence_source must be a non-empty string")
        if not isinstance(case["notes"], str) or not case["notes"].strip():
            errors.append(f"{label}: notes must be a non-empty string")

        if evidence_type is not None:
            expected_prefix = (
                "fixtures/compatibility/"
                if evidence_type == "compatibility_verified"
                else "fixtures/proposals/"
            )
            for field_name in ("request_response_file", "expected_output_file"):
                rel_val = case[field_name]
                if isinstance(rel_val, str) and not rel_val.startswith(expected_prefix):
                    errors.append(
                        f"{label}.{field_name}: {evidence_type} fixture must live under {expected_prefix}"
                    )

        wire_path = _resolve_contained_fixture(
            root, fixtures_root, case["request_response_file"], f"{label}.request_response_file", errors
        )
        exp_path = _resolve_contained_fixture(
            root, fixtures_root, case["expected_output_file"], f"{label}.expected_output_file", errors
        )

        expected_violation: str | None = None
        if exp_path is not None:
            referenced_files.add(exp_path)
            exp_doc = _load_json(exp_path, f"{label}.expected", errors)
            if exp_doc is not None:
                expected_violation = _validate_expected_fixture(
                    exp_doc, case, operation, expected_status, f"{label}.expected", errors
                )

        if wire_path is not None:
            referenced_files.add(wire_path)
            wire_doc = _load_json(wire_path, f"{label}.wire", errors)
            if wire_doc is not None:
                _validate_wire_fixture(
                    wire_doc,
                    case,
                    operation,
                    expected_status,
                    expected_violation,
                    f"{label}.wire",
                    errors,
                )

    # Check for unsafe entries and unreferenced files anywhere under fixtures/
    # without following symlinks outside the corpus or crashing on ELOOP.
    try:
        resolved_root = root.resolve(strict=True)
        resolved_fixtures = fixtures_root.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        errors.append(f"failed to resolve fixtures root: {exc}")
        return sorted(errors)

    actual_files: set[Path] = set()
    for dirpath, dirnames, filenames in os.walk(fixtures_root, followlinks=False):
        dir_path = Path(dirpath)
        safe_dirnames: list[str] = []
        for dname in sorted(dirnames):
            d_entry = dir_path / dname
            try:
                d_rel = d_entry.relative_to(root).as_posix()
            except ValueError:
                d_rel = str(d_entry)
            try:
                d_st = os.lstat(d_entry)
            except (OSError, RuntimeError, ValueError):
                errors.append(f"unreadable fixture directory: {d_rel}")
                continue
            if stat.S_ISLNK(d_st.st_mode):
                errors.append(f"unsafe symlink directory under fixtures: {d_rel}")
                continue
            if not stat.S_ISDIR(d_st.st_mode):
                errors.append(f"non-directory entry under fixtures: {d_rel}")
                continue
            safe_dirnames.append(dname)
        dirnames[:] = safe_dirnames

        for fname in sorted(filenames):
            entry = dir_path / fname
            try:
                rel = entry.relative_to(root).as_posix()
            except ValueError:
                rel = str(entry)
            try:
                st = os.lstat(entry)
            except (OSError, RuntimeError, ValueError):
                errors.append(f"unreadable fixture entry: {rel}")
                continue
            if stat.S_ISLNK(st.st_mode):
                errors.append(f"unsafe symlink under fixtures: {rel}")
                continue
            if not stat.S_ISREG(st.st_mode):
                errors.append(f"non-regular file under fixtures: {rel}")
                continue
            try:
                resolved_entry = entry.resolve(strict=True)
            except (OSError, RuntimeError, ValueError):
                errors.append(f"unresolvable fixture file: {rel}")
                continue
            if not resolved_entry.is_relative_to(resolved_root) or not resolved_entry.is_relative_to(
                resolved_fixtures
            ):
                errors.append(f"fixture file escapes fixtures root: {rel}")
                continue
            actual_files.add(resolved_entry)

    unreferenced = sorted(actual_files - referenced_files)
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
