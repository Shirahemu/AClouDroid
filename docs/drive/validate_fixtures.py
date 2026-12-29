#!/usr/bin/env python3
"""Deterministic offline validator for synthetic iCloud Drive protocol fixtures.

Validates:
- Versioned JSON schemas presence and strict JSON syntax (UTF-8, no duplicate keys, no NaN/Inf)
- Manifest schema, contract/schema versions, pinned 40-hex commit SHA, unique case IDs
- Relative path containment (blocks .., absolute paths, symlinks, orphan fixture files)
- Synthetic-only hygiene (blocks real DSIDs, real Apple auth cookie tokens, email addresses)
- Offline URL, region, redirect, and CookieFree header policy (aligned with icloud-policy)
- Operation-specific wire shapes and adversarial domain invariants

Uses Python 3 standard library only. Performs zero network I/O.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit

SCHEMA_VERSION = "1.0.0"
CONTRACT_VERSION = "1.0.0"

REQUIRED_SCHEMA_FILES = (
    "schemas/manifest.v1.schema.json",
    "schemas/fixture-wire.v1.schema.json",
    "schemas/domain-types.v1.schema.json",
    "schemas/domain-output.v1.schema.json",
)

ALLOWED_OPERATIONS = frozenset(
    {
        "session_validate",
        "list_folder",
        "retrieve_item_details",
        "retrieve_download_url",
        "cdn_download",
        "fetch_app_icon",
        "write_mutation",
    }
)

ALLOWED_CATEGORIES = frozenset({"positive", "adversarial"})
ALLOWED_STATUSES = frozenset({"ok", "error", "policy_violation"})
ALLOWED_EVIDENCE_TYPES = frozenset(
    {"compatibility_verified", "prior_observation", "proposal", "unknown_disabled"}
)
ALLOWED_REGIONS = frozenset({"Global", "MainlandChina"})
ALLOWED_SCOPES = frozenset({"Session(Global)", "Session(MainlandChina)", "CookieFree"})
ALLOWED_HTTP_METHODS = frozenset({"GET", "POST"})
ALLOWED_ITEM_KINDS = frozenset({"file", "fldr", "unsupported"})

ALLOWED_ERROR_CODES = frozenset(
    {
        "AUTH_EXPIRED",
        "NOT_FOUND",
        "RATE_LIMITED",
        "TIMEOUT",
        "NETWORK",
        "PARSE",
        "POLICY_VIOLATION",
        "CANCELLED",
        "CONFLICT",
        "QUOTA_EXCEEDED",
        "ADP_UNAVAILABLE",
        "LIMIT_EXCEEDED",
        "UNSUPPORTED_OPERATION",
        "RANGE_NOT_SATISFIABLE",
        "STALE_VALIDATOR",
        "UNKNOWN",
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
        "CookieLeakOnCdn",
    }
)

REQUIRED_CASE_KEYS = frozenset(
    {
        "case_id",
        "operation",
        "category",
        "expected_status",
        "request_response_file",
        "expected_output_file",
        "evidence_source",
        "evidence_type",
        "notes",
    }
)

TRUSTED_APPLE_SUFFIXES = (
    "icloud.com",
    "icloud.com.cn",
    "icloud-content.com",
    "icloud-content.com.cn",
    "apple.com",
    "mzstatic.com",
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

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,80}$")
EVIDENCE_ENTRY_RE = re.compile(
    r"^([^:@\s]+):([0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*)@([0-9a-f]{40})$"
)
CONTRACT_PROVENANCE_TOKEN_RE = re.compile(r"`([^`\s]+:[^`\s]+@[0-9a-f]{40})`")
CONTRACT_ABBREV_PATH_RE = re.compile(r"`[^`]*\.\.\./[^`]*`")
CONTENT_RANGE_RE = re.compile(r"^bytes (\d+)-(\d+)/(\d+|\*)$")
REAL_APPLE_TOKEN_RE = re.compile(
    r"X-APPLE-WEBAUTH-(?:TOKEN|HSA-TRUST|PCS-CloudKit|PCS-Photos|USER|LOGIN)=",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@(?:icloud\.com|me\.com|apple\.com)\b", re.IGNORECASE)
FORBIDDEN_REAL_DSIDS = frozenset({"20118126497"})

I64_MAX = (1 << 63) - 1


class ValidationError(Exception):
    """Raised when a contract or fixture validation check fails."""


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def load_strict_json(path: Path) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"{path}: invalid UTF-8: {exc}") from exc
    except OSError as exc:
        raise ValidationError(f"{path}: unable to read file: {exc}") from exc

    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValidationError(f"{path}: duplicate JSON key {k!r}")
            obj[k] = v
        return obj

    def reject_const(token: str) -> Any:
        raise ValidationError(f"{path}: non-standard JSON constant {token!r} forbidden")

    try:
        return json.loads(
            raw,
            object_pairs_hook=no_dups,
            parse_constant=reject_const,
        )
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{path}: invalid JSON: {exc}") from exc


def resolve_safe_relative_path(root: Path, rel: str, *, field_name: str) -> Path:
    if not isinstance(rel, str) or not rel:
        raise ValidationError(f"{field_name}: path must be a non-empty string")
    if "\\" in rel or rel.startswith("/") or "\x00" in rel:
        raise ValidationError(f"{field_name}: illegal path syntax {rel!r}")
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValidationError(f"{field_name}: path traversal or empty segment in {rel!r}")

    root_resolved = root.resolve()
    cur = root_resolved
    for part in parts:
        cur = cur / part
        if cur.exists() or cur.is_symlink():
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise ValidationError(f"{field_name}: symlink not permitted at {rel!r}")

    resolved = cur.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValidationError(f"{field_name}: path escapes contract root: {rel!r}") from exc

    if not resolved.is_file():
        raise ValidationError(f"{field_name}: referenced file does not exist: {rel!r}")
    return resolved


def scan_synthetic_hygiene(obj: Any, ctx: str) -> None:
    if isinstance(obj, str):
        for dsid in FORBIDDEN_REAL_DSIDS:
            if dsid in obj:
                raise ValidationError(f"{ctx}: forbidden non-synthetic DSID detected")
        if REAL_APPLE_TOKEN_RE.search(obj):
            raise ValidationError(f"{ctx}: forbidden Apple webauth cookie token name detected")
        if EMAIL_RE.search(obj):
            raise ValidationError(f"{ctx}: forbidden Apple/iCloud email literal detected")
    elif is_strict_int(obj):
        if str(obj) in FORBIDDEN_REAL_DSIDS:
            raise ValidationError(f"{ctx}: forbidden non-synthetic numeric DSID detected")
    elif isinstance(obj, list):
        for i, elem in enumerate(obj):
            scan_synthetic_hygiene(elem, f"{ctx}[{i}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            scan_synthetic_hygiene(k, f"{ctx}.key")
            scan_synthetic_hygiene(v, f"{ctx}.{k}")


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


def check_url_policy(raw_url: str, scope: str) -> str | None:
    """Returns None if URL satisfies icloud-policy rules, else the Violation name."""
    if not isinstance(raw_url, str) or not raw_url:
        return "Malformed"
    if any(ord(c) < 0x20 or c.isspace() or c == "\\" for c in raw_url):
        return "Malformed"
    if "://" not in raw_url:
        return "Malformed"
    scheme, rest = raw_url.split("://", 1)
    if scheme.lower() != "https":
        return "InsecureScheme"
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if not authority:
        return "Malformed"
    if "@" in authority:
        return "UserInfo"
    if "%" in authority or not authority.isascii():
        return "Malformed"

    parsed = urlsplit(raw_url)
    if parsed.scheme != "https":
        return "InsecureScheme"
    if parsed.username is not None or parsed.password is not None:
        return "UserInfo"
    if parsed.fragment:
        return "Fragment"
    try:
        port = parsed.port
    except ValueError:
        return "Port"
    if port is not None and port != 443:
        return "Port"

    host = (parsed.hostname or "").lower()
    if not _valid_dns_name(host) or not any(_matches_suffix(host, s) for s in TRUSTED_APPLE_SUFFIXES):
        return "UntrustedHost"

    if scope == "Session(Global)":
        if not _matches_suffix(host, REGION_SESSION_SUFFIX["Global"]):
            return "WrongRegion"
    elif scope == "Session(MainlandChina)":
        if not _matches_suffix(host, REGION_SESSION_SUFFIX["MainlandChina"]):
            return "WrongRegion"
    elif scope == "CookieFree":
        pass
    else:
        return "Malformed"
    return None


def check_redirect_policy(base_url: str, scope: str, location: str) -> str | None:
    if not isinstance(location, str) or not location:
        return "Malformed"
    if any(ord(c) < 0x20 or c.isspace() or c == "\\" for c in location):
        return "Malformed"
    if location.startswith("//"):
        target = "https:" + location
    elif "://" in location.split("/", 1)[0]:
        target = location
    else:
        target = urljoin(base_url, location)

    v = check_url_policy(target, "CookieFree")
    if v is not None:
        return v
    base_p = urlsplit(base_url)
    next_p = urlsplit(target)
    next_scope = scope if (
        scope.startswith("Session(")
        and base_p.scheme == next_p.scheme
        and (base_p.hostname or "").lower() == (next_p.hostname or "").lower()
        and (base_p.port or 443) == (next_p.port or 443)
    ) else "CookieFree"
    return check_url_policy(target, next_scope)


def check_cookie_free_headers(headers: dict[str, Any]) -> str | None:
    for k in headers:
        kl = k.lower()
        if kl in FORBIDDEN_COOKIE_FREE_HEADERS or kl.startswith(FORBIDDEN_COOKIE_FREE_PREFIXES):
            return "CookieLeakOnCdn"
    return None


def validate_item(item: Any, ctx: str) -> None:
    if not isinstance(item, dict):
        raise ValidationError(f"{ctx}: DriveItem must be an object")
    required = {
        "id",
        "parent_id",
        "kind",
        "is_app_library",
        "display_name",
        "display_name_is_filesystem_path",
    }
    missing = required - set(item.keys())
    if missing:
        raise ValidationError(f"{ctx}: missing DriveItem keys {sorted(missing)}")
    if not isinstance(item["id"], str) or not (1 <= len(item["id"].encode("utf-8")) <= 512):
        raise ValidationError(f"{ctx}: invalid DriveNodeId")
    if not isinstance(item["parent_id"], str) or not (1 <= len(item["parent_id"].encode("utf-8")) <= 512):
        raise ValidationError(f"{ctx}: invalid DriveFolderId")
    if item["id"] == item["parent_id"]:
        raise ValidationError(f"{ctx}: self-cycle (id == parent_id) not permitted in normalized output")
    if item["kind"] not in ALLOWED_ITEM_KINDS:
        raise ValidationError(f"{ctx}: invalid kind {item['kind']!r}")
    if not isinstance(item["is_app_library"], bool):
        raise ValidationError(f"{ctx}: is_app_library must be bool")
    if not isinstance(item["display_name"], str) or not (1 <= len(item["display_name"].encode("utf-8")) <= 1024):
        raise ValidationError(f"{ctx}: invalid display_name")
    if item["display_name_is_filesystem_path"] is not False:
        raise ValidationError(f"{ctx}: display_name_is_filesystem_path must be false")
    size = item.get("size_bytes")
    if size is not None and (not is_strict_int(size) or size < 0 or size > I64_MAX):
        raise ValidationError(f"{ctx}: invalid size_bytes {size!r}")
    dcc = item.get("direct_children_count")
    if dcc is not None and (not is_strict_int(dcc) or dcc < 0):
        raise ValidationError(f"{ctx}: invalid direct_children_count {dcc!r}")
    for opt_str in ("mime_type", "mtime_iso8601", "version"):
        val = item.get(opt_str)
        if val is not None and not isinstance(val, str):
            raise ValidationError(f"{ctx}: {opt_str} must be string or null")


def validate_scope_obj(scope: Any, expected_region: str, ctx: str) -> None:
    if not isinstance(scope, dict) or set(scope.keys()) != {"service", "region"}:
        raise ValidationError(f"{ctx}: invalid DriveServiceScope")
    if scope["service"] != "drive":
        raise ValidationError(f"{ctx}: scope.service must be 'drive'")
    if scope["region"] != expected_region:
        raise ValidationError(f"{ctx}: scope.region {scope['region']!r} != wire region {expected_region!r}")


def validate_case(root: Path, case: dict[str, Any]) -> None:
    cid = case["case_id"]
    op = case["operation"]
    expected_status = case["expected_status"]

    wire_path = resolve_safe_relative_path(
        root, case["request_response_file"], field_name=f"{cid}.request_response_file"
    )
    exp_path = resolve_safe_relative_path(
        root, case["expected_output_file"], field_name=f"{cid}.expected_output_file"
    )

    wire = load_strict_json(wire_path)
    exp = load_strict_json(exp_path)

    scan_synthetic_hygiene(wire, f"{cid}.wire")
    scan_synthetic_hygiene(exp, f"{cid}.expected")

    # Validate wire top-level
    if not isinstance(wire, dict):
        raise ValidationError(f"{cid}: wire fixture must be an object")
    for k in ("schema_version", "case_id", "operation", "region", "credential_scope", "request", "response"):
        if k not in wire:
            raise ValidationError(f"{cid}: wire missing key {k!r}")
    if wire["schema_version"] != SCHEMA_VERSION:
        raise ValidationError(f"{cid}: wire schema_version mismatch")
    if wire["case_id"] != cid or wire["operation"] != op:
        raise ValidationError(f"{cid}: wire case_id/operation mismatch with manifest")
    if wire["region"] not in ALLOWED_REGIONS:
        raise ValidationError(f"{cid}: invalid wire region {wire['region']!r}")
    if wire["credential_scope"] not in ALLOWED_SCOPES:
        raise ValidationError(f"{cid}: invalid credential_scope {wire['credential_scope']!r}")

    req = wire["request"]
    resp = wire["response"]
    if not isinstance(req, dict) or not isinstance(resp, dict):
        raise ValidationError(f"{cid}: request/response must be objects")
    if req.get("method") not in ALLOWED_HTTP_METHODS:
        raise ValidationError(f"{cid}: invalid HTTP method {req.get('method')!r}")
    if not isinstance(req.get("url"), str) or not req["url"]:
        raise ValidationError(f"{cid}: request.url must be non-empty string")
    if not isinstance(req.get("headers"), dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in req["headers"].items()
    ):
        raise ValidationError(f"{cid}: request.headers must be string->string map")
    if not is_strict_int(resp.get("http_status")) or not (0 <= resp["http_status"] <= 599):
        raise ValidationError(f"{cid}: response.http_status must be int 0..599")
    if not isinstance(resp.get("headers"), dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in resp["headers"].items()
    ):
        raise ValidationError(f"{cid}: response.headers must be string->string map")

    # Validate expected output top-level
    if not isinstance(exp, dict):
        raise ValidationError(f"{cid}: expected output must be an object")
    if exp.get("schema_version") != SCHEMA_VERSION or exp.get("case_id") != cid:
        raise ValidationError(f"{cid}: expected schema_version/case_id mismatch")
    if exp.get("status") != expected_status:
        raise ValidationError(f"{cid}: expected.status != manifest.expected_status")

    # Offline policy checks
    url_violation = check_url_policy(req["url"], wire["credential_scope"])
    redirect_violation = None
    if "redirect_location" in resp:
        redirect_violation = check_redirect_policy(
            req["url"], wire["credential_scope"], resp["redirect_location"]
        )
    header_violation = (
        check_cookie_free_headers(req["headers"])
        if wire["credential_scope"] == "CookieFree"
        else None
    )
    detected_violations = {v for v in (url_violation, redirect_violation, header_violation) if v is not None}

    if expected_status == "policy_violation":
        if exp.get("error_code") != "POLICY_VIOLATION":
            raise ValidationError(f"{cid}: policy_violation case must have error_code='POLICY_VIOLATION'")
        pv = exp.get("policy_violation")
        if pv not in ALLOWED_POLICY_VIOLATIONS:
            raise ValidationError(f"{cid}: invalid policy_violation {pv!r}")
        if pv not in detected_violations:
            raise ValidationError(
                f"{cid}: expected policy_violation {pv!r} was not triggered (detected={sorted(detected_violations)})"
            )
    else:
        if detected_violations:
            raise ValidationError(
                f"{cid}: unexpected policy violation(s) {sorted(detected_violations)} on status={expected_status!r}"
            )
        if "policy_violation" in exp:
            raise ValidationError(f"{cid}: policy_violation key only allowed when status=='policy_violation'")

    # Operation wire shape checks
    if op == "list_folder":
        if req["method"] != "POST" or not isinstance(req.get("body"), list) or not req["body"]:
            raise ValidationError(f"{cid}: list_folder must POST a non-empty bare JSON array")
    elif op == "retrieve_item_details":
        if (
            req["method"] != "POST"
            or not isinstance(req.get("body"), dict)
            or not isinstance(req["body"].get("items"), list)
        ):
            raise ValidationError(f"{cid}: retrieve_item_details must POST a wrapped {{'items':[...]}} object")
    elif op == "retrieve_download_url":
        parsed_u = urlsplit(req["url"])
        qs = parse_qs(parsed_u.query)
        doc_ids = qs.get("document_id", [])
        if req["method"] != "GET" or not parsed_u.path.endswith("/download/by_id") or len(doc_ids) != 1 or "::" in doc_ids[0]:
            raise ValidationError(f"{cid}: retrieve_download_url must GET /ws/<zone>/download/by_id?document_id=<bare_id>")
    elif op == "write_mutation":
        if expected_status != "error" or exp.get("error_code") != "UNSUPPORTED_OPERATION":
            raise ValidationError(f"{cid}: write_mutation must fail closed with UNSUPPORTED_OPERATION")

    # Status-specific semantic checks
    if expected_status == "error":
        ec = exp.get("error_code")
        if ec not in ALLOWED_ERROR_CODES:
            raise ValidationError(f"{cid}: invalid error_code {ec!r}")
        if "raw_body_text" in resp and ec == "PARSE":
            try:
                json.loads(resp["raw_body_text"])
            except json.JSONDecodeError:
                pass
            else:
                raise ValidationError(f"{cid}: raw_body_text is unexpectedly valid JSON for PARSE fixture")
        return

    if expected_status == "policy_violation":
        return

    # expected_status == "ok"
    if "error_code" in exp:
        raise ValidationError(f"{cid}: ok case must not carry error_code")

    if op == "session_validate":
        se = exp.get("session_endpoints")
        if not isinstance(se, dict):
            raise ValidationError(f"{cid}: session_validate ok must include session_endpoints")
        validate_scope_obj(se.get("scope"), wire["region"], f"{cid}.session_endpoints.scope")
        for key in ("drive_url", "docs_url"):
            u = se.get(key)
            if u is not None:
                v = check_url_policy(u, wire["credential_scope"])
                if v is not None or u.endswith(":443") or u.endswith("/"):
                    raise ValidationError(f"{cid}: normalized {key} {u!r} failed policy or normalization check")

    elif op == "list_folder":
        page = exp.get("page")
        if not isinstance(page, dict):
            raise ValidationError(f"{cid}: list_folder ok must include page")
        validate_scope_obj(page.get("scope"), wire["region"], f"{cid}.page.scope")
        items = page.get("items")
        if not isinstance(items, list):
            raise ValidationError(f"{cid}: page.items must be a list")
        seen_ids: set[str] = set()
        for idx, it in enumerate(items):
            validate_item(it, f"{cid}.page.items[{idx}]")
            if it["id"] in seen_ids:
                raise ValidationError(f"{cid}: duplicate item id {it['id']!r} in normalized page")
            seen_ids.add(it["id"])
        nc = page.get("next_cursor")
        if nc is not None and (not isinstance(nc, str) or not (1 <= len(nc.encode("utf-8")) <= 1024)):
            raise ValidationError(f"{cid}: invalid next_cursor {nc!r}")
        # Ensure wire items had no negative/overflow sizes or self-cycles on ok fixtures
        if isinstance(resp.get("body"), list) and resp["body"]:
            w_items = resp["body"][0].get("items", [])
            w_seen: set[str] = set()
            for wi in w_items:
                wid = wi.get("drivewsid")
                if wid:
                    if wid in w_seen:
                        raise ValidationError(f"{cid}: ok fixture wire has duplicate drivewsid {wid!r}")
                    w_seen.add(wid)
                    if wi.get("parentId") == wid:
                        raise ValidationError(f"{cid}: ok fixture wire has self-cycle on {wid!r}")
                wsz = wi.get("size")
                if wsz is not None and (not is_strict_int(wsz) or wsz < 0 or wsz > I64_MAX):
                    raise ValidationError(f"{cid}: ok fixture wire has invalid size {wsz!r}")

    elif op == "retrieve_item_details":
        validate_item(exp.get("item"), f"{cid}.item")

    elif op == "retrieve_download_url":
        dd = exp.get("download_descriptor")
        if not isinstance(dd, dict):
            raise ValidationError(f"{cid}: retrieve_download_url ok must include download_descriptor")
        if dd.get("internal_only") is not True or dd.get("credential_scope") != "CookieFree":
            raise ValidationError(f"{cid}: download_descriptor must be internal_only=true and CookieFree")
        if check_url_policy(dd.get("signed_url", ""), "CookieFree") is not None:
            raise ValidationError(f"{cid}: download_descriptor.signed_url failed CookieFree policy")
        if dd.get("thumbnail_url") is not None and check_url_policy(dd["thumbnail_url"], "CookieFree") is not None:
            raise ValidationError(f"{cid}: download_descriptor.thumbnail_url failed CookieFree policy")

    elif op == "cdn_download":
        dt = exp.get("download_transfer")
        if not isinstance(dt, dict):
            raise ValidationError(f"{cid}: cdn_download ok must include download_transfer")
        req_range = req["headers"].get("Range")
        if req_range:
            if resp["http_status"] != 206:
                raise ValidationError(f"{cid}: resumed cdn_download ok must have HTTP 206")
            cr = resp["headers"].get("Content-Range", "")
            m = CONTENT_RANGE_RE.match(cr)
            if not m:
                raise ValidationError(f"{cid}: invalid Content-Range {cr!r} on 206 ok fixture")
            start, end, total = int(m.group(1)), int(m.group(2)), m.group(3)
            resume_from = (req.get("context") or {}).get("resume_from")
            if resume_from is not None and start != resume_from:
                raise ValidationError(f"{cid}: Content-Range start {start} != resume_from {resume_from}")
            if end < start or (total != "*" and end >= int(total)):
                raise ValidationError(f"{cid}: invalid Content-Range bounds {cr!r}")
            exp_etag = (req.get("context") or {}).get("expected_etag")
            resp_etag = resp["headers"].get("ETag")
            if exp_etag and resp_etag and exp_etag != resp_etag:
                raise ValidationError(f"{cid}: mismatched ETag on 206 ok fixture")
        else:
            if resp["http_status"] != 200:
                raise ValidationError(f"{cid}: fresh cdn_download ok must have HTTP 200")


def detect_repo_root(contract_root: Path) -> Path:
    """Locate the repository root containing go-core/app/rust-core/docs."""
    for candidate in (contract_root.resolve(), Path(__file__).resolve().parent):
        for ancestor in (candidate, *candidate.parents):
            if (ancestor / "go-core").is_dir() and (ancestor / "rust-core").is_dir():
                return ancestor
    raise ValidationError(f"Unable to locate repository root from {contract_root}")


def _file_line_count(path: Path, cache: dict[Path, int]) -> int:
    if path not in cache:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ValidationError(f"{path}: unable to read source file for line check: {exc}") from exc
        cache[path] = len(text.splitlines())
    return cache[path]


def validate_evidence_entry(
    entry: str,
    expected_sha: str,
    repo_root: Path,
    line_count_cache: dict[Path, int],
    ctx: str,
) -> None:
    entry = entry.strip()
    if "..." in entry:
        raise ValidationError(f"{ctx}: abbreviated path is not permitted in {entry!r}")
    m = EVIDENCE_ENTRY_RE.match(entry)
    if not m:
        raise ValidationError(
            f"{ctx}: evidence entry must match '<path>:<lines>@<40-hex-sha>', got {entry!r}"
        )
    rel_path, line_spec, sha = m.group(1), m.group(2), m.group(3)
    if sha != expected_sha:
        raise ValidationError(
            f"{ctx}: evidence SHA {sha!r} does not match pinned source_commit_sha {expected_sha!r}"
        )
    resolved = resolve_safe_relative_path(repo_root, rel_path, field_name=f"{ctx}.path")
    total_lines = _file_line_count(resolved, line_count_cache)
    for seg in line_spec.split(","):
        if "-" in seg:
            a_str, b_str = seg.split("-", 1)
            start, end = int(a_str), int(b_str)
            if start < 1 or end < start or end > total_lines:
                raise ValidationError(
                    f"{ctx}: invalid line range {seg!r} for {rel_path} (file has {total_lines} lines)"
                )
        else:
            line = int(seg)
            if line < 1 or line > total_lines:
                raise ValidationError(
                    f"{ctx}: invalid line number {seg!r} for {rel_path} (file has {total_lines} lines)"
                )


def validate_evidence_source(
    raw: Any,
    expected_sha: str,
    repo_root: Path,
    line_count_cache: dict[Path, int],
    ctx: str,
) -> None:
    if not isinstance(raw, str) or not raw.strip():
        raise ValidationError(f"{ctx}: evidence_source must be a non-empty string")
    entries = [part.strip() for part in raw.split(";")]
    if any(not e for e in entries):
        raise ValidationError(f"{ctx}: empty segment in evidence_source {raw!r}")
    for entry in entries:
        validate_evidence_entry(entry, expected_sha, repo_root, line_count_cache, ctx)


def validate_contract_markdown(
    contract_root: Path,
    expected_sha: str,
    repo_root: Path,
    line_count_cache: dict[Path, int],
) -> None:
    contract_path = resolve_safe_relative_path(contract_root, "CONTRACT.md", field_name="CONTRACT.md")
    text = contract_path.read_text(encoding="utf-8")
    abbrev_hits = CONTRACT_ABBREV_PATH_RE.findall(text)
    if abbrev_hits:
        raise ValidationError(f"CONTRACT.md: abbreviated path(s) forbidden: {abbrev_hits}")
    for token in CONTRACT_PROVENANCE_TOKEN_RE.findall(text):
        if token.startswith("path:start-end@"):
            continue
        validate_evidence_entry(token, expected_sha, repo_root, line_count_cache, "CONTRACT.md")


def validate_contract_dir(root: Path, repo_root: Path | None = None) -> int:
    root = root.resolve()
    if not root.is_dir():
        raise ValidationError(f"Contract directory does not exist: {root}")
    resolved_repo_root = repo_root.resolve() if repo_root is not None else detect_repo_root(root)
    line_count_cache: dict[Path, int] = {}

    # 1. Verify versioned JSON schema files exist and parse strictly
    for rel_schema in REQUIRED_SCHEMA_FILES:
        schema_path = resolve_safe_relative_path(root, rel_schema, field_name="schema")
        load_strict_json(schema_path)

    # 2. Load and validate manifest.json
    manifest_path = resolve_safe_relative_path(root, "manifest.json", field_name="manifest")
    manifest = load_strict_json(manifest_path)
    if not isinstance(manifest, dict):
        raise ValidationError("manifest.json must be a JSON object")

    expected_manifest_keys = {
        "schema_version",
        "contract_version",
        "source_commit_sha",
        "synthetic_only",
        "live_compatibility_verified",
        "cases",
    }
    if set(manifest.keys()) != expected_manifest_keys:
        raise ValidationError(
            f"manifest.json keys mismatch: got {sorted(manifest.keys())}, want {sorted(expected_manifest_keys)}"
        )
    if manifest["schema_version"] != SCHEMA_VERSION:
        raise ValidationError(f"manifest schema_version {manifest['schema_version']!r} != {SCHEMA_VERSION!r}")
    if manifest["contract_version"] != CONTRACT_VERSION:
        raise ValidationError(f"manifest contract_version {manifest['contract_version']!r} != {CONTRACT_VERSION!r}")
    if not isinstance(manifest["source_commit_sha"], str) or not SHA40_RE.match(manifest["source_commit_sha"]):
        raise ValidationError("manifest source_commit_sha must be a 40-char lowercase hex SHA")
    pinned_sha = manifest["source_commit_sha"]
    if manifest["synthetic_only"] is not True:
        raise ValidationError("manifest synthetic_only must be true")
    if manifest["live_compatibility_verified"] is not False:
        raise ValidationError("manifest live_compatibility_verified must be false")

    # 2b. Verify all provenance references in CONTRACT.md against repo_root and pinned_sha
    validate_contract_markdown(root, pinned_sha, resolved_repo_root, line_count_cache)

    cases = manifest["cases"]
    if not isinstance(cases, list) or not cases:
        raise ValidationError("manifest cases must be a non-empty list")

    seen_case_ids: set[str] = set()
    referenced_files: set[Path] = set()

    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValidationError(f"manifest.cases[{idx}] must be an object")
        if set(case.keys()) != REQUIRED_CASE_KEYS:
            raise ValidationError(f"manifest.cases[{idx}] keys mismatch: {sorted(case.keys())}")

        cid = case["case_id"]
        if not isinstance(cid, str) or not CASE_ID_RE.match(cid):
            raise ValidationError(f"manifest.cases[{idx}]: invalid case_id {cid!r}")
        if cid in seen_case_ids:
            raise ValidationError(f"Duplicate case_id {cid!r}")
        seen_case_ids.add(cid)

        if case["operation"] not in ALLOWED_OPERATIONS:
            raise ValidationError(f"{cid}: unknown operation {case['operation']!r}")
        if case["category"] not in ALLOWED_CATEGORIES:
            raise ValidationError(f"{cid}: unknown category {case['category']!r}")
        if case["expected_status"] not in ALLOWED_STATUSES:
            raise ValidationError(f"{cid}: unknown expected_status {case['expected_status']!r}")
        if case["evidence_type"] not in ALLOWED_EVIDENCE_TYPES:
            raise ValidationError(f"{cid}: unknown evidence_type {case['evidence_type']!r}")
        validate_evidence_source(
            case["evidence_source"], pinned_sha, resolved_repo_root, line_count_cache, f"{cid}.evidence_source"
        )
        if not isinstance(case["notes"], str) or not case["notes"].strip():
            raise ValidationError(f"{cid}: notes must be non-empty string")

        validate_case(root, case)
        referenced_files.add((root / case["request_response_file"]).resolve())
        referenced_files.add((root / case["expected_output_file"]).resolve())

    # 3. Ensure zero unreferenced/orphan files under fixtures/
    fixtures_dir = root / "fixtures"
    if not fixtures_dir.is_dir():
        raise ValidationError("fixtures/ directory does not exist")
    actual_files = {p.resolve() for p in fixtures_dir.rglob("*") if p.is_file() or p.is_symlink()}
    orphans = actual_files - referenced_files
    if orphans:
        rel_orphans = sorted(str(p.relative_to(root)) for p in orphans)
        raise ValidationError(f"Unreferenced files found in fixtures/: {rel_orphans}")

    return len(cases)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate offline iCloud Drive protocol fixtures.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Path to docs/drive contract directory",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Optional repository root used to verify provenance paths and line ranges",
    )
    args = parser.parse_args(argv)
    try:
        count = validate_contract_dir(args.root, repo_root=args.repo_root)
    except ValidationError as exc:
        print(f"VALIDATION FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"OK: validated {count} synthetic iCloud Drive fixture pairs and 4 versioned schemas (offline, zero network).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
