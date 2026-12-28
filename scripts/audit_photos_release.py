#!/usr/bin/env python3
"""Reproducible release, manifest (source, merged, and packaged APK binary AXML), ABI/ELF64
(+ dynamic JNI symbol), signature, toolchain, dependency, privacy, and secret audit for the
independent AClouDroid :photos application module.

Pure Python 3 stdlib (zero third-party dependencies).
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ANDROID_NS_URI = "http://schemas.android.com/apk/res/android"
ANDROID_NS = f"{{{ANDROID_NS_URI}}}"
ALLOWED_ABIS = frozenset({"arm64-v8a", "x86_64"})
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_DYN = 3
EM_X86_64 = 62
EM_AARCH64 = 183
PT_LOAD = 1
SHT_DYNSYM = 11
MIN_PAGE_ALIGNMENT = 16384  # 16 KB Android 15+ requirement

EXPECTED_MIN_SDK = "29"
EXPECTED_TARGET_SDK = "37"
LAUNCHER_ACTIVITY_FQCN = "app.acloudroid.suite.photos.MainActivity"
REQUIRED_BACKUP_EXCLUDED_DOMAINS = frozenset({"root", "file", "database", "sharedpref", "external"})
PINNED_CATALOG_VERSIONS = {
    "agp": "9.4.1",
    "kotlin": "2.4.20",
    "coreKtx": "1.15.0",
    "activityCompose": "1.13.0",
    "lifecycleRuntimeKtx": "2.11.0",
    "composeBom": "2026.09.00",
}
# Exact resolved coordinates backing every allowlisted merged-manifest AndroidX element.
# Note: catalog declares coreKtx=1.15.0 (untouched outside P6); androidx.activity:activity:1.13.0
# deterministically upgrades core-ktx 1.15.0 -> 1.18.0 and resolves androidx.core:core:1.18.0.
EXPECTED_RESOLVED_PROVENANCE = {
    ("androidx.core", "core"): "1.18.0",
    ("androidx.core", "core-ktx"): "1.18.0",
    ("androidx.window", "window"): "1.5.0",
    ("androidx.startup", "startup-runtime"): "1.1.1",
    ("androidx.emoji2", "emoji2"): "1.4.0",
    ("androidx.lifecycle", "lifecycle-process"): "2.11.0",
}
EXPECTED_DECLARED_REDIRECTS = {
    ("androidx.core", "core-ktx"): ("1.15.0", "1.18.0"),
}
GRADLE_DEP_LINE_RE = re.compile(
    r"^[|+\\ ]*[+\\]---\s+([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?::([^\s]+))?(?:\s+->\s+([^\s]+))?(?:\s+(.*))?$"
)
FORBIDDEN_CLOUD_MUTATION_METHODS = (
    "fun upload",
    "fun deleteAsset",
    "fun trashAsset",
    "fun recoverAsset",
    "fun expungeAsset",
    "fun modifyAsset",
    "fun restoreSession",
    "fun saveReadySession",
)
EXPECTED_PACKAGE_BY_FLAVOR = {
    "offline": "app.acloudroid.suite.photos",
    "live": "app.acloudroid.suite.photos.live",
}

# Approved narrow AndroidX merged-manifest allowlist:
# - PR #9 #issuecomment-8154210906: DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION (signature),
#   androidx.startup.InitializationProvider (exported=false, exact metadata).
# - #8154946602: androidx.window.extensions & androidx.window.sidecar (required=false),
#   android:appComponentFactory=androidx.core.app.CoreComponentFactory (pinned androidx.core:core-ktx=1.15.0).
# Applies ONLY to merged/packaged manifests; source manifests remain strictly 0 permissions/0 providers/0 uses-library/no appComponentFactory.
ALLOWLISTED_STARTUP_PROVIDER = "androidx.startup.InitializationProvider"
ALLOWLISTED_STARTUP_METADATA = frozenset(
    {
        ("androidx.emoji2.text.EmojiCompatInitializer", "androidx.startup"),
        ("androidx.lifecycle.ProcessLifecycleInitializer", "androidx.startup"),
    }
)
ALLOWLISTED_USES_LIBRARIES = frozenset(
    {
        ("androidx.window.extensions", "false"),
        ("androidx.window.sidecar", "false"),
    }
)
ALLOWLISTED_APP_COMPONENT_FACTORY = "androidx.core.app.CoreComponentFactory"
PINNED_CORE_KTX_VERSION = "1.15.0"
ALLOWLISTED_MANIFEST_ATTRS = frozenset(
    {
        "package",
        f"{ANDROID_NS}versionCode",
        f"{ANDROID_NS}versionName",
        f"{ANDROID_NS}compileSdkVersion",
        f"{ANDROID_NS}compileSdkVersionCodename",
        "platformBuildVersionCode",
        "platformBuildVersionName",
    }
)
ALLOWLISTED_APP_ATTRS_SOURCE = frozenset(
    {
        f"{ANDROID_NS}allowBackup",
        f"{ANDROID_NS}dataExtractionRules",
        f"{ANDROID_NS}enableOnBackInvokedCallback",
        f"{ANDROID_NS}fullBackupContent",
        f"{ANDROID_NS}icon",
        f"{ANDROID_NS}label",
        f"{ANDROID_NS}roundIcon",
        f"{ANDROID_NS}supportsRtl",
        f"{ANDROID_NS}theme",
        f"{ANDROID_NS}usesCleartextTraffic",
    }
)
ALLOWLISTED_APP_ATTRS_MERGED = ALLOWLISTED_APP_ATTRS_SOURCE | frozenset(
    {
        f"{ANDROID_NS}appComponentFactory",
        f"{ANDROID_NS}extractNativeLibs",
    }
)
ALLOWLISTED_LAUNCHER_ACTIVITY_ATTRS = frozenset(
    {
        f"{ANDROID_NS}name",
        f"{ANDROID_NS}exported",
        f"{ANDROID_NS}windowSoftInputMode",
    }
)

EXPECTED_MACHINE_BY_ABI = {
    "arm64-v8a": EM_AARCH64,
    "x86_64": EM_X86_64,
}

FORBIDDEN_DEPENDENCY_TOKENS = (
    "okhttp",
    "retrofit",
    "coil",
    "glide",
    "firebase",
    "crashlytics",
    "sentry",
    "com.google.android.gms",
    "analytics",
    "telemetry",
)

FORBIDDEN_FIRST_APK_TOKENS = (
    "CreateDocument",
    "DocumentsContract",
    "ACTION_CREATE_DOCUMENT",
    "PhotosSafExporter",
    "android.util.Log",
    "println(",
    "printStackTrace(",
)

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"X-APPLE-WEBAUTH-TOKEN\s*[:=]\s*['\"][^'\"]+['\"]"),
    re.compile(r"X-APPLE-WEBAUTH-HSA-TRUST\s*[:=]\s*['\"][^'\"]+['\"]"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
)

ACTION_USES_RE = re.compile(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DYNAMIC_VERSION_RE = re.compile(r"=\s*\"([^\"]*(\+|latest|SNAPSHOT)[^\"]*)\"")


# ---------------------------------------------------------------------------
# Pure-stdlib Android Binary XML (AXML) decoder for packaged APK manifests
# ---------------------------------------------------------------------------
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_RESOURCE_MAP_TYPE = 0x0180
UTF8_FLAG = 1 << 8

ATTR_TYPE_STRING = 0x03
ATTR_TYPE_INT_DEC = 0x10
ATTR_TYPE_INT_HEX = 0x11
ATTR_TYPE_INT_BOOLEAN = 0x12

PROTECTION_LEVEL_BY_INT = {
    0: "normal",
    1: "dangerous",
    2: "signature",
    3: "signatureOrSystem",
}


def _decode_string_pool(data: bytes, offset: int, chunk_size: int) -> list[str]:
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, offset + 8
    )
    is_utf8 = (flags & UTF8_FLAG) != 0
    offsets_base = offset + 28
    strings_base = offset + strings_start
    result: list[str] = []
    for i in range(string_count):
        rel = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
        pos = strings_base + rel
        if is_utf8:
            # Skip UTF-16 length varint (1 or 2 bytes), then read UTF-8 byte length varint
            first = data[pos]
            pos += 2 if (first & 0x80) else 1
            byte_len = data[pos]
            if byte_len & 0x80:
                byte_len = ((byte_len & 0x7F) << 8) | data[pos + 1]
                pos += 2
            else:
                pos += 1
            raw = data[pos : pos + byte_len]
            result.append(raw.decode("utf-8", errors="replace"))
        else:
            char_len = struct.unpack_from("<H", data, pos)[0]
            if char_len & 0x8000:
                low = struct.unpack_from("<H", data, pos + 2)[0]
                char_len = ((char_len & 0x7FFF) << 16) | low
                pos += 4
            else:
                pos += 2
            raw = data[pos : pos + char_len * 2]
            result.append(raw.decode("utf-16-le", errors="replace"))
    return result


def decode_axml_to_element(data: bytes) -> ET.Element:
    """Decodes an Android Binary XML (AXML) manifest from a packaged APK into an ElementTree."""
    if len(data) < 8:
        raise ValueError("AXML buffer too small")
    chunk_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != RES_XML_TYPE:
        raise ValueError(f"Expected RES_XML_TYPE (0x0003), got 0x{chunk_type:04x}")

    strings: list[str] = []
    stack: list[ET.Element] = []
    root_elem: ET.Element | None = None

    pos = header_size
    limit = min(len(data), total_size)
    while pos + 8 <= limit:
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > limit:
            break
        if ctype == RES_STRING_POOL_TYPE:
            strings = _decode_string_pool(data, pos, csize)
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            ns_idx, name_idx = struct.unpack_from("<ii", data, pos + chdr)
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + chdr + 8)
            tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            if 0 <= ns_idx < len(strings) and strings[ns_idx]:
                tag = f"{{{strings[ns_idx]}}}{tag_name}"
            else:
                tag = tag_name
            elem = ET.Element(tag)
            attr_pos = pos + chdr + attr_start
            for _ in range(attr_count):
                a_ns, a_name, a_raw, _vsize, _zero, vtype, vdata = struct.unpack_from(
                    "<iiiHBBI", data, attr_pos
                )
                attr_pos += attr_size
                aname = strings[a_name] if 0 <= a_name < len(strings) else ""
                if 0 <= a_ns < len(strings) and strings[a_ns]:
                    key = f"{{{strings[a_ns]}}}{aname}"
                else:
                    key = aname
                if a_raw >= 0 and a_raw < len(strings):
                    val = strings[a_raw]
                elif vtype == ATTR_TYPE_STRING and 0 <= vdata < len(strings):
                    val = strings[vdata]
                elif vtype == ATTR_TYPE_INT_BOOLEAN:
                    val = "true" if vdata != 0 else "false"
                elif vtype in (ATTR_TYPE_INT_DEC, ATTR_TYPE_INT_HEX):
                    if aname == "protectionLevel":
                        val = PROTECTION_LEVEL_BY_INT.get(vdata, f"0x{vdata:x}")
                    else:
                        val = str(vdata)
                else:
                    val = f"0x{vdata:x}"
                elem.attrib[key] = val

            if stack:
                stack[-1].append(elem)
            else:
                root_elem = elem
            stack.append(elem)
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
        pos += csize

    if root_elem is None:
        raise ValueError("AXML contained no root element")
    return root_elem


def parse_manifest_bytes(raw_bytes: bytes) -> ET.Element:
    """Parses either text XML or Android Binary XML (AXML) manifest bytes."""
    if len(raw_bytes) >= 2 and struct.unpack_from("<H", raw_bytes, 0)[0] == RES_XML_TYPE:
        return decode_axml_to_element(raw_bytes)
    return ET.fromstring(raw_bytes)


# ---------------------------------------------------------------------------
# Toolchain, Gradle, dependency, privacy, and secret audits
# ---------------------------------------------------------------------------
def audit_toolchains_and_lockfiles(root: Path) -> list[str]:
    errors: list[str] = []

    wrapper_props = root / "gradle/wrapper/gradle-wrapper.properties"
    if not wrapper_props.is_file():
        errors.append(f"Missing {wrapper_props}")
    else:
        text = wrapper_props.read_text(encoding="utf-8")
        if "distributionSha256Sum=" not in text:
            errors.append("gradle-wrapper.properties missing pinned distributionSha256Sum")
        if "validateDistributionUrl=true" not in text:
            errors.append("gradle-wrapper.properties missing validateDistributionUrl=true")

    daemon_jvm = root / "gradle/gradle-daemon-jvm.properties"
    if not daemon_jvm.is_file():
        errors.append(f"Missing {daemon_jvm}")
    else:
        text = daemon_jvm.read_text(encoding="utf-8")
        if "toolchainVersion=25" not in text:
            errors.append("gradle-daemon-jvm.properties must pin toolchainVersion=25")

    catalog = root / "android-suite/gradle/libs.versions.toml"
    if not catalog.is_file():
        errors.append(f"Missing {catalog}")
    else:
        text = catalog.read_text(encoding="utf-8")
        for match in DYNAMIC_VERSION_RE.finditer(text):
            errors.append(f"Dynamic version pin forbidden in libs.versions.toml: {match.group(1)}")
        for key, version in PINNED_CATALOG_VERSIONS.items():
            if f'{key} = "{version}"' not in text:
                errors.append(
                    f'libs.versions.toml must pin {key} = "{version}" for verified dependency provenance'
                )

    rust_toolchain = root / "rust-core/rust-toolchain.toml"
    cargo_lock = root / "rust-core/Cargo.lock"
    if not rust_toolchain.is_file():
        errors.append(f"Missing {rust_toolchain}")
    else:
        text = rust_toolchain.read_text(encoding="utf-8")
        if not re.search(r'channel\s*=\s*"\d+\.\d+\.\d+"', text):
            errors.append("rust-toolchain.toml must pin an exact semver channel")
    if not cargo_lock.is_file() or cargo_lock.stat().st_size == 0:
        errors.append(f"Missing or empty {cargo_lock}")

    workflow = root / ".github/workflows/android-suite.yml"
    if workflow.is_file():
        wf_text = workflow.read_text(encoding="utf-8")
        for match in ACTION_USES_RE.finditer(wf_text):
            action, ref = match.group(1), match.group(2)
            if not SHA40_RE.match(ref):
                errors.append(f"GitHub Action {action}@{ref} must be pinned to a 40-char commit SHA")

    return errors


def audit_gradle_and_dependencies(root: Path) -> list[str]:
    errors: list[str] = []
    photos_gradle = root / "android-suite/photos/build.gradle.kts"
    if not photos_gradle.is_file():
        return [f"Missing {photos_gradle}"]

    content = photos_gradle.read_text(encoding="utf-8")
    code_only = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", content, flags=re.S))
    lowered = code_only.lower()
    for token in FORBIDDEN_DEPENDENCY_TOKENS:
        if token in lowered:
            errors.append(f"Forbidden dependency/telemetry token '{token}' in {photos_gradle}")

    for required in (
        "minSdk = 29",
        '"arm64-v8a"',
        '"x86_64"',
        'create("offline")',
        'create("live")',
        "useLegacyPackaging = false",
        "FIRST_APK_READ_ONLY",
        "COLD_START_AUTO_RESTORE_ALLOWED",
        "SAF_EXPORT_ENABLED",
        'exclude(group = "androidx.profileinstaller", module = "profileinstaller")',
    ):
        if required not in content:
            errors.append(f"Missing required build config marker {required!r} in {photos_gradle}")

    return errors


def audit_sources_privacy_and_secrets(root: Path) -> list[str]:
    errors: list[str] = []
    photos_src = root / "android-suite/photos/src"
    if not photos_src.is_dir():
        return [f"Missing {photos_src}"]

    prod_dirs = [
        photos_src / "main/java",
        photos_src / "offlineRelease/java",
        photos_src / "live/java",
    ]
    for prod_dir in prod_dirs:
        if not prod_dir.is_dir():
            errors.append(f"Missing expected source dir {prod_dir}")
            continue
        for kt_file in sorted(prod_dir.rglob("*.kt")):
            text = kt_file.read_text(encoding="utf-8")
            for token in FORBIDDEN_FIRST_APK_TOKENS:
                if token in text:
                    errors.append(f"Forbidden first-APK/logging token {token!r} in {kt_file}")
            for pattern in SECRET_PATTERNS:
                if pattern.search(text):
                    errors.append(f"Potential secret/email pattern {pattern.pattern!r} in {kt_file}")

    account_screen = photos_src / "main/java/app/acloudroid/suite/photos/ui/AccountScreen.kt"
    if account_screen.is_file():
        acct_text = account_screen.read_text(encoding="utf-8")
        if "FLAG_SECURE" not in acct_text:
            errors.append("AccountScreen.kt must enforce FLAG_SECURE")
        if "rememberSaveable" in acct_text:
            errors.append("AccountScreen.kt must not use rememberSaveable for credentials/2FA")

    ports_file = photos_src / "main/java/app/acloudroid/suite/photos/data/PhotosIntegrationPorts.kt"
    if ports_file.is_file():
        ports_text = ports_file.read_text(encoding="utf-8")
        for forbidden_path_api in (
            "java.io.File",
            "java.nio.file.Path",
            "android.net.Uri",
            "targetPath",
            "outputPath",
            "stagedPath",
            "tempPath",
            "finalPath",
        ):
            if forbidden_path_api in ports_text:
                errors.append(
                    f"PhotosIntegrationPorts.kt must not accept UI-supplied filesystem paths ({forbidden_path_api})"
                )
        for required_policy in (
            "PhotosBridgeClientIdPolicy",
            "STATUS_READ_FAILED: Byte = 0x02",
            "PhotosMediaStagingLease",
            "publishStagedMediaWithPermit",
            "PhotosInitialPersistenceBinding",
        ):
            if required_policy not in ports_text:
                errors.append(f"PhotosIntegrationPorts.kt missing lead-decision contract {required_policy!r}")
        for forbidden_method in FORBIDDEN_CLOUD_MUTATION_METHODS:
            if forbidden_method in ports_text:
                errors.append(
                    f"PhotosIntegrationPorts.kt must not expose cloud mutation/restore/legacy-READY API ({forbidden_method})"
                )

    for no_fixture_dir in (photos_src / "offlineRelease/java", photos_src / "live/java"):
        if not no_fixture_dir.is_dir():
            continue
        for kt_file in sorted(no_fixture_dir.rglob("*.kt")):
            text = kt_file.read_text(encoding="utf-8")
            for forbidden in ("SyntheticDebugPhotosBackend", "syn-photo-", "123456"):
                if forbidden in text:
                    errors.append(f"Forbidden synthetic fixture token {forbidden!r} in {kt_file}")

    for orphan_release_test in ("testRelease", "testOfflineRelease", "testLiveRelease"):
        orphan_dir = photos_src / orphan_release_test
        if orphan_dir.exists():
            errors.append(
                f"Orphan test source set {orphan_dir} is not executed by AGP 9; place release contract tests in src/test"
            )

    pipeline_sh = root / "scripts/build_photos_pipeline.sh"
    if pipeline_sh.is_file():
        pipeline_text = pipeline_sh.read_text(encoding="utf-8")
        for nonexistent_task in ("testOfflineReleaseUnitTest", "testLiveReleaseUnitTest"):
            if nonexistent_task in pipeline_text:
                errors.append(
                    f"scripts/build_photos_pipeline.sh references nonexistent AGP 9 task {nonexistent_task}"
                )

    return errors


def audit_backup_and_extraction_rules(root: Path) -> list[str]:
    """Verifies full-backup and data-extraction XML rules exclude all domains and include nothing."""
    errors: list[str] = []
    backup_xml = root / "android-suite/photos/src/main/res/xml/photos_backup_rules.xml"
    extract_xml = root / "android-suite/photos/src/main/res/xml/photos_data_extraction_rules.xml"

    def _check_exclude_block(parent: ET.Element, label: str) -> None:
        excluded: set[str] = set()
        for child in parent:
            tag = child.tag.split("}")[-1]
            if tag == "include":
                errors.append(f"{label}: forbidden <include> element in backup/extraction rules")
            elif tag == "exclude":
                dom = child.attrib.get("domain", "")
                path = child.attrib.get("path", "")
                if path != ".":
                    errors.append(f"{label}: <exclude domain={dom!r}> must use path='.', got {path!r}")
                excluded.add(dom)
            else:
                errors.append(f"{label}: unexpected element <{tag}> in backup/extraction rules")
        missing = sorted(REQUIRED_BACKUP_EXCLUDED_DOMAINS - excluded)
        if missing:
            errors.append(f"{label}: missing excluded backup domains {missing}")

    if not backup_xml.is_file():
        errors.append(f"Missing {backup_xml}")
    else:
        try:
            b_root = ET.fromstring(backup_xml.read_bytes())
            if b_root.tag.split("}")[-1] != "full-backup-content":
                errors.append(f"{backup_xml}: expected <full-backup-content> root")
            else:
                _check_exclude_block(b_root, str(backup_xml))
        except ET.ParseError as exc:
            errors.append(f"{backup_xml}: XML parse error: {exc}")

    if not extract_xml.is_file():
        errors.append(f"Missing {extract_xml}")
    else:
        try:
            e_root = ET.fromstring(extract_xml.read_bytes())
            if e_root.tag.split("}")[-1] != "data-extraction-rules":
                errors.append(f"{extract_xml}: expected <data-extraction-rules> root")
            else:
                sections = {child.tag.split("}")[-1]: child for child in e_root}
                for req_sec in ("cloud-backup", "device-transfer"):
                    if req_sec not in sections:
                        errors.append(f"{extract_xml}: missing <{req_sec}> section")
                    else:
                        _check_exclude_block(sections[req_sec], f"{extract_xml}#{req_sec}")
                extra_secs = sorted(set(sections.keys()) - {"cloud-backup", "device-transfer"})
                if extra_secs:
                    errors.append(f"{extract_xml}: unexpected sections {extra_secs}")
        except ET.ParseError as exc:
            errors.append(f"{extract_xml}: XML parse error: {exc}")

    return errors


def parse_gradle_resolved_dependencies(
    report_text: str,
) -> tuple[dict[tuple[str, str], set[str]], dict[tuple[str, str], set[tuple[str, str]]]]:
    """Parses actual selected (resolved) coordinates and observed `(requested, selected)` redirects
    from a Gradle `dependencies` tree report.

    - Ignores prose/non-tree lines, constraint-only `(c)` lines, and unresolved `(n)` lines.
    - For version redirects (`group:art:req -> selected` or `group:art -> selected`), records ONLY
      the `selected` version in `resolved`, never the overridden `req` version.
    """
    resolved: dict[tuple[str, str], set[str]] = {}
    redirects: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for line in report_text.splitlines():
        m = GRADLE_DEP_LINE_RE.match(line)
        if not m:
            continue
        group, artifact, requested_ver, redirected_ver, trailing = m.groups()
        trailing = (trailing or "").strip()
        # Skip constraint-only `(c)` or not-resolved `(n)` markers.
        if "(c)" in trailing or "(n)" in trailing:
            continue
        selected = redirected_ver if redirected_ver else requested_ver
        if not selected:
            continue
        resolved.setdefault((group, artifact), set()).add(selected)
        if requested_ver and redirected_ver:
            redirects.setdefault((group, artifact), set()).add((requested_ver, redirected_ver))
    return resolved, redirects


def audit_resolved_dependency_report(report_path: Path) -> list[str]:
    """Strictly audits resolved Gradle dependency coordinates, declared->resolved redirects, and forbidden deps."""
    errors: list[str] = []
    if not report_path.is_file():
        return [f"Dependency report not found: {report_path}"]
    text = report_path.read_text(encoding="utf-8")
    resolved, redirects = parse_gradle_resolved_dependencies(text)
    if not resolved:
        return [f"{report_path}: no resolved Gradle dependency tree entries found"]

    for (group, artifact), expected_ver in EXPECTED_RESOLVED_PROVENANCE.items():
        actual_vers = resolved.get((group, artifact), set())
        if actual_vers != {expected_ver}:
            errors.append(
                f"{report_path}: provenance mismatch for {group}:{artifact}: "
                f"resolved={sorted(actual_vers)}, expected=[{expected_ver!r}]"
            )

    for (group, artifact), expected_edge in EXPECTED_DECLARED_REDIRECTS.items():
        observed_edges = redirects.get((group, artifact), set())
        if expected_edge not in observed_edges:
            errors.append(
                f"{report_path}: missing expected catalog->resolved redirect for {group}:{artifact}: "
                f"expected {expected_edge[0]} -> {expected_edge[1]}, observed={sorted(observed_edges)}"
            )

    forbidden_coords = {
        ("androidx.profileinstaller", "profileinstaller"),
        ("androidx.compose.ui", "ui-tooling"),
        ("androidx.compose.ui", "ui-test-manifest"),
    }
    for (group, artifact), versions in sorted(resolved.items()):
        if (group, artifact) in forbidden_coords:
            errors.append(f"{report_path}: forbidden resolved dependency {group}:{artifact}:{sorted(versions)}")
        coord_lower = f"{group}:{artifact}".lower()
        for token in FORBIDDEN_DEPENDENCY_TOKENS:
            if token in coord_lower:
                errors.append(
                    f"{report_path}: forbidden resolved dependency token {token!r} in {group}:{artifact}:{sorted(versions)}"
                )

    return errors


# ---------------------------------------------------------------------------
# Strict manifest audit: source vs merged-release vs merged-debug (XML & AXML)
# ---------------------------------------------------------------------------
def _audit_initialization_provider(
    provider: ET.Element,
    expected_package: str,
    label: str,
) -> list[str]:
    errors: list[str] = []
    allowed_attrs = {
        f"{ANDROID_NS}name",
        f"{ANDROID_NS}authorities",
        f"{ANDROID_NS}exported",
    }
    extra_attrs = sorted(set(provider.attrib.keys()) - allowed_attrs)
    if extra_attrs:
        errors.append(
            f"{label}: InitializationProvider has forbidden/unreviewed attributes {extra_attrs}"
        )

    pname = provider.attrib.get(f"{ANDROID_NS}name", "")
    pauth = provider.attrib.get(f"{ANDROID_NS}authorities", "")
    pexported = provider.attrib.get(f"{ANDROID_NS}exported", "")
    expected_auth = f"{expected_package}.androidx-startup"

    if pname != ALLOWLISTED_STARTUP_PROVIDER:
        errors.append(f"{label}: unexpected provider name {pname!r}")
    if pauth != expected_auth:
        errors.append(
            f"{label}: InitializationProvider authorities={pauth!r}, expected {expected_auth!r}"
        )
    if pexported != "false":
        errors.append(
            f"{label}: InitializationProvider must have android:exported='false', got {pexported!r}"
        )

    seen_meta: set[tuple[str, str]] = set()
    allowed_meta_attrs = {f"{ANDROID_NS}name", f"{ANDROID_NS}value"}
    for child in provider:
        ctag = child.tag.split("}")[-1]
        if ctag != "meta-data":
            errors.append(f"{label}: forbidden child <{ctag}> inside InitializationProvider")
            continue
        extra_meta_attrs = sorted(set(child.attrib.keys()) - allowed_meta_attrs)
        if extra_meta_attrs:
            errors.append(
                f"{label}: InitializationProvider <meta-data> has unexpected attributes {extra_meta_attrs}"
            )
        mname = child.attrib.get(f"{ANDROID_NS}name", "")
        mval = child.attrib.get(f"{ANDROID_NS}value", "")
        pair = (mname, mval)
        if pair not in ALLOWLISTED_STARTUP_METADATA:
            errors.append(
                f"{label}: unapproved InitializationProvider <meta-data name={mname!r} value={mval!r}>"
            )
        if pair in seen_meta:
            errors.append(f"{label}: duplicate InitializationProvider <meta-data name={mname!r}>")
        seen_meta.add(pair)

    return errors


def _audit_launcher_activity(
    activity: ET.Element,
    expected_name: str,
    label: str,
) -> list[str]:
    errors: list[str] = []
    extra_attrs = sorted(set(activity.attrib.keys()) - ALLOWLISTED_LAUNCHER_ACTIVITY_ATTRS)
    if extra_attrs:
        errors.append(f"{label}: launcher <activity> has forbidden/unreviewed attributes {extra_attrs}")

    aname = activity.attrib.get(f"{ANDROID_NS}name", "")
    aexported = activity.attrib.get(f"{ANDROID_NS}exported", "")
    if aname != expected_name:
        errors.append(f"{label}: unexpected <activity name={aname!r}> (expected {expected_name!r})")
    if aexported != "true":
        errors.append(f"{label}: launcher <activity name={aname!r}> must have android:exported='true'")

    intent_filters: list[ET.Element] = []
    for child in activity:
        ctag = child.tag.split("}")[-1]
        if ctag == "intent-filter":
            intent_filters.append(child)
        else:
            errors.append(f"{label}: unexpected child <{ctag}> inside launcher <activity>")

    if len(intent_filters) != 1:
        errors.append(f"{label}: launcher <activity> must have exactly 1 <intent-filter>, found {len(intent_filters)}")
    else:
        actions: set[str] = set()
        categories: set[str] = set()
        for fchild in intent_filters[0]:
            ftag = fchild.tag.split("}")[-1]
            if ftag == "action":
                actions.add(fchild.attrib.get(f"{ANDROID_NS}name", ""))
            elif ftag == "category":
                categories.add(fchild.attrib.get(f"{ANDROID_NS}name", ""))
            else:
                errors.append(f"{label}: unexpected child <{ftag}> inside launcher <intent-filter>")
        if actions != {"android.intent.action.MAIN"} or categories != {"android.intent.category.LAUNCHER"}:
            errors.append(
                f"{label}: launcher <intent-filter> must contain strictly MAIN+LAUNCHER, "
                f"found actions={sorted(actions)}, categories={sorted(categories)}"
            )

    return errors


def audit_manifest_xml(
    xml_bytes: bytes,
    label: str,
    flavor: str,
    mode: str = "source",
) -> list[str]:
    """Strict default-deny audit for source, merged-release, or merged-debug manifests (XML or AXML)."""
    errors: list[str] = []
    if flavor not in EXPECTED_PACKAGE_BY_FLAVOR:
        return [f"{label}: unsupported flavor {flavor!r}"]
    if mode not in ("source", "merged-release", "merged-debug"):
        return [f"{label}: unsupported audit mode {mode!r}"]

    root = parse_manifest_bytes(xml_bytes)
    if root.tag.split("}")[-1] != "manifest":
        return [f"{label}: expected root <manifest>, got <{root.tag}>"]

    expected_package = EXPECTED_PACKAGE_BY_FLAVOR[flavor]
    is_merged = mode in ("merged-release", "merged-debug")

    # Strict default-deny on <manifest> attributes (catches sharedUserId, installLocation, etc.).
    extra_manifest_attrs = sorted(set(root.attrib.keys()) - ALLOWLISTED_MANIFEST_ATTRS)
    if extra_manifest_attrs:
        errors.append(f"{label}: <manifest> has forbidden/unreviewed attributes {extra_manifest_attrs}")

    if is_merged:
        actual_pkg = root.attrib.get("package", "")
        if actual_pkg != expected_package:
            errors.append(f"{label}: package={actual_pkg!r}, expected {expected_package!r}")

    # Strict default-deny on top-level <manifest> child elements.
    if not is_merged and flavor == "live":
        allowed_top_tags = {"uses-permission"}
    elif not is_merged:
        allowed_top_tags = {"application"}
    else:
        allowed_top_tags = {"uses-sdk", "permission", "uses-permission", "application"}

    uses_sdk_elems: list[ET.Element] = []
    declared_perms: list[ET.Element] = []
    uses_perm_elems: list[ET.Element] = []
    app_elems: list[ET.Element] = []

    for child in root:
        tag = child.tag.split("}")[-1]
        if tag not in allowed_top_tags:
            errors.append(f"{label}: forbidden top-level manifest element <{tag}> for flavor={flavor} mode={mode}")
            continue
        if tag == "uses-sdk":
            uses_sdk_elems.append(child)
        elif tag == "permission":
            declared_perms.append(child)
        elif tag == "uses-permission":
            uses_perm_elems.append(child)
        elif tag == "application":
            app_elems.append(child)

    if is_merged:
        if len(uses_sdk_elems) != 1:
            errors.append(f"{label}: expected exactly one <uses-sdk>, found {len(uses_sdk_elems)}")
        else:
            sdk_elem = uses_sdk_elems[0]
            allowed_sdk_attrs = {f"{ANDROID_NS}minSdkVersion", f"{ANDROID_NS}targetSdkVersion"}
            extra_sdk_attrs = sorted(set(sdk_elem.attrib.keys()) - allowed_sdk_attrs)
            if extra_sdk_attrs:
                errors.append(f"{label}: <uses-sdk> has forbidden/unreviewed attributes {extra_sdk_attrs}")
            if list(sdk_elem):
                errors.append(f"{label}: <uses-sdk> must not have child elements")
            min_sdk = sdk_elem.attrib.get(f"{ANDROID_NS}minSdkVersion", "")
            target_sdk = sdk_elem.attrib.get(f"{ANDROID_NS}targetSdkVersion", "")
            if min_sdk != EXPECTED_MIN_SDK:
                errors.append(
                    f"{label}: minSdkVersion={min_sdk!r}, expected pinned {EXPECTED_MIN_SDK!r}"
                )
            if target_sdk != EXPECTED_TARGET_SDK:
                errors.append(
                    f"{label}: targetSdkVersion={target_sdk!r}, expected pinned {EXPECTED_TARGET_SDK!r}"
                )

    dynamic_perm_name = f"{expected_package}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
    allowed_uses_perms = {"android.permission.INTERNET"} if flavor == "live" else set()
    if is_merged:
        allowed_uses_perms = allowed_uses_perms | {dynamic_perm_name}

    seen_uses_perms: set[str] = set()
    for elem in uses_perm_elems:
        if list(elem):
            errors.append(f"{label}: <uses-permission> must not have child elements")
        perm_name = elem.attrib.get(f"{ANDROID_NS}name", "")
        extra_perm_attrs = sorted(set(elem.attrib.keys()) - {f"{ANDROID_NS}name"})
        if extra_perm_attrs:
            errors.append(
                f"{label}: <uses-permission name={perm_name!r}> has unexpected attributes {extra_perm_attrs}"
            )
        if perm_name in seen_uses_perms:
            errors.append(f"{label}: duplicate <uses-permission name={perm_name!r}>")
        seen_uses_perms.add(perm_name)
        if perm_name not in allowed_uses_perms:
            errors.append(
                f"{label}: forbidden permission <uses-permission name={perm_name!r}> "
                f"for flavor={flavor} mode={mode}"
            )

    if not is_merged:
        if declared_perms:
            errors.append(f"{label}: source manifest must declare 0 <permission> elements")
    else:
        if len(declared_perms) > 1:
            errors.append(f"{label}: expected at most 1 <permission>, found {len(declared_perms)}")
        for perm_elem in declared_perms:
            if list(perm_elem):
                errors.append(f"{label}: <permission> must not have child elements")
            allowed_p_attrs = {f"{ANDROID_NS}name", f"{ANDROID_NS}protectionLevel"}
            extra_p_attrs = sorted(set(perm_elem.attrib.keys()) - allowed_p_attrs)
            if extra_p_attrs:
                errors.append(
                    f"{label}: <permission> has forbidden/expanded attributes {extra_p_attrs}"
                )
            pname = perm_elem.attrib.get(f"{ANDROID_NS}name", "")
            plevel = perm_elem.attrib.get(f"{ANDROID_NS}protectionLevel", "")
            if pname != dynamic_perm_name:
                errors.append(
                    f"{label}: forbidden <permission name={pname!r}> (only {dynamic_perm_name!r} allowed)"
                )
            if plevel != "signature":
                errors.append(
                    f"{label}: <permission name={pname!r}> must have protectionLevel='signature', got {plevel!r}"
                )

    if flavor == "live" and "android.permission.INTERNET" not in seen_uses_perms:
        errors.append(f"{label}: live flavor manifest must declare android.permission.INTERNET")

    # Enforce paired declaration <-> self-use for DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION.
    if is_merged:
        has_dyn_decl = any(
            p.attrib.get(f"{ANDROID_NS}name", "") == dynamic_perm_name for p in declared_perms
        )
        has_dyn_use = dynamic_perm_name in seen_uses_perms
        if has_dyn_decl != has_dyn_use:
            errors.append(
                f"{label}: unpaired DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION "
                f"(declared={has_dyn_decl}, self-use={has_dyn_use})"
            )

    # Enforce <application> presence/absence strictly.
    if not is_merged and flavor == "live":
        if app_elems:
            errors.append(f"{label}: live flavor source overlay must not declare <application>")
        return errors

    if len(app_elems) != 1:
        errors.append(f"{label}: expected exactly 1 <application> element, found {len(app_elems)}")
        return errors

    app = app_elems[0]
    allowed_app_attrs = set(ALLOWLISTED_APP_ATTRS_MERGED if is_merged else ALLOWLISTED_APP_ATTRS_SOURCE)
    if mode == "merged-debug":
        allowed_app_attrs.add(f"{ANDROID_NS}debuggable")
    extra_app_attrs = sorted(set(app.attrib.keys()) - allowed_app_attrs)
    if extra_app_attrs:
        errors.append(f"{label}: <application> has forbidden/unreviewed attributes {extra_app_attrs}")

    if app.attrib.get(f"{ANDROID_NS}allowBackup") != "false":
        errors.append(f"{label}: android:allowBackup must be false")
    if app.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") != "false":
        errors.append(f"{label}: android:usesCleartextTraffic must be false")
    if is_merged:
        acf = app.attrib.get(f"{ANDROID_NS}appComponentFactory")
        if acf is not None and acf != ALLOWLISTED_APP_COMPONENT_FACTORY:
            errors.append(
                f"{label}: unapproved android:appComponentFactory={acf!r} "
                f"(only {ALLOWLISTED_APP_COMPONENT_FACTORY!r} allowed)"
            )
    if mode == "merged-release":
        if app.attrib.get(f"{ANDROID_NS}debuggable") == "true":
            errors.append(f"{label}: release manifest must not set android:debuggable='true'")
        if app.attrib.get(f"{ANDROID_NS}extractNativeLibs") != "false":
            errors.append(f"{label}: release manifest must set android:extractNativeLibs='false'")

    # Strict default-deny on ALL <application> child components (including non-exported!).
    allowed_app_child_tags = {"activity"} if not is_merged else {"activity", "provider", "uses-library"}
    activities: list[ET.Element] = []
    providers: list[ET.Element] = []
    seen_uses_libs: set[tuple[str, str]] = set()

    for child in app:
        ctag = child.tag.split("}")[-1]
        cname = child.attrib.get(f"{ANDROID_NS}name", "")
        if "profileinstaller" in cname.lower():
            errors.append(f"{label}: forbidden profileinstaller component <{ctag} name={cname!r}>")
        if ctag not in allowed_app_child_tags:
            errors.append(f"{label}: forbidden/unreviewed component <{ctag} name={cname!r}>")
            continue

        if ctag == "activity":
            activities.append(child)
        elif ctag == "provider":
            providers.append(child)
        elif ctag == "uses-library":
            allowed_ul_attrs = {f"{ANDROID_NS}name", f"{ANDROID_NS}required"}
            extra_ul_attrs = sorted(set(child.attrib.keys()) - allowed_ul_attrs)
            if extra_ul_attrs:
                errors.append(
                    f"{label}: <uses-library name={cname!r}> has forbidden/unreviewed attributes {extra_ul_attrs}"
                )
            if list(child):
                errors.append(f"{label}: <uses-library name={cname!r}> must not have child elements")
            req = child.attrib.get(f"{ANDROID_NS}required", "")
            pair = (cname, req)
            if pair not in ALLOWLISTED_USES_LIBRARIES:
                errors.append(
                    f"{label}: unapproved <uses-library name={cname!r} required={req!r}>"
                )
            if pair in seen_uses_libs:
                errors.append(f"{label}: duplicate <uses-library name={cname!r}>")
            seen_uses_libs.add(pair)

    expected_main = ".MainActivity" if not is_merged else LAUNCHER_ACTIVITY_FQCN
    if len(activities) != 1:
        names = [a.attrib.get(f"{ANDROID_NS}name", "") for a in activities]
        errors.append(
            f"{label}: expected strictly single <activity> ({expected_main!r}), found {names}"
        )
    else:
        errors.extend(_audit_launcher_activity(activities[0], expected_main, label))

    if not is_merged:
        if providers:
            errors.append(f"{label}: source manifest must declare 0 <provider> components")
    else:
        if len(providers) > 1:
            errors.append(f"{label}: expected at most 1 <provider>, found {len(providers)}")
        for provider in providers:
            errors.extend(_audit_initialization_provider(provider, expected_package, label))

    return errors


# ---------------------------------------------------------------------------
# ABI packaging, ELF64 header/16KB alignment, dynamic JNI symbols, & APK audit
# ---------------------------------------------------------------------------
def parse_elf64_exported_symbols(elf_bytes: bytes) -> set[str]:
    """Extracts defined global/weak exported symbol names from ELF64 .dynsym/.dynstr."""
    if len(elf_bytes) < 64:
        return set()
    e_shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", elf_bytes, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        return set()

    sections: list[tuple[int, int, int, int, int]] = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        if off + 64 > len(elf_bytes):
            return set()
        sh_type = struct.unpack_from("<I", elf_bytes, off + 4)[0]
        sh_offset, sh_size = struct.unpack_from("<QQ", elf_bytes, off + 24)
        sh_link = struct.unpack_from("<I", elf_bytes, off + 40)[0]
        sh_entsize = struct.unpack_from("<Q", elf_bytes, off + 56)[0]
        sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    exported: set[str] = set()
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type != SHT_DYNSYM or sh_entsize < 24 or sh_link >= len(sections):
            continue
        _, str_off, str_size, _, _ = sections[sh_link]
        if str_off + str_size > len(elf_bytes) or sh_offset + sh_size > len(elf_bytes):
            continue
        strtab = elf_bytes[str_off : str_off + str_size]
        count = sh_size // sh_entsize
        for i in range(count):
            sym_pos = sh_offset + i * sh_entsize
            st_name, st_info, _st_other, st_shndx = struct.unpack_from("<IBBH", elf_bytes, sym_pos)
            st_bind = st_info >> 4
            if st_shndx == 0 or st_bind not in (1, 2):  # STB_GLOBAL=1, STB_WEAK=2
                continue
            if st_name < len(strtab):
                end = strtab.find(b"\x00", st_name)
                if end > st_name:
                    exported.add(strtab[st_name:end].decode("utf-8", errors="replace"))
    return exported


def verify_elf64_bytes(
    elf_bytes: bytes,
    expected_abi: str,
    label: str,
    require_jni_symbols: bool = False,
) -> list[str]:
    errors: list[str] = []
    if len(elf_bytes) < 64:
        return [f"{label}: ELF file too small ({len(elf_bytes)} bytes)"]
    if elf_bytes[:4] != ELF_MAGIC:
        return [f"{label}: invalid ELF magic"]

    ei_class = elf_bytes[4]
    ei_data = elf_bytes[5]
    if ei_class != ELFCLASS64:
        errors.append(f"{label}: expected ELFCLASS64 (2), got {ei_class}")
    if ei_data != ELFDATA2LSB:
        errors.append(f"{label}: expected little-endian ELFDATA2LSB (1), got {ei_data}")

    e_type, e_machine = struct.unpack_from("<HH", elf_bytes, 16)
    expected_machine = EXPECTED_MACHINE_BY_ABI[expected_abi]
    if e_type != ET_DYN:
        errors.append(f"{label}: expected ET_DYN (3), got {e_type}")
    if e_machine != expected_machine:
        errors.append(
            f"{label}: ABI {expected_abi} expects e_machine={expected_machine}, got {e_machine}"
        )

    e_phoff = struct.unpack_from("<Q", elf_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf_bytes, 54)
    if e_phnum == 0 or e_phentsize < 56:
        errors.append(f"{label}: invalid program header table (phnum={e_phnum}, phentsize={e_phentsize})")
        return errors

    pt_load_count = 0
    for idx in range(e_phnum):
        offset = e_phoff + idx * e_phentsize
        if offset + 56 > len(elf_bytes):
            errors.append(f"{label}: truncated program header {idx}")
            break
        p_type = struct.unpack_from("<I", elf_bytes, offset)[0]
        p_align = struct.unpack_from("<Q", elf_bytes, offset + 48)[0]
        if p_type == PT_LOAD:
            pt_load_count += 1
            if p_align < MIN_PAGE_ALIGNMENT:
                errors.append(
                    f"{label}: PT_LOAD[{idx}] p_align={p_align} < {MIN_PAGE_ALIGNMENT} (16 KB page alignment required)"
                )

    if pt_load_count == 0:
        errors.append(f"{label}: no PT_LOAD segments found")

    if require_jni_symbols:
        symbols = parse_elf64_exported_symbols(elf_bytes)
        has_jni_entry = "JNI_OnLoad" in symbols or any(
            sym.startswith("Java_app_acloudroid_suite_photos_") for sym in symbols
        )
        if not has_jni_entry:
            errors.append(
                f"{label}: missing required JNI entrypoint export (JNI_OnLoad or Java_app_acloudroid_suite_photos_*)"
            )

    return errors


def infer_apk_flavor_and_mode(apk_path: Path) -> tuple[str, str]:
    name = apk_path.name.lower()
    flavor = "live" if "live" in name else "offline"
    mode = "merged-debug" if "debug" in name else "merged-release"
    return flavor, mode


def _zip_entry_data_offset(apk_file_obj, info: zipfile.ZipInfo) -> int | None:
    """Computes the exact byte offset of a ZIP entry's payload from its Local File Header."""
    apk_file_obj.seek(info.header_offset)
    lfh = apk_file_obj.read(30)
    if len(lfh) < 30 or lfh[:4] != b"PK\x03\x04":
        return None
    fname_len, extra_len = struct.unpack_from("<HH", lfh, 26)
    return info.header_offset + 30 + fname_len + extra_len


def audit_apk_abi_and_elf(
    apk_path: Path,
    require_native_libs: bool = False,
    require_jni_symbols: bool = False,
    audit_packaged_manifest: bool = True,
    flavor_override: str | None = None,
    mode_override: str | None = None,
) -> list[str]:
    errors: list[str] = []
    if not apk_path.is_file():
        return [f"APK not found: {apk_path}"]

    libs_by_abi: dict[str, set[str]] = {}
    try:
        zf_ctx = zipfile.ZipFile(apk_path, "r")
    except (zipfile.BadZipFile, OSError, struct.error, ValueError) as exc:
        return [f"{apk_path.name}: malformed or unreadable APK ZIP: {exc}"]

    with zf_ctx as zf, apk_path.open("rb") as raw_apk:
        all_infos = zf.infolist()
        if audit_packaged_manifest:
            manifest_entries = [i for i in all_infos if i.filename == "AndroidManifest.xml"]
            if len(manifest_entries) != 1:
                errors.append(
                    f"{apk_path.name}: expected exactly 1 AndroidManifest.xml in APK ZIP, "
                    f"found {len(manifest_entries)}"
                )
            else:
                inferred_flavor, inferred_mode = infer_apk_flavor_and_mode(apk_path)
                flavor = flavor_override or inferred_flavor
                mode = mode_override or inferred_mode
                try:
                    errors.extend(
                        audit_manifest_xml(
                            zf.read(manifest_entries[0]),
                            f"{apk_path.name}!AndroidManifest.xml",
                            flavor=flavor,
                            mode=mode,
                        )
                    )
                except Exception as exc:
                    errors.append(
                        f"{apk_path.name}!AndroidManifest.xml: failed to parse packaged AXML: {exc}"
                    )

        for info in all_infos:
            if not info.filename.startswith("lib/"):
                continue
            parts = info.filename.split("/")
            if len(parts) != 3 or not parts[2].endswith(".so"):
                errors.append(f"{apk_path.name}: unexpected entry under lib/: {info.filename}")
                continue
            abi, lib_name = parts[1], parts[2]
            if abi not in ALLOWED_ABIS:
                errors.append(
                    f"{apk_path.name}: forbidden ABI {abi!r} in {info.filename} (allowed: {sorted(ALLOWED_ABIS)})"
                )
                continue
            libs_by_abi.setdefault(abi, set()).add(lib_name)

            if info.compress_type != zipfile.ZIP_STORED:
                errors.append(
                    f"{apk_path.name}: {info.filename} must be stored uncompressed (ZIP_STORED) for 16 KB alignment"
                )
            else:
                data_offset = _zip_entry_data_offset(raw_apk, info)
                if data_offset is None:
                    errors.append(f"{apk_path.name}: {info.filename} has invalid ZIP Local File Header")
                elif data_offset % MIN_PAGE_ALIGNMENT != 0:
                    errors.append(
                        f"{apk_path.name}: {info.filename} ZIP data offset {data_offset} is not "
                        f"{MIN_PAGE_ALIGNMENT}-byte (16 KB) page-aligned"
                    )
            try:
                elf_bytes = zf.read(info)
            except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
                errors.append(f"{apk_path.name}!{info.filename}: corrupt ZIP entry: {exc}")
                continue
            errors.extend(
                verify_elf64_bytes(
                    elf_bytes,
                    abi,
                    f"{apk_path.name}!{info.filename}",
                    require_jni_symbols=require_jni_symbols,
                )
            )

    if require_native_libs:
        for abi in sorted(ALLOWED_ABIS):
            if not libs_by_abi.get(abi):
                errors.append(f"{apk_path.name}: missing required native libraries for ABI {abi}")
        if len(libs_by_abi) == len(ALLOWED_ABIS):
            arm_libs = libs_by_abi.get("arm64-v8a", set())
            x86_libs = libs_by_abi.get("x86_64", set())
            if arm_libs != x86_libs:
                errors.append(
                    f"{apk_path.name}: ABI native library mismatch arm64-v8a={sorted(arm_libs)} vs x86_64={sorted(x86_libs)}"
                )

    return errors


def find_apksigner() -> str | None:
    on_path = shutil.which("apksigner")
    if on_path:
        return on_path
    sdk_root = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not sdk_root:
        return None
    build_tools = Path(sdk_root) / "build-tools"
    if not build_tools.is_dir():
        return None
    for version_dir in sorted(build_tools.iterdir(), reverse=True):
        candidate = version_dir / "apksigner"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def verify_apk_signature(apk_path: Path) -> list[str]:
    apksigner = find_apksigner()
    if not apksigner:
        return [f"{apk_path.name}: apksigner not found on PATH or ANDROID_HOME/build-tools"]
    proc = subprocess.run(
        [apksigner, "verify", "--verbose", "--print-certs", str(apk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return [f"{apk_path.name}: apksigner verify failed (rc={proc.returncode}): {detail}"]
    return []


def run_full_audit(args: argparse.Namespace) -> list[str]:
    root = Path(args.repo_root).resolve()
    errors: list[str] = []

    errors.extend(audit_toolchains_and_lockfiles(root))
    errors.extend(audit_gradle_and_dependencies(root))
    errors.extend(audit_sources_privacy_and_secrets(root))
    errors.extend(audit_backup_and_extraction_rules(root))
    if args.dependency_report:
        errors.extend(audit_resolved_dependency_report(Path(args.dependency_report)))

    main_manifest = root / "android-suite/photos/src/main/AndroidManifest.xml"
    if main_manifest.is_file():
        errors.extend(audit_manifest_xml(main_manifest.read_bytes(), str(main_manifest), "offline", "source"))
    else:
        errors.append(f"Missing {main_manifest}")

    live_manifest = root / "android-suite/photos/src/live/AndroidManifest.xml"
    if live_manifest.is_file():
        errors.extend(audit_manifest_xml(live_manifest.read_bytes(), str(live_manifest), "live", "source"))
    else:
        errors.append(f"Missing {live_manifest}")

    if args.offline_manifest:
        p = Path(args.offline_manifest)
        errors.extend(audit_manifest_xml(p.read_bytes(), str(p), "offline", "merged-release"))
    if args.live_manifest:
        p = Path(args.live_manifest)
        errors.extend(audit_manifest_xml(p.read_bytes(), str(p), "live", "merged-release"))
    if args.offline_debug_manifest:
        p = Path(args.offline_debug_manifest)
        errors.extend(audit_manifest_xml(p.read_bytes(), str(p), "offline", "merged-debug"))
    if args.live_debug_manifest:
        p = Path(args.live_debug_manifest)
        errors.extend(audit_manifest_xml(p.read_bytes(), str(p), "live", "merged-debug"))

    for apk in args.apk or []:
        apk_path = Path(apk)
        errors.extend(
            audit_apk_abi_and_elf(
                apk_path,
                require_native_libs=args.require_native_libs,
                require_jni_symbols=args.require_jni_symbols,
                audit_packaged_manifest=True,
            )
        )
        if args.verify_signature:
            errors.extend(verify_apk_signature(apk_path))

    return errors


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="AClouDroid :photos release & packaging audit")
    parser.add_argument("--repo-root", default=".", help="Path to repository root")
    parser.add_argument("--offline-manifest", help="Path to merged offlineRelease AndroidManifest.xml")
    parser.add_argument("--live-manifest", help="Path to merged liveRelease AndroidManifest.xml")
    parser.add_argument("--offline-debug-manifest", help="Path to merged offlineDebug AndroidManifest.xml")
    parser.add_argument("--live-debug-manifest", help="Path to merged liveDebug AndroidManifest.xml")
    parser.add_argument("--dependency-report", help="Path to resolved Gradle dependency report or lockfile")
    parser.add_argument("--apk", action="append", help="Path to built APK to inspect (repeatable)")
    parser.add_argument(
        "--require-native-libs",
        action="store_true",
        help="Require arm64-v8a and x86_64 native .so libraries to be present in every audited APK",
    )
    parser.add_argument(
        "--require-jni-symbols",
        action="store_true",
        help="Require exported JNI_OnLoad or Java_app_acloudroid_suite_photos_* symbols in ELF64 .so",
    )
    parser.add_argument(
        "--verify-signature",
        action="store_true",
        help="Run apksigner verify on every audited APK",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    errors = run_full_audit(args)
    if errors:
        print("Photos release audit FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(
        "Photos release audit PASSED "
        "(toolchains, dependencies, privacy, secrets, source/merged/APK manifests, ABI/ELF)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
