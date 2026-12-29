#!/usr/bin/env python3
"""Strict merged & packaged APK manifest audit for AClouDroid Drive (Stage 2 D2).

Verifies all four variants (`offlineDebug`, `offlineRelease`, `liveDebug`, `liveRelease`)
against the Stage 2 §5.4 least-privilege allowlist:
- Exact package ID, minSdk=29, targetSdk=37, no sharedUserId.
- Only the approved AndroidX self-signature DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION
  (declared + used together, or neither). INTERNET is required only in live variants; no storage/sensor permissions.
- allowBackup=false, usesCleartextTraffic=false, supportsRtl=true, debuggable strictly
  false/absent in release variants.
- Exactly one Activity (`app.acloudroid.suite.drive.MainActivity`), exported=true, with
  MAIN + LAUNCHER. Zero PreviewActivity, ComponentActivity, or other activities.
- Zero services, zero receivers (no ProfileInstallReceiver).
- At most one provider (`androidx.startup.InitializationProvider`, exported=false,
  exact authority `<pkg>.androidx-startup`), with metadata strictly limited to
  EmojiCompatInitializer and ProcessLifecycleInitializer (no ProfileInstallerInitializer).
- Optional uses-library limited to `androidx.window.extensions` and `androidx.window.sidecar`.
- Packaged APK must be a valid ZIP with exactly one `AndroidManifest.xml` (valid AXML header)
  and matching parsed `aapt2 dump xmltree` components and permissions.
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
AXML_MAGIC = 0x00080003

ALLOWED_STARTUP_INITIALIZERS = frozenset({
    "androidx.emoji2.text.EmojiCompatInitializer",
    "androidx.lifecycle.ProcessLifecycleInitializer",
})

ALLOWED_OPTIONAL_LIBRARIES = frozenset({
    "androidx.window.extensions",
    "androidx.window.sidecar",
})

ALLOWED_APP_COMPONENT_FACTORIES = frozenset({
    "",
    "androidx.core.app.CoreComponentFactory",
})

MAIN_ACTIVITY = "app.acloudroid.suite.drive.MainActivity"
STARTUP_PROVIDER = "androidx.startup.InitializationProvider"


@dataclass(frozen=True)
class VariantSpec:
    name: str
    flavor: str
    build_type: str
    package_id: str
    is_release: bool
    merged_manifest_rel: str
    apk_rel: str


VARIANT_SPECS = (
    VariantSpec(
        name="offlineDebug",
        flavor="offline",
        build_type="debug",
        package_id="app.acloudroid.suite.drive",
        is_release=False,
        merged_manifest_rel="build/intermediates/merged_manifests/offlineDebug/processOfflineDebugManifest/AndroidManifest.xml",
        apk_rel="build/outputs/apk/offline/debug/drive-offline-debug.apk",
    ),
    VariantSpec(
        name="offlineRelease",
        flavor="offline",
        build_type="release",
        package_id="app.acloudroid.suite.drive",
        is_release=True,
        merged_manifest_rel="build/intermediates/merged_manifests/offlineRelease/processOfflineReleaseManifest/AndroidManifest.xml",
        apk_rel="build/outputs/apk/offline/release/drive-offline-release-unsigned.apk",
    ),
    VariantSpec(
        name="liveDebug",
        flavor="live",
        build_type="debug",
        package_id="app.acloudroid.suite.drive.live",
        is_release=False,
        merged_manifest_rel="build/intermediates/merged_manifests/liveDebug/processLiveDebugManifest/AndroidManifest.xml",
        apk_rel="build/outputs/apk/live/debug/drive-live-debug.apk",
    ),
    VariantSpec(
        name="liveRelease",
        flavor="live",
        build_type="release",
        package_id="app.acloudroid.suite.drive.live",
        is_release=True,
        merged_manifest_rel="build/intermediates/merged_manifests/liveRelease/processLiveReleaseManifest/AndroidManifest.xml",
        apk_rel="build/outputs/apk/live/release/drive-live-release-unsigned.apk",
    ),
)


class AuditError(AssertionError):
    """Raised when a manifest or packaged APK violates the strict allowlist."""


def _attr(elem: ET.Element, name: str, default: str = "") -> str:
    return elem.attrib.get(f"{ANDROID_NS}{name}", default)


def audit_merged_manifest_xml(xml_text: str, spec: VariantSpec) -> None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise AuditError(f"{spec.name}: invalid XML: {exc}") from exc

    if root.tag != "manifest":
        raise AuditError(f"{spec.name}: root element must be <manifest>, got <{root.tag}>")

    pkg = root.attrib.get("package", "")
    if pkg != spec.package_id:
        raise AuditError(f"{spec.name}: expected package={spec.package_id!r}, got {pkg!r}")

    shared_uid = _attr(root, "sharedUserId")
    if shared_uid:
        raise AuditError(f"{spec.name}: sharedUserId is forbidden, got {shared_uid!r}")

    uses_sdk = root.findall("uses-sdk")
    if len(uses_sdk) != 1:
        raise AuditError(f"{spec.name}: expected exactly 1 <uses-sdk>, got {len(uses_sdk)}")
    min_sdk = _attr(uses_sdk[0], "minSdkVersion")
    target_sdk = _attr(uses_sdk[0], "targetSdkVersion")
    if min_sdk != "29" or target_sdk != "37":
        raise AuditError(f"{spec.name}: expected minSdk=29 targetSdk=37, got min={min_sdk} target={target_sdk}")

    expected_dyn_perm = f"{spec.package_id}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
    declared_perms = []
    for p in root.findall("permission"):
        pname = _attr(p, "name")
        plevel = _attr(p, "protectionLevel")
        if pname != expected_dyn_perm or plevel != "signature":
            raise AuditError(f"{spec.name}: disallowed <permission name={pname!r} protectionLevel={plevel!r}>")
        declared_perms.append(pname)

    used_perms = []
    internet_count = 0
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for p in root.findall(tag):
            pname = _attr(p, "name")
            if pname == "android.permission.INTERNET":
                if spec.flavor != "live" or tag != "uses-permission" or set(p.attrib) != {ANDROID_NS + "name"}:
                    raise AuditError(f"{spec.name}: disallowed INTERNET declaration")
                internet_count += 1
                continue
            if pname != expected_dyn_perm:
                raise AuditError(f"{spec.name}: disallowed <{tag} name={pname!r}>")
            used_perms.append(pname)

    if internet_count != (1 if spec.flavor == "live" else 0):
        raise AuditError(f"{spec.name}: exact INTERNET overlay required in live only")

    if bool(declared_perms) != bool(used_perms):
        raise AuditError(
            f"{spec.name}: dynamic self-signature permission must be both declared and used, or neither"
        )

    apps = root.findall("application")
    if len(apps) != 1:
        raise AuditError(f"{spec.name}: expected exactly 1 <application>, got {len(apps)}")
    app = apps[0]

    if _attr(app, "allowBackup") != "false":
        raise AuditError(f"{spec.name}: allowBackup must be false")
    if _attr(app, "usesCleartextTraffic") != "false":
        raise AuditError(f"{spec.name}: usesCleartextTraffic must be false")
    if _attr(app, "supportsRtl") != "true":
        raise AuditError(f"{spec.name}: supportsRtl must be true")
    if _attr(app, "appComponentFactory") not in ALLOWED_APP_COMPONENT_FACTORIES:
        raise AuditError(f"{spec.name}: disallowed appComponentFactory={_attr(app, 'appComponentFactory')!r}")

    debuggable = _attr(app, "debuggable")
    if spec.is_release and debuggable == "true":
        raise AuditError(f"{spec.name}: release variant must not be debuggable")

    if not _attr(app, "fullBackupContent") or not _attr(app, "dataExtractionRules"):
        raise AuditError(f"{spec.name}: fullBackupContent and dataExtractionRules must be set")

    activities = app.findall("activity")
    if len(activities) != 1:
        names = [_attr(a, "name") for a in activities]
        raise AuditError(f"{spec.name}: expected exactly 1 <activity>, got {names}")
    act = activities[0]
    act_name = _attr(act, "name")
    if act_name != MAIN_ACTIVITY:
        raise AuditError(f"{spec.name}: expected only {MAIN_ACTIVITY}, got {act_name!r}")
    if _attr(act, "exported") != "true":
        raise AuditError(f"{spec.name}: MainActivity must be exported=true")

    actions = {_attr(a, "name") for a in act.findall("intent-filter/action")}
    categories = {_attr(c, "name") for c in act.findall("intent-filter/category")}
    if actions != {"android.intent.action.MAIN"} or categories != {"android.intent.category.LAUNCHER"}:
        raise AuditError(f"{spec.name}: MainActivity intent-filter mismatch: actions={actions} categories={categories}")

    if app.findall("activity-alias"):
        raise AuditError(f"{spec.name}: activity-alias is forbidden")
    if app.findall("service"):
        raise AuditError(f"{spec.name}: services are forbidden: {[_attr(s, 'name') for s in app.findall('service')]}")
    if app.findall("receiver"):
        raise AuditError(f"{spec.name}: receivers are forbidden: {[_attr(r, 'name') for r in app.findall('receiver')]}")

    providers = app.findall("provider")
    if len(providers) > 1:
        raise AuditError(f"{spec.name}: unexpected providers: {[_attr(p, 'name') for p in providers]}")
    if len(providers) == 1:
        prov = providers[0]
        if _attr(prov, "name") != STARTUP_PROVIDER:
            raise AuditError(f"{spec.name}: disallowed provider {_attr(prov, 'name')!r}")
        if _attr(prov, "exported") != "false":
            raise AuditError(f"{spec.name}: InitializationProvider must be exported=false")
        expected_auth = f"{spec.package_id}.androidx-startup"
        if _attr(prov, "authorities") != expected_auth:
            raise AuditError(f"{spec.name}: expected authorities={expected_auth!r}, got {_attr(prov, 'authorities')!r}")
        for meta in prov.findall("meta-data"):
            mname = _attr(meta, "name")
            mval = _attr(meta, "value")
            if mname not in ALLOWED_STARTUP_INITIALIZERS or mval != "androidx.startup":
                raise AuditError(f"{spec.name}: disallowed startup meta-data name={mname!r} value={mval!r}")

    for lib in app.findall("uses-library"):
        lname = _attr(lib, "name")
        lreq = _attr(lib, "required")
        if lname not in ALLOWED_OPTIONAL_LIBRARIES or lreq != "false":
            raise AuditError(f"{spec.name}: disallowed uses-library name={lname!r} required={lreq!r}")


def _parse_aapt2_xmltree_to_xml(tree_text: str) -> str:
    """Converts `aapt2 dump xmltree` output into standard XML for identical structural auditing."""
    lines = tree_text.splitlines()
    root_lines: list[str] = []
    stack: list[tuple[int, str]] = []

    elem_re = re.compile(r"^(\s*)E:\s+([^\s(]+)")
    attr_re = re.compile(r'^(\s*)A:\s+([^\s=(]+)(?:\([^)]*\))?=(.*)$')

    # Map parsed tree into ElementTree directly so escaping/nesting is exact.
    et_stack: list[tuple[int, ET.Element]] = []
    root_elem: ET.Element | None = None

    for line in lines:
        em = elem_re.match(line)
        if em:
            indent = len(em.group(1))
            tag = em.group(2)
            elem = ET.Element(tag)
            while et_stack and et_stack[-1][0] >= indent:
                et_stack.pop()
            if et_stack:
                et_stack[-1][1].append(elem)
            else:
                root_elem = elem
            et_stack.append((indent, elem))
            continue

        am = attr_re.match(line)
        if am and et_stack:
            raw_key = am.group(2)
            raw_val = am.group(3).strip()
            if raw_key.startswith("http://schemas.android.com/apk/res/android:"):
                attr_key = f"{ANDROID_NS}{raw_key.split(':', 2)[2]}"
            elif raw_key.startswith("android:"):
                attr_key = f"{ANDROID_NS}{raw_key.split(':', 1)[1]}"
            else:
                attr_key = raw_key

            # Decode aapt2 value representations.
            str_match = re.match(r'^"([^"]*)"', raw_val)
            if str_match:
                val = str_match.group(1)
            elif raw_val == "true" or raw_val == "false":
                val = raw_val
            elif raw_val.startswith("(type 0x12)0x0"):
                val = "false"
            elif raw_val.startswith("(type 0x12)0xffffffff"):
                val = "true"
            elif raw_val.startswith("(type 0x10)0x"):
                hex_part = raw_val.split("0x", 2)[2]
                val = str(int(hex_part, 16))
            elif raw_val.startswith("@0x"):
                val = raw_val
            else:
                val = raw_val

            # Normalize signature protectionLevel (0x2 / 0x00000002 / 2 -> "signature").
            if attr_key == f"{ANDROID_NS}protectionLevel" and val in {"2", "0x2", "0x00000002"}:
                val = "signature"

            et_stack[-1][1].attrib[attr_key] = val

    if root_elem is None:
        raise AuditError("aapt2 xmltree output did not contain a root element")
    return ET.tostring(root_elem, encoding="unicode")


def find_aapt2() -> Path:
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or Path.home() / "Library/Android/sdk")
    build_tools = sdk / "build-tools"
    if build_tools.is_dir():
        candidates = sorted(build_tools.glob("*/aapt2"), reverse=True)
        if candidates:
            return candidates[0]
    raise AuditError(f"Could not locate aapt2 under {build_tools}")


def audit_packaged_apk(apk_path: Path, spec: VariantSpec, aapt2_path: Path) -> None:
    if not apk_path.is_file():
        raise AuditError(f"{spec.name}: APK not found at {apk_path}")

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            manifest_entries = [info for info in zf.infolist() if info.filename == "AndroidManifest.xml"]
            if len(manifest_entries) != 1:
                raise AuditError(
                    f"{spec.name}: APK must contain exactly 1 AndroidManifest.xml, found {len(manifest_entries)}"
                )
            raw_axml = zf.read(manifest_entries[0])
    except zipfile.BadZipFile as exc:
        raise AuditError(f"{spec.name}: invalid ZIP/APK {apk_path}: {exc}") from exc

    if len(raw_axml) < 8:
        raise AuditError(f"{spec.name}: packaged AndroidManifest.xml is truncated ({len(raw_axml)} bytes)")
    magic, _size = struct.unpack_from("<II", raw_axml, 0)
    if magic != AXML_MAGIC:
        raise AuditError(f"{spec.name}: invalid AXML header 0x{magic:08x} (expected 0x{AXML_MAGIC:08x})")

    proc = subprocess.run(
        [str(aapt2_path), "dump", "xmltree", str(apk_path), "--file", "AndroidManifest.xml"],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AuditError(f"{spec.name}: aapt2 dump xmltree failed: {proc.stderr.strip()}")

    xml_text = _parse_aapt2_xmltree_to_xml(proc.stdout)
    audit_merged_manifest_xml(xml_text, spec)


def audit_drive_module(drive_dir: Path, aapt2_path: Path | None = None) -> None:
    resolved_aapt2 = aapt2_path or find_aapt2()
    for spec in VARIANT_SPECS:
        merged_path = drive_dir / spec.merged_manifest_rel
        if not merged_path.is_file():
            raise AuditError(f"{spec.name}: merged manifest missing at {merged_path}")
        audit_merged_manifest_xml(merged_path.read_text(encoding="utf-8"), spec)

        apk_path = drive_dir / spec.apk_rel
        audit_packaged_apk(apk_path, spec, resolved_aapt2)


def main() -> int:
    drive_dir = Path(__file__).resolve().parents[1]
    audit_drive_module(drive_dir)
    print("All 4 Drive merged manifests and packaged APKs passed strict §5.4 allowlist audit.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
