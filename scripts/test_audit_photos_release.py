#!/usr/bin/env python3
"""Unit and negative-mutation tests for scripts/audit_photos_release.py (pure stdlib, runs offline)."""

from __future__ import annotations

import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import audit_photos_release as audit


def build_minimal_elf64(
    e_machine: int,
    p_align: int = 16384,
    e_type: int = 3,
    exported_symbols: tuple[str, ...] = (),
) -> bytes:
    """Builds a minimal valid ELF64 little-endian shared object with 1 PT_LOAD and optional .dynsym."""
    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = 2  # ELFCLASS64
    e_ident[5] = 1  # ELFDATA2LSB
    e_ident[6] = 1  # EV_CURRENT

    phdr = struct.pack(
        "<IIQQQQQQ",
        1,        # PT_LOAD
        5,        # PF_R | PF_X
        0,        # p_offset
        0,        # p_vaddr
        0,        # p_paddr
        4096,     # p_filesz
        4096,     # p_memsz
        p_align,  # p_align
    )

    if not exported_symbols:
        ehdr = bytes(e_ident) + struct.pack(
            "<HHIQQQIHHHHHH",
            e_type, e_machine, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0,
        )
        return ehdr + phdr

    # Build .dynstr and .dynsym + 3 section headers (NULL, .dynstr, .dynsym)
    dynstr = bytearray(b"\x00")
    dynsym = bytearray(24)  # STN_UNDEF
    for sym in exported_symbols:
        name_off = len(dynstr)
        dynstr.extend(sym.encode("utf-8") + b"\x00")
        # Elf64_Sym: st_name(I), st_info(B), st_other(B), st_shndx(H), st_value(Q), st_size(Q)
        st_info = (1 << 4) | 2  # STB_GLOBAL | STT_FUNC
        dynsym.extend(struct.pack("<IBBHQQ", name_off, st_info, 0, 1, 0x1000, 16))

    dynstr_off = 64 + 56
    dynsym_off = dynstr_off + len(dynstr)
    shoff = dynsym_off + len(dynsym)

    ehdr = bytes(e_ident) + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type, e_machine, 1, 0, 64, shoff, 0, 64, 56, 1, 64, 3, 0,
    )
    sh_null = b"\x00" * 64
    sh_dynstr = struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, dynstr_off, len(dynstr), 0, 0, 1, 0)
    sh_dynsym = struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, dynsym_off, len(dynsym), 1, 0, 8, 24)
    return ehdr + phdr + bytes(dynstr) + bytes(dynsym) + sh_null + sh_dynstr + sh_dynsym


def write_page_aligned_stored_entry(zf: zipfile.ZipFile, filename: str, data: bytes, align: int = 16384) -> None:
    """Writes a ZIP_STORED entry whose payload starts on an exact `align`-byte boundary."""
    cur_pos = zf.fp.tell()
    fname_len = len(filename.encode("utf-8"))
    base_data_off = cur_pos + 30 + fname_len
    pad = (align - (base_data_off % align)) % align
    info = zipfile.ZipInfo(filename=filename)
    info.compress_type = zipfile.ZIP_STORED
    info.extra = b"\x00" * pad
    zf.writestr(info, data)


def make_merged_manifest(
    flavor: str = "offline",
    debug: bool = False,
    min_sdk: str = "29",
    target_sdk: str = "37",
    uses_sdk_extra_attrs: str = "",
    uses_sdk_children: str = "",
    manifest_extra_attrs: str = "",
    extra_top_children: str = "",
    include_permission_decl: bool = True,
    perm_name: str | None = None,
    perm_level: str = "signature",
    perm_extra_attrs: str = "",
    uses_perms: list[str] | None = None,
    uses_perm_extra_attrs: str = "",
    app_extra_attrs: str = "",
    include_application: bool = True,
    launcher_extra_attrs: str = "",
    launcher_intent_filter: str = (
        '<intent-filter>'
        '<action android:name="android.intent.action.MAIN" />'
        '<category android:name="android.intent.category.LAUNCHER" />'
        '</intent-filter>'
    ),
    provider_name: str = "androidx.startup.InitializationProvider",
    provider_auth: str | None = None,
    provider_exported: str = "false",
    provider_extra_attrs: str = "",
    provider_children: str | None = None,
    extra_app_children: str = "",
    debuggable: bool | None = None,
    extract_native_libs: str = "false",
) -> bytes:
    pkg = "app.acloudroid.suite.photos.live" if flavor == "live" else "app.acloudroid.suite.photos"
    dyn_perm = perm_name if perm_name is not None else f"{pkg}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
    auth = provider_auth if provider_auth is not None else f"{pkg}.androidx-startup"
    if uses_perms is None:
        uses_perms = (["android.permission.INTERNET"] if flavor == "live" else []) + [dyn_perm]
    if provider_children is None:
        provider_children = """
            <meta-data android:name="androidx.emoji2.text.EmojiCompatInitializer" android:value="androidx.startup" />
            <meta-data android:name="androidx.lifecycle.ProcessLifecycleInitializer" android:value="androidx.startup" />
        """
    if debuggable is None:
        debuggable = debug
    debug_attr = ' android:debuggable="true"' if debuggable else ""
    perm_decl_xml = (
        f'    <permission android:name="{dyn_perm}" android:protectionLevel="{perm_level}"{perm_extra_attrs} />'
        if include_permission_decl
        else ""
    )
    uses_perm_xml = "\n".join(
        f'    <uses-permission android:name="{p}"{uses_perm_extra_attrs} />' for p in uses_perms
    )
    uses_sdk_xml = (
        f'    <uses-sdk android:minSdkVersion="{min_sdk}" android:targetSdkVersion="{target_sdk}"{uses_sdk_extra_attrs}>'
        f"{uses_sdk_children}</uses-sdk>"
        if uses_sdk_children
        else f'    <uses-sdk android:minSdkVersion="{min_sdk}" android:targetSdkVersion="{target_sdk}"{uses_sdk_extra_attrs} />'
    )
    app_xml = (
        f"""    <application
        android:allowBackup="false"
        android:appComponentFactory="androidx.core.app.CoreComponentFactory"
        android:extractNativeLibs="{extract_native_libs}"
        android:usesCleartextTraffic="false"{debug_attr}{app_extra_attrs}>
        <activity android:name="app.acloudroid.suite.photos.MainActivity" android:exported="true"{launcher_extra_attrs}>
            {launcher_intent_filter}
        </activity>
        <provider
            android:name="{provider_name}"
            android:authorities="{auth}"
            android:exported="{provider_exported}"{provider_extra_attrs}>
{provider_children}
        </provider>
        <uses-library android:name="androidx.window.extensions" android:required="false" />
        <uses-library android:name="androidx.window.sidecar" android:required="false" />
{extra_app_children}
    </application>"""
        if include_application
        else ""
    )
    xml = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{pkg}"
    android:versionCode="1"
    android:versionName="0.1.0-readonly"{manifest_extra_attrs}>
{uses_sdk_xml}
{perm_decl_xml}
{uses_perm_xml}
{extra_top_children}
{app_xml}
</manifest>"""
    return xml.encode("utf-8")


class AuditPhotosReleaseTest(unittest.TestCase):
    def test_repo_source_audit_passes(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        args = audit.parse_args(["--repo-root", str(repo_root)])
        errors = audit.run_full_audit(args)
        self.assertEqual([], errors, f"Unexpected audit failures: {errors}")

    def test_source_manifest_rejects_androidx_merged_exceptions(self) -> None:
        # Source manifests must remain strictly 0 permissions / 0 providers / 0 uses-library / no appComponentFactory.
        merged_like = make_merged_manifest(flavor="offline", debug=False)
        errors = audit.audit_manifest_xml(merged_like, "src-offline", "offline", mode="source")
        self.assertTrue(any("forbidden top-level manifest element <permission>" in e for e in errors))
        self.assertTrue(any("forbidden top-level manifest element <uses-permission>" in e for e in errors))
        self.assertTrue(any("forbidden/unreviewed component <provider" in e for e in errors))
        self.assertTrue(any("forbidden/unreviewed component <uses-library" in e for e in errors))
        self.assertTrue(any("appComponentFactory" in e for e in errors))

    def test_valid_merged_release_and_debug_manifests_pass(self) -> None:
        self.assertEqual(
            [],
            audit.audit_manifest_xml(
                make_merged_manifest(flavor="offline", debug=False),
                "offlineRelease", "offline", mode="merged-release",
            ),
        )
        self.assertEqual(
            [],
            audit.audit_manifest_xml(
                make_merged_manifest(flavor="live", debug=False),
                "liveRelease", "live", mode="merged-release",
            ),
        )
        self.assertEqual(
            [],
            audit.audit_manifest_xml(
                make_merged_manifest(flavor="offline", debug=True),
                "offlineDebug", "offline", mode="merged-debug",
            ),
        )
        self.assertEqual(
            [],
            audit.audit_manifest_xml(
                make_merged_manifest(flavor="live", debug=True),
                "liveDebug", "live", mode="merged-debug",
            ),
        )

    def test_negative_mutations_on_dynamic_receiver_permission(self) -> None:
        # 1) Wrong package prefix on permission
        errs = audit.audit_manifest_xml(
            make_merged_manifest(perm_name="com.other.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"),
            "m1", "offline", mode="merged-release",
        )
        self.assertTrue(errs)

        # 2) Mutated protectionLevel
        for bad_level in ("normal", "dangerous", "signature|privileged", "signatureOrSystem"):
            errs = audit.audit_manifest_xml(
                make_merged_manifest(perm_level=bad_level),
                f"lvl-{bad_level}", "offline", mode="merged-release",
            )
            self.assertTrue(any("protectionLevel='signature'" in e for e in errs), f"Expected failure for {bad_level}")

        # 3) Expanded attributes on <permission>
        errs = audit.audit_manifest_xml(
            make_merged_manifest(perm_extra_attrs=' android:permissionFlags="costsMoney"'),
            "p-extra", "offline", mode="merged-release",
        )
        self.assertTrue(any("forbidden/expanded attributes" in e for e in errs))

        # 4) Extra attributes on <uses-permission>
        errs = audit.audit_manifest_xml(
            make_merged_manifest(uses_perm_extra_attrs=' android:maxSdkVersion="32"'),
            "up-extra", "offline", mode="merged-release",
        )
        self.assertTrue(any("unexpected attributes" in e for e in errs))

        # 5) Forbidden INTERNET in offline, forbidden storage in live
        errs = audit.audit_manifest_xml(
            make_merged_manifest(
                flavor="offline",
                uses_perms=[
                    "android.permission.INTERNET",
                    "app.acloudroid.suite.photos.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
                ],
            ),
            "offline-net", "offline", mode="merged-release",
        )
        self.assertTrue(any("INTERNET" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(
                flavor="live",
                uses_perms=[
                    "android.permission.INTERNET",
                    "android.permission.READ_MEDIA_IMAGES",
                    "app.acloudroid.suite.photos.live.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
                ],
            ),
            "live-storage", "live", mode="merged-release",
        )
        self.assertTrue(any("READ_MEDIA_IMAGES" in e for e in errs))

        # 6) Unpaired declaration without self-use, and self-use without declaration
        errs = audit.audit_manifest_xml(
            make_merged_manifest(include_permission_decl=True, uses_perms=[]),
            "unpaired-decl", "offline", mode="merged-release",
        )
        self.assertTrue(any("unpaired DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(
                include_permission_decl=False,
                uses_perms=["app.acloudroid.suite.photos.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"],
            ),
            "unpaired-use", "offline", mode="merged-release",
        )
        self.assertTrue(any("unpaired DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" in e for e in errs))

    def test_negative_mutations_on_initialization_provider_and_metadata(self) -> None:
        # 1) exported="true"
        errs = audit.audit_manifest_xml(
            make_merged_manifest(provider_exported="true"),
            "prov-exp", "offline", mode="merged-release",
        )
        self.assertTrue(any("exported='false'" in e for e in errs))

        # 2) Wrong authority
        errs = audit.audit_manifest_xml(
            make_merged_manifest(provider_auth="app.acloudroid.suite.photos.other"),
            "prov-auth", "offline", mode="merged-release",
        )
        self.assertTrue(any("authorities=" in e for e in errs))

        # 3) Expanded attributes: grantUriPermissions, process, readPermission
        for attr in (
            ' android:grantUriPermissions="true"',
            ' android:process=":remote"',
            ' android:readPermission="android.permission.DUMP"',
            ' android:directBootAware="true"',
        ):
            errs = audit.audit_manifest_xml(
                make_merged_manifest(provider_extra_attrs=attr),
                f"prov-attr-{attr}", "offline", mode="merged-release",
            )
            self.assertTrue(any("forbidden/unreviewed attributes" in e for e in errs), f"Failed for {attr}")

        # 4) Forbidden child elements (<intent-filter>, <grant-uri-permission>)
        for child in (
            '<intent-filter><action android:name="x" /></intent-filter>',
            '<grant-uri-permission android:pathPrefix="/" />',
        ):
            errs = audit.audit_manifest_xml(
                make_merged_manifest(provider_children=child),
                "prov-child", "offline", mode="merged-release",
            )
            self.assertTrue(any("forbidden child" in e for e in errs))

        # 5) Unapproved ProfileInstallerInitializer or silent new initializer
        for bad_meta in (
            '<meta-data android:name="androidx.profileinstaller.ProfileInstallerInitializer" android:value="androidx.startup" />',
            '<meta-data android:name="com.example.SilentNewInitializer" android:value="androidx.startup" />',
            '<meta-data android:name="androidx.emoji2.text.EmojiCompatInitializer" android:value="wrong" />',
        ):
            errs = audit.audit_manifest_xml(
                make_merged_manifest(provider_children=bad_meta),
                "prov-meta", "offline", mode="merged-release",
            )
            self.assertTrue(any("unapproved InitializationProvider <meta-data" in e for e in errs))

        # 6) Duplicate metadata
        dup_meta = (
            '<meta-data android:name="androidx.emoji2.text.EmojiCompatInitializer" android:value="androidx.startup" />'
            '<meta-data android:name="androidx.emoji2.text.EmojiCompatInitializer" android:value="androidx.startup" />'
        )
        errs = audit.audit_manifest_xml(
            make_merged_manifest(provider_children=dup_meta),
            "prov-dup", "offline", mode="merged-release",
        )
        self.assertTrue(any("duplicate InitializationProvider <meta-data" in e for e in errs))

    def test_negative_mutations_on_components_profileinstaller_debuggable_and_minsdk(self) -> None:
        # 1) ProfileInstallReceiver must be rejected
        receiver = (
            '<receiver android:name="androidx.profileinstaller.ProfileInstallReceiver" '
            'android:exported="true" android:permission="android.permission.DUMP" />'
        )
        errs = audit.audit_manifest_xml(
            make_merged_manifest(extra_app_children=receiver),
            "prof-recv", "offline", mode="merged-release",
        )
        self.assertTrue(any("ProfileInstallReceiver" in e for e in errs))

        # 2) Debug PreviewActivity / ComponentActivity must be rejected in BOTH release and debug (no unapproved exceptions)
        preview = '<activity android:name="androidx.compose.ui.tooling.PreviewActivity" android:exported="true" />'
        for mode_name in ("merged-release", "merged-debug"):
            errs = audit.audit_manifest_xml(
                make_merged_manifest(debug=(mode_name == "merged-debug"), extra_app_children=preview),
                f"{mode_name}-preview", "offline", mode=mode_name,
            )
            self.assertTrue(any("strictly single <activity>" in e for e in errs), f"Expected failure in {mode_name}")

        # 3) Unreviewed NON-EXPORTED activity must be rejected
        non_exported = '<activity android:name="example.Unreviewed" android:exported="false" />'
        errs = audit.audit_manifest_xml(
            make_merged_manifest(extra_app_children=non_exported),
            "non-exported-act", "offline", mode="merged-release",
        )
        self.assertTrue(any("strictly single <activity>" in e for e in errs))

        # 4) Unreviewed <application> attributes (permission, process, networkSecurityConfig) must be rejected
        for app_attr in (
            ' android:permission="example.PERMISSION"',
            ' android:process=":extra"',
            ' android:networkSecurityConfig="@xml/custom"',
        ):
            errs = audit.audit_manifest_xml(
                make_merged_manifest(app_extra_attrs=app_attr),
                f"app-attr-{app_attr}", "offline", mode="merged-release",
            )
            self.assertTrue(any("<application> has forbidden/unreviewed attributes" in e for e in errs))

        # 5) Missing <application> element must be rejected
        errs = audit.audit_manifest_xml(
            make_merged_manifest(include_application=False),
            "missing-app", "offline", mode="merged-release",
        )
        self.assertTrue(any("expected exactly 1 <application>" in e for e in errs))

        # 6) Duplicate <uses-permission>, unexpected top-level elements, and <manifest> attrs must be rejected
        errs = audit.audit_manifest_xml(
            make_merged_manifest(
                uses_perms=[
                    "app.acloudroid.suite.photos.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
                    "app.acloudroid.suite.photos.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
                ]
            ),
            "dup-perm", "offline", mode="merged-release",
        )
        self.assertTrue(any("duplicate <uses-permission" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(extra_top_children='<queries><package android:name="com.example" /></queries>'),
            "top-queries", "offline", mode="merged-release",
        )
        self.assertTrue(any("forbidden top-level manifest element <queries>" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(manifest_extra_attrs=' android:installLocation="auto"'),
            "manifest-attr", "offline", mode="merged-release",
        )
        self.assertTrue(any("<manifest> has forbidden/unreviewed attributes" in e for e in errs))

        # 7) Negative mutations on <uses-library> (name, required=true, missing required, extra attr, child, duplicate)
        for bad_ul in (
            '<uses-library android:name="org.apache.http.legacy" android:required="false" />',
            '<uses-library android:name="androidx.window.other" android:required="false" />',
            '<uses-library android:name="androidx.window.extensions" android:required="true" />',
            '<uses-library android:name="androidx.window.sidecar" />',
        ):
            errs = audit.audit_manifest_xml(
                make_merged_manifest(extra_app_children=bad_ul),
                "bad-ul", "offline", mode="merged-release",
            )
            self.assertTrue(any("unapproved <uses-library" in e for e in errs), f"Expected failure for {bad_ul}")

        errs = audit.audit_manifest_xml(
            make_merged_manifest(
                extra_app_children='<uses-library android:name="androidx.window.extensions" android:required="false" />'
            ),
            "dup-ul", "offline", mode="merged-release",
        )
        self.assertTrue(any("duplicate <uses-library" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(
                extra_app_children='<uses-library android:name="androidx.window.extensions" android:required="false" android:label="x" />'
            ),
            "ul-extra-attr", "offline", mode="merged-release",
        )
        self.assertTrue(any("forbidden/unreviewed attributes" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(
                extra_app_children='<uses-library android:name="androidx.window.extensions" android:required="false"><meta-data android:name="x" android:value="y" /></uses-library>'
            ),
            "ul-child", "offline", mode="merged-release",
        )
        self.assertTrue(any("must not have child elements" in e for e in errs))

        # 8) Negative mutations on android:appComponentFactory (arbitrary class / subclass / empty)
        for bad_acf in (
            "app.acloudroid.CustomComponentFactory",
            "androidx.core.app.CoreComponentFactorySubclass",
            "",
        ):
            mutated = make_merged_manifest().replace(
                b'android:appComponentFactory="androidx.core.app.CoreComponentFactory"',
                f'android:appComponentFactory="{bad_acf}"'.encode("utf-8"),
            )
            errs = audit.audit_manifest_xml(mutated, f"bad-acf-{bad_acf}", "offline", mode="merged-release")
            self.assertTrue(any("unapproved android:appComponentFactory" in e for e in errs), f"Failed for {bad_acf}")

        # 8) Unreviewed launcher activity attributes / missing MAIN+LAUNCHER intent-filter must be rejected
        errs = audit.audit_manifest_xml(
            make_merged_manifest(launcher_extra_attrs=' android:permission="example.PERM"'),
            "launcher-attr", "offline", mode="merged-release",
        )
        self.assertTrue(any("launcher <activity> has forbidden/unreviewed attributes" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(launcher_intent_filter=""),
            "launcher-no-if", "offline", mode="merged-release",
        )
        self.assertTrue(any("must have exactly 1 <intent-filter>" in e for e in errs))

        # 9) debuggable="true" in release must be rejected
        errs = audit.audit_manifest_xml(
            make_merged_manifest(debug=False, debuggable=True),
            "rel-debuggable", "offline", mode="merged-release",
        )
        self.assertTrue(any("android:debuggable='true'" in e for e in errs))

        # 10) minSdk, targetSdk, and <uses-sdk> extra attributes/children mutations must be rejected
        errs = audit.audit_manifest_xml(
            make_merged_manifest(min_sdk="33"),
            "minsdk-33", "offline", mode="merged-release",
        )
        self.assertTrue(any("minSdkVersion='33'" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(target_sdk="36"),
            "targetsdk-36", "offline", mode="merged-release",
        )
        self.assertTrue(any("targetSdkVersion='36'" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(uses_sdk_extra_attrs=' android:maxSdkVersion="37"'),
            "usessdk-extra-attr", "offline", mode="merged-release",
        )
        self.assertTrue(any("<uses-sdk> has forbidden/unreviewed attributes" in e for e in errs))

        errs = audit.audit_manifest_xml(
            make_merged_manifest(uses_sdk_children='<meta-data android:name="x" android:value="y" />'),
            "usessdk-child", "offline", mode="merged-release",
        )
        self.assertTrue(any("<uses-sdk> must not have child elements" in e for e in errs))

    def test_apk_abi_elf64_16kb_alignment_zip_integrity_and_jni_symbol_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Valid 16 KB ZIP-aligned APK with single AndroidManifest.xml + arm64-v8a & x86_64 ELF64
            apk = Path(tmp) / "photos-offline-release.apk"
            with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("AndroidManifest.xml", make_merged_manifest(flavor="offline", debug=False))
                write_page_aligned_stored_entry(
                    zf,
                    "lib/arm64-v8a/libacloudroid_photos.so",
                    build_minimal_elf64(183, 16384, exported_symbols=("JNI_OnLoad",)),
                )
                write_page_aligned_stored_entry(
                    zf,
                    "lib/x86_64/libacloudroid_photos.so",
                    build_minimal_elf64(62, 16384, exported_symbols=("Java_app_acloudroid_suite_photos_JniBridge_init",)),
                )
            self.assertEqual(
                [],
                audit.audit_apk_abi_and_elf(
                    apk,
                    require_native_libs=True,
                    require_jni_symbols=True,
                    audit_packaged_manifest=True,
                ),
            )

            # Unaligned .so inside ZIP must fail real 16 KB ZIP offset check
            unaligned_apk = Path(tmp) / "unaligned.apk"
            with zipfile.ZipFile(unaligned_apk, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("AndroidManifest.xml", make_merged_manifest(flavor="offline", debug=False))
                zf.writestr(
                    "lib/arm64-v8a/libacloudroid_photos.so",
                    build_minimal_elf64(183, 16384, exported_symbols=("JNI_OnLoad",)),
                )
                zf.writestr(
                    "lib/x86_64/libacloudroid_photos.so",
                    build_minimal_elf64(62, 16384, exported_symbols=("JNI_OnLoad",)),
                )
            errs = audit.audit_apk_abi_and_elf(unaligned_apk, require_native_libs=True, audit_packaged_manifest=True)
            self.assertTrue(any("16384-byte (16 KB) page-aligned" in e for e in errs))

            # Missing AndroidManifest.xml in APK ZIP must fail
            no_manifest_apk = Path(tmp) / "no_manifest.apk"
            with zipfile.ZipFile(no_manifest_apk, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("classes.dex", b"dex\n035\x00")
            errs = audit.audit_apk_abi_and_elf(no_manifest_apk, audit_packaged_manifest=True)
            self.assertTrue(any("expected exactly 1 AndroidManifest.xml in APK ZIP, found 0" in e for e in errs))

            # Duplicate AndroidManifest.xml entries in APK ZIP must fail
            dup_manifest_apk = Path(tmp) / "dup_manifest.apk"
            with zipfile.ZipFile(dup_manifest_apk, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("AndroidManifest.xml", make_merged_manifest(flavor="offline", debug=False))
                zf.writestr("AndroidManifest.xml", make_merged_manifest(flavor="offline", debug=False))
            errs = audit.audit_apk_abi_and_elf(dup_manifest_apk, audit_packaged_manifest=True)
            self.assertTrue(any("expected exactly 1 AndroidManifest.xml in APK ZIP, found 2" in e for e in errs))

            # Malformed / non-ZIP file must fail cleanly as an audit error
            malformed_apk = Path(tmp) / "malformed.apk"
            malformed_apk.write_bytes(b"NOT_A_VALID_ZIP_FILE_HEADER")
            errs = audit.audit_apk_abi_and_elf(malformed_apk, audit_packaged_manifest=True)
            self.assertTrue(any("malformed or unreadable APK ZIP" in e for e in errs))

            no_jni_apk = Path(tmp) / "no_jni.apk"
            with zipfile.ZipFile(no_jni_apk, "w", compression=zipfile.ZIP_STORED) as zf:
                write_page_aligned_stored_entry(zf, "lib/arm64-v8a/libacloudroid_photos.so", build_minimal_elf64(183, 16384))
                write_page_aligned_stored_entry(zf, "lib/x86_64/libacloudroid_photos.so", build_minimal_elf64(62, 16384))
            errs = audit.audit_apk_abi_and_elf(
                no_jni_apk,
                require_native_libs=True,
                require_jni_symbols=True,
                audit_packaged_manifest=False,
            )
            self.assertTrue(any("missing required JNI entrypoint export" in e for e in errs))

            bad_abi_apk = Path(tmp) / "bad_abi.apk"
            with zipfile.ZipFile(bad_abi_apk, "w", compression=zipfile.ZIP_STORED) as zf:
                write_page_aligned_stored_entry(zf, "lib/armeabi-v7a/libacloudroid_photos.so", build_minimal_elf64(183, 16384))
            errs = audit.audit_apk_abi_and_elf(bad_abi_apk, audit_packaged_manifest=False)
            self.assertTrue(any("forbidden ABI 'armeabi-v7a'" in e for e in errs))

            bad_align_apk = Path(tmp) / "bad_align.apk"
            with zipfile.ZipFile(bad_align_apk, "w", compression=zipfile.ZIP_STORED) as zf:
                write_page_aligned_stored_entry(zf, "lib/arm64-v8a/libacloudroid_photos.so", build_minimal_elf64(183, 4096))
                write_page_aligned_stored_entry(zf, "lib/x86_64/libacloudroid_photos.so", build_minimal_elf64(62, 16384))
            errs = audit.audit_apk_abi_and_elf(bad_align_apk, require_native_libs=True, audit_packaged_manifest=False)
            self.assertTrue(any("16 KB page alignment" in e for e in errs))

            wrong_arch_apk = Path(tmp) / "wrong_arch.apk"
            with zipfile.ZipFile(wrong_arch_apk, "w", compression=zipfile.ZIP_STORED) as zf:
                write_page_aligned_stored_entry(zf, "lib/arm64-v8a/libacloudroid_photos.so", build_minimal_elf64(62, 16384))
                write_page_aligned_stored_entry(zf, "lib/x86_64/libacloudroid_photos.so", build_minimal_elf64(62, 16384))
            errs = audit.audit_apk_abi_and_elf(wrong_arch_apk, require_native_libs=True, audit_packaged_manifest=False)
            self.assertTrue(any("expects e_machine=183" in e for e in errs))

            compressed_apk = Path(tmp) / "compressed.apk"
            with zipfile.ZipFile(compressed_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("lib/arm64-v8a/libacloudroid_photos.so", build_minimal_elf64(183, 16384))
                zf.writestr("lib/x86_64/libacloudroid_photos.so", build_minimal_elf64(62, 16384))
            errs = audit.audit_apk_abi_and_elf(compressed_apk, require_native_libs=True, audit_packaged_manifest=False)
            self.assertTrue(any("ZIP_STORED" in e for e in errs))

    def test_backup_rules_and_resolved_dependency_report_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp)
            xml_dir = fake_root / "android-suite/photos/src/main/res/xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "photos_backup_rules.xml").write_text(
                '<full-backup-content><include domain="file" path="." /></full-backup-content>',
                encoding="utf-8",
            )
            (xml_dir / "photos_data_extraction_rules.xml").write_text(
                '<data-extraction-rules><cloud-backup><exclude domain="root" path="." /></cloud-backup></data-extraction-rules>',
                encoding="utf-8",
            )
            errs = audit.audit_backup_and_extraction_rules(fake_root)
            self.assertTrue(any("forbidden <include>" in e for e in errs))
            self.assertTrue(any("missing <device-transfer>" in e for e in errs))

            valid_report = "\n".join(
                [
                    "+--- androidx.core:core:1.18.0",
                    "+--- androidx.core:core-ktx:1.15.0 -> 1.18.0",
                    "+--- androidx.window:window:1.5.0",
                    "+--- androidx.startup:startup-runtime:1.1.1",
                    "+--- androidx.emoji2:emoji2:1.4.0",
                    "+--- androidx.lifecycle:lifecycle-process:2.4.1 -> 2.11.0",
                ]
            )
            dep_ok = Path(tmp) / "deps_ok.txt"
            dep_ok.write_text(valid_report + "\n", encoding="utf-8")
            self.assertEqual([], audit.audit_resolved_dependency_report(dep_ok))

            # 1) Version redirect away from pinned 1.18.0 MUST fail (requested 1.18.0 must not fool audit)
            dep_redirect = Path(tmp) / "deps_redirect.txt"
            dep_redirect.write_text(
                valid_report.replace("androidx.core:core:1.18.0", "androidx.core:core:1.18.0 -> 1.19.0") + "\n",
                encoding="utf-8",
            )
            errs = audit.audit_resolved_dependency_report(dep_redirect)
            self.assertTrue(any("androidx.core:core" in e and "1.19.0" in e for e in errs))

            # 2) Constraint-only `(c)` spoof without resolved node MUST fail
            dep_constraint_only = Path(tmp) / "deps_constraint.txt"
            dep_constraint_only.write_text(
                valid_report.replace("androidx.core:core:1.18.0", "androidx.core:core:1.18.0 (c)") + "\n",
                encoding="utf-8",
            )
            errs = audit.audit_resolved_dependency_report(dep_constraint_only)
            self.assertTrue(any("androidx.core:core" in e for e in errs))

            # 3) Prose/comment spoof outside Gradle tree MUST fail
            dep_spoof = Path(tmp) / "deps_spoof.txt"
            dep_spoof.write_text(
                "Note: androidx.core:core:1.18.0\n"
                + valid_report.replace("+--- androidx.core:core:1.18.0", "")
                + "\n",
                encoding="utf-8",
            )
            errs = audit.audit_resolved_dependency_report(dep_spoof)
            self.assertTrue(any("androidx.core:core" in e for e in errs))

            # 4) Conflicting dual resolved version spoof MUST fail
            dep_dual = Path(tmp) / "deps_dual.txt"
            dep_dual.write_text(valid_report + "\n+--- androidx.core:core:1.19.0\n", encoding="utf-8")
            errs = audit.audit_resolved_dependency_report(dep_dual)
            self.assertTrue(any("androidx.core:core" in e and "1.19.0" in e for e in errs))

            # 5) Window version redirect MUST fail
            dep_win_redirect = Path(tmp) / "deps_win.txt"
            dep_win_redirect.write_text(
                valid_report.replace("androidx.window:window:1.5.0", "androidx.window:window:1.5.0 -> 1.6.0") + "\n",
                encoding="utf-8",
            )
            errs = audit.audit_resolved_dependency_report(dep_win_redirect)
            self.assertTrue(any("androidx.window:window" in e and "1.6.0" in e for e in errs))

            # 6) Missing declared 1.15.0 -> 1.18.0 redirect (e.g. unreviewed direct 1.18.0 or wrong requested 1.14.0 -> 1.18.0) MUST fail
            dep_missing_redirect = Path(tmp) / "deps_no_redirect.txt"
            dep_missing_redirect.write_text(
                valid_report.replace("androidx.core:core-ktx:1.15.0 -> 1.18.0", "androidx.core:core-ktx:1.18.0") + "\n",
                encoding="utf-8",
            )
            errs = audit.audit_resolved_dependency_report(dep_missing_redirect)
            self.assertTrue(any("missing expected catalog->resolved redirect" in e for e in errs))

            dep_wrong_req = Path(tmp) / "deps_wrong_req.txt"
            dep_wrong_req.write_text(
                valid_report.replace("androidx.core:core-ktx:1.15.0 -> 1.18.0", "androidx.core:core-ktx:1.14.0 -> 1.18.0") + "\n",
                encoding="utf-8",
            )
            errs = audit.audit_resolved_dependency_report(dep_wrong_req)
            self.assertTrue(any("missing expected catalog->resolved redirect" in e for e in errs))

            # 7) Forbidden resolved dependency (profileinstaller / okhttp) MUST fail
            dep_bad = Path(tmp) / "deps_bad.txt"
            dep_bad.write_text(
                valid_report + "\n+--- androidx.profileinstaller:profileinstaller:1.4.0\n",
                encoding="utf-8",
            )
            errs = audit.audit_resolved_dependency_report(dep_bad)
            self.assertTrue(any("profileinstaller" in e for e in errs))

    def test_build_photos_pipeline_bash32_empty_array_compat(self) -> None:
        import subprocess

        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / "scripts/build_photos_pipeline.sh"
        bash_bin = "/bin/bash" if Path("/bin/bash").is_file() else "bash"

        # Syntax check under system bash (Bash 3.2 on macOS)
        syn = subprocess.run([bash_bin, "-n", str(script)], capture_output=True, text=True, check=False)
        self.assertEqual(0, syn.returncode, syn.stderr)

        # Extract and execute the locking + run_gradle helper under `set -euo pipefail`
        # for both ENABLE_DEPENDENCY_LOCKING unset (empty array) and true.
        harness = """
set -euo pipefail
GRADLE_EXTRA_ARGS=()
if [[ "${ENABLE_DEPENDENCY_LOCKING:-false}" == "true" ]]; then
  GRADLE_EXTRA_ARGS+=("-PenableDependencyLocking=true")
fi
run_gradle() {
  if [[ ${#GRADLE_EXTRA_ARGS[@]} -gt 0 ]]; then
    printf '%s\\n' "${GRADLE_EXTRA_ARGS[@]}" "$@"
  else
    printf '%s\\n' "$@"
  fi
}
run_gradle :photos:testOfflineDebugUnitTest
"""
        for env_val, expected in (
            (None, ":photos:testOfflineDebugUnitTest\n"),
            ("true", "-PenableDependencyLocking=true\n:photos:testOfflineDebugUnitTest\n"),
        ):
            env = {} if env_val is None else {"ENABLE_DEPENDENCY_LOCKING": env_val}
            proc = subprocess.run(
                [bash_bin, "-c", harness],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, proc.returncode, f"Failed for env={env}: {proc.stderr}")
            self.assertEqual(expected, proc.stdout)

        # Ensure script guards GRADLE_EXTRA_ARGS with length check rather than bare expansion
        content = script.read_text(encoding="utf-8")
        self.assertIn("if [[ ${#GRADLE_EXTRA_ARGS[@]} -gt 0 ]]", content)


if __name__ == "__main__":
    unittest.main()
