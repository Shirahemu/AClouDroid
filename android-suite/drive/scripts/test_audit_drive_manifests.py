#!/usr/bin/env python3
"""Negative mutation tests for `audit_drive_manifests.py`."""
from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

import audit_drive_manifests as audit

VALID_OFFLINE_DEBUG_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="app.acloudroid.suite.drive"
    android:versionCode="1"
    android:versionName="0.1.0-shell-debug">
    <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="37" />
    <permission
        android:name="app.acloudroid.suite.drive.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
        android:protectionLevel="signature" />
    <uses-permission android:name="app.acloudroid.suite.drive.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" />
    <application
        android:allowBackup="false"
        android:appComponentFactory="androidx.core.app.CoreComponentFactory"
        android:dataExtractionRules="@xml/drive_data_extraction_rules"
        android:debuggable="true"
        android:fullBackupContent="@xml/drive_backup_rules"
        android:supportsRtl="true"
        android:usesCleartextTraffic="false">
        <activity
            android:name="app.acloudroid.suite.drive.MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <provider
            android:name="androidx.startup.InitializationProvider"
            android:authorities="app.acloudroid.suite.drive.androidx-startup"
            android:exported="false">
            <meta-data
                android:name="androidx.emoji2.text.EmojiCompatInitializer"
                android:value="androidx.startup" />
            <meta-data
                android:name="androidx.lifecycle.ProcessLifecycleInitializer"
                android:value="androidx.startup" />
        </provider>
        <uses-library android:name="androidx.window.extensions" android:required="false" />
        <uses-library android:name="androidx.window.sidecar" android:required="false" />
    </application>
</manifest>
"""


class DriveManifestAuditMutationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.debug_spec = audit.VARIANT_SPECS[0]
        self.release_spec = audit.VARIANT_SPECS[1]

    def test_valid_baseline_passes(self) -> None:
        audit.audit_merged_manifest_xml(VALID_OFFLINE_DEBUG_XML, self.debug_spec)

    def test_rejects_preview_activity(self) -> None:
        mutated = VALID_OFFLINE_DEBUG_XML.replace(
            "</application>",
            '<activity android:name="androidx.compose.ui.tooling.PreviewActivity" android:exported="true" /></application>',
        )
        with self.assertRaises(audit.AuditError):
            audit.audit_merged_manifest_xml(mutated, self.debug_spec)

    def test_rejects_exported_component_activity(self) -> None:
        mutated = VALID_OFFLINE_DEBUG_XML.replace(
            "</application>",
            '<activity android:name="androidx.activity.ComponentActivity" android:exported="true" /></application>',
        )
        with self.assertRaises(audit.AuditError):
            audit.audit_merged_manifest_xml(mutated, self.debug_spec)

    def test_rejects_profile_install_receiver(self) -> None:
        mutated = VALID_OFFLINE_DEBUG_XML.replace(
            "</application>",
            '<receiver android:name="androidx.profileinstaller.ProfileInstallReceiver" android:exported="true" /></application>',
        )
        with self.assertRaises(audit.AuditError):
            audit.audit_merged_manifest_xml(mutated, self.debug_spec)

    def test_rejects_profile_installer_initializer_metadata(self) -> None:
        mutated = VALID_OFFLINE_DEBUG_XML.replace(
            "</provider>",
            '<meta-data android:name="androidx.profileinstaller.ProfileInstallerInitializer" android:value="androidx.startup" /></provider>',
        )
        with self.assertRaises(audit.AuditError):
            audit.audit_merged_manifest_xml(mutated, self.debug_spec)

    def test_rejects_internet_permission(self) -> None:
        mutated = VALID_OFFLINE_DEBUG_XML.replace(
            "<application",
            '<uses-permission android:name="android.permission.INTERNET" /><application',
        )
        with self.assertRaises(audit.AuditError):
            audit.audit_merged_manifest_xml(mutated, self.debug_spec)

    def test_live_requires_exact_internet_only_overlay(self) -> None:
        live = VALID_OFFLINE_DEBUG_XML.replace("app.acloudroid.suite.drive", "app.acloudroid.suite.drive.live")
        live = live.replace("app.acloudroid.suite.drive.live.MainActivity", "app.acloudroid.suite.drive.MainActivity")
        spec = audit.VARIANT_SPECS[2]
        permission = '<uses-permission android:name="android.permission.INTERNET" />'
        valid = live.replace("<application", permission + "<application")
        audit.audit_merged_manifest_xml(valid, spec)
        for candidate in (
            live,
            valid.replace(permission, permission + permission),
            valid.replace(permission, '<uses-permission android:name="android.permission.INTERNET" android:maxSdkVersion="35" />'),
            valid.replace(permission, permission + '<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />'),
        ):
            with self.assertRaises(audit.AuditError):
                audit.audit_merged_manifest_xml(candidate, spec)
        release = valid.replace('android:debuggable="true"', 'android:debuggable="false"')
        audit.audit_merged_manifest_xml(release, audit.VARIANT_SPECS[3])

    def test_rejects_debuggable_release(self) -> None:
        with self.assertRaises(audit.AuditError):
            audit.audit_merged_manifest_xml(VALID_OFFLINE_DEBUG_XML, self.release_spec)

    def test_rejects_unmatched_dynamic_permission(self) -> None:
        mutated = VALID_OFFLINE_DEBUG_XML.replace(
            '<uses-permission android:name="app.acloudroid.suite.drive.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" />',
            "",
        )
        with self.assertRaises(audit.AuditError):
            audit.audit_merged_manifest_xml(mutated, self.debug_spec)

    def test_rejects_invalid_zip_and_missing_or_duplicate_manifest_in_apk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fake_aapt2 = tmp_dir / "aapt2"

            bad_zip = tmp_dir / "bad.apk"
            bad_zip.write_bytes(b"not a zip")
            with self.assertRaises(audit.AuditError):
                audit.audit_packaged_apk(bad_zip, self.debug_spec, fake_aapt2)

            no_manifest = tmp_dir / "empty.apk"
            with zipfile.ZipFile(no_manifest, "w") as zf:
                zf.writestr("classes.dex", b"dex")
            with self.assertRaises(audit.AuditError):
                audit.audit_packaged_apk(no_manifest, self.debug_spec, fake_aapt2)

            bad_axml = tmp_dir / "bad_axml.apk"
            with zipfile.ZipFile(bad_axml, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"NOT_AXML_DATA")
            with self.assertRaises(audit.AuditError):
                audit.audit_packaged_apk(bad_axml, self.debug_spec, fake_aapt2)


if __name__ == "__main__":
    unittest.main()
