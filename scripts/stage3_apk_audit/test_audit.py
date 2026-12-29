import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
import warnings

import audit
ROOT=Path(os.environ.get("STAGE3_AUDIT_ROOT",Path(__file__).resolve().parents[2]))
sys.path.insert(0,str(ROOT/"scripts"))
import test_audit_photos_release as fixtures

class AuditMutations(unittest.TestCase):
    def test_six_package_scopes(self):
        for name in audit.APPS:
            old=audit.load_existing(ROOT,name)
            manifest=fixtures.make_merged_manifest().replace(b"app.acloudroid.suite.photos",f"app.acloudroid.suite.{name}".encode())
            self.assertFalse(old.audit_manifest_xml(manifest,"fixture","offline","merged-release"))
            self.assertTrue(old.audit_manifest_xml(manifest.replace(b'targetSdkVersion="37"',b'targetSdkVersion="36"'),"fixture","offline","merged-release"))
            self.assertTrue(old.audit_manifest_xml(manifest.replace(b'</application>',b'<receiver android:name=".Forbidden" android:exported="false"/></application>'),"fixture","offline","merged-release"))
            self.assertTrue(old.audit_manifest_xml(manifest.replace(b'android:protectionLevel="signature"',b'android:protectionLevel="normal"'),"fixture","offline","merged-release"))
            self.assertTrue(old.audit_manifest_xml(manifest.replace(b'</manifest>',b'<uses-permission android:name="android.permission.INTERNET"/></manifest>'),"fixture","offline","merged-release"))
    def test_provider_release_and_dependency_mutants(self):
        old=audit.load_existing(ROOT,"photos")
        for manifest in [
            fixtures.make_merged_manifest(provider_auth="foreign.authority"),
            fixtures.make_merged_manifest(provider_extra_attrs=' android:grantUriPermissions="true"'),
            fixtures.make_merged_manifest(provider_children='<meta-data android:name="unreviewed" android:value="androidx.startup"/>'),
            fixtures.make_merged_manifest(debuggable=True),
            fixtures.make_merged_manifest(extra_app_children='<activity android:name=".Other" android:exported="true"/>'),
        ]:
            self.assertTrue(old.audit_manifest_xml(manifest,"mutant","offline","merged-release"))
        with tempfile.TemporaryDirectory() as d:
            dep=Path(d)/"deps.txt";dep.write_text("+--- androidx.core:core:0.0.1\n")
            self.assertTrue(old.audit_resolved_dependency_report(dep))
    def test_compiled_resource_identity(self):
        resources="resource 0x7f010001 xml/backup\n    () (file) res/xml/backup.xml type=XML\nresource 0x7f010002 xml/other\n    () (file) res/xml/other.xml type=XML\n"
        self.assertTrue(audit.resource_path_matches(resources,"0x7f010001","res/xml/backup.xml"))
        self.assertEqual(audit.resolve_xml_resource(resources,"0x7f010001"),"res/xml/backup.xml")
        shrunk="resource 0x7f010001 xml/backup\n    () (file) r/a.xml type=XML\n"
        self.assertEqual(audit.resolve_xml_resource(shrunk,"0x7f010001"),"r/a.xml")
        for raw in [resources.replace("xml/backup","string/backup"),
            resources.replace("() (file) res/xml/backup.xml type=XML","() @0x7f000002"),
            resources.replace("() (file) res/xml/backup.xml type=XML","() (file) ../backup.xml type=XML"),
            resources.replace("() (file) res/xml/backup.xml type=XML","() (file) res/xml/backup.xml type=XML\n    (night) (file) res/xml/another.xml type=XML"),
            resources+resources]:
            with self.assertRaises(ValueError):audit.resolve_xml_resource(raw,"0x7f010001")
        self.assertFalse(audit.resource_path_matches(resources,"0x7f010001","res/xml/other.xml"))
        self.assertFalse(audit.resource_path_matches(resources,"0x7f010003","res/xml/backup.xml"))
        for data in [b"<manifest/>",b"\x03\x00\x08\x00\x10\x00\x00\x00"]:
            with self.assertRaises(ValueError):audit.check_binary_xml(data)
    def test_graphics_dependency_and_aar_digest(self):
        old=audit.load_existing(ROOT,"reminders")
        with tempfile.TemporaryDirectory() as d:
            dep=Path(d)/"deps.txt";dep.write_text("+--- androidx.graphics:graphics-path:1.0.2\n")
            fake=Path(d)/"fake.aar";fake.write_bytes(b"not genuine")
            with self.assertRaisesRegex(ValueError,"coordinate drift"):
                audit.graphics_provenance(None,old,dep,fake)
            dep.write_text("+--- androidx.graphics:graphics-path:1.0.1\n")
            with self.assertRaisesRegex(ValueError,"SHA256 mismatch"):
                audit.graphics_provenance(None,old,dep,fake)
    def test_fixture_leak_and_safe_metadata_flag(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"leak.apk"
            # A public capability getter alone does not implement a fixture.
            with zipfile.ZipFile(path,"w") as z:
                z.writestr("classes.dex",b"isDebugFixtureBackend getIsDebugFixtureBackend")
            with zipfile.ZipFile(path) as z:
                audit.fixture_scan(z,z.infolist(),"photos","offlineRelease")
            for entry,marker in [
                ("classes.dex",b"Lapp/acloudroid/suite/photos/data/SyntheticDebugPhotosBackend;"),
                ("classes.dex",b"NativeCalendarGateway"),
                ("classes.dex",b"SharedDemo"),
                ("lib/arm64-v8a/libicloud_jni.so",b"synthetic-owner"),
                ("lib/arm64-v8a/libicloud_jni.so",b"fixture-auth"),
                ("assets/contacts.tsv",b"fake"),
            ]:
                with zipfile.ZipFile(path,"w") as z:z.writestr(entry,marker)
                with zipfile.ZipFile(path) as z:
                    with self.assertRaisesRegex(ValueError,"photos/offlineRelease: fixture (marker|asset).*"+entry):
                        audit.fixture_scan(z,z.infolist(),"photos","offlineRelease")
    def test_duplicate_or_missing_manifest(self):
        for names in [[],["AndroidManifest.xml","AndroidManifest.xml"]]:
            with tempfile.TemporaryDirectory() as d:
                path=Path(d)/"bad.apk"
                with zipfile.ZipFile(path,"w") as z:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore",UserWarning)
                        for n in names:z.writestr(n,b"x")
                with zipfile.ZipFile(path) as z:
                    with self.assertRaises(ValueError):audit.check_entries(z)
    def test_backup_exclusion_required(self):
        raw="<full-backup-content>"+"".join(f'<exclude domain="{x}" path="."/>' for x in ["root","file","database","sharedpref","external"])+"</full-backup-content>"
        audit.backup_check(raw,False)
        for changed in [raw.replace('domain="root"','domain="unknown"'),raw.replace('path="."','path="foo"')]:
            with self.assertRaises(ValueError):audit.backup_check(changed,False)
        with self.assertRaises(ValueError):audit.backup_check("<data-extraction-rules><cloud-backup/></data-extraction-rules>",True)
    def test_native_missing_wrong_symbols_alignment_or_extra(self):
        old=audit.load_existing(ROOT,"reminders")
        for mutant in ["none","missing","symbols","alignment","extra","machine"]:
            with tempfile.TemporaryDirectory() as d:
                path=Path(d)/"x.apk"
                with zipfile.ZipFile(path,"w") as z:
                    for abi,machine in [("arm64-v8a",183),("x86_64",62)]:
                        if mutant=="missing" and machine==62:continue
                        data=fixtures.build_minimal_elf64(183 if mutant=="machine" else machine,exported_symbols=() if mutant=="symbols" else ("JNI_OnLoad",))
                        fixtures.write_page_aligned_stored_entry(z,f"lib/{abi}/libicloud_jni.so",data,align=4096 if mutant=="alignment" else 16384)
                    if mutant=="extra":z.writestr("lib/x86_64/libunapproved.so",b"x")
                with zipfile.ZipFile(path) as z:
                    if mutant=="none":audit.check_native(z,path,old,z.infolist())
                    else:
                        with self.assertRaises(ValueError):audit.check_native(z,path,old,z.infolist())

if __name__=="__main__":unittest.main()
