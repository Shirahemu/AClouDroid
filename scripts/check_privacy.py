#!/usr/bin/env python3
"""Regression checks for privacy-sensitive source and build boundaries."""
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/app/acloudroid/qwq"

def require(path, present=(), absent=()):
    content = (ROOT / path).read_text(encoding="utf-8")
    for marker in present:
        if marker not in content:
            raise AssertionError(f"{path}: missing required marker {marker!r}")
    for marker in absent:
        if marker in content:
            raise AssertionError(f"{path}: forbidden marker {marker!r}")

require(APP / "feature/photos/ui/map/PhotoMapTileCache.kt",
        present=("Offline coordinate grid",),
        absent=("autonavi.com", "OkHttpClient", "newCall(", "http://", "https://"))
require(APP / "ui/auth/DirectLoginForm.kt", absent=("rememberSaveable",))
require(APP / "MainActivity.kt", present=("FLAG_SECURE",))
require(APP / "util/DiagnosticLogExporter.kt",
        present=('ZipEntry("device_info.txt")',),
        absent=("captureLogcat", "getAppBehaviorFile", "Build.FINGERPRINT", "Build.MODEL"))
require(APP / "provider/ShizukuMediaHelper.kt", absent=("set_sync_disabled_for_tests", "device_config override"))
require(APP / "data/settings/AppSettings.kt", present=("prefs.getBoolean(KEY_AUTO_CHECK_UPDATE, false)",))
require(APP / "data/session/SessionManager.kt",
        present=('DEFAULT_ANISETTE_URL = ""', "KEY_CLEANUP_PENDING", "!isCleanupPending()"))
require(APP / "feature/update/data/UpdateRepository.kt", absent=("CuteCatGYH/AClouDroid",))
require("app/build.gradle.kts", present=("files(generatedGoCore).builtBy(buildGoCore)",),
        absent=('implementation(files("libs/icloudcore.aar"))',))
require("go-core/native/anisette.go", present=("ip.IsLoopback()", "ip.IsPrivate()", "anisette redirects are disabled"))
for strings in (ROOT / "app/src/main/res").glob("values*/strings.xml"):
    ET.parse(strings)
print("Privacy source boundary and resource XML checks passed.")
