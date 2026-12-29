"""Inspect the *packaged* APK manifest, both native ELF headers and debug signature."""
import hashlib
import pathlib
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

apk, analyzer, signer = sys.argv[1:4]
root = ET.fromstring(subprocess.check_output([analyzer, "manifest", "print", apk]))
ns = "{http://schemas.android.com/apk/res/android}"
app = root.find("application")
assert root.get("package") == "app.acloudroid.suite.reminders"
assert root.find("uses-sdk").get(ns + "minSdkVersion") == "29"
assert root.get(ns + "sharedUserId") is None
assert app.get(ns + "allowBackup") == "false"
assert app.get(ns + "usesCleartextTraffic") == "false"
assert not any(e.tag.startswith(("uses-permission", "permission")) for e in root)
assert not any(e.tag in ("receiver", "service", "provider", "activity-alias") for e in app)
activities = app.findall("activity")
assert len(activities) == 1 and activities[0].get(ns + "name").endswith(".MainActivity")
assert activities[0].get(ns + "exported") == "true"
with zipfile.ZipFile(apk) as z:
    native = {n for n in z.namelist() if n.startswith("lib/") and n.endswith(".so")}
    expected = {f"lib/{abi}/libreminders_fixture.so": machine
                for abi, machine in (("arm64-v8a", 183), ("x86_64", 62))}
    # AndroidX may contribute its own library; no third-party unknown native payloads.
    for name in native:
        assert name in expected or name.split("/")[-1] == "libandroidx.graphics.path.so", name
    for name, machine in expected.items():
        header = z.read(name)[:20]
        assert header[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", header, 18)[0] == machine
if len(sys.argv) == 5 and sys.argv[4] == "--signed":
    subprocess.run([signer, "verify", "--verbose", "--print-certs", apk], check=True)
print("Verified manifest, ABIs and sha256:", hashlib.sha256(pathlib.Path(apk).read_bytes()).hexdigest())
