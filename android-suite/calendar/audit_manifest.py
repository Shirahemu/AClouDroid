"""Check the compiled standalone preview manifest (apkanalyzer manifest print)."""
import sys
import xml.etree.ElementTree as ET


ANDROID = "{http://schemas.android.com/apk/res/android}"
PACKAGE = "app.acloudroid.suite.calendar"
INTERNAL = PACKAGE + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
root = ET.parse(sys.argv[1]).getroot()
assert root.get("package") == PACKAGE, "unexpected application ID"
app = root.find("application")
assert app is not None
assert app.get(ANDROID + "allowBackup") == "false"
assert app.get(ANDROID + "usesCleartextTraffic") == "false"
for node in root:
    if node.tag in {"permission", "uses-permission", "uses-permission-sdk-23"}:
        assert node.get(ANDROID + "name") == INTERNAL, node.attrib
        if node.tag == "permission":
            signatures = {"signature", "0x2", "2"}  # PackageManager.PROTECTION_SIGNATURE only
            assert node.get(ANDROID + "protectionLevel") in signatures, node.attrib
    assert node.tag not in {"permission-tree", "permission-group", "queries"}, node.tag
exported = [x.get(ANDROID + "name") for x in app if x.get(ANDROID + "exported") == "true"]
assert exported in [[PACKAGE + ".MainActivity"], [".MainActivity"]], exported
print("Manifest verified: only launcher exported, no platform permissions, backup and cleartext disabled.")
