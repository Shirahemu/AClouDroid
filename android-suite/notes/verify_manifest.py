"""Audit the decoded final APK manifest, not just the source declaration."""
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()
ns = "{http://schemas.android.com/apk/res/android}"
package = "app.acloudroid.suite.notes"
assert root.get("package") == package
for tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
    for elem in root.findall(tag):
        assert elem.get(ns + "name") == package + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
own = package + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
for elem in root.findall("permission"):
    assert elem.get(ns + "name") == own
    level = elem.get(ns + "protectionLevel", "")
    if level != "signature":
        # apkanalyzer can emit the numeric Android PROTECTION_SIGNATURE constant.
        assert int(level, 0) == 2, level
assert not root.findall("permission-group") and not root.findall("permission-tree")
app = root.find("application")
assert app is not None and app.get(ns + "allowBackup") == "false"
assert app.get(ns + "usesCleartextTraffic") == "false"
exported = [e.get(ns + "name") for e in app if e.get(ns + "exported") == "true"]
assert exported == [package + ".MainActivity"], exported
