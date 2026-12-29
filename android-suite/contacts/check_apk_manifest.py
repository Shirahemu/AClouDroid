"""Fail closed on unknown APK permission, exported component or backup policy."""
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()
ns = "{http://schemas.android.com/apk/res/android}"
application = root.find("application")
assert application is not None
assert application.get(ns + "allowBackup") == "false"
assert application.get(ns + "usesCleartextTraffic") == "false"
assert root.get(ns + "sharedUserId") is None
package_id = root.attrib["package"]
own = package_id + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
for permission in root:
    if permission.tag.startswith("uses-permission") or permission.tag == "permission":
        assert permission.get(ns + "name") == own, permission.attrib
        if permission.tag == "permission":
            level = permission.get(ns + "protectionLevel", "")
            try:
                is_signature = level == "signature" or int(level, 0) == 2
            except ValueError:
                is_signature = False
            assert is_signature, f"Unexpected protectionLevel: {level!r}"
exported = [c for c in application if c.get(ns + "exported") == "true"]
# AndroidX ProfileInstallReceiver is not an app endpoint. If a dependency adds
# it later, fail for review instead of silently expanding the exported surface.
assert len(exported) == 1 and exported[0].tag == "activity", [e.attrib for e in exported]
assert exported[0].get(ns + "name") in (".MainActivity", "app.acloudroid.suite.contacts.MainActivity")
