#!/usr/bin/env python3
"""Resolve a single Gradle APK from output metadata; never select a stale first match."""
import argparse
import json
from pathlib import Path
import sys

APPS = ("photos", "drive", "notes", "calendar", "contacts", "reminders")
VARIANTS = ("offlineDebug", "offlineRelease", "liveDebug", "liveRelease")

def resolve(root: Path, app: str, variant: str):
    module = root / "android-suite" / app
    flavor = "offline" if variant.startswith("offline") else "live"
    kind = "debug" if variant.endswith("Debug") else "release"
    expected = "app.acloudroid.suite." + app + (".live" if flavor == "live" else "")
    out = module / "build/outputs/apk" / flavor / kind
    metadata = out / "output-metadata.json"
    value = json.loads(metadata.read_text())
    if value.get("applicationId") != expected or value.get("variantName") != variant:
        raise ValueError("APK metadata scope mismatch")
    elements = value.get("elements")
    if not isinstance(elements, list) or len(elements) != 1:
        raise ValueError("expected exactly one universal APK")
    name = elements[0].get("outputFile")
    if not isinstance(name, str) or Path(name).name != name or not name.endswith(".apk"):
        raise ValueError("APK output metadata unsafe filename")
    apk = out / name
    if not apk.is_file() or sorted(out.glob("*.apk")) != [apk]:
        raise ValueError("APK output is missing or ambiguous")
    manifests = sorted((module / "build/intermediates/merged_manifest" / variant).rglob("AndroidManifest.xml"))
    if len(manifests) != 1:
        raise ValueError(f"merged manifest count {len(manifests)}, expected 1")
    return apk, manifests[0]

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--app", choices=APPS, required=True)
    parser.add_argument("--variant", choices=VARIANTS, required=True)
    a = parser.parse_args()
    try:
        apk, manifest = resolve(a.root, a.app, a.variant)
        print(apk)
        print(manifest)
    except (ValueError, OSError, KeyError, TypeError) as error:
        print("APK path audit failed:", error, file=sys.stderr)
        sys.exit(1)
