"""Verify all APK native code against the official AndroidX graphics-path AAR."""
import hashlib
import io
import os
from pathlib import Path
import re
import struct
import sys
import urllib.request
import zipfile

NAME = "libandroidx.graphics.path.so"
MACHINES = {"arm64-v8a": 183, "x86_64": 62}
REPO = "https://dl.google.com/dl/android/maven2/androidx/graphics"
cache = Path(os.environ.get("GRADLE_USER_HOME", str(Path.home() / ".gradle")))
cache /= "caches/modules-2/files-2.1/androidx.graphics"
with zipfile.ZipFile(sys.argv[1]) as apk:
    names = [s for s in apk.namelist() if s.startswith("lib/")]
    expected = {f"lib/{abi}/{NAME}" for abi in MACHINES}
    assert set(names) == expected and len(names) == len(expected), names
    packaged = {abi: apk.read(f"lib/{abi}/{NAME}") for abi in MACHINES}

# Only fixed Google Maven origin and the exact official graphics-path coordinate.
# Do not trust binaries merely because an APK entry has a familiar name.
matched = False
for module in ["graphics-path", "graphics-path-android"]:
    for aar in (cache / module).glob("*/*/*.aar"):
        version = aar.parent.parent.name
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?", version):
            continue
        if aar.name != f"{module}-{version}.aar":
            continue
        with zipfile.ZipFile(aar) as source:
            if any(f"jni/{arch}/{NAME}" not in source.namelist() or
                   source.read(f"jni/{arch}/{NAME}") != data for arch, data in packaged.items()):
                continue
        url = f"{REPO}/{module}/{version}/{aar.name}"
        with urllib.request.urlopen(url, timeout=45) as res:
            official = res.read(32 * 1024 * 1024)
        assert hashlib.sha256(official).digest() == hashlib.sha256(aar.read_bytes()).digest()
        print(f"Verified byte-identical payloads from {url}; AAR SHA256={hashlib.sha256(official).hexdigest()}")
        matched = True
assert matched, "No byte-identical official graphics-path AAR in resolved Gradle dependencies"
for arch, data in packaged.items():
    assert data[:6] == b"\x7fELF\x02\x01"
    assert struct.unpack_from("<H", data, 18)[0] == MACHINES[arch], arch
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    assert size == 56 and count
    loads = 0
    for i in range(count):
        h = offset + i * size
        if struct.unpack_from("<I", data, h)[0] == 1:
            loads += 1
            align = struct.unpack_from("<Q", data, h + 48)[0]
            assert align >= 16384 and align & (align - 1) == 0, (arch, align)
    assert loads
    print(f"{arch} ELF64 verified; SHA256={hashlib.sha256(data).hexdigest()}")
