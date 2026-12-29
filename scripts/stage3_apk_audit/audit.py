#!/usr/bin/env python3
"""Fail-closed six app package audit; delegates accepted manifest and ELF checks.

Invoked as one fresh process per package. Never deletes or rewrites APKs.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import struct
import sys
import zipfile

APPS = ("photos","drive","notes","calendar","contacts","reminders")
VARIANTS = ("offlineDebug","offlineRelease","liveDebug","liveRelease")
ABIS = {"arm64-v8a","x86_64"}
LIB = "libicloud_jni.so"
OPTIONAL_LIB = "libandroidx.graphics.path.so"
# Official Google Maven AAR re-downloaded and byte checked against #16 CI:
# https://dl.google.com/dl/android/maven2/androidx/graphics/graphics-path/1.0.1/graphics-path-1.0.1.aar
GRAPHICS_VERSION = "1.0.1"
GRAPHICS_AAR_SHA = "8ca4032b6d79b351f0b59ad4b580eddbb9423e1652f7c958830687f1eee2ec03"
GRAPHICS_ELF_SHA = {
    "arm64-v8a":"41e9a793c43a0f4fddb19e33f346bace464f30f888ba7b9eaf96294ea115bfb6",
    "x86_64":"4e56c996f13670e70082658de7880c4020eabf4f25e43387f88ed78a713fc9f0",
}
NS = "{http://schemas.android.com/apk/res/android}"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def checked_tool(args):
    result=subprocess.run([str(x) for x in args],capture_output=True,text=True,check=False,timeout=120)
    require(result.returncode == 0,"tool check failed: "+Path(args[0]).name)
    return result.stdout

def load_existing(root,app):
    spec=importlib.util.spec_from_file_location("accepted_audit",root/"scripts/audit_photos_release.py")
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    pkg=f"app.acloudroid.suite.{app}"
    module.LAUNCHER_ACTIVITY_FQCN=pkg+".MainActivity"
    module.EXPECTED_PACKAGE_BY_FLAVOR={"offline":pkg,"live":pkg+".live"}
    return module

def check_binary_xml(raw):
    require(len(raw)>=8 and struct.unpack_from("<HHI",raw)==(3,8,len(raw)), "invalid binary XML header")
    pos=8
    depth=0
    roots=0
    while pos<len(raw):
        require(pos+8<=len(raw),"truncated XML chunk")
        typ,header,size=struct.unpack_from("<HHI",raw,pos)
        require(8<=header<=size and pos+size<=len(raw) and size%4==0,"invalid XML chunk")
        if typ==0x102:
            roots+=int(depth==0)
            depth+=1
        elif typ==0x103:
            depth-=1
            require(depth>=0,"unbalanced XML")
        pos+=size
    require(depth==0 and roots==1,"incomplete/multiple XML root")

def check_entries(z):
    entries=z.infolist()
    names=[i.filename for i in entries]
    require(len(names)==len(set(names)), "duplicate ZIP entry")
    require(names.count("AndroidManifest.xml")==1,"missing/duplicate binary manifest")
    require(all(not n.startswith("/") and ".." not in n.split("/") and "\\" not in n for n in names),"unsafe ZIP path")
    return entries

def check_native(z,apk,old,entries):
    seen=set()
    with apk.open("rb") as raw:
        for entry in entries:
            if not entry.filename.startswith("lib/"):
                continue
            pieces=entry.filename.split("/")
            require(len(pieces)==3 and pieces[1] in ABIS,"unknown native ABI")
            _,abi,name=pieces
            require(name in {LIB,OPTIONAL_LIB},"unknown native library")
            seen.add((abi,name))
            require(entry.compress_type==zipfile.ZIP_STORED,"compressed native library")
            pos=old._zip_entry_data_offset(raw,entry)
            require(pos is not None and pos%16384==0,"misaligned native ZIP entry")
            data=z.read(entry)
            errors=old.verify_elf64_bytes(data,abi,entry.filename,False)
            require(not errors,"invalid ELF: "+"; ".join(errors))
            if name==LIB:
                symbols=old.parse_elf64_exported_symbols(data)
                require("JNI_OnLoad" in symbols or any(s.startswith("Java_app_acloudroid_suite_jnibridge_JniNativeTransport_") for s in symbols),"missing common JNI entrypoint")
                require(not any("ReminderNative" in s for s in symbols),"duplicate fixture bridge")
    require(all((abi,LIB) in seen for abi in ABIS),"common JNI missing ABI")
    require({n for a,n in seen if a=="x86_64"}=={n for a,n in seen if a=="arm64-v8a"},"ABI library mismatch")
    return any(n==OPTIONAL_LIB for _,n in seen)

def backup_check(xml, extraction):
    import xml.etree.ElementTree as ET
    root=ET.fromstring(xml)
    require(root.tag==("data-extraction-rules" if extraction else "full-backup-content"),"wrong backup document")
    domains={"root","file","database","sharedpref","external"}
    expected=[root] if not extraction else [root.find("cloud-backup"),root.find("device-transfer")]
    if extraction: require(len(root)==2,"unknown extraction rule")
    for group in expected:
        require(group is not None,"missing backup exclusion scope")
        require(all(e.tag=="exclude" and e.get("path")=="." and set(e.attrib)=={"domain","path"} for e in group),"weak backup rules")
        require(domains <= {e.get("domain") for e in group},"incomplete backup exclusions")

def resolve_xml_resource(resources,ref, explicit=None):
    """Resolve exactly one file for this compiled XML resource; no guessed names."""
    require(re.fullmatch(r"0x[0-9a-f]{8}",ref),"invalid compiled XML resource reference")
    blocks=re.split(r"(?m)^\s*resource\s+",resources)
    matches=[]
    for block in blocks[1:]:
        first,*values=block.splitlines()
        if re.search(r"^"+re.escape(ref)+r"\b",first.lower()):
            require(re.search(r"\bxml/[^\s]+",first),"referenced resource is not XML")
            matches.append(values)
    require(len(matches)==1,"missing or ambiguous XML resource ID")
    values=matches[0]
    files=[]
    for line in values:
        if "(file)" not in line:
            # Config aliases, references, unknown formats are not evidence of an actual file.
            require(not line.strip() or line.lstrip().startswith(("spec ","#","package ","type ")),
                    "unresolved XML resource configuration")
            continue
        found=re.search(r"\(file\)\s+([^\s]+)(?:\s|$)",line)
        require(found is not None,"unparseable XML file value")
        files.append(found.group(1))
    require(len(set(files))==1,"missing or ambiguous compiled XML file")
    path=files[0]
    require(not path.startswith("/") and ".." not in path.split("/") and "\\" not in path and path.endswith(".xml"),"invalid compiled XML path")
    require(explicit is None or explicit==path,"explicit backup resource path mismatch")
    return path

def resource_path_matches(resources,ref,path):
    try:
        return resolve_xml_resource(resources,ref,path)==path
    except ValueError:
        return False

def graphics_provenance(z, old, dependencies, aar):
    resolved,_=old.parse_gradle_resolved_dependencies(dependencies.read_text(encoding="utf-8"))
    require(resolved.get(("androidx.graphics","graphics-path"))=={GRAPHICS_VERSION},"graphics-path coordinate drift")
    if aar is None:
        cache=os.environ.get("GRADLE_USER_HOME")
        require(bool(cache),"graphics-path AAR required (--graphics-aar or explicit GRADLE_USER_HOME)")
        candidates=list((Path(cache)/"caches/modules-2/files-2.1/androidx.graphics/graphics-path"/GRAPHICS_VERSION).glob("*/graphics-path-1.0.1.aar"))
        require(len(candidates)==1,"missing/ambiguous pinned cached graphics AAR")
        aar=candidates[0]
    require(aar.is_file() and aar.stat().st_size<32*1024*1024,"invalid graphics AAR")
    require(hashlib.sha256(aar.read_bytes()).hexdigest()==GRAPHICS_AAR_SHA,"graphics AAR SHA256 mismatch")
    with zipfile.ZipFile(aar) as source:
        names=source.namelist()
        require(len(names)==len(set(names)),"duplicate AAR entry")
        for abi,digest in GRAPHICS_ELF_SHA.items():
            reference=source.read(f"jni/{abi}/{OPTIONAL_LIB}")
            packaged=z.read(f"lib/{abi}/{OPTIONAL_LIB}")
            require(hashlib.sha256(reference).hexdigest()==digest and packaged==reference,"graphics ELF differs from official pinned AAR")

# Concrete offlineDebug-only implementation names from the six source sets.
# Do not reject the harmless common UI flag/getter isDebugFixtureBackend.
FIXTURE_IMPLEMENTATIONS = (
    b"SyntheticDebugPhotosBackend", b"NativePreviewPhotosBackend", b"SyntheticPngEncoder",
    b"SyntheticDebugDriveBackend", b"ScopedNativeDriveBackend",
    b"NativeCalendarGateway", b"NativeContactsGateway", b"SharedDemo",
)
# These values are exact synthetic auth/data markers in the cfg(stage3-fixture)
# transport. The common bridge API may exist in production but not these bytes.
FIXTURE_PAYLOADS = (
    b"reminders_fixture", b"synthetic-owner", b"fixture-auth", b"fixture-hsa",
    b"fixture-pcs", b"fixture-scnt", b"fixture-sid", b"fixture-token",
    b"fixture-trust", b"CAL-STUDIO", b"SYNTH-FOLDER-0001",
)
FIXTURE_ASSETS={"assets/contacts.tsv"}

def fixture_scan(z, entries, app="unknown", variant="non-demo"):
    for entry in entries:
        require(entry.filename not in FIXTURE_ASSETS,
                f"{app}/{variant}: fixture asset in {entry.filename}")
        if entry.filename.endswith((".dex",".so")) or entry.filename.startswith("assets/"):
            value=z.read(entry)
            for marker in FIXTURE_IMPLEMENTATIONS + FIXTURE_PAYLOADS:
                require(marker not in value,f"{app}/{variant}: fixture marker {marker.decode('ascii')} in {entry.filename}")

def run(a):
    require(a.apk.stat().st_size<512*1024*1024,"APK exceeds audit size bound")
    old=load_existing(a.root,a.app)
    flavor="offline" if a.variant.startswith("offline") else "live"
    debug=a.variant.endswith("Debug")
    mode="merged-debug" if debug else "merged-release"
    for path,f,m in [(a.source,"offline","source"),(a.live_source,"live","source"),(a.merged,flavor,mode)]:
        errors=old.audit_manifest_xml(path.read_bytes(),path.name,f,m)
        require(not errors,"; ".join(errors))
    dep_errors=old.audit_resolved_dependency_report(a.dependencies)
    require(not dep_errors,"; ".join(dep_errors))
    with zipfile.ZipFile(a.apk) as z:
        entries=check_entries(z)
        raw=z.read("AndroidManifest.xml")
        check_binary_xml(raw)
        errors=old.audit_manifest_xml(raw,"binary manifest",flavor,mode)
        require(not errors,"; ".join(errors))
        manifest=old.parse_manifest_bytes(raw)
        app=manifest.find("application")
        require(app is not None,"application absent")
        require(manifest.get(NS+"compileSdkVersion")=="37","compileSdk not pinned")
        require(app.get(NS+"theme") is not None,"theme absent")
        if check_native(z,a.apk,old,entries):
            graphics_provenance(z,old,a.dependencies,a.graphics_aar)
        # Resource path inputs MUST refer to resources actually referenced by AXML.
        # Resolve numerical references using aapt2 dump resources, not caller assumptions.
        resources=checked_tool([a.aapt2,"dump","resources",a.apk])
        for attr,path,extraction in (("fullBackupContent",a.backup,False),("dataExtractionRules",a.extraction,True)):
            ref=app.get(NS+attr,"")
            resource_id=ref.lower().lstrip("@")
            require(re.fullmatch(r"0x[0-9a-f]{8}",resource_id),"invalid compiled backup reference")
            path=resolve_xml_resource(resources,resource_id,path)
            require(path in z.namelist(),"compiled backup XML missing")
            compiled=z.read(path)
            check_binary_xml(compiled)
            check=old.parse_manifest_bytes(compiled)
            import xml.etree.ElementTree as ET
            backup_check(ET.tostring(check,encoding="utf-8"),extraction)
        if not (flavor=="offline" and debug):
            fixture_scan(z,entries,a.app,a.variant)
    checked_tool([a.zipalign,"-c","-P","16","-v","4",a.apk])
    signature=None
    if debug:
        output=checked_tool([a.apksigner,"verify","--verbose","--print-certs",a.apk])
        require(re.search(r"Verified using v[23].*:\s*true",output),"no v2/v3 signature")
        matches=re.findall(r"certificate SHA-256 digest:\s*([a-fA-F0-9]{64})",output)
        require(len(matches)==1,"missing or multiple signer digests")
        signature=matches[0].lower()
    else:
        # Release artifact must be genuinely unsigned, not just skip verification.
        raw=a.apk.read_bytes()
        require(b"APK Sig Block 42" not in raw,"unexpected APK signing block in unsigned release")
        with zipfile.ZipFile(a.apk) as z:
            require(not any(re.fullmatch(r"META-INF/[^/]+\.(SF|RSA|DSA|EC)",n,re.I) for n in z.namelist()),"unexpected JAR signer in unsigned release")
    return {"app":a.app,"variant":a.variant,"apkSha256":hashlib.sha256(a.apk.read_bytes()).hexdigest(),"signerSha256":signature}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--app",choices=APPS,required=True)
    p.add_argument("--variant",choices=VARIANTS,required=True)
    for name in ("root","apk","source","live-source","merged","dependencies","aapt2","apksigner","zipalign"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--backup")
    p.add_argument("--extraction")
    p.add_argument("--graphics-aar",type=Path)
    a=p.parse_args()
    try:
        print(json.dumps(run(a),sort_keys=True))
    except (ValueError,OSError,zipfile.BadZipFile,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        print("AUDIT FAILED: "+str(exc),file=sys.stderr)
        return 1
    return 0
if __name__=="__main__":
    sys.exit(main())
