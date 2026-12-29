#!/usr/bin/env python3
"""Fail-closed six app package audit; delegates accepted manifest and ELF checks.

Invoked as one fresh process per package. Never deletes or rewrites APKs.
"""
import argparse
import hashlib
import importlib.util
import json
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

def resource_path_matches(resources,ref,path):
    name=Path(path).stem
    # aapt2: "resource 0x... xml/foo", followed by config value lines.
    blocks=re.split(r"(?m)^\s*resource\s+",resources)
    for block in blocks[1:]:
        first,*values=block.splitlines()
        if re.search(r"^"+re.escape(ref)+r"\b",first.lower()) and re.search(r"\bxml/"+re.escape(name)+r"\b",first):
            return any(re.search(r"(?<![\w/])"+re.escape(path)+r"(?![\w./])",v) for v in values)
    # Shrunk paths may not preserve basename; match resource ID + physical path,
    # not just any XML in the ZIP.
    for block in blocks[1:]:
        first,*values=block.splitlines()
        if re.search(r"^"+re.escape(ref)+r"\b",first.lower()) and re.search(r"\bxml/[^\s]+",first):
            return any(re.search(r"(?<![\w/])"+re.escape(path)+r"(?![\w./])",v) for v in values)
    return False

def fixture_scan(z, entries):
    markers=(b"reminders_fixture",b"SyntheticDebug",b"FixtureBackend",b"synthetic-owner",b"SharedDemo")
    for entry in entries:
        if entry.filename.endswith((".dex",".so")) or entry.filename.startswith("assets/"):
            value=z.read(entry)
            require(not any(m in value for m in markers),"fixture marker in non-demo variant")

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
        check_native(z,a.apk,old,entries)
        # Resource path inputs MUST refer to resources actually referenced by AXML.
        # Resolve numerical references using aapt2 dump resources, not caller assumptions.
        resources=checked_tool([a.aapt2,"dump","resources",a.apk])
        for attr,path,extraction in (("fullBackupContent",a.backup,False),("dataExtractionRules",a.extraction,True)):
            ref=app.get(NS+attr,"")
            resource_id=ref.lower().lstrip("@")
            require(re.fullmatch(r"0x[0-9a-f]{8}",resource_id),"invalid compiled backup reference")
            require(resource_path_matches(resources,resource_id,path),"backup resource reference mismatch")
            require(path in z.namelist(),"compiled backup XML missing")
            compiled=z.read(path)
            check_binary_xml(compiled)
            check=old.parse_manifest_bytes(compiled)
            import xml.etree.ElementTree as ET
            backup_check(ET.tostring(check,encoding="utf-8"),extraction)
        if not (flavor=="offline" and debug):
            fixture_scan(z,entries)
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
    p.add_argument("--backup",required=True)
    p.add_argument("--extraction",required=True)
    a=p.parse_args()
    try:
        print(json.dumps(run(a),sort_keys=True))
    except (ValueError,OSError,zipfile.BadZipFile,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
        print("AUDIT FAILED: "+str(exc),file=sys.stderr)
        return 1
    return 0
if __name__=="__main__":
    sys.exit(main())
