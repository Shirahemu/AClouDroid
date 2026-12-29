#!/usr/bin/env python3
"""Record selected pinned dependencies without absolute paths or secret environment data."""
import argparse
import collections
import hashlib
import json
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from audit_photos_release import parse_gradle_resolved_dependencies

APPS=("photos","drive","notes","calendar","contacts","reminders")
VARIANTS=("offlineDebug","offlineRelease","liveDebug","liveRelease")
COORD=re.compile(r"^[A-Za-z0-9_.+\-]+$")

def cargo_inventory(root):
    proc=subprocess.run(["cargo","metadata","--locked","--format-version","1"],cwd=root/"rust-core",capture_output=True,text=True,check=True,timeout=300)
    data=json.loads(proc.stdout)
    packages=[{"name":p["name"],"version":p["version"],"license":p.get("license"),"source":p.get("source") or "workspace"} for p in data["packages"]]
    for p in packages:
        if not p["license"]:
            raise ValueError("missing Cargo license for "+p["name"])
        if p["source"] not in ("workspace","registry+https://github.com/rust-lang/crates.io-index"):
            raise ValueError("unapproved source for "+p["name"])
    return {"packages":sorted(packages,key=lambda p:(p["name"],p["version"])),"licenseCounts":dict(sorted(collections.Counter(p["license"] for p in packages).items()))}

def pom_evidence(cache,group,artifact,version):
    for item in (group,artifact,version):
        if not COORD.fullmatch(item) or item in (".",".."):
            raise ValueError("unsafe dependency coordinate")
    files=sorted((cache / group / artifact / version).glob("*/*.pom"))
    results=[]
    for p in files:
        raw=p.read_bytes()
        if len(raw)>1_000_000 or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
            raise ValueError("unsafe dependency POM")
        xml=ET.fromstring(raw)
        ns={"p":xml.tag.split("}")[0][1:]} if xml.tag.startswith("{") else {}
        prefix="p:" if ns else ""
        names=[]
        for lic in xml.findall(f"{prefix}licenses/{prefix}license",ns):
            name=lic.findtext(prefix+"name",default="",namespaces=ns)
            if name and len(name)<300: names.append(name.strip())
        results.append({"sha256":hashlib.sha256(raw).hexdigest(),"licenses":sorted(set(names))})
    return results

def gradle_inventory(root,cache):
    result={}
    coords={}
    for app in APPS:
        for variant in VARIANTS:
            report=root/"android-suite"/app/"build/reports/stage3"/f"{variant}-dependencies.txt"
            text=report.read_text()
            if " FAILED" in text:
                raise ValueError(f"unresolved dependency: {app}/{variant}")
            selected,_=parse_gradle_resolved_dependencies(text)
            if not selected:
                raise ValueError(f"empty dependency report: {app}/{variant}")
            items=[]
            for (g,a),vs in sorted(selected.items()):
                for v in sorted(vs):
                    key=f"{g}:{a}:{v}"
                    if key not in coords: coords[key]=pom_evidence(cache,g,a,v)
                    items.append(key)
            result[f"{app}/{variant}"]=items
    return {"resolved":result,"pomEvidence":coords,
      "needsLicenseReview":[k for k,v in coords.items() if not v or not any(p["licenses"] for p in v)],
      "note":"Selected Gradle coordinates and locally cached POM declarations; missing/inherited notices require separate review. Not an asserted legal or complete transitive license certification."}

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--root",type=Path,required=True)
    parser.add_argument("--gradle-cache",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    data={"cargo":cargo_inventory(args.root),"gradle":gradle_inventory(args.root,args.gradle_cache)}
    args.output.write_text(json.dumps(data,sort_keys=True,indent=2)+"\n")
    print(f"Dependency inventory: {len(data['cargo']['packages'])} Cargo packages; {len(data['gradle']['pomEvidence'])} Gradle coordinates; {len(data['gradle']['needsLicenseReview'])} missing direct POM license declarations.")
