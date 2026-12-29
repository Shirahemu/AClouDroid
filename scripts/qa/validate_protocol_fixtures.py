#!/usr/bin/env python3
"""Run actual locked service decoder tests, bounded and fail-closed.
No service calls, fixture downloads, build script substitutions or log scraping.
"""
import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SERVICES = ("photos", "drive", "notes", "calendar", "contacts", "reminders")

def run(argv, cwd):
    print("QA:", " ".join(argv), flush=True)
    subprocess.run(argv, cwd=cwd, check=True, timeout=600)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", choices=SERVICES, action="append")
    args = parser.parse_args()
    selected = tuple(dict.fromkeys(args.service or SERVICES))
    for service in selected:
        run(["cargo", "test", "--locked", "-p", f"icloud-{service}"], ROOT / "rust-core")
        if service == "drive":
            run([sys.executable, "docs/drive/validate_fixtures.py"], ROOT)
            run([sys.executable, "-m", "unittest", "discover", "-s", "docs/drive", "-p", "test_*.py"], ROOT)
    print("Completed service decoder test commands: " + ", ".join(selected))
    print("Not a runtime, transport, live service or APK proof.")

if __name__ == "__main__":
    main()
