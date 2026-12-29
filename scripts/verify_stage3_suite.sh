#!/usr/bin/env bash
# Executed in isolated CI only. Do not run against a user device or account.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
: "${ANDROID_HOME:?SDK required}"
: "${STAGE3_DISPOSABLE_CI:?This script requires an isolated account-free emulator}"
test "$STAGE3_DISPOSABLE_CI" = "true"
: "${RUNNER_TEMP:?Isolated CI runner temp required}"
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$RUNNER_TEMP/stage3-gradle}"
apps=(photos drive notes calendar contacts reminders)
variants=(offlineDebug offlineRelease liveDebug liveRelease)
buildtools="$ANDROID_HOME/build-tools/37.0.0"
run_gradle() { ./gradlew -p android-suite --no-daemon --max-workers=2 "$@"; }
# CI checkout is clean. Native output is generated for each exact variant in a separate step.
tasks=(:design:testDebugUnitTest :design:lintDebug :design:assembleDebugAndroidTest :jni-bridge:testDebugUnitTest :jni-bridge:lintDebug :secure-storage:testDebugUnitTest :secure-storage:lintDebug :secure-storage:assembleDebugAndroidTest :app-runtime:testDebugUnitTest :app-runtime:lintDebug)
for app in "${apps[@]}"; do
  tasks+=(":$app:testOfflineDebugUnitTest" ":$app:testLiveDebugUnitTest" ":$app:assembleOfflineDebugAndroidTest")
  for cap in OfflineDebug OfflineRelease LiveDebug LiveRelease; do
    tasks+=(":$app:lint$cap" ":$app:assemble$cap")
  done
done
run_gradle "${tasks[@]}" -Pacloudroid.jni.hostLibDir="$root/rust-core/target/stage3-host-fixture/debug" -Pacloudroid.jni.requireFixtureTest=true
# Verify no empty shared or service JVM test suites.
python3 - <<'PY'
from pathlib import Path
import xml.etree.ElementTree as ET
for app in ('photos','drive','notes','calendar','contacts','reminders','jni-bridge','secure-storage','app-runtime'):
    out=Path('android-suite')/app/'build/test-results'
    cases=[c for p in out.rglob('TEST-*.xml') for c in ET.parse(p).iter('testcase')]
    assert any(not any(c.find(k) is not None for k in ('failure','error','skipped')) for c in cases), f'No executed successful JVM test: {app}'
    assert not any(c.find('failure') is not None or c.find('error') is not None for c in cases), app
    print(f'{app}: {len(cases)} JVM tests; skip count {sum(c.find("skipped") is not None for c in cases)}')
PY
mkdir -p stage3-dist
git rev-parse HEAD > stage3-dist/SOURCE_COMMIT
git rev-parse 'HEAD^{tree}' > stage3-dist/SOURCE_TREE
audit_failed=0
for app in "${apps[@]}"; do
  mkdir -p "stage3-dist/$app" "android-suite/$app/build/reports/stage3"
  for variant in "${variants[@]}"; do
    pathfile="$(mktemp)"
    python3 scripts/stage3_apk_paths.py --app "$app" --variant "$variant" > "$pathfile"
    mapfile -t paths < "$pathfile"
    rm -f "$pathfile"
    test "${#paths[@]}" -eq 2
    apk="${paths[0]}"
    merged="${paths[1]}"
    dep="android-suite/$app/build/reports/stage3/$variant-dependencies.txt"
    run_gradle ":$app:dependencies" --configuration "${variant}RuntimeClasspath" > "$dep"
    echo "Auditing $app/$variant"
    if ! python3 scripts/stage3_apk_audit/audit.py \
      --root "$root" --app "$app" --variant "$variant" --apk "$apk" \
      --source "android-suite/$app/src/main/AndroidManifest.xml" \
      --live-source "android-suite/$app/src/live/AndroidManifest.xml" \
      --merged "$merged" --dependencies "$dep" \
      --aapt2 "$buildtools/aapt2" --apksigner "$buildtools/apksigner" --zipalign "$buildtools/zipalign" \
      > "stage3-dist/$app/$variant-audit.json"; then
      echo "FAILED APK audit $app/$variant" >&2
      audit_failed=1
      continue
    fi
    if [ "$variant" = offlineDebug ]; then
      install -m 0644 "$apk" "stage3-dist/$app/$app-offline-debug.apk"
      cmp "$apk" "stage3-dist/$app/$app-offline-debug.apk"
      (cd "stage3-dist/$app" && sha256sum "$app-offline-debug.apk" > SHA256SUMS)
    fi
  done
done
test "$audit_failed" -eq 0 || { echo "One or more APK audits failed; no device install or APK upload" >&2; exit 1; }
python3 scripts/stage3_dependency_inventory.py --root "$root" --gradle-cache "$GRADLE_USER_HOME/caches/modules-2/files-2.1" --output stage3-dist/dependency-inventory.json
# All six packages installed simultaneously; no personal account and all networking disabled.
timeout 300 adb wait-for-device
timeout 360 bash -c 'until [ "$(adb shell getprop sys.boot_completed | tr -d "\r")" = 1 ]; do sleep 2; done'
adb shell svc wifi disable
adb shell svc data disable
adb shell input keyevent 82
for setting in window_animation_scale transition_animation_scale animator_duration_scale; do
  adb shell settings put global "$setting" 0
done
for app in "${apps[@]}"; do
  id="app.acloudroid.suite.$app"
  adb install -r "stage3-dist/$app/$app-offline-debug.apk"
  adb shell am start -W -n "$id/.MainActivity" | grep -F 'Status: ok'
  adb shell pidof "$id" >/dev/null
  adb shell am force-stop "$id"
done
# Android assigns each independently installed package a distinct UID.
adb shell pm list packages -U > /tmp/stage3-packages.txt
python3 - <<'PY'
import re
from pathlib import Path
apps=('photos','drive','notes','calendar','contacts','reminders')
uids=[]
src=Path('/tmp/stage3-packages.txt').read_text()
for app in apps:
    pattern=r'(?m)^package:app\.acloudroid\.suite\.'+app+r' uid:(\d+)\s*$'
    values=re.findall(pattern,src)
    assert len(values)==1, app
    uids.append(values[0])
assert len(set(uids))==len(apps), 'shared UID found'
print('All six co-installed package IDs have distinct UIDs.')
PY
run_gradle :secure-storage:connectedDebugAndroidTest
for app in "${apps[@]}"; do
  run_gradle ":$app:connectedOfflineDebugAndroidTest"
  python3 - "$app" <<'PY'
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
a=sys.argv[1]
root=Path('android-suite')/a/'build/outputs/androidTest-results'
cases=[c for p in root.rglob('*.xml') for c in ET.parse(p).iter('testcase')]
assert cases, 'instrumentation report absent: '+a
assert any(not any(c.find(k) is not None for k in ('failure','error','skipped')) for c in cases), a
assert not any(c.find('failure') is not None or c.find('error') is not None for c in cases), a
print(f'{a}: {len(cases)} Android runtime tests; skipped {sum(c.find("skipped") is not None for c in cases)}')
PY
done
# Never distribute a rebuilt/resigned APK that differs from audited, installed candidate.
for app in "${apps[@]}"; do
  paths="$(python3 scripts/stage3_apk_paths.py --app "$app" --variant offlineDebug)"
  apk="$(printf '%s\n' "$paths" | sed -n '1p')"
  cmp "$apk" "stage3-dist/$app/$app-offline-debug.apk"
  (cd "stage3-dist/$app" && sha256sum -c SHA256SUMS)
done
