#!/usr/bin/env bash
# Reproducible Android build, audit, signature verify, and instrumentation smoke pipeline
# for the independent AClouDroid :photos application module (arm64-v8a + x86_64).
# Compatible with macOS system Bash 3.2 and GNU Bash 5+ under `set -euo pipefail`.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GRADLE_EXTRA_ARGS=()
if [[ "${ENABLE_DEPENDENCY_LOCKING:-false}" == "true" ]]; then
  GRADLE_EXTRA_ARGS+=("-PenableDependencyLocking=true")
fi

run_gradle() {
  if [[ ${#GRADLE_EXTRA_ARGS[@]} -gt 0 ]]; then
    ./gradlew -p android-suite --no-daemon --max-workers=1 "${GRADLE_EXTRA_ARGS[@]}" "$@"
  else
    ./gradlew -p android-suite --no-daemon --max-workers=1 "$@"
  fi
}

echo "==> [1/6] Running source, toolchain, dependency, privacy, and secret audit"
python3 scripts/audit_photos_release.py --repo-root "$ROOT_DIR"

echo "==> [2/6] Running unit tests (offlineDebug + liveDebug, including shared offlineRelease/liveRelease contract tests)"
run_gradle \
  :photos:testOfflineDebugUnitTest \
  :photos:testLiveDebugUnitTest

echo "==> [3/6] Running Android lint across all flavors and build types"
run_gradle \
  :photos:lintOfflineDebug \
  :photos:lintOfflineRelease \
  :photos:lintLiveDebug \
  :photos:lintLiveRelease

echo "==> [4/6] Assembling offline & live APKs and offlineDebug instrumentation test APK"
run_gradle \
  :photos:assembleOfflineDebug \
  :photos:assembleOfflineRelease \
  :photos:assembleLiveDebug \
  :photos:assembleLiveRelease \
  :photos:assembleOfflineDebugAndroidTest

OFFLINE_MANIFEST="$(find android-suite/photos/build/intermediates/merged_manifest/offlineRelease -name AndroidManifest.xml | head -n 1)"
LIVE_MANIFEST="$(find android-suite/photos/build/intermediates/merged_manifest/liveRelease -name AndroidManifest.xml | head -n 1)"
OFFLINE_DEBUG_MANIFEST="$(find android-suite/photos/build/intermediates/merged_manifest/offlineDebug -name AndroidManifest.xml | head -n 1)"
LIVE_DEBUG_MANIFEST="$(find android-suite/photos/build/intermediates/merged_manifest/liveDebug -name AndroidManifest.xml | head -n 1)"
OFFLINE_DEBUG_APK="$(find android-suite/photos/build/outputs/apk/offline/debug -name '*.apk' | head -n 1)"
LIVE_DEBUG_APK="$(find android-suite/photos/build/outputs/apk/live/debug -name '*.apk' | head -n 1)"
OFFLINE_RELEASE_APK="$(find android-suite/photos/build/outputs/apk/offline/release -name '*.apk' | head -n 1)"
LIVE_RELEASE_APK="$(find android-suite/photos/build/outputs/apk/live/release -name '*.apk' | head -n 1)"

echo "==> [5/6] Generating resolved dependency report and auditing merged/packaged manifests, ABI/ELF64, 16KB ZIP alignment, and debug APK signatures"
DEP_REPORT="android-suite/photos/build/reports/offlineReleaseRuntimeClasspath.txt"
mkdir -p "$(dirname "$DEP_REPORT")"
run_gradle :photos:dependencies --configuration offlineReleaseRuntimeClasspath > "$DEP_REPORT"

AUDIT_ARGS=(
  --repo-root "$ROOT_DIR"
  --dependency-report "$DEP_REPORT"
  --offline-manifest "$OFFLINE_MANIFEST"
  --live-manifest "$LIVE_MANIFEST"
  --offline-debug-manifest "$OFFLINE_DEBUG_MANIFEST"
  --live-debug-manifest "$LIVE_DEBUG_MANIFEST"
  --apk "$OFFLINE_DEBUG_APK"
  --apk "$LIVE_DEBUG_APK"
  --apk "$OFFLINE_RELEASE_APK"
  --apk "$LIVE_RELEASE_APK"
)
if [[ "${REQUIRE_NATIVE_LIBS:-false}" == "true" ]]; then
  AUDIT_ARGS+=(--require-native-libs)
fi
if [[ "${REQUIRE_JNI_SYMBOLS:-false}" == "true" ]]; then
  AUDIT_ARGS+=(--require-jni-symbols)
fi
python3 scripts/audit_photos_release.py "${AUDIT_ARGS[@]}"

# Verify debug APK signatures (and release APKs when signed via release signing config).
python3 scripts/audit_photos_release.py \
  --repo-root "$ROOT_DIR" \
  --apk "$OFFLINE_DEBUG_APK" \
  --apk "$LIVE_DEBUG_APK" \
  --verify-signature

if [[ "${VERIFY_RELEASE_SIGNATURE:-false}" == "true" ]]; then
  python3 scripts/audit_photos_release.py \
    --repo-root "$ROOT_DIR" \
    --apk "$OFFLINE_RELEASE_APK" \
    --apk "$LIVE_RELEASE_APK" \
    --verify-signature
fi

echo "==> [6/6] Instrumentation smoke tests (offlineDebug)"
if command -v adb >/dev/null 2>&1 && adb devices | awk 'NR>1 && $2=="device" {found=1} END {exit !found}'; then
  run_gradle :photos:connectedOfflineDebugAndroidTest
else
  echo "No Android emulator/device attached; instrumentation smoke APK was compiled via :photos:assembleOfflineDebugAndroidTest."
fi
