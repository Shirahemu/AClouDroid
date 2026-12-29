# Common Stage 3 APK package audit

One fresh Python invocation per app/variant; uses existing independently tested
Photos verifier for narrow manifest / dependency / ELF rules without changing
it. Extra requirements apply to every app: explicit variant and exact paths,
duplicate ZIP rejection, common JNI per ABI, optional known AndroidX graphics
library, compiled referenced backup XML, release fixture marker scan, APK
signature and zipalign via pinned Android Build Tools. Reports sanitized JSON,
including APK digest and debug signer fingerprint. A passing artifact audit is
not proof of runtime or live service safety.

Required tools: Python 3, exact Android Build Tools 37.0.0 (aapt2, zipalign,
apksigner), SDK and source paths of candidate. Run from candidate checkout:

    python3 -B -m unittest discover -s scripts/stage3_apk_audit -p 'test_audit.py' -v

Root CI patch proposal (Jane owns final workflow): matrix app in
photos/drive/notes/calendar/contacts/reminders, variant in
offlineDebug/offlineRelease/liveDebug/liveRelease. Build all explicit tasks
including lint and tests; run common JNI + secure-storage runtime. For each
app/variant, locate exactly one fresh APK and one merged manifest using Gradle
artifact metadata; fail on missing/ambiguous. Do not find-first stale artifacts.
Capture dependency resolution with :app:dependencies --configuration
<variant>RuntimeClasspath. Example invocation (shell variables from exact
Gradle output metadata, never user-supplied paths):

    python3 scripts/stage3_apk_audit/audit.py \
      --root "$PWD" --app "$app" --variant "$variant" \
      --apk "$apk" --source "android-suite/$app/src/main/AndroidManifest.xml" \
      --live-source "android-suite/$app/src/live/AndroidManifest.xml" \
      --merged "$merged" --dependencies "$resolved" \
      --backup "$compiled_backup_entry" --extraction "$compiled_extraction_entry" \
      --aapt2 "$ANDROID_HOME/build-tools/37.0.0/aapt2" \
      --apksigner "$ANDROID_HOME/build-tools/37.0.0/apksigner" \
      --zipalign "$ANDROID_HOME/build-tools/37.0.0/zipalign"

Compiled paths must resolve from APK resource table (including resource-shrunk
paths); audit verifies actual resource ID reference and packaged entry. Do not
waive failures if a module uses a different packaging layout. Strict allowlist
provenance remains the exact accepted Photos coordinates; if independent
dependency report disagrees, review and add a narrow explicit evidence-backed
exception or align dependency versions. Never blanket-skip checks.

Use one clean runner for six app co-install offlineDebug, confirm exact SHA256
before install and after packaging, exercise actual launch and synthetic reads,
logout/restart, and non-shared state. Upload only offlineDebug APK + checksums
and sanitized JSON. No release signing or live publication. Include Cargo
locked dependency provenance/license and Gradle resolved tree summary; existing
dependency audit checks critical coordinates, not full license SBOM.

Fixture token scan is defense in depth, not a proof of absence of every fixture
under R8/native stripping. Source-set/dependency and runtime negative gates
remain mandatory; use exact offlineDebug-only synthetic source/native feature
and prove absence by release/live test, not merely string scan.
