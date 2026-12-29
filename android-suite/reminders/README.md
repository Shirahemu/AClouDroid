# Reminders (offline preview)

Independent package `app.acloudroid.suite.reminders`, minSdk 29. The real launcher
opens a read-only synthetic catalog; no sign-in, remote requests, reminders editing,
alarms, sync, background jobs, notifications, cache or shared account state.
No real Apple or Android personal data are fixtures. Separate UID, no backup,
no network permission. The UI uses the shared Material You design system.

The safe Rust crate owns the synthetic catalog: list/group IDs, status, and due
type/value. A small **fixture-only**, primitive JNI interface returns bounded
metadata. No credentials, bytes from Apple, raw pointers to application data
or strings cross it. Kotlin localizes titles and presentation, searches displayed
titles, and intersects status, list and group filters. All-day dates are civil
dates; timed deadlines are UTC instants displayed with the local UTC offset,
including both instances of a repeated DST hour. No deadline is synthesized
for an undated reminder. A missing library or invalid frame is an unavailable
screen; it never triggers network access.

## Reproduce

Install the workspace-pinned Rust toolchain and its two targets from `rust-core`
(`rustup target add aarch64-linux-android x86_64-linux-android`).
Use the suite JDK/SDK and NDK `27.2.12479018`, then:

    cd rust-core && cargo test --locked -p icloud-reminders && cd ..
    ./gradlew -p android-suite :reminders:testDebugUnitTest :reminders:lintDebug :reminders:assembleDebug :reminders:assembleRelease
    ./gradlew -p android-suite :reminders:connectedDebugAndroidTest

The Gradle build compiles both native libraries directly from the crate and JNI
adapter. It does not download prebuilts. Reminders CI inspects the actual APK
manifest, both ELF machine headers and debug signature, emits SHA-256, then
runs the launcher/search instrumentation test on a blank x86_64 emulator.
The release output is intentionally unsigned; debug signing is not a production
release. Host JVM/JNI tests are not an Android install or a device test.

## Live integration intentionally absent

The legacy `go-core/reminders.go` record definitions and Android reminder
entities distinguish list membership, groups, completion and deadline types.
They are reference material, not proof of a production Rust protocol. Nothing
imports the old write, alarm or sync paths, decrypts records, or invents a
service endpoint. A future live implementation requires a separately reviewed
read-only protocol, audited per-installation session/Keystore/transport lifecycle
and owner-bound JNI. This synthetic interface is not a shared authentication
API or a workaround for signing in. No integration/merge is implied.
