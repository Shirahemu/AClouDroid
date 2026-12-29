# AClouDroid Notes: offline preview

Independent Android application (`app.acloudroid.suite.notes`, minSdk 29).
Lists three invented notes. Filter by folder, search titles and plain-text bodies,
open a note, and return. English Material 3 UI uses the shared SuiteTheme.
There are no credentials, account picker, database, cross-app intents, persistence,
network permissions, attachment fetching, WebViews, mutations, or telemetry.

Legacy `NotesEntities.kt` documents folder, title and plainText fields as well as
locked/deleted/shared records. This is not an Apple wire schema. Only packaged
examples are supported; real, locked, trashed, shared and rich content are not
imported. No external input reaches the parser. Rust owns the synthetic projection;
CI checks its exported bytes against the Android resource. The application is pure
Kotlin on-device (no .so, hence ABI-independent); it is **not** connected to the
Photos-specific JNI/staging or any shared account. Future runtime/native integration
requires a separate reviewed Notes read-only contract and app-isolated storage/keys.
The domain rejects the live source without allocating a session.

Verification: see `.github/workflows/notes-offline.yml`; to run the UI test on a
disposable, signed-out emulator: `./gradlew -p android-suite :notes:connectedDebugAndroidTest`.
The CI debug APK, if produced, is a sample preview, not signed for production.
