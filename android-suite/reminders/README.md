# Reminders Stage 3

Read-only private-zone snapshot and loaded title/group/list/status filters, civil
or instant due dates, detail and optional notes. Synthetic offlineDebug opens
an explicit sample via common JNI and per-app secure storage; offlineRelease and
live are disconnected. No real Apple account, request, content writes, alarm,
notification, shared provider, sync or plaintext persistence.

See [read contract](../../docs/reminders/stage3-contract.md) for evidence and
limitations. Build native binaries using the common integration build script,
with each variant in `build/generated/reminders-jni/<variant>/<ABI>/` and only
offlineDebug fixture-enabled. Previous service-local JNI has been removed.

The old Stage 2 Reminders workflow targeting plain Debug/Release must be replaced
by Jane's shared four-variant pipeline. Required proof: exact candidate Rust +
JVM tests, actual clean offlineDebug emulator launcher/read/cleanup/recreation,
all four APKs source/merged/packaged audit, no fixture in live/release. Do not
claim runtime or live compatibility from local tests.
