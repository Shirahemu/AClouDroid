# AClouDroid Notes — Stage 3

Private read-only Notes metadata/page contract from pinned legacy source.
Four flavors: offlineDebug contains an explicit synthetic session path through shared native bridge and app-specific secure storage. offlineRelease and both live variants are disconnected. No real Apple request or credentials or cloud mutation. See docs/notes/STAGE3_CONTRACT.md for exact partial support.

Native libraries supplied by root's pinned build script in build/generated/notes-jni/<variant>/<ABI>/libicloud_jni.so. Shared JNI dispatch and storage APIs require A1/A2 integration; validate on the final combined candidate. 
