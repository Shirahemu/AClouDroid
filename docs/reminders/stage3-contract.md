# Reminders Stage 3 read contract (synthetic only)

Source: GPL-3.0-only fork at aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd.
`go-core/reminders.go:249–268,294–444`: discovery uses session-owned CKDatabaseURL,
private container com.apple.reminders, POST zones/list and records/changes; request
body {}, then zoneID (Reminders and optional ownerRecordName), resultsLimit 100,
optional syncToken. Query clientBuildNumber/clientMasteringNumber=2508Project51,
clientId,dsid,remapEnums/getCurrentSyncToken=true. Shared scope, lookup, urgent
alarm hydration, asset URLs and write paths excluded. Common transport alone
resolves endpoint, headers, cookies, region, retries and cancellation. No raw
URL/DSID from UI. The validated synthetic read is not proof of live authorization.

`go-core/notes.go:257–288`, `go-core/photos.go:64–67,207–216`: response records,
recordName, recordType, deleted and maps of {type,value}; syncToken/moreComing.
`reminders.go:739–770,826–904`: List Name, IsGroup, ParentList, ReminderIDs;
Reminder List, TitleDocument, NotesDocument, Completed, CompletionDate, AllDay,
DueDate, TimeZone, Priority, RecurrenceRuleIDs. Existing Go helpers coerce missing
numeric fields to zero; new adapter rejects missing required status and malformed
fields. IDs remain opaque complete names, no slash-based normalization. Deleted
tombstones never published; inconsistent membership or cyclic group graph rejects
whole snapshot. Account and other metadata are not displayed or hydrated.

`ReminderAlarmTimeResolver.kt:114–126,172–178`: legacy all-day value represented
as a UTC civil date, not a viewer-zone midnight. Strict subset accepts only exact
UTC-day boundary; timed due is epoch milliseconds and optional zone display
metadata (no invented floating time). Due absent or zero is undated as in legacy;
completed without timestamp retains completed status. Recurrence recognized only
as unsupported metadata. Unknown dates/priority/status fail closed.

TitleDocument/NotesDocument legacy conversion uses GZIP/ZLIB/topotext or a plain
UTF-8 fallback in `reminders.go:771–785`. Synthetic fixture uses explicit raw
base64 printable UTF-8 fallback. Compressed/structured or encrypted unresolved
documents reject with Unsupported; no decryption workaround or real Apple data.

Caps: 1 MiB cumulative response, 4 pages, 100 records/page, 400 records total;
bounded 256-byte IDs, 1024-byte tokens, 4096-byte display text, strict scalar flags,
no duplicate IDs/tokens or partial publication. A successful read is atomic only
after all pages and memberships validate. A3/A1 lifecycle owns expiry/generation,
read admission, cancellation and before-publication authority. No production
route constructed here; live not verified/enabled. Future read test must use
disposable account and require separate explicit approval.
