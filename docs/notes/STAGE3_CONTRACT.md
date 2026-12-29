# Notes Stage 3 private read contract (static source evidence)
Source snapshot: aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd, GPL-3.0-only. No actual Apple request, personal data or real account.

| Operation | Source | Static contract |
|---|---|---|
| Discovery | go-core/account.go L58-60; rust-core/crates/icloud-session/src/endpoints.rs | Session webservices.ckdatabasews validated regional HTTPS origin; unavailable means deny. |
| Zones | go-core/notes.go L289-391 | POST /database/1/com.apple.notes/production/private/zones/list JSON {}; require exactly one zone named Notes. |
| Records | go-core/notes.go L393-479 | POST /database/1/com.apple.notes/production/private/records/changes zoneID.zoneName=Notes/resultsLimit=100. |
| Lookup | go-core/notes.go L480-583 | Endpoint statically documented, unused in first-page facade. |
| Projection | go-core/notes.go L591-775, L1056-1070; photos.go L64-68, L156-218 | Folder/Note and PasswordProtectedNote only; optional named parent/folder refs, TitleEncrypted base64 UTF8, TextDataEncrypted compressed protobuf; shared/deleted/trash excluded; protected titles/body never decoded. |
| Plain text | notes_topotext.go L94-121, L251-394 | base64, optional bounded gzip/zlib; protobuf nested bytes fields 2 → 3 → 2. Other fields/runs not interpreted; visibly omit formatting; untrusted URLs displayed only inert text. |

Query: clientBuildNumber and clientMasteringNumber fixed 2508Project51; clientId and dsid exact validated session values; remapEnums/getCurrentSyncToken true. Session-scoped credentials only to exact discovered p<digits>-ckdatabasews.<regional suffix> account origin; no redirects. HTTP 401/403 denied; other non-200 unavailable. No retry.
Bounds: 256 KiB decoded page, 100 records, 32 zones/depth, 64 KiB decompressed note text and 1024-byte title, opaque ID <=256 bytes, <=128 mapped fields, <=1024 fields scanned per protobuf layer. No independent server search; local search only. Missing membership, shared records, unknown records, attachments and deleted items do not publish as notes. Unknown/invalid markup returns unavailable content. MoreComing is presented as partial; no cursor crosses JNI. No persistent note data, no real service proof, no ADP/PCS bypass, write methods, network content, rich links, attachments, tables, drawings, audio, editing or sync.
 
The initial source references show alternative user-specific folder relation records and lookup refresh. Those are not decoded or fetched in this stage; first-page coverage may be incomplete, including when a folder is missing from that page. This is not a full Notes replacement. 
