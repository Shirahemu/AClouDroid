# Scope freeze v1 (Stage 3)
ServiceRead metadata operation table (static evidence aabb7bd; Drive contract #13 dcad48a).
The common session owner chooses discovery root from its authenticated binding, never from UI, and scopes by service/region. Each operation constructs an exact read URL with immutable marker; transport checks method at build and send, rejects every redirect. Existing legacy request API remains for prior Photos/auth compatibility; new adapters must use typed capability. No claim of live validation.

| Service | discovery key / pinned origin kind | fixed paths | method | query |
|---|---|---|---|---|
| Photos | ckdatabasews | /database/1/com.apple.photos.cloud/production/private/{zones/list,records/query,records/changes,records/lookup} | POST | 2422Hotfix23, clientId/dsid, remapEnums/getCurrentSyncToken |
| Drive | drivews | /retrieveItemDetailsInFolders, /retrieveItemDetails | POST | none |
| Notes | ckdatabasews | /database/1/com.apple.notes/production/private/{zones/list,records/changes,records/lookup} | POST | 2508Project51 + CK keys |
| Calendar | calendar | /ca/allcollections, /ca/events | GET | dsid, lang=en-us, usertz, paired startDate/endDate |
| Contacts | contacts | /co/startup | GET | 2422Hotfix23, clientVersion=2.1, clientId/dsid, locale=en_US, order=last,first |
| Reminders | ckdatabasews | /database/1/com.apple.reminders/production/private/{zones/list,records/changes,records/lookup} | POST | 2508Project51 + CK keys |

Exact p<1-5 ASCII digits>-kind host label followed by icloud.com or icloud.com.cn based on region, HTTPS standard port, no query/path on root. Root kind is corroborated by session_lifecycle fixtures and legacy docs/REFERENCE.md. Root path variants not established, deny. Static sources go-core/{photos,drive,notes,calendar,contacts,reminders}.go and docs/REFERENCE.md. Download and signed CDN handling remain existing separate gated capability, not part of this table. No cloud write operation, shared scope, generic URL, or unknown action. Calendar valid date ranges additionally need service-specific checked civil-date validation. Query keys exact, no duplicates. The transport independently requires a session cookie for marked requests and rejects Authorization and arbitrary Apple credential headers. Canonical regional Origin/Referer may accompany the cookie. Payload schema/size and generation scope are enforced by operation-specific adapters and common session client.
