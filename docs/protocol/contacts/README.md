# Contacts evidence and domain projection (Stage 3)

Base legacy source: [aabb7bd, go-core/contacts.go](https://github.com/Shirahemu/AClouDroid/blob/aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd/go-core/contacts.go), GPL-3.0-only.
- Lines 15–150: normalized card/label/address/group/startup fields.
- Lines 161–220: service discovery from authenticated `webservices["contacts"]`, trailing slash normalization, DSID/client ID, exact query builder.
- Lines 224–320: GET `/co/startup`, 200 JSON contacts/groups, per-card normalized decoding. Legacy silently skips invalid records; new bounded parser rejects whole malformed response rather than silently losing entries.
- [session.go:317–347](https://github.com/Shirahemu/AClouDroid/blob/aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd/go-core/session.go#L317): User-Agent, Accept and origin-scoped web session headers. Shared transport handles credentials; UI never supplies or receives them.
- [REFERENCE.md §9](https://github.com/Shirahemu/AClouDroid/blob/aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd/docs/REFERENCE.md#9-icloud-联系人协议contactswsk0-真机实测-2026-12-09) reports regional contactsws, existing web cookie, startup full list and group contactIds. These are static historical claims; no real request was executed or independently verified in Stage 3.

| Operation | Contract | Status |
|---|---|---|
| startup | GET exact validated regional discovery root + /co/startup; empty body; clientBuildNumber/clientMasteringNumber=2422Hotfix23, clientVersion=2.1, clientId and dsid bound to session, locale=en_US (legacy defaults zh_CN, exact server compatibility unknown), order=last,first. HTTP 200 JSON; no redirect, bounded read, explicit consent, scope/generation before and after read. | Static evidence; synthetic decoder and integration only. |
| List/search/detail/groups | In-memory projection of admitted startup JSON; no separate requests, search only loaded data; stable contactId, separate groupId. | Supported on decoder output. |
| Changeset | Legacy POST delta/420 evidence; excluded (no sync). | Disabled. |
| Card detail endpoints, meCard | Historical evidence but startup already supplies selected fields. | Disabled. |
| Avatars | Legacy gateway fetch with scoped cookies; no trusted lease/format proof. | Disabled; URLs never in projection. |
| CardDAV, writes, vCard, native address book, sharing, URL/phone/email intents | Not required, incompatible or excluded by Stage 3. | Disabled. |

Startup body and encoded DTO cap 256 KiB; 256 cards, 128 groups, 16 labeled values per category, 256 member IDs/group, IDs 1–128 safe ASCII opaque (anything else rejects instead of coercing); display strings ≤512 UTF-8 bytes, non-printing controls and bidi overrides refused, Unicode letters/labels/diacritics retained. Unknown legacy card/response extension fields ignored, never used as authority or returned. Group and structured address/value shapes are strict. Duplicate known JSON fields fail serde; duplicate card/group IDs and orphan/duplicate memberships reject. Distinct cards with same names are retained, unnamed card uses fallback in UI. Local case-folded name sort deterministic, not full locale collation. Phone/mail/address fields are display text only: no semantic validation or URI handling; no remote data fetch. No paging contract proven; entire snapshot above limits fails closed and no repeated requests. Token values discarded before DTO publication; no raw card/URL/token in UI or logs. Payload gets no Debug representation. Memory clearing drops references; JVM/OS copies cannot be guaranteed overwritten.

`fixtures/startup.json` is completely fictional, never real personal data. Decoder tests cover malformed/duplicate, Unicode and missing names, membership, overlimit; report exact linked runtime and scope separately when shared dispatch is integrated.
