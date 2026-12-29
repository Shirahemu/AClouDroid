# Offline protocol fixture QA

Run `python3 scripts/qa/validate_protocol_fixtures.py` after the exact Stage 3 lock is registered; add `--service calendar` for one service. No Apple requests permitted. Each command uses the actual Rust crate selector, plus the Drive's existing pinned validator/negative Python tests. All tests must pass; command failure, timeout or missing crate fails the runner. Report actual per-crate counts (zero tests isn't proof). This is not the Android/ART or session/staging test runner; use common ABI and integration suites in addition.

| Service | Evidence/corpus |
|---|---|
| Photos | Existing icloud-photos contract tests, plus facade/session/ABI integration separately |
| Drive | docs/drive/fixtures; validate_fixtures.py, test_*.py and icloud-drive |
| Notes | icloud-notes tests and synthetic fixtures, owner protocol evidence |
| Calendar | docs/protocol/calendar/README.md; icloud-calendar/fixtures/calendar-wire.json and collections-wire.json; fixed deterministic mutations |
| Contacts | docs/protocol/contacts/README.md; icloud-contacts/fixtures/startup.json; duplicate/orphan/size/UTF-8/authority negative tests |
| Reminders | icloud-reminders; explicit UTC civil date vs due instant in owner protocol contract |

All inputs fictional. Invalid UTF-8, truncation, duplicate keys, type confusion, overflow, bounds, cross-parent identity, unsupported recurrence/format and cursor/authority cases belong in each real domain/transport decoder. Shared runner deliberately does not substitute a generic parser for service-specific decoding. Service test selectors as supplied by the owners; exact runtime proof must use integration checkpoint.
