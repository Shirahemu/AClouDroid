# Photos Read-Only Protocol Contract & Synthetic Fixtures

> **Synthetic corpus notice:** All fixtures in this directory are **synthetic** and constructed solely from the public Go/Kotlin source code, unit tests, and repository documentation in this checkout. **Live Apple iCloud compatibility is unverified.** A passing fixture validation proves internal schema and contract consistency, not that Apple's undocumented web endpoints still behave identically today.

This directory provides executable evidence assets for a future read-only Rust `icloud-photos` crate in `rust-suite` without copying Go's process-global `currentSession` model or performing any live Apple/account network requests.

## Contents

- [CONTRACT.md](CONTRACT.md): Full read-only CloudKit Photos protocol contract, operation catalog, credential scopes, field/normalization rules, binary/archived format notes, error semantics, bounded pagination proposals, and open questions.
- [manifest.json](manifest.json): Machine-readable index of all synthetic compatibility and proposal fixture pairs.
- `fixtures/compatibility/`: Synthetic wire/expected fixture pairs grounded directly in executable Go/Kotlin parser logic and unit tests.
- `fixtures/proposals/`: Synthetic wire/expected fixture pairs covering safety hardening, Rust policy enforcement, or server error cases that are documented prior observations or proposed Rust requirements rather than proven by existing Go unit tests.
- [validate_fixtures.py](validate_fixtures.py): Deterministic Python standard-library-only validator for `manifest.json` and all referenced fixtures.
- [test_validate_fixtures.py](test_validate_fixtures.py): Unit tests for the validator, including malformed JSON, schema violations, duplicate IDs, unreferenced files, and path-traversal attempts.

## Running Validation Locally

Zero network activity or external dependencies are required (Python 3 standard library only):

```sh
python3 docs/protocol/photos/validate_fixtures.py
python3 -m unittest discover -s docs/protocol/photos -p "test_*.py" -v
```
