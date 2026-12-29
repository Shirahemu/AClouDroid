# iCloud Drive Read-Only Protocol Contract & Synthetic Fixtures

> **Synthetic corpus & live-compatibility notice:**
> - Every fixture in `docs/drive/fixtures/` is **100% synthetic**, constructed exclusively from static Go (`go-core/`), Kotlin (`app/`), Rust (`rust-core/crates/icloud-types`, `icloud-policy`, `icloud-session`), and repository documentation (`docs/REFERENCE.md`, `docs/RUST_SUITE.md`, `docs/PRIVACY.md`) at checkout SHA `aabb7bdf0286bf9d858ef1ef196d7ef3fd775bdd`.
> - **Live Apple iCloud Drive compatibility is unverified.** No requests to Apple/iCloud servers, real Apple accounts, personal files, cookies, tokens, or credentials were made or used.
> - `validate_fixtures.py` validates **schemas, strict JSON/UTF-8 types, relative path containment, synthetic-only hygiene, `CookieFree` CDN header rules, offline URL/region/redirect policy, and adversarial edge-case invariants** using only the Python 3 standard library. It does **not** execute Go or Rust parsers or contact any network endpoint.
> - **License & attribution:** This repository is licensed under GPL-3.0 (see [LICENSE](../../LICENSE)). Protocol observations trace solely to public source code and documentation inside this repository (based on upstream v0.3.4 `5f28820f41adb853dae2dace4506d23a97138bd2`, GPL-3.0).

This directory defines the offline read-only iCloud Drive protocol contract (Task D1) for the independent Android Drive app (`app.acloudroid.suite.drive`) and future Rust `icloud-drive` / `icloud-drive-facade` crates, without inheriting Go's process-global `currentSession`, silent region failover, or production test-host bypasses.

## Contents

- [CONTRACT.md](CONTRACT.md): Full read-only iCloud Drive protocol contract (`v1.0.0`), provenance evidence table (`path:lines@SHA`), minimum common domain model, explicit `UNKNOWN` / disabled capabilities, observed-vs-mock verification matrix, and bounded resource limits.
- [manifest.json](manifest.json): Machine-readable index of all synthetic compatibility and adversarial fixtures.
- `schemas/`: Versioned JSON Schemas (`v1`) for the manifest, wire request/response fixtures, normalized domain outputs, and common domain types.
- `fixtures/compatibility/`: Synthetic positive and error fixtures traced directly to static Go/Kotlin/Rust code and unit tests.
- `fixtures/adversarial/`: Synthetic adversarial fixtures covering bounded paging, duplicates, cursor loops, parent cycles, Unicode/traversal display names, same-name distinct IDs, missing metadata, unknown node types, size overflow, malformed JSON, session expiry/revocation, ADP/PCS unavailability, HTTP 200/206/416 and malformed `Content-Range`, stale ETag/version, host/region/redirect policy violations, cancellation, limit exhaustion, and disabled write operations.
- [validate_fixtures.py](validate_fixtures.py): Deterministic Python 3 standard-library-only offline validator.
- [test_validate_fixtures.py](test_validate_fixtures.py): Regression unit tests for `validate_fixtures.py`, including negative and mutation tests.

## Running Offline Validation

Zero network access and zero third-party packages are required (Python 3 standard library only):

```sh
python3 docs/drive/validate_fixtures.py
python3 -m unittest discover -s docs/drive -p "test_*.py" -v
```

## Stage 3 metadata implementation

The Rust `icloud-drive::wire` module implements D1 folder and item metadata request
shapes and bounded decoders. Missing child IDs are dropped (never fabricated); duplicate
or cross-parent IDs, unknown cursors, negative/overflow sizes and malformed responses fail
closed. Unknown child kinds are metadata-only. The default 500 item response cap and 8 MiB
metadata cap apply to the decoder. No server cursor or server search is claimed.

The optional `scoped-runtime` feature uses the G1 common session and policy APIs for
DriveFolder/DriveItem. Enable in the integrated JNI crate only with A1/A3 patches.
The standalone Android native fixture backend displays scoped Rust metadata through the
common JNI/Keystore and allows only the explicit synthetic input syn-demo / syn-pass
and synthetic code 123456. The older Kotlin synthetic fixture remains independent test
material, not fallback on native error. The UI supports loaded metadata and folder navigation;
no downloading/preview staging or live Apple network is enabled. Signed URLs and storage
paths never reach the UI. This candidate is a G3 integration input, not live-compatible
certification. Shared native dispatch and actual ART tests are gated on the integrated tree.
