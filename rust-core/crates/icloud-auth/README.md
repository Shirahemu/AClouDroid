# `icloud-auth`

Apple IDMS Web SRP-6a and typed 2FA authentication state machine for the AClouDroid Rust suite.
Licensed under `GPL-3.0-only`.

## Scope and Invariants

- **Supported path only:** Implements only the Apple IDMS Web SRP-6a (`s2k`, `s2k_fo`) -> 2FA (trusted device or explicit SMS) -> `2sv/trust` -> `/setup/ws/1/accountLogin` path documented in `go-core/web_auth.go` and `go-core/web_auth_srp.go`.
- **Dedicated `RequestScope::Auth` boundary:** All `idmsa.apple.com` traffic uses `icloud_transport::AuthRequest` (`RequestScope::Auth`) with an exact `(method, path, query)` and header allowlist. Session cookies cannot be attached, general `Request` rejects `RequestScope::Auth`, and `Transport::send_auth` rejects all redirects fail-closed (`AuthRedirectBlocked`).
- **Established constant-time cryptography:** Uses `aws-lc-rs` for SHA-256, PBKDF2-HMAC-SHA256, and `SystemRandom`; RustCrypto `crypto-bigint` (`0.6.1`, `zeroize` feature) for fixed-width stack-allocated `U2048` / `U1024` / `U256` arithmetic and `ConstMontyForm` constant-time modular multiplication, subtraction, and bounded-exponent exponentiation (`pow_bounded_exp` with fixed public bit bounds `256` and `513`); `subtle` for constant-time comparison; and `zeroize` for clearing owned secret buffers and intermediate `crypto-bigint` values on drop. No `num-bigint` or non-constant-time SRP reference code is shipped.
- **Fail-closed challenge gates:** Hashcash (`X-Apple-HC-Bits` / `X-Apple-HC-Challenge`), HTTP `403`/`412`, CAPTCHA/Passkey responses, unknown SRP protocols, and incomplete SRP challenges fail closed with `AuthError::WebAuthRequired` (`ErrorCode::WebAuthRequired`) and transition to `AuthState::RecoveryRequired(RecoveryReason)`. This crate never attempts to compute or bypass anti-bot challenges.
- **Explicit 2FA phone selection & HTTP 200 cooldown checks:** `begin()` never automatically sends an SMS code. `request_sms(phone_id)` and `verify_code(..., VerificationMethod::Sms { phone_id })` require an explicit `phone_id` present in `trusted_phones` (no fallback to the first phone). Apple's `securityCodeCooldown`, `tooManyCodesSent`, `tooManyCodesValidated`, and `securityCodeLocked` flags return `AuthError::RateLimited` even on HTTP 200.
- **No silent region switching:** `/setup/ws/1/accountLogin` targets only the explicitly selected `Region`; HTTP `421` returns `AuthError::RegionMismatch` rather than silently retrying the alternate setup host.
- **Transient secret lifecycle:** `SecretPassword` is consumed and zeroized immediately after SRP proof computation. In-memory challenge/trust tokens (`scnt`, `X-Apple-ID-Session-Id`, `X-Apple-Session-Token`, `X-Apple-Twosv-Trust-Token`) are cleared on completion, cancellation, terminal failure, or drop.

## Deliberately Unsupported Operations

- Native Apple GSA / Anisette authentication or third-party Anisette servers.
- Programmatic solving or bypassing of Hashcash, CAPTCHA, Passkey, or Apple web security challenges.
- Automatic SMS dispatch to the first trusted phone number.
- Silent `Global <-> MainlandChina` region switching.
- Provisioning raw credentials or cookies from external apps or over IPC; future Android entry points require explicit user consent and per-app Keystore-backed storage.

## Observed Legacy Source Behavior vs Unverified Server Assumptions

- **Verified from `go-core/web_auth.go` and `go-core/web_auth_srp.go`:**
  - Exact IDMS endpoints, required `X-Apple-Widget-Key` / `X-Apple-OAuth-*` headers, and response headers (`scnt`, `X-Apple-ID-Session-Id`, `X-Apple-Session-Token`, `X-Apple-Twosv-Trust-Token`).
  - Apple SRP-6a parameter derivation (`x = H(salt | H(":" | passwordKey))`, `s2k` raw SHA-256 vs `s2k_fo` lowercase hex SHA-256) verified with deterministic known-answer interoperability tests.
  - Service error code mappings (`-20101`/`-22406`, `-21669`/`-21667`, `-20209`/`-20751`, `-28248`/`-22938`).
- **Unverified against live Apple servers:**
  - Live IDMS server variants, additional undocumented error codes, future SRP protocol versions, and Advanced Data Protection flows are unverified. Unrecognized server variants fail closed rather than fabricating protocol behavior.

## Android `aarch64-linux-android` Cross-Build Verification Commands

See [`icloud-session/README.md`](../icloud-session/README.md#android-aarch64-linux-android-cross-build-verification-commands) for the exact NDK r30 (`30.0.16248370`), API 29, Rust `1.101.0` compiler/archiver environment and workspace commands:

```sh
cargo build --workspace --target aarch64-linux-android --locked
cargo test --workspace --target aarch64-linux-android --locked --no-run
```
