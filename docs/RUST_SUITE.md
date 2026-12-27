# AClouDroid independent apps — architectural decision

Baseline: privacy-hardened fork at 00af8f3d441d7da1acf0e280557eb72bcfe8903c.
The `main` Go/Kotlin application remains the reference implementation, not a target for
feature development during the rewrite. The migration is under `rust-suite`.

## Product boundaries

The suite will be independently installable Android applications for Photos, Drive,
Notes, Calendar, Contacts, and Reminders. Each has its own Android application ID,
sandbox, local storage, UI navigation, workers, release APK and least-privilege
permissions. No sharedUserId. Kotlin/Jetpack Compose Material 3, dynamic system
colors on supported Android releases, light/dark modes, edge-to-edge, accessibility.
Use an original UI and app identity; do not copy proprietary Google or Apple interfaces.
English must be the resource fallback; other translations are opt-in additions.
UI text and errors must be resource-backed and stable; never dump Apple responses,
raw exceptions or cookie/token strings into the UI or logs.

## Native Rust architecture

The first two crates in `rust-core/` are implemented and independently tested:

- `icloud-types`: region selection and shared domain/structured error vocabulary.
- `icloud-policy`: validated HTTPS URLs, strict host and region allowlists, redirect
  decisions, cookie-free transfer scope and sanitized policy errors.

Future crates are added only when implemented: transport, session, auth, then
service crates for each of the six applications. No service crate may import another
service crate to reach shared state. JNI/UniFFI is a boundary adapter, not the
location of network protocol or feature logic. The policy crate does not make
network requests, store credentials, or claim that a client consumes it yet.

The new HTTP transport must use validated targets for **every** request (including
redirects and uploads), certificate verification, explicit connection timeouts,
bounded responses, cancellation, and no ambient proxies/analytics by default.
The transport must strip all sensitive headers on cross-origin redirects and must
not automatically restore session headers later in the same redirect chain.
It must also reject replay of sensitive request bodies across origins, enforce
methods/body/retry safety, and prevent cookie-jar auto-attachment in CookieFree
scope. TLS and DNS behavior require integration tests; the pure URL policy alone
does not provide a complete network isolation guarantee.

Do not port production test-host exceptions, global mutable session pointers,
or native helpers that require third-party authentication infrastructure blindly.
Keep Apple region selection explicit. A future real-session test uses disposable
accounts only; Advanced Data Protection compatibility remains unverified.

## Authentication and isolation decision

Start with account/session owners in Rust and a per-installation, Android Keystore
protected session store. Independent apps can initially sign in independently.
A shared sign-in broker is an optional next phase: separate signed Android service,
signature-level permission, explicit per-service consent, authenticated caller identity,
no raw cookies exported over IPC, audited RPC methods restricted to each service,
revocation and crash-safe logout. Do not use shared app storage as a shortcut.
Apple sessions may grant broad permissions; local application scopes must not be
represented as Apple-issued service-level authorization. Whether one login is
practical must be proven through protocol tests before shipping the broker.

## Porting sequence and gates

1. Rust types and URL policy (implemented here).
2. Transport and auth/session state machine; compare fixture behavior against Go,
   including 2FA, expiry, cancellation, logout and endpoint rotation.
3. Photos read-only gallery and media streams as the first end-to-end application,
   then upload/delete, offline storage and permissions after validation.
4. Drive, Notes, Calendar, Contacts, Reminders as separate adapters and apps.
   Feature-parity tests, independent APK manifests, lifecycle and traffic audits.
5. English UI complete, including errors and empty/error/loading states. Explicit
   localization tests; no Chinese hardcoded UI text or raw server error output.
6. Independent signed builds and real-device tests with an expendable account.
   No release designation until those tests and security review are complete.

## Working with external agents

Keep `main` stable. Use a separate Git branch or worktree per bounded task from
`rust-suite`; submit a PR or patch for review. Examples of independent work:
transport fixture extraction, Photos protocol fixture extraction, localization audit,
Material 3 design-system implementation. Do not edit the same files concurrently.
Only public source and synthetic fixtures may be provided to external coding agents.
Never provide Apple account credentials, cookies, actual photos/contacts/notes,
keystores, signing passwords, API keys, private logs or workspace parent access.
An external agent cannot approve its own merge or disable test gates. Integration
requires human review of API boundaries, dependency changes and security tests.

## Verification

From `rust-core`:

```sh
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

The Rust crates are not yet connected to the existing APK. Existing releases continue
to use the Go core until a service has a verified replacement.
