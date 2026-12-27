# `icloud-transport`

Fail-closed HTTPS transport crate for the AClouDroid Rust suite.
Licensed under `GPL-3.0-only` (preserving upstream AClouDroid license attribution).

## API Invariants

- **Policy-validated targets only:** Every outbound request requires an `icloud_policy::ValidatedUrl` with an explicit `RequestScope` (`Session(Region)` or `CookieFree`). No raw URL string API, target override, or `Host` override exists.
- **No unchecked client escape hatch:** Internal `hyper`, `rustls`, and socket types are private. There is no `default_headers` map, no cookie jar, no ambient proxy lookup (`HTTP_PROXY` / `HTTPS_PROXY` ignored), no automatic `Referer` synthesis, and no automatic retry loop (callers own retry policy).
- **Strict scope, header redaction & credential separation:**
  - `SessionCredentials` is non-`Clone`, redacted in `Debug`, zeroized on drop (`zeroize`), and consumed per request.
  - Every serialized credential header value (`Cookie`, `Authorization`, and all `X-Apple-*` / `X-iCloud-*` headers) is marked sensitive via `http::HeaderValue::set_sensitive(true)` so HTTP/2 HPACK encoders do not index it and `HeaderMap` debug output redacts it.
  - `SafeHeaders` redacts all header values in `Debug` (printing only header names).
  - Passing `SessionCredentials` with `RequestScope::CookieFree` is rejected with `TransportError::CredentialsNotAllowedInScope` (`ErrorCode::PolicyViolation`) rather than silently sent or dropped.
  - Only explicitly allowlisted `SafeHeaderName` values may be set by callers; framing, host, connection, routing, encoding, credential, and arbitrary `X-*` headers are rejected with `TransportError::ForbiddenHeader`.
  - Canonical regional `Origin` / `Referer` (`https://www.icloud.com` or `https://www.icloud.com.cn`) are opt-in via `SessionCredentials::with_region_origin(true)` and are only emitted on same-origin `Session(Region)` hops.
- **Bounded, checked deadlines & connection cleanup:**
  - `TimeoutConfig::validate` enforces strictly positive timeouts bounded by `MAX_STAGE_TIMEOUT` (300 s) and `MAX_TOTAL_TIMEOUT` (3600 s); overall deadlines use `Instant::checked_add` so adversarial durations never panic.
  - Background HTTP connection driver tasks are owned by an abort-on-drop `ConnGuard`, closing underlying TLS/TCP sockets promptly on cancellation, pre-header timeout, stream failure, or early `Response`/`BoundedResponseStream` drop.
- **Bounded, structured, redacted errors:** `TransportError` is a `Copy` enum with stable English `Display` strings, mapped to `icloud_types::ErrorCode`. It never carries URLs, signed query strings, header values, response bodies, private IDs, or raw underlying `hyper`/`rustls`/OS error source chains.
- **HTTP status & bodiless semantics:** Non-2xx HTTP responses return `Ok(Response)` with `status()` preserved and `status_error_code()` mapped via `icloud_types::classify_http_status`. `HEAD`, `204 No Content`, and `304 Not Modified` preserve any declared representation `Content-Length` without pre-rejecting against transfer limits, expect an empty transfer body, and fail with `ProtocolError` if unexpected body bytes arrive.
- **Typed, bounded response headers only (no raw header API):** `ResponseHead` exposes only typed `content_range()` and `retry_after()` accessors without exposing raw `HeaderMap` or generic header lookups and without adding dependencies. Satisfied `Content-Range` (`bytes <start>-<end>/<total|*>`) is parsed strictly for HTTP `206` (malformed, duplicate, or unsatisfied `bytes */N` on `206` fail closed with `ProtocolError`), while compliant `416 Range Not Satisfiable` (`bytes */N`) preserves status `416` with `content_range() == None`. `Retry-After` parses non-negative ASCII delta-seconds only (bounded by `MAX_RETRY_AFTER` = 24 hours; HTTP-date, duplicate, or malformed values return `None`).
- **Capped response limits:** Per-request `max_response_bytes` overrides are always capped by the applicable `BodyLimits` ceiling (`max_response_bytes` for 2xx, `min(max_error_response_bytes, max_response_bytes)` for non-2xx), applying to both uncompressed and decompressed gzip bytes.
- **Supported methods:** `GET`, `HEAD`, and `POST` (with `RequestBody::Empty` or `RequestBody::Json`). Upload methods (`PUT`/`PATCH`/`DELETE`) are intentionally excluded until an upload contract is designed and verified.

## Redirect Policy Matrix

Every redirect hop is validated via `ValidatedUrl::redirect(location, followed)` and bounded by `TransportConfig::max_redirects` (hard-capped at 5). Once a redirect crosses origins, `ValidatedUrl::redirect` permanently transitions the chain to `RequestScope::CookieFree`, `SessionCredentials` are dropped immediately, and headers are filtered to the minimal cross-origin allowlist (**`Accept` and `Range` only**—conditionals `If-Match`/`If-None-Match`/`If-Modified-Since`, `Accept-Language`, `Cache-Control`, and `User-Agent` are stripped). Redirecting back to the original host never restores credentials.

| Status | Method | Same-Origin | Cross-Origin |
| --- | --- | --- | --- |
| `301`, `302` | `GET` / `HEAD` | Follow with same method | Follow with same method (`CookieFree`, stripped headers) |
| `301`, `302` | `POST` | Reject (`RedirectMethodNotAllowed`) | Reject (`RedirectMethodNotAllowed`) |
| `303` | `GET` / `HEAD` | Follow with same method | Follow with same method (`CookieFree`, stripped headers) |
| `303` | `POST` | Follow as `GET` (body & `Content-Type` dropped) | Follow as `GET` (body & `Content-Type` dropped, `CookieFree`, stripped headers) |
| `307`, `308` | `GET` / `HEAD` | Follow with same method | Follow with same method (`CookieFree`, stripped headers) |
| `307`, `308` | `POST` | Follow as `POST` (preserve body) | Reject (`CrossOriginBodyReplayBlocked`) |

## Dependency Rationale & TLS Provider Tradeoffs

All dependencies are established, maintained crates compatible with Rust edition 2024 (`rust-version = "1.85"`, pinned `1.101.0`):

- `hyper` (`1.6`, `client`, `http1`, `http2`), `hyper-util` (`0.1`, `tokio`), `http` (`1.2`), `http-body-util` (`0.1`), `bytes` (`1.10`): Direct low-level HTTP/1.1 & HTTP/2 client control with no implicit proxy, cookie jar, redirect, or tracing middleware.
- `rustls` (`0.23`, `default-features = false`, `aws_lc_rs`, `std`, `tls12`) and `tokio-rustls` (`0.26`, `default-features = false`, `aws_lc_rs`, `tls12`): Explicit TLS 1.2/1.3 verification with the `logging` feature disabled so TLS internals are not logged.
  - **Crypto provider choice (`aws-lc-rs` over deprecated `ring`):** `rustls 0.23.49` deprecated its built-in `ring` provider. `aws-lc-rs` is `rustls`'s official maintained default provider with constant-time assembly, active maintenance, and Android target support (`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`).
  - **Build/security tradeoffs:** Unlike pure-Rust crates, `aws-lc-sys` compiles C/assembly using the host/NDK C compiler (`cc`/`cmake` on Android NDK cross-builds; pregenerated bindings avoid requiring `bindgen`). Cross-compilation against the Android NDK toolchain must be verified on an Android-capable build host.
- `webpki-roots` (`0.26`): Deterministic Mozilla CA root bundle in pure Rust.
- `tokio` (`1.44`): Async runtime primitives for finite timeouts, cooperative cancellation, and TCP I/O.
- `flate2` (`1.1`, `default-features = false`, `rust_backend`): Pure-Rust incremental `gzip` decompression (`miniz_oxide`) via `bufread::GzDecoder` with fixed 16 KiB output chunks.
- `zeroize` (`1.8`): Explicit memory scrubbing on drop for `SecretValue`.
- Dev-only: `rcgen` (`0.13`) generates ephemeral self-signed test certificates in memory (no checked-in private keys or binaries).

## Threat Model, Zeroization Limits & DNS/Android Assumptions

### Zeroization Limits
`SecretValue::drop` zeroes its owned `String` buffer via `zeroize::Zeroize`, reducing secret lifetime in Rust heap memory. However, `zeroize` cannot guarantee scrubbing copies created outside `SecretValue`, including:
- `http::HeaderValue` / `bytes::Bytes` buffers allocated when serializing wire headers,
- `hyper` / `h2` / `rustls` I/O buffers and OS kernel socket buffers,
- prior `String` reallocations before wrapping in `SecretValue`,
- OS swap, crash dumps, or privileged process memory inspection.

### DNS Classification, Pinning & Limits
`ValidatedConnector` resolves DNS once via `SystemDnsResolver`, filters answers through `filter_public_addrs` / `is_public_ip`, and connects directly to the validated `SocketAddr`s (up to 8 candidates) with TLS SNI set to the original validated hostname, eliminating validate-then-re-resolve DNS rebinding.

Blocked non-public ranges include:
- IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`.
- IPv6: `::`, `::1`, `fc00::/7` (ULA), `fe80::/10` (link-local), `fec0::/10`, `ff00::/8` (multicast), `100::/64`, `2001::/32` (Teredo), `2001:2::/48`, `2001:10::/28`, `2001:20::/28`, `2001:db8::/32`, `2002::/16` (6to4), `64:ff9b:1::/48`, non-public `::ffff:0:0/96` (IPv4-mapped), and `64:ff9b::/96` (NAT64) wrapping non-public IPv4.

Known DNS & Android limitations:
1. **Unauthenticated OS DNS (`getaddrinfo`):** `tokio::net::lookup_host` delegates to the OS resolver (respecting Android Private DNS / DoT when enabled by the OS), but this crate does not perform DNSSEC validation; DNS spoofing to an attacker-controlled public IP is mitigated by TLS certificate and hostname verification.
2. **Mixed public/private answers:** `filter_public_addrs` strips non-public entries and dials only remaining public addresses (returning `BlockedAddress` if none remain). It cannot detect carrier/enterprise private routing of otherwise public IP space or OS-level VPN/kernel routing tables.
3. **NAT64 on IPv6-only mobile carriers:** Well-known NAT64 (`64:ff9b::/96`) is allowed only when the embedded IPv4 is public; custom carrier NAT64 prefixes outside `2000::/3` and `64:ff9b::/96` are rejected.
4. **Trust store (`webpki-roots` vs Android platform store):** `webpki-roots` provides deterministic verification and resists user-installed MITM CAs on Android, but does not consult Android's system CA store or enterprise trust anchors; evaluate `rustls-platform-verifier` vs `webpki-roots` before Android release.
5. **No connection pooling in batch 01:** Each request uses a fresh validated handshake to avoid cross-request state leaks and stale mobile HTTP/2 sockets. Future pooling must partition strictly by `(origin, RequestScope)`.

## Streaming, Decompression, Partial Data & Atomic File Writes

- `Response::into_stream()` returns `BoundedResponseStream` for incremental media downloads without buffering the entire file in memory.
- `Response::read_bounded_bytes()` is a convenience wrapper for JSON/small payloads that caps initial buffer pre-allocation (`<= 64 KiB`) even if a server sends an inflated `Content-Length`.
- **Bounded decompression working memory & exact gzip framing:** `Content-Encoding: gzip` is decoded incrementally in fixed `<= 16 KiB` output chunks using single-member `flate2::bufread::GzDecoder`, bounding both per-chunk working memory and total decompressed output. Verified EOF requires HTTP stream EOF with matching `Content-Length` and no trailing bytes or concatenated gzip members (`ProtocolError`); a zero-byte non-bodiless `Content-Encoding: gzip` response fails as `StreamTruncated`.
- **Identity for media:** Callers downloading already-compressed media should use `RequestBuilder::identity_only()`; requests carrying a `Range` header automatically enforce `ResponseEncodingPolicy::IdentityOnly` (`Accept-Encoding: identity`) and reject compressed responses.
- **Persistent terminal failure vs verified EOF:** Any terminal error (`Timeout`, `Cancelled`, `ResponseTooLarge`, `StreamTruncated`, `ProtocolError`) immediately drops the underlying network stream, aborts its connection task, and persists the error state so repeated `next_chunk()` calls continue returning that error rather than `Ok(None)`.
- **Partial data contract:** Bytes yielded by `next_chunk()` before `Ok(None)` are **uncommitted partial data**. Callers writing media to disk must write to a caller-owned temporary file in the target directory, verify `next_chunk()` returns `Ok(None)`, `sync_all()`, and atomically rename into place—removing the temp file on any error or cancellation.

## Synthetic Example

```rust,no_run
use icloud_policy::{RequestScope, validate};
use icloud_transport::{
    CancellationToken, Request, SafeHeaderName, SecretValue, SessionCredentials,
    Transport, TransportConfig,
};
use icloud_types::Region;

async fn fetch_synthetic_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let transport = Transport::new(TransportConfig::default())?;
    let url = validate(
        "https://p68-drivews.icloud.com/ws/example/metadata",
        RequestScope::Session(Region::Global),
    )?;
    let creds = SessionCredentials::new()
        .with_cookie(SecretValue::new("X-APPLE-WEBAUTH-TOKEN=synthetic-token")?)
        .with_region_origin(true);
    let cancel = CancellationToken::new();

    let request = Request::get(url)
        .header(SafeHeaderName::Accept, "application/json")?
        .credentials(creds)
        .cancellation(cancel)
        .build()?;

    let response = transport.send(request).await?;
    let _status = response.status();
    let _body = response.read_bounded_bytes().await?;
    Ok(())
}
```

## Policy Contract Review Notes (No Changes Made to `icloud-policy`)

1. `icloud-policy::MAX_REDIRECTS` (`5`) is currently private; exposing it as `pub const MAX_REDIRECTS: usize = 5` would let `icloud-transport` reference the single source of truth instead of duplicating `TransportConfig::MAX_ALLOWED_REDIRECTS = 5`.
2. `ValidatedUrl::redirect` preserves `RequestScope::Session(region)` on same-origin redirects and drops to `RequestScope::CookieFree` on cross-origin redirects; this aligns cleanly with `icloud-transport`'s header/body stripping rules.
