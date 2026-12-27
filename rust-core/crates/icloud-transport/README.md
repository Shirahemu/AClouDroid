# `icloud-transport`

Fail-closed HTTPS transport crate for the AClouDroid Rust suite.
Licensed under `GPL-3.0-only` (preserving upstream AClouDroid license attribution).

## API Invariants

- **Policy-validated targets only:** Every outbound request requires an `icloud_policy::ValidatedUrl` with an explicit `RequestScope` (`Session(Region)` or `CookieFree`). No raw URL string API, target override, or `Host` override exists.
- **No unchecked client escape hatch:** Internal `hyper`, `rustls`, and socket types are private. There is no `default_headers` map, no cookie jar, no ambient proxy lookup (`HTTP_PROXY` / `HTTPS_PROXY` ignored), no automatic `Referer` synthesis, and no automatic retry loop (callers own retry policy).
- **Strict scope & credential separation:**
  - `SessionCredentials` is non-`Clone`, redacted in `Debug`, zeroized on drop (`zeroize`), and consumed per request.
  - Passing `SessionCredentials` with `RequestScope::CookieFree` is rejected with `TransportError::CredentialsNotAllowedInScope` (`ErrorCode::PolicyViolation`) rather than silently sent or dropped.
  - Only explicitly allowlisted `SafeHeaderName` values may be set by callers; framing, host, connection, routing, encoding, credential, and arbitrary `X-*` headers are rejected with `TransportError::ForbiddenHeader`.
  - Canonical regional `Origin` / `Referer` (`https://www.icloud.com` or `https://www.icloud.com.cn`) are opt-in via `SessionCredentials::with_region_origin(true)` and are only emitted on same-origin `Session(Region)` hops.
- **Bounded, structured, redacted errors:** `TransportError` is a `Copy` enum with stable English `Display` strings, mapped to `icloud_types::ErrorCode`. It never carries URLs, signed query strings, header values, response bodies, private IDs, or raw underlying `hyper`/`rustls`/OS error source chains.
- **HTTP status preservation:** Non-2xx HTTP responses return `Ok(Response)` with `status()` preserved and `status_error_code()` mapped via `icloud_types::classify_http_status`, while bounding error response body reads to `BodyLimits::max_error_response_bytes`.
- **Supported methods:** `GET`, `HEAD`, and `POST` (with `RequestBody::Empty` or `RequestBody::Json`). Upload methods (`PUT`/`PATCH`/`DELETE`) are intentionally excluded until an upload contract is designed and verified.

## Redirect Policy Matrix

Every redirect hop is validated via `ValidatedUrl::redirect(location, followed)` and bounded by `TransportConfig::max_redirects` (hard-capped at 5). Once a redirect crosses origins, `ValidatedUrl::redirect` permanently transitions the chain to `RequestScope::CookieFree`, `SessionCredentials` are dropped immediately, and headers are filtered to `SafeHeaderName::allowed_cross_origin()`. Redirecting back to the original host never restores credentials.

| Status | Method | Same-Origin | Cross-Origin |
| --- | --- | --- | --- |
| `301`, `302` | `GET` / `HEAD` | Follow with same method | Follow with same method (`CookieFree`, stripped headers) |
| `301`, `302` | `POST` | Reject (`RedirectMethodNotAllowed`) | Reject (`RedirectMethodNotAllowed`) |
| `303` | `GET` / `HEAD` | Follow with same method | Follow with same method (`CookieFree`, stripped headers) |
| `303` | `POST` | Follow as `GET` (body & `Content-Type` dropped) | Follow as `GET` (body & `Content-Type` dropped, `CookieFree`, stripped headers) |
| `307`, `308` | `GET` / `HEAD` | Follow with same method | Follow with same method (`CookieFree`, stripped headers) |
| `307`, `308` | `POST` | Follow as `POST` (preserve body) | Reject (`CrossOriginBodyReplayBlocked`) |

## Dependency Rationale

All dependencies are established, maintained crates compatible with Rust edition 2024 (`rust-version = "1.85"`, pinned `1.101.0`) and future Android NDK targets without OpenSSL/BoringSSL C-library build friction:

- `hyper` (`1.6`, `client`, `http1`, `http2`), `hyper-util` (`0.1`, `tokio`), `http` (`1.2`), `http-body-util` (`0.1`), `bytes` (`1.10`): Direct low-level HTTP/1.1 & HTTP/2 client control with no implicit proxy, cookie jar, redirect, or tracing middleware.
- `rustls` (`0.23`, `default-features = false`, `ring`, `std`, `tls12`) and `tokio-rustls` (`0.26`, `default-features = false`, `ring`, `tls12`): Explicit TLS 1.2/1.3 verification with the `logging` feature disabled so TLS internals are not logged.
- `webpki-roots` (`0.26`): Deterministic Mozilla CA root bundle in pure Rust.
- `tokio` (`1.44`): Async runtime primitives for finite timeouts, cooperative cancellation, and TCP I/O.
- `flate2` (`1.1`, `default-features = false`, `rust_backend`): Pure-Rust incremental `gzip` decompression (`miniz_oxide`) so decompressed bytes are strictly bounded against zip bombs.
- `zeroize` (`1.8`): Explicit memory scrubbing on drop for `SecretValue`.
- Dev-only: `rcgen` (`0.13`) generates ephemeral self-signed test certificates in memory (no checked-in private keys or binaries).

## Threat Model, DNS Pinning & Android Assumptions

### DNS Classification and IP Pinning
`ValidatedConnector` resolves DNS once via `SystemDnsResolver`, filters answers through `filter_public_addrs` / `is_public_ip`, and connects directly to the validated `SocketAddr`s (up to 8 candidates) with TLS SNI set to the original validated hostname. This eliminates validate-then-re-resolve DNS rebinding.

Blocked non-public ranges include:
- IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`.
- IPv6: `::`, `::1`, `fc00::/7` (ULA), `fe80::/10` (link-local), `fec0::/10`, `ff00::/8` (multicast), `100::/64`, `2001::/32` (Teredo), `2001:2::/48`, `2001:10::/28`, `2001:20::/28`, `2001:db8::/32`, `2002::/16` (6to4), `64:ff9b:1::/48`, non-public `::ffff:0:0/96` (IPv4-mapped), and `64:ff9b::/96` (NAT64) wrapping non-public IPv4.

### Known Limitations & Android DNS/TLS Assumptions
1. **System resolver (`getaddrinfo`):** `tokio::net::lookup_host` delegates to the OS resolver. On Android, this respects system Private DNS (DoT) and per-network DNS routing, but DNS queries themselves are not independently authenticated by this crate.
2. **NAT64 on IPv6-only mobile carriers:** Well-known NAT64 (`64:ff9b::/96`) is permitted only when the embedded 32-bit IPv4 address is globally public. Custom carrier NAT64 prefixes outside `2000::/3` or `64:ff9b::/96` will be rejected.
3. **Trust store (`webpki-roots` vs Android platform store):** This crate pins `webpki-roots` for deterministic, dependency-minimal cross-platform verification and does **not** trust user-installed or enterprise MITM CAs on Android. Before shipping in production Android builds, evaluate whether `rustls-platform-verifier` (or keeping `webpki-roots` intentionally to resist user-CA interception) is preferred for Apple endpoints.
4. **No connection pooling in batch 01:** Each request performs a fresh validated handshake to avoid cross-request state leaks and silently dropped mobile HTTP/2 sockets. If pooling is added later, pool keys must partition strictly by `(origin, RequestScope)` and enforce idle/ping eviction.
5. **OS/VPN routing:** Public IP filtering prevents direct connections to RFC 1918 / loopback / link-local addresses, but cannot prevent a device-level VPN or kernel routing table from tunneling a public IP internally.

## Streaming, Partial Data & Atomic File Writes

- `Response::into_stream()` returns `BoundedResponseStream` for incremental media downloads without buffering the entire file in memory.
- `Response::read_bounded_bytes()` is a convenience wrapper for JSON/small payloads that caps initial buffer pre-allocation (`<= 64 KiB`) even if a server sends an inflated `Content-Length`.
- Any error (`Timeout`, `Cancelled`, `ResponseTooLarge`, `StreamTruncated`, `ProtocolError`) immediately drops the underlying network stream.
- **Partial data contract:** Bytes yielded by `next_chunk()` before `Ok(None)` are **uncommitted partial data**. Callers writing media to disk must write to a caller-owned temporary file in the target directory, verify `next_chunk()` returns `Ok(None)` (clean EOF + verified `Content-Length` / gzip CRC), `sync_all()`, and atomically rename into place—removing the temp file on any error or cancellation.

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

1. `icloud-policy::MAX_REDIRECTS` (5) is currently private; exposing it as `pub const MAX_REDIRECTS: usize = 5` would let `icloud-transport` reference the single source of truth instead of duplicating `TransportConfig::MAX_ALLOWED_REDIRECTS = 5`.
2. `ValidatedUrl::redirect` preserves `RequestScope::Session(region)` on same-origin redirects and drops to `RequestScope::CookieFree` on cross-origin redirects; this aligns cleanly with `icloud-transport`'s header/body stripping rules.
