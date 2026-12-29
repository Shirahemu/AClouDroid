//! Public-API contract tests for `icloud-transport`.
//!
//! Exercises header validation, forbidden overrides, credential and SafeHeaders redaction,
//! adversarial timeout bounds, DNS IP classification, scope enforcement, and error redaction
//! without any test-only hooks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use icloud_policy::{RequestScope, Violation, validate};
use icloud_types::{ErrorCode, Region};

use icloud_transport::{
    AppleHeaderName, AuthEndpoint, AuthRequest, AuthSessionHeaders, BodyLimits, CancellationToken,
    Request, RequestBody, ResponseEncodingPolicy, SafeHeaderName, SafeHeaders, SecretValue,
    SessionCredentials, TimeoutConfig, TimeoutStage, TransportConfig, TransportError,
    filter_public_addrs, is_public_ip,
};

const GLOBAL: RequestScope = RequestScope::Session(Region::Global);
const COOKIE_FREE: RequestScope = RequestScope::CookieFree;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn forbidden_header_overrides_and_header_injection_are_rejected() {
    for forbidden in [
        "Host",
        "host",
        "Cookie",
        "Authorization",
        "Origin",
        "Referer",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Keep-Alive",
        "Proxy-Authorization",
        "Upgrade",
        "Accept-Encoding",
        "X-Forwarded-For",
        "X-Apple-WebAuth-Token",
        "X-Custom-Caller-Header",
    ] {
        assert_eq!(
            SafeHeaderName::parse(forbidden),
            Err(TransportError::ForbiddenHeader),
            "{forbidden}"
        );
    }

    let mut headers = SafeHeaders::new();
    for bad_value in [
        "",
        "ok\r\nX-Injected: evil",
        "ok\nX-Injected: evil",
        "ok\0null",
    ] {
        assert_eq!(
            headers.insert(SafeHeaderName::Accept, bad_value),
            Err(TransportError::InvalidHeader),
            "{bad_value:?}"
        );
    }

    assert_eq!(
        SafeHeaderName::parse("Accept\r\nX-Bad"),
        Err(TransportError::InvalidHeader)
    );
}

#[test]
fn apple_header_name_requires_apple_or_icloud_prefix() -> Result<(), TransportError> {
    assert_eq!(
        AppleHeaderName::parse("X-Apple-ID-Session-Id")?.as_str(),
        "x-apple-id-session-id"
    );
    assert_eq!(
        AppleHeaderName::parse("x-icloud-client-id")?.as_str(),
        "x-icloud-client-id"
    );
    for rejected in ["Host", "Cookie", "X-Other-Header", "Authorization"] {
        assert_eq!(
            AppleHeaderName::parse(rejected),
            Err(TransportError::ForbiddenHeader),
            "{rejected}"
        );
    }
    Ok(())
}

#[test]
fn safe_headers_debug_redacts_values_and_cross_origin_allowlist_is_minimal()
-> Result<(), TransportError> {
    let mut headers = SafeHeaders::new();
    headers.insert(SafeHeaderName::Accept, "application/json")?;
    headers.insert(SafeHeaderName::Range, "bytes=0-1023")?;
    headers.insert(SafeHeaderName::IfMatch, "\"SECRET-ETAG-1\"")?;
    headers.insert(SafeHeaderName::IfNoneMatch, "\"SECRET-ETAG-2\"")?;
    headers.insert(SafeHeaderName::AcceptLanguage, "en-US-PRIVATE-LOCALE")?;
    headers.insert(SafeHeaderName::UserAgent, "PRIVATE-UA-STRING")?;

    let dbg = format!("{headers:?}");
    assert!(dbg.contains("accept"));
    assert!(dbg.contains("if-match"));
    assert!(!dbg.contains("SECRET-ETAG-1"));
    assert!(!dbg.contains("SECRET-ETAG-2"));
    assert!(!dbg.contains("PRIVATE-LOCALE"));
    assert!(!dbg.contains("PRIVATE-UA-STRING"));

    let cross = headers.retain_cross_origin();
    let retained: Vec<SafeHeaderName> = cross.iter().map(|(k, _)| k).collect();
    assert_eq!(
        retained,
        vec![SafeHeaderName::Accept, SafeHeaderName::Range]
    );
    Ok(())
}

#[test]
fn credentials_request_body_and_errors_are_redacted() -> TestResult {
    let secret = SecretValue::new("TOPSECRET-SESSION-COOKIE-VALUE")?;
    assert!(!format!("{secret:?}").contains("TOPSECRET"));

    let creds = SessionCredentials::new()
        .with_cookie(secret)
        .with_authorization(SecretValue::new("Bearer TOPSECRET-BEARER")?)
        .with_apple_header(
            AppleHeaderName::parse("x-apple-token")?,
            SecretValue::new("TOPSECRET-APPLE")?,
        )?;
    let creds_dbg = format!("{creds:?}");
    assert!(!creds_dbg.contains("TOPSECRET"));

    let url = validate(
        "https://p68-drivews.icloud.com/private/doc?token=TOPSECRET-QUERY",
        GLOBAL,
    )?;
    let req = Request::post(url)
        .header(SafeHeaderName::IfMatch, "\"TOPSECRET-ETAG\"")?
        .credentials(creds)
        .body(RequestBody::json(Bytes::from_static(
            b"{\"password\":\"TOPSECRET-BODY\"}",
        )))
        .identity_only()
        .build()?;
    assert_eq!(req.encoding_policy(), ResponseEncodingPolicy::IdentityOnly);
    let req_dbg = format!("{req:?}");
    assert!(!req_dbg.contains("TOPSECRET"));

    for (err, expected_code) in [
        (
            TransportError::Policy(Violation::UntrustedHost),
            ErrorCode::PolicyViolation,
        ),
        (
            TransportError::CredentialsNotAllowedInScope,
            ErrorCode::PolicyViolation,
        ),
        (TransportError::BlockedAddress, ErrorCode::PolicyViolation),
        (TransportError::TlsHandshakeFailed, ErrorCode::Network),
        (TransportError::ResponseTooLarge, ErrorCode::Parse),
        (
            TransportError::Timeout(TimeoutStage::Connect),
            ErrorCode::Timeout,
        ),
        (TransportError::Cancelled, ErrorCode::Cancelled),
    ] {
        assert_eq!(err.code(), expected_code);
        assert!(err.to_string().is_ascii());
        assert!(!err.to_string().is_empty());
    }
    Ok(())
}

#[test]
fn request_builder_rejects_invalid_scope_and_method_combinations() -> TestResult {
    let cookie_free_url = validate(
        "https://cvws.icloud-content.com/asset?sig=fake",
        COOKIE_FREE,
    )?;
    assert_eq!(
        Request::get(cookie_free_url)
            .credentials(SessionCredentials::new())
            .build()
            .err(),
        Some(TransportError::CredentialsNotAllowedInScope)
    );

    let session_url = validate("https://p68-drivews.icloud.com/item", GLOBAL)?;
    assert_eq!(
        Request::get(session_url.clone())
            .body(RequestBody::json(Bytes::from_static(b"{}")))
            .build()
            .err(),
        Some(TransportError::InvalidRequest)
    );
    assert_eq!(
        Request::head(session_url)
            .body(RequestBody::json(Bytes::from_static(b"{}")))
            .build()
            .err(),
        Some(TransportError::InvalidRequest)
    );
    Ok(())
}

#[test]
fn adversarial_deadlines_and_invalid_config_are_rejected_without_panic() {
    let mut cfg = TransportConfig::default();
    assert!(cfg.validate().is_ok());

    cfg.max_redirects = TransportConfig::MAX_ALLOWED_REDIRECTS + 1;
    assert_eq!(cfg.validate(), Err(TransportError::InvalidRequest));

    for bad_timeout in [
        TimeoutConfig {
            connect: Duration::ZERO,
            ..TimeoutConfig::default()
        },
        TimeoutConfig {
            total: Duration::ZERO,
            ..TimeoutConfig::default()
        },
        TimeoutConfig {
            dns: Duration::MAX,
            ..TimeoutConfig::default()
        },
        TimeoutConfig {
            total: Duration::MAX,
            ..TimeoutConfig::default()
        },
        TimeoutConfig {
            total: Duration::from_secs(u64::MAX),
            ..TimeoutConfig::default()
        },
        TimeoutConfig {
            response_headers: TimeoutConfig::MAX_STAGE_TIMEOUT + Duration::from_secs(1),
            ..TimeoutConfig::default()
        },
        TimeoutConfig {
            total: TimeoutConfig::MAX_TOTAL_TIMEOUT + Duration::from_secs(1),
            ..TimeoutConfig::default()
        },
    ] {
        let bad_cfg = TransportConfig {
            timeouts: bad_timeout,
            ..TransportConfig::default()
        };
        assert_eq!(bad_cfg.validate(), Err(TransportError::InvalidRequest));
    }

    let zero_limit = TransportConfig {
        limits: BodyLimits {
            max_response_bytes: 0,
            ..BodyLimits::default()
        },
        ..TransportConfig::default()
    };
    assert_eq!(zero_limit.validate(), Err(TransportError::InvalidRequest));
}

#[test]
fn dns_ip_classification_blocks_non_public_and_allows_public() -> Result<(), TransportError> {
    let blocked: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(100, 64, 0, 1).to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
        IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x7f00, 0x0001)),
        IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0x11fd, 0x900a)),
    ];

    for ip in blocked {
        assert!(!is_public_ip(*ip), "expected non-public IP blocked: {ip}");
    }

    let allowed: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(17, 253, 144, 10)),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2620, 0x0149, 0x0a44, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv4Addr::new(17, 253, 144, 10).to_ipv6_mapped()),
        IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x11fd, 0x900a)),
    ];

    for ip in allowed {
        assert!(is_public_ip(*ip), "expected public IP allowed: {ip}");
    }

    assert_eq!(
        filter_public_addrs(Vec::new()),
        Err(TransportError::DnsResolutionFailed)
    );
    assert_eq!(
        filter_public_addrs(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 443),
        ]),
        Err(TransportError::BlockedAddress)
    );
    let public_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(17, 253, 144, 10)), 443);
    let filtered = filter_public_addrs(vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        public_addr,
    ])?;
    assert_eq!(filtered, vec![public_addr]);
    Ok(())
}

#[test]
fn cancellation_token_propagates_state_across_clones() {
    let token = CancellationToken::new();
    let clone = token.clone();
    assert!(!token.is_cancelled());
    assert!(!clone.is_cancelled());
    token.cancel();
    assert!(token.is_cancelled());
    assert!(clone.is_cancelled());
}

#[test]
fn auth_request_enforces_endpoint_method_frame_id_and_scope_separation() -> TestResult {
    // General Request cannot use RequestScope::Auth.
    let auth_url = validate(
        "https://idmsa.apple.com/appleauth/auth/signin/init",
        RequestScope::Auth,
    )?;
    assert_eq!(
        Request::post(auth_url).build().err(),
        Some(TransportError::AuthScopeRequiresAuthRequest)
    );

    // GET auth endpoint rejects body.
    assert_eq!(
        AuthRequest::builder(AuthEndpoint::AuthOptions, Region::Global, "frame-1")
            .body(RequestBody::json(Bytes::from_static(b"{}")))
            .build()
            .err(),
        Some(TransportError::InvalidRequest)
    );

    // Invalid frame_id (empty or header-injection chars) is rejected.
    for bad_frame in ["", "frame\r\nX-Evil: 1", "frame with spaces"] {
        assert_eq!(
            AuthRequest::builder(AuthEndpoint::AuthOptions, Region::Global, bad_frame)
                .build()
                .err(),
            Some(TransportError::InvalidHeader),
            "{bad_frame:?}"
        );
    }

    // Debug output redacts secrets and body.
    let req = AuthRequest::builder(
        AuthEndpoint::SignInComplete,
        Region::Global,
        "frame-redaction-1",
    )
    .session_headers(
        AuthSessionHeaders::new()
            .with_scnt(SecretValue::new("TOPSECRET-SCNT")?)
            .with_apple_id_session_id(SecretValue::new("TOPSECRET-SID")?),
    )
    .body(RequestBody::json(Bytes::from_static(
        b"{\"m1\":\"TOPSECRET-PROOF\"}",
    )))
    .build()?;
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("TOPSECRET"));
    assert_eq!(
        TransportError::AuthRedirectBlocked.code(),
        ErrorCode::PolicyViolation
    );
    assert_eq!(
        TransportError::AuthScopeRequiresAuthRequest.code(),
        ErrorCode::PolicyViolation
    );
    Ok(())
}

#[test]
fn typed_service_rejects_wrong_method_before_send() {
    use icloud_policy::{ReadOperation, ServiceId, service_read_url};
    use icloud_transport::Request;
    use icloud_types::Region;
    let Ok(root) = icloud_policy::validate(
        "https://p12-drivews.icloud.com/",
        icloud_policy::RequestScope::Session(Region::Global),
    ) else {
        panic!("root")
    };
    let Ok(url) = service_read_url(
        ServiceId::Drive,
        ReadOperation::DriveFolder,
        Region::Global,
        &root,
        &[],
    ) else {
        panic!("scope")
    };
    let cookie = || match icloud_transport::SecretValue::new("session=fictional") {
        Ok(cookie) => icloud_transport::SessionCredentials::new().with_cookie(cookie),
        Err(_) => panic!("test cookie"),
    };
    assert!(
        Request::get(url.clone())
            .credentials(cookie())
            .build()
            .is_err()
    );
    assert!(
        Request::head(url.clone())
            .credentials(cookie())
            .build()
            .is_err()
    );
    assert!(Request::post(url.clone()).build().is_err());
    let Ok(auth) = icloud_transport::SecretValue::new("fictional") else {
        panic!("test auth")
    };
    assert!(
        Request::post(url.clone())
            .credentials(cookie().with_authorization(auth))
            .build()
            .is_err()
    );
    assert!(Request::post(url).credentials(cookie()).build().is_ok());
}
