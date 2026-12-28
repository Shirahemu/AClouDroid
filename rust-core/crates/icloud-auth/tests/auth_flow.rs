//! Deterministic SRP-6a known-answer tests and synthetic IDMS Web Auth flow tests.
//!
//! Uses only synthetic fixtures and an injected scripted transport (zero live Apple calls,
//! zero real credentials).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use icloud_auth::{
    AuthError, AuthHeaderSnapshot, AuthHttpClient, AuthHttpFuture, AuthHttpResponse, AuthOutcome,
    AuthState, RecoveryReason, SecretPassword, SrpClient, SrpProtocol, VerificationMethod,
    WebAuthFlow, derive_password_key,
};
use icloud_policy::RequestScope;
use icloud_session::{
    InMemorySessionStore, SessionHandle, SessionHttpClient, SessionHttpFuture, SessionHttpResponse,
    SessionStateKind,
};
use icloud_transport::{
    AuthEndpoint, AuthRequest, CancellationToken, Request, SecretValue, TransportError,
};
use icloud_types::{ErrorCode, Region};

type TestResult = Result<(), Box<dyn std::error::Error>>;

type AuthResponder =
    Box<dyn FnOnce(AuthRequest) -> Result<AuthHttpResponse, TransportError> + Send>;
type SessionResponder =
    Box<dyn FnOnce(Request) -> Result<SessionHttpResponse, TransportError> + Send>;

struct ScriptedAuthTransport {
    auth_calls: Mutex<Vec<AuthEndpoint>>,
    auth_responders: Mutex<VecDeque<AuthResponder>>,
    session_calls: Mutex<Vec<String>>,
    session_responders: Mutex<VecDeque<SessionResponder>>,
}

impl ScriptedAuthTransport {
    fn new(auth_responders: Vec<AuthResponder>, session_responders: Vec<SessionResponder>) -> Self {
        Self {
            auth_calls: Mutex::new(Vec::new()),
            auth_responders: Mutex::new(auth_responders.into()),
            session_calls: Mutex::new(Vec::new()),
            session_responders: Mutex::new(session_responders.into()),
        }
    }

    fn auth_endpoints_called(&self) -> Vec<AuthEndpoint> {
        self.auth_calls
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn session_urls_called(&self) -> Vec<String> {
        self.session_calls
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl AuthHttpClient for ScriptedAuthTransport {
    fn send_auth<'a>(&'a self, request: AuthRequest) -> AuthHttpFuture<'a> {
        if let Ok(mut calls) = self.auth_calls.lock() {
            calls.push(request.endpoint());
        }
        let responder = self
            .auth_responders
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front());
        Box::pin(async move {
            match responder {
                Some(f) => f(request),
                None => Err(TransportError::ProtocolError),
            }
        })
    }

    fn send_session<'a>(&'a self, request: Request) -> SessionHttpFuture<'a> {
        if let Ok(mut calls) = self.session_calls.lock() {
            calls.push(request.url().url().as_str().to_owned());
        }
        let responder = self
            .session_responders
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front());
        Box::pin(async move {
            match responder {
                Some(f) => f(request),
                None => Err(TransportError::ProtocolError),
            }
        })
    }
}

impl SessionHttpClient for ScriptedAuthTransport {
    fn send<'a>(&'a self, request: Request) -> SessionHttpFuture<'a> {
        self.send_session(request)
    }
}

fn decode_hex_vec(hex: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let s = std::str::from_utf8(&bytes[i..i + 2])?;
        out.push(u8::from_str_radix(s, 16)?);
        i += 2;
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn srp_known_answer_interoperability_vectors_match_go_reference() -> TestResult {
    let salt = b"0123456789abcdef";
    let username = "alice@icloud.com";
    let password = SecretPassword::new("correct-horse-battery")?;
    let mut a_raw = [0u8; 32];
    for (idx, slot) in a_raw.iter_mut().enumerate() {
        *slot = (idx + 1) as u8;
    }
    let client = SrpClient::from_private_bytes(a_raw)?;
    assert_eq!(
        encode_hex(&client.a_pub()[..16]),
        "630acdff5d334462d92a29e0b7fa6e20"
    );

    // s2k vector matching go-core/web_auth_srp.go
    let s2k_pw_key = derive_password_key(b"correct-horse-battery", SrpProtocol::S2k, salt, 1000)?;
    assert_eq!(
        encode_hex(s2k_pw_key.as_slice()),
        "de14dfbf23846b288b40244b98ca4f6974a4a3361c35005445f37afbd34c3f5c"
    );
    let s2k_b = decode_hex_vec(
        "9d0054be51a6f34275cac81ca98acdf0b47e393a239fea16fd79252f29ba350b\
         db281d4de83b0c2774d40633026410cfaee0127e2acd5368c72dd12fe7cc8301\
         c85f96367673d5f0de202de797a0eb98ad3cff923f0b795d8c3955b84cdefa44\
         6c839ac17fe02846c53b2b2bc13c972d1a6a72f687616be1d23882c6297d27a3\
         9ef9c35e1556319cf09f98e4c8042d06dc97f04b411cb494ab059f2fc92a6526\
         26cb431947b4763d8ad32ef0fe55ed0b69c2c8480b0e52977bd7276e216a7677\
         1c98e5588f00819426990577b8d57a639eb19ca37400ff7f5bd219b6cb695749\
         579a30cba9ded90a1d91fb8d04f3252b943ad1b754394d4639b5ec846530a7a8",
    )?;
    let s2k_proof = client.process(username, &password, SrpProtocol::S2k, salt, 1000, &s2k_b)?;
    assert_eq!(
        encode_hex(s2k_proof.key()),
        "e66bac0ea41819dbec0232db174611b6c165444844719d1467c4a2581d5be6a6"
    );
    assert_eq!(
        encode_hex(s2k_proof.m1()),
        "8c234e2d09cbbce384829c602d493f5b7e45befb323f41a4e89e1ccd8a1fce88"
    );
    assert_eq!(
        encode_hex(s2k_proof.m2()),
        "ae5dfbef09511e187bd38fe20dc1f4c1205319c47da607cf42f1ade4aa1552ac"
    );
    assert!(s2k_proof.matches_m2(&decode_hex_vec(
        "ae5dfbef09511e187bd38fe20dc1f4c1205319c47da607cf42f1ade4aa1552ac"
    )?));

    // s2k_fo vector matching go-core/web_auth_srp.go
    let fo_pw_key = derive_password_key(b"correct-horse-battery", SrpProtocol::S2kFo, salt, 1000)?;
    assert_eq!(
        encode_hex(fo_pw_key.as_slice()),
        "8ec0c0c14045555e9f79d71e0e3d83acc8d8ec9d63f1d0c0f8017795d7f67426"
    );
    let fo_b = decode_hex_vec(
        "0f24c8f2dd29992c02a04d98acc2b14763ccc612a29bd785746199d65e516aa2\
         3707c29f55c7410976fc0d4bca3d99817e6fcf11478c326c94913d41497732ac\
         c3a1e7721f340b2e6961a3875649bee18ad7ddd237ad2356204af58e16988689\
         c761b3bebdef95b59c14f199e054fc9d25ae7012455903e258129778fb4ef170\
         7c771d56c7ce213dec42e832937eaaba57301fe49f9db4993d3a2da407c7e4a0\
         0ba22d397dd8b4d62c455057eaa1cc66433203bf4f1717dca330319081f9eeb2\
         cd489acb6441a28e79edd86eee95d1566f0cd3c0b53ebba688f287f1e30b23db\
         ff02285243b43d78c0455efec94437d9feab492cec616b0096a024198dbca41e",
    )?;
    let fo_proof = client.process(username, &password, SrpProtocol::S2kFo, salt, 1000, &fo_b)?;
    assert_eq!(
        encode_hex(fo_proof.key()),
        "483caf22af9a042b4396a48886e9af9ca1470a4c921e1718095e8e7c6c716ed1"
    );
    assert_eq!(
        encode_hex(fo_proof.m1()),
        "2a575e9d6dd284bcc39c06b50844cb427553e9537d6929490e130c95fe01ed04"
    );
    assert_eq!(
        encode_hex(fo_proof.m2()),
        "2f7884c4fc907df52f7f97007f809e9d781fdaaaa210a284def1a8d3c4c18a63"
    );

    // Wrong password produces different M1.
    let bad_pw = SecretPassword::new("wrong-password")?;
    let bad_proof = client.process(username, &bad_pw, SrpProtocol::S2k, salt, 1000, &s2k_b)?;
    assert_ne!(bad_proof.m1(), s2k_proof.m1());

    // Malformed SRP challenge inputs fail closed.
    assert_eq!(
        client
            .process(
                username,
                &password,
                SrpProtocol::S2k,
                salt,
                1000,
                &[0u8; 32]
            )
            .err(),
        Some(AuthError::InvalidChallenge)
    );
    assert_eq!(
        client
            .process(username, &password, SrpProtocol::S2k, salt, 0, &s2k_b)
            .err(),
        Some(AuthError::InvalidChallenge)
    );
    assert_eq!(
        SrpProtocol::parse("unknown_proto"),
        Err(AuthError::WebAuthRequired(
            RecoveryReason::UnsupportedProtocol
        ))
    );

    // Redaction check.
    assert!(!format!("{password:?}").contains("correct-horse"));
    assert!(!format!("{s2k_proof:?}").contains("8c234e2d"));
    Ok(())
}

#[tokio::test]
async fn trusted_device_2fa_flow_establishes_validated_session() -> TestResult {
    let salt_b64 = BASE64.encode(b"0123456789abcdef");
    let b_b64 = BASE64.encode([0x12, 0xd6, 0x87]);

    let init_body = format!(
        r#"{{"iteration":100,"salt":"{salt_b64}","protocol":"s2k","b":"{b_b64}","c":"challenge-1"}}"#
    );

    let transport = Arc::new(ScriptedAuthTransport::new(
        vec![
            // 1. SignInInit
            Box::new(move |req| {
                assert_eq!(req.endpoint(), AuthEndpoint::SignInInit);
                Ok(AuthHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot::default(),
                    body: Bytes::from(init_body),
                })
            }),
            // 2. SignInComplete -> 409 (2FA required)
            Box::new(|req| {
                assert_eq!(req.endpoint(), AuthEndpoint::SignInComplete);
                Ok(AuthHttpResponse {
                    status: 409,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot {
                        scnt: Some(SecretValue::new("scnt-synth")?),
                        apple_id_session_id: Some(SecretValue::new("sid-synth")?),
                        ..AuthHeaderSnapshot::default()
                    },
                    body: Bytes::from_static(br#"{"authType":"hsa2"}"#),
                })
            }),
            // 3. AuthOptions
            Box::new(|req| {
                assert_eq!(req.endpoint(), AuthEndpoint::AuthOptions);
                Ok(AuthHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot::default(),
                    body: Bytes::from_static(
                        br#"{
                            "phoneNumberVerification": {
                                "trustedPhoneNumbers": [
                                    {"id": 1, "numberWithDialCode": "+86 *** 8899", "pushMode": "sms"}
                                ]
                            },
                            "trustedDeviceCount": 1
                        }"#,
                    ),
                })
            }),
            // 4. TriggerTrustedDevicePush
            Box::new(|req| {
                assert_eq!(req.endpoint(), AuthEndpoint::TriggerTrustedDevicePush);
                Ok(AuthHttpResponse {
                    status: 202,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot::default(),
                    body: Bytes::new(),
                })
            }),
            // 5. VerifyTrustedDeviceCode (wrong code -> -21669)
            Box::new(|req| {
                assert_eq!(req.endpoint(), AuthEndpoint::VerifyTrustedDeviceCode);
                Ok(AuthHttpResponse {
                    status: 400,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot::default(),
                    body: Bytes::from_static(
                        br#"{"serviceErrors":[{"code":"-21669","message":"Incorrect code"}]}"#,
                    ),
                })
            }),
            // 6. VerifyTrustedDeviceCode (valid code -> 204)
            Box::new(|req| {
                assert_eq!(req.endpoint(), AuthEndpoint::VerifyTrustedDeviceCode);
                Ok(AuthHttpResponse {
                    status: 204,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot::default(),
                    body: Bytes::new(),
                })
            }),
            // 7. TrustBrowser -> returns sessionToken + trustToken
            Box::new(|req| {
                assert_eq!(req.endpoint(), AuthEndpoint::TrustBrowser);
                Ok(AuthHttpResponse {
                    status: 204,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot {
                        apple_session_token: Some(SecretValue::new("ds-sess-tok")?),
                        apple_twosv_trust_token: Some(SecretValue::new("twosv-trust-tok")?),
                        ..AuthHeaderSnapshot::default()
                    },
                    body: Bytes::new(),
                })
            }),
        ],
        vec![
            // 8. accountLogin on explicit MainlandChina setup host
            Box::new(|req| {
                assert_eq!(
                    req.url().scope(),
                    RequestScope::Session(Region::MainlandChina)
                );
                assert!(
                    req.url()
                        .url()
                        .as_str()
                        .starts_with("https://setup.icloud.com.cn/setup/ws/1/accountLogin")
                );
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::MainlandChina),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![
                        SecretValue::new(
                            "X-APPLE-WEBAUTH-TOKEN=\"tok-cn-1\"; Domain=.icloud.com.cn; Path=/; Secure",
                        )?,
                        SecretValue::new(
                            "X-APPLE-WEBAUTH-PCS-CloudKit=\"pcs-cn-1\"; Domain=.icloud.com.cn; Path=/; Secure",
                        )?,
                    ],
                    body: Bytes::from_static(
                        br#"{
                            "dsInfo": {"dsid": "100200300", "hsaVersion": 2},
                            "webservices": {
                                "ckdatabasews": {"url": "https://p12-ckdatabasews.icloud.com.cn:443", "status": "active"}
                            }
                        }"#,
                    ),
                })
            }),
        ],
    ));

    let mut flow = WebAuthFlow::new(transport.clone());
    let outcome = flow
        .begin(
            "alice@icloud.com",
            SecretPassword::new("synthetic-password")?,
            Region::MainlandChina,
            CancellationToken::new(),
        )
        .await?;
    let AuthOutcome::NeedSecondFactor(challenge) = outcome else {
        return Err("expected NeedSecondFactor".into());
    };
    assert!(!challenge.sms_only);
    assert_eq!(challenge.trusted_phones.len(), 1);

    // Wrong code returns InvalidCode and keeps challenge alive.
    let bad = flow
        .verify_code(
            "000000",
            VerificationMethod::TrustedDevice,
            CancellationToken::new(),
        )
        .await;
    assert_eq!(bad.err(), Some(AuthError::InvalidCode));
    assert!(matches!(flow.state(), AuthState::AwaitingSecondFactor(_)));

    // Valid code completes trust + accountLogin and returns a SessionSeed.
    let done = flow
        .verify_code(
            "123456",
            VerificationMethod::TrustedDevice,
            CancellationToken::new(),
        )
        .await?;
    let AuthOutcome::Authenticated(seed) = done else {
        return Err("expected Authenticated".into());
    };
    assert_eq!(flow.state(), &AuthState::Completed);
    assert!(seed.cookies.has_required_web_cookies());

    // Seed installs cleanly into SessionHandle.
    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::MainlandChina, transport, store)?;
    let summary = handle.establish(*seed)?;
    assert_eq!(summary.state, SessionStateKind::Active);
    assert!(summary.has_auth_token);
    assert!(summary.has_hsa_trust);
    assert!(summary.has_cloudkit_pcs);
    assert!(summary.has_ck_database_endpoint);
    Ok(())
}

#[tokio::test]
async fn sms_phone_selection_never_auto_sends_and_enforces_http_200_cooldown() -> TestResult {
    let salt_b64 = BASE64.encode(b"0123456789abcdef");
    let b_b64 = BASE64.encode([0x12, 0xd6, 0x87]);
    let init_body = format!(
        r#"{{"iteration":100,"salt":"{salt_b64}","protocol":"s2k","b":"{b_b64}","c":"c-sms"}}"#
    );

    let transport = Arc::new(ScriptedAuthTransport::new(
        vec![
            Box::new(move |_| {
                Ok(AuthHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot::default(),
                    body: Bytes::from(init_body),
                })
            }),
            Box::new(|_| {
                Ok(AuthHttpResponse {
                    status: 409,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot {
                        scnt: Some(SecretValue::new("scnt-sms")?),
                        apple_id_session_id: Some(SecretValue::new("sid-sms")?),
                        ..AuthHeaderSnapshot::default()
                    },
                    body: Bytes::new(),
                })
            }),
            Box::new(|_| {
                Ok(AuthHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot::default(),
                    body: Bytes::from_static(
                        br#"{
                            "trustedPhoneNumbers": [
                                {"id": 1, "numberWithDialCode": "+1 415-555-0199"},
                                {"id": 2, "numberWithDialCode": "+86 *** 2222"}
                            ],
                            "noTrustedDevices": true
                        }"#,
                    ),
                })
            }),
            // RequestSmsCode for phone 2 returns HTTP 200 with securityCodeCooldown=true
            Box::new(|req| {
                assert_eq!(req.endpoint(), AuthEndpoint::RequestSmsCode);
                Ok(AuthHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot::default(),
                    body: Bytes::from_static(
                        br#"{"phoneNumber":{"id":2},"securityCode":{"securityCodeCooldown":true}}"#,
                    ),
                })
            }),
        ],
        vec![],
    ));

    let mut flow = WebAuthFlow::new(transport.clone());
    let outcome = flow
        .begin(
            "sms@icloud.com",
            SecretPassword::new("pw")?,
            Region::Global,
            CancellationToken::new(),
        )
        .await?;
    let AuthOutcome::NeedSecondFactor(challenge) = outcome else {
        return Err("expected NeedSecondFactor".into());
    };
    assert!(challenge.sms_only);
    assert_eq!(challenge.trusted_phones.len(), 2);

    // Defensive masking: full server-supplied phone number is never retained unmasked in UI DTO,
    // and Debug redacts phone labels completely across TrustedPhone, challenge, and AuthState.
    assert_eq!(challenge.trusted_phones[0].masked_number, "••••0199");
    assert!(!challenge.trusted_phones[0].masked_number.contains("415"));
    assert!(!challenge.trusted_phones[0].masked_number.contains("555"));
    assert_eq!(challenge.trusted_phones[1].masked_number, "••••2222");

    let phone_dbg = format!("{:?}", challenge.trusted_phones[0]);
    let challenge_dbg = format!("{challenge:?}");
    let state_dbg = format!("{:?}", flow.state());
    for dbg in [&phone_dbg, &challenge_dbg, &state_dbg] {
        assert!(!dbg.contains("415"), "{dbg}");
        assert!(!dbg.contains("555"), "{dbg}");
        assert!(!dbg.contains("0199"), "{dbg}");
        assert!(!dbg.contains("2222"), "{dbg}");
    }

    // Must NOT have called RequestSmsCode automatically during begin().
    assert!(
        !transport
            .auth_endpoints_called()
            .contains(&AuthEndpoint::RequestSmsCode)
    );

    // Unlisted or zero phone ID fails closed (no fallback to first phone).
    assert_eq!(
        flow.request_sms(0, CancellationToken::new()).await,
        Err(AuthError::InvalidPhoneSelection)
    );
    assert_eq!(
        flow.request_sms(99, CancellationToken::new()).await,
        Err(AuthError::InvalidPhoneSelection)
    );

    // Explicit phone 2 hits HTTP 200 cooldown -> RateLimited.
    let cooldown = flow.request_sms(2, CancellationToken::new()).await;
    assert_eq!(cooldown, Err(AuthError::RateLimited));
    assert_eq!(AuthError::RateLimited.code(), ErrorCode::RateLimited);

    // Cancelling clears pending challenge so subsequent verify fails with ChallengeExpired.
    flow.cancel();
    assert_eq!(flow.state(), &AuthState::Cancelled);
    assert_eq!(
        flow.verify_code(
            "123456",
            VerificationMethod::Sms { phone_id: 2 },
            CancellationToken::new()
        )
        .await
        .err(),
        Some(AuthError::ChallengeExpired)
    );
    Ok(())
}

#[tokio::test]
async fn challenge_gates_and_region_mismatch_fail_closed_without_bypass_or_region_switch()
-> TestResult {
    // 1. Hashcash gate returns WEB_AUTH_REQUIRED and transitions to RecoveryRequired.
    let hc_transport = Arc::new(ScriptedAuthTransport::new(
        vec![Box::new(|_| {
            Ok(AuthHttpResponse {
                status: 403,
                final_scope: RequestScope::Auth,
                auth_headers: AuthHeaderSnapshot {
                    has_hashcash_challenge: true,
                    ..AuthHeaderSnapshot::default()
                },
                body: Bytes::from_static(br#"{"error":"challenge"}"#),
            })
        })],
        vec![],
    ));
    let mut hc_flow = WebAuthFlow::new(hc_transport);
    let err = hc_flow
        .begin(
            "user@icloud.com",
            SecretPassword::new("pw")?,
            Region::Global,
            CancellationToken::new(),
        )
        .await
        .err();
    assert_eq!(
        err,
        Some(AuthError::WebAuthRequired(
            RecoveryReason::HashcashChallenge
        ))
    );
    assert_eq!(err.map(AuthError::code), Some(ErrorCode::WebAuthRequired));
    assert_eq!(
        hc_flow.state(),
        &AuthState::RecoveryRequired(RecoveryReason::HashcashChallenge)
    );

    // 2. AccountLogin 421 fails with RegionMismatch and NEVER silently retries alternate region.
    let salt_b64 = BASE64.encode(b"0123456789abcdef");
    let b_b64 = BASE64.encode([0x12, 0xd6, 0x87]);
    let init_body = format!(
        r#"{{"iteration":100,"salt":"{salt_b64}","protocol":"s2k_fo","b":"{b_b64}","c":"c-reg"}}"#
    );
    let region_transport = Arc::new(ScriptedAuthTransport::new(
        vec![
            Box::new(move |_| {
                Ok(AuthHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot::default(),
                    body: Bytes::from(init_body),
                })
            }),
            Box::new(|_| {
                Ok(AuthHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Auth,
                    auth_headers: AuthHeaderSnapshot {
                        apple_session_token: Some(SecretValue::new("tok-direct")?),
                        ..AuthHeaderSnapshot::default()
                    },
                    body: Bytes::from_static(b"{}"),
                })
            }),
        ],
        vec![Box::new(|_| {
            Ok(SessionHttpResponse {
                status: 421,
                final_scope: RequestScope::Session(Region::Global),
                content_type: None,
                retry_after_secs: None,
                set_cookies: vec![],
                body: Bytes::from_static(br#"{"error":"wrong region"}"#),
            })
        })],
    ));

    let mut reg_flow = WebAuthFlow::new(region_transport.clone());
    let reg_err = reg_flow
        .begin(
            "cn-user@icloud.com",
            SecretPassword::new("pw")?,
            Region::Global,
            CancellationToken::new(),
        )
        .await
        .err();
    assert_eq!(reg_err, Some(AuthError::RegionMismatch));
    assert_eq!(region_transport.session_urls_called().len(), 1);
    assert!(
        region_transport.session_urls_called()[0]
            .starts_with("https://setup.icloud.com/setup/ws/1/accountLogin")
    );
    Ok(())
}
