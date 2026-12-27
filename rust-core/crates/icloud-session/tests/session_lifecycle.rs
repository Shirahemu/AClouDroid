//! Synthetic lifecycle, concurrency, redaction, and adversarial tests for `icloud-session`.
//!
//! Uses only an injected scripted test transport and in-memory store (zero network I/O,
//! zero real credentials, compile-time separated from production connector).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use icloud_policy::RequestScope;
use icloud_session::{
    COOKIE_WEBAUTH_HSA_TRUST, COOKIE_WEBAUTH_PCS_CLOUDKIT, COOKIE_WEBAUTH_TOKEN, CookieSet, Dsid,
    InMemorySessionStore, ServiceEndpoints, SessionError, SessionHandle, SessionHttpClient,
    SessionHttpFuture, SessionHttpResponse, SessionSeed, SessionStateKind, SessionStore,
    SessionStoreError, generate_client_id, parse_and_validate_setup_response,
};
use icloud_transport::{
    CancellationToken, Method, Request, RequestBody, SecretValue, TransportError,
};
use icloud_types::{ErrorCode, Region};
use tokio::sync::Notify;

type TestResult = Result<(), Box<dyn std::error::Error>>;

type ScriptedResponder = Box<dyn FnOnce(Request) -> SessionHttpFuture<'static> + Send>;

struct ScriptedTransport {
    calls: AtomicUsize,
    responders: Mutex<VecDeque<ScriptedResponder>>,
}

impl ScriptedTransport {
    fn new(responders: Vec<ScriptedResponder>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            responders: Mutex::new(responders.into()),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl SessionHttpClient for ScriptedTransport {
    fn send<'a>(&'a self, request: Request) -> SessionHttpFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let responder = self.responders.lock().ok().and_then(|mut q| q.pop_front());
        match responder {
            Some(f) => f(request),
            None => Box::pin(async { Err(TransportError::ProtocolError) }),
        }
    }
}

fn immediate_resp(
    status: u16,
    scope: RequestScope,
    set_cookies: Vec<&'static str>,
    body: &'static [u8],
) -> ScriptedResponder {
    Box::new(move |_req| {
        Box::pin(async move {
            let mut secrets = Vec::with_capacity(set_cookies.len());
            for c in set_cookies {
                secrets.push(SecretValue::new(c)?);
            }
            Ok(SessionHttpResponse {
                status,
                final_scope: scope,
                set_cookies: secrets,
                body: Bytes::from_static(body),
            })
        })
    })
}

fn synthetic_seed(region: Region, dsid: &str, token: &str) -> Result<SessionSeed, SessionError> {
    let cookie_str = format!(
        r#"{COOKIE_WEBAUTH_TOKEN}="{token}"; {COOKIE_WEBAUTH_HSA_TRUST}="hsa-synth"; {COOKIE_WEBAUTH_PCS_CLOUDKIT}="pcs-synth""#
    );
    let cookies = CookieSet::parse_cookie_header(&cookie_str)?;
    let host_suffix = match region {
        Region::Global => "icloud.com",
        Region::MainlandChina => "icloud.com.cn",
    };
    let setup_json = format!(
        r#"{{
            "dsInfo": {{"dsid": "{dsid}", "hsaVersion": 2}},
            "webservices": {{
                "ckdatabasews": {{"url": "https://p12-ckdatabasews.{host_suffix}:443", "status": "active"}},
                "drivews": {{"url": "https://p12-drivews.{host_suffix}:443", "status": "active"}},
                "docws": {{"url": "https://p12-docws.{host_suffix}:443", "status": "active"}}
            }}
        }}"#
    );
    let parsed = parse_and_validate_setup_response(setup_json.as_bytes(), region)?;
    Ok(SessionSeed {
        region,
        dsid: parsed.dsid,
        endpoints: parsed.endpoints,
        cookies,
        client_id: generate_client_id()?,
    })
}

#[test]
fn cookies_are_deterministic_reject_malformed_and_deduplicate_case_insensitively() -> TestResult {
    let raw = r#"X-APPLE-WEBAUTH-PCS-CloudKit="pcs=="; X-APPLE-WEBAUTH-TOKEN="v=2:t=SYNTH=="; $Path=/; $Version=1; X-APPLE-WEBAUTH-HSA-TRUST="hsa=""#;
    let mut set = CookieSet::parse_cookie_header(raw)?;
    assert!(set.has_required_web_cookies());

    let first = set
        .to_cookie_header()?
        .ok_or("expected non-empty cookie header")?;
    assert_eq!(
        first.expose_secret(),
        "X-APPLE-WEBAUTH-HSA-TRUST=hsa=; X-APPLE-WEBAUTH-PCS-CloudKit=pcs==; X-APPLE-WEBAUTH-TOKEN=v=2:t=SYNTH=="
    );

    // Case-variant duplicate replaces cleanly without growing cookie count.
    let changed = set.apply_set_cookies(&[SecretValue::new(
        "x-apple-webauth-token=\"v=2:t=ROTATED==\"; Path=/; HttpOnly; Secure",
    )?])?;
    assert!(changed);
    assert_eq!(set.len(), 3);
    assert_eq!(
        set.get_ignore_case(COOKIE_WEBAUTH_TOKEN),
        Some("v=2:t=ROTATED==")
    );

    // Max-Age=0 deletes cookie.
    let deleted = set.apply_set_cookies(&[SecretValue::new(
        "X-APPLE-WEBAUTH-HSA-TRUST=deleted; Max-Age=0; Path=/",
    )?])?;
    assert!(deleted);
    assert!(!set.has_hsa_trust());
    assert!(!set.has_required_web_cookies());

    // Malformed cookie inputs fail closed.
    for bad in [
        "missing-equals",
        "=no-name",
        "bad name=val",
        "X-APPLE-WEBAUTH-TOKEN=val\r\nInjected: 1",
    ] {
        assert_eq!(
            CookieSet::parse_cookie_header(bad),
            Err(SessionError::MalformedCookie),
            "{bad:?}"
        );
    }

    // Debug redacts all cookie values.
    let dbg = format!("{set:?}");
    assert!(!dbg.contains("ROTATED"));
    assert!(!dbg.contains("pcs=="));
    Ok(())
}

#[test]
fn setup_response_validates_endpoints_region_and_bounds() -> TestResult {
    let valid_cn = br#"{
        "dsInfo": {"dsid": "100200300", "hsaVersion": 2},
        "webservices": {
            "ckdatabasews": {"url": "https://p12-ckdatabasews.icloud.com.cn:443/", "status": "active"},
            "drivews": {"url": "https://p12-drivews.icloud.com.cn:443", "status": "active"},
            "photosupload": {"url": "https://p12-photosupload.icloud.com.cn:443/", "status": "active"}
        }
    }"#;
    let payload = parse_and_validate_setup_response(valid_cn, Region::MainlandChina)?;
    assert_eq!(payload.dsid.as_str(), "100200300");
    assert_eq!(
        payload.endpoints.drive.as_ref().map(|u| u.url().as_str()),
        Some("https://p12-drivews.icloud.com.cn/")
    );
    assert!(!format!("{payload:?}").contains("100200300"));

    // Cross-region endpoint (Global URL inside MainlandChina session) must fail closed.
    let wrong_region = br#"{
        "dsInfo": {"dsid": "100200300"},
        "webservices": {
            "ckdatabasews": {"url": "https://p12-ckdatabasews.icloud.com:443", "status": "active"}
        }
    }"#;
    assert_eq!(
        parse_and_validate_setup_response(wrong_region, Region::MainlandChina).err(),
        Some(SessionError::InvalidEndpoint(
            icloud_policy::Violation::WrongRegion
        ))
    );

    // Untrusted host must fail closed.
    let untrusted = br#"{
        "dsInfo": {"dsid": "100200300"},
        "webservices": {
            "drivews": {"url": "https://evil.example.invalid:443", "status": "active"}
        }
    }"#;
    assert_eq!(
        parse_and_validate_setup_response(untrusted, Region::Global).err(),
        Some(SessionError::InvalidEndpoint(
            icloud_policy::Violation::UntrustedHost
        ))
    );

    // Missing DSID fails closed.
    let missing_dsid = br#"{"dsInfo": {}, "webservices": {}}"#;
    assert_eq!(
        parse_and_validate_setup_response(missing_dsid, Region::Global).err(),
        Some(SessionError::InvalidValidationResponse)
    );
    Ok(())
}

#[tokio::test]
async fn isolated_accounts_scope_separation_and_atomic_storage_failure() -> TestResult {
    let client = Arc::new(ScriptedTransport::new(Vec::new()));
    let store_global = Arc::new(InMemorySessionStore::new());
    let store_cn = Arc::new(InMemorySessionStore::new());

    let sess_global = SessionHandle::new(Region::Global, client.clone(), store_global.clone())?;
    let sess_cn = SessionHandle::new(Region::MainlandChina, client, store_cn)?;

    // Storage failure during establish must not leave a partial valid session.
    store_global.fail_next_save();
    let seed_g = synthetic_seed(Region::Global, "111111", "tok-global")?;
    assert_eq!(
        sess_global.establish(seed_g),
        Err(SessionError::Storage(SessionStoreError::WriteFailed))
    );
    assert_eq!(sess_global.summary().state, SessionStateKind::SignedOut);
    assert!(sess_global.account_dsid().is_none());

    // Establishing both isolated sessions succeeds independently.
    let sum_g = sess_global.establish(synthetic_seed(Region::Global, "111111", "tok-global")?)?;
    let sum_cn = sess_cn.establish(synthetic_seed(Region::MainlandChina, "222222", "tok-cn")?)?;
    assert_eq!(sum_g.state, SessionStateKind::Active);
    assert_eq!(sum_cn.state, SessionStateKind::Active);
    assert_eq!(sum_g.generation, 1);
    assert_eq!(sum_cn.generation, 1);
    assert_ne!(sess_global.account_dsid(), sess_cn.account_dsid());

    // Cross-region seed is rejected (no silent region switching).
    assert_eq!(
        sess_global.establish(synthetic_seed(Region::MainlandChina, "222222", "tok-cn")?),
        Err(SessionError::RegionMismatch)
    );

    // Account binding check rejects mismatched expected_dsid.
    let other_dsid = Dsid::parse("999999")?;
    assert_eq!(
        sess_global
            .build_session_request(
                Method::Get,
                "https://p12-drivews.icloud.com/item",
                RequestBody::Empty,
                Some(&other_dsid),
                CancellationToken::new(),
            )
            .err(),
        Some(SessionError::AccountMismatch)
    );

    // Explicit CookieFree transfer NEVER attaches credentials even while session is Active.
    let cf_req = sess_global.build_cookie_free_request(
        Method::Get,
        "https://cvws.icloud-content.com/blob?sig=synthetic",
        CancellationToken::new(),
    )?;
    assert!(!cf_req.has_credentials());
    assert_eq!(cf_req.url().scope(), RequestScope::CookieFree);

    // Debug of handle and summary never leaks secrets or DSID.
    let dbg = format!("{sess_global:?}");
    assert!(!dbg.contains("tok-global"));
    assert!(!dbg.contains("111111"));
    Ok(())
}

#[tokio::test]
async fn single_flight_refresh_rotates_cookies_and_replaces_endpoints_without_generation_bump()
-> TestResult {
    let gate = Arc::new(Notify::new());
    let started = Arc::new(Notify::new());
    let gate_clone = Arc::clone(&gate);
    let started_clone = Arc::clone(&started);

    let responder: ScriptedResponder = Box::new(move |req| {
        assert_eq!(req.url().scope(), RequestScope::Session(Region::Global));
        assert!(req.has_credentials());
        Box::pin(async move {
            started_clone.notify_one();
            gate_clone.notified().await;
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::Session(Region::Global),
                set_cookies: vec![SecretValue::new(
                    "X-APPLE-WEBAUTH-TOKEN=\"tok-rotated-2\"; Path=/; Secure",
                )?],
                body: Bytes::from_static(
                    br#"{
                        "dsInfo": {"dsid": "111111", "hsaVersion": 2},
                        "webservices": {
                            "ckdatabasews": {"url": "https://p99-ckdatabasews.icloud.com:443", "status": "active"},
                            "calendar": {"url": "https://p99-calendarws.icloud.com:443", "status": "active"}
                        }
                    }"#,
                ),
            })
        })
    });

    let client = Arc::new(ScriptedTransport::new(vec![responder]));
    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client.clone(), store.clone())?;
    let initial = handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;
    assert_eq!(initial.generation, 1);

    let h1 = handle.clone();
    let h2 = handle.clone();
    let t1 = tokio::spawn(async move { h1.refresh(CancellationToken::new()).await });
    started.notified().await;
    let t2 = tokio::spawn(async move { h2.refresh(CancellationToken::new()).await });
    tokio::task::yield_now().await;
    gate.notify_one();

    let (r1, r2) = tokio::join!(t1, t2);
    let s1 = r1??;
    let s2 = r2??;
    assert_eq!(client.call_count(), 1, "concurrent refreshes must coalesce");
    assert_eq!(
        s1.generation, 1,
        "routine rotation must not bump generation"
    );
    assert_eq!(s2.generation, 1);
    assert!(s1.has_calendar_endpoint);

    let endpoints = handle.endpoints().ok_or("expected active endpoints")?;
    assert_eq!(
        endpoints.ck_database.as_ref().map(|u| u.url().as_str()),
        Some("https://p99-ckdatabasews.icloud.com/")
    );

    let persisted = store.load()?.ok_or("expected persisted record")?;
    assert!(
        persisted
            .cookie_header
            .expose_secret()
            .contains("X-APPLE-WEBAUTH-TOKEN=tok-rotated-2")
    );
    Ok(())
}

#[tokio::test]
async fn logout_during_in_flight_refresh_prevents_session_resurrection() -> TestResult {
    let gate = Arc::new(Notify::new());
    let started = Arc::new(Notify::new());
    let gate_clone = Arc::clone(&gate);
    let started_clone = Arc::clone(&started);

    let refresh_resp: ScriptedResponder = Box::new(move |_req| {
        Box::pin(async move {
            started_clone.notify_one();
            gate_clone.notified().await;
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::Session(Region::Global),
                set_cookies: vec![SecretValue::new("X-APPLE-WEBAUTH-TOKEN=resurrected")?],
                body: Bytes::from_static(
                    br#"{"dsInfo":{"dsid":"111111"},"webservices":{"ckdatabasews":{"url":"https://p12-ckdatabasews.icloud.com"}}}"#,
                ),
            })
        })
    });
    let logout_resp = immediate_resp(200, RequestScope::Session(Region::Global), vec![], b"{}");

    let client = Arc::new(ScriptedTransport::new(vec![refresh_resp, logout_resp]));
    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client, store.clone())?;
    handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;

    let h_refresh = handle.clone();
    let refresh_task =
        tokio::spawn(async move { h_refresh.refresh(CancellationToken::new()).await });
    started.notified().await;

    // Logout runs while refresh is in flight.
    handle.logout(CancellationToken::new()).await?;
    assert_eq!(handle.summary().state, SessionStateKind::LoggedOut);

    // Release the stale refresh response; it must be discarded.
    gate.notify_one();
    let refresh_res = refresh_task.await?;
    assert_eq!(refresh_res, Err(SessionError::SessionInvalidated));
    assert_eq!(handle.summary().state, SessionStateKind::LoggedOut);
    assert!(handle.account_dsid().is_none());
    assert!(store.load()?.is_none());
    Ok(())
}

#[tokio::test]
async fn expiry_conflict_rate_limit_and_cleanup_pending_guard() -> TestResult {
    let client = Arc::new(ScriptedTransport::new(vec![
        immediate_resp(429, RequestScope::Session(Region::Global), vec![], b"{}"),
        immediate_resp(409, RequestScope::Session(Region::Global), vec![], b"{}"),
        immediate_resp(421, RequestScope::Session(Region::Global), vec![], b"{}"),
        immediate_resp(200, RequestScope::Session(Region::Global), vec![], b"{}"),
    ]));
    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client, store.clone())?;
    handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;

    let err_429 = handle.refresh(CancellationToken::new()).await;
    assert_eq!(err_429, Err(SessionError::RateLimited));
    assert_eq!(SessionError::RateLimited.code(), ErrorCode::RateLimited);

    let err_409 = handle.refresh(CancellationToken::new()).await;
    assert_eq!(err_409, Err(SessionError::Conflict));
    assert_eq!(SessionError::Conflict.code(), ErrorCode::Conflict);

    // 421 expires session immediately without silently switching to MainlandChina.
    let err_421 = handle.refresh(CancellationToken::new()).await;
    assert_eq!(err_421, Err(SessionError::SessionExpired));
    assert_eq!(handle.summary().state, SessionStateKind::Expired);

    // Failed cleanup leaves CleanupPending marker blocking new login until retry succeeds.
    store.fail_next_cleanup();
    assert_eq!(
        handle.logout(CancellationToken::new()).await,
        Err(SessionError::Storage(SessionStoreError::CleanupFailed))
    );
    assert_eq!(handle.summary().state, SessionStateKind::CleanupPending);
    assert_eq!(
        handle.establish(synthetic_seed(Region::Global, "222222", "tok-2")?),
        Err(SessionError::CleanupPending)
    );
    assert_eq!(
        handle.restore_from_store(CancellationToken::new()).await,
        Err(SessionError::CleanupPending)
    );

    handle.retry_cleanup()?;
    assert_eq!(handle.summary().state, SessionStateKind::LoggedOut);
    let _ = ServiceEndpoints::default();
    Ok(())
}
