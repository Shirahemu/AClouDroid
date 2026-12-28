//! Synthetic lifecycle, concurrency, redaction, and adversarial tests for `icloud-session`.
//!
//! Uses only an injected scripted test transport and in-memory store (zero network I/O,
//! zero real credentials, compile-time separated from production connector).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use bytes::Bytes;
use icloud_policy::{RequestScope, validate};
use icloud_session::{
    COOKIE_WEBAUTH_HSA_TRUST, COOKIE_WEBAUTH_PCS_CLOUDKIT, COOKIE_WEBAUTH_TOKEN, CookieSet, Dsid,
    InMemorySessionStore, ServiceEndpoints, SessionBinding, SessionError, SessionHandle,
    SessionHttpClient, SessionHttpFuture, SessionHttpResponse, SessionSeed, SessionStateKind,
    SessionStore, SessionStoreError, StoredSessionRecord, generate_client_id,
    parse_and_validate_setup_response,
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

/// Wrapper around `InMemorySessionStore` that blocks `load()` on a barrier so tests can race
/// a delayed store load against concurrent `logout()` or `establish()`.
struct DelayedLoadStore {
    inner: InMemorySessionStore,
    load_started: (Mutex<bool>, Condvar),
    allow_load_finish: (Mutex<bool>, Condvar),
}

impl DelayedLoadStore {
    fn new() -> Self {
        Self {
            inner: InMemorySessionStore::new(),
            load_started: (Mutex::new(false), Condvar::new()),
            allow_load_finish: (Mutex::new(false), Condvar::new()),
        }
    }

    fn wait_for_load_started(&self) {
        let (lock, cvar) = &self.load_started;
        if let Ok(mut started) = lock.lock() {
            while !*started {
                started = match cvar.wait(started) {
                    Ok(g) => g,
                    Err(_) => return,
                };
            }
        }
    }

    fn release_load(&self) {
        let (lock, cvar) = &self.allow_load_finish;
        if let Ok(mut allow) = lock.lock() {
            *allow = true;
            cvar.notify_all();
        }
    }
}

impl SessionStore for DelayedLoadStore {
    fn save_atomic(&self, record: &StoredSessionRecord) -> Result<(), SessionStoreError> {
        self.inner.save_atomic(record)
    }

    fn load(&self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
        let record = self.inner.load()?;
        {
            let (lock, cvar) = &self.load_started;
            if let Ok(mut started) = lock.lock() {
                *started = true;
                cvar.notify_all();
            }
        }
        {
            let (lock, cvar) = &self.allow_load_finish;
            if let Ok(mut allow) = lock.lock() {
                while !*allow {
                    allow = match cvar.wait(allow) {
                        Ok(g) => g,
                        Err(_) => return Err(SessionStoreError::ReadFailed),
                    };
                }
            }
        }
        Ok(record)
    }

    fn mark_cleanup_pending(&self) -> Result<(), SessionStoreError> {
        self.inner.mark_cleanup_pending()
    }

    fn complete_cleanup(&self) -> Result<(), SessionStoreError> {
        self.inner.complete_cleanup()
    }

    fn is_cleanup_pending(&self) -> Result<bool, SessionStoreError> {
        self.inner.is_cleanup_pending()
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
                content_type: None,
                retry_after_secs: None,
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
fn cookies_enforce_allowlist_attributes_deletion_and_redaction() -> TestResult {
    let raw = r#"X-APPLE-WEBAUTH-PCS-CloudKit="pcs=="; X-APPLE-WEBAUTH-TOKEN="v=2:t=SYNTH=="; $Path=/; $Version=1; X-APPLE-WEBAUTH-HSA-TRUST="hsa=""#;
    let mut set = CookieSet::parse_cookie_header(raw)?;
    assert!(set.has_required_web_cookies());

    // Non-allowlisted cookie name fails closed in parse_cookie_header and set().
    assert_eq!(
        CookieSet::parse_cookie_header("ARBITRARY_COOKIE=1"),
        Err(SessionError::MalformedCookie)
    );
    assert_eq!(
        set.set("ARBITRARY_COOKIE", "1"),
        Err(SessionError::MalformedCookie)
    );

    let origin = validate(
        "https://setup.icloud.com/setup/ws/1/validate",
        RequestScope::Session(Region::Global),
    )?;

    // Case-variant duplicate replaces cleanly without growing cookie count; unknown Set-Cookie is ignored.
    let changed = set.apply_set_cookies_for_origin(
        &[
            SecretValue::new("UNKNOWN_TRACKER=drop; Path=/; Secure")?,
            SecretValue::new(
                "x-apple-webauth-token=\"v=2:t=ROTATED==\"; Domain=.icloud.com; Path=/; HttpOnly; Secure",
            )?,
        ],
        &origin,
    )?;
    assert!(changed);
    assert_eq!(set.len(), 3);
    assert!(set.has_auth_token());

    // Missing Domain, narrower subdomain Domain, missing Path, narrower Path, missing Secure,
    // cross-region Domain, positive Max-Age, future Expires, and duplicate attributes fail closed.
    for bad_set_cookie in [
        "X-APPLE-WEBAUTH-TOKEN=tok; Path=/; Secure",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=setup.icloud.com; Path=/; Secure",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=.icloud.com; Secure",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=.icloud.com; Path=/",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=.icloud.com.cn; Path=/; Secure",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=.icloud.com; Path=/setup; Secure",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=other.icloud.com; Path=/; Secure",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=.icloud.com; Path=/; Secure; Max-Age=60",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=.icloud.com; Path=/; Secure; Expires=Thu, 01 Jan 2099 00:00:00 GMT",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=.icloud.com; Domain=.icloud.com; Path=/; Secure",
        "X-APPLE-WEBAUTH-TOKEN=tok; Domain=.icloud.com; Path=/; Path=/; Secure",
    ] {
        assert_eq!(
            set.apply_set_cookies_for_origin(&[SecretValue::new(bad_set_cookie)?], &origin),
            Err(SessionError::MalformedCookie),
            "{bad_set_cookie}"
        );
    }

    // Duplicate Cookie header names (including case variants) fail closed.
    assert_eq!(
        CookieSet::parse_cookie_header("X-APPLE-WEBAUTH-TOKEN=a; x-apple-webauth-token=b"),
        Err(SessionError::MalformedCookie)
    );

    // Host-only, narrower Domain/Path, or non-Secure deletions MUST NOT delete root cookies.
    for non_root_del in [
        "X-APPLE-WEBAUTH-HSA-TRUST=deleted; Max-Age=0; Path=/",
        "X-APPLE-WEBAUTH-HSA-TRUST=deleted; Max-Age=0; Path=/; Secure",
        "X-APPLE-WEBAUTH-HSA-TRUST=deleted; Domain=setup.icloud.com; Max-Age=0; Path=/; Secure",
        "X-APPLE-WEBAUTH-HSA-TRUST=deleted; Domain=.icloud.com; Max-Age=0; Path=/setup; Secure",
    ] {
        let changed =
            set.apply_set_cookies_for_origin(&[SecretValue::new(non_root_del)?], &origin)?;
        assert!(!changed, "{non_root_del}");
        assert!(set.has_hsa_trust(), "{non_root_del}");
    }

    // Valid root-scoped deletion (Secure + regional root Domain + Path=/ + Max-Age=0) deletes cookie.
    let deleted = set.apply_set_cookies_for_origin(
        &[SecretValue::new(
            "X-APPLE-WEBAUTH-HSA-TRUST=deleted; Domain=.icloud.com; Max-Age=0; Path=/; Secure",
        )?],
        &origin,
    )?;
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
    assert_ne!(sess_global.account_dsid(), sess_cn.account_dsid());

    // Cross-region seed is rejected (no silent region switching).
    assert_eq!(
        sess_global.establish(synthetic_seed(Region::MainlandChina, "222222", "tok-cn")?),
        Err(SessionError::RegionMismatch)
    );

    // Account + generation binding check rejects mismatched DSID or stale generation.
    let wrong_dsid_binding = SessionBinding::new(Dsid::parse("999999")?, 1);
    assert_eq!(
        sess_global
            .execute_account_request(
                &wrong_dsid_binding,
                Method::Get,
                "https://p12-drivews.icloud.com/item",
                RequestBody::Empty,
                CancellationToken::new(),
            )
            .await
            .err(),
        Some(SessionError::AccountMismatch)
    );
    let wrong_gen_binding = SessionBinding::new(Dsid::parse("111111")?, 99);
    assert_eq!(
        sess_global
            .execute_account_request(
                &wrong_gen_binding,
                Method::Get,
                "https://p12-drivews.icloud.com/item",
                RequestBody::Empty,
                CancellationToken::new(),
            )
            .await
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
async fn staged_restore_never_exposes_credentials_before_validation_and_handles_cancel_error_mismatch()
-> TestResult {
    let store = Arc::new(InMemorySessionStore::new());
    store.save_atomic(&StoredSessionRecord {
        region: Region::Global,
        dsid: Dsid::parse("111111")?,
        generation: 1,
        cookie_header: SecretValue::new(
            "X-APPLE-WEBAUTH-TOKEN=tok-stored; X-APPLE-WEBAUTH-HSA-TRUST=hsa-1",
        )?,
        client_id: generate_client_id()?,
    })?;

    // 1. While /validate is in flight, session stays SignedOut with no exposed credentials,
    //    and cancelling leaves it SignedOut.
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let started_c = Arc::clone(&started);
    let gate_c = Arc::clone(&gate);

    let client = Arc::new(ScriptedTransport::new(vec![
        Box::new(move |_req| {
            Box::pin(async move {
                started_c.notify_one();
                gate_c.notified().await;
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![],
                    body: Bytes::from_static(b"{}"),
                })
            })
        }),
        // 2. DSID mismatch during restore fails closed without becoming Active.
        immediate_resp(
            200,
            RequestScope::Session(Region::Global),
            vec![],
            br#"{"dsInfo":{"dsid":"999999"},"webservices":{"ckdatabasews":{"url":"https://p12-ckdatabasews.icloud.com"}}}"#,
        ),
        // 3. HTTP 401 during restore fails closed without becoming Active.
        immediate_resp(401, RequestScope::Session(Region::Global), vec![], b"{}"),
    ]));

    let handle = SessionHandle::new(Region::Global, client, store.clone())?;
    let cancel = CancellationToken::new();
    let h_clone = handle.clone();
    let c_clone = cancel.clone();
    let restore_task = tokio::spawn(async move { h_clone.restore_from_store(c_clone).await });
    started.notified().await;

    // Must NOT be Active or expose credentials while validation is pending.
    assert_eq!(handle.summary().state, SessionStateKind::SignedOut);
    assert!(handle.account_dsid().is_none());
    assert!(handle.active_binding().is_none());
    let probe_binding = SessionBinding::new(Dsid::parse("111111")?, 1);
    assert_eq!(
        handle
            .execute_account_request(
                &probe_binding,
                Method::Get,
                "https://p12-drivews.icloud.com/item",
                RequestBody::Empty,
                CancellationToken::new(),
            )
            .await
            .err(),
        Some(SessionError::NotAuthenticated)
    );

    cancel.cancel();
    assert_eq!(restore_task.await?, Err(SessionError::Cancelled));
    assert_eq!(handle.summary().state, SessionStateKind::SignedOut);

    // DSID mismatch leaves SignedOut.
    assert_eq!(
        handle.restore_from_store(CancellationToken::new()).await,
        Err(SessionError::AccountMismatch)
    );
    assert_eq!(handle.summary().state, SessionStateKind::SignedOut);

    // Confirmed 401 during restore durably clears the stale stored record and sets Expired.
    assert_eq!(
        handle.restore_from_store(CancellationToken::new()).await,
        Err(SessionError::SessionExpired)
    );
    assert_eq!(handle.summary().state, SessionStateKind::Expired);
    assert!(store.load()?.is_none());
    Ok(())
}

#[tokio::test]
async fn delayed_store_load_versus_new_establish_never_harms_new_state() -> TestResult {
    let store = Arc::new(DelayedLoadStore::new());
    store.save_atomic(&StoredSessionRecord {
        region: Region::Global,
        dsid: Dsid::parse("111111")?,
        generation: 1,
        cookie_header: SecretValue::new("X-APPLE-WEBAUTH-TOKEN=tok-old")?,
        client_id: generate_client_id()?,
    })?;

    let client = Arc::new(ScriptedTransport::new(vec![]));
    let handle = SessionHandle::new(Region::Global, client.clone(), store.clone())?;

    let h_restore = handle.clone();
    let restore_task = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Handle::current();
        rt.block_on(h_restore.restore_from_store(CancellationToken::new()))
    });

    // Wait until restore is blocked inside store.load().
    let store_wait = store.clone();
    tokio::task::spawn_blocking(move || store_wait.wait_for_load_started()).await?;

    // Concurrently establish a brand new account while delayed load is still in flight.
    let new_sum = handle.establish(synthetic_seed(Region::Global, "222222", "tok-new")?)?;
    assert_eq!(new_sum.state, SessionStateKind::Active);
    assert_eq!(
        handle.account_dsid().as_ref().map(Dsid::as_str),
        Some("222222")
    );

    // Release delayed load; restore must fail closed with SessionInvalidated without sending
    // any HTTP request or harming the newly established session.
    store.release_load();
    let restore_res = restore_task.await?;
    assert_eq!(restore_res, Err(SessionError::SessionInvalidated));
    assert_eq!(client.call_count(), 0);
    assert_eq!(handle.summary().state, SessionStateKind::Active);
    assert_eq!(
        handle.account_dsid().as_ref().map(Dsid::as_str),
        Some("222222")
    );
    Ok(())
}

#[tokio::test]
async fn logout_clears_local_state_despite_marker_write_failure_and_scoped_cleanup_never_erases_new_session()
-> TestResult {
    let client = Arc::new(ScriptedTransport::new(vec![immediate_resp(
        200,
        RequestScope::Session(Region::Global),
        vec![],
        b"{}",
    )]));
    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client, store.clone())?;
    handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;
    let binding = handle.active_binding().ok_or("expected active binding")?;

    // Marker write failure during logout MUST still clear local secrets and enter CleanupPending.
    store.fail_next_mark_cleanup();
    assert_eq!(
        handle.logout(CancellationToken::new()).await,
        Err(SessionError::Storage(SessionStoreError::CleanupFailed))
    );
    assert_eq!(handle.summary().state, SessionStateKind::CleanupPending);
    assert!(handle.account_dsid().is_none());
    assert!(!handle.summary().has_auth_token);

    // CleanupPending blocks new auth/establish, restore, refresh, and account requests.
    assert_eq!(
        handle.establish(synthetic_seed(Region::Global, "222222", "tok-2")?),
        Err(SessionError::CleanupPending)
    );
    assert_eq!(
        handle.restore_from_store(CancellationToken::new()).await,
        Err(SessionError::CleanupPending)
    );
    assert_eq!(
        handle.refresh(CancellationToken::new()).await,
        Err(SessionError::CleanupPending)
    );
    assert_eq!(
        handle
            .execute_account_request(
                &binding,
                Method::Get,
                "https://p12-drivews.icloud.com/item",
                RequestBody::Empty,
                CancellationToken::new(),
            )
            .await
            .err(),
        Some(SessionError::CleanupPending)
    );

    // retry_cleanup succeeds and transitions to LoggedOut.
    handle.retry_cleanup()?;
    assert_eq!(handle.summary().state, SessionStateKind::LoggedOut);

    // Establish a new session; a stale retry_cleanup() call MUST NOT erase the new record.
    handle.establish(synthetic_seed(Region::Global, "222222", "tok-2")?)?;
    handle.retry_cleanup()?;
    assert_eq!(handle.summary().state, SessionStateKind::Active);
    let persisted = store
        .load()?
        .ok_or("new persisted record must remain intact")?;
    assert_eq!(persisted.dsid.as_str(), "222222");
    Ok(())
}

#[tokio::test]
async fn single_flight_refresh_rotates_cookies_and_recovers_after_aborted_leader_or_waiter()
-> TestResult {
    let started1 = Arc::new(Notify::new());
    let gate1 = Arc::new(Notify::new());
    let started1_c = Arc::clone(&started1);
    let gate1_c = Arc::clone(&gate1);

    let client = Arc::new(ScriptedTransport::new(vec![
        // Flight 1 (leader will be aborted while blocked here)
        Box::new(move |_req| {
            Box::pin(async move {
                started1_c.notify_one();
                gate1_c.notified().await;
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![],
                    body: Bytes::from_static(b"{}"),
                })
            })
        }),
        // Flight 2 (retry after leader abort succeeds and rotates cookie)
        Box::new(move |req| {
            assert_eq!(req.url().scope(), RequestScope::Session(Region::Global));
            assert!(req.has_credentials());
            Box::pin(async move {
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![SecretValue::new(
                        "X-APPLE-WEBAUTH-TOKEN=\"tok-rotated-2\"; Domain=.icloud.com; Path=/; Secure",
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
        }),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client.clone(), store.clone())?;
    let initial = handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;
    assert_eq!(initial.generation, 1);

    let h_leader = handle.clone();
    let h_waiter = handle.clone();
    let leader_task = tokio::spawn(async move { h_leader.refresh(CancellationToken::new()).await });
    started1.notified().await;
    let waiter_task = tokio::spawn(async move { h_waiter.refresh(CancellationToken::new()).await });
    tokio::task::yield_now().await;

    // Abort leader task; RAII RefreshFlightGuard must wake waiter and clear flight slot.
    leader_task.abort();
    let _ = leader_task.await;
    assert_eq!(waiter_task.await?, Err(SessionError::Cancelled));

    // Subsequent retry succeeds cleanly without dead watch or stuck in_flight slot.
    let retry_sum = handle.refresh(CancellationToken::new()).await?;
    assert_eq!(
        retry_sum.generation, 1,
        "routine rotation must not bump generation"
    );
    assert!(retry_sum.has_calendar_endpoint);
    assert_eq!(client.call_count(), 2);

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
                content_type: None,
                retry_after_secs: None,
                set_cookies: vec![SecretValue::new(
                    "X-APPLE-WEBAUTH-TOKEN=resurrected; Domain=.icloud.com; Path=/; Secure",
                )?],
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

    handle.logout(CancellationToken::new()).await?;
    assert_eq!(handle.summary().state, SessionStateKind::LoggedOut);

    gate.notify_one();
    let refresh_res = refresh_task.await?;
    assert_eq!(refresh_res, Err(SessionError::SessionInvalidated));
    assert_eq!(handle.summary().state, SessionStateKind::LoggedOut);
    assert!(handle.account_dsid().is_none());
    assert!(store.load()?.is_none());
    Ok(())
}

#[tokio::test]
async fn account_execution_cancels_on_account_switch_and_prevents_stale_commit() -> TestResult {
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let started_c = Arc::clone(&started);
    let gate_c = Arc::clone(&gate);

    let client = Arc::new(ScriptedTransport::new(vec![Box::new(move |_req| {
        Box::pin(async move {
            started_c.notify_one();
            gate_c.notified().await;
            Ok(SessionHttpResponse {
                status: 200,
                final_scope: RequestScope::Session(Region::Global),
                content_type: None,
                retry_after_secs: None,
                set_cookies: vec![SecretValue::new(
                    "X-APPLE-WEBAUTH-TOKEN=stale-account-1; Domain=.icloud.com; Path=/; Secure",
                )?],
                body: Bytes::from_static(b"{\"stale\":true}"),
            })
        })
    })]));
    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client, store.clone())?;
    handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;
    let binding_1 = handle.active_binding().ok_or("expected binding")?;

    let h_exec = handle.clone();
    let b_exec = binding_1.clone();
    let exec_task = tokio::spawn(async move {
        h_exec
            .execute_account_request(
                &b_exec,
                Method::Get,
                "https://p12-drivews.icloud.com/item",
                RequestBody::Empty,
                CancellationToken::new(),
            )
            .await
    });
    started.notified().await;

    // Switch account while account 1's request is in flight.
    handle.establish(synthetic_seed(Region::Global, "222222", "tok-2")?)?;
    gate.notify_one();

    // Account 1's request must fail with SessionInvalidated and never overwrite account 2's cookies.
    assert_eq!(
        exec_task.await?.err(),
        Some(SessionError::SessionInvalidated)
    );
    let persisted = store.load()?.ok_or("expected account 2 persisted")?;
    assert_eq!(persisted.dsid.as_str(), "222222");
    assert!(persisted.cookie_header.expose_secret().contains("tok-2"));
    assert!(
        !persisted
            .cookie_header
            .expose_secret()
            .contains("stale-account-1")
    );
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

#[tokio::test]
async fn caller_cancellation_before_commit_prevents_restore_and_account_commit() -> TestResult {
    // 1. Restore: caller cancels right as /validate returns 200 OK -> must NOT commit Active.
    let store = Arc::new(InMemorySessionStore::new());
    store.save_atomic(&StoredSessionRecord {
        region: Region::Global,
        dsid: Dsid::parse("111111")?,
        generation: 1,
        cookie_header: SecretValue::new("X-APPLE-WEBAUTH-TOKEN=tok-stored")?,
        client_id: generate_client_id()?,
    })?;

    let restore_cancel = CancellationToken::new();
    let restore_cancel_c = restore_cancel.clone();
    let acct_cancel = CancellationToken::new();
    let acct_cancel_c = acct_cancel.clone();

    let client = Arc::new(ScriptedTransport::new(vec![
        Box::new(move |_req| {
            Box::pin(async move {
                restore_cancel_c.cancel();
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![SecretValue::new(
                        "X-APPLE-WEBAUTH-TOKEN=tok-rotated-restore; Domain=.icloud.com; Path=/; Secure",
                    )?],
                    body: Bytes::from_static(
                        br#"{"dsInfo":{"dsid":"111111"},"webservices":{"ckdatabasews":{"url":"https://p12-ckdatabasews.icloud.com"}}}"#,
                    ),
                })
            })
        }),
        Box::new(move |_req| {
            Box::pin(async move {
                acct_cancel_c.cancel();
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![SecretValue::new(
                        "X-APPLE-WEBAUTH-TOKEN=tok-rotated-acct; Domain=.icloud.com; Path=/; Secure",
                    )?],
                    body: Bytes::from_static(b"{\"ok\":true}"),
                })
            })
        }),
    ]));

    let handle = SessionHandle::new(Region::Global, client, store.clone())?;
    assert_eq!(
        handle.restore_from_store(restore_cancel).await,
        Err(SessionError::Cancelled)
    );
    assert_eq!(handle.summary().state, SessionStateKind::SignedOut);
    let stored_after_restore = store.load()?.ok_or("expected original stored record")?;
    assert_eq!(
        stored_after_restore.cookie_header.expose_secret(),
        "X-APPLE-WEBAUTH-TOKEN=tok-stored"
    );

    // 2. Account execution: caller cancels right as transport returns 200 OK -> must NOT commit cookie rotation.
    handle.establish(synthetic_seed(Region::Global, "111111", "tok-active")?)?;
    let binding = handle.active_binding().ok_or("expected active binding")?;
    assert_eq!(
        handle
            .execute_account_request(
                &binding,
                Method::Get,
                "https://p12-drivews.icloud.com/item",
                RequestBody::Empty,
                acct_cancel,
            )
            .await
            .err(),
        Some(SessionError::Cancelled)
    );
    let stored_after_acct = store.load()?.ok_or("expected active stored record")?;
    assert!(
        stored_after_acct
            .cookie_header
            .expose_secret()
            .contains("tok-active")
    );
    assert!(
        !stored_after_acct
            .cookie_header
            .expose_secret()
            .contains("tok-rotated-acct")
    );
    Ok(())
}

#[tokio::test]
async fn root_auth_deletion_on_200_and_401_421_atomically_revoke_cancel_parallel_and_clear_store()
-> TestResult {
    // 1. Account request returning 200 with valid root-scoped auth-token deletion cancels
    //    parallel request, zeroizes local secrets, and durably clears stored record.
    let parallel_started = Arc::new(Notify::new());
    let parallel_gate = Arc::new(Notify::new());
    let ps_c = Arc::clone(&parallel_started);
    let pg_c = Arc::clone(&parallel_gate);

    let client = Arc::new(ScriptedTransport::new(vec![
        // Parallel account request stays in flight
        Box::new(move |_req| {
            Box::pin(async move {
                ps_c.notify_one();
                pg_c.notified().await;
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![],
                    body: Bytes::from_static(b"{}"),
                })
            })
        }),
        // Revoking account request returns 200 with root-scoped Max-Age=0 deletion of auth token
        immediate_resp(
            200,
            RequestScope::Session(Region::Global),
            vec!["X-APPLE-WEBAUTH-TOKEN=; Domain=.icloud.com; Path=/; Secure; Max-Age=0"],
            b"{}",
        ),
        // 429 and 503 on a fresh session are NOT revocation
        immediate_resp(429, RequestScope::Session(Region::Global), vec![], b"{}"),
        immediate_resp(503, RequestScope::Session(Region::Global), vec![], b"{}"),
        // CookieFree redirect response is rejected fail-closed
        immediate_resp(200, RequestScope::CookieFree, vec![], b"redirected-body"),
        // 401 with persistence failure enters fail-closed CleanupPending
        immediate_resp(401, RequestScope::Session(Region::Global), vec![], b"{}"),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client, store.clone())?;
    handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;
    let binding = handle.active_binding().ok_or("expected binding")?;

    let h_par = handle.clone();
    let b_par = binding.clone();
    let parallel_task = tokio::spawn(async move {
        h_par
            .execute_account_request(
                &b_par,
                Method::Get,
                "https://p12-drivews.icloud.com/parallel",
                RequestBody::Empty,
                CancellationToken::new(),
            )
            .await
    });
    parallel_started.notified().await;

    let revoke_err = handle
        .execute_account_request(
            &binding,
            Method::Get,
            "https://p12-drivews.icloud.com/revoke",
            RequestBody::Empty,
            CancellationToken::new(),
        )
        .await
        .err();
    assert_eq!(revoke_err, Some(SessionError::SessionExpired));
    assert_eq!(handle.summary().state, SessionStateKind::Expired);
    assert!(!handle.summary().has_auth_token);
    assert!(handle.account_dsid().is_none());
    assert!(store.load()?.is_none(), "persisted record must be cleared");
    assert_eq!(
        parallel_task.await?.err(),
        Some(SessionError::SessionInvalidated),
        "parallel request must be cancelled on atomic revocation"
    );

    // 2. 429 and 503 are NOT revocation; CookieFree redirect body is rejected fail-closed.
    handle.establish(synthetic_seed(Region::Global, "222222", "tok-2")?)?;
    let binding2 = handle.active_binding().ok_or("expected binding2")?;

    let r429 = handle
        .execute_account_request(
            &binding2,
            Method::Get,
            "https://p12-drivews.icloud.com/rate",
            RequestBody::Empty,
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(r429.status, 429);
    assert_eq!(handle.summary().state, SessionStateKind::Active);
    assert!(store.load()?.is_some());

    let r503 = handle
        .execute_account_request(
            &binding2,
            Method::Get,
            "https://p12-drivews.icloud.com/err",
            RequestBody::Empty,
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(r503.status, 503);
    assert_eq!(handle.summary().state, SessionStateKind::Active);

    let cf_err = handle
        .execute_account_request(
            &binding2,
            Method::Get,
            "https://p12-drivews.icloud.com/redir",
            RequestBody::Empty,
            CancellationToken::new(),
        )
        .await
        .err();
    assert_eq!(cf_err, Some(SessionError::RegionMismatch));
    assert_eq!(handle.summary().state, SessionStateKind::Active);

    // 3. Confirmed 401 when store cleanup fails enters fail-closed CleanupPending.
    store.fail_next_cleanup();
    let fail_clear_err = handle
        .execute_account_request(
            &binding2,
            Method::Get,
            "https://p12-drivews.icloud.com/unauth",
            RequestBody::Empty,
            CancellationToken::new(),
        )
        .await
        .err();
    assert_eq!(
        fail_clear_err,
        Some(SessionError::Storage(SessionStoreError::CleanupFailed))
    );
    assert_eq!(handle.summary().state, SessionStateKind::CleanupPending);
    assert!(handle.account_dsid().is_none());
    assert!(!handle.summary().has_auth_token);
    Ok(())
}

#[tokio::test]
async fn refresh_200_auth_deletion_revokes_and_stale_401_after_account_switch_never_touches_new_session()
-> TestResult {
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let s_c = Arc::clone(&started);
    let g_c = Arc::clone(&gate);

    let client = Arc::new(ScriptedTransport::new(vec![
        // 1. Refresh returns 200 with valid root-scoped auth-token deletion -> atomic revocation.
        immediate_resp(
            200,
            RequestScope::Session(Region::Global),
            vec![
                "X-APPLE-WEBAUTH-TOKEN=; Domain=.icloud.com; Path=/; Secure; Max-Age=0",
            ],
            br#"{"dsInfo":{"dsid":"111111"},"webservices":{"ckdatabasews":{"url":"https://p12-ckdatabasews.icloud.com"}}}"#,
        ),
        // 2. In-flight refresh on account 2 receives 401 AFTER account 3 is established.
        Box::new(move |_req| {
            Box::pin(async move {
                s_c.notify_one();
                g_c.notified().await;
                Ok(SessionHttpResponse {
                    status: 401,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![],
                    body: Bytes::from_static(b"{}"),
                })
            })
        }),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client, store.clone())?;
    handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;

    assert_eq!(
        handle.refresh(CancellationToken::new()).await,
        Err(SessionError::SessionExpired)
    );
    assert_eq!(handle.summary().state, SessionStateKind::Expired);
    assert!(store.load()?.is_none());

    // Establish account 2, start refresh, then switch to account 3 before 401 arrives.
    handle.establish(synthetic_seed(Region::Global, "222222", "tok-2")?)?;
    let h_ref = handle.clone();
    let ref_task = tokio::spawn(async move { h_ref.refresh(CancellationToken::new()).await });
    started.notified().await;

    handle.establish(synthetic_seed(Region::Global, "333333", "tok-3")?)?;
    gate.notify_one();

    // Stale 401 must return SessionInvalidated and NEVER touch account 3 or its stored record.
    assert_eq!(ref_task.await?, Err(SessionError::SessionInvalidated));
    assert_eq!(handle.summary().state, SessionStateKind::Active);
    assert_eq!(
        handle.account_dsid().as_ref().map(Dsid::as_str),
        Some("333333")
    );
    let persisted = store.load()?.ok_or("account 3 record must remain intact")?;
    assert_eq!(persisted.dsid.as_str(), "333333");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publish_permit_linearizes_against_transitions_and_rejects_same_thread_reentrancy()
-> TestResult {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    #[derive(Clone, Copy)]
    enum Transition {
        Logout,
        Revoke401,
        Switch,
    }

    for transition in [
        Transition::Logout,
        Transition::Revoke401,
        Transition::Switch,
    ] {
        let client = Arc::new(ScriptedTransport::new(match transition {
            Transition::Logout => vec![immediate_resp(
                200,
                RequestScope::Session(Region::Global),
                vec![],
                b"{}",
            )],
            Transition::Revoke401 => vec![immediate_resp(
                401,
                RequestScope::Session(Region::Global),
                vec![],
                b"{}",
            )],
            Transition::Switch => vec![],
        }));

        let store = Arc::new(InMemorySessionStore::new());
        let handle = SessionHandle::new(Region::Global, client, store)?;
        handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;
        let binding = handle.active_binding().ok_or("expected active binding")?;

        // Pre-cancelled token never acquires a PublishPermit.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            handle.acquire_publish_permit(&binding, &cancelled).err(),
            Some(SessionError::Cancelled)
        );

        // Same-thread re-entrancy into transition methods while holding a PublishPermit
        // MUST fail closed with SessionError::Conflict instead of deadlocking!
        {
            let permit = handle.acquire_publish_permit(&binding, &CancellationToken::new())?;
            assert_eq!(permit.binding(), &binding);
            assert_eq!(
                handle.establish(synthetic_seed(Region::Global, "333333", "tok-reentrant")?),
                Err(SessionError::Conflict)
            );
            assert_eq!(handle.retry_cleanup(), Err(SessionError::Conflict));
        }

        // Park while holding PublishPermit; verify concurrent transition blocks until permit drops.
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let published = Arc::new(AtomicBool::new(false));
        let published_c = Arc::clone(&published);

        let h_pub = handle.clone();
        let b_pub = binding.clone();
        let pub_task = tokio::task::spawn_blocking(move || -> Result<(), SessionError> {
            let _permit = h_pub.acquire_publish_permit(&b_pub, &CancellationToken::new())?;
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
            published_c.store(true, Ordering::SeqCst);
            Ok(())
        });

        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(2)))
            .await??;

        let h_tr = handle.clone();
        let b_tr = binding.clone();
        let seed_b = synthetic_seed(Region::Global, "222222", "tok-2")?;
        let mut tr_task = tokio::spawn(async move {
            match transition {
                Transition::Logout => {
                    let _ = h_tr.logout(CancellationToken::new()).await;
                }
                Transition::Revoke401 => {
                    let _ = h_tr
                        .execute_account_request(
                            &b_tr,
                            Method::Get,
                            "https://p12-drivews.icloud.com/item",
                            RequestBody::Empty,
                            CancellationToken::new(),
                        )
                        .await;
                }
                Transition::Switch => {
                    let _ = h_tr.establish(seed_b);
                }
            }
        });

        // Transition MUST wait for the in-progress PublishPermit to drop.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut tr_task)
                .await
                .is_err(),
            "session transition must not complete while PublishPermit is held"
        );
        assert!(!published.load(Ordering::SeqCst));

        // Release permit; publication completes strictly before transition commits.
        let _ = release_tx.send(());
        assert_eq!(pub_task.await?, Ok(()));
        assert!(published.load(Ordering::SeqCst));
        tr_task.await?;

        // Subsequent stale acquire_publish_permit with old binding fails closed.
        assert!(
            handle
                .acquire_publish_permit(&binding, &CancellationToken::new())
                .is_err()
        );
    }

    Ok(())
}

#[tokio::test]
async fn active_snapshot_and_bounded_account_request_propagate_typed_metadata_and_pre_read_limit()
-> TestResult {
    let client = Arc::new(ScriptedTransport::new(vec![
        Box::new(|req| {
            Box::pin(async move {
                // Verify max_response_bytes is configured on Request BEFORE reading body.
                let dbg = format!("{req:?}");
                assert!(dbg.contains("4096"), "expected 4096 limit in {dbg}");
                Ok(SessionHttpResponse {
                    status: 429,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: Some("application/json".to_owned()),
                    retry_after_secs: Some(30),
                    set_cookies: vec![],
                    body: Bytes::from_static(br#"{"serverErrorCode":"THROTTLED"}"#),
                })
            })
        }),
        Box::new(|req| {
            Box::pin(async move {
                let dbg = format!("{req:?}");
                assert!(dbg.contains("128"), "expected 128 limit in {dbg}");
                // Simulate transport enforcing max_response_bytes before buffering full body.
                Err(icloud_transport::TransportError::ResponseTooLarge)
            })
        }),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client, store)?;
    assert_eq!(
        handle.active_snapshot().err(),
        Some(SessionError::NotAuthenticated)
    );

    let seed = synthetic_seed(Region::Global, "111111", "tok-1")?;
    let expected_client_id = seed.client_id.clone();
    handle.establish(seed)?;

    let snap = handle.active_snapshot()?;
    assert_eq!(snap.summary.state, SessionStateKind::Active);
    assert_eq!(snap.binding.dsid().as_str(), "111111");
    assert_eq!(snap.binding.generation(), 1);
    assert_eq!(snap.client_id, expected_client_id);
    assert!(snap.endpoints.ck_database.is_some());

    let resp = handle
        .execute_account_request_bounded(
            &snap.binding,
            Method::Post,
            "https://p12-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list",
            RequestBody::json(Bytes::from_static(b"{}")),
            4096,
            CancellationToken::new(),
        )
        .await?;
    assert_eq!(resp.status, 429);
    assert_eq!(resp.content_type.as_deref(), Some("application/json"));
    assert_eq!(resp.retry_after_secs, Some(30));

    let limit_err = handle
        .execute_account_request_bounded(
            &snap.binding,
            Method::Post,
            "https://p12-ckdatabasews.icloud.com/database/1/com.apple.photos.cloud/production/private/zones/list",
            RequestBody::json(Bytes::from_static(b"{}")),
            128,
            CancellationToken::new(),
        )
        .await
        .err();
    assert_eq!(
        limit_err,
        Some(SessionError::Transport(
            icloud_transport::TransportError::ResponseTooLarge
        ))
    );
    Ok(())
}

#[tokio::test]
async fn write_failed_preserves_active_while_commit_uncertain_invalidates_and_recovers()
-> TestResult {
    let parallel_started = Arc::new(Notify::new());
    let parallel_started_c = Arc::clone(&parallel_started);
    let parallel_release = Arc::new(Notify::new());
    let parallel_release_c = Arc::clone(&parallel_release);

    let stale_refresh_started = Arc::new(Notify::new());
    let stale_refresh_started_c = Arc::clone(&stale_refresh_started);
    let stale_refresh_release = Arc::new(Notify::new());
    let stale_refresh_release_c = Arc::clone(&stale_refresh_release);

    let client = Arc::new(ScriptedTransport::new(vec![
        // 1. execute_account_request cookie rotation with pre-rename WriteFailed.
        immediate_resp(
            200,
            RequestScope::Session(Region::Global),
            vec!["X-APPLE-WEBAUTH-TOKEN=tok-rot-fail; Domain=.icloud.com; Path=/; Secure"],
            b"{\"ok\":true}",
        ),
        // 2. Parallel in-flight account request that must be cancelled by CommitUncertain.
        Box::new(move |_req| {
            Box::pin(async move {
                parallel_started_c.notify_one();
                parallel_release_c.notified().await;
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![],
                    body: Bytes::from_static(b"{}"),
                })
            })
        }),
        // 3. execute_account_request cookie rotation triggering CommitUncertain.
        immediate_resp(
            200,
            RequestScope::Session(Region::Global),
            vec!["X-APPLE-WEBAUTH-TOKEN=tok-rot-uncertain; Domain=.icloud.com; Path=/; Secure"],
            b"{\"ok\":true}",
        ),
        // 4. Stale refresh from epoch A that returns rotated cookie AFTER switch to epoch B.
        Box::new(move |_req| {
            Box::pin(async move {
                stale_refresh_started_c.notify_one();
                stale_refresh_release_c.notified().await;
                Ok(SessionHttpResponse {
                    status: 200,
                    final_scope: RequestScope::Session(Region::Global),
                    content_type: None,
                    retry_after_secs: None,
                    set_cookies: vec![SecretValue::new(
                        "X-APPLE-WEBAUTH-TOKEN=tok-stale-rot; Domain=.icloud.com; Path=/; Secure",
                    )?],
                    body: Bytes::from_static(
                        br#"{"dsInfo":{"dsid":"444444"},"webservices":{"ckdatabasews":{"url":"https://p12-ckdatabasews.icloud.com"}}}"#,
                    ),
                })
            })
        }),
    ]));

    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client, Arc::clone(&store))?;
    handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;
    let binding1 = handle.active_binding().ok_or("expected binding1")?;

    // 1. Pre-rename WriteFailed on account switch leaves Active account 1 and durable record untouched.
    store.fail_next_save();
    assert_eq!(
        handle.establish(synthetic_seed(Region::Global, "222222", "tok-2")?),
        Err(SessionError::Storage(SessionStoreError::WriteFailed))
    );
    assert_eq!(handle.summary().state, SessionStateKind::Active);
    assert_eq!(handle.active_binding(), Some(binding1.clone()));
    let stored = store.load()?.ok_or("account 1 record must remain intact")?;
    assert_eq!(stored.dsid.as_str(), "111111");
    assert!(stored.cookie_header.expose_secret().contains("tok-1"));

    // 2. Pre-rename WriteFailed on execute_account_request cookie rotation preserves Active.
    store.fail_next_save();
    assert_eq!(
        handle
            .execute_account_request(
                &binding1,
                Method::Get,
                "https://p12-drivews.icloud.com/item",
                RequestBody::Empty,
                CancellationToken::new(),
            )
            .await
            .err(),
        Some(SessionError::Storage(SessionStoreError::WriteFailed))
    );
    assert_eq!(handle.summary().state, SessionStateKind::Active);
    assert_eq!(handle.active_binding(), Some(binding1.clone()));

    // 3. CommitUncertain on execute_account_request invalidates Active session, cancels parallel
    //    in-flight request, clears secrets/endpoints, enters CleanupPending, and blocks new ops.
    let h_par = handle.clone();
    let b_par = binding1.clone();
    let par_task = tokio::spawn(async move {
        h_par
            .execute_account_request(
                &b_par,
                Method::Get,
                "https://p12-drivews.icloud.com/parallel",
                RequestBody::Empty,
                CancellationToken::new(),
            )
            .await
    });
    parallel_started.notified().await;

    store.fail_next_save_uncertain();
    assert_eq!(
        handle
            .execute_account_request(
                &binding1,
                Method::Get,
                "https://p12-drivews.icloud.com/rotate",
                RequestBody::Empty,
                CancellationToken::new(),
            )
            .await
            .err(),
        Some(SessionError::Storage(SessionStoreError::CommitUncertain))
    );
    assert_eq!(handle.summary().state, SessionStateKind::CleanupPending);
    assert!(handle.active_binding().is_none());
    assert!(handle.endpoints().is_none());
    assert!(store.is_cleanup_pending()?);

    parallel_release.notify_one();
    assert_eq!(
        par_task.await?.err(),
        Some(SessionError::SessionInvalidated)
    );

    // Blocked until retry_cleanup succeeds.
    assert_eq!(
        handle.establish(synthetic_seed(Region::Global, "333333", "tok-3")?),
        Err(SessionError::CleanupPending)
    );
    assert_eq!(
        handle.restore_from_store(CancellationToken::new()).await,
        Err(SessionError::CleanupPending)
    );

    // Recovery via retry_cleanup -> LoggedOut.
    handle.retry_cleanup()?;
    assert_eq!(handle.summary().state, SessionStateKind::LoggedOut);
    assert!(!store.is_cleanup_pending()?);

    // 4. CommitUncertain on staged establish (from LoggedOut) never publishes Active and enters CleanupPending.
    store.fail_next_save_uncertain();
    assert_eq!(
        handle.establish(synthetic_seed(Region::Global, "333333", "tok-3")?),
        Err(SessionError::Storage(SessionStoreError::CommitUncertain))
    );
    assert_eq!(handle.summary().state, SessionStateKind::CleanupPending);
    assert!(handle.active_binding().is_none());
    handle.retry_cleanup()?;
    assert_eq!(handle.summary().state, SessionStateKind::LoggedOut);

    // 5. Late failure / rotation of old epoch never destroys a newer established epoch.
    handle.establish(synthetic_seed(Region::Global, "444444", "tok-4")?)?;
    let h_ref = handle.clone();
    let stale_ref_task = tokio::spawn(async move { h_ref.refresh(CancellationToken::new()).await });
    stale_refresh_started.notified().await;

    // Switch to account 5 (new epoch) while account 4's refresh is in flight.
    handle.establish(synthetic_seed(Region::Global, "555555", "tok-5")?)?;
    // Arm CommitUncertain on store: stale refresh MUST reject by epoch BEFORE calling save_atomic!
    store.fail_next_save_uncertain();
    stale_refresh_release.notify_one();

    assert_eq!(stale_ref_task.await?, Err(SessionError::SessionInvalidated));
    assert_eq!(handle.summary().state, SessionStateKind::Active);
    assert_eq!(
        handle.account_dsid().as_ref().map(Dsid::as_str),
        Some("555555")
    );
    Ok(())
}

#[tokio::test]
async fn begin_logout_local_blocks_establish_before_finish_logout_polled() -> TestResult {
    let client = Arc::new(ScriptedTransport::new(vec![immediate_resp(
        200,
        RequestScope::Session(Region::Global),
        vec![],
        b"{}",
    )]));
    let store = Arc::new(InMemorySessionStore::new());
    let handle = SessionHandle::new(Region::Global, client, Arc::clone(&store))?;
    handle.establish(synthetic_seed(Region::Global, "111111", "tok-1")?)?;

    // Synchronous Phase 1 immediately transitions to CleanupPending and clears secrets.
    let pending = handle.begin_logout_local()?;
    assert_eq!(handle.summary().state, SessionStateKind::CleanupPending);
    assert!(handle.active_binding().is_none());
    assert!(store.is_cleanup_pending()?);
    assert!(!format!("{pending:?}").contains("tok-1"));

    // Any establish() racing before finish_logout() is polled MUST fail closed with CleanupPending.
    assert_eq!(
        handle.establish(synthetic_seed(Region::Global, "222222", "tok-2")?),
        Err(SessionError::CleanupPending)
    );

    // Phase 2 completes remote best-effort logout and scoped cleanup -> LoggedOut.
    handle
        .finish_logout(pending, CancellationToken::new())
        .await?;
    assert_eq!(handle.summary().state, SessionStateKind::LoggedOut);
    assert!(!store.is_cleanup_pending()?);

    // New establish succeeds cleanly after finish_logout completes.
    handle.establish(synthetic_seed(Region::Global, "222222", "tok-2")?)?;
    assert_eq!(handle.summary().state, SessionStateKind::Active);
    Ok(())
}
