//! Synthetic in-process transport, compiled exclusively with stage3-fixture.
//! No Transport object, socket, host override, or fallback to production HTTP.
use crate::{scoped::ScopedService, store_worker::StoreWorkerProxy};
use bytes::Bytes;
use icloud_auth::{AuthHeaderSnapshot, AuthHttpClient, AuthHttpFuture, AuthHttpResponse};
use icloud_photos::{BoxFuture, MediaRequest, MediaStreamResponse, PhotosError};
use icloud_photos_facade::{AccountPhotosFacade, FacadeError, FacadeLimits, MediaHttpClient};
use icloud_policy::{ReadOperation, RequestScope};
use icloud_session::{SessionHandle, SessionHttpClient, SessionHttpFuture, SessionHttpResponse};
use icloud_transport::{
    AuthEndpoint, AuthRequest, Method, Request, RequestBody, SecretValue, TransportError,
};
use icloud_types::Region;
use std::sync::{Arc, Mutex};

pub(crate) struct FixtureTransport {
    service: ScopedService,
    auth_step: Mutex<usize>,
}
impl FixtureTransport {
    fn auth_response(&self, request: &AuthRequest) -> Result<AuthHttpResponse, TransportError> {
        use AuthEndpoint::*;
        let mut step = self
            .auth_step
            .lock()
            .map_err(|_| TransportError::ProtocolError)?;
        if request.region() != Region::Global {
            return Err(TransportError::ProtocolError);
        }
        let mut headers = AuthHeaderSnapshot::default();
        let (expected,status,body):(_,_,&[u8])=match *step {
            0=>(SignInInit,200,br#"{"iteration":100,"salt":"MDEyMzQ1Njc4OWFiY2RlZg==","protocol":"s2k","b":"EtaH","c":"c-stage3"}"#),
            1=>{
                headers.scnt=Some(SecretValue::new("fixture-scnt")?);
                headers.apple_id_session_id=Some(SecretValue::new("fixture-sid")?);
                (SignInComplete,409,br#"{"authType":"hsa2"}"#)
            },
            2=>(AuthOptions,200,br#"{"phoneNumberVerification":{"trustedPhoneNumbers":[{"id":1,"numberWithDialCode":"0000"}]},"trustedDeviceCount":1}"#),
            3=>(TriggerTrustedDevicePush,202,b""),
            4=>(VerifyTrustedDeviceCode,204,b""),
            5=>{
                headers.apple_session_token=Some(SecretValue::new("fixture-token")?);
                headers.apple_twosv_trust_token=Some(SecretValue::new("fixture-trust")?);
                (TrustBrowser,204,b"")
            },
            _=>return Err(TransportError::ProtocolError)
        };
        if request.endpoint() != expected || request.method() != expected.method() {
            return Err(TransportError::ProtocolError);
        }
        *step += 1;
        Ok(AuthHttpResponse {
            status,
            final_scope: RequestScope::Auth,
            auth_headers: headers,
            body: Bytes::copy_from_slice(body),
        })
    }
    fn account_response(&self, request: &Request) -> Result<SessionHttpResponse, TransportError> {
        let path = request.url().url().path();
        let mut cookies = Vec::new();
        let body = if path == "/setup/ws/1/accountLogin" && request.method() == Method::Post {
            cookies.push(SecretValue::new(
                "X-APPLE-WEBAUTH-TOKEN=fixture-auth; Domain=.icloud.com; Path=/; Secure",
            )?);
            cookies.push(SecretValue::new(
                "X-APPLE-WEBAUTH-HSA-TRUST=fixture-hsa; Domain=.icloud.com; Path=/; Secure",
            )?);
            cookies.push(SecretValue::new(
                "X-APPLE-WEBAUTH-PCS-CloudKit=fixture-pcs; Domain=.icloud.com; Path=/; Secure",
            )?);
            let key = match self.service {
                ScopedService::Photos | ScopedService::Notes | ScopedService::Reminders => {
                    "ckdatabasews"
                }
                ScopedService::Drive => "drivews",
                ScopedService::Calendar => "calendar",
                ScopedService::Contacts => "contacts",
            };
            let host = match self.service {
                ScopedService::Photos | ScopedService::Notes | ScopedService::Reminders => {
                    "https://p99-ckdatabasews.icloud.com/"
                }
                ScopedService::Drive => "https://p99-drivews.icloud.com/",
                ScopedService::Calendar => "https://p99-calendarws.icloud.com/",
                ScopedService::Contacts => "https://p99-contactsws.icloud.com/",
            };
            let mut webservices = serde_json::Map::new();
            webservices.insert(key.to_owned(), serde_json::json!({"url":host}));
            serde_json::to_vec(&serde_json::json!({"dsInfo":{"dsid":"9990777","hsaVersion":2},"webservices":webservices})).map_err(|_|TransportError::ProtocolError)?
        } else if path == "/setup/ws/1/logout" && request.method() == Method::Post {
            b"{}".to_vec()
        } else {
            if !request.has_credentials()
                || request.url().scope() != RequestScope::Session(Region::Global)
            {
                return Err(TransportError::ProtocolError);
            }
            self.service_response(request)?
        };
        // No real transport; bound the actual response before allocating/copying outward.
        if let Some(cap) = request.max_response_bytes() {
            if body.len() as u64 > cap {
                return Err(TransportError::ProtocolError);
            }
        }
        Ok(SessionHttpResponse {
            status: 200,
            final_scope: RequestScope::Session(Region::Global),
            content_type: Some("application/json".to_owned()),
            retry_after_secs: None,
            set_cookies: cookies,
            body: Bytes::from(body),
        })
    }
    fn service_response(&self, request: &Request) -> Result<Vec<u8>, TransportError> {
        let path = request.url().url().path();
        let op = request.url().read_operation();
        let raw: &[u8]=match (self.service,op) {
            (ScopedService::Notes,Some(ReadOperation::NotesZones))=>include_bytes!("../../icloud-notes/tests/fixtures/zones.json"),
            (ScopedService::Notes,Some(ReadOperation::NotesChanges))=>include_bytes!("../../icloud-notes/tests/fixtures/page.json"),
            (ScopedService::Contacts,Some(ReadOperation::ContactsStartup))=>include_bytes!("../../icloud-contacts/fixtures/startup.json"),
            (ScopedService::Calendar,Some(ReadOperation::CalendarCollections))=>br#"{"Collection":[{"guid":"CAL-STUDIO","title":"Studio","ctag":"fixture"}]}"#,
            (ScopedService::Calendar,Some(ReadOperation::CalendarEvents))=>include_bytes!("../../icloud-calendar/fixtures/calendar-wire.json"),
            (ScopedService::Reminders,Some(ReadOperation::RemindersZones))=>br#"{"zones":[{"zoneID":{"zoneName":"Reminders","ownerRecordName":"synthetic-owner"}}]}"#,
            (ScopedService::Reminders,Some(ReadOperation::RemindersChanges))=>br#"{"records":[{"recordName":"List/group","recordType":"List","fields":{"Name":{"value":"Studio"},"IsGroup":{"value":1}}},{"recordName":"List/one","recordType":"List","fields":{"Name":{"value":"Desk"},"IsGroup":{"value":0},"ParentList":{"value":{"recordName":"List/group"}}}},{"recordName":"Reminder/one","recordType":"Reminder","fields":{"List":{"value":{"recordName":"List/one"}},"TitleDocument":{"value":"V2F0ZXIgcGxhbnQ="},"Completed":{"value":1},"AllDay":{"value":1},"DueDate":{"value":86400000}}},{"recordName":"Reminder/two","recordType":"Reminder","fields":{"List":{"value":{"recordName":"List/one"}},"TitleDocument":{"value":"UGxhbiBzdHVkaW8="},"Completed":{"value":0},"AllDay":{"value":0},"DueDate":{"value":86400000}}}]}"#,
            (ScopedService::Drive,Some(ReadOperation::DriveFolder))=>{
                let RequestBody::Json(body)=request.body() else {return Err(TransportError::ProtocolError)};
                let value:serde_json::Value=serde_json::from_slice(body).map_err(|_|TransportError::ProtocolError)?;
                let id=value.pointer("/0/drivewsid").and_then(serde_json::Value::as_str).ok_or(TransportError::ProtocolError)?;
                return match id {
                    "FOLDER::com.apple.CloudDocs::root"=>wrapped(include_bytes!("../../../../docs/drive/fixtures/compatibility/list_folder_root_mixed.wire.json")),
                    "FOLDER::com.apple.CloudDocs::SYNTH-FOLDER-0001"=>wrapped(include_bytes!("../../../../docs/drive/fixtures/compatibility/list_folder_nested.wire.json")),
                    _=>Err(TransportError::ProtocolError)
                };
            }
            (ScopedService::Drive,Some(ReadOperation::DriveItem))=>return wrapped(include_bytes!("../../../../docs/drive/fixtures/compatibility/retrieve_item_details_folder.wire.json")),
            (ScopedService::Photos,_) if request.method()==Method::Post && path==ReadOperation::PhotosZones.path()=>return wrapped(include_bytes!("../../../../docs/protocol/photos/fixtures/compatibility/zones_list_primary_sync_ok.wire.json")),
            (ScopedService::Photos,_) if request.method()==Method::Post && path==ReadOperation::PhotosQuery.path()=>{
                let RequestBody::Json(body)=request.body() else {return Err(TransportError::ProtocolError)};
                let json:serde_json::Value=serde_json::from_slice(body).map_err(|_|TransportError::ProtocolError)?;
                let case: &[u8]=match json.pointer("/query/recordType").and_then(serde_json::Value::as_str) {
                    Some("CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted") if json.get("continuationMarker").is_some()=>include_bytes!("../../../../docs/protocol/photos/fixtures/compatibility/library_page_paginated_terminal_empty.wire.json"),
                    Some("CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted")=>include_bytes!("../../../../docs/protocol/photos/fixtures/compatibility/library_page_minimal_still_ok.wire.json"),
                    Some("CPLAlbumByPositionLive")=>include_bytes!("../../../../docs/protocol/photos/fixtures/compatibility/albums_list_filters_roots_and_dedups.wire.json"),
                    Some("CPLContainerRelationLiveByAssetDate") if json.pointer("/query/filterBy/0/fieldValue/value").and_then(serde_json::Value::as_str)==Some("SYNTH-ALBUM-1") && json.get("continuationMarker").is_none()=>include_bytes!("../../../../docs/protocol/photos/fixtures/compatibility/album_assets_triplets_ok.wire.json"),
                    _=>return Err(TransportError::ProtocolError)
                };
                return wrapped(case);
            }
            _=>return Err(TransportError::ProtocolError),
        };
        Ok(raw.to_vec())
    }
}

fn wrapped(raw: &[u8]) -> Result<Vec<u8>, TransportError> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| TransportError::ProtocolError)?;
    let body = value
        .pointer("/response/body")
        .ok_or(TransportError::ProtocolError)?;
    serde_json::to_vec(body).map_err(|_| TransportError::ProtocolError)
}
impl AuthHttpClient for FixtureTransport {
    fn send_auth<'a>(&'a self, r: AuthRequest) -> AuthHttpFuture<'a> {
        Box::pin(async move { self.auth_response(&r) })
    }
    fn send_session<'a>(&'a self, r: Request) -> SessionHttpFuture<'a> {
        Box::pin(async move { self.account_response(&r) })
    }
}
impl SessionHttpClient for FixtureTransport {
    fn send<'a>(&'a self, r: Request) -> SessionHttpFuture<'a> {
        Box::pin(async move { self.account_response(&r) })
    }
}
impl MediaHttpClient for FixtureTransport {
    fn send_cookie_free_media(
        &self,
        _: MediaRequest,
    ) -> BoxFuture<'_, Result<MediaStreamResponse, PhotosError>> {
        Box::pin(async { Err(PhotosError::Cancelled) })
    }
}
pub(crate) fn build(
    service: ScopedService,
    store: Arc<StoreWorkerProxy>,
    limits: FacadeLimits,
) -> Result<
    AccountPhotosFacade<FixtureTransport, FixtureTransport, FixtureTransport, StoreWorkerProxy>,
    FacadeError,
> {
    let transport = Arc::new(FixtureTransport {
        service,
        auth_step: Mutex::new(0),
    });
    let session = SessionHandle::new(Region::Global, Arc::clone(&transport), store)?;
    AccountPhotosFacade::from_parts(
        Region::Global,
        Arc::clone(&transport),
        session,
        transport,
        limits,
    )
}
