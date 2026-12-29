//! Service-specific decoding on the one common authenticated SessionHandle.
//! Enabled for the in-process fixture runtime; production scoped creation remains disabled.
use crate::{
    error::{BridgeErrorCode, BridgeErrorDto},
    scoped::ScopedOperation,
};
use icloud_photos_facade::FacadeError;
use icloud_policy::{ReadOperation, ServiceId};
use icloud_session::{
    SessionBinding, SessionError, SessionHandle, SessionHttpClient, SessionHttpResponse,
    SessionStore,
};
use icloud_transport::{CancellationToken, RequestBody};
use serde_json::{Value, json};

fn err(code: BridgeErrorCode) -> BridgeErrorDto {
    BridgeErrorDto::simple(code)
}
fn session_error(e: SessionError) -> BridgeErrorDto {
    BridgeErrorDto::from_facade_error(FacadeError::from(e))
}
fn parse_error<E>(_: E) -> BridgeErrorDto {
    err(BridgeErrorCode::Parse)
}
fn checked(r: SessionHttpResponse) -> Result<bytes::Bytes, BridgeErrorDto> {
    match r.status {
        200 => Ok(r.body),
        401 | 421 => Err(err(BridgeErrorCode::AuthExpired)),
        403 => Err(err(BridgeErrorCode::PolicyViolation)),
        404 => Err(err(BridgeErrorCode::NotFound)),
        429 => Err(err(BridgeErrorCode::RateLimited)),
        _ => Err(err(BridgeErrorCode::Network)),
    }
}
pub(crate) async fn read<C: SessionHttpClient, S: SessionStore>(
    session: SessionHandle<C, S>,
    operation: ScopedOperation,
    generation: u64,
    cancel: CancellationToken,
) -> Result<Value, BridgeErrorDto> {
    let snapshot = session.active_snapshot().map_err(session_error)?;
    let binding = &snapshot.binding;
    if binding.generation() != generation {
        return Err(err(BridgeErrorCode::SessionInvalidated));
    }
    let region = snapshot.summary.region;
    let dsid = binding.dsid().as_str();
    let client_id = &snapshot.client_id;
    let result = match operation {
        ScopedOperation::NotesSnapshot {} => {
            let query = icloud_notes::notes_query(client_id, dsid);
            let z = checked(
                session
                    .execute_service_read(
                        binding,
                        ServiceId::Notes,
                        ReadOperation::NotesZones,
                        &query,
                        RequestBody::json(icloud_notes::zones_body()),
                        262144,
                        cancel.clone(),
                    )
                    .await
                    .map_err(session_error)?,
            )?;
            icloud_notes::decode_zone(&z).map_err(parse_error)?;
            let p = checked(
                session
                    .execute_service_read(
                        binding,
                        ServiceId::Notes,
                        ReadOperation::NotesChanges,
                        &query,
                        RequestBody::json(icloud_notes::changes_body()),
                        262144,
                        cancel.clone(),
                    )
                    .await
                    .map_err(session_error)?,
            )?;
            serde_json::to_value(icloud_notes::decode_page(&p).map_err(parse_error)?)
                .map_err(parse_error)?
        }
        ScopedOperation::ContactsStartup {} => {
            let query = [
                ("clientBuildNumber", "2422Hotfix23"),
                ("clientMasteringNumber", "2422Hotfix23"),
                ("clientId", client_id.as_str()),
                ("dsid", dsid),
                ("clientVersion", "2.1"),
                ("locale", "en_US"),
                ("order", "last,first"),
            ];
            let p = checked(
                session
                    .execute_service_read(
                        binding,
                        ServiceId::Contacts,
                        ReadOperation::ContactsStartup,
                        &query,
                        RequestBody::empty(),
                        262144,
                        cancel.clone(),
                    )
                    .await
                    .map_err(session_error)?,
            )?;
            let projection = icloud_contacts::wire::encode_projection(&p).map_err(parse_error)?;
            serde_json::from_slice(&projection).map_err(parse_error)?
        }
        ScopedOperation::CalendarCollections {} => {
            let query = [("lang", "en-us"), ("usertz", "UTC")];
            let p = checked(
                session
                    .execute_service_read(
                        binding,
                        ServiceId::Calendar,
                        ReadOperation::CalendarCollections,
                        &query,
                        RequestBody::empty(),
                        65536,
                        cancel.clone(),
                    )
                    .await
                    .map_err(session_error)?,
            )?;
            json!({"collections":icloud_calendar::wire::decode_collections(&p).map_err(parse_error)?})
        }
        ScopedOperation::CalendarList { day, zone } => {
            let query = icloud_calendar::wire::DayQuery::new(&day, &zone).map_err(parse_error)?;
            let collections = checked(
                session
                    .execute_service_read(
                        binding,
                        ServiceId::Calendar,
                        ReadOperation::CalendarCollections,
                        &[("lang", "en-us"), ("usertz", &zone)],
                        RequestBody::empty(),
                        65536,
                        cancel.clone(),
                    )
                    .await
                    .map_err(session_error)?,
            )?;
            let collections =
                icloud_calendar::wire::decode_collections(&collections).map_err(parse_error)?;
            let p = checked(
                session
                    .execute_service_read(
                        binding,
                        ServiceId::Calendar,
                        ReadOperation::CalendarEvents,
                        &query.pairs(),
                        RequestBody::empty(),
                        65536,
                        cancel.clone(),
                    )
                    .await
                    .map_err(session_error)?,
            )?;
            json!({"events":icloud_calendar::wire::decode_events(&p,&collections).map_err(parse_error)?})
        }
        ScopedOperation::DriveListFolder {
            folder_id,
            local_cursor: None,
        } => serde_json::to_value(
            icloud_drive::wire::list_folder_scoped(
                &session,
                binding,
                region,
                &folder_id,
                cancel.clone(),
            )
            .await
            .map_err(parse_error)?,
        )
        .map_err(parse_error)?,
        ScopedOperation::DriveItemDetails { item_id } => serde_json::to_value(
            icloud_drive::wire::item_details_scoped(
                &session,
                binding,
                region,
                &item_id,
                cancel.clone(),
            )
            .await
            .map_err(parse_error)?,
        )
        .map_err(parse_error)?,
        ScopedOperation::RemindersSnapshot {} => {
            let mut transport = RemindersTransport {
                session: &session,
                binding,
                client_id,
                cancel: cancel.clone(),
            };
            serde_json::to_value(
                icloud_reminders::read::read_snapshot(&mut transport)
                    .await
                    .map_err(parse_error)?,
            )
            .map_err(parse_error)?
        }
        _ => return Err(err(BridgeErrorCode::PolicyViolation)),
    };
    // No decoded result crosses JNI after the authoritative session has been invalidated.
    // This is read-only metadata, not a cache-file publication.
    let _permit = session
        .acquire_publish_permit(binding, &cancel)
        .map_err(session_error)?;
    let bytes = serde_json::to_vec(&result).map_err(parse_error)?;
    if bytes.len() > crate::protocol::MAX_DTO_JSON_BYTES / 2 {
        return Err(err(BridgeErrorCode::PayloadTooLarge));
    }
    Ok(result)
}
struct RemindersTransport<'a, C, S> {
    session: &'a SessionHandle<C, S>,
    binding: &'a SessionBinding,
    client_id: &'a str,
    cancel: CancellationToken,
}
impl<C: SessionHttpClient, S: SessionStore> icloud_reminders::read::SnapshotTransport
    for RemindersTransport<'_, C, S>
{
    async fn read(
        &mut self,
        request: &icloud_reminders::read::ReadRequest,
        max_bytes: usize,
    ) -> Result<Vec<u8>, icloud_reminders::read::ReadError> {
        use icloud_reminders::read::{ReadError, ReadRequest};
        let op = match request {
            ReadRequest::Zones => ReadOperation::RemindersZones,
            ReadRequest::Changes { .. } => ReadOperation::RemindersChanges,
        };
        let body = serde_json::to_vec(&request.body()).map_err(|_| ReadError::Invalid)?;
        let query = [
            ("clientBuildNumber", "2508Project51"),
            ("clientMasteringNumber", "2508Project51"),
            ("clientId", self.client_id),
            ("dsid", self.binding.dsid().as_str()),
            ("remapEnums", "true"),
            ("getCurrentSyncToken", "true"),
        ];
        let response = self
            .session
            .execute_service_read(
                self.binding,
                ServiceId::Reminders,
                op,
                &query,
                RequestBody::json(body),
                max_bytes as u64,
                self.cancel.clone(),
            )
            .await
            .map_err(|_| ReadError::Transport)?;
        match response.status {
            200 => Ok(response.body.to_vec()),
            401 | 421 => Err(ReadError::Expired),
            403 => Err(ReadError::Denied),
            _ => Err(ReadError::Transport),
        }
    }
}
