//! Legacy Go wire contract: go-core/notes.go L289–583/591–775 (GPL-3.0-only).
use crate::topotext::{base64_text, decode_plain};
use icloud_policy::{ReadOperation, ServiceId, ValidatedUrl, service_read_url};
use icloud_types::Region;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_PAGE: usize = 100;
const MAX_BODY: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotesError {
    Scope,
    Limit,
    Malformed,
    Unavailable,
    Revoked,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ContentState {
    Plain,
    Locked,
    Unsupported,
    PlainFormattingOmitted,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Folder {
    pub id: String,
    pub title: String,
    pub parent_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Note {
    pub id: String,
    pub folder_id: String,
    pub title: String,
    pub body: Option<String>,
    pub modified_ms: Option<i64>,
    pub state: ContentState,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub folders: Vec<Folder>,
    pub notes: Vec<Note>,
    pub more_available: bool,
}

/// Request contains no credentials. No Debug impl exposing request body or query.
pub struct NotesRequest {
    pub url: ValidatedUrl,
    pub body: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPage {
    records: Vec<RawRecord>,
    #[serde(default)]
    more_coming: bool,
    sync_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRecord {
    record_name: String,
    record_type: String,
    #[serde(default)]
    deleted: bool,
    share: Option<Value>,
    #[serde(default, deserialize_with = "unique_fields")]
    fields: BTreeMap<String, RawField>,
    modified: Option<Timestamp>,
}
#[derive(Deserialize)]
struct RawField {
    value: Value,
}
#[derive(Deserialize)]
struct Timestamp {
    timestamp: i64,
}

fn unique_fields<'de, D>(deserializer: D) -> Result<BTreeMap<String, RawField>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{Error, MapAccess, Visitor};
    struct Fields;
    impl<'de> Visitor<'de> for Fields {
        type Value = BTreeMap<String, RawField>;
        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("bounded unique note fields")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut result = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, RawField>()? {
                if result.len() >= 128 || key.len() > 128 || result.insert(key, value).is_some() {
                    return Err(M::Error::custom("invalid note fields"));
                }
            }
            Ok(result)
        }
    }
    deserializer.deserialize_map(Fields)
}

fn id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}
fn flag(fields: &BTreeMap<String, RawField>, k: &str) -> Result<bool, NotesError> {
    match fields.get(k).map(|f| &f.value) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err(NotesError::Malformed),
        },
        _ => Err(NotesError::Malformed),
    }
}
fn string<'a>(
    fields: &'a BTreeMap<String, RawField>,
    k: &str,
) -> Result<Option<&'a str>, NotesError> {
    fields
        .get(k)
        .map(|f| f.value.as_str().ok_or(NotesError::Malformed))
        .transpose()
}
fn reference(fields: &BTreeMap<String, RawField>, k: &str) -> Result<Option<String>, NotesError> {
    let Some(f) = fields.get(k) else {
        return Ok(None);
    };
    let s = if let Some(value) = f.value.as_str() {
        value
    } else {
        f.value
            .get("recordName")
            .and_then(Value::as_str)
            .ok_or(NotesError::Malformed)?
    };
    if !id(s) {
        return Err(NotesError::Malformed);
    }
    Ok(Some(s.to_owned()))
}
fn title(fields: &BTreeMap<String, RawField>) -> Result<String, NotesError> {
    string(fields, "TitleEncrypted")?
        .map(|s| base64_text(s, 1024))
        .transpose()
        .map(|v| v.unwrap_or_default())
}
pub fn decode_page(body: &[u8]) -> Result<Snapshot, NotesError> {
    if body.len() > MAX_BODY {
        return Err(NotesError::Limit);
    }
    let raw: RawPage = serde_json::from_slice(body).map_err(|_| NotesError::Malformed)?;
    if raw.records.len() > MAX_PAGE {
        return Err(NotesError::Limit);
    }
    if raw.more_coming
        && !raw
            .sync_token
            .as_ref()
            .is_some_and(|s| !s.is_empty() && s.len() <= 4096)
    {
        return Err(NotesError::Malformed);
    }
    let mut ids = BTreeSet::new();
    let mut folders = Vec::new();
    let mut notes = Vec::new();
    for r in raw.records {
        if !id(&r.record_name) || !ids.insert(r.record_name.clone()) || r.fields.len() > 128 {
            return Err(NotesError::Malformed);
        }
        if r.deleted || flag(&r.fields, "Deleted")? || r.share.is_some() {
            continue;
        }
        match r.record_type.as_str() {
            "Folder" if r.record_name != "TrashFolder-CloudKit" => {
                folders.push(Folder {
                    id: r.record_name,
                    title: title(&r.fields)?,
                    parent_id: reference(&r.fields, "Parent")?,
                });
            }
            "Note" | "PasswordProtectedNote" => {
                let Some(folder_id) = reference(&r.fields, "Folder")? else {
                    continue;
                };
                if folder_id == "TrashFolder-CloudKit" {
                    continue;
                }
                let locked = r.record_type == "PasswordProtectedNote"
                    || r.fields.contains_key("CryptoWrappedKey");
                let (body, state) = if locked {
                    (None, ContentState::Locked)
                } else {
                    match string(&r.fields, "TextDataEncrypted")? {
                        None => (Some(String::new()), ContentState::Plain),
                        Some(s) => match decode_plain(s) {
                            Ok((text, true)) => (Some(text), ContentState::PlainFormattingOmitted),
                            Ok((text, false)) => (Some(text), ContentState::Plain),
                            Err(_) => (None, ContentState::Unsupported),
                        },
                    }
                };
                let modified_ms = if let Some(field) = r.fields.get("ModificationDate") {
                    Some(field.value.as_i64().ok_or(NotesError::Malformed)?)
                } else {
                    r.modified.map(|t| t.timestamp)
                };
                if modified_ms.is_some_and(|ms| !(0..=253402300799999).contains(&ms)) {
                    return Err(NotesError::Malformed);
                }
                notes.push(Note {
                    id: r.record_name,
                    folder_id,
                    title: if locked {
                        String::new()
                    } else {
                        title(&r.fields)?
                    },
                    body,
                    modified_ms,
                    state,
                });
            }
            _ => {} // Unknown record kinds, attachments, media, user-specific metadata remain inaccessible.
        }
    }
    let parents: BTreeMap<_, _> = folders
        .iter()
        .map(|f| (f.id.as_str(), f.parent_id.as_deref()))
        .collect();
    for folder in &folders {
        let mut seen = BTreeSet::new();
        let mut next = Some(folder.id.as_str());
        while let Some(id) = next {
            if !seen.insert(id) || seen.len() > 32 {
                return Err(NotesError::Malformed);
            }
            next = parents.get(id).copied().flatten();
        }
    }
    // Partial pages may lack folders; avoid presenting an orphan as belonging to an unknown folder.
    notes.retain(|n| parents.contains_key(n.folder_id.as_str()));
    Ok(Snapshot {
        folders,
        notes,
        more_available: raw.more_coming,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Zones {
    zones: Vec<Zone>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Zone {
    #[serde(rename = "zoneID")]
    zone_id: ZoneId,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZoneId {
    zone_name: String,
}

pub fn notes_query<'a>(client_id: &'a str, dsid: &'a str) -> [(&'static str, &'a str); 6] {
    [
        ("clientBuildNumber", "2508Project51"),
        ("clientMasteringNumber", "2508Project51"),
        ("clientId", client_id),
        ("dsid", dsid),
        ("remapEnums", "true"),
        ("getCurrentSyncToken", "true"),
    ]
}
pub const fn zones_body() -> &'static [u8] {
    b"{}"
}
pub const fn changes_body() -> &'static [u8] {
    br#"{"zoneID":{"zoneName":"Notes"},"resultsLimit":100}"#
}

pub fn decode_zone(data: &[u8]) -> Result<(), NotesError> {
    if data.len() > MAX_BODY {
        return Err(NotesError::Limit);
    }
    let zones: Zones = serde_json::from_slice(data).map_err(|_| NotesError::Malformed)?;
    if zones.zones.len() > 32 {
        return Err(NotesError::Limit);
    }
    if zones
        .zones
        .iter()
        .filter(|z| z.zone_id.zone_name == "Notes")
        .count()
        != 1
    {
        return Err(NotesError::Unavailable);
    }
    Ok(())
}

/// One bounded page through an injected service-specific executor; no production sockets or
/// auth bypass. The caller must supply its current authenticated scope and generation guard.
pub fn fetch_snapshot(
    region: Region,
    root: &ValidatedUrl,
    client_id: &str,
    dsid: &str,
    guard: impl Fn() -> bool,
    mut execute: impl FnMut(NotesRequest) -> Result<(u16, Vec<u8>), NotesError>,
) -> Result<Snapshot, NotesError> {
    let query = notes_query(client_id, dsid);
    let mut read = |op, body: &[u8]| {
        if !guard() {
            return Err(NotesError::Revoked);
        }
        let url = service_read_url(ServiceId::Notes, op, region, root, &query)
            .map_err(|_| NotesError::Scope)?;
        let (status, data) = execute(NotesRequest {
            url,
            body: body.to_vec(),
        })?;
        if !guard() {
            return Err(NotesError::Revoked);
        }
        if matches!(status, 401 | 403) {
            return Err(NotesError::Denied);
        }
        if status != 200 {
            return Err(NotesError::Unavailable);
        }
        if data.len() > MAX_BODY {
            return Err(NotesError::Limit);
        }
        Ok(data)
    };
    decode_zone(&read(ReadOperation::NotesZones, zones_body())?)?;
    let page = read(ReadOperation::NotesChanges, changes_body())?;
    let result = decode_page(&page)?;
    if !guard() {
        return Err(NotesError::Revoked);
    }
    Ok(result)
}
