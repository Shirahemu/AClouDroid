//! Source-backed, private-zone, read-only synthetic adapter.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_BYTES: usize = 1 << 20;
const MAX_PAGE: usize = 100;
const MAX_PAGES: usize = 4;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    Invalid,
    Limit,
    Unsupported,
    Denied,
    Expired,
    Cancelled,
    Transport,
}
#[derive(Clone, PartialEq, Eq)]
pub enum ReadRequest {
    Zones,
    Changes {
        owner: Option<String>,
        cursor: Option<String>,
    },
}
impl ReadRequest {
    pub fn path(&self) -> &'static str {
        match self {
            Self::Zones => "zones/list",
            Self::Changes { .. } => "records/changes",
        }
    }
    pub fn body(&self) -> Value {
        match self {
            Self::Zones => serde_json::json!({}),
            Self::Changes { owner, cursor } => {
                let mut zone = serde_json::json!({"zoneName":"Reminders"});
                if let Some(owner) = owner {
                    zone["ownerRecordName"] = serde_json::json!(owner);
                }
                let mut body = serde_json::json!({"zoneID":zone,"resultsLimit":MAX_PAGE});
                if let Some(cursor) = cursor {
                    body["syncToken"] = serde_json::json!(cursor);
                }
                body
            }
        }
    }
}
pub trait SnapshotTransport {
    fn read(
        &mut self,
        request: &ReadRequest,
        max_bytes: usize,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, ReadError>> + Send;
}
#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct List {
    pub id: String,
    pub name: String,
    pub is_group: bool,
    pub parent_id: Option<String>,
}
#[derive(Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Deadline {
    None,
    AllDay {
        #[serde(rename = "epochDay")]
        epoch_day: i64,
    },
    Instant {
        #[serde(rename = "epochMillis")]
        epoch_millis: i64,
        zone: Option<String>,
    },
}
#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Open,
    Completed,
}
#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Task {
    pub id: String,
    pub list_id: String,
    pub title: String,
    pub status: Status,
    pub due: Deadline,
    pub completed_at_millis: Option<i64>,
    pub priority: Option<i64>,
    pub notes: Option<String>,
    pub recurrence_unsupported: bool,
}
#[derive(Serialize, PartialEq, Eq)]
pub struct Snapshot {
    pub lists: Vec<List>,
    pub tasks: Vec<Task>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZoneId {
    zone_name: String,
    owner_record_name: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Zone {
    #[serde(rename = "zoneID")]
    zone_id: ZoneId,
}
#[derive(Deserialize)]
struct Zones {
    zones: Vec<Zone>,
}
#[derive(Deserialize)]
struct Field {
    value: Value,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    record_name: String,
    record_type: String,
    #[serde(default)]
    deleted: bool,
    #[serde(default)]
    fields: BTreeMap<String, Field>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    records: Vec<Record>,
    sync_token: Option<String>,
    #[serde(default)]
    more_coming: bool,
}
fn bounded(s: &str, max: usize) -> Result<String, ReadError> {
    if s.is_empty() || s.chars().any(char::is_control) {
        return Err(ReadError::Invalid);
    }
    if s.len() > max {
        return Err(ReadError::Limit);
    }
    Ok(s.to_owned())
}
fn field<'a>(record: &'a Record, k: &str) -> Option<&'a Value> {
    record.fields.get(k).map(|x| &x.value)
}
fn flag(r: &Record, k: &str, required: bool) -> Result<bool, ReadError> {
    match field(r, k) {
        Some(v) if v.as_i64() == Some(0) => Ok(false),
        Some(v) if v.as_i64() == Some(1) => Ok(true),
        None if !required => Ok(false),
        _ => Err(ReadError::Invalid),
    }
}
fn number(r: &Record, k: &str) -> Result<Option<i64>, ReadError> {
    field(r, k)
        .map(|v| v.as_i64().ok_or(ReadError::Invalid))
        .transpose()
}
fn reference(r: &Record, k: &str) -> Result<Option<String>, ReadError> {
    field(r, k)
        .map(|v| {
            bounded(
                v.as_str()
                    .or_else(|| v.get("recordName").and_then(Value::as_str))
                    .ok_or(ReadError::Invalid)?,
                256,
            )
        })
        .transpose()
}
fn document(r: &Record, k: &str) -> Result<Option<String>, ReadError> {
    field(r, k)
        .map(|v| {
            let text = v.as_str().ok_or(ReadError::Invalid)?;
            if text.len() > 5464 {
                return Err(ReadError::Limit);
            }
            let data = STANDARD.decode(text).map_err(|_| ReadError::Invalid)?;
            if data.len() > 4096 {
                return Err(ReadError::Limit);
            }
            let text = std::str::from_utf8(&data).map_err(|_| ReadError::Unsupported)?;
            if text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
            {
                return Err(ReadError::Unsupported);
            }
            Ok(text.to_owned())
        })
        .transpose()
}
fn timestamp(v: i64) -> Result<i64, ReadError> {
    if !(1..=253_402_300_799_999).contains(&v) {
        return Err(ReadError::Invalid);
    }
    Ok(v)
}
fn task(r: &Record, id: String) -> Result<Task, ReadError> {
    let status = if flag(r, "Completed", true)? {
        Status::Completed
    } else {
        Status::Open
    };
    let due = match number(r, "DueDate")?.filter(|&n| n != 0) {
        None => Deadline::None,
        Some(v) => {
            let v = timestamp(v)?;
            if flag(r, "AllDay", true)? {
                if v % 86_400_000 != 0 {
                    return Err(ReadError::Unsupported);
                }
                Deadline::AllDay {
                    epoch_day: v / 86_400_000,
                }
            } else {
                let zone = field(r, "TimeZone")
                    .map(|v| bounded(v.as_str().ok_or(ReadError::Invalid)?, 128))
                    .transpose()?;
                Deadline::Instant {
                    epoch_millis: v,
                    zone,
                }
            }
        }
    };
    let priority = number(r, "Priority")?;
    if priority.is_some_and(|n| !(0..=9).contains(&n)) {
        return Err(ReadError::Unsupported);
    }
    let recurrence_unsupported = field(r, "RecurrenceRuleIDs")
        .map(|v| {
            v.as_array().ok_or(ReadError::Unsupported).and_then(|a| {
                if a.len() > 64 {
                    return Err(ReadError::Limit);
                }
                Ok(!a.is_empty())
            })
        })
        .transpose()?
        .unwrap_or(false);
    Ok(Task {
        id,
        list_id: reference(r, "List")?.ok_or(ReadError::Invalid)?,
        title: document(r, "TitleDocument")?.ok_or(ReadError::Unsupported)?,
        status,
        due,
        completed_at_millis: number(r, "CompletionDate")?
            .filter(|&v| v != 0)
            .map(timestamp)
            .transpose()?,
        priority,
        notes: document(r, "NotesDocument")?,
        recurrence_unsupported,
    })
}
// Serde structs reject duplicate known keys but a generic Value/BTreeMap normally
// keeps the final value. Walk the bounded JSON first; reject duplicates everywhere.
struct NoDuplicates;
impl<'de> Deserialize<'de> for NoDuplicates {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        struct Check;
        impl<'de> Visitor<'de> for Check {
            type Value = NoDuplicates;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unique object keys")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<Self::Value, M::Error> {
                let mut keys = BTreeSet::new();
                while let Some(key) = m.next_key::<String>()? {
                    if !keys.insert(key) {
                        return Err(M::Error::custom("duplicate key"));
                    }
                    m.next_value::<NoDuplicates>()?;
                }
                Ok(NoDuplicates)
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut s: S) -> Result<Self::Value, S::Error> {
                while s.next_element::<NoDuplicates>()?.is_some() {}
                Ok(NoDuplicates)
            }
            fn visit_bool<E: Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(NoDuplicates)
            }
            fn visit_i64<E: Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(NoDuplicates)
            }
            fn visit_u64<E: Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(NoDuplicates)
            }
            fn visit_f64<E: Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(NoDuplicates)
            }
            fn visit_str<E: Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(NoDuplicates)
            }
            fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
                Ok(NoDuplicates)
            }
        }
        d.deserialize_any(Check)
    }
}
async fn decode<T: for<'de> Deserialize<'de>, S: SnapshotTransport>(
    transport: &mut S,
    request: &ReadRequest,
    budget: &mut usize,
) -> Result<T, ReadError> {
    let bytes = transport.read(request, *budget).await?;
    *budget = budget.checked_sub(bytes.len()).ok_or(ReadError::Limit)?;
    serde_json::from_slice::<NoDuplicates>(&bytes).map_err(|_| ReadError::Invalid)?;
    serde_json::from_slice(&bytes).map_err(|_| ReadError::Invalid)
}
pub async fn read_snapshot<T: SnapshotTransport>(transport: &mut T) -> Result<Snapshot, ReadError> {
    let mut budget = MAX_BYTES;
    let zones: Zones = decode(transport, &ReadRequest::Zones, &mut budget).await?;
    if zones.zones.len() > MAX_PAGE {
        return Err(ReadError::Limit);
    }
    let mut private = zones
        .zones
        .into_iter()
        .filter(|z| z.zone_id.zone_name == "Reminders");
    let zone = private.next().ok_or(ReadError::Denied)?;
    if private.next().is_some() {
        return Err(ReadError::Invalid);
    }
    let owner = zone
        .zone_id
        .owner_record_name
        .map(|s| bounded(&s, 256))
        .transpose()?;
    let mut cursor = None;
    let mut seen = BTreeSet::new();
    let mut tokens = BTreeSet::new();
    let mut lists = Vec::new();
    let mut tasks = Vec::new();
    for _ in 0..MAX_PAGES {
        let page: Page = decode(
            transport,
            &ReadRequest::Changes {
                owner: owner.clone(),
                cursor: cursor.clone(),
            },
            &mut budget,
        )
        .await?;
        if page.records.len() > MAX_PAGE {
            return Err(ReadError::Limit);
        }
        for r in page.records {
            let id = bounded(&r.record_name, 256)?;
            if !seen.insert(id.clone()) {
                return Err(ReadError::Invalid);
            }
            if r.deleted || flag(&r, "Deleted", false)? {
                continue;
            }
            match r.record_type.as_str() {
                "List" => lists.push(List {
                    id,
                    name: bounded(
                        field(&r, "Name")
                            .and_then(Value::as_str)
                            .ok_or(ReadError::Invalid)?,
                        4096,
                    )?,
                    is_group: flag(&r, "IsGroup", true)?,
                    parent_id: reference(&r, "ParentList")?,
                }),
                "Reminder" => tasks.push(task(&r, id)?),
                "Account" | "Alarm" | "AlarmTrigger" | "Attachment" | "RecurrenceRule"
                | "Hashtag" | "cloudkit.share" | "Assignment" => {}
                _ => return Err(ReadError::Unsupported),
            }
        }
        if !page.more_coming {
            for list in &lists {
                let mut visited = BTreeSet::new();
                visited.insert(&list.id);
                let mut parent = list.parent_id.as_ref();
                while let Some(p) = parent {
                    if !visited.insert(p) {
                        return Err(ReadError::Invalid);
                    }
                    let group = lists
                        .iter()
                        .find(|l| &l.id == p && l.is_group)
                        .ok_or(ReadError::Invalid)?;
                    parent = group.parent_id.as_ref();
                }
            }
            if tasks
                .iter()
                .any(|t| !lists.iter().any(|l| l.id == t.list_id && !l.is_group))
            {
                return Err(ReadError::Invalid);
            }
            let snapshot = Snapshot { lists, tasks };
            // Leave conservative envelope overhead and reject oversized escaped DTO.
            if serde_json::to_vec(&snapshot)
                .map_err(|_| ReadError::Invalid)?
                .len()
                > MAX_BYTES / 2
            {
                return Err(ReadError::Limit);
            }
            return Ok(snapshot);
        }
        let t = bounded(&page.sync_token.ok_or(ReadError::Invalid)?, 1024)?;
        if !tokens.insert(t.clone()) {
            return Err(ReadError::Invalid);
        }
        cursor = Some(t);
    }
    Err(ReadError::Limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    struct Mock {
        pages: std::collections::VecDeque<Value>,
        requests: Vec<(String, Value)>,
    }
    impl SnapshotTransport for Mock {
        async fn read(&mut self, r: &ReadRequest, _max_bytes: usize) -> Result<Vec<u8>, ReadError> {
            self.requests.push((r.path().into(), r.body()));
            serde_json::to_vec(&self.pages.pop_front().ok_or(ReadError::Transport)?)
                .map_err(|_| ReadError::Invalid)
        }
    }
    fn ready_read(transport: &mut Mock) -> Result<Snapshot, ReadError> {
        use std::{
            future::Future,
            task::{Context, Poll, Waker},
        };
        let mut f = std::pin::pin!(read_snapshot(transport));
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("mock must be immediate"),
        }
    }
    fn mock(pages: Vec<Value>) -> Mock {
        let mut all = vec![
            json!({"zones":[{"zoneID":{"zoneName":"Reminders","ownerRecordName":"synthetic-owner"}}]}),
        ];
        all.extend(pages);
        Mock {
            pages: all.into(),
            requests: Vec::new(),
        }
    }
    fn records() -> Vec<Value> {
        vec![
            json!({"recordName":"List/group","recordType":"List","fields":{"Name":{"value":"Studio"},"IsGroup":{"value":1}}}),
            json!({"recordName":"List/one","recordType":"List","fields":{"Name":{"value":"Desk"},"IsGroup":{"value":0},"ParentList":{"value":{"recordName":"List/group"}}}}),
            json!({"recordName":"Reminder/one","recordType":"Reminder","fields":{"List":{"value":{"recordName":"List/one"}},"TitleDocument":{"value":"V2F0ZXIgcGxhbnQ="},"Completed":{"value":1},"AllDay":{"value":1},"DueDate":{"value":86400000}}}),
        ]
    }
    #[test]
    fn duplicate_keys_and_invalid_utf8_rejected() {
        assert!(
            serde_json::from_slice::<NoDuplicates>(
                b"{\"fields\":{\"Completed\":{\"value\":1},\"Completed\":{\"value\":0}}}"
            )
            .is_err()
        );
        assert!(serde_json::from_slice::<NoDuplicates>(&[0xff]).is_err());
        assert!(
            serde_json::from_slice::<NoDuplicates>(b"{\"unique\":[1,true,null,\"ok\"]}").is_ok()
        );
    }
    #[test]
    fn read_contract_and_civil_date() {
        let r = records();
        let mut m = mock(vec![
            json!({"records":r[..2],"moreComing":true,"syncToken":"next"}),
            json!({"records":r[2..]}),
        ]);
        let result = ready_read(&mut m).ok();
        assert!(result.is_some_and(|s| s.lists.len() == 2
            && s.tasks.len() == 1
            && s.tasks[0].status == Status::Completed
            && s.tasks[0].due == Deadline::AllDay { epoch_day: 1 }
            && s.tasks[0].completed_at_millis.is_none()));
        assert_eq!(m.requests[0], ("zones/list".into(), json!({})));
        assert_eq!(
            m.requests[1],
            (
                "records/changes".into(),
                json!({"zoneID":{"zoneName":"Reminders","ownerRecordName":"synthetic-owner"},"resultsLimit":100})
            )
        );
        assert_eq!(m.requests[2].1["syncToken"], "next");
    }
    #[test]
    fn absent_status_or_non_midnight_rejected() {
        let mut r = records();
        r[2]["fields"]
            .as_object_mut()
            .map(|o| o.remove("Completed"));
        assert!(matches!(
            ready_read(&mut mock(vec![json!({"records":r})])),
            Err(ReadError::Invalid)
        ));
        let mut r = records();
        r[2]["fields"]["DueDate"]["value"] = json!(86400001);
        assert!(matches!(
            ready_read(&mut mock(vec![json!({"records":r})])),
            Err(ReadError::Unsupported)
        ));
    }
    #[test]
    fn membership_and_cycle_rejected() {
        let mut r = records();
        r[2]["fields"]["List"]["value"] = json!("List/missing");
        assert!(matches!(
            ready_read(&mut mock(vec![json!({"records":r})])),
            Err(ReadError::Invalid)
        ));
        let mut r = records();
        r[0]["fields"]["ParentList"]["value"] = json!("List/group");
        assert!(matches!(
            ready_read(&mut mock(vec![json!({"records":r})])),
            Err(ReadError::Invalid)
        ));
    }
    #[test]
    fn paging_replay_and_duplicate_ids_rejected() {
        let mut m = mock(vec![
            json!({"records":[],"moreComing":true,"syncToken":"x"}),
            json!({"records":[],"moreComing":true,"syncToken":"x"}),
        ]);
        assert!(matches!(ready_read(&mut m), Err(ReadError::Invalid)));
        let mut r = records();
        r.push(r[0].clone());
        assert!(matches!(
            ready_read(&mut mock(vec![json!({"records":r})])),
            Err(ReadError::Invalid)
        ));
    }
    #[test]
    fn unknown_status_and_unsupported_documents_rejected() {
        let mut r = records();
        r[2]["fields"]["Completed"]["value"] = json!(2);
        assert!(matches!(
            ready_read(&mut mock(vec![json!({"records":r})])),
            Err(ReadError::Invalid)
        ));
        let mut r = records();
        r[2]["fields"]["TitleDocument"]["value"] = json!("AAEC");
        assert!(matches!(
            ready_read(&mut mock(vec![json!({"records":r})])),
            Err(ReadError::Unsupported)
        ));
    }
}
