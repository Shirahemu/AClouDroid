//! Typed read-only Drive metadata wire contract, pinned to D1 (#13).
//! No cloud mutations, arbitrary URLs, server cursors or download capabilities.
use crate::{DEFAULT_ITEMS, Error, Kind, METADATA_BYTES_MAX, bounded_text};
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::{fmt, marker::PhantomData};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadOperation {
    Folder,
    Item,
}

/// Intentionally no Debug: name and opaque remote IDs are private metadata.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    pub id: String,
    pub parent: Option<String>,
    pub kind: Kind,
    pub name: String,
    pub size: Option<i64>,
    pub version: Option<String>,
    pub child_count: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderSnapshot {
    pub folder_id: String,
    pub version: Option<String>,
    pub items: Vec<Metadata>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestEntry<'a> {
    drivewsid: &'a str,
    partial_data: bool,
    include_hierarchy: bool,
}
#[derive(Serialize)]
struct WrappedRequest<'a> {
    items: [RequestEntry<'a>; 1],
}
pub fn encode_request(op: ReadOperation, id: &str) -> Result<Vec<u8>, Error> {
    bounded_text(id, 512)?;
    let entry = RequestEntry {
        drivewsid: id,
        partial_data: false,
        include_hierarchy: false,
    };
    match op {
        ReadOperation::Folder => serde_json::to_vec(&[entry]),
        ReadOperation::Item => serde_json::to_vec(&WrappedRequest { items: [entry] }),
    }
    .map_err(|_| Error::InvalidMetadata)
}

// Structural limits apply while decoding; the serde visitor refuses the next
// item before accumulating another node. Byte and recursion caps remain active.
struct Bounded<T, const CAP: usize>(Vec<T>);
impl<'de, T: Deserialize<'de>, const CAP: usize> Deserialize<'de> for Bounded<T, CAP> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const CAP: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const CAP: usize> Visitor<'de> for V<T, CAP> {
            type Value = Bounded<T, CAP>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded Drive metadata array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut rows = Vec::new();
                while rows.len() < CAP {
                    match a.next_element()? {
                        Some(row) => rows.push(row),
                        None => return Ok(Bounded(rows)),
                    }
                }
                if a.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom("Drive item limit"));
                }
                Ok(Bounded(rows))
            }
        }
        d.deserialize_seq(V::<T, CAP>(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawNode {
    drivewsid: Option<String>,
    #[serde(default)]
    parent_id: Option<String>,
    #[serde(rename = "type", default)]
    node_type: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    extension: Option<String>,
    #[serde(default)]
    size: Option<i64>,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    direct_children_count: Option<i64>,
    #[serde(default)]
    items: Option<Bounded<RawNode, DEFAULT_ITEMS>>,
    #[serde(default)]
    cursor: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    next_cursor: Option<serde::de::IgnoredAny>,
}
#[derive(Deserialize)]
struct ItemEnvelope {
    items: Bounded<RawNode, 1>,
}

fn checked_number(n: Option<i64>) -> Result<Option<i64>, Error> {
    if n.is_some_and(|v| v < 0) {
        return Err(Error::InvalidMetadata);
    }
    Ok(n)
}
fn checked_string(s: Option<String>, max: usize) -> Result<Option<String>, Error> {
    if let Some(value) = &s {
        bounded_text(value, max)?;
    }
    Ok(s)
}
fn metadata(node: RawNode, folder: Option<&str>) -> Result<Metadata, Error> {
    let id = node.drivewsid.ok_or(Error::InvalidMetadata)?;
    bounded_text(&id, 512)?;
    if node.items.is_some() || node.cursor.is_some() || node.next_cursor.is_some() {
        return Err(Error::Unsupported);
    }
    let parent = checked_string(node.parent_id, 512)?.or_else(|| folder.map(str::to_owned));
    if parent.as_deref() == Some(&id) {
        return Err(Error::InvalidMetadata);
    }
    if folder.is_some() && parent.as_deref() != folder {
        return Err(Error::ScopeMismatch);
    }
    let kind = match node.node_type.as_str() {
        "FILE" => Kind::File,
        "FOLDER" => Kind::Folder,
        "APP_LIBRARY" => Kind::AppLibrary,
        _ => Kind::Unsupported,
    };
    let mut name = node.name;
    bounded_text(&name, 1024)?;
    if let Some(ext) = node.extension.filter(|v| !v.is_empty()) {
        bounded_text(&ext, 1024)?;
        if matches!(kind, Kind::File | Kind::Unsupported)
            && !name
                .rsplit_once('.')
                .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case(&ext))
        {
            name.push('.');
            name.push_str(&ext);
            bounded_text(&name, 1024)?;
        }
    }
    let size = checked_number(node.size)?;
    let child_count = checked_number(node.direct_children_count)?;
    Ok(Metadata {
        id,
        parent,
        kind,
        name,
        size: if kind == Kind::File { size } else { None },
        version: checked_string(node.etag, 1024)?,
        child_count: if matches!(kind, Kind::Folder | Kind::AppLibrary) {
            child_count
        } else {
            None
        },
    })
}
fn status(status: u16, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > METADATA_BYTES_MAX {
        return Err(Error::LimitExceeded);
    }
    match status {
        200 => Ok(()),
        401 | 421 => Err(Error::AuthExpired),
        404 => Err(Error::NotFound),
        429 => Err(Error::RateLimited),
        _ => Err(Error::Unsupported),
    }
}
pub fn decode_folder(requested: &str, http: u16, bytes: &[u8]) -> Result<FolderSnapshot, Error> {
    bounded_text(requested, 512)?;
    status(http, bytes)?;
    let node: RawNode = match bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) {
        Some(b'[') => {
            let mut roots: Bounded<RawNode, 1> =
                serde_json::from_slice(bytes).map_err(|_| Error::InvalidMetadata)?;
            roots.0.pop().ok_or(Error::InvalidMetadata)?
        }
        Some(b'{') => serde_json::from_slice(bytes).map_err(|_| Error::InvalidMetadata)?,
        _ => return Err(Error::InvalidMetadata),
    };
    if node.drivewsid.is_none() {
        return Err(Error::InvalidMetadata);
    }
    if node.drivewsid.as_deref() != Some(requested) {
        return Err(Error::ScopeMismatch);
    }
    if !matches!(node.node_type.as_str(), "FOLDER" | "APP_LIBRARY")
        || node.cursor.is_some()
        || node.next_cursor.is_some()
    {
        return Err(Error::Unsupported);
    }
    let version = checked_string(node.etag, 1024)?;
    let children = node.items.ok_or(Error::InvalidMetadata)?.0;
    if children.len() > DEFAULT_ITEMS {
        return Err(Error::LimitExceeded);
    }
    let mut seen = HashSet::new();
    let mut items = Vec::with_capacity(children.len());
    for child in children {
        // D1 explicitly drops rows missing their authority ID; never fabricate an ID.
        if child.drivewsid.is_none() {
            continue;
        }
        let item = metadata(child, Some(requested))?;
        if item.id == requested || !seen.insert(item.id.clone()) {
            return Err(Error::InvalidMetadata);
        }
        items.push(item);
    }
    Ok(FolderSnapshot {
        folder_id: requested.to_owned(),
        version,
        items,
    })
}
pub fn decode_item(requested: &str, http: u16, bytes: &[u8]) -> Result<Metadata, Error> {
    bounded_text(requested, 512)?;
    status(http, bytes)?;
    let mut root: ItemEnvelope =
        serde_json::from_slice(bytes).map_err(|_| Error::InvalidMetadata)?;
    if root.items.0.is_empty() {
        return Err(Error::NotFound);
    }
    if root.items.0.len() != 1 {
        return Err(Error::InvalidMetadata);
    }
    let node = root.items.0.pop().ok_or(Error::InvalidMetadata)?;
    if node.drivewsid.is_none() {
        return Err(Error::InvalidMetadata);
    }
    if node.drivewsid.as_deref() != Some(requested) {
        return Err(Error::ScopeMismatch);
    }
    metadata(node, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: &str = "FOLDER::com.apple.CloudDocs::root";
    #[test]
    fn exact_metadata_request_shapes() -> Result<(), Error> {
        assert_eq!(
            encode_request(ReadOperation::Folder, ROOT)?,
            format!(r#"[{{"drivewsid":"{ROOT}","partialData":false,"includeHierarchy":false}}]"#)
                .as_bytes()
        );
        assert_eq!(encode_request(ReadOperation::Item, ROOT)?, format!(r#"{{"items":[{{"drivewsid":"{ROOT}","partialData":false,"includeHierarchy":false}}]}}"#).as_bytes());
        Ok(())
    }
    #[test]
    fn no_cursor_or_mismatched_authority() {
        assert!(matches!(
            decode_folder(ROOT, 401, b""),
            Err(Error::AuthExpired)
        ));
        assert!(matches!(
            decode_folder(ROOT, 421, b""),
            Err(Error::AuthExpired)
        ));
        assert!(matches!(
            decode_folder(ROOT, 404, b""),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            decode_folder(ROOT, 200, b"{}"),
            Err(Error::InvalidMetadata)
        ));
        assert!(matches!(
            decode_folder(ROOT, 200, b"{\"drivewsid\":\"wrong\"}"),
            Err(Error::ScopeMismatch)
        ));
        assert!(matches!(decode_folder(ROOT,200,format!(r#"{{"drivewsid":"{ROOT}","type":"FOLDER","items":[],"nextCursor":"unverified"}}"#).as_bytes()),Err(Error::Unsupported)));
    }
}

#[cfg(test)]
mod d1_contract {
    use super::*;
    use serde_json::Value;
    use std::path::PathBuf;
    fn fixture(category: &str, name: &str) -> Result<Value, Error> {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../docs/drive/fixtures")
            .join(category)
            .join(name);
        let b = std::fs::read(p).map_err(|_| Error::InvalidMetadata)?;
        serde_json::from_slice(&b).map_err(|_| Error::InvalidMetadata)
    }
    fn wire(category: &str, name: &str) -> Result<(String, u16, Vec<u8>), Error> {
        let v = fixture(category, &format!("{name}.wire.json"))?;
        let request = &v["request"]["body"];
        let id = request[0]["drivewsid"]
            .as_str()
            .or_else(|| request["items"][0]["drivewsid"].as_str())
            .ok_or(Error::InvalidMetadata)?;
        let status = v["response"]["http_status"]
            .as_u64()
            .and_then(|x| u16::try_from(x).ok())
            .ok_or(Error::InvalidMetadata)?;
        let body =
            serde_json::to_vec(&v["response"]["body"]).map_err(|_| Error::InvalidMetadata)?;
        Ok((id.to_owned(), status, body))
    }
    #[test]
    fn d1_folder_golden_metadata() -> Result<(), Error> {
        for (category, name) in [
            ("compatibility", "list_folder_root_mixed"),
            ("compatibility", "list_folder_empty"),
            ("compatibility", "list_folder_nested"),
            ("compatibility", "list_folder_missing_parent_fallback"),
            ("adversarial", "list_folder_unknown_node_type"),
            ("adversarial", "list_folder_missing_metadata"),
            ("adversarial", "list_folder_same_name_distinct_ids"),
            ("adversarial", "list_folder_unicode_special_names"),
        ] {
            let (id, code, b) = wire(category, name)?;
            let expected = fixture(category, &format!("{name}.expected.json"))?;
            let page = decode_folder(&id, code, &b)?;
            let expected_rows = expected["page"]["items"]
                .as_array()
                .ok_or(Error::InvalidMetadata)?;
            assert_eq!(page.items.len(), expected_rows.len());
            for (got, exp) in page.items.iter().zip(expected_rows) {
                assert_eq!(Some(got.id.as_str()), exp["id"].as_str());
                assert_eq!(got.parent.as_deref(), exp["parent_id"].as_str());
                assert_eq!(Some(got.name.as_str()), exp["display_name"].as_str());
                assert_eq!(got.size, exp["size_bytes"].as_i64());
                assert_eq!(got.version.as_deref(), exp["version"].as_str());
                assert_eq!(got.child_count, exp["direct_children_count"].as_i64());
            }
        }
        Ok(())
    }
    #[test]
    fn d1_malformed_and_cycle_rejected() -> Result<(), Error> {
        for name in [
            "list_folder_duplicate_node_ids",
            "list_folder_invalid_size_overflow",
            "list_folder_parent_mismatch_cycle",
            "list_folder_cursor_loop",
        ] {
            let (id, status, b) = wire("adversarial", name)?;
            assert!(decode_folder(&id, status, &b).is_err());
        }
        Ok(())
    }
}

#[cfg(feature = "scoped-runtime")]
mod scoped {
    use super::*;
    use icloud_policy::{ReadOperation as PolicyRead, RequestScope, ServiceId};
    use icloud_session::{
        SessionBinding, SessionError, SessionHandle, SessionHttpClient, SessionStore,
    };
    use icloud_transport::{CancellationToken, RequestBody};
    use icloud_types::Region;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ReadError {
        Domain(Error),
        Session(SessionError),
    }
    impl From<Error> for ReadError {
        fn from(e: Error) -> Self {
            Self::Domain(e)
        }
    }
    impl From<SessionError> for ReadError {
        fn from(e: SessionError) -> Self {
            Self::Session(e)
        }
    }

    fn current<C: SessionHttpClient, S: SessionStore>(
        session: &SessionHandle<C, S>,
        binding: &SessionBinding,
        region: Region,
        cancel: &CancellationToken,
    ) -> Result<(), ReadError> {
        if cancel.is_cancelled() {
            return Err(SessionError::Cancelled.into());
        }
        let snapshot = session.active_snapshot()?;
        if &snapshot.binding != binding
            || snapshot.summary.region != region
            || binding.generation() == 0
            || binding.generation() > i64::MAX as u64
        {
            return Err(Error::ScopeMismatch.into());
        }
        Ok(())
    }

    async fn raw<C: SessionHttpClient, S: SessionStore>(
        session: &SessionHandle<C, S>,
        binding: &SessionBinding,
        region: Region,
        op: ReadOperation,
        id: &str,
        cancel: CancellationToken,
    ) -> Result<icloud_session::SessionHttpResponse, ReadError> {
        current(session, binding, region, &cancel)?;
        let policy = match op {
            ReadOperation::Folder => PolicyRead::DriveFolder,
            ReadOperation::Item => PolicyRead::DriveItem,
        };
        let body = RequestBody::json(encode_request(op, id)?);
        let response = session
            .execute_service_read(
                binding,
                ServiceId::Drive,
                policy,
                &[],
                body,
                METADATA_BYTES_MAX as u64,
                cancel.clone(),
            )
            .await?;
        current(session, binding, region, &cancel)?;
        if response.final_scope != RequestScope::Session(region) {
            return Err(Error::ScopeMismatch.into());
        }
        if response.status == 200
            && !response.content_type.as_deref().is_some_and(|ct| {
                ct.split(';')
                    .next()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
            })
        {
            return Err(Error::InvalidMetadata.into());
        }
        Ok(response)
    }
    pub async fn list_folder_scoped<C: SessionHttpClient, S: SessionStore>(
        session: &SessionHandle<C, S>,
        binding: &SessionBinding,
        region: Region,
        id: &str,
        cancel: CancellationToken,
    ) -> Result<FolderSnapshot, ReadError> {
        let response = raw(
            session,
            binding,
            region,
            ReadOperation::Folder,
            id,
            cancel.clone(),
        )
        .await?;
        let page = decode_folder(id, response.status, &response.body)?;
        current(session, binding, region, &cancel)?;
        let _permit = session.acquire_publish_permit(binding, &cancel)?;
        Ok(page)
    }
    pub async fn item_details_scoped<C: SessionHttpClient, S: SessionStore>(
        session: &SessionHandle<C, S>,
        binding: &SessionBinding,
        region: Region,
        id: &str,
        cancel: CancellationToken,
    ) -> Result<Metadata, ReadError> {
        let response = raw(
            session,
            binding,
            region,
            ReadOperation::Item,
            id,
            cancel.clone(),
        )
        .await?;
        let item = decode_item(id, response.status, &response.body)?;
        current(session, binding, region, &cancel)?;
        let _permit = session.acquire_publish_permit(binding, &cancel)?;
        Ok(item)
    }
}
#[cfg(feature = "scoped-runtime")]
pub use scoped::{ReadError, item_details_scoped, list_folder_scoped};
