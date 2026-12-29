//! Canonical typed service-dispatch capability for Stage 3. No raw URLs, credentials or paths.
use crate::error::{BridgeErrorCode, BridgeErrorDto};
use crate::protocol::{MAX_DTO_JSON_BYTES, RegionDto};
use serde::{Deserialize, Serialize};

pub const SCOPED_DTO_VERSION: u32 = 2;
const MAX_ID_BYTES: usize = 256;
const MAX_CURSOR_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopedService {
    Photos,
    Drive,
    Notes,
    Calendar,
    Contacts,
    Reminders,
}

impl ScopedService {
    pub const fn package(self) -> &'static str {
        match self {
            Self::Photos => "app.acloudroid.suite.photos",
            Self::Drive => "app.acloudroid.suite.drive",
            Self::Notes => "app.acloudroid.suite.notes",
            Self::Calendar => "app.acloudroid.suite.calendar",
            Self::Contacts => "app.acloudroid.suite.contacts",
            Self::Reminders => "app.acloudroid.suite.reminders",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScopedCreate {
    pub schema_version: u32,
    pub service: ScopedService,
    pub application_id: String,
    pub region: RegionDto,
    pub max_concurrent_ops: Option<usize>,
    pub max_media_handles: Option<usize>,
}

/// Immutable scope issued at creation. Never reconstructed from caller-provided operation fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceScope {
    service: ScopedService,
    region: RegionDto,
    live: bool,
}

impl ServiceScope {
    pub fn new(req: &ScopedCreate) -> Result<Self, BridgeErrorDto> {
        if req.schema_version != SCOPED_DTO_VERSION {
            return Err(err(BridgeErrorCode::SchemaVersionMismatch));
        }
        let base = req.service.package();
        let live = req.application_id.strip_suffix(".live") == Some(base);
        if req.application_id != base && !live {
            return Err(err(BridgeErrorCode::PolicyViolation));
        }
        Ok(Self {
            service: req.service,
            region: req.region,
            live,
        })
    }
    pub const fn photos_legacy(region: RegionDto) -> Self {
        Self {
            service: ScopedService::Photos,
            region,
            live: false,
        }
    }
    pub const fn service(&self) -> ScopedService {
        self.service
    }
    pub const fn region(&self) -> RegionDto {
        self.region
    }
    pub const fn live(&self) -> bool {
        self.live
    }

    /// Require exact application/service scope and active generation before dispatch.
    pub fn validate_read(
        &self,
        req: &ScopedRead,
        op_id: u64,
        current_generation: u64,
        active: bool,
    ) -> Result<(), BridgeErrorDto> {
        if req.schema_version != SCOPED_DTO_VERSION {
            return Err(err(BridgeErrorCode::SchemaVersionMismatch));
        }
        if !valid_long(op_id) || !valid_long(req.generation) {
            return Err(err(BridgeErrorCode::InvalidRequest));
        }
        if req.operation.service() != self.service {
            return Err(err(BridgeErrorCode::PolicyViolation));
        }
        if !active || req.generation != current_generation {
            return Err(err(BridgeErrorCode::SessionInvalidated));
        }
        req.operation.validate()
    }
}

/// Flat metadata envelope with nested typed operation to enforce serde strict tag/field handling.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScopedRead {
    pub schema_version: u32,
    pub generation: u64,
    pub operation: ScopedOperation,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "SCREAMING_SNAKE_CASE",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ScopedOperation {
    PhotosPrimaryZone {},
    PhotosLibraryPage {
        cursor: Option<String>,
    },
    PhotosAlbums {},
    PhotosAlbumAssets {
        album_id: String,
        cursor: Option<String>,
    },
    PhotosCounts {},
    DriveListFolder {
        folder_id: String,
        local_cursor: Option<String>,
    },
    DriveItemDetails {
        item_id: String,
    },
    NotesSnapshot {},
    CalendarCollections {},
    CalendarList {
        day: String,
        zone: String,
    },
    ContactsStartup {},
    RemindersSnapshot {},
}

impl ScopedOperation {
    pub const fn service(&self) -> ScopedService {
        match self {
            Self::PhotosPrimaryZone { .. }
            | Self::PhotosLibraryPage { .. }
            | Self::PhotosAlbums { .. }
            | Self::PhotosAlbumAssets { .. }
            | Self::PhotosCounts { .. } => ScopedService::Photos,
            Self::DriveListFolder { .. } | Self::DriveItemDetails { .. } => ScopedService::Drive,
            Self::NotesSnapshot { .. } => ScopedService::Notes,
            Self::CalendarCollections { .. } | Self::CalendarList { .. } => ScopedService::Calendar,
            Self::ContactsStartup { .. } => ScopedService::Contacts,
            Self::RemindersSnapshot { .. } => ScopedService::Reminders,
        }
    }

    fn validate(&self) -> Result<(), BridgeErrorDto> {
        let id = |s: &str| bounded_text(s, MAX_ID_BYTES);
        let cursor = |c: &Option<String>| {
            c.as_deref()
                .is_none_or(|s| bounded_text(s, MAX_CURSOR_BYTES))
        };
        let valid = match self {
            Self::PhotosLibraryPage { cursor: c } => cursor(c),
            Self::PhotosAlbumAssets {
                album_id,
                cursor: c,
            } => id(album_id) && cursor(c),
            Self::DriveListFolder {
                folder_id,
                local_cursor,
            } => id(folder_id) && cursor(local_cursor),
            Self::DriveItemDetails { item_id } => id(item_id),
            Self::CalendarList { day, zone } => valid_iso_day(day) && bounded_text(zone, 128),
            _ => true,
        };
        if valid {
            Ok(())
        } else {
            Err(err(BridgeErrorCode::InvalidRequest))
        }
    }
}

pub fn decode_scoped<T: serde::de::DeserializeOwned>(payload: &[u8]) -> Result<T, BridgeErrorDto> {
    if payload.len() > MAX_DTO_JSON_BYTES {
        return Err(err(BridgeErrorCode::PayloadTooLarge));
    }
    let text = std::str::from_utf8(payload).map_err(|_| err(BridgeErrorCode::InvalidUtf8))?;
    serde_json::from_str(text).map_err(|_| err(BridgeErrorCode::InvalidRequest))
}
fn err(code: BridgeErrorCode) -> BridgeErrorDto {
    BridgeErrorDto::simple(code)
}
pub const fn valid_long(value: u64) -> bool {
    value > 0 && value <= i64::MAX as u64
}
fn bounded_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
fn valid_iso_day(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !b[..4]
        .iter()
        .chain(&b[5..7])
        .chain(&b[8..])
        .all(u8::is_ascii_digit)
    {
        return false;
    }
    let year = s[..4].parse::<u32>().unwrap_or(0);
    let month = s[5..7].parse::<u32>().unwrap_or(0);
    let day = s[8..].parse::<u32>().unwrap_or(0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    };
    year > 0 && day > 0 && day <= days
}
/// Single-use pagination handle table. Raw server markers stay native and are tied
/// to one exact owner/generation and gallery/album context.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum PageContext {
    Library,
    Album(String),
}
pub(crate) struct PageChain {
    pub marker: Option<String>,
    seen: Vec<String>,
}
pub(crate) struct ScopedCursors {
    next: u64,
    entries: std::collections::HashMap<String, (u64, PageContext, PageChain)>,
}
impl ScopedCursors {
    pub fn new() -> Self {
        Self {
            next: 1,
            entries: std::collections::HashMap::new(),
        }
    }
    pub fn clear(&mut self) {
        self.entries.clear();
    }
    pub fn consume(
        &mut self,
        generation: u64,
        context: &PageContext,
        token: Option<String>,
    ) -> Result<PageChain, BridgeErrorDto> {
        self.entries.retain(|_, (g, _, _)| *g == generation);
        let Some(token) = token else {
            return Ok(PageChain {
                marker: None,
                seen: vec![],
            });
        };
        let entry = self
            .entries
            .get(&token)
            .ok_or_else(|| err(BridgeErrorCode::InvalidHandle))?;
        if entry.0 != generation || &entry.1 != context {
            return Err(err(BridgeErrorCode::InvalidHandle));
        }
        self.entries
            .remove(&token)
            .map(|(_, _, chain)| chain)
            .ok_or_else(|| err(BridgeErrorCode::InvalidHandle))
    }
    pub fn issue(
        &mut self,
        owner: u64,
        generation: u64,
        context: PageContext,
        mut chain: PageChain,
        marker: String,
    ) -> Result<String, BridgeErrorDto> {
        if marker.is_empty()
            || marker.len() > 4096
            || chain.seen.len() >= 16
            || chain.seen.contains(&marker)
            || self.entries.len() >= 32
            || !valid_long(self.next)
        {
            return Err(err(BridgeErrorCode::PolicyViolation));
        }
        chain.seen.push(marker.clone());
        chain.marker = Some(marker);
        let token = format!("p{owner}-{generation}-{}", self.next);
        self.next += 1;
        self.entries
            .insert(token.clone(), (generation, context, chain));
        Ok(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_scope_all_six_non_replay_and_no_cross_service() -> Result<(), BridgeErrorDto> {
        for (name, kind) in [
            ("PHOTOS", "PHOTOS_ALBUMS"),
            ("DRIVE", "DRIVE_ITEM_DETAILS"),
            ("NOTES", "NOTES_SNAPSHOT"),
            ("CALENDAR", "CALENDAR_COLLECTIONS"),
            ("CONTACTS", "CONTACTS_STARTUP"),
            ("REMINDERS", "REMINDERS_SNAPSHOT"),
        ] {
            let app = format!("app.acloudroid.suite.{}", name.to_ascii_lowercase());
            let create = serde_json::json!({"schemaVersion":2,"service":name,"applicationId":app,"region":"GLOBAL"});
            let create: ScopedCreate = decode_scoped(
                &serde_json::to_vec(&create).map_err(|_| err(BridgeErrorCode::InvalidRequest))?,
            )?;
            let scope = ServiceScope::new(&create)?;
            let operation = if kind == "DRIVE_ITEM_DETAILS" {
                serde_json::json!({"kind":kind,"itemId":"fixture"})
            } else {
                serde_json::json!({"kind":kind})
            };
            let req = serde_json::json!({"schemaVersion":2,"generation":1,"operation":operation});
            let req: ScopedRead = decode_scoped(
                &serde_json::to_vec(&req).map_err(|_| err(BridgeErrorCode::InvalidRequest))?,
            )?;
            assert!(scope.validate_read(&req, 2, 1, true).is_ok());
            assert!(scope.validate_read(&req, 2, 2, true).is_err());
            assert!(scope.validate_read(&req, 2, 1, false).is_err());
            assert!(
                scope
                    .validate_read(&req, i64::MAX as u64 + 1, 1, true)
                    .is_err()
            );
            for other in [
                ScopedService::Photos,
                ScopedService::Drive,
                ScopedService::Notes,
                ScopedService::Calendar,
                ScopedService::Contacts,
                ScopedService::Reminders,
            ] {
                if other != scope.service() {
                    let other_scope = ServiceScope {
                        service: other,
                        region: RegionDto::Global,
                        live: false,
                    };
                    assert!(other_scope.validate_read(&req, 2, 1, true).is_err());
                }
            }
        }
        Ok(())
    }
    #[test]
    fn malformed_and_unknown_fields_fail_closed() {
        for raw in [
            r#"{"schemaVersion":2,"generation":1,"operation":{"kind":"NOTES_SNAPSHOT","url":"https://example.invalid"}}"#,
            r#"{"schemaVersion":2,"generation":1,"generation":2,"operation":{"kind":"NOTES_SNAPSHOT"}}"#,
            r#"{"schemaVersion":2,"generation":1,"operation":{"kind":"UNKNOWN"}}"#,
            r#"{"schemaVersion":2,"generation":1,"operation":{"kind":"NOTES_SNAPSHOT"}} garbage"#,
            r#"{"schemaVersion":2,"generation":-1,"operation":{"kind":"NOTES_SNAPSHOT"}}"#,
        ] {
            assert!(decode_scoped::<ScopedRead>(raw.as_bytes()).is_err());
        }
        assert!(decode_scoped::<ScopedRead>(&[0xff]).is_err());
        assert!(!valid_iso_day("2025-02-29"));
        assert!(valid_iso_day("2024-02-29"));
        assert!(!valid_iso_day("2024-00-01"));
    }
}
