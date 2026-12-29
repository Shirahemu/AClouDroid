//! Exact metadata-only service operations. Authenticated discovery is a trusted caller boundary.
use super::{RequestScope, ValidatedUrl, Violation};
use icloud_types::Region;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceId {
    Photos,
    Drive,
    Notes,
    Calendar,
    Contacts,
    Reminders,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadMethod {
    Get,
    Post,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadOperation {
    PhotosZones,
    PhotosQuery,
    PhotosChanges,
    PhotosLookup,
    DriveFolder,
    DriveItem,
    NotesZones,
    NotesChanges,
    NotesLookup,
    CalendarCollections,
    CalendarEvents,
    ContactsStartup,
    RemindersZones,
    RemindersChanges,
    RemindersLookup,
}

impl ReadOperation {
    pub const fn service(self) -> ServiceId {
        use ReadOperation::*;
        match self {
            PhotosZones | PhotosQuery | PhotosChanges | PhotosLookup => ServiceId::Photos,
            DriveFolder | DriveItem => ServiceId::Drive,
            NotesZones | NotesChanges | NotesLookup => ServiceId::Notes,
            CalendarCollections | CalendarEvents => ServiceId::Calendar,
            ContactsStartup => ServiceId::Contacts,
            RemindersZones | RemindersChanges | RemindersLookup => ServiceId::Reminders,
        }
    }
    pub const fn method(self) -> ReadMethod {
        match self {
            Self::CalendarCollections | Self::CalendarEvents | Self::ContactsStartup => {
                ReadMethod::Get
            }
            _ => ReadMethod::Post,
        }
    }
    pub const fn path(self) -> &'static str {
        use ReadOperation::*;
        match self {
            PhotosZones => "/database/1/com.apple.photos.cloud/production/private/zones/list",
            PhotosQuery => "/database/1/com.apple.photos.cloud/production/private/records/query",
            PhotosChanges => {
                "/database/1/com.apple.photos.cloud/production/private/records/changes"
            }
            PhotosLookup => "/database/1/com.apple.photos.cloud/production/private/records/lookup",
            DriveFolder => "/retrieveItemDetailsInFolders",
            DriveItem => "/retrieveItemDetails",
            NotesZones => "/database/1/com.apple.notes/production/private/zones/list",
            NotesChanges => "/database/1/com.apple.notes/production/private/records/changes",
            NotesLookup => "/database/1/com.apple.notes/production/private/records/lookup",
            CalendarCollections => "/ca/allcollections",
            CalendarEvents => "/ca/events",
            ContactsStartup => "/co/startup",
            RemindersZones => "/database/1/com.apple.reminders/production/private/zones/list",
            RemindersChanges => {
                "/database/1/com.apple.reminders/production/private/records/changes"
            }
            RemindersLookup => "/database/1/com.apple.reminders/production/private/records/lookup",
        }
    }
}

fn host_kind(service: ServiceId) -> &'static str {
    match service {
        ServiceId::Photos | ServiceId::Notes | ServiceId::Reminders => "ckdatabasews",
        ServiceId::Drive => "drivews",
        ServiceId::Calendar => "calendarws",
        ServiceId::Contacts => "contactsws",
    }
}

fn key_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn query_valid(service: ServiceId, op: ReadOperation, query: &[(&str, &str)]) -> bool {
    if query.len() > 8 {
        return false;
    }
    let mut seen = BTreeSet::new();
    let build = if matches!(service, ServiceId::Notes | ServiceId::Reminders) {
        "2508Project51"
    } else {
        "2422Hotfix23"
    };
    for &(k, v) in query {
        if !seen.insert(k) || v.len() > 128 || v.chars().any(char::is_control) {
            return false;
        }
        let valid = match (service, k) {
            (ServiceId::Drive, _) => false,
            (ServiceId::Calendar, "dsid") => key_valid(v),
            (ServiceId::Calendar, "lang") => v == "en-us",
            (ServiceId::Calendar, "usertz") => {
                !v.is_empty()
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b))
            }
            (ServiceId::Calendar, "startDate" | "endDate") => {
                v.len() == 10
                    && v.bytes().enumerate().all(|(i, b)| {
                        if i == 4 || i == 7 {
                            b == b'-'
                        } else {
                            b.is_ascii_digit()
                        }
                    })
            }
            (ServiceId::Calendar, _) => false,
            (_, "clientBuildNumber" | "clientMasteringNumber") => v == build,
            (_, "clientId" | "dsid") => key_valid(v),
            (ServiceId::Contacts, "clientVersion") => v == "2.1",
            (ServiceId::Contacts, "locale") => v == "en_US",
            (ServiceId::Contacts, "order") => v == "last,first",
            (ServiceId::Contacts, _) => false,
            (_, "remapEnums" | "getCurrentSyncToken") => v == "true",
            _ => false,
        };
        if !valid {
            return false;
        }
    }
    match service {
        ServiceId::Drive => seen.is_empty(),
        ServiceId::Calendar => {
            seen.contains("dsid")
                && seen.contains("usertz")
                && seen.contains("lang")
                && (seen.contains("startDate") == seen.contains("endDate"))
                && (op != ReadOperation::CalendarEvents || seen.contains("startDate"))
        }
        ServiceId::Contacts => seen.len() == 7,
        _ => seen.len() == 6,
    }
}

/// The discovery root MUST originate in the current authenticated session's corresponding
/// endpoint field. Do not call with UI or untrusted DTO data; this layer independently
/// validates service host, region, root, path and immutable operation marker.
pub fn service_read_url(
    service: ServiceId,
    operation: ReadOperation,
    region: Region,
    discovered_root: &ValidatedUrl,
    query: &[(&str, &str)],
) -> Result<ValidatedUrl, Violation> {
    let err = Violation::DisallowedServiceTarget;
    if service != operation.service()
        || discovered_root.scope() != RequestScope::Session(region)
        || discovered_root.operation.is_some()
        || !discovered_root.canonical_root
        || discovered_root.url().path() != "/"
        || discovered_root.url().query().is_some()
        || !query_valid(service, operation, query)
    {
        return Err(err);
    }
    let host = discovered_root.url().host_str().ok_or(err)?;
    let region_suffix = match region {
        Region::Global => ".icloud.com",
        Region::MainlandChina => ".icloud.com.cn",
    };
    let prefix = host.strip_suffix(region_suffix).ok_or(err)?;
    let (shard, kind) = prefix.split_once('-').ok_or(err)?;
    let digits = shard.strip_prefix('p').ok_or(err)?;
    if kind != host_kind(service)
        || digits.is_empty()
        || digits.len() > 5
        || !digits.bytes().all(|d| d.is_ascii_digit())
    {
        return Err(err);
    }
    let mut result = discovered_root.clone();
    result.url.set_path(operation.path());
    if !query.is_empty() {
        result
            .url
            .query_pairs_mut()
            .extend_pairs(query.iter().copied());
    }
    result.operation = Some(operation);
    Ok(result)
}
