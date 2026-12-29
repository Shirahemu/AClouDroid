//! Narrow calendarws read-only decoder; no endpoint/network authority.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use time::{Date, Month, PrimitiveDateTime, Time, UtcOffset};

pub const MAX_BODY: usize = 65_536;
pub const MAX_ITEMS: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Invalid,
    Limit,
    Unsupported,
}
type Result<T> = std::result::Result<T, DecodeError>;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Collection {
    pub id: String,
    pub title: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub id: String,
    pub calendar_id: String,
    pub title: String,
    pub all_day: bool,
    pub start: i64,
    pub end: i64,
    pub zone: Option<String>,
    pub recurrence_unsupported: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionPayload {
    #[serde(rename = "Collection")]
    rows: Vec<WireCollection>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireCollection {
    guid: String,
    title: String,
    #[serde(rename = "color", default)]
    _metadata0: Option<serde_json::Value>,
    #[serde(rename = "symbolicColor", default)]
    _metadata1: Option<serde_json::Value>,
    #[serde(rename = "ctag", default)]
    _metadata2: Option<serde_json::Value>,
    #[serde(rename = "etag", default)]
    _metadata3: Option<serde_json::Value>,
    #[serde(rename = "order", default)]
    _metadata4: Option<serde_json::Value>,
    #[serde(rename = "isDefault", default)]
    _metadata5: Option<serde_json::Value>,
    #[serde(rename = "isFamily", default)]
    _metadata6: Option<serde_json::Value>,
    #[serde(rename = "isPrivatelyShared", default)]
    _metadata7: Option<serde_json::Value>,
    #[serde(rename = "isPublished", default)]
    _metadata8: Option<serde_json::Value>,
    #[serde(rename = "readOnly", default)]
    _metadata9: Option<serde_json::Value>,
    #[serde(rename = "enabled", default)]
    _metadata10: Option<serde_json::Value>,
    #[serde(rename = "objectType", default)]
    _metadata11: Option<serde_json::Value>,
    #[serde(rename = "supportedType", default)]
    _metadata12: Option<serde_json::Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventPayload {
    #[serde(rename = "Event")]
    rows: Vec<WireEvent>,
    #[serde(rename = "Recurrence", default)]
    recurrence: Vec<WireRecurrence>,
    #[serde(rename = "Alarm", default)]
    _alarms: Vec<serde_json::Value>,
    #[serde(rename = "Invitee", default)]
    _invitees: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct WireRecurrence {
    guid: String,
    #[serde(rename = "pGuid")]
    p_guid: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WireEvent {
    guid: String,
    #[serde(rename = "pGuid")]
    p_guid: String,
    title: String,
    all_day: bool,
    tz: Option<String>,
    #[serde(rename = "startDateTZOffset")]
    start_date_tz_offset: Option<String>,
    start_date: [i32; 7],
    end_date: [i32; 7],
    #[serde(default)]
    recurrence_master: bool,
    #[serde(default)]
    recurrence_exception: bool,
    recurrence_group_id: Option<String>,
    recurrence: Option<serde_json::Value>,
    #[serde(rename = "etag", default)]
    _metadata0: Option<serde_json::Value>,
    #[serde(rename = "location", default)]
    _metadata1: Option<serde_json::Value>,
    #[serde(rename = "description", default)]
    _metadata2: Option<serde_json::Value>,
    #[serde(rename = "url", default)]
    _metadata3: Option<serde_json::Value>,
    #[serde(rename = "organizer", default)]
    _metadata4: Option<serde_json::Value>,
    #[serde(rename = "duration", default)]
    _metadata5: Option<serde_json::Value>,
    #[serde(rename = "localStartDate", default)]
    _metadata6: Option<serde_json::Value>,
    #[serde(rename = "localEndDate", default)]
    _metadata7: Option<serde_json::Value>,
    #[serde(rename = "readOnly", default)]
    _metadata8: Option<serde_json::Value>,
    #[serde(rename = "transparent", default)]
    _metadata9: Option<serde_json::Value>,
    #[serde(rename = "hasAttachments", default)]
    _metadata10: Option<serde_json::Value>,
    #[serde(rename = "alarms", default)]
    _metadata11: Option<serde_json::Value>,
    #[serde(rename = "invitees", default)]
    _metadata12: Option<serde_json::Value>,
    #[serde(rename = "attachments", default)]
    _metadata13: Option<serde_json::Value>,
}

fn validate_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(DecodeError::Invalid);
    }
    Ok(())
}
fn title(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(DecodeError::Invalid);
    }
    Ok(())
}
fn parse_wire<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_BODY {
        return Err(DecodeError::Limit);
    }
    // Reject invalid UTF-8 even in ignored optional metadata.
    std::str::from_utf8(bytes).map_err(|_| DecodeError::Invalid)?;
    // serde_json's default recursion limit is retained.
    serde_json::from_slice(bytes).map_err(|_| DecodeError::Invalid)
}
fn validate_date(parts: [i32; 7]) -> Result<PrimitiveDateTime> {
    let [ymd, y, m, d, h, min, _legacy_minutes] = parts;
    if !(1900..=2100).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&d)
        || ymd != y * 10_000 + m * 100 + d
    {
        return Err(DecodeError::Invalid);
    }
    let month = Month::try_from(u8::try_from(m).map_err(|_| DecodeError::Invalid)?)
        .map_err(|_| DecodeError::Invalid)?;
    let date =
        Date::from_calendar_date(y, month, u8::try_from(d).map_err(|_| DecodeError::Invalid)?)
            .map_err(|_| DecodeError::Invalid)?;
    let time = Time::from_hms(
        u8::try_from(h).map_err(|_| DecodeError::Invalid)?,
        u8::try_from(min).map_err(|_| DecodeError::Invalid)?,
        0,
    )
    .map_err(|_| DecodeError::Invalid)?;
    Ok(PrimitiveDateTime::new(date, time))
}
fn offset(s: &str) -> Result<UtcOffset> {
    let bytes = s.as_bytes();
    let (sign, b) = match bytes.first() {
        Some(b'-') => (-1, &bytes[1..]),
        Some(b'+') => (1, &bytes[1..]),
        _ => (1, bytes),
    };
    if b.len() != 5 || b[2] != b':' || ![0, 1, 3, 4].iter().all(|&i| b[i].is_ascii_digit()) {
        return Err(DecodeError::Unsupported);
    }
    let hours = ((b[0] - b'0') * 10 + b[1] - b'0') as i8;
    let minutes = ((b[3] - b'0') * 10 + b[4] - b'0') as i8;
    if hours > 14 || minutes > 59 || (hours == 14 && minutes != 0) {
        return Err(DecodeError::Unsupported);
    }
    UtcOffset::from_hms(sign * hours, sign * minutes, 0).map_err(|_| DecodeError::Unsupported)
}
pub fn decode_collections(bytes: &[u8]) -> Result<Vec<Collection>> {
    let p: CollectionPayload = parse_wire(bytes)?;
    if p.rows.len() > MAX_ITEMS {
        return Err(DecodeError::Limit);
    }
    let mut ids = BTreeSet::new();
    p.rows
        .into_iter()
        .map(|row| {
            validate_id(&row.guid)?;
            title(&row.title)?;
            if !ids.insert(row.guid.clone()) {
                return Err(DecodeError::Invalid);
            }
            Ok(Collection {
                id: row.guid,
                title: row.title,
            })
        })
        .collect()
}

pub fn decode_events(bytes: &[u8], collections: &[Collection]) -> Result<Vec<Event>> {
    let p: EventPayload = parse_wire(bytes)?;
    if p.rows.len() > MAX_ITEMS
        || p.recurrence.len() > MAX_ITEMS
        || p._alarms.len() > MAX_ITEMS
        || p._invitees.len() > MAX_ITEMS
    {
        return Err(DecodeError::Limit);
    }
    // Without a reviewed timezone database, named IANA local-clock events are
    // unsupported. Fixed offsets and UTC are unambiguous even through DST in
    // the viewer's display zone. No missing-zone fallback.
    let mut ids = BTreeSet::new();
    let mut recurring = BTreeSet::new();
    for item in &p.recurrence {
        validate_id(&item.guid)?;
        validate_id(&item.p_guid)?;
        recurring.insert(item.p_guid.as_str());
    }
    p.rows
        .into_iter()
        .map(|row| {
            validate_id(&row.guid)?;
            validate_id(&row.p_guid)?;
            title(&row.title)?;
            if !collections.iter().any(|c| c.id == row.p_guid)
                || !ids.insert((row.p_guid.clone(), row.guid.clone()))
            {
                return Err(DecodeError::Invalid);
            }
            let first = validate_date(row.start_date)?;
            let last = validate_date(row.end_date)?;
            let recurrence_unsupported = row.recurrence_master
                || row.recurrence_exception
                || row.recurrence_group_id.is_some()
                || row.recurrence.is_some()
                || recurring.contains(row.guid.as_str());
            let (start, end, zone) = if row.all_day {
                if first.time() != Time::MIDNIGHT || last.time() != Time::MIDNIGHT {
                    return Err(DecodeError::Invalid);
                }
                let first = first.assume_utc().unix_timestamp().div_euclid(86400);
                let last = last.assume_utc().unix_timestamp().div_euclid(86400);
                if first > last {
                    return Err(DecodeError::Invalid);
                }
                (first, last + 1, None)
            } else {
                let zone = row.tz.as_deref().ok_or(DecodeError::Unsupported)?;
                let fixed = match zone {
                    "UTC" | "Etc/UTC" => UtcOffset::UTC,
                    _ if zone.starts_with('+') || zone.starts_with('-') => offset(zone)?,
                    _ => return Err(DecodeError::Unsupported),
                };
                if let Some(raw) = row.start_date_tz_offset.as_deref() {
                    if offset(raw)? != fixed {
                        return Err(DecodeError::Invalid);
                    }
                }
                let start = first.assume_offset(fixed).unix_timestamp();
                let end = last.assume_offset(fixed).unix_timestamp();
                if start >= end {
                    return Err(DecodeError::Invalid);
                }
                (start, end, Some(zone.to_owned()))
            };
            Ok(Event {
                id: row.guid,
                calendar_id: row.p_guid,
                title: row.title,
                all_day: row.all_day,
                start,
                end,
                zone,
                recurrence_unsupported,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    const C: &[u8] = include_bytes!("../fixtures/collections-wire.json");
    const E: &[u8] = include_bytes!("../fixtures/calendar-wire.json");

    #[test]
    fn real_wire_normalizes_civil_and_instants() -> Result<()> {
        let collections = decode_collections(C)?;
        let rows = decode_events(E, &collections)?;
        assert_eq!(rows.len(), 3);
        assert_eq!((rows[0].start, rows[0].end), (20891, 20893));
        assert_eq!((rows[1].start, rows[1].end), (1805005800, 1805009400));
        Ok(())
    }

    #[test]
    fn limits_and_non_hour_offsets() -> Result<()> {
        let collections = decode_collections(C)?;
        let source = std::str::from_utf8(E).map_err(|_| DecodeError::Invalid)?;
        let half_hour =
            source
                .replacen("\"UTC\"", "\"+05:30\"", 1)
                .replacen("\"+00:00\"", "\"+05:30\"", 1);
        let rows = decode_events(half_hour.as_bytes(), &collections)?;
        assert_eq!(rows[1].start, 1805005800 - 19800);
        let value: serde_json::Value =
            serde_json::from_slice(E).map_err(|_| DecodeError::Invalid)?;
        let first = value["Event"][0].clone();
        let oversized =
            serde_json::to_vec(&serde_json::json!({"Event": vec![first; MAX_ITEMS + 1]}))
                .map_err(|_| DecodeError::Invalid)?;
        assert_eq!(
            decode_events(&oversized, &collections),
            Err(DecodeError::Limit)
        );
        assert!(
            decode_events(
                source
                    .replacen("\"guid\":", "\"unexpectedAuthority\": true, \"guid\":", 1)
                    .as_bytes(),
                &collections
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn seed_bounded_wire_mutations_never_panic() -> Result<()> {
        let collections = decode_collections(C)?;
        let mut seed = 0x43a1d099_u32;
        for _ in 0..128 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let index = seed as usize % E.len();
            let mut bad = E.to_vec();
            bad[index] = 0xff;
            assert!(decode_events(&bad, &collections).is_err());
        }
        Ok(())
    }

    #[test]
    fn deterministic_negatives() -> Result<()> {
        let collections = decode_collections(C)?;
        assert_eq!(decode_events(E, &[]), Err(DecodeError::Invalid));
        for i in [0, 1, E.len() / 2] {
            assert!(decode_events(&E[..i], &collections).is_err());
        }
        assert!(decode_events(&[0xff], &collections).is_err());
        assert_eq!(
            decode_events(&vec![b' '; MAX_BODY + 1], &collections),
            Err(DecodeError::Limit)
        );
        let source = std::str::from_utf8(E).map_err(|_| DecodeError::Invalid)?;
        for (from, to) in [
            ("20270314", "20270230"),
            ("CAL-STUDIO", "UNKNOWN"),
            ("EV-ONE", "../bad"),
            ("\"UTC\"", "\"America/New_York\""),
            ("\"allDay\": true", "\"allDay\": true, \"allDay\": false"),
        ] {
            let mutant = source.replacen(from, to, 1);
            assert_ne!(source, mutant);
            assert!(decode_events(mutant.as_bytes(), &collections).is_err());
        }
        Ok(())
    }
}

/// Bounded calendarws inclusive single-day query. Account query fields are
/// injected by the authorized session, never provided by the UI.
pub struct DayQuery {
    day: String,
    zone: String,
}
impl DayQuery {
    pub fn new(day: &str, zone: &str) -> Result<Self> {
        let b = day.as_bytes();
        if b.len() != 10
            || b[4] != b'-'
            || b[7] != b'-'
            || !b
                .iter()
                .enumerate()
                .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
            || zone.is_empty()
            || zone.len() > 64
            || !zone
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'_' | b'+' | b'-'))
            || zone.split('/').any(|s| s.is_empty())
        {
            return Err(DecodeError::Invalid);
        }
        let y: i32 = day[..4].parse().map_err(|_| DecodeError::Invalid)?;
        let m: i32 = day[5..7].parse().map_err(|_| DecodeError::Invalid)?;
        let d: i32 = day[8..].parse().map_err(|_| DecodeError::Invalid)?;
        validate_date([y * 10000 + m * 100 + d, y, m, d, 0, 0, 0])?;
        // Until named-zone database validation is integrated, allow only UTC or
        // the explicit display zone covered by our pinned synthetic regression.
        if !matches!(zone, "UTC" | "America/New_York") {
            return Err(DecodeError::Unsupported);
        }
        Ok(Self {
            day: day.to_owned(),
            zone: zone.to_owned(),
        })
    }

    pub fn pairs(&self) -> [(&str, &str); 4] {
        [
            ("lang", "en-us"),
            ("usertz", &self.zone),
            ("startDate", &self.day),
            ("endDate", &self.day),
        ]
    }
}

#[cfg(test)]
mod query_tests {
    use super::*;
    #[test]
    fn bounded_range() -> Result<()> {
        assert_eq!(
            DayQuery::new("2028-02-29", "UTC")?.pairs()[2],
            ("startDate", "2028-02-29")
        );
        assert!(DayQuery::new("2027-02-29", "UTC").is_err());
        assert!(DayQuery::new("2027-03-14", "UTC&dsid=evil").is_err());
        assert!(DayQuery::new("2027-03-14", "Bogus/Zone").is_err());
        Ok(())
    }
}
