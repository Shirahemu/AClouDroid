//! Static contactsws startup response projection; no network, secrets or durable storage.
//! GPL-3.0-only; evidence: go-core/contacts.go and docs/REFERENCE.md §9.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_BODY: usize = 256 * 1024;
const MAX_CONTACTS: usize = 256;
const MAX_GROUPS: usize = 128;
const MAX_VALUES: usize = 16;
const MAX_TEXT: usize = 512;
const MAX_ID: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Limit,
    Invalid,
    Duplicate,
    Membership,
}

#[derive(Serialize)]
pub struct Value {
    pub label: String,
    pub value: String,
}
#[derive(Serialize)]
pub struct Contact {
    pub id: String,
    pub name: String,
    pub organization: String,
    pub phones: Vec<Value>,
    pub emails: Vec<Value>,
    pub addresses: Vec<Value>,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Group {
    #[serde(rename(deserialize = "groupId", serialize = "id"))]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub contact_ids: Vec<String>,
    #[serde(default, skip_serializing)]
    etag: Option<String>,
}
#[derive(Serialize)]
pub struct Startup {
    pub contacts: Vec<Contact>,
    pub groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Wire {
    contacts: Vec<Card>,
    groups: Vec<Group>,
    #[serde(default)]
    sync_token: Option<String>,
    #[serde(default)]
    pref_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Card {
    contact_id: String,
    #[serde(default)]
    first_name: String,
    #[serde(default)]
    middle_name: String,
    #[serde(default)]
    last_name: String,
    #[serde(default)]
    nick_name: String,
    #[serde(default)]
    company_name: String,
    #[serde(default)]
    phones: Vec<Labeled<String>>,
    #[serde(default)]
    email_addresses: Vec<Labeled<String>>,
    #[serde(default)]
    street_addresses: Vec<Labeled<Address>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Labeled<T> {
    #[serde(default)]
    label: String,
    field: T,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Address {
    #[serde(default)]
    street: String,
    #[serde(default)]
    sub_locality: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    postal_code: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    country_code: String,
}

fn checked(value: String) -> Result<String, DecodeError> {
    if value.len() > MAX_TEXT {
        return Err(DecodeError::Limit);
    }
    // Reject non-printing delimiters and directional overrides; retain genuine Unicode/diacritics.
    if value.chars().any(|c| {
        (c.is_control() && c != '\n')
            || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(DecodeError::Invalid);
    }
    Ok(value)
}
fn id(value: &str) -> Result<(), DecodeError> {
    if value.len() > MAX_ID {
        return Err(DecodeError::Limit);
    }
    if value.is_empty()
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err(DecodeError::Invalid);
    }
    Ok(())
}
fn values(v: Vec<Labeled<String>>) -> Result<Vec<Value>, DecodeError> {
    if v.len() > MAX_VALUES {
        return Err(DecodeError::Limit);
    }
    v.into_iter()
        .map(|v| {
            Ok(Value {
                label: checked(v.label)?,
                value: checked(v.field)?,
            })
        })
        .collect()
}
fn address(a: Address) -> Result<String, DecodeError> {
    let parts = [
        a.street,
        a.sub_locality,
        a.city,
        a.state,
        a.postal_code,
        a.country,
        a.country_code,
    ];
    let text = parts
        .into_iter()
        .map(checked)
        .collect::<Result<Vec<_>, _>>()?;
    checked(
        text.into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
    )
}
pub fn decode_startup(body: &[u8]) -> Result<Startup, DecodeError> {
    if body.len() > MAX_BODY {
        return Err(DecodeError::Limit);
    }
    let wire: Wire = serde_json::from_slice(body).map_err(|_| DecodeError::Invalid)?;
    for token in [wire.sync_token, wire.pref_token].into_iter().flatten() {
        if token.len() > MAX_TEXT {
            return Err(DecodeError::Limit);
        }
    }
    if wire.contacts.len() > MAX_CONTACTS || wire.groups.len() > MAX_GROUPS {
        return Err(DecodeError::Limit);
    }
    let mut ids = HashSet::new();
    let mut contacts = Vec::with_capacity(wire.contacts.len());
    for card in wire.contacts {
        id(&card.contact_id)?;
        if !ids.insert(card.contact_id.clone()) {
            return Err(DecodeError::Duplicate);
        }
        let organization = checked(card.company_name)?;
        let name = checked(
            [
                checked(card.first_name)?,
                checked(card.middle_name)?,
                checked(card.last_name)?,
            ]
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" "),
        )?;
        let nickname = checked(card.nick_name)?;
        let name = if !name.is_empty() {
            name
        } else if !nickname.is_empty() {
            nickname
        } else {
            organization.clone()
        };
        if card.street_addresses.len() > MAX_VALUES {
            return Err(DecodeError::Limit);
        }
        let addresses = card
            .street_addresses
            .into_iter()
            .map(|v| {
                Ok(Value {
                    label: checked(v.label)?,
                    value: address(v.field)?,
                })
            })
            .collect::<Result<Vec<_>, DecodeError>>()?;
        contacts.push(Contact {
            id: card.contact_id,
            name,
            organization,
            phones: values(card.phones)?,
            emails: values(card.email_addresses)?,
            addresses,
        });
    }
    let mut groups = wire.groups;
    let mut group_ids = HashSet::new();
    for group in &mut groups {
        id(&group.id)?;
        if !group_ids.insert(group.id.clone()) {
            return Err(DecodeError::Duplicate);
        }
        group.name = checked(std::mem::take(&mut group.name))?;
        if group.etag.as_ref().is_some_and(|s| s.len() > MAX_TEXT)
            || group.contact_ids.len() > MAX_CONTACTS
        {
            return Err(DecodeError::Limit);
        }
        group.etag = None;
        let mut members = HashSet::new();
        for member in &group.contact_ids {
            id(member)?;
            if !ids.contains(member) {
                return Err(DecodeError::Membership);
            }
            if !members.insert(member) {
                return Err(DecodeError::Duplicate);
            }
        }
    }
    contacts.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    Ok(Startup { contacts, groups })
}
pub fn encode_projection(body: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let result = serde_json::to_vec(&decode_startup(body)?).map_err(|_| DecodeError::Invalid)?;
    if result.len() > MAX_BODY {
        return Err(DecodeError::Limit);
    }
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &[u8] = include_bytes!("../fixtures/startup.json");
    #[test]
    fn good() {
        let Ok(data) = decode_startup(FIXTURE) else {
            panic!("synthetic decode failed");
        };
        assert_eq!(data.contacts.len(), 3);
        assert_eq!(data.contacts[1].name, "Brook Reed");
        assert_eq!(data.groups[0].contact_ids.len(), 2);
        let Ok(encoded) = encode_projection(FIXTURE) else {
            panic!("encode");
        };
        let Ok(text) = String::from_utf8(encoded) else {
            panic!("utf8");
        };
        assert!(!text.contains("synthetic-sync"));
        assert!(!text.contains("prefToken"));
    }
    #[test]
    fn invalid() {
        for bad in [
            b"{}".as_slice(),
            b"[]",
            b"\xff",
            br#"{"contacts":[],"contacts":[],"groups":[]}"#,
            br#"{"contacts":[{"contactId":"a"},{"contactId":"a"}],"groups":[]}"#,
            br#"{"contacts":[],"groups":[{"groupId":"g","contactIds":["a"]}]}"#,
        ] {
            assert!(decode_startup(bad).is_err());
        }
        assert!(matches!(
            decode_startup(&vec![b' '; MAX_BODY + 1]),
            Err(DecodeError::Limit)
        ));
    }
    #[test]
    fn budget_boundaries_and_group_replay() {
        let valid = br#"{"contacts":[],"groups":[]}"#;
        for n in [MAX_BODY - 1, MAX_BODY] {
            let mut body = valid.to_vec();
            body.resize(n, b' ');
            assert!(decode_startup(&body).is_ok());
        }
        let mut body = valid.to_vec();
        body.resize(MAX_BODY + 1, b' ');
        assert!(matches!(decode_startup(&body), Err(DecodeError::Limit)));
        for n in [MAX_CONTACTS - 1, MAX_CONTACTS, MAX_CONTACTS + 1] {
            let contacts = (0..n)
                .map(|i| serde_json::json!({"contactId": format!("synthetic-{i}")}))
                .collect::<Vec<_>>();
            let Ok(body) =
                serde_json::to_vec(&serde_json::json!({"contacts":contacts,"groups": []}))
            else {
                panic!("fixture");
            };
            assert_eq!(decode_startup(&body).is_ok(), n <= MAX_CONTACTS);
        }
        assert!(matches!(decode_startup(br#"{"contacts":[{"contactId":"a"}],"groups":[{"groupId":"g","contactIds":["a","a"]}]}"#), Err(DecodeError::Duplicate)));
    }
    #[test]
    fn display_only_and_no_avatar_or_tokens_in_dto() {
        let body = br#"{"syncToken":"opaque","prefToken":"opaque","contacts":[{"contactId":"a","firstName":"","phones":[{"label":"CUSTOM","field":"not a phone"}],"emailAddresses":[{"label":"","field":"not an email"}],"photo":{"url":"https://example.invalid/forbidden"}}],"groups":[]}"#;
        let Ok(data) = decode_startup(body) else {
            panic!("display data rejected");
        };
        assert_eq!(data.contacts[0].phones[0].value, "not a phone");
        let Ok(projection) = encode_projection(body) else {
            panic!("projection");
        };
        let Ok(text) = String::from_utf8(projection) else {
            panic!("utf8");
        };
        assert!(!text.contains("opaque"));
        assert!(!text.contains("forbidden"));
        assert!(
            decode_startup(
                br#"{"contacts":[{"contactId":"a","firstName":"bad\u202evalue"}],"groups":[]}"#
            )
            .is_err()
        );
    }
    #[test]
    fn duplicate_names_are_distinct() {
        let Ok(data) = decode_startup(br#"{"contacts":[{"contactId":"a","firstName":"\u00c9lan"},{"contactId":"b","firstName":"\u00c9lan"},{"contactId":"c"}],"groups":[]}"#) else { panic!("decode"); };
        assert_eq!(data.contacts[0].name, "");
        assert_ne!(data.contacts[1].id, data.contacts[2].id);
    }
}
