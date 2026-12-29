//! Offline, bounded projection of synthetic directory entries. Not an iCloud wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub mail: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Directory<'a>(Vec<Card<'a>>);

impl<'a> Directory<'a> {
    pub fn parse_fixture(input: &'a str) -> Option<Self> {
        if input.len() > 8192 {
            return None;
        }
        let mut cards: Vec<Card> = Vec::new();
        for line in input.strip_suffix('\n').unwrap_or(input).split('\n') {
            let mut fields = line.split('\t');
            let (id, name, mail) = (fields.next()?, fields.next()?, fields.next()?);
            let local = mail.strip_suffix("@example.invalid")?;
            if fields.next().is_some()
                || cards.len() >= 64
                || cards.iter().any(|c| c.id == id)
                || !(1..=16).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                || name.trim().is_empty()
                || name.len() > 64
                || !name.bytes().all(|b| b.is_ascii_alphabetic() || b == b' ')
                || !(1..=32).contains(&local.len())
                || !local.bytes().all(|b| b.is_ascii_lowercase())
            {
                return None;
            }
            cards.push(Card { id, name, mail });
        }
        cards.sort_by_key(|c| c.name);
        Some(Self(cards))
    }

    pub fn list(&self) -> &[Card<'a>] {
        &self.0
    }

    pub fn detail(&self, id: &str) -> Option<Card<'a>> {
        self.0.iter().copied().find(|c| c.id == id)
    }

    pub fn search(&self, query: &str) -> Vec<Card<'a>> {
        if query.len() > 64 {
            return Vec::new();
        }
        let term = query.trim().to_ascii_lowercase();
        self.0
            .iter()
            .copied()
            .filter(|c| c.name.to_ascii_lowercase().contains(&term) || c.mail.contains(&term))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DATA: &str =
        include_str!("../../../../android-suite/contacts/src/offlineDebug/assets/contacts.tsv");
    #[test]
    fn preview_and_details() {
        let Some(d) = Directory::parse_fixture(DATA) else {
            panic!("invalid packaged fixture")
        };
        assert_eq!(d.list().len(), 3);
        assert_eq!(d.search(" FINCH "), vec![d.list()[0]]);
        assert_eq!(d.detail("b02"), Some(d.list()[1]));
        assert!(d.detail("none").is_none());
        assert!(d.search(&"x".repeat(65)).is_empty());
    }
    #[test]
    fn rejects_malformed_or_unbounded_data() {
        for bad in [
            "",
            "id\tName\tbad@host",
            "id\t  \twork@example.invalid",
            "a\tName\ta@example.invalid\tother",
            "A\tName\ta@example.invalid",
        ] {
            assert!(Directory::parse_fixture(bad).is_none());
        }
        assert!(Directory::parse_fixture(&DATA.repeat(2)).is_none());
        assert!(Directory::parse_fixture(&"x".repeat(8193)).is_none());
    }
}

pub mod wire;
pub use wire::decode_startup as decode_contacts_startup;
