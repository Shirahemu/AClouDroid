//! Read-only local agenda contract, not an Apple wire format. Days are civil
//! epoch days; instants are UTC seconds. Both intervals exclude their end.
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Span {
    Days(i64, i64),
    Instants(i64, i64),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Event<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub span: Span,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidAgenda;

/// Reject a complete snapshot rather than silently showing corrupted data.
pub fn read_snapshot(input: &str) -> Result<Vec<Event<'_>>, InvalidAgenda> {
    if input.len() > 65536 {
        return Err(InvalidAgenda);
    }
    let mut ids = BTreeSet::new();
    let mut events = Vec::new();
    for row in input.lines() {
        let mut cells = row.split('\t');
        let mut next = || cells.next().ok_or(InvalidAgenda);
        let (id, title, kind) = (next()?, next()?, next()?);
        let start: i64 = next()?.parse().map_err(|_| InvalidAgenda)?;
        let end: i64 = next()?.parse().map_err(|_| InvalidAgenda)?;
        if cells.next().is_some()
            || id.is_empty()
            || id.len() > 64
            || !id.bytes().all(|c| c.is_ascii_lowercase() || c == b'-')
            || !ids.insert(id)
            || title.trim().is_empty()
            || title.len() > 128
            || title.chars().any(char::is_control)
            || start >= end
        {
            return Err(InvalidAgenda);
        }
        let span = match kind {
            "day" if start >= -25567 && end <= 47847 => Span::Days(start, end),
            "instant" if start >= -2208988800 && end <= 4133980800 => Span::Instants(start, end),
            _ => return Err(InvalidAgenda),
        };
        events.push(Event { id, title, span });
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_contract() -> Result<(), InvalidAgenda> {
        let events = read_snapshot(include_str!("../fixtures/calendar.tsv"))?;
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].span, Span::Days(20891, 20893));
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_or_invalid_rows() {
        for bad in [
            "x\ta\tday\t2\t2",
            "x\ta\tlocal\t1\t2",
            "x\ta\tinstant\t1\t2\nx\tb\tinstant\t2\t3",
            "a\tb\tday\t1\t99999999",
            "x\ta\tday\t1\t2\tjunk",
        ] {
            assert_eq!(read_snapshot(bad), Err(InvalidAgenda));
        }
        assert_eq!(read_snapshot(""), Ok(vec![]));
    }
}
