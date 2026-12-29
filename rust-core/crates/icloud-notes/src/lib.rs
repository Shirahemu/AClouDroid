//! Offline, synthetic presentation projection; never interprets Apple wire records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Sample,
    Live,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Unavailable;

#[derive(Debug, PartialEq, Eq)]
pub struct Note {
    pub id: &'static str,
    pub folder: &'static str,
    pub title: &'static str,
    pub body: &'static str,
}

// Deliberately no account, transport, cache, crypto or write capability.
pub fn open(source: Source) -> Result<&'static [Note], Unavailable> {
    match source {
        Source::Live => Err(Unavailable),
        Source::Sample => Ok(&SAMPLE),
    }
}

const SAMPLE: [Note; 3] = [
    Note {
        id: "sample-1",
        folder: "Field journal",
        title: "Rain garden",
        body: "Look for water drops on the fern leaves.",
    },
    Note {
        id: "sample-2",
        folder: "Field journal",
        title: "Evening light",
        body: "Sketch the shadows before sunset.",
    },
    Note {
        id: "sample-3",
        folder: "Workshop",
        title: "Paper study",
        body: "Compare three folds using a square of blue paper.",
    },
];

/// Export only built-in examples, never arbitrary user text, for the offline Android target.
pub fn sample_resource() -> String {
    let mut out = String::new();
    for n in &SAMPLE {
        out.push_str(&[n.id, n.folder, n.title, n.body].join("\t"));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn live_is_always_unavailable() {
        assert_eq!(open(Source::Live), Err(Unavailable));
    }

    #[test]
    fn sample_has_unique_keys_and_unambiguous_fields() {
        let mut ids = HashSet::new();
        for n in open(Source::Sample).into_iter().flatten() {
            assert!(ids.insert(n.id));
            for field in [n.id, n.folder, n.title, n.body] {
                assert!(!field.is_empty());
                assert!(!field.contains(['\n', '\t', '\r']));
            }
        }
        assert_eq!(ids.len(), 3);
    }
}
