#![forbid(unsafe_code)]
//! A bounded Drive directory snapshot. It consumes **already decoded** records;
//! it never requests, parses or logs a live service response, opens a file, or
//! manufactures a server-side cursor. Callers must cap bytes before decoding.

pub mod wire;

use std::collections::HashSet;
use std::num::NonZeroUsize;

/// D1 v1.0 §7. Hard bounds apply even to synthetic inputs.
pub const METADATA_BYTES_MAX: usize = 8 * 1024 * 1024;
pub const DEFAULT_ITEMS: usize = 500;
pub const MAX_ITEMS: usize = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    LimitExceeded,
    InvalidMetadata,
    ScopeMismatch,
    Unsupported,
    AuthExpired,
    NotFound,
    RateLimited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Region {
    Global,
    MainlandChina,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    File,
    Folder,
    AppLibrary,
    Unsupported,
}

/// No Debug implementation: opaque identifiers and names must not enter logs.
#[derive(Clone, Copy)]
pub struct DecodedNode<'a> {
    pub id: &'a str,
    pub parent: &'a str,
    pub kind: Kind,
    pub name: &'a str,
    pub extension: Option<&'a str>,
}

pub struct Item<'a> {
    id: &'a str,
    kind: Kind,
    display_name: String,
}

impl<'a> Item<'a> {
    pub fn id(&self) -> &'a str {
        self.id
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    /// UI text only; not a file name or path for storage.
    pub fn display_name(&self) -> &str {
        &self.display_name
    }
}

// The aggregate is bounded by both count and field-size limits. No cross-folder
// or cross-region items are ever published on a rejected snapshot.
pub struct Directory<'a> {
    items: Vec<Item<'a>>,
}

fn bounded_text(value: &str, max: usize) -> Result<(), Error> {
    if value.len() > max {
        return Err(Error::LimitExceeded);
    }
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(Error::InvalidMetadata);
    }
    Ok(())
}

pub fn check_payload_len(bytes: usize) -> Result<(), Error> {
    if bytes > METADATA_BYTES_MAX {
        return Err(Error::LimitExceeded);
    }
    Ok(())
}

impl<'a> Directory<'a> {
    pub fn from_decoded(
        selected: Region,
        response_region: Region,
        requested_folder: &str,
        response_folder: &str,
        nodes: &[DecodedNode<'a>],
        max_items: usize,
    ) -> Result<Self, Error> {
        if max_items == 0 || max_items > MAX_ITEMS || nodes.len() > max_items {
            return Err(Error::LimitExceeded);
        }
        bounded_text(requested_folder, 512)?;
        if selected != response_region || requested_folder != response_folder {
            return Err(Error::ScopeMismatch);
        }
        let mut seen = HashSet::with_capacity(nodes.len());
        let mut items = Vec::with_capacity(nodes.len());
        for n in nodes {
            bounded_text(n.id, 512)?;
            if n.parent != requested_folder {
                return Err(Error::ScopeMismatch);
            }
            if n.id == requested_folder || !seen.insert(n.id) {
                return Err(Error::InvalidMetadata);
            }
            bounded_text(n.name, 1_024)?;
            let mut name = n.name.to_owned();
            if let Some(ext) = n.extension.filter(|s| !s.is_empty()) {
                bounded_text(ext, 1_024)?;
                if n.kind == Kind::File {
                    let has_extension = name
                        .rsplit_once('.')
                        .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case(ext));
                    if !has_extension {
                        let length = name
                            .len()
                            .checked_add(1)
                            .and_then(|x| x.checked_add(ext.len()))
                            .ok_or(Error::LimitExceeded)?;
                        if length > 1_024 {
                            return Err(Error::LimitExceeded);
                        }
                        name.push('.');
                        name.push_str(ext);
                    }
                }
            }
            items.push(Item {
                id: n.id,
                kind: n.kind,
                display_name: name,
            });
        }
        Ok(Self { items })
    }

    /// Client-side windows borrow the same immutable snapshot; no cursor can
    /// be replayed against a different directory, sign-in or region.
    pub fn pages(&self, size: NonZeroUsize) -> Result<std::slice::Chunks<'_, Item<'a>>, Error> {
        if size.get() > MAX_ITEMS {
            return Err(Error::LimitExceeded);
        }
        Ok(self.items.chunks(size.get()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: &str = "FOLDER::com.apple.CloudDocs::root";

    fn node<'a>(id: &'a str, name: &'a str, ext: Option<&'a str>) -> DecodedNode<'a> {
        DecodedNode {
            id,
            parent: ROOT,
            kind: Kind::File,
            name,
            extension: ext,
        }
    }
    fn read<'a>(nodes: &[DecodedNode<'a>]) -> Result<Directory<'a>, Error> {
        Directory::from_decoded(
            Region::Global,
            Region::Global,
            ROOT,
            ROOT,
            nodes,
            DEFAULT_ITEMS,
        )
    }
    fn size(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap_or(NonZeroUsize::MIN)
    }

    #[test]
    fn pinned_d1_root_fixture_keeps_kind_and_renders_extension_once() -> Result<(), Error> {
        let file = node(
            "FILE::com.apple.CloudDocs::SYNTH-FILE-0001",
            "Quarterly",
            Some("pdf"),
        );
        let folder = DecodedNode {
            kind: Kind::Folder,
            ..node(
                "FOLDER::com.apple.CloudDocs::SYNTH-FOLDER-0001",
                "Documents",
                None,
            )
        };
        let library = DecodedNode {
            kind: Kind::AppLibrary,
            ..node("FOLDER::com.apple.Keynote::documents", "Keynote", None)
        };
        let dir = read(&[file, folder, library])?;
        let pages: Vec<_> = dir.pages(size(2))?.collect();
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0][0].display_name(), "Quarterly.pdf");
        assert_eq!(pages[1][0].kind(), Kind::AppLibrary);
        let dir = read(&[node("id", "Quarterly.PDF", Some("pdf"))])?;
        assert_eq!(dir.items[0].display_name(), "Quarterly.PDF");
        Ok(())
    }
    #[test]
    fn rejects_cross_scope_and_malformed_batches_atomically() {
        let n = node("id", "Name", None);
        assert!(matches!(read(&[n, n]), Err(Error::InvalidMetadata)));
        assert!(matches!(
            read(&[
                n,
                DecodedNode {
                    parent: "other",
                    ..n
                }
            ]),
            Err(Error::ScopeMismatch)
        ));
        assert!(matches!(
            Directory::from_decoded(Region::Global, Region::MainlandChina, ROOT, ROOT, &[n], 500),
            Err(Error::ScopeMismatch)
        ));
        assert!(matches!(
            Directory::from_decoded(Region::Global, Region::Global, ROOT, "other", &[], 500),
            Err(Error::ScopeMismatch)
        ));
        assert!(matches!(
            read(&[node(ROOT, "self", None)]),
            Err(Error::InvalidMetadata)
        ));
        assert!(matches!(
            read(&[node("x", "nul\0", None)]),
            Err(Error::InvalidMetadata)
        ));
    }
    #[test]
    fn limits_bytes_before_decode_and_never_wraps() {
        assert_eq!(check_payload_len(METADATA_BYTES_MAX), Ok(()));
        assert_eq!(check_payload_len(usize::MAX), Err(Error::LimitExceeded));
        assert!(matches!(
            read(&[node(&"x".repeat(513), "x", None)]),
            Err(Error::LimitExceeded)
        ));
        assert!(matches!(
            read(&[node("x", &"é".repeat(512), Some("x"))]),
            Err(Error::LimitExceeded)
        ));
        assert!(matches!(
            read(&vec![node("x", "name", None); DEFAULT_ITEMS + 1]),
            Err(Error::LimitExceeded)
        ));
        assert!(matches!(
            Directory::from_decoded(
                Region::Global,
                Region::Global,
                ROOT,
                ROOT,
                &[],
                MAX_ITEMS + 1
            ),
            Err(Error::LimitExceeded)
        ));
    }
    #[test]
    fn immutable_local_pages_have_no_phantom_or_repeat() -> Result<(), Error> {
        let empty = read(&[])?;
        assert_eq!(empty.pages(size(1))?.count(), 0);
        assert!(matches!(
            empty.pages(size(usize::MAX)),
            Err(Error::LimitExceeded)
        ));
        let names: Vec<_> = (0..DEFAULT_ITEMS)
            .map(|i| format!("synthetic-{i}"))
            .collect();
        let rows: Vec<_> = names.iter().map(|s| node(s, "test", None)).collect();
        let dir = read(&rows)?;
        for width in [1, 2, 3, 9, 47, DEFAULT_ITEMS, MAX_ITEMS] {
            let viewed: Vec<_> = dir.pages(size(width))?.flatten().map(Item::id).collect();
            assert!(viewed.iter().copied().eq(names.iter().map(String::as_str)));
        }
        Ok(())
    }
}
