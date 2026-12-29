//! Source-derived, bounded read-only private Notes metadata adapter.
mod topotext;
mod wire;
pub use wire::{fetch_snapshot, decode_page, decode_zone, notes_query, zones_body, changes_body, NotesError, NotesRequest, Snapshot, Folder, Note, ContentState};
