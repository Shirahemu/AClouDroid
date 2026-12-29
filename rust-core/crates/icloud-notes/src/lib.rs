//! Source-derived, bounded read-only private Notes metadata adapter.
mod topotext;
mod wire;
pub use wire::{
    ContentState, Folder, Note, NotesError, NotesRequest, Snapshot, changes_body, decode_page,
    decode_zone, fetch_snapshot, notes_query, zones_body,
};
