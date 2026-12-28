//! Typed, concurrency-safe iCloud account/session state machine for the AClouDroid Rust suite.
//!
//! No global mutable session pointer, no silent region switching, no plaintext persistence,
//! and no raw cookies exposed through UI-safe summaries or diagnostics.
#![forbid(unsafe_code)]

mod client;
mod cookies;
mod endpoints;
mod error;
mod session;
mod store;

pub use crate::client::{SessionHttpClient, SessionHttpFuture, SessionHttpResponse};
pub use crate::cookies::{
    COOKIE_WEBAUTH_HSA_TRUST, COOKIE_WEBAUTH_PCS_CLOUDKIT, COOKIE_WEBAUTH_PCS_PHOTOS,
    COOKIE_WEBAUTH_TOKEN, CookieSet,
};
pub use crate::endpoints::{
    Dsid, ServiceEndpoints, ValidatedSetupPayload, parse_and_validate_setup_response,
};
pub use crate::error::{SessionError, SessionStoreError};
pub use crate::session::{
    ActiveSessionSnapshot, PendingLogout, PublishPermit, SessionBinding, SessionHandle,
    SessionSeed, SessionStateKind, SessionSummary, generate_client_id,
};
pub use crate::store::{InMemorySessionStore, SessionStore, StoredSessionRecord};
