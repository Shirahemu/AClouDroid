//! Lifecycle-bound account/session and read-only iCloud Photos facade for the AClouDroid
//! Rust suite.
//!
//! # Security & Architectural Boundaries
//! - Connects [`icloud_auth::WebAuthFlow`] / [`icloud_auth::AuthOutcome`] /
//!   [`icloud_session::SessionSeed`], [`icloud_session::SessionHandle`], and
//!   [`icloud_photos::PhotosServiceContext`] / [`icloud_photos::PhotosTransport`] behind a
//!   typed, bounded, JNI-facing Rust contract (no JNI/FFI bindings yet).
//! - Authenticated CloudKit Photos JSON calls execute **exclusively** through
//!   [`icloud_session::SessionHandle::execute_account_request`] with mandatory `(dsid, generation)`
//!   binding. Raw cookies, HTTP headers, DSIDs, `ckdatabasews` URLs, and signed CDN URLs are
//!   **never** exported across the facade boundary, and [`icloud_photos::SessionCookieSet`] is
//!   never used as a production credential provider.
//! - Active session binding is verified at operation start, during CDN streaming, before atomic
//!   [`icloud_photos::MediaSink::commit`], and before publishing JSON/CDN results. Logout,
//!   revocation, and account switch immediately cancel in-flight work and prevent stale results
//!   from committing.
//! - Signed CDN downloads execute strictly in `RequestScope::CookieFree` with `IdentityOnly`
//!   encoding and zero session credentials.
//! - Transport metadata is **not** expanded; `SessionHttpResponse` stays unchanged.
//! - Read-only scope only; flat regional cookie-store limitations from `icloud-session` remain
//!   explicitly documented.
#![forbid(unsafe_code)]

mod contract;
mod error;
mod facade;
mod registry;
mod transport;

pub use crate::contract::{
    AuthAttemptId, BoundedMediaDestination, DEFAULT_MAX_MEDIA_HANDLES, FacadeAlbum,
    FacadeAlbumAssetsPage, FacadeAlbumRelation, FacadeLimits, FacadeMasterPayload,
    FacadeMediaDownloadRequest, FacadeMediaDownloadResult, FacadePhotoChangesPage, FacadePhotoItem,
    FacadePhotoPage, FacadeRefreshUrlsResult, FacadeRefreshedMediaHandles,
    FacadeSecondFactorChallenge, FacadeSessionStatus, FacadeTrustedPhone,
    MAX_CONFIGURABLE_MEDIA_HANDLES, MediaHandle, MediaVariant, PublishedMedia, SignInOutcome,
};
pub use crate::error::FacadeError;
pub use crate::facade::AccountPhotosFacade;
pub use crate::transport::MediaHttpClient;

// Re-export typed request/response & enum vocabulary needed by callers without exposing
// raw credentials, cookies, headers, signed URLs, or arbitrary commit-gate callbacks.
pub use icloud_auth::{RecoveryReason, SecretPassword, VerificationMethod};
pub use icloud_photos::{
    AlbumAssetsRequest, AlbumKind, BinaryMetadataStatus, ByteRange, ChangesRequest,
    CloudKitServerErrorCode, ContentRange, CountsRequest, ExpectedMediaKind, LibraryCounts,
    LibraryPageRequest, MediaDownloadLimits, MediaMagic, MediaSizeClass, MediaType,
    PaginationLimits, PhotosLimits, RecentlyDeletedIds, RecentlyDeletedPageRequest, RecordError,
    RefreshUrlsRequest, SmartAlbum, SmartAlbumPageRequest, ZoneStatus,
};
pub use icloud_session::{SessionStateKind, SessionStore, SessionSummary};
pub use icloud_transport::CancellationToken;
pub use icloud_types::{ErrorCode, Region};
