//! Read-only iCloud Photos (CloudKit Web) service core for the AClouDroid Rust suite.
//!
//! # Scope & Boundaries
//! - Read-only CloudKit Photos operations (`zones/list`, `records/query`, `records/changes`,
//!   `records/lookup`, albums, album membership, smart albums, recently deleted, counts) and
//!   `CookieFree` streaming CDN media retrieval.
//! - No upload, modify, delete, global mutable session, raw cookie persistence, test-host
//!   bypasses, or Android disk/permission logic.
//! - Binary metadata formats (`bplist00` EXIF/GPS/person-detection/memory-graph and protobuf
//!   faces/memory-assetList) are explicitly deferred; raw presence is surfaced as
//!   [`BinaryMetadataStatus::DeferredUnparsed`] rather than fabricated values.
//! - Live Apple server compatibility is unverified; all verification uses synthetic fixtures.
#![forbid(unsafe_code)]

pub mod config;
pub mod credentials;
pub mod error;
pub mod json;
pub mod media;
pub mod model;
pub mod parser;
pub mod service;
pub mod transport;

pub use crate::config::{
    DEFAULT_CLIENT_BUILD_NUMBER, DEFAULT_CLIENT_MASTERING_NUMBER, DEFAULT_QUERY_RESULTS_LIMIT,
    DEFAULT_USER_AGENT, MAX_QUERY_RESULTS_LIMIT, MIN_QUERY_RESULTS_LIMIT, MediaDownloadLimits,
    PRIMARY_SYNC_ZONE, PaginationLimits, PhotosLimits, PhotosServiceContext,
    ReadOnlyPhotosEndpoint, SignedMediaUrl, is_scoped_ckdatabase_host,
    validate_read_only_photos_api_url,
};
pub use crate::credentials::{
    CredentialProvider, OPTIONAL_PHOTOS_PCS_COOKIE, REQUIRED_CLOUDKIT_PCS_COOKIE,
    REQUIRED_TOKEN_COOKIE, REQUIRED_TRUST_COOKIE, SessionCookieSet,
};
pub use crate::error::{CloudKitServerErrorCode, PhotosError, RecordError};
pub use crate::media::{
    ExpectedMediaKind, MediaDownloadRequest, MediaDownloadResult, MediaMagic, MediaSink,
    MediaSinkError, MediaSizeClass, classify_cdn_status, detect_media_magic,
    is_html_or_xml_error_payload,
};
pub use crate::model::{
    AlbumAssetsPage, AlbumKind, BinaryMetadataStatus, LibraryCounts, MasterPayload, MediaType,
    PhotoAlbum, PhotoAlbumRelation, PhotoChangesPage, PhotoItem, PhotoPage, RecentlyDeletedIds,
    RefreshUrlsResult, RefreshedUrls, SmartAlbum, ZoneStatus,
};
pub use crate::parser::CursorTracker;
pub use crate::service::{
    AlbumAssetsRequest, ChangesRequest, CountsRequest, DEFAULT_DESIRED_KEYS, LibraryPageRequest,
    PhotosService, RecentlyDeletedPageRequest, RefreshUrlsRequest, SmartAlbumPageRequest,
};
pub use crate::transport::{
    ApiRequest, ApiResponse, BoxFuture, ByteRange, IcloudTransportAdapter, MediaChunkStream,
    MediaRequest, MediaStreamResponse, PhotosTransport, TransportMediaStream,
};
pub use icloud_transport::{ContentRange, MAX_RETRY_AFTER};
