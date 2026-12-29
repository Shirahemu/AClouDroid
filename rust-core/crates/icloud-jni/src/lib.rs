//! Audited JNI C-ABI `cdylib` bridge over [`icloud_photos_facade::AccountPhotosFacade`].
//!
//! # Architecture & Safety Boundaries
//! - `unsafe` code is strictly isolated inside [`jni_abi`]; all protocol, handle-table,
//!   worker, error, and bridge modules are compiled with `#[forbid(unsafe_code)]`.
//! - No UniFFI, no global mutable session pointers, no logging, and no raw URLs, headers,
//!   cookies, DSIDs, or secrets in JSON DTOs or error messages.
//! - Versioned strict UTF-8 JSON DTOs (`<= 1 MiB`) cross JNI as `jbyteArray`, while secrets
//!   (`appleId`, `password`, 2FA `code`, `dsid`, `cookieHeader`) cross as separate bounded
//!   `jbyteArray` parameters with best-effort zeroization on both sides.
//! - Every `SessionStore` callback executes on a dedicated single-threaded blocking worker
//!   with a bounded queue and thread-local reentrancy guard (`REENTRANCY_DENIED`).
//! - Cancellation preserves exact pre-commit vs post-commit semantics (`committed` and
//!   `cancelledAfterCommit` in `ResponseEnvelope`).

#[forbid(unsafe_code)]
pub mod bridge;
#[forbid(unsafe_code)]
pub mod error;
#[cfg(feature = "stage3-fixture")]
#[forbid(unsafe_code)]
mod fixture;
#[forbid(unsafe_code)]
pub mod handles;
pub mod jni_abi;
#[forbid(unsafe_code)]
pub mod protocol;
#[forbid(unsafe_code)]
pub mod scoped;
#[cfg(feature = "stage3-fixture")]
#[forbid(unsafe_code)]
mod service_dispatch;
#[forbid(unsafe_code)]
pub mod store_worker;

pub use crate::bridge::{BridgeInstance, BridgeRegistry};
pub use crate::error::{BridgeErrorCode, BridgeErrorDto, RecoveryReasonDto};
pub use crate::handles::CallbackReentrancyGuard;
pub use crate::protocol::{
    AbiHandshakeRequestDto, AbiHandshakeResponseDto, CreateBridgeRequestDto,
    CreateBridgeResponseDto, DTO_SCHEMA_VERSION, JNI_ABI_MAJOR, JNI_ABI_MINOR, MAX_DTO_JSON_BYTES,
    MAX_SECRET_BYTES, OpaqueAuthAttemptHandleDto, OpaqueMediaHandleDto, RegionDto,
    ResponseEnvelope, SessionStateKindDto, SessionStatusDto, SessionSummaryDto, SignInOutcomeDto,
    UnitResponseDto,
};
pub use crate::store_worker::{
    SessionStoreBackendAdapter, StoreBackend, StoreWorkerHandle, StoreWriteMode,
};
