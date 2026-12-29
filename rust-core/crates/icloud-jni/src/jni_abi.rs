//! Audited zero-dependency JNI 1.6 C-ABI boundary for `icloud-jni`.
//!
//! This is the ONLY module in `icloud-jni` that contains `unsafe` code. Every other module
//! is compiled with `#[forbid(unsafe_code)]`.
//!
//! Safety & security invariants:
//! - Every `extern "system"` entry point is wrapped in `catch_unwind(AssertUnwindSafe(...))`
//!   so a Rust panic can never unwind across FFI; panics return a static `INTERNAL_PANIC`
//!   JSON envelope without leaking panic payloads.
//! - Every entry point rejects reentrant calls from inside a `SessionStore` callback via
//!   `ensure_not_reentrant()`.
//! - All JSON DTOs and secrets cross JNI strictly as bounded `jbyteArray` via
//!   `GetByteArrayRegion` / `SetByteArrayRegion` (never Modified UTF-8 `jstring`, never
//!   pinned `GetPrimitiveArrayCritical` pointers).
//! - Secret byte arrays are copied into `Zeroizing<Vec<u8>>` buffers and wiped on drop.
//! - Every Rust -> Kotlin callback checks `ExceptionCheck` and calls `ExceptionClear` on
//!   any Java/Kotlin throwable, mapping fail-closed to `SessionStoreError` without leaking
//!   exception messages or stack traces.
//! - `JniSessionStoreBackend` runs exclusively on the dedicated blocking `StoreWorker` thread,
//!   attaching once via `AttachCurrentThreadAsDaemon` and detaching + deleting its `GlobalRef`
//!   deterministically on `on_worker_shutdown` / `Drop`.

use std::ffi::{CStr, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Once;
use std::sync::atomic::{AtomicPtr, Ordering};

use icloud_session::{Dsid, SessionStoreError, StoredSessionRecord};
use icloud_transport::SecretValue;
use icloud_types::Region;
use zeroize::Zeroizing;

use crate::bridge::BridgeRegistry;
use crate::error::{BridgeErrorCode, BridgeErrorDto, internal_panic_envelope_bytes};
use crate::handles::ensure_not_reentrant;
use crate::protocol::{
    MAX_APPLE_ID_BYTES, MAX_CLIENT_ID_BYTES, MAX_DSID_BYTES, MAX_DTO_JSON_BYTES,
    MAX_PASSWORD_BYTES, MAX_SECRET_BYTES, MAX_VERIFICATION_CODE_BYTES, encode_error_envelope,
};
use crate::store_worker::StoreBackend;

// -----------------------------------------------------------------------------
// Standard JNI 1.6 C-ABI definitions (matches JDK/NDK `jni.h`)
// -----------------------------------------------------------------------------

pub type JInt = i32;
pub type JLong = i64;
pub type JByte = i8;
pub type JBoolean = u8;
pub type JSize = JInt;
pub type JObject = *mut c_void;
pub type JClass = JObject;
pub type JArray = JObject;
pub type JByteArray = JArray;
pub type JMethodId = *mut c_void;

pub const JNI_VERSION_1_6: JInt = 0x0001_0006;
pub const JNI_OK: JInt = 0;
pub const JNI_EDETACHED: JInt = -2;
pub const JNI_TRUE: JBoolean = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub union JValue {
    pub z: JBoolean,
    pub b: JByte,
    pub c: u16,
    pub s: i16,
    pub i: JInt,
    pub j: JLong,
    pub f: f32,
    pub d: f64,
    pub l: JObject,
}

#[repr(C)]
pub struct JavaVm {
    functions: *const JniInvokeInterface,
}

#[repr(C)]
pub struct JniInvokeInterface {
    reserved0: *mut c_void,
    reserved1: *mut c_void,
    reserved2: *mut c_void,
    destroy_java_vm: unsafe extern "system" fn(*mut JavaVm) -> JInt,
    attach_current_thread:
        unsafe extern "system" fn(*mut JavaVm, *mut *mut c_void, *mut c_void) -> JInt,
    detach_current_thread: unsafe extern "system" fn(*mut JavaVm) -> JInt,
    get_env: unsafe extern "system" fn(*mut JavaVm, *mut *mut c_void, JInt) -> JInt,
    attach_current_thread_as_daemon:
        unsafe extern "system" fn(*mut JavaVm, *mut *mut c_void, *mut c_void) -> JInt,
}

#[repr(C)]
pub struct JniEnv {
    functions: *const JniNativeInterface,
}

type VoidFn = *const c_void;

/// Exact JNI 1.6 `JNINativeInterface_` layout (slots 0..=228).
#[repr(C)]
pub struct JniNativeInterface {
    _reserved0: VoidFn,
    _reserved1: VoidFn,
    _reserved2: VoidFn,
    _reserved3: VoidFn,
    _pad_4_16: [VoidFn; 13],
    exception_clear: unsafe extern "system" fn(*mut JniEnv),
    _pad_18_20: [VoidFn; 3],
    new_global_ref: unsafe extern "system" fn(*mut JniEnv, JObject) -> JObject,
    delete_global_ref: unsafe extern "system" fn(*mut JniEnv, JObject),
    delete_local_ref: unsafe extern "system" fn(*mut JniEnv, JObject),
    _pad_24_30: [VoidFn; 7],
    get_object_class: unsafe extern "system" fn(*mut JniEnv, JObject) -> JClass,
    _is_instance_of: VoidFn,
    get_method_id:
        unsafe extern "system" fn(*mut JniEnv, JClass, *const c_char, *const c_char) -> JMethodId,
    _call_object_method: VoidFn,
    _call_object_method_v: VoidFn,
    call_object_method_a:
        unsafe extern "system" fn(*mut JniEnv, JObject, JMethodId, *const JValue) -> JObject,
    _pad_37_50: [VoidFn; 14],
    call_int_method_a:
        unsafe extern "system" fn(*mut JniEnv, JObject, JMethodId, *const JValue) -> JInt,
    _pad_52_170: [VoidFn; 119],
    get_array_length: unsafe extern "system" fn(*mut JniEnv, JArray) -> JSize,
    _pad_172_175: [VoidFn; 4],
    new_byte_array: unsafe extern "system" fn(*mut JniEnv, JSize) -> JByteArray,
    _pad_177_199: [VoidFn; 23],
    get_byte_array_region:
        unsafe extern "system" fn(*mut JniEnv, JByteArray, JSize, JSize, *mut JByte),
    _pad_201_207: [VoidFn; 7],
    set_byte_array_region:
        unsafe extern "system" fn(*mut JniEnv, JByteArray, JSize, JSize, *const JByte),
    _pad_209_218: [VoidFn; 10],
    get_java_vm: unsafe extern "system" fn(*mut JniEnv, *mut *mut JavaVm) -> JInt,
    _pad_220_227: [VoidFn; 8],
    exception_check: unsafe extern "system" fn(*mut JniEnv) -> JBoolean,
}

/// Process-wide cached `JavaVM` pointer populated in `JNI_OnLoad` / `createBridge`.
/// Holds NO session or account state.
static CACHED_JVM: AtomicPtr<JavaVm> = AtomicPtr::new(ptr::null_mut());
static REDACTED_PANIC_HOOK: Once = Once::new();

fn install_redacted_panic_hook() {
    REDACTED_PANIC_HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|_| {}));
    });
}

/// JNI 1.6 library load hook invoked by the JVM when `System.loadLibrary("icloud_jni")` runs.
///
/// # Safety
/// - `vm` must be null or a valid, non-dangling `JavaVM` pointer owned by the host JVM for the
///   lifetime of this loaded shared library (until `JNI_OnUnload`).
/// - `_reserved` is unused per the JNI 1.6 specification.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn JNI_OnLoad(vm: *mut JavaVm, _reserved: *mut c_void) -> JInt {
    if vm.is_null() {
        return -1;
    }
    install_redacted_panic_hook();
    CACHED_JVM.store(vm, Ordering::Release);
    JNI_VERSION_1_6
}

/// JNI 1.6 library unload hook invoked by the JVM before unloading `icloud_jni`.
///
/// # Safety
/// - Must only be invoked by the JVM when no native bridge threads or JNI calls remain active
///   against the cached `JavaVM` pointer.
/// - `_vm` and `_reserved` are not dereferenced.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn JNI_OnUnload(_vm: *mut JavaVm, _reserved: *mut c_void) {
    CACHED_JVM.store(ptr::null_mut(), Ordering::Release);
}

// -----------------------------------------------------------------------------
// Audited JNI helper primitives (bounded, exception-checked, zeroizing)
// -----------------------------------------------------------------------------

unsafe fn jni_fn(env: *mut JniEnv) -> Option<&'static JniNativeInterface> {
    if env.is_null() {
        return None;
    }
    let table = unsafe { (*env).functions };
    if table.is_null() {
        return None;
    }
    Some(unsafe { &*table })
}

unsafe fn clear_exception_if_pending(env: *mut JniEnv) -> bool {
    let Some(f) = (unsafe { jni_fn(env) }) else {
        return true;
    };
    if unsafe { (f.exception_check)(env) } == JNI_TRUE {
        unsafe { (f.exception_clear)(env) };
        true
    } else {
        false
    }
}

unsafe fn read_bounded_byte_array(
    env: *mut JniEnv,
    arr: JByteArray,
    max_len: usize,
) -> Result<Vec<u8>, BridgeErrorDto> {
    if arr.is_null() {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    }
    let Some(f) = (unsafe { jni_fn(env) }) else {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InternalPanic));
    };
    let len_raw = unsafe { (f.get_array_length)(env, arr) };
    if unsafe { clear_exception_if_pending(env) } {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    }
    let Ok(len) = usize::try_from(len_raw) else {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    };
    if len > max_len {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::PayloadTooLarge));
    }
    let mut buf = vec![0u8; len];
    if len > 0 {
        unsafe {
            (f.get_byte_array_region)(env, arr, 0, len_raw, buf.as_mut_ptr().cast::<JByte>());
        }
        if unsafe { clear_exception_if_pending(env) } {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
        }
    }
    Ok(buf)
}

/// Reads a bounded secret `jbyteArray` directly into a `Zeroizing<Vec<u8>>` from allocation
/// so even partial reads or JNI exceptions scrub the Rust buffer deterministically on drop.
unsafe fn read_bounded_secret_array(
    env: *mut JniEnv,
    arr: JByteArray,
    max_len: usize,
) -> Result<Zeroizing<Vec<u8>>, BridgeErrorDto> {
    if arr.is_null() {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    }
    let Some(f) = (unsafe { jni_fn(env) }) else {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InternalPanic));
    };
    let len_raw = unsafe { (f.get_array_length)(env, arr) };
    if unsafe { clear_exception_if_pending(env) } {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    }
    let Ok(len) = usize::try_from(len_raw) else {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
    };
    if len > max_len {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::PayloadTooLarge));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    if len > 0 {
        unsafe {
            (f.get_byte_array_region)(env, arr, 0, len_raw, buf.as_mut_ptr().cast::<JByte>());
        }
        if unsafe { clear_exception_if_pending(env) } {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
        }
    }
    Ok(buf)
}

/// Best-effort zeroes a local JVM `jbyteArray` in place and deletes its local reference.
unsafe fn zeroize_and_delete_local_byte_array(
    env: *mut JniEnv,
    f: &JniNativeInterface,
    arr: JByteArray,
    len: usize,
) {
    if arr.is_null() {
        return;
    }
    if len > 0 {
        if let Ok(jsize_len) = JSize::try_from(len) {
            let zeros = vec![0i8; len];
            unsafe {
                (f.set_byte_array_region)(env, arr, 0, jsize_len, zeros.as_ptr());
                let _ = clear_exception_if_pending(env);
            }
        }
    }
    unsafe {
        (f.delete_local_ref)(env, arr);
        let _ = clear_exception_if_pending(env);
    }
}

unsafe fn write_byte_array(env: *mut JniEnv, bytes: &[u8]) -> JByteArray {
    let Some(f) = (unsafe { jni_fn(env) }) else {
        return ptr::null_mut();
    };
    let Ok(len) = JSize::try_from(bytes.len()) else {
        return ptr::null_mut();
    };
    let out = unsafe { (f.new_byte_array)(env, len) };
    if out.is_null() || unsafe { clear_exception_if_pending(env) } {
        return ptr::null_mut();
    }
    if len > 0 {
        unsafe {
            (f.set_byte_array_region)(env, out, 0, len, bytes.as_ptr().cast::<JByte>());
        }
        if unsafe { clear_exception_if_pending(env) } {
            unsafe { zeroize_and_delete_local_byte_array(env, f, out, bytes.len()) };
            return ptr::null_mut();
        }
    }
    out
}

unsafe fn jni_boundary<F>(env: *mut JniEnv, f: F) -> JByteArray
where
    F: FnOnce() -> Vec<u8>,
{
    let response_bytes = match catch_unwind(AssertUnwindSafe(|| {
        if let Err(err) = ensure_not_reentrant() {
            return encode_error_envelope(err);
        }
        f()
    })) {
        Ok(bytes) => bytes,
        Err(_) => internal_panic_envelope_bytes(),
    };
    unsafe { write_byte_array(env, &response_bytes) }
}

// -----------------------------------------------------------------------------
// JNI SessionStore Callback Backend (runs strictly on blocking StoreWorker)
// -----------------------------------------------------------------------------

const STORE_STATUS_OK: JInt = 0;
const STORE_STATUS_WRITE_FAILED: JInt = 2;
const STORE_STATUS_COMMIT_UNCERTAIN: JInt = 3;
const STORE_STATUS_CLEANUP_FAILED: JInt = 4;

const IS_CLEANUP_PENDING_FALSE: JInt = 0;
const IS_CLEANUP_PENDING_TRUE: JInt = 1;
const IS_CLEANUP_PENDING_READ_FAILED: JInt = 2;

const LOAD_TAG_EMPTY: u8 = 0;
const LOAD_TAG_RECORD: u8 = 1;
const REGION_WIRE_GLOBAL: u8 = 0x01;
const REGION_WIRE_MAINLAND_CHINA: u8 = 0x02;
const MAX_LOAD_FRAME_BYTES: usize =
    1 + 1 + 8 + 2 + MAX_DSID_BYTES + 2 + MAX_CLIENT_ID_BYTES + 4 + MAX_SECRET_BYTES;

/// Holds a JNI `GlobalRef` to `app.acloudroid.suite.jnibridge.SessionStoreNativeCallback`
/// and cached `jmethodID`s. Owned exclusively by the single blocking `StoreWorker` thread.
struct JniSessionStoreBackend {
    vm: *mut JavaVm,
    callback_global_ref: JObject,
    mid_save_atomic_for_attempt: JMethodId,
    mid_save_active_refresh: JMethodId,
    mid_load: JMethodId,
    mid_mark_cleanup_pending: JMethodId,
    mid_complete_cleanup: JMethodId,
    mid_is_cleanup_pending: JMethodId,
    attached_env: *mut JniEnv,
    attached_by_worker: bool,
}

// SAFETY: `JniSessionStoreBackend` is moved once onto the dedicated `StoreWorker` OS thread
// and all JNI operations + `DeleteGlobalRef` happen exclusively on that single thread.
unsafe impl Send for JniSessionStoreBackend {}

impl JniSessionStoreBackend {
    unsafe fn from_callback(
        env: *mut JniEnv,
        callback_obj: JObject,
    ) -> Result<Self, BridgeErrorDto> {
        if env.is_null() || callback_obj.is_null() {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidRequest));
        }
        let Some(f) = (unsafe { jni_fn(env) }) else {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::InternalPanic));
        };

        let mut vm: *mut JavaVm = CACHED_JVM.load(Ordering::Acquire);
        if vm.is_null() {
            let status = unsafe { (f.get_java_vm)(env, &mut vm) };
            if status != JNI_OK || vm.is_null() || unsafe { clear_exception_if_pending(env) } {
                return Err(BridgeErrorDto::simple(BridgeErrorCode::CallbackFailed));
            }
            CACHED_JVM.store(vm, Ordering::Release);
        }

        let cls = unsafe { (f.get_object_class)(env, callback_obj) };
        if cls.is_null() || unsafe { clear_exception_if_pending(env) } {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::CallbackFailed));
        }

        let mid_save_atomic_for_attempt =
            unsafe { resolve_method(env, f, cls, c"saveAtomicForAttempt", c"(JIJ[B[B[B)I") };
        let mid_save_active_refresh =
            unsafe { resolve_method(env, f, cls, c"saveActiveRefresh", c"(JI[B[B[B)I") };
        let mid_load = unsafe { resolve_method(env, f, cls, c"load", c"()[B") };
        let mid_mark_cleanup_pending =
            unsafe { resolve_method(env, f, cls, c"markCleanupPending", c"()I") };
        let mid_complete_cleanup =
            unsafe { resolve_method(env, f, cls, c"completeCleanup", c"()I") };
        let mid_is_cleanup_pending =
            unsafe { resolve_method(env, f, cls, c"isCleanupPending", c"()I") };

        unsafe { (f.delete_local_ref)(env, cls) };

        let (
            Ok(mid_save_atomic_for_attempt),
            Ok(mid_save_active_refresh),
            Ok(mid_load),
            Ok(mid_mark_cleanup_pending),
            Ok(mid_complete_cleanup),
            Ok(mid_is_cleanup_pending),
        ) = (
            mid_save_atomic_for_attempt,
            mid_save_active_refresh,
            mid_load,
            mid_mark_cleanup_pending,
            mid_complete_cleanup,
            mid_is_cleanup_pending,
        )
        else {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::CallbackFailed));
        };

        let global_ref = unsafe { (f.new_global_ref)(env, callback_obj) };
        if global_ref.is_null() || unsafe { clear_exception_if_pending(env) } {
            return Err(BridgeErrorDto::simple(BridgeErrorCode::CallbackFailed));
        }

        Ok(Self {
            vm,
            callback_global_ref: global_ref,
            mid_save_atomic_for_attempt,
            mid_save_active_refresh,
            mid_load,
            mid_mark_cleanup_pending,
            mid_complete_cleanup,
            mid_is_cleanup_pending,
            attached_env: ptr::null_mut(),
            attached_by_worker: false,
        })
    }

    fn ensure_attached(&mut self) -> Option<*mut JniEnv> {
        if !self.attached_env.is_null() {
            return Some(self.attached_env);
        }
        if self.vm.is_null() {
            return None;
        }
        let invoke = unsafe { (*self.vm).functions };
        if invoke.is_null() {
            return None;
        }
        let mut raw_env: *mut c_void = ptr::null_mut();
        let status = unsafe { ((*invoke).get_env)(self.vm, &mut raw_env, JNI_VERSION_1_6) };
        if status == JNI_OK && !raw_env.is_null() {
            self.attached_env = raw_env.cast::<JniEnv>();
            self.attached_by_worker = false;
            return Some(self.attached_env);
        }
        if status == JNI_EDETACHED {
            let attach_status = unsafe {
                ((*invoke).attach_current_thread_as_daemon)(self.vm, &mut raw_env, ptr::null_mut())
            };
            if attach_status == JNI_OK && !raw_env.is_null() {
                self.attached_env = raw_env.cast::<JniEnv>();
                self.attached_by_worker = true;
                return Some(self.attached_env);
            }
        }
        None
    }

    fn cleanup_jni_refs(&mut self) {
        if !self.callback_global_ref.is_null() {
            if let Some(env) = self.ensure_attached() {
                if let Some(f) = unsafe { jni_fn(env) } {
                    unsafe {
                        (f.delete_global_ref)(env, self.callback_global_ref);
                        let _ = clear_exception_if_pending(env);
                    }
                }
            }
            self.callback_global_ref = ptr::null_mut();
        }
        if self.attached_by_worker && !self.vm.is_null() {
            let invoke = unsafe { (*self.vm).functions };
            if !invoke.is_null() {
                let _ = unsafe { ((*invoke).detach_current_thread)(self.vm) };
            }
            self.attached_by_worker = false;
        }
        self.attached_env = ptr::null_mut();
    }

    fn invoke_save_callback<F>(
        &mut self,
        mid: JMethodId,
        record: &StoredSessionRecord,
        build_args: F,
    ) -> Result<(), SessionStoreError>
    where
        F: FnOnce(JInt, JByteArray, JByteArray, JByteArray) -> Vec<JValue>,
    {
        let Some(env) = self.ensure_attached() else {
            return Err(SessionStoreError::WriteFailed);
        };
        let Some(f) = (unsafe { jni_fn(env) }) else {
            return Err(SessionStoreError::WriteFailed);
        };
        let region_code: JInt = match record.region {
            Region::Global => JInt::from(REGION_WIRE_GLOBAL),
            Region::MainlandChina => JInt::from(REGION_WIRE_MAINLAND_CHINA),
        };

        let cid_bytes = record.client_id.as_bytes();
        if !is_valid_session_client_id(cid_bytes) {
            return Err(SessionStoreError::WriteFailed);
        }
        let dsid_bytes = record.dsid.as_str().as_bytes();
        if !is_valid_session_identifier(dsid_bytes, MAX_DSID_BYTES) {
            return Err(SessionStoreError::WriteFailed);
        }

        let cookie_bytes = record.cookie_header.expose_secret().as_bytes();
        let dsid_arr = unsafe { write_byte_array(env, dsid_bytes) };
        if dsid_arr.is_null() {
            return Err(SessionStoreError::WriteFailed);
        }
        let cookie_arr = unsafe { write_byte_array(env, cookie_bytes) };
        if cookie_arr.is_null() {
            unsafe { zeroize_and_delete_local_byte_array(env, f, dsid_arr, dsid_bytes.len()) };
            return Err(SessionStoreError::WriteFailed);
        }
        let client_id_arr = unsafe { write_byte_array(env, cid_bytes) };
        if client_id_arr.is_null() {
            unsafe {
                zeroize_and_delete_local_byte_array(env, f, cookie_arr, cookie_bytes.len());
                zeroize_and_delete_local_byte_array(env, f, dsid_arr, dsid_bytes.len());
            }
            return Err(SessionStoreError::WriteFailed);
        }

        let args = build_args(region_code, dsid_arr, cookie_arr, client_id_arr);
        let status =
            unsafe { (f.call_int_method_a)(env, self.callback_global_ref, mid, args.as_ptr()) };
        let had_exception = unsafe { clear_exception_if_pending(env) };
        unsafe {
            zeroize_and_delete_local_byte_array(env, f, client_id_arr, cid_bytes.len());
            zeroize_and_delete_local_byte_array(env, f, cookie_arr, cookie_bytes.len());
            zeroize_and_delete_local_byte_array(env, f, dsid_arr, dsid_bytes.len());
        }
        if had_exception {
            // An unhandled throwable during save leaves durability uncertain -> fail closed.
            return Err(SessionStoreError::CommitUncertain);
        }
        match status {
            STORE_STATUS_OK => Ok(()),
            STORE_STATUS_WRITE_FAILED => Err(SessionStoreError::WriteFailed),
            STORE_STATUS_COMMIT_UNCERTAIN => Err(SessionStoreError::CommitUncertain),
            STORE_STATUS_CLEANUP_FAILED => Err(SessionStoreError::CleanupFailed),
            _ => Err(SessionStoreError::CommitUncertain),
        }
    }
}

impl Drop for JniSessionStoreBackend {
    fn drop(&mut self) {
        self.cleanup_jni_refs();
    }
}

impl StoreBackend for JniSessionStoreBackend {
    fn on_worker_start(&mut self) {
        let _ = self.ensure_attached();
    }

    fn on_worker_shutdown(&mut self) {
        self.cleanup_jni_refs();
    }

    fn save_atomic_for_attempt(
        &mut self,
        attempt_id: u64,
        record: &StoredSessionRecord,
    ) -> Result<(), SessionStoreError> {
        if attempt_id == 0 || record.generation == 0 {
            return Err(SessionStoreError::WriteFailed);
        }
        let Ok(attempt_jlong) = JLong::try_from(attempt_id) else {
            return Err(SessionStoreError::WriteFailed);
        };
        let Ok(generation) = JLong::try_from(record.generation) else {
            return Err(SessionStoreError::WriteFailed);
        };
        let mid = self.mid_save_atomic_for_attempt;
        self.invoke_save_callback(mid, record, |region_code, dsid_arr, cookie_arr, cid_arr| {
            vec![
                JValue { j: attempt_jlong },
                JValue { i: region_code },
                JValue { j: generation },
                JValue { l: dsid_arr },
                JValue { l: cookie_arr },
                JValue { l: cid_arr },
            ]
        })
    }

    fn save_active_refresh(
        &mut self,
        expected_generation: u64,
        record: &StoredSessionRecord,
    ) -> Result<(), SessionStoreError> {
        if expected_generation == 0 || record.generation != expected_generation {
            return Err(SessionStoreError::WriteFailed);
        }
        let Ok(gen_jlong) = JLong::try_from(expected_generation) else {
            return Err(SessionStoreError::WriteFailed);
        };
        let mid = self.mid_save_active_refresh;
        self.invoke_save_callback(mid, record, |region_code, dsid_arr, cookie_arr, cid_arr| {
            vec![
                JValue { j: gen_jlong },
                JValue { i: region_code },
                JValue { l: dsid_arr },
                JValue { l: cookie_arr },
                JValue { l: cid_arr },
            ]
        })
    }

    fn load(&mut self) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
        let Some(env) = self.ensure_attached() else {
            return Err(SessionStoreError::ReadFailed);
        };
        let Some(f) = (unsafe { jni_fn(env) }) else {
            return Err(SessionStoreError::ReadFailed);
        };
        let obj = unsafe {
            (f.call_object_method_a)(env, self.callback_global_ref, self.mid_load, ptr::null())
        };
        if unsafe { clear_exception_if_pending(env) } {
            if !obj.is_null() {
                unsafe { (f.delete_local_ref)(env, obj) };
            }
            return Err(SessionStoreError::ReadFailed);
        }
        // First-APK no-restore policy: null / malformed / persisted record (0x01) all fail closed
        // with `ReadFailed`. Only exact `[0x00]` (confirmed empty) returns `Ok(None)`.
        if obj.is_null() {
            return Err(SessionStoreError::ReadFailed);
        }
        let raw = unsafe { read_bounded_secret_array(env, obj, MAX_LOAD_FRAME_BYTES) };
        let arr_len = raw.as_ref().map(|v| v.len()).unwrap_or(0);
        unsafe { zeroize_and_delete_local_byte_array(env, f, obj, arr_len) };
        let frame = raw.map_err(|_| SessionStoreError::ReadFailed)?;
        decode_first_apk_no_restore_load_frame(&frame)
    }

    fn mark_cleanup_pending(&mut self) -> Result<(), SessionStoreError> {
        let Some(env) = self.ensure_attached() else {
            return Err(SessionStoreError::CleanupFailed);
        };
        let Some(f) = (unsafe { jni_fn(env) }) else {
            return Err(SessionStoreError::CleanupFailed);
        };
        let status = unsafe {
            (f.call_int_method_a)(
                env,
                self.callback_global_ref,
                self.mid_mark_cleanup_pending,
                ptr::null(),
            )
        };
        if unsafe { clear_exception_if_pending(env) } || status != STORE_STATUS_OK {
            return Err(SessionStoreError::CleanupFailed);
        }
        Ok(())
    }

    fn complete_cleanup(&mut self) -> Result<(), SessionStoreError> {
        let Some(env) = self.ensure_attached() else {
            return Err(SessionStoreError::CleanupFailed);
        };
        let Some(f) = (unsafe { jni_fn(env) }) else {
            return Err(SessionStoreError::CleanupFailed);
        };
        let status = unsafe {
            (f.call_int_method_a)(
                env,
                self.callback_global_ref,
                self.mid_complete_cleanup,
                ptr::null(),
            )
        };
        if unsafe { clear_exception_if_pending(env) } || status != STORE_STATUS_OK {
            return Err(SessionStoreError::CleanupFailed);
        }
        Ok(())
    }

    fn is_cleanup_pending(&mut self) -> Result<bool, SessionStoreError> {
        let Some(env) = self.ensure_attached() else {
            return Err(SessionStoreError::ReadFailed);
        };
        let Some(f) = (unsafe { jni_fn(env) }) else {
            return Err(SessionStoreError::ReadFailed);
        };
        let status = unsafe {
            (f.call_int_method_a)(
                env,
                self.callback_global_ref,
                self.mid_is_cleanup_pending,
                ptr::null(),
            )
        };
        if unsafe { clear_exception_if_pending(env) } {
            return Err(SessionStoreError::ReadFailed);
        }
        decode_is_cleanup_pending_status(status)
    }
}

/// Decodes the tri-state `SessionStoreNativeCallback.isCleanupPending()` wire status:
/// - `0` => `Ok(false)`
/// - `1` => `Ok(true)`
/// - `2` => `Err(SessionStoreError::ReadFailed)`
/// - Any other value fails closed with `Err(SessionStoreError::ReadFailed)`.
pub fn decode_is_cleanup_pending_status(status: JInt) -> Result<bool, SessionStoreError> {
    match status {
        IS_CLEANUP_PENDING_FALSE => Ok(false),
        IS_CLEANUP_PENDING_TRUE => Ok(true),
        IS_CLEANUP_PENDING_READ_FAILED => Err(SessionStoreError::ReadFailed),
        _ => Err(SessionStoreError::ReadFailed),
    }
}

unsafe fn resolve_method(
    env: *mut JniEnv,
    f: &JniNativeInterface,
    cls: JClass,
    name: &CStr,
    sig: &CStr,
) -> Result<JMethodId, ()> {
    let mid = unsafe { (f.get_method_id)(env, cls, name.as_ptr(), sig.as_ptr()) };
    if mid.is_null() || unsafe { clear_exception_if_pending(env) } {
        Err(())
    } else {
        Ok(mid)
    }
}

/// Validates a strict Session/JNI/Keystore ASCII identifier (`1..=max_len`, `[A-Za-z0-9_-]`,
/// with zero trimming, normalization, or case transformation).
pub fn is_valid_session_identifier(bytes: &[u8], max_len: usize) -> bool {
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

/// Validates Session/JNI/Keystore `clientId`: strictly 1..=64 ASCII `[A-Za-z0-9_-]` with no
/// trimming, normalization, or transformation.
pub fn is_valid_session_client_id(bytes: &[u8]) -> bool {
    is_valid_session_identifier(bytes, MAX_CLIENT_ID_BYTES)
}

/// First-APK production `load()` frame decoder (strict no-restore policy):
/// - Exact `[0x00]` => `Ok(None)` (confirmed empty store).
/// - Record frame `0x01`, `0x02` (`READ_FAILED`), empty, unknown tag, or trailing bytes =>
///   fail closed with `Err(SessionStoreError::ReadFailed)`.
pub fn decode_first_apk_no_restore_load_frame(
    frame: &[u8],
) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
    if frame == [LOAD_TAG_EMPTY] {
        Ok(None)
    } else {
        Err(SessionStoreError::ReadFailed)
    }
}

/// Future-restore binary frame codec (NOT invoked by first-APK production `JniSessionStoreBackend::load`).
///
/// Wire tags:
/// - `0x00` (exact length 1): empty (`Ok(None)`)
/// - `0x01`: record frame (`Ok(Some(StoredSessionRecord))`)
/// - `0x02`: explicit `READ_FAILED` (`Err(SessionStoreError::ReadFailed)`)
/// - Any unknown tag, truncated/trailing bytes, or invalid field fails closed with `ReadFailed`.
pub fn decode_loaded_record_frame(
    frame: &[u8],
) -> Result<Option<StoredSessionRecord>, SessionStoreError> {
    let Some(&tag) = frame.first() else {
        return Err(SessionStoreError::ReadFailed);
    };
    if tag == LOAD_TAG_EMPTY {
        return if frame.len() == 1 {
            Ok(None)
        } else {
            Err(SessionStoreError::ReadFailed)
        };
    }
    if tag != LOAD_TAG_RECORD {
        return Err(SessionStoreError::ReadFailed);
    }

    let mut pos = 1usize;
    let region_byte = *frame.get(pos).ok_or(SessionStoreError::ReadFailed)?;
    pos += 1;
    let region = match region_byte {
        REGION_WIRE_GLOBAL => Region::Global,
        REGION_WIRE_MAINLAND_CHINA => Region::MainlandChina,
        _ => return Err(SessionStoreError::ReadFailed),
    };

    let gen_bytes: [u8; 8] = frame
        .get(pos..pos + 8)
        .ok_or(SessionStoreError::ReadFailed)?
        .try_into()
        .map_err(|_| SessionStoreError::ReadFailed)?;
    pos += 8;
    let generation = u64::from_be_bytes(gen_bytes);

    let dsid_len_bytes: [u8; 2] = frame
        .get(pos..pos + 2)
        .ok_or(SessionStoreError::ReadFailed)?
        .try_into()
        .map_err(|_| SessionStoreError::ReadFailed)?;
    pos += 2;
    let dsid_len = usize::from(u16::from_be_bytes(dsid_len_bytes));
    if dsid_len == 0 || dsid_len > MAX_DSID_BYTES {
        return Err(SessionStoreError::ReadFailed);
    }
    let dsid_slice = frame
        .get(pos..pos + dsid_len)
        .ok_or(SessionStoreError::ReadFailed)?;
    pos += dsid_len;
    if !is_valid_session_identifier(dsid_slice, MAX_DSID_BYTES) {
        return Err(SessionStoreError::ReadFailed);
    }
    let dsid_str = std::str::from_utf8(dsid_slice).map_err(|_| SessionStoreError::ReadFailed)?;
    let dsid = Dsid::parse(dsid_str).map_err(|_| SessionStoreError::ReadFailed)?;

    let cid_len_bytes: [u8; 2] = frame
        .get(pos..pos + 2)
        .ok_or(SessionStoreError::ReadFailed)?
        .try_into()
        .map_err(|_| SessionStoreError::ReadFailed)?;
    pos += 2;
    let cid_len = usize::from(u16::from_be_bytes(cid_len_bytes));
    if cid_len == 0 || cid_len > MAX_CLIENT_ID_BYTES {
        return Err(SessionStoreError::ReadFailed);
    }
    let cid_slice = frame
        .get(pos..pos + cid_len)
        .ok_or(SessionStoreError::ReadFailed)?;
    pos += cid_len;
    if !is_valid_session_client_id(cid_slice) {
        return Err(SessionStoreError::ReadFailed);
    }
    let client_id = std::str::from_utf8(cid_slice)
        .map_err(|_| SessionStoreError::ReadFailed)?
        .to_owned();

    let cookie_len_bytes: [u8; 4] = frame
        .get(pos..pos + 4)
        .ok_or(SessionStoreError::ReadFailed)?
        .try_into()
        .map_err(|_| SessionStoreError::ReadFailed)?;
    pos += 4;
    let cookie_len = usize::try_from(u32::from_be_bytes(cookie_len_bytes))
        .map_err(|_| SessionStoreError::ReadFailed)?;
    if cookie_len == 0 || cookie_len > MAX_SECRET_BYTES {
        return Err(SessionStoreError::ReadFailed);
    }
    let cookie_slice = frame
        .get(pos..pos + cookie_len)
        .ok_or(SessionStoreError::ReadFailed)?;
    pos += cookie_len;
    if pos != frame.len() {
        return Err(SessionStoreError::ReadFailed);
    }
    let cookie_str =
        std::str::from_utf8(cookie_slice).map_err(|_| SessionStoreError::ReadFailed)?;
    let cookie_header = SecretValue::new(cookie_str).map_err(|_| SessionStoreError::ReadFailed)?;

    Ok(Some(StoredSessionRecord {
        region,
        dsid,
        generation,
        cookie_header,
        client_id,
    }))
}

fn parse_positive_u64(raw: JLong) -> Result<u64, BridgeErrorDto> {
    if raw <= 0 {
        return Err(BridgeErrorDto::simple(BridgeErrorCode::InvalidHandle));
    }
    u64::try_from(raw).map_err(|_| BridgeErrorDto::simple(BridgeErrorCode::InvalidHandle))
}

// -----------------------------------------------------------------------------
// Exported JNI Entry Points (`app.acloudroid.suite.jnibridge.JniNativeTransport`)
// -----------------------------------------------------------------------------

/// JNI entry point for `JniNativeTransport.nativeHandshake(ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread (null returns
///   null fail-closed) with no unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references belonging to `env` for the
///   duration of this call; null `request_json` fails closed with an `INVALID_REQUEST` envelope.
/// - Returned `JByteArray` is a new local reference owned by the caller on `env` (or null on OOM).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeHandshake(
    env: *mut JniEnv,
    _cls: JClass,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().handshake(&req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeCreateBridge(ByteArray, SessionStoreNativeCallback): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls`, `request_json`, and `store_callback` must be null or valid JNI references on `env`
///   for the duration of this call; `store_callback` must implement `SessionStoreNativeCallback`.
/// - On success, Rust retains a JNI `GlobalRef` to `store_callback` that is released
///   deterministically on `nativeCloseBridge` or `BridgeInstance` drop.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeCreateBridge(
    env: *mut JniEnv,
    _cls: JClass,
    request_json: JByteArray,
    store_callback: JObject,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            let backend = match JniSessionStoreBackend::from_callback(env, store_callback) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().create_production_bridge(&req, backend)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeCloseBridge(Long): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` must be null or a valid JNI class reference on `env`.
/// - Idempotent teardown; must not be invoked reentrantly from inside a `SessionStore` callback.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeCloseBridge(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let owner = match parse_positive_u64(owner_id) {
                Ok(id) => id,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().close_bridge(owner)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeCancelOperation(Long, Long): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` must be null or a valid JNI class reference on `env`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeCancelOperation(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidRequest,
                ));
            };
            BridgeRegistry::global().cancel_operation(owner, op)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeGetStatus(Long): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` must be null or a valid JNI class reference on `env`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeGetStatus(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let owner = match parse_positive_u64(owner_id) {
                Ok(id) => id,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().get_status(owner)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeCancelSignIn(Long): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` must be null or a valid JNI class reference on `env`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeCancelSignIn(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let owner = match parse_positive_u64(owner_id) {
                Ok(id) => id,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().cancel_sign_in(owner)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeRetryCleanup(Long): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` must be null or a valid JNI class reference on `env`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeRetryCleanup(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let owner = match parse_positive_u64(owner_id) {
                Ok(id) => id,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().retry_cleanup(owner)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeBeginSignIn(Long, Long, ByteArray, ByteArray, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls`, `request_json`, `apple_id_utf8`, and `password_utf8` must be null or valid JNI
///   references on `env` for the duration of this call; null arrays fail closed.
/// - Secret inputs are copied into bounded `Zeroizing` Rust buffers and scrubbed on drop; the
///   caller remains responsible for best-effort wiping of the JVM `ByteArray` arguments after return.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeBeginSignIn(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
    apple_id_utf8: JByteArray,
    password_utf8: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            let apple_id = match read_bounded_secret_array(env, apple_id_utf8, MAX_APPLE_ID_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            let password = match read_bounded_secret_array(env, password_utf8, MAX_PASSWORD_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().begin_sign_in(owner, op, &req, &apple_id, &password)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeRequestSmsCode(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeRequestSmsCode(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().request_sms_code(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeVerifySecondFactor(Long, Long, ByteArray, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls`, `request_json`, and `code_utf8` must be null or valid JNI references on `env` for the
///   duration of this call; null arrays fail closed.
/// - `code_utf8` is copied into a bounded `Zeroizing` Rust buffer and scrubbed on drop; the caller
///   remains responsible for best-effort wiping of the JVM `ByteArray` after return.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeVerifySecondFactor(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
    code_utf8: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            let code = match read_bounded_secret_array(env, code_utf8, MAX_VERIFICATION_CODE_BYTES)
            {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().verify_second_factor(owner, op, &req, &code)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeRefreshSession(Long, Long): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` must be null or a valid JNI class reference on `env`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeRefreshSession(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            BridgeRegistry::global().refresh_session(owner, op)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeLogout(Long, Long): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` must be null or a valid JNI class reference on `env`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeLogout(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            BridgeRegistry::global().logout(owner, op)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeCheckPrimaryZone(Long, Long): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` must be null or a valid JNI class reference on `env`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeCheckPrimaryZone(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            BridgeRegistry::global().check_primary_zone(owner, op)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeFetchLibraryPage(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeFetchLibraryPage(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().fetch_library_page(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeFetchChanges(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeFetchChanges(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().fetch_changes(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeRefreshAssetUrls(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeRefreshAssetUrls(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().refresh_asset_urls(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeFetchRecentlyDeletedPage(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeFetchRecentlyDeletedPage(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().fetch_recently_deleted_page(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeFetchRecentlyDeletedIds(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeFetchRecentlyDeletedIds(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().fetch_recently_deleted_ids(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeFetchAlbums(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeFetchAlbums(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().fetch_albums(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeFetchAlbumAssets(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeFetchAlbumAssets(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().fetch_album_assets(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeFetchSmartAlbumPage(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeFetchSmartAlbumPage(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().fetch_smart_album_page(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeFetchCounts(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeFetchCounts(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().fetch_counts(owner, op, &req)
        })
    }
}

/// JNI entry point for `JniNativeTransport.nativeDownloadMedia(Long, Long, ByteArray): ByteArray`.
///
/// # Safety
/// - `env` must be a valid `JNIEnv` pointer for the currently attached JVM thread with no
///   unhandled pending Java exception on entry.
/// - `_cls` and `request_json` must be null or valid JNI references on `env` for the duration of
///   this call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeDownloadMedia(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let (Ok(owner), Ok(op)) = (parse_positive_u64(owner_id), parse_positive_u64(op_id))
            else {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            };
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(err) => return encode_error_envelope(err),
            };
            BridgeRegistry::global().download_media(owner, op, &req)
        })
    }
}

/// Strict bounded scoped operation. No secret bytes or URLs accepted.
/// # Safety
/// JNI arguments must be valid references on the current attached thread.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeScopedRead(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(e) => return encode_error_envelope(e),
            };
            if owner_id <= 0 || op_id <= 0 {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            }
            BridgeRegistry::global().scoped_read(owner_id as u64, op_id as u64, &req)
        })
    }
}
/// Strict bounded scoped operation. No secret bytes or URLs accepted.
/// # Safety
/// JNI arguments must be valid references on the current attached thread.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeBeginFixture(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(e) => return encode_error_envelope(e),
            };
            if owner_id <= 0 || op_id <= 0 {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            }
            BridgeRegistry::global().begin_fixture(owner_id as u64, op_id as u64, &req)
        })
    }
}
/// Strict bounded scoped operation. No secret bytes or URLs accepted.
/// # Safety
/// JNI arguments must be valid references on the current attached thread.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_app_acloudroid_suite_jnibridge_JniNativeTransport_nativeVerifyFixture(
    env: *mut JniEnv,
    _cls: JClass,
    owner_id: JLong,
    op_id: JLong,
    request_json: JByteArray,
) -> JByteArray {
    unsafe {
        jni_boundary(env, || {
            let req = match read_bounded_byte_array(env, request_json, MAX_DTO_JSON_BYTES) {
                Ok(b) => b,
                Err(e) => return encode_error_envelope(e),
            };
            if owner_id <= 0 || op_id <= 0 {
                return encode_error_envelope(BridgeErrorDto::simple(
                    BridgeErrorCode::InvalidHandle,
                ));
            }
            BridgeRegistry::global().verify_fixture(owner_id as u64, op_id as u64, &req)
        })
    }
}
