//! Integer-only static JNI, deliberately without credentials, pointers to data, or strings.
use std::ffi::c_void;

#[unsafe(no_mangle)]
pub extern "system" fn Java_app_acloudroid_suite_reminders_ReminderNative_read(
    _env: *mut c_void,
    _object: *mut c_void,
    row: i32,
    field: i32,
) -> i64 {
    if (row, field) == (-1, 0) {
        return icloud_reminders::SAMPLE.len() as i64;
    }
    usize::try_from(row)
        .ok()
        .and_then(|index| icloud_reminders::value(index, field))
        .unwrap_or(i64::MIN)
}
