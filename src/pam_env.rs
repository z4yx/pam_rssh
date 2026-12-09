//! Bindings for the PAM environment API (`pam_putenv` / `pam_getenv`).
//!
//! pam-bindings 0.2.x exposes `pam_get_item` / `pam_set_item` /
//! `pam_[gs]et_data` but not the environment functions, so declare the two we
//! need here. `PamHandle` is an opaque `#[repr(C)]` zero-sized type, so a
//! `&PamHandle` has the same ABI as the `pam_handle_t *` the C API expects.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};

use pam::constants::PamResultCode;
use pam::module::PamHandle;

const PAM_SUCCESS: c_int = 0;

extern "C" {
    fn pam_putenv(pamh: *const PamHandle, name_value: *const c_char) -> c_int;
    fn pam_getenv(pamh: *const PamHandle, name: *const c_char) -> *const c_char;
}

/// Sets `name=value` in the PAM environment attached to `pamh`.
///
/// The value is visible to the application through `pam_getenvlist(3)` and,
/// depending on the application, ends up in the environment of the session it
/// starts.
pub fn putenv(pamh: &PamHandle, name: &str, value: &str) -> Result<(), PamResultCode> {
    let name_value =
        CString::new(format!("{}={}", name, value)).map_err(|_| PamResultCode::PAM_BUF_ERR)?;
    if unsafe { pam_putenv(pamh, name_value.as_ptr()) } == PAM_SUCCESS {
        Ok(())
    } else {
        Err(PamResultCode::PAM_SYSTEM_ERR)
    }
}

/// Reads a variable back from the PAM environment of `pamh`.
///
/// Not used by the module itself; kept so that callers extending the module
/// (and tests) can inspect what was exported without duplicating the FFI.
#[allow(dead_code)]
pub fn getenv(pamh: &PamHandle, name: &str) -> Option<String> {
    let c_name = CString::new(name).ok()?;
    let ptr = unsafe { pam_getenv(pamh, c_name.as_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // The returned string is owned by the PAM handle; copy it out immediately.
    let value = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    Some(value)
}
