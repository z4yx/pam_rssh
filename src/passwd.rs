//! Thread-safe wrappers around the passwd database.
//!
//! The `pwd` crate uses `getpwnam()`/`getpwuid()`, which return a pointer to a
//! shared static buffer and are not safe to call concurrently. pam_rssh may
//! run in a multithreaded PAM application, and its tests run in parallel, so
//! use the reentrant libc variants instead.

use std::ffi::{CStr, CString};
use std::io;
use std::ptr;

use pwd::Passwd;

const INITIAL_BUFFER_LEN: usize = 1024;
const MAX_BUFFER_LEN: usize = 64 * 1024;

fn c_string(ptr: *mut libc::c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // The buffer returned by getpwnam_r/getpwuid_r is only valid until the
    // next call with the same buffer, so copy it before leaving the lookup.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

fn optional_string(ptr: *mut libc::c_char) -> Option<String> {
    if ptr.is_null() {
        None
    } else {
        Some(c_string(ptr))
    }
}

fn convert(pwd: &libc::passwd) -> io::Result<Passwd> {
    let name = c_string(pwd.pw_name);
    if name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "passwd entry has no user name",
        ));
    }
    Ok(Passwd {
        name,
        passwd: optional_string(pwd.pw_passwd),
        uid: pwd.pw_uid,
        gid: pwd.pw_gid,
        gecos: optional_string(pwd.pw_gecos),
        dir: c_string(pwd.pw_dir),
        shell: c_string(pwd.pw_shell),
    })
}

fn lookup<F>(mut query: F) -> io::Result<Option<Passwd>>
where
    F: FnMut(
        *mut libc::passwd,
        *mut libc::c_char,
        libc::size_t,
        *mut *mut libc::passwd,
    ) -> libc::c_int,
{
    let mut buffer_len = INITIAL_BUFFER_LEN;
    loop {
        // SAFETY: zeroed libc::passwd is a valid C struct, and the query
        // fills it and `result` before returning.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = ptr::null_mut();
        let mut buffer = vec![0 as libc::c_char; buffer_len];
        let ret = query(&mut pwd, buffer.as_mut_ptr(), buffer.len(), &mut result);
        if ret == libc::ERANGE {
            if buffer_len >= MAX_BUFFER_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "passwd entry is too large",
                ));
            }
            buffer_len *= 2;
            continue;
        }
        if ret != 0 {
            return Err(io::Error::from_raw_os_error(ret));
        }
        if result.is_null() {
            return Ok(None);
        }
        return convert(&pwd).map(Some);
    }
}

/// Looks up a user by name using the reentrant libc API.
pub fn from_name(name: &str) -> io::Result<Option<Passwd>> {
    let cname = CString::new(name).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "user name contains a NUL byte")
    })?;
    lookup(|pwd, buf, len, result| unsafe {
        libc::getpwnam_r(cname.as_ptr(), pwd, buf, len, result)
    })
}

/// Looks up a user by uid using the reentrant libc API.
pub fn from_uid(uid: u32) -> io::Result<Option<Passwd>> {
    lookup(|pwd, buf, len, result| unsafe {
        libc::getpwuid_r(uid as libc::uid_t, pwd, buf, len, result)
    })
}

/// Looks up the user running the current process.
pub fn current_user() -> Option<Passwd> {
    let uid = unsafe { libc::getuid() };
    from_uid(uid).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_up_current_user() {
        let uid = unsafe { libc::getuid() };
        let by_uid = from_uid(uid).unwrap().expect("current uid");
        assert_eq!(by_uid.uid, uid);

        let by_name = from_name(&by_uid.name).unwrap().expect("current user");
        assert_eq!(by_name.uid, uid);
        assert_eq!(by_name.name, by_uid.name);
    }

    #[test]
    fn unknown_user_returns_none() {
        assert!(from_name("pam-rssh-no-such-user").unwrap().is_none());
    }
}
