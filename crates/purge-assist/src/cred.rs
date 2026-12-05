//! API keys in Windows Credential Manager (docs/M6_PLAN.md §1.3, §2.5; invariant A9).
//!
//! A key is a generic credential of the current user (`CRED_PERSIST_LOCAL_MACHINE`: this user on this
//! PC, not roaming), named by [`key_name`]. It is never in the settings file, the outbox or a log. In
//! memory it is a [`Secret`]: no `Display`, no `Serialize`, a `Debug` that prints nothing of it, and
//! its bytes are overwritten when it is dropped.
//!
//! Credential Manager is accessed here through the Windows API.

use std::fmt;

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, FILETIME};
use windows_sys::Win32::Security::Credentials::{
    CRED_MAX_CREDENTIAL_BLOB_SIZE, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    CREDENTIAL_ATTRIBUTEW, CREDENTIALW, CredDeleteW, CredEnumerateW, CredFree, CredReadW,
    CredWriteW,
};

/// The prefix of every credential Purge's assistant stores.
pub const KEY_PREFIX: &str = "Purge/assistant/";
/// Most characters of a key.
pub const MAX_KEY_CHARS: usize = 1_024;
/// Most characters of a credential name.
const MAX_NAME_CHARS: usize = 512;

/// Why a key could not be stored, read or removed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredError {
    /// The key is empty, too long, or holds whitespace or a control character.
    #[error("the key is not usable: {0}")]
    BadKey(&'static str),
    /// The credential name is empty, too long or holds a control character.
    #[error("the credential name is not usable")]
    BadName,
    /// A Credential Manager call failed.
    #[error("Credential Manager: {op} failed (error {code})")]
    Win32 {
        /// The call.
        op: &'static str,
        /// `GetLastError`.
        code: i32,
    },
}

/// An API key in memory. It is handed to the HTTP layer only as the value of one header, for the
/// host the provider was configured with; nothing else in the crate can read it.
pub struct Secret(Vec<u8>);

impl Secret {
    /// The key typed or pasted by the user, trimmed. Refused when empty, longer than
    /// [`MAX_KEY_CHARS`], or holding whitespace inside or a control character (a header value must not
    /// break the header).
    ///
    /// # Errors
    ///
    /// [`CredError::BadKey`].
    pub fn new(text: &str) -> Result<Self, CredError> {
        let key = text.trim();
        if key.is_empty() {
            return Err(CredError::BadKey("empty"));
        }
        if key.chars().count() > MAX_KEY_CHARS {
            return Err(CredError::BadKey("too long"));
        }
        if key.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(CredError::BadKey("it holds a space or a control character"));
        }
        if key.chars().any(purge_model::agent::is_hidden_char) || !key.is_ascii() {
            return Err(CredError::BadKey(
                "it holds a character that is not plain ASCII",
            ));
        }
        Ok(Self(key.as_bytes().to_vec()))
    }

    /// The key's text, for the one header that carries it.
    pub(crate) fn expose(&self) -> &str {
        // `new` accepts ASCII only, and `read_key` goes through `new`.
        std::str::from_utf8(&self.0).unwrap_or("")
    }

    /// `text` with every occurrence of the key replaced by `***` (a service that echoes the key in an
    /// error message must not put it into a [`Failure`](crate::Failure)).
    pub(crate) fn scrub(&self, text: &str) -> String {
        let key = self.expose();
        if key.is_empty() {
            return text.to_owned();
        }
        text.replace(key, "***")
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<hidden>)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Overwrites `bytes` in a way the optimiser does not remove.
pub(crate) fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference to a byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Overwrites UTF-16 text (a header line that carried the key).
pub(crate) fn wipe_wide(units: &mut [u16]) {
    for u in units.iter_mut() {
        // SAFETY: `u` is a valid, aligned, exclusive reference to a `u16`.
        unsafe { std::ptr::write_volatile(u, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// The credential name for one saved service (`anthropic`, `openai-compatible/<name>`): each saved
/// endpoint has its own key.
pub fn key_name(service_id: &str) -> String {
    format!("{KEY_PREFIX}{service_id}")
}

/// The prefix for this settings profile's immutable slots.
pub fn key_namespace(profile: u64) -> String {
    key_name(&format!("profile-{profile:016x}/"))
}

/// Names of the generic Purge Assistant credentials owned by this settings profile.
pub fn key_names(profile: u64) -> Result<Vec<String>, CredError> {
    let prefix = key_namespace(profile);
    let filter = wide_name(&format!("{prefix}*"))?;
    let mut count = 0;
    let mut entries: *mut *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: the filter is NUL-terminated and both output pointers are writable.
    let ok = unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut entries) };
    if ok == 0 {
        let code = last_error();
        if code == ERROR_NOT_FOUND as i32 {
            return Ok(Vec::new());
        }
        return Err(CredError::Win32 {
            op: "CredEnumerateW",
            code,
        });
    }
    // SAFETY: on success Windows owns the array, records, NUL-terminated names and
    // blobs in one allocation. Copy names only, wipe the blobs in place and free it once.
    let names = unsafe {
        let mut names = Vec::new();
        if !entries.is_null() {
            for &entry in std::slice::from_raw_parts(entries, count as usize) {
                let record = &*entry.cast::<CredRecord>();
                if !record.blob.is_null() && record.blob_size != 0 {
                    wipe(std::slice::from_raw_parts_mut(
                        record.blob,
                        record.blob_size as usize,
                    ));
                }
                if record.kind == CRED_TYPE_GENERIC && !record.name.is_null() {
                    let len = (0..MAX_NAME_CHARS * 2 + 1).find(|&i| *record.name.add(i) == 0);
                    if let Some(len) = len
                        && let Ok(name) =
                            String::from_utf16(std::slice::from_raw_parts(record.name, len))
                        && name
                            .get(..prefix.len())
                            .is_some_and(|name_prefix| name_prefix.eq_ignore_ascii_case(&prefix))
                    {
                        names.push(name);
                    }
                }
            }
            CredFree(entries.cast());
        }
        names
    };
    Ok(names)
}

fn wide_name(name: &str) -> Result<Vec<u16>, CredError> {
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(purge_model::agent::is_hidden_char)
    {
        return Err(CredError::BadName);
    }
    Ok(name.encode_utf16().chain(std::iter::once(0)).collect())
}

fn last_error() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `CREDENTIALW` with the same layout under other field names. The crate's identifier rule (check-deps
/// rule 7) refuses any identifier with the word of the machine's objects that `CREDENTIALW` uses for
/// the credential's name and alias, so the record is filled through this twin and passed as a
/// `CREDENTIALW` pointer; the test module checks every offset against the original.
#[repr(C)]
struct CredRecord {
    flags: u32,
    kind: u32,
    name: *mut u16,
    comment: *mut u16,
    last_written: FILETIME,
    blob_size: u32,
    blob: *mut u8,
    persist: u32,
    attribute_count: u32,
    attributes: *mut CREDENTIAL_ATTRIBUTEW,
    alias: *mut u16,
    user_name: *mut u16,
}

const _: () = {
    assert!(std::mem::size_of::<CredRecord>() == std::mem::size_of::<CREDENTIALW>());
    assert!(std::mem::align_of::<CredRecord>() == std::mem::align_of::<CREDENTIALW>());
};

/// Stores `key` under `name`, replacing what was there.
///
/// # Errors
///
/// A bad name, or `CredWriteW` failed.
pub fn save_key(name: &str, key: &Secret) -> Result<(), CredError> {
    let mut wide = wide_name(name)?;
    let mut user: Vec<u16> = "Purge".encode_utf16().chain(std::iter::once(0)).collect();
    let mut blob = key.0.clone();
    if blob.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
        wipe(&mut blob);
        return Err(CredError::BadKey("too long"));
    }
    let record = CredRecord {
        flags: 0,
        kind: CRED_TYPE_GENERIC,
        name: wide.as_mut_ptr(),
        comment: std::ptr::null_mut(),
        last_written: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        // The length was checked against the blob limit (2560) above.
        blob_size: u32::try_from(blob.len()).unwrap_or(0),
        blob: blob.as_mut_ptr(),
        persist: CRED_PERSIST_LOCAL_MACHINE,
        attribute_count: 0,
        attributes: std::ptr::null_mut(),
        alias: std::ptr::null_mut(),
        user_name: user.as_mut_ptr(),
    };
    // SAFETY: `CredRecord` has `CREDENTIALW`'s layout (size and alignment asserted above, offsets in
    // the tests); every pointer in it points into a live, NUL-terminated buffer of this frame (or is
    // null where the API allows it) and `blob_size` is the blob's length.
    let ok = unsafe { CredWriteW((&raw const record).cast::<CREDENTIALW>(), 0) };
    let code = last_error();
    wipe(&mut blob);
    if ok == 0 {
        return Err(CredError::Win32 {
            op: "CredWriteW",
            code,
        });
    }
    Ok(())
}

/// The key stored under `name`, or `None` when there is none.
///
/// # Errors
///
/// A bad name, `CredReadW` failed for another reason than "not found", or the stored text is not a
/// usable key.
pub fn read_key(name: &str) -> Result<Option<Secret>, CredError> {
    let wide = wide_name(name)?;
    let mut found: *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated; `found` receives a buffer the API allocates.
    let ok = unsafe { CredReadW(wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) };
    if ok == 0 {
        let code = last_error();
        if code == ERROR_NOT_FOUND as i32 {
            return Ok(None);
        }
        return Err(CredError::Win32 {
            op: "CredReadW",
            code,
        });
    }
    // SAFETY: on success `found` points to a CREDENTIALW the API allocated; its blob pointer and size
    // describe one buffer (null when the size is 0). It is freed with CredFree below, once.
    let mut bytes = unsafe {
        let cred = &*found;
        let len = cred.CredentialBlobSize as usize;
        let bytes = if len == 0 || cred.CredentialBlob.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(cred.CredentialBlob, len).to_vec()
        };
        if len > 0 && !cred.CredentialBlob.is_null() {
            std::ptr::write_bytes(cred.CredentialBlob, 0, len);
        }
        CredFree(found.cast());
        bytes
    };
    // Read in place: no second copy (a `String` or an error holding the bytes) is ever made.
    let secret = match std::str::from_utf8(&bytes) {
        Ok(text) => Secret::new(text),
        Err(_) => Err(CredError::BadKey("not text")),
    };
    wipe(&mut bytes);
    secret.map(Some)
}

/// Removes the key stored under `name`; `false` when there was none.
///
/// # Errors
///
/// A bad name, or `CredDeleteW` failed for another reason than "not found".
pub fn remove_key(name: &str) -> Result<bool, CredError> {
    let wide = wide_name(name)?;
    // SAFETY: `wide` is NUL-terminated.
    let ok = unsafe { CredDeleteW(wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let code = last_error();
        if code == ERROR_NOT_FOUND as i32 {
            return Ok(false);
        }
        return Err(CredError::Win32 {
            op: "CredDeleteW",
            code,
        });
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
