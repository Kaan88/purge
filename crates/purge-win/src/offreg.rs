//! Read-only walk of an offline registry hive file through `offreg.dll`.
//!
//! BASELINE_LOCAL_DESIGN.md §3.2 (source S2, the default user hive `C:\Users\Default\NTUSER.DAT`).
//! [`OfflineHive::open`] opens the file itself with `GENERIC_READ` and `FILE_SHARE_READ` and hands that
//! handle to `OROpenHiveByHandle`, so the hive is parsed by `offreg.dll` in the calling process and is
//! never mounted into the live registry. [`OfflineHive::walk`] then yields every key path and every
//! value name and type, depth-first, within [`HiveLimits`] (depth 64, 2,000,000 keys by default).
//!
//! Read-only by construction:
//! - `offreg.dll` is loaded once from `System32` by its full path (`LoadLibraryExW` with
//!   `LOAD_LIBRARY_SEARCH_SYSTEM32` for its own dependencies), never from the search path.
//! - Only the reading exports are bound: open hive by handle, close hive, open key, close key, enumerate
//!   keys, enumerate values. No call that saves, flushes, creates, deletes, renames, merges or sets is
//!   bound, and no registry call that mounts a hive file (key load, app-key load) is used;
//!   `cargo xtask check-deps` forbids all of those names in purge-win.
//! - The file handle has no write access, so nothing `offreg.dll` does can change the file.
//! - Value data is never read (`OREnumValue` gets a null data buffer): names and types only.
//!
//! **Transaction logs are not replayed.** `NTUSER.DAT.LOG1`/`LOG2` beside the hive are ignored, so the
//! walk sees the primary file as last flushed. For the default profile's hive, which changes only with
//! servicing, that is the state every new profile is copied from.
//!
//! Errors are Win32 codes as `offreg.dll` returns them; a file that is not a hive fails in
//! [`OfflineHive::open`] (typically `ERROR_BADDB` or `ERROR_REGISTRY_CORRUPT`).
//!
//! # Another user's hive (M4-PROFILES)
//!
//! [`OfflineHive::open_profile_hive`] opens the `NTUSER.DAT` of a profile whose user is not logged on,
//! for the protection of that user's installs and the report-only rows of F5 (docs/M4_PLAN.md
//! package 14). It is the read-only open of [`OfflineHive::open`] on **one** handle that is checked
//! before `offreg.dll` sees it: the file itself is not a reparse point (`FILE_FLAG_OPEN_REPARSE_POINT`,
//! so a link is opened as the link and refused), not a directory, has exactly one name (no hard link
//! elsewhere), its final path is the path asked for (no junction or link on the way, no other volume),
//! and its owner is one of the SIDs the caller allows (the profile's own, SYSTEM, Administrators). The
//! file is never copied, never mounted into the live registry, and no privilege is enabled: a hive the
//! caller cannot read fails with its access error. [`OfflineHive::read_key`] reads one key: its subkeys
//! with their last-write times and its values **with** their data, within [`ReadCaps`].
#![cfg(feature = "read")]

use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    OPEN_EXISTING, READ_CONTROL,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::core::{PCSTR, PCWSTR, PWSTR};

use crate::os::{Win32Error, from_wide, wide};

/// Default depth cap: keys this many components below the root are yielded but not descended into.
pub const MAX_DEPTH: u32 = 64;
/// Default key cap: the walk stops after yielding this many keys (the root included).
pub const MAX_KEYS: u64 = 2_000_000;

/// Caps of one [`OfflineHive::walk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HiveLimits {
    /// Deepest key yielded, in path components below the root (the root is depth 0). Subkeys of a key at
    /// this depth are counted in [`WalkSummary::depth_capped`] and not visited.
    pub max_depth: u32,
    /// Most keys yielded; reaching it ends the walk with [`WalkSummary::key_cap_hit`].
    pub max_keys: u64,
}

impl Default for HiveLimits {
    fn default() -> Self {
        HiveLimits {
            max_depth: MAX_DEPTH,
            max_keys: MAX_KEYS,
        }
    }
}

/// One item of a walk. Paths are relative to the hive root, `\`-separated, without a leading `\`, with
/// names as stored in the hive (case kept); the root key itself is the empty path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HiveItem<'a> {
    /// A key, yielded before its values and subkeys.
    Key {
        /// Its path.
        path: &'a str,
    },
    /// A value of the key yielded last (the default value has the empty name).
    Value {
        /// Path of the key that holds it.
        key: &'a str,
        /// The value name.
        name: &'a str,
        /// Its `REG_*` type.
        kind: u32,
    },
}

/// What one walk saw. A walk with `depth_capped == 0` and `!key_cap_hit` is complete.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalkSummary {
    /// Keys yielded, the root included.
    pub keys: u64,
    /// Values yielded.
    pub values: u64,
    /// Subkeys not visited because their parent was at [`HiveLimits::max_depth`].
    pub depth_capped: u64,
    /// The walk stopped at [`HiveLimits::max_keys`].
    pub key_cap_hit: bool,
}

impl WalkSummary {
    /// No cap was reached: every key and value of the hive was yielded.
    pub fn is_complete(&self) -> bool {
        self.depth_capped == 0 && !self.key_cap_hit
    }
}

/// Why an offline hive could not be opened or walked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OffregError {
    /// `offreg.dll` or one of its reading exports is missing.
    #[error("offreg.dll unavailable: {0}")]
    Unavailable(Win32Error),
    /// The file could not be opened for reading, or `offreg.dll` refused it as a hive.
    #[error("cannot open hive file: {0}")]
    Open(Win32Error),
    /// A key inside the hive could not be opened or enumerated; the walk stopped there.
    #[error("cannot read hive key `{path}`: {error}")]
    Read {
        /// Path of the key, relative to the hive root.
        path: String,
        /// The code `offreg.dll` returned.
        error: Win32Error,
    },
    /// [`OfflineHive::open_profile_hive`] refused the file before `offreg.dll` was given it.
    #[error("hive file refused: {0}")]
    Refused(HiveRefusal),
}

/// Why [`OfflineHive::open_profile_hive`] would not open a file as a profile's hive.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HiveRefusal {
    /// The file is a reparse point (a symbolic link, a mount point, a cloud placeholder...).
    #[error("it is a reparse point")]
    ReparsePoint,
    /// The path names a directory.
    #[error("it is a directory")]
    Directory,
    /// The file has more than one name, so it is not only this profile's.
    #[error("it has {0} hard links")]
    HardLinked(u32),
    /// The file's final path is not the path asked for: a junction or link on the way, or another
    /// volume.
    #[error("it resolves to `{0}`")]
    Elsewhere(String),
    /// The owner is not one of the allowed SIDs (`None`: the descriptor names no owner).
    #[error("its owner is {0:?}")]
    Owner(Option<String>),
}

/// One value of a key read by [`OfflineHive::read_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineValue {
    /// The value name (the default value has the empty name).
    pub name: String,
    /// Its `REG_*` type.
    pub kind: u32,
    /// The data length in bytes, as the hive stores it.
    pub len: u32,
    /// The data; `None` when it is longer than [`ReadCaps::max_data`].
    pub data: Option<Vec<u8>>,
}

/// One key read by [`OfflineHive::read_key`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OfflineKey {
    /// The direct subkeys in stored order, each with its last-write time (FILETIME ticks).
    pub subkeys: Vec<(String, u64)>,
    /// Every subkey was listed (false: [`ReadCaps::max_children`] cut the listing).
    pub subkeys_complete: bool,
    /// The values in stored order.
    pub values: Vec<OfflineValue>,
    /// Every value was listed (false: [`ReadCaps::max_children`] cut the listing).
    pub values_complete: bool,
}

/// Caps of one [`OfflineHive::read_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadCaps {
    /// Most subkeys and most values listed.
    pub max_children: usize,
    /// Longest value data read, in bytes; longer data is left out ([`OfflineValue::data`] `None`).
    pub max_data: usize,
    /// Most value data read for the whole key, in bytes; a value that no longer fits is left out
    /// ([`OfflineValue::data`] `None`).
    pub max_total: usize,
}

impl Default for ReadCaps {
    fn default() -> Self {
        ReadCaps {
            max_children: 5_000,
            max_data: 64 * 1024,
            max_total: usize::MAX,
        }
    }
}

/// `ERROR_FILE_NOT_FOUND`: `OROpenKey` of a key that does not exist.
const ERROR_FILE_NOT_FOUND: u32 = 2;

/// `ORHKEY`.
type OrHkey = *mut c_void;

type OpenHiveByHandle = unsafe extern "system" fn(HANDLE, *mut OrHkey) -> u32;
type CloseHandleFn = unsafe extern "system" fn(OrHkey) -> u32;
type OpenKey = unsafe extern "system" fn(OrHkey, PCWSTR, *mut OrHkey) -> u32;
type EnumKey =
    unsafe extern "system" fn(OrHkey, u32, PWSTR, *mut u32, PWSTR, *mut u32, *mut c_void) -> u32;
type EnumValue =
    unsafe extern "system" fn(OrHkey, u32, PWSTR, *mut u32, *mut u32, *mut u8, *mut u32) -> u32;

/// The reading exports of `offreg.dll`, the only ones bound.
struct Api {
    open_hive_by_handle: OpenHiveByHandle,
    close_hive: CloseHandleFn,
    open_key: OpenKey,
    close_key: CloseHandleFn,
    enum_key: EnumKey,
    enum_value: EnumValue,
}

/// `LOAD_LIBRARY_SEARCH_SYSTEM32`.
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
/// `ERROR_MORE_DATA`.
const ERROR_MORE_DATA: u32 = 234;
/// `ERROR_NO_MORE_ITEMS`.
const ERROR_NO_MORE_ITEMS: u32 = 259;

// The `Win32_System_LibraryLoader` feature of windows-sys is not enabled for this crate; these two
// kernel32 functions are declared here instead (as in `sr`).
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: PCWSTR, file: HANDLE, flags: u32) -> HMODULE;
    fn GetProcAddress(module: HMODULE, name: PCSTR)
    -> Option<unsafe extern "system" fn() -> isize>;
}

/// The bound exports, loaded once and kept for the life of the process.
fn api() -> Result<&'static Api, OffregError> {
    static API: OnceLock<Result<Api, Win32Error>> = OnceLock::new();
    API.get_or_init(load_api)
        .as_ref()
        .map_err(|&e| OffregError::Unavailable(e))
}

/// `<GetSystemDirectoryW>\offreg.dll` loaded by full path, then the six reading exports.
fn load_api() -> Result<Api, Win32Error> {
    let mut dir = [0u16; 260];
    // SAFETY: the buffer is writable for its stated length.
    let n = unsafe { GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32) } as usize;
    if n == 0 || n >= dir.len() {
        return Err(Win32Error::last());
    }
    let path = wide(format!(r"{}\offreg.dll", from_wide(&dir[..n])));
    // SAFETY: NUL-terminated absolute path; dependencies are searched in System32 only.
    let module =
        unsafe { LoadLibraryExW(path.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(Win32Error::last());
    }
    let proc = |name: &std::ffi::CStr| -> Result<usize, Win32Error> {
        // SAFETY: `module` is a loaded module that is never freed; NUL-terminated ANSI export name.
        match unsafe { GetProcAddress(module, name.as_ptr().cast()) } {
            Some(f) => Ok(f as usize),
            None => Err(Win32Error::last()),
        }
    };
    let open_hive_by_handle = proc(c"OROpenHiveByHandle")?;
    let close_hive = proc(c"ORCloseHive")?;
    let open_key = proc(c"OROpenKey")?;
    let close_key = proc(c"ORCloseKey")?;
    let enum_key = proc(c"OREnumKey")?;
    let enum_value = proc(c"OREnumValue")?;
    // SAFETY: each address is the export of that name in a module that stays loaded, and each type is
    // the documented signature in offreg.h (all `DWORD` results, `ORHKEY` handles).
    unsafe {
        Ok(Api {
            open_hive_by_handle: std::mem::transmute::<usize, OpenHiveByHandle>(
                open_hive_by_handle,
            ),
            close_hive: std::mem::transmute::<usize, CloseHandleFn>(close_hive),
            open_key: std::mem::transmute::<usize, OpenKey>(open_key),
            close_key: std::mem::transmute::<usize, CloseHandleFn>(close_key),
            enum_key: std::mem::transmute::<usize, EnumKey>(enum_key),
            enum_value: std::mem::transmute::<usize, EnumValue>(enum_value),
        })
    }
}

/// An open subkey; closed on drop.
struct SubKey {
    api: &'static Api,
    key: OrHkey,
}

impl Drop for SubKey {
    fn drop(&mut self) {
        // SAFETY: `key` was returned by `OROpenKey` and is closed once.
        unsafe { (self.api.close_key)(self.key) };
    }
}

/// An offline hive file opened read-only. Closing (drop) releases the hive, then the file handle.
pub struct OfflineHive {
    api: &'static Api,
    hive: OrHkey,
    /// The hive file; null once closed ([`OfflineHive::open_profile_hive`] closes it right after the
    /// parse, so the file is not held while the hive is read).
    file: HANDLE,
}

// SAFETY: the handles are owned exclusively; `walk` borrows `&self` and offreg handles carry no thread
// affinity. Not `Sync`: concurrent walks of one hive are not promised by offreg.
unsafe impl Send for OfflineHive {}

impl std::fmt::Debug for OfflineHive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineHive").finish_non_exhaustive()
    }
}

impl Drop for OfflineHive {
    fn drop(&mut self) {
        // SAFETY: `hive` came from `OROpenHiveByHandle` and `file` from `CreateFileW`; each is closed
        // once, the hive before the file it reads.
        unsafe {
            (self.api.close_hive)(self.hive);
            if !self.file.is_null() {
                CloseHandle(self.file);
            }
        }
    }
}

impl OfflineHive {
    /// Opens the hive file at `path` with `GENERIC_READ` and `FILE_SHARE_READ` and parses it with
    /// `offreg.dll`. Fails with [`OffregError::Open`] for a missing file, a file another process holds
    /// open for writing (a mounted hive), or a file that is not a hive. Needs no elevation for a file the
    /// caller can read.
    pub fn open(path: &Path) -> Result<OfflineHive, OffregError> {
        let api = api()?;
        let name = wide(path.as_os_str());
        // SAFETY: NUL-terminated path; no security attributes or template.
        let file = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if file == INVALID_HANDLE_VALUE {
            return Err(OffregError::Open(Win32Error::last()));
        }
        let mut hive: OrHkey = ptr::null_mut();
        // SAFETY: `file` is an open handle with read access; `hive` receives the root handle.
        let rc = unsafe { (api.open_hive_by_handle)(file, &mut hive) };
        if rc != 0 {
            // SAFETY: `file` came from `CreateFileW` and is closed once.
            unsafe { CloseHandle(file) };
            return Err(OffregError::Open(Win32Error(rc)));
        }
        Ok(OfflineHive { api, hive, file })
    }

    /// Opens the hive file of a profile whose user is not logged on (module documentation, "Another
    /// user's hive"). One handle (`GENERIC_READ | READ_CONTROL`, `FILE_SHARE_READ`,
    /// `FILE_FLAG_OPEN_REPARSE_POINT`) is opened and checked, and only then handed to
    /// `OROpenHiveByHandle`: not a reparse point, not a directory, one link, its final path equal to
    /// `path` (compared without regard to case), and an owner in `owners` (SID strings, compared
    /// without regard to case). A refusal is [`OffregError::Refused`]; a file that cannot be opened
    /// (missing, a loaded hive the system holds, no access) is [`OffregError::Open`]. No privilege is
    /// enabled for the open.
    pub fn open_profile_hive(path: &Path, owners: &[&str]) -> Result<OfflineHive, OffregError> {
        use std::os::windows::io::{FromRawHandle, IntoRawHandle, OwnedHandle};

        let api = api()?;
        let name = wide(path.as_os_str());
        // SAFETY: NUL-terminated path; no security attributes or template. The final component is
        // opened itself, never through a reparse point.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | READ_CONTROL,
                FILE_SHARE_READ,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(OffregError::Open(Win32Error::last()));
        }
        // SAFETY: `raw` is a freshly opened handle owned by nobody else; the `FileHandle` closes it
        // on every early return.
        let handle = crate::fs::FileHandle(unsafe { OwnedHandle::from_raw_handle(raw) });
        check_profile_hive(&handle, path, owners)?;
        let file = handle.0.into_raw_handle();
        let mut hive: OrHkey = ptr::null_mut();
        // SAFETY: `file` is an open handle with read access; `hive` receives the root handle.
        let rc = unsafe { (api.open_hive_by_handle)(file, &mut hive) };
        if rc != 0 {
            // SAFETY: `file` came from `CreateFileW` and is closed once.
            unsafe { CloseHandle(file) };
            return Err(OffregError::Open(Win32Error(rc)));
        }
        // M4-PROFILES (Fable review F3): offreg has parsed the file into memory, so the handle is
        // closed at once. Holding it (share-read) while the hive is read would keep a user who logs on
        // meanwhile from having the hive loaded.
        // SAFETY: `file` came from `CreateFileW` and is closed once; the hive no longer uses it.
        unsafe { CloseHandle(file) };
        Ok(OfflineHive {
            api,
            hive,
            file: ptr::null_mut(),
        })
    }

    /// Reads the key at `path` (relative to the hive root, `\`-separated; empty for the root): its
    /// subkeys with their last-write times and its values with their data, within `caps`. Opens the
    /// key one segment at a time from the root. `Ok(None)` when the key does not exist.
    pub fn read_key(&self, path: &str, caps: ReadCaps) -> Result<Option<OfflineKey>, OffregError> {
        let mut opened: Vec<SubKey> = Vec::new();
        let mut so_far = String::new();
        for segment in path.split('\\').filter(|s| !s.is_empty()) {
            if !so_far.is_empty() {
                so_far.push('\\');
            }
            so_far.push_str(segment);
            let parent = opened.last().map_or(self.hive, |k| k.key);
            let wname = wide(segment);
            let mut sub: OrHkey = ptr::null_mut();
            // SAFETY: `parent` is an open handle of this hive; NUL-terminated name of one subkey.
            let rc = unsafe { (self.api.open_key)(parent, wname.as_ptr(), &mut sub) };
            match rc {
                0 => opened.push(SubKey {
                    api: self.api,
                    key: sub,
                }),
                ERROR_FILE_NOT_FOUND => return Ok(None),
                code => return Err(read_error(&so_far, Win32Error(code))),
            }
        }
        let key = opened.last().map_or(self.hive, |k| k.key);
        let mut out = OfflineKey {
            subkeys_complete: true,
            values_complete: true,
            ..OfflineKey::default()
        };
        let mut names = Names::default();
        let mut index = 0;
        while let Some(child) = names
            .key_with_time(self.api, key, index)
            .map_err(|e| read_error(path, e))?
        {
            if out.subkeys.len() >= caps.max_children {
                out.subkeys_complete = false;
                break;
            }
            out.subkeys.push(child);
            index += 1;
        }
        let mut index = 0;
        let mut total_left = caps.max_total;
        while let Some((name, kind)) = names
            .value(self.api, key, index)
            .map_err(|e| read_error(path, e))?
        {
            if out.values.len() >= caps.max_children {
                out.values_complete = false;
                break;
            }
            let (data, len) = value_data(self.api, key, index, caps.max_data.min(total_left))
                .map_err(|e| read_error(path, e))?;
            if let Some(bytes) = &data {
                total_left = total_left.saturating_sub(bytes.len());
            }
            out.values.push(OfflineValue {
                name,
                kind,
                len,
                data,
            });
            index += 1;
        }
        Ok(Some(out))
    }

    /// Walks the hive depth-first (pre-order): each key is passed to `visit` as [`HiveItem::Key`], then
    /// its values as [`HiveItem::Value`] in stored order, then its subkeys in stored order. The root is
    /// the first key, with the empty path. Stops at the caps in `limits` and says so in the summary; any
    /// offreg error ends the walk with [`OffregError::Read`].
    pub fn walk(
        &self,
        limits: HiveLimits,
        mut visit: impl FnMut(HiveItem<'_>),
    ) -> Result<WalkSummary, OffregError> {
        let mut summary = WalkSummary::default();
        let mut path = String::new();
        let mut names = Names::default();
        // Each frame: the open subkey (none for the root), the length of `path` before its name was
        // appended, and the index of the next subkey to enumerate.
        let mut stack: Vec<(Option<SubKey>, usize, u32)> = Vec::new();

        self.enter(self.hive, &path, &mut names, &mut summary, &mut visit)?;
        if summary.keys >= limits.max_keys {
            summary.key_cap_hit = true;
            return Ok(summary);
        }
        stack.push((None, 0, 0));

        while let Some(frame) = stack.last_mut() {
            let key = frame.0.as_ref().map_or(self.hive, |k| k.key);
            let index = frame.2;
            let Some(child) = names
                .key(self.api, key, index)
                .map_err(|error| read_error(&path, error))?
            else {
                let (_, parent_len, _) = stack.pop().expect("non-empty stack");
                path.truncate(parent_len);
                continue;
            };
            frame.2 += 1;
            let depth = stack.len() as u32; // depth of `child`
            if depth > limits.max_depth {
                summary.depth_capped += 1;
                continue;
            }
            let parent_len = path.len();
            if !path.is_empty() {
                path.push('\\');
            }
            path.push_str(&child);
            let wname = wide(&child);
            let mut sub: OrHkey = ptr::null_mut();
            // SAFETY: `key` is an open handle of this hive; NUL-terminated name of one of its subkeys.
            let rc = unsafe { (self.api.open_key)(key, wname.as_ptr(), &mut sub) };
            if rc != 0 {
                return Err(read_error(&path, Win32Error(rc)));
            }
            let sub = SubKey {
                api: self.api,
                key: sub,
            };
            self.enter(sub.key, &path, &mut names, &mut summary, &mut visit)?;
            if summary.keys >= limits.max_keys {
                summary.key_cap_hit = true;
                return Ok(summary);
            }
            stack.push((Some(sub), parent_len, 0));
        }
        Ok(summary)
    }

    /// Yields the key at `path` and its values.
    fn enter(
        &self,
        key: OrHkey,
        path: &str,
        names: &mut Names,
        summary: &mut WalkSummary,
        visit: &mut impl FnMut(HiveItem<'_>),
    ) -> Result<(), OffregError> {
        visit(HiveItem::Key { path });
        summary.keys += 1;
        let mut index = 0;
        while let Some((name, kind)) = names
            .value(self.api, key, index)
            .map_err(|error| read_error(path, error))?
        {
            visit(HiveItem::Value {
                key: path,
                name: &name,
                kind,
            });
            summary.values += 1;
            index += 1;
        }
        Ok(())
    }
}

fn read_error(path: &str, error: Win32Error) -> OffregError {
    OffregError::Read {
        path: path.to_owned(),
        error,
    }
}

/// The checks of [`OfflineHive::open_profile_hive`] on its one handle.
fn check_profile_hive(
    handle: &crate::fs::FileHandle,
    path: &Path,
    owners: &[&str],
) -> Result<(), OffregError> {
    let refused = |r: HiveRefusal| Err(OffregError::Refused(r));
    let meta = handle.metadata().map_err(OffregError::Open)?;
    if meta.is_reparse_point() || handle.reparse_tag().map_err(OffregError::Open)? != 0 {
        return refused(HiveRefusal::ReparsePoint);
    }
    if meta.is_dir {
        return refused(HiveRefusal::Directory);
    }
    if meta.n_links != 1 {
        return refused(HiveRefusal::HardLinked(meta.n_links));
    }
    let final_path = handle.final_path().map_err(OffregError::Open)?;
    let shown = final_path.strip_prefix(r"\\?\").unwrap_or(&final_path);
    let asked = path.to_string_lossy();
    let asked = asked.strip_prefix(r"\\?\").unwrap_or(&asked);
    if shown.to_lowercase() != asked.trim_end_matches('\\').to_lowercase() {
        return refused(HiveRefusal::Elsewhere(shown.to_owned()));
    }
    let owner = crate::secure::handle_security(handle)
        .map_err(OffregError::Open)?
        .owner;
    let allowed = owner
        .as_deref()
        .is_some_and(|o| owners.iter().any(|a| a.eq_ignore_ascii_case(o)));
    if !allowed {
        return refused(HiveRefusal::Owner(owner));
    }
    Ok(())
}

/// The data of value `index` of `key` and its length in bytes; the data is `None` when it is longer
/// than `max_data`. `OREnumValue` answers `ERROR_MORE_DATA` with the size it needs, so the buffer
/// grows to that size once (twice if the value grew in between) and never past `max_data`.
fn value_data(
    api: &Api,
    key: OrHkey,
    index: u32,
    max_data: usize,
) -> Result<(Option<Vec<u8>>, u32), Win32Error> {
    // Value names are at most 16,383 characters.
    let mut name = vec![0u16; 16_384];
    let mut data = vec![0u8; max_data.clamp(1, 4096)];
    for _ in 0..4 {
        let mut name_len = name.len() as u32;
        let mut kind = 0u32;
        let mut data_len = data.len() as u32;
        // SAFETY: `key` is an open handle; the name buffer holds `name_len` characters and the data
        // buffer `data_len` bytes.
        let rc = unsafe {
            (api.enum_value)(
                key,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                &mut kind,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        match rc {
            0 if data_len as usize <= max_data => {
                data.truncate(data_len as usize);
                return Ok((Some(data), data_len));
            }
            0 => return Ok((None, data_len)),
            ERROR_MORE_DATA if data_len as usize > max_data => return Ok((None, data_len)),
            ERROR_MORE_DATA if data_len as usize > data.len() => {
                data.resize(data_len as usize, 0);
            }
            code => return Err(Win32Error(code)),
        }
    }
    Err(Win32Error(ERROR_MORE_DATA))
}

/// Reused name buffers for `OREnumKey` / `OREnumValue` (key names are at most 255 characters, value
/// names at most 16,383; both grow on `ERROR_MORE_DATA`).
struct Names {
    key: Vec<u16>,
    value: Vec<u16>,
}

impl Default for Names {
    fn default() -> Self {
        Names {
            key: vec![0; 256],
            value: vec![0; 16_384],
        }
    }
}

impl Names {
    /// Name of subkey `index` of `key`, `None` past the last.
    fn key(&mut self, api: &Api, key: OrHkey, index: u32) -> Result<Option<String>, Win32Error> {
        loop {
            let mut len = self.key.len() as u32;
            // SAFETY: `key` is an open handle; the buffer holds `len` characters; class and time are
            // optional and passed as null.
            let rc = unsafe {
                (api.enum_key)(
                    key,
                    index,
                    self.key.as_mut_ptr(),
                    &mut len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            match rc {
                0 => return Ok(Some(String::from_utf16_lossy(&self.key[..len as usize]))),
                ERROR_NO_MORE_ITEMS => return Ok(None),
                ERROR_MORE_DATA if self.key.len() < 1 << 16 => {
                    let n = self.key.len() * 2;
                    self.key.resize(n, 0);
                }
                code => return Err(Win32Error(code)),
            }
        }
    }

    /// Name and last-write time (FILETIME ticks) of subkey `index` of `key`, `None` past the last.
    fn key_with_time(
        &mut self,
        api: &Api,
        key: OrHkey,
        index: u32,
    ) -> Result<Option<(String, u64)>, Win32Error> {
        loop {
            let mut len = self.key.len() as u32;
            let mut ft = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            // SAFETY: `key` is an open handle; the buffer holds `len` characters; the class is not
            // asked for; `ft` receives the subkey's last-write time.
            let rc = unsafe {
                (api.enum_key)(
                    key,
                    index,
                    self.key.as_mut_ptr(),
                    &mut len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    (&mut ft as *mut FILETIME).cast(),
                )
            };
            match rc {
                0 => {
                    let name = String::from_utf16_lossy(&self.key[..len as usize]);
                    let time = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
                    return Ok(Some((name, time)));
                }
                ERROR_NO_MORE_ITEMS => return Ok(None),
                ERROR_MORE_DATA if self.key.len() < 1 << 16 => {
                    let n = self.key.len() * 2;
                    self.key.resize(n, 0);
                }
                code => return Err(Win32Error(code)),
            }
        }
    }

    /// Name and type of value `index` of `key`, `None` past the last. The data is never read.
    fn value(
        &mut self,
        api: &Api,
        key: OrHkey,
        index: u32,
    ) -> Result<Option<(String, u32)>, Win32Error> {
        loop {
            let mut len = self.value.len() as u32;
            let mut kind = 0u32;
            // SAFETY: `key` is an open handle; the buffer holds `len` characters; a null data buffer
            // and size ask for no data.
            let rc = unsafe {
                (api.enum_value)(
                    key,
                    index,
                    self.value.as_mut_ptr(),
                    &mut len,
                    &mut kind,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            match rc {
                0 => {
                    let name = String::from_utf16_lossy(&self.value[..len as usize]);
                    return Ok(Some((name, kind)));
                }
                ERROR_NO_MORE_ITEMS => return Ok(None),
                ERROR_MORE_DATA if self.value.len() < 1 << 17 => {
                    let n = self.value.len() * 2;
                    self.value.resize(n, 0);
                }
                code => return Err(Win32Error(code)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// `%SystemDrive%\Users\Default\NTUSER.DAT`.
    fn default_hive() -> PathBuf {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        PathBuf::from(format!(r"{drive}\Users\Default\NTUSER.DAT"))
    }

    fn temp_file(tag: &str, bytes: &[u8]) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "purge-offreg-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&p, bytes).expect("write temp file");
        p
    }

    /// The default user hive opens (no elevation needed) and yields the `Run` key or its parent; the
    /// file is byte-for-byte unchanged afterwards.
    #[test]
    fn default_user_hive_walk() {
        let path = default_hive();
        let before = std::fs::read(&path).expect("read default hive");
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();

        let hive = OfflineHive::open(&path).expect("open default hive");
        let mut keys = Vec::new();
        let mut values = 0u64;
        let mut first = None;
        let summary = hive
            .walk(HiveLimits::default(), |item| match item {
                HiveItem::Key { path } => {
                    first.get_or_insert_with(|| path.to_owned());
                    keys.push(path.to_ascii_lowercase());
                }
                HiveItem::Value { key, .. } => {
                    assert!(keys.last().is_some_and(|k| *k == key.to_ascii_lowercase()));
                    values += 1;
                }
            })
            .expect("walk default hive");
        drop(hive);

        assert_eq!(first.as_deref(), Some(""));
        assert!(summary.is_complete(), "{summary:?}");
        assert_eq!(summary.keys, keys.len() as u64);
        assert_eq!(summary.values, values);
        assert!(
            keys.iter()
                .any(|k| k == r"software\microsoft\windows\currentversion\run"
                    || k == r"software\microsoft\windows\currentversion"),
            "{} keys",
            keys.len()
        );
        eprintln!(
            "default hive: {} keys, {} values, {} bytes",
            summary.keys,
            summary.values,
            before.len()
        );

        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
    }

    /// Both caps stop the walk and are reported.
    #[test]
    fn caps() {
        let hive = OfflineHive::open(&default_hive()).expect("open default hive");
        let mut deepest = 0;
        let s = hive
            .walk(
                HiveLimits {
                    max_depth: 1,
                    max_keys: MAX_KEYS,
                },
                |item| {
                    if let HiveItem::Key { path } = item {
                        let depth = if path.is_empty() {
                            0
                        } else {
                            path.matches('\\').count() + 1
                        };
                        deepest = deepest.max(depth);
                    }
                },
            )
            .unwrap();
        assert_eq!(deepest, 1);
        assert!(
            s.depth_capped > 0 && !s.key_cap_hit && !s.is_complete(),
            "{s:?}"
        );

        let mut n = 0;
        let s = hive
            .walk(
                HiveLimits {
                    max_depth: MAX_DEPTH,
                    max_keys: 5,
                },
                |item| n += matches!(item, HiveItem::Key { .. }) as u64,
            )
            .unwrap();
        assert_eq!((n, s.keys, s.key_cap_hit), (5, 5, true));
    }

    #[test]
    fn missing_file_is_an_error() {
        let p = std::env::temp_dir().join("purge-offreg-does-not-exist.dat");
        match OfflineHive::open(&p) {
            Err(OffregError::Open(e)) => assert!(e.is_not_found(), "{e}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn non_hive_file_is_an_error() {
        for (tag, bytes) in [
            ("text", b"not a registry hive\r\n".repeat(400)),
            ("empty", Vec::new()),
            ("zeros", vec![0u8; 8192]),
        ] {
            let p = temp_file(tag, &bytes);
            let r = OfflineHive::open(&p);
            std::fs::remove_file(&p).ok();
            assert!(matches!(r, Err(OffregError::Open(_))), "{tag}: {r:?}");
        }
    }

    /// A fresh directory in the temp directory for one test.
    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "purge-offreg-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    /// A copy of the default user hive as `<dir>\NTUSER.DAT`, and the owner the copy got.
    fn hive_copy(dir: &Path) -> (PathBuf, String) {
        let path = dir.join("NTUSER.DAT");
        std::fs::copy(default_hive(), &path).expect("copy the default hive");
        let handle = crate::secure::open_for_security(&path).expect("open the copy");
        let owner = crate::secure::handle_security(&handle)
            .expect("read its owner")
            .owner
            .expect("an owner");
        (path, owner)
    }

    /// M4-PROFILES: a copy owned as allowed opens and reads; the same file with an owner that is not
    /// allowed, through a junction, through a second hard link, or as a symbolic link is refused before
    /// offreg sees it; a directory is refused.
    #[test]
    fn a_profile_hive_opens_only_when_its_checks_pass() {
        let dir = temp_dir("profile");
        let (path, owner) = hive_copy(&dir);

        let hive = OfflineHive::open_profile_hive(&path, &["S-1-5-18", &owner]).expect("opens");
        // F3: the file is not held while the hive is read: a writer (a logon loading the hive) can
        // open it now, and the hive still reads.
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("the hive file is not held open");
        drop(writer);
        let key = hive
            .read_key(
                r"Software\Microsoft\Windows\CurrentVersion",
                ReadCaps::default(),
            )
            .expect("reads")
            .expect("the key exists");
        assert!(key.subkeys_complete && key.values_complete);
        assert!(!key.subkeys.is_empty());
        assert!(key.subkeys.iter().all(|(_, time)| *time > 0));
        assert_eq!(
            hive.read_key(r"Software\No Such Vendor\Product", ReadCaps::default()),
            Ok(None)
        );
        let root = hive
            .read_key("", ReadCaps::default())
            .unwrap()
            .expect("root");
        assert!(
            root.subkeys
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("Software"))
        );
        drop(hive);

        // The owner is not one of the allowed SIDs.
        match OfflineHive::open_profile_hive(&path, &["S-1-5-18"]) {
            Err(OffregError::Refused(HiveRefusal::Owner(Some(o)))) => {
                assert!(o.eq_ignore_ascii_case(&owner))
            }
            other => panic!("{other:?}"),
        }

        // Through a directory junction: the final path is elsewhere.
        let junction = dir.join("via");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&dir)
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{made:?}");
        match OfflineHive::open_profile_hive(&junction.join("NTUSER.DAT"), &[&owner]) {
            Err(OffregError::Refused(HiveRefusal::Elsewhere(_))) => {}
            other => panic!("{other:?}"),
        }

        // A second name for the file.
        let second = dir.join("second.dat");
        std::fs::hard_link(&path, &second).expect("hard link");
        match OfflineHive::open_profile_hive(&path, &[&owner]) {
            Err(OffregError::Refused(HiveRefusal::HardLinked(2))) => {}
            other => panic!("{other:?}"),
        }
        std::fs::remove_file(&second).unwrap();

        // A symbolic link to the hive, when this account may create one.
        let link = dir.join("link.dat");
        if std::os::windows::fs::symlink_file(&path, &link).is_ok() {
            match OfflineHive::open_profile_hive(&link, &[&owner]) {
                Err(OffregError::Refused(HiveRefusal::ReparsePoint)) => {}
                other => panic!("{other:?}"),
            }
            std::fs::remove_file(&link).unwrap();
        }

        // A directory.
        assert!(matches!(
            OfflineHive::open_profile_hive(&dir, &[&owner]),
            Err(OffregError::Open(_)) | Err(OffregError::Refused(HiveRefusal::Directory))
        ));

        std::fs::remove_dir(&junction).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Value data is read within the cap; longer data is left out with its length.
    #[test]
    fn read_key_caps() {
        let dir = temp_dir("caps");
        let (path, owner) = hive_copy(&dir);
        let hive = OfflineHive::open_profile_hive(&path, &[&owner]).expect("opens");
        let full = hive
            .read_key("", ReadCaps::default())
            .unwrap()
            .expect("root");
        let cut = hive
            .read_key(
                "",
                ReadCaps {
                    max_children: 1,
                    max_data: 0,
                    max_total: 0,
                },
            )
            .unwrap()
            .expect("root");
        assert_eq!(cut.subkeys.len(), 1.min(full.subkeys.len()));
        assert_eq!(cut.subkeys_complete, full.subkeys.len() <= 1);
        // Somewhere below Software a value with data: read whole by default, left out at cap 0.
        let env = hive
            .read_key("Environment", ReadCaps::default())
            .unwrap()
            .or_else(|| {
                hive.read_key(r"Control Panel\Desktop", ReadCaps::default())
                    .unwrap()
            })
            .expect("a key with values");
        let with_data = env.values.iter().find(|v| v.len > 0).expect("a value");
        assert_eq!(
            with_data.data.as_ref().map(Vec::len),
            Some(with_data.len as usize)
        );
        let path = if hive
            .read_key("Environment", ReadCaps::default())
            .unwrap()
            .is_some()
        {
            "Environment"
        } else {
            r"Control Panel\Desktop"
        };
        let none = hive
            .read_key(
                path,
                ReadCaps {
                    max_children: 5_000,
                    max_data: 0,
                    max_total: usize::MAX,
                },
            )
            .unwrap()
            .unwrap();
        let cut_value = none
            .values
            .iter()
            .find(|v| v.name == with_data.name)
            .unwrap();
        assert_eq!(
            (cut_value.data.as_ref(), cut_value.len),
            (None, with_data.len)
        );
        drop(hive);
        std::fs::remove_dir_all(&dir).ok();
    }
}
