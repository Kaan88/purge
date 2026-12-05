//! Handle-relative access to the Assistant's per-user settings files.

use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{self, null_mut};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileDispositionInfo, FileIdInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_DOS,
};

const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const OPEN: u32 = 1;
const CREATE: u32 = 2;
const OPEN_OR_CREATE: u32 = 3;
const CASE_INSENSITIVE: u32 = 0x40;
const DONT_REPARSE: u32 = 0x1000;
const SYNCHRONOUS: u32 = 0x20;
const NON_DIRECTORY: u32 = 0x40;
const RENAME_INFORMATION: i32 = 10;

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: HANDLE,
    name: *const UNICODE_STRING,
    flags: u32,
    security: *const core::ffi::c_void,
    quality: *const core::ffi::c_void,
}

#[repr(C)]
#[derive(Default)]
struct IoStatus {
    status_or_pointer: usize,
    information: usize,
}

#[repr(C)]
struct Rename {
    replace: u32,
    root: HANDLE,
    name_bytes: u32,
    name: [u16; 48],
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtCreateFile(
        file: *mut HANDLE,
        access: u32,
        attrs: *const ObjectAttributes,
        status: *mut IoStatus,
        size: *const i64,
        file_attrs: u32,
        share: u32,
        disposition: u32,
        options: u32,
        ea: *const core::ffi::c_void,
        ea_size: u32,
    ) -> i32;
    fn NtSetInformationFile(
        file: HANDLE,
        status: *mut IoStatus,
        info: *const core::ffi::c_void,
        len: u32,
        class: i32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

fn result(status: i32) -> io::Result<()> {
    if status < 0 {
        // SAFETY: this maps a scalar NT status to its Win32 error code.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    Ok(())
}

pub(super) struct Directory(File);

impl Directory {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(SHARE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        if !file.metadata()?.is_dir() {
            return Err(io::Error::other(
                "Assistant settings root is not a directory",
            ));
        }
        Ok(Self(file))
    }

    pub(super) fn binding(&self) -> io::Result<String> {
        let handle = self.0.as_raw_handle();
        let mut id = FILE_ID_INFO::default();
        // SAFETY: the handle is live and the output buffer is writable and correctly sized.
        if unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                ptr::from_mut(&mut id).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut path = vec![0u16; 512];
        loop {
            // SAFETY: the handle and writable UTF-16 buffer are live for the call.
            let len = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    path.as_mut_ptr(),
                    path.len() as u32,
                    VOLUME_NAME_DOS,
                )
            } as usize;
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            if len < path.len() {
                path.truncate(len);
                break;
            }
            path.resize(len + 1, 0);
        }
        // File identity resolves case-sensitive names and replacements. Include the resolved
        // location to invalidate a profile when its directory is moved on the same volume.
        Ok(binding_for(
            id.VolumeSerialNumber,
            id.FileId.Identifier,
            path,
        ))
    }

    pub(super) fn lock_file(&self, name: &str) -> io::Result<File> {
        self.file(
            name,
            GENERIC_READ | GENERIC_WRITE,
            OPEN_OR_CREATE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )
    }

    pub(super) fn read(&self, name: &str) -> io::Result<File> {
        self.file(name, GENERIC_READ, OPEN, SHARE)
    }

    pub(super) fn create(&self, name: &str) -> io::Result<File> {
        self.file(name, GENERIC_WRITE | DELETE, CREATE, SHARE)
    }

    fn file(&self, name: &str, access: u32, disposition: u32, share: u32) -> io::Result<File> {
        debug_assert!(!name.contains(['\\', '/', ':', '\0']));
        let mut wide: Vec<u16> = name.encode_utf16().collect();
        let len = (wide.len() * 2) as u16;
        let name = UNICODE_STRING {
            Length: len,
            MaximumLength: len,
            Buffer: wide.as_mut_ptr(),
        };
        let attrs = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as u32,
            root: self.0.as_raw_handle(),
            name: &name,
            flags: CASE_INSENSITIVE | DONT_REPARSE,
            security: ptr::null(),
            quality: ptr::null(),
        };
        let mut file = null_mut();
        // SAFETY: the directory handle, name and attributes remain live. Both outputs are writable.
        result(unsafe {
            NtCreateFile(
                &mut file,
                access | SYNCHRONIZE,
                &attrs,
                &mut IoStatus::default(),
                ptr::null(),
                FILE_ATTRIBUTE_NORMAL,
                share,
                disposition,
                SYNCHRONOUS | NON_DIRECTORY,
                ptr::null(),
                0,
            )
        })?;
        // SAFETY: on success the returned handle belongs to this caller.
        Ok(unsafe { File::from_raw_handle(file) })
    }

    pub(super) fn replace(&self, file: &File, name: &str) -> io::Result<()> {
        let mut rename = Rename {
            replace: 1,
            root: self.0.as_raw_handle(),
            name_bytes: 0,
            name: [0; 48],
        };
        for (index, unit) in name.encode_utf16().enumerate() {
            rename.name[index] = unit;
            rename.name_bytes += 2;
        }
        // SAFETY: both handles are live. The buffer contains a FILE_RENAME_INFORMATION with
        // the exact inline name length, and the status block is writable.
        result(unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut IoStatus::default(),
                ptr::from_ref(&rename).cast(),
                (offset_of!(Rename, name) as u32) + rename.name_bytes,
                RENAME_INFORMATION,
            )
        })
    }

    pub(super) fn remove(&self, name: &str) -> io::Result<()> {
        match self.file(name, DELETE, OPEN, SHARE) {
            Ok(file) => delete(&file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn binding_for(volume: u64, id: [u8; 16], path: impl IntoIterator<Item = u16>) -> String {
    let mut hash = Sha256::new();
    hash.update(volume.to_le_bytes());
    hash.update(id);
    for unit in path {
        hash.update(unit.to_le_bytes());
    }
    format!("dir-{:x}", hash.finalize())
}

pub(super) fn delete(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle and disposition buffer are live and correctly sized.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            ptr::from_ref(&info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_directory_ids_and_case_distinct_paths_never_share_a_binding() {
        let upper = r"\\?\C:\Profiles\Purge";
        let lower = r"\\?\C:\Profiles\purge";
        assert_eq!(upper.to_lowercase(), lower.to_lowercase());
        let first = binding_for(1, [1; 16], upper.encode_utf16());
        assert_ne!(first, binding_for(1, [2; 16], lower.encode_utf16()));
        assert_ne!(first, binding_for(1, [2; 16], upper.encode_utf16()));
        assert_ne!(first, binding_for(2, [1; 16], upper.encode_utf16()));
    }
}
