//! Handle-relative access to the Assistant's per-user settings files.

use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{self, null_mut};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_FILES, GENERIC_READ, GENERIC_WRITE, HANDLE, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_BOTH_DIR_INFO, FILE_ID_INFO, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileDispositionInfo, FileDispositionInfoEx, FileIdBothDirectoryInfo,
    FileIdBothDirectoryRestartInfo, FileIdInfo, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_DOS,
};

const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const OPEN: u32 = 1;
const CREATE: u32 = 2;
const OPEN_OR_CREATE: u32 = 3;
const CASE_INSENSITIVE: u32 = 0x40;
const DONT_REPARSE: u32 = 0x1000;
const SYNCHRONOUS: u32 = 0x20;
const NON_DIRECTORY: u32 = 0x40;
const DIRECTORY: u32 = 1;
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

#[derive(Debug)]
pub(super) struct Directory(File);

impl Directory {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY)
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

    pub(super) fn append(&self, name: &str) -> io::Result<File> {
        use std::io::{Seek, SeekFrom};
        let mut file = self.file(name, GENERIC_WRITE, OPEN_OR_CREATE, SHARE)?;
        file.seek(SeekFrom::End(0))?;
        Ok(file)
    }

    pub(super) fn bridge_lock(&self) -> io::Result<File> {
        self.file("bridge.lock", GENERIC_WRITE, OPEN_OR_CREATE, 0)
    }

    pub(super) fn create_private(&self, name: &str) -> io::Result<File> {
        purge_win::secure::with_private_file_security(|security| {
            self.open_relative(
                name,
                GENERIC_WRITE | DELETE,
                CREATE,
                0,
                NON_DIRECTORY,
                security,
            )
        })
    }

    pub(super) fn child(&self, create: bool) -> io::Result<Self> {
        let disposition = if create { OPEN_OR_CREATE } else { OPEN };
        self.open_relative(
            "assistant",
            FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
            disposition,
            SHARE,
            DIRECTORY,
            ptr::null(),
        )
        .map(Self)
    }

    fn file(&self, name: &str, access: u32, disposition: u32, share: u32) -> io::Result<File> {
        self.open_relative(name, access, disposition, share, NON_DIRECTORY, ptr::null())
    }

    fn open_relative(
        &self,
        name: &str,
        access: u32,
        disposition: u32,
        share: u32,
        kind: u32,
        security: *const core::ffi::c_void,
    ) -> io::Result<File> {
        if name.is_empty() || matches!(name, "." | "..") || name.contains(['\\', '/', ':', '\0']) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut wide: Vec<u16> = name.encode_utf16().collect();
        let len = u16::try_from(wide.len() * 2).map_err(|_| io::ErrorKind::InvalidInput)?;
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
            security,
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
                SYNCHRONOUS | kind,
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

    pub(super) fn settings_temps(&self) -> io::Result<Vec<String>> {
        let mut class = FileIdBothDirectoryRestartInfo;
        let mut names = Vec::new();
        let mut buffer = [0u64; 512];
        let bytes = size_of::<[u64; 512]>();
        let header = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        loop {
            // SAFETY: the directory and aligned writable buffer are live for the query.
            if unsafe {
                GetFileInformationByHandleEx(
                    self.0.as_raw_handle(),
                    class,
                    buffer.as_mut_ptr().cast(),
                    bytes as u32,
                )
            } == 0
            {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                    break;
                }
                return Err(error);
            }
            class = FileIdBothDirectoryInfo;
            let mut offset = 0;
            loop {
                if offset + size_of::<FILE_ID_BOTH_DIR_INFO>() > bytes {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                // SAFETY: the record fits in the initialized buffer, and the struct accepts all bit patterns.
                let entry = unsafe {
                    buffer
                        .as_ptr()
                        .cast::<u8>()
                        .add(offset)
                        .cast::<FILE_ID_BOTH_DIR_INFO>()
                        .read_unaligned()
                };
                let len = entry.FileNameLength as usize;
                if len % 2 != 0 || offset + header + len > bytes {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                // SAFETY: the name is UTF-16 data in the initialized buffer at an even offset.
                let name = unsafe {
                    std::slice::from_raw_parts(
                        buffer
                            .as_ptr()
                            .cast::<u8>()
                            .add(offset + header)
                            .cast::<u16>(),
                        len / 2,
                    )
                };
                if let Ok(name) = String::from_utf16(name)
                    && is_settings_temp(&name)
                {
                    names.push(name);
                }
                if entry.NextEntryOffset == 0 {
                    break;
                }
                offset += entry.NextEntryOffset as usize;
            }
        }
        Ok(names)
    }
}

fn is_settings_temp(name: &str) -> bool {
    name.strip_prefix("assistant-settings-")
        .and_then(|name| name.strip_suffix(".tmp"))
        .is_some_and(|nonce| {
            nonce.len() == 16
                && nonce
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

fn binding_for(volume: u64, id: [u8; 16], path: impl IntoIterator<Item = u16>) -> String {
    let mut hash = Sha256::new();
    hash.update(volume.to_le_bytes());
    hash.update(id);
    for unit in path {
        hash.update(unit.to_le_bytes());
    }
    format!(
        "dir-{}",
        purge_model::exec::op::Sha256Hex::from(<[u8; 32]>::from(hash.finalize()))
    )
}

pub(super) fn delete(file: &File) -> io::Result<()> {
    let posix = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: the handle and disposition buffer are live and correctly sized.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            ptr::from_ref(&posix).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } != 0
    {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(1 | 50 | 87)) {
        return Err(error);
    }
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

    /// The binding is stored: another spelling of the same hash would lose the saved settings.
    #[test]
    fn a_binding_is_spelled_as_it_always_was() {
        assert_eq!(
            binding_for(1, [1; 16], r"\\?\C:\Profiles\Purge".encode_utf16()),
            "dir-9576809bee50866991b636aee5a76b4c6729fbe851e85c4985949d3d4d91d1c2"
        );
    }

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
