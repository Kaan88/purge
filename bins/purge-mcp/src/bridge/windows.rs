//! Minimal native calls for the pipe's peer and challenge. Keep purge-win out of purge-mcp.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::null_mut;

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(algorithm: RawHandle, buffer: *mut u8, size: u32, flags: u32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetNamedPipeServerProcessId(pipe: RawHandle, pid: *mut u32) -> i32;
    fn GetCurrentProcess() -> RawHandle;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> RawHandle;
    fn PeekNamedPipe(
        pipe: RawHandle,
        buffer: *mut c_void,
        size: u32,
        read: *mut u32,
        available: *mut u32,
        left: *mut u32,
    ) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: RawHandle, access: u32, token: *mut RawHandle) -> i32;
    fn GetTokenInformation(
        token: RawHandle,
        class: i32,
        buffer: *mut c_void,
        size: u32,
        returned: *mut u32,
    ) -> i32;
    fn EqualSid(left: *const c_void, right: *const c_void) -> i32;
}

pub(super) fn nonce() -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    const SYSTEM_RNG: u32 = 2;
    // SAFETY: the system RNG accepts a null algorithm handle and writes exactly 32 bytes.
    (unsafe { BCryptGenRandom(null_mut(), bytes.as_mut_ptr(), 32, SYSTEM_RNG) } == 0)
        .then_some(bytes)
}

pub(super) fn same_user(pipe: &File) -> Option<()> {
    const QUERY_LIMITED: u32 = 0x1000;
    let mut pid = 0;
    // SAFETY: pipe is open and pid is writable.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return None;
    }
    // SAFETY: no inherited handle or modifying access. Success returns an owned handle.
    let peer = unsafe { OpenProcess(QUERY_LIMITED, 0, pid) };
    if peer.is_null() {
        return None;
    }
    // SAFETY: the successful OpenProcess returned a handle to close.
    let peer = unsafe { OwnedHandle::from_raw_handle(peer) };
    // SAFETY: GetCurrentProcess returns a pseudo-handle that must not be closed.
    let ours = process_token(unsafe { GetCurrentProcess() })?;
    let theirs = process_token(peer.as_raw_handle())?;
    // TOKEN_USER starts with a SID pointer into its own aligned buffer.
    let mut a = [0_usize; 16];
    let mut b = [0_usize; 16];
    token_user(&ours, &mut a)?;
    token_user(&theirs, &mut b)?;
    // SAFETY: successful TokenUser queries filled both buffers with live SID pointers.
    (unsafe { EqualSid(a[0] as *const c_void, b[0] as *const c_void) } != 0).then_some(())
}

fn process_token(process: RawHandle) -> Option<OwnedHandle> {
    const TOKEN_QUERY: u32 = 8;
    let mut token = null_mut();
    // SAFETY: a live process handle and an output pointer for the token.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    // SAFETY: the successful query returned an owned handle.
    Some(unsafe { OwnedHandle::from_raw_handle(token) })
}

fn token_user(token: &OwnedHandle, buffer: &mut [usize; 16]) -> Option<()> {
    const TOKEN_USER: i32 = 1;
    let mut returned = 0;
    // SAFETY: buffer is aligned, lives with its embedded SID, and its full writable size is passed.
    (unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TOKEN_USER,
            buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(buffer) as u32,
            &mut returned,
        )
    } != 0)
        .then_some(())
}

pub(super) fn bytes_available(pipe: &File) -> io::Result<usize> {
    let mut available = 0;
    // SAFETY: no data is read, and the only output pointer is writable.
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(available as usize)
    }
}
