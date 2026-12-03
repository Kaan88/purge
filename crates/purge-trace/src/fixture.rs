//! Synthetic events built from the layouts (`layouts.rs`), for tests here and in the broker.
//! A payload is written field by field as the
//! layout says, so a test reads exactly what the decoder expects, and a test that breaks a payload
//! knows where each field is.

use purge_model::FileTime;

use crate::layouts::{self, KERNEL_FILE, KERNEL_PROCESS, KERNEL_REGISTRY, Layout, Ty};
use crate::raw::RawEvent;

/// The mandatory label of a high-integrity process, `S-1-16-12288`, as a binary SID.
pub const HIGH_LABEL: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x30, 0, 0];

/// A field's value.
#[derive(Debug, Clone, Copy)]
pub enum V<'a> {
    /// A number (written at the field's width; a pointer at the event's pointer size).
    N(u64),
    /// A string (UTF-16LE or bytes, with a NUL after it).
    S(&'a str),
    /// Raw bytes in place of the field (a SID, or a broken field).
    B(&'a [u8]),
}

/// The payload of `layout` with pointers of `pointer_size` bytes: each field from `values` by name,
/// the rest zero, empty or [`HIGH_LABEL`].
#[must_use]
pub fn payload(layout: &Layout, pointer_size: u8, values: &[(&str, V<'_>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in layout.fields {
        let value = values
            .iter()
            .find(|(n, _)| *n == field.name)
            .map(|(_, v)| *v);
        match (field.ty, value) {
            (_, Some(V::B(bytes))) => out.extend_from_slice(bytes),
            (Ty::U32, v) => out.extend_from_slice(&(num(v) as u32).to_le_bytes()),
            (Ty::U64 | Ty::FileTime, v) => out.extend_from_slice(&num(v).to_le_bytes()),
            (Ty::Pointer, v) if pointer_size == 4 => {
                out.extend_from_slice(&(num(v) as u32).to_le_bytes());
            }
            (Ty::Pointer, v) => out.extend_from_slice(&num(v).to_le_bytes()),
            (Ty::Sid, _) => out.extend_from_slice(HIGH_LABEL),
            (Ty::Utf16, v) => {
                for unit in text(v).encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                out.extend_from_slice(&[0, 0]);
            }
            (Ty::Ansi, v) => {
                out.extend_from_slice(text(v).as_bytes());
                out.push(0);
            }
        }
    }
    out
}

fn num(v: Option<V<'_>>) -> u64 {
    match v {
        Some(V::N(n)) => n,
        _ => 0,
    }
}

fn text(v: Option<V<'_>>) -> &str {
    match v {
        Some(V::S(s)) => s,
        _ => "",
    }
}

/// Plausible values for every field a layout's event needs to mean something.
#[must_use]
pub fn sample_values(layout: &Layout) -> Vec<(&'static str, V<'static>)> {
    let mut v = vec![
        ("ProcessID", V::N(100)),
        ("CreateTime", V::N(1)),
        ("ParentProcessID", V::N(4)),
        (
            "ImageName",
            V::S(r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"),
        ),
        ("FileKey", V::N(0xffff_a000_0000_1000)),
        ("InfoClass", V::N(13)),
        ("FilePath", V::S(r"\Device\HarddiskVolume3\Temp\a.txt")),
        ("FileName", V::S(r"\Device\HarddiskVolume3\Temp\b.txt")),
        ("KeyObject", V::N(0xffff_b000_0000_2000)),
        ("RelativeName", V::S(r"\REGISTRY\MACHINE\SOFTWARE\Sample")),
        ("KeyName", V::S(r"\REGISTRY\MACHINE\SOFTWARE\Sample")),
        ("ValueName", V::S("v")),
        ("Disposition", V::N(1)),
    ];
    v.retain(|(n, _)| layout.index(n).is_some());
    v
}

/// A raw event of `layout` logged by `pid`, with `payload`.
#[must_use]
pub fn raw<'a>(layout: &Layout, pid: u32, pointer_size: u8, payload: &'a [u8]) -> RawEvent<'a> {
    RawEvent {
        provider: layout.provider,
        id: layout.id,
        version: layout.version,
        opcode: 0,
        pid,
        tid: tid(pid),
        time: FileTime(0),
        pointer_size,
        payload,
    }
}

/// The thread every fixture event of `pid` is logged in (and issued by).
#[must_use]
pub fn tid(pid: u32) -> u32 {
    pid.wrapping_add(1)
}

/// An owned event, for building whole streams: [`Ev::raw`] borrows it as the reducer's input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ev {
    /// Provider, id and version.
    pub layout: &'static Layout,
    /// The logging process.
    pub pid: u32,
    /// The payload.
    pub payload: Vec<u8>,
}

impl Ev {
    /// The event as the reducer takes it (64-bit pointers).
    #[must_use]
    pub fn raw(&self) -> RawEvent<'_> {
        raw(self.layout, self.pid, 8, &self.payload)
    }
}

fn ev(provider: crate::raw::Guid, id: u16, version: u8, pid: u32, vals: &[(&str, V<'_>)]) -> Ev {
    let layout = layouts::layout(provider, id, version)
        .unwrap_or_else(|| panic!("no layout {provider} {id} v{version}"));
    Ev {
        layout,
        pid,
        payload: payload(layout, 8, vals),
    }
}

/// `ProcessStart` v4, logged by `by` (usually the parent).
#[must_use]
pub fn start(by: u32, pid: u32, time: u64, parent: u32, image: &str) -> Ev {
    ev(
        KERNEL_PROCESS,
        layouts::PROCESS_START,
        4,
        by,
        &[
            ("ProcessID", V::N(u64::from(pid))),
            ("CreateTime", V::N(time)),
            ("ParentProcessID", V::N(u64::from(parent))),
            ("ImageName", V::S(image)),
        ],
    )
}

/// `ProcessStop` v2.
#[must_use]
pub fn stop(pid: u32, time: u64) -> Ev {
    ev(
        KERNEL_PROCESS,
        layouts::PROCESS_STOP,
        2,
        pid,
        &[
            ("ProcessID", V::N(u64::from(pid))),
            ("CreateTime", V::N(time)),
            ("ImageName", V::S("x.exe")),
        ],
    )
}

/// `CreateNewFile` v1 (a directory when `dir`: `FILE_DIRECTORY_FILE`).
#[must_use]
pub fn new_file(pid: u32, path: &str, dir: bool) -> Ev {
    new_file_with_object(pid, path, dir, 0)
}

/// `CreateNewFile` with the file object used to identify the creation.
#[must_use]
pub fn new_file_with_object(pid: u32, path: &str, dir: bool, object: u64) -> Ev {
    ev(
        KERNEL_FILE,
        layouts::FILE_CREATE_NEW_FILE,
        1,
        pid,
        &[
            ("FileObject", V::N(object)),
            ("IssuingThreadId", V::N(u64::from(tid(pid)))),
            ("CreateOptions", V::N(if dir { 1 } else { 0x40 })),
            ("FileName", V::S(path)),
        ],
    )
}

/// `DeletePath` v1 for a `FileDispositionInformation` request as seen on 26100.1742.
#[must_use]
pub fn delete(pid: u32, key: u64, path: &str) -> Ev {
    disposition(pid, key, path, 13, 0)
}

/// `DeletePath` v1 of class `info_class` with the raw `ExtraInformation` field.
#[must_use]
pub fn disposition(pid: u32, key: u64, path: &str, info_class: u32, extra: u64) -> Ev {
    ev(
        KERNEL_FILE,
        layouts::FILE_DELETE_PATH,
        1,
        pid,
        &[
            ("FileKey", V::N(key)),
            ("ExtraInformation", V::N(extra)),
            ("IssuingThreadId", V::N(u64::from(tid(pid)))),
            ("InfoClass", V::N(u64::from(info_class))),
            ("FilePath", V::S(path)),
        ],
    )
}

/// `SetLinkPath` v1 for file `key` with the new link at `path`.
#[must_use]
pub fn link(pid: u32, key: u64, path: &str) -> Ev {
    ev(
        KERNEL_FILE,
        layouts::FILE_SET_LINK_PATH,
        1,
        pid,
        &[
            ("FileKey", V::N(key)),
            ("IssuingThreadId", V::N(u64::from(tid(pid)))),
            ("InfoClass", V::N(11)),
            ("FilePath", V::S(path)),
        ],
    )
}

/// `RenamePath` v1 for file `key` with destination `path`.
#[must_use]
pub fn rename(pid: u32, key: u64, path: &str) -> Ev {
    rename_with_object(pid, key, path, 0)
}

/// `RenamePath` with the file object used by the caller.
#[must_use]
pub fn rename_with_object(pid: u32, key: u64, path: &str, object: u64) -> Ev {
    ev(
        KERNEL_FILE,
        layouts::FILE_RENAME_PATH,
        1,
        pid,
        &[
            ("FileKey", V::N(key)),
            ("FileObject", V::N(object)),
            ("IssuingThreadId", V::N(u64::from(tid(pid)))),
            ("InfoClass", V::N(10)),
            ("FilePath", V::S(path)),
        ],
    )
}

/// `NameCreate` v0.
#[must_use]
pub fn name(pid: u32, key: u64, path: &str) -> Ev {
    ev(
        KERNEL_FILE,
        layouts::FILE_NAME_CREATE,
        0,
        pid,
        &[("FileKey", V::N(key)), ("FileName", V::S(path))],
    )
}

/// `NameDelete` v0.
#[must_use]
pub fn name_delete(pid: u32, key: u64, path: &str) -> Ev {
    let layout = &layouts::NAME_DELETE_V0;
    Ev {
        layout,
        pid,
        payload: payload(
            layout,
            8,
            &[("FileKey", V::N(key)), ("FileName", V::S(path))],
        ),
    }
}

/// `CreateKey` (or `OpenKey` when `!create`) v0 with a success status.
#[must_use]
pub fn key_open(
    pid: u32,
    create: bool,
    base: u64,
    object: u64,
    disposition: u32,
    base_name: &str,
    relative: &str,
) -> Ev {
    let id = if create {
        layouts::REG_CREATE_KEY
    } else {
        layouts::REG_OPEN_KEY
    };
    ev(
        KERNEL_REGISTRY,
        id,
        0,
        pid,
        &[
            ("BaseObject", V::N(base)),
            ("KeyObject", V::N(object)),
            ("Status", V::N(0)),
            ("Disposition", V::N(u64::from(disposition))),
            ("BaseName", V::S(base_name)),
            ("RelativeName", V::S(relative)),
        ],
    )
}

/// `DeleteKey` v0 with `status`, the name left empty as the kernel often does.
#[must_use]
pub fn key_delete(pid: u32, object: u64, status: u32) -> Ev {
    ev(
        KERNEL_REGISTRY,
        layouts::REG_DELETE_KEY,
        0,
        pid,
        &[
            ("KeyObject", V::N(object)),
            ("Status", V::N(u64::from(status))),
        ],
    )
}

/// `DeleteValueKey` v0 with `status`.
#[must_use]
pub fn value_delete(pid: u32, object: u64, value: &str, status: u32) -> Ev {
    ev(
        KERNEL_REGISTRY,
        layouts::REG_DELETE_VALUE_KEY,
        0,
        pid,
        &[
            ("KeyObject", V::N(object)),
            ("Status", V::N(u64::from(status))),
            ("ValueName", V::S(value)),
        ],
    )
}

/// `CloseKey` v0.
#[must_use]
pub fn key_close(pid: u32, object: u64) -> Ev {
    ev(
        KERNEL_REGISTRY,
        layouts::REG_CLOSE_KEY,
        0,
        pid,
        &[("KeyObject", V::N(object))],
    )
}
