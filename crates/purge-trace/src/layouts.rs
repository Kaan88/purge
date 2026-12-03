//! The hand-written event layouts (docs/M5_PLAN.md §2.2, §4 M5-PARSE): for each (provider, event id,
//! version) the reducer uses, its fields in payload order.
//!
//! # Where they come from
//!
//! Read on [`READ_ON`] from the provider metadata of that PC, unelevated and read-only:
//!
//! - `wevtutil gp <provider> /ge /gm /f:xml` for the GUIDs, event ids, versions, opcodes and keyword
//!   masks. On this build its XML lists events without their templates, so
//! - `(Get-WinEvent -ListProvider <provider>).Events | % { $_.Id, $_.Version, $_.Template }` for the
//!   field lists: the same metadata (`EvtOpenPublisherMetadata`), with each event's `<template>`.
//!
//! An event whose (provider, id, version) is not below is not decoded: the reducer counts it in
//! `unparsed` if it is one it uses (the version gate, as the Inno log reader has one). What the kernel
//! really sends is checked once, in the VM run (§3, last paragraph), with recordings (`record.rs`).
//!
//! # Events outside full decoding
//!
//! - Kernel-File `NameDelete` (11), v0: the same layout as `NameCreate`. The reducer normally
//!   reads only the key. It reads the name only when the event can clarify a member's rename.
//! - Kernel-Registry `SetValueKey` (5): the trace records no value writes (§6, deferred), and its
//!   payload carries the value's data (`CapturedData`, `PreviousData`). It is never decoded, so no
//!   value data is ever read (T2); the session may leave its keyword (`0x100`) out.
//!
//! The registry layout of `SetValueKey` v0, for the record: `KeyObject` Pointer, `Status` UInt32,
//! `Type` UInt32, `DataSize` UInt32, `KeyName` UnicodeString, `ValueName` UnicodeString,
//! `CapturedDataSize` UInt16, `CapturedData` Binary(`CapturedDataSize`), `PreviousDataType` UInt32,
//! `PreviousDataSize` UInt32, `PreviousDataCapturedSize` UInt16, `PreviousData`
//! Binary(`PreviousDataCapturedSize`).

use crate::raw::Guid;

/// The Windows build the layouts were read on, and how.
pub const READ_ON: &str = "Windows 11 Pro 10.0.26300.9974 (CurrentBuild 26300, UBR 9974), read \
                           2026-12-02 with wevtutil gp /ge /gm /f:xml and Get-WinEvent -ListProvider";

/// Microsoft-Windows-Kernel-Process.
pub const KERNEL_PROCESS: Guid = Guid::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
/// Microsoft-Windows-Kernel-File.
pub const KERNEL_FILE: Guid = Guid::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
/// Microsoft-Windows-Kernel-Registry.
pub const KERNEL_REGISTRY: Guid = Guid::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);

/// Kernel-Process keyword `WINEVENT_KEYWORD_PROCESS` (ProcessStart, ProcessStop).
pub const PROCESS_KEYWORDS: u64 = 0x10;
/// Kernel-File keywords: `FILENAME` 0x10, `DELETE_PATH` 0x400, `RENAME_SETLINK_PATH` 0x800,
/// `CREATE_NEW_FILE` 0x1000.
pub const FILE_KEYWORDS: u64 = 0x1C10;
/// Kernel-Registry keywords: `CloseKey` 0x1, `DeleteValueKey` 0x200, `CreateKey` 0x1000, `OpenKey`
/// 0x2000, `DeleteKey` 0x4000. The plan's `0x7301` also has `SetValueKey` 0x100, which the reducer
/// does not use (module docs).
pub const REGISTRY_KEYWORDS: u64 = 0x7201;

/// Kernel-Process `ProcessStart`.
pub const PROCESS_START: u16 = 1;
/// Kernel-Process `ProcessStop`.
pub const PROCESS_STOP: u16 = 2;
/// Kernel-File `NameCreate`.
pub const FILE_NAME_CREATE: u16 = 10;
/// Kernel-File `NameDelete`.
pub const FILE_NAME_DELETE: u16 = 11;
/// Kernel-File `DeletePath`.
pub const FILE_DELETE_PATH: u16 = 26;
/// Kernel-File `RenamePath`.
pub const FILE_RENAME_PATH: u16 = 27;
/// Kernel-File `SetLinkPath`.
pub const FILE_SET_LINK_PATH: u16 = 28;
/// Kernel-File `CreateNewFile`.
pub const FILE_CREATE_NEW_FILE: u16 = 30;
/// Kernel-Registry `CreateKey`.
pub const REG_CREATE_KEY: u16 = 1;
/// Kernel-Registry `OpenKey`.
pub const REG_OPEN_KEY: u16 = 2;
/// Kernel-Registry `DeleteKey`.
pub const REG_DELETE_KEY: u16 = 3;
/// Kernel-Registry `DeleteValueKey`.
pub const REG_DELETE_VALUE_KEY: u16 = 6;
/// Kernel-Registry `CloseKey`.
pub const REG_CLOSE_KEY: u16 = 13;

/// The type of a field, as its `inType` in the template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    /// `win:UInt32`, 4 bytes little-endian.
    U32,
    /// `win:UInt64`, 8 bytes.
    U64,
    /// `win:FILETIME`, 8 bytes.
    FileTime,
    /// `win:Pointer`: 4 or 8 bytes, by the event's pointer size.
    Pointer,
    /// `win:SID`: a binary SID, its length taken from its own sub-authority count.
    Sid,
    /// `win:UnicodeString`: UTF-16LE up to a NUL (the last field may end with the payload instead).
    Utf16,
    /// `win:AnsiString`: bytes up to a NUL (same rule).
    Ansi,
}

/// One field of a template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    /// The template's `name`.
    pub name: &'static str,
    /// Its `inType`.
    pub ty: Ty,
}

/// One (provider, id, version) and its fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// The provider.
    pub provider: Guid,
    /// The event id.
    pub id: u16,
    /// The version.
    pub version: u8,
    /// The task's name in the metadata (registry events have none; the keyword's name is used).
    pub name: &'static str,
    /// The fields, in payload order.
    pub fields: &'static [Field],
}

impl Layout {
    /// The position of the field `name`.
    #[must_use]
    pub fn index(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|f| f.name == name)
    }
}

const fn f(name: &'static str, ty: Ty) -> Field {
    Field { name, ty }
}

use Ty::{Ansi, FileTime as Ft, Pointer as Ptr, Sid, U32, U64, Utf16};

const START_V0: &[Field] = &[
    f("ProcessID", U32),
    f("CreateTime", Ft),
    f("ParentProcessID", U32),
    f("SessionID", U32),
    f("ImageName", Utf16),
];
const START_V1: &[Field] = &[
    f("ProcessID", U32),
    f("CreateTime", Ft),
    f("ParentProcessID", U32),
    f("SessionID", U32),
    f("Flags", U32),
    f("ImageName", Utf16),
];
const START_V2: &[Field] = &[
    f("ProcessID", U32),
    f("CreateTime", Ft),
    f("ParentProcessID", U32),
    f("SessionID", U32),
    f("Flags", U32),
    f("ImageName", Utf16),
    f("ImageChecksum", U32),
    f("TimeDateStamp", U32),
    f("PackageFullName", Utf16),
    f("PackageRelativeAppId", Utf16),
];
const START_V3: &[Field] = &[
    f("ProcessID", U32),
    f("ProcessSequenceNumber", U64),
    f("CreateTime", Ft),
    f("ParentProcessID", U32),
    f("ParentProcessSequenceNumber", U64),
    f("SessionID", U32),
    f("Flags", U32),
    f("ProcessTokenElevationType", U32),
    f("ProcessTokenIsElevated", U32),
    f("MandatoryLabel", Sid),
    f("ImageName", Utf16),
    f("ImageChecksum", U32),
    f("TimeDateStamp", U32),
    f("PackageFullName", Utf16),
    f("PackageRelativeAppId", Utf16),
];
const START_V4: &[Field] = &[
    f("ProcessID", U32),
    f("ProcessSequenceNumber", U64),
    f("CreateTime", Ft),
    f("ParentProcessID", U32),
    f("ParentProcessSequenceNumber", U64),
    f("SessionID", U32),
    f("Flags", U32),
    f("ProcessTokenElevationType", U32),
    f("ProcessTokenIsElevated", U32),
    f("MandatoryLabel", Sid),
    f("ImageName", Utf16),
    f("ImageChecksum", U32),
    f("TimeDateStamp", U32),
    f("PackageFullName", Utf16),
    f("PackageRelativeAppId", Utf16),
    f("SecurityMitigations", U32),
];
const STOP_V0: &[Field] = &[
    f("ProcessID", U32),
    f("CreateTime", Ft),
    f("ExitTime", Ft),
    f("ExitCode", U32),
    f("TokenElevationType", U32),
    f("HandleCount", U32),
    f("CommitCharge", U64),
    f("CommitPeak", U64),
    f("ImageName", Ansi),
];
const STOP_V1: &[Field] = &[
    f("ProcessID", U32),
    f("CreateTime", Ft),
    f("ExitTime", Ft),
    f("ExitCode", U32),
    f("TokenElevationType", U32),
    f("HandleCount", U32),
    f("CommitCharge", U64),
    f("CommitPeak", U64),
    f("CPUCycleCount", U64),
    f("ReadOperationCount", U32),
    f("WriteOperationCount", U32),
    f("ReadTransferKiloBytes", U32),
    f("WriteTransferKiloBytes", U32),
    f("HardFaultCount", U32),
    f("ImageName", Ansi),
];
const STOP_V2: &[Field] = &[
    f("ProcessID", U32),
    f("ProcessSequenceNumber", U64),
    f("CreateTime", Ft),
    f("ExitTime", Ft),
    f("ExitCode", U32),
    f("TokenElevationType", U32),
    f("HandleCount", U32),
    f("CommitCharge", U64),
    f("CommitPeak", U64),
    f("CPUCycleCount", U64),
    f("ReadOperationCount", U32),
    f("WriteOperationCount", U32),
    f("ReadTransferKiloBytes", U32),
    f("WriteTransferKiloBytes", U32),
    f("HardFaultCount", U32),
    f("ImageName", Ansi),
];

const NAME_V0: &[Field] = &[f("FileKey", Ptr), f("FileName", Utf16)];
pub(crate) const NAME_DELETE_V0: Layout = l(F, FILE_NAME_DELETE, 0, "NameDelete", NAME_V0);
/// DeletePath, RenamePath and SetLinkPath share their layouts. On build 26100.1742 the
/// rename and link paths were destinations, and DeletePath's ExtraInformation was always zero.
const PATH_V0: &[Field] = &[
    f("Irp", Ptr),
    f("ThreadId", Ptr),
    f("FileObject", Ptr),
    f("FileKey", Ptr),
    f("ExtraInformation", Ptr),
    f("InfoClass", U32),
    f("FilePath", Utf16),
];
const PATH_V1: &[Field] = &[
    f("Irp", Ptr),
    f("FileObject", Ptr),
    f("FileKey", Ptr),
    f("ExtraInformation", Ptr),
    f("IssuingThreadId", U32),
    f("InfoClass", U32),
    f("FilePath", Utf16),
];
const NEW_FILE_V0: &[Field] = &[
    f("Irp", Ptr),
    f("ThreadId", Ptr),
    f("FileObject", Ptr),
    f("CreateOptions", U32),
    f("CreateAttributes", U32),
    f("ShareAccess", U32),
    f("FileName", Utf16),
];
const NEW_FILE_V1: &[Field] = &[
    f("Irp", Ptr),
    f("FileObject", Ptr),
    f("IssuingThreadId", U32),
    f("CreateOptions", U32),
    f("CreateAttributes", U32),
    f("ShareAccess", U32),
    f("FileName", Utf16),
];

/// CreateKey and OpenKey share their layout.
const KEY_OPEN_V0: &[Field] = &[
    f("BaseObject", Ptr),
    f("KeyObject", Ptr),
    f("Status", U32),
    f("Disposition", U32),
    f("BaseName", Utf16),
    f("RelativeName", Utf16),
];
/// DeleteKey and CloseKey share their layout.
const KEY_V0: &[Field] = &[f("KeyObject", Ptr), f("Status", U32), f("KeyName", Utf16)];
const VALUE_DELETE_V0: &[Field] = &[
    f("KeyObject", Ptr),
    f("Status", U32),
    f("KeyName", Utf16),
    f("ValueName", Utf16),
];

const fn l(
    provider: Guid,
    id: u16,
    version: u8,
    name: &'static str,
    fields: &'static [Field],
) -> Layout {
    Layout {
        provider,
        id,
        version,
        name,
        fields,
    }
}

const P: Guid = KERNEL_PROCESS;
const F: Guid = KERNEL_FILE;
const R: Guid = KERNEL_REGISTRY;

/// Every layout the decoder knows. Nothing else is decoded.
pub const LAYOUTS: &[Layout] = &[
    l(P, PROCESS_START, 0, "ProcessStart", START_V0),
    l(P, PROCESS_START, 1, "ProcessStart", START_V1),
    l(P, PROCESS_START, 2, "ProcessStart", START_V2),
    l(P, PROCESS_START, 3, "ProcessStart", START_V3),
    l(P, PROCESS_START, 4, "ProcessStart", START_V4),
    l(P, PROCESS_STOP, 0, "ProcessStop", STOP_V0),
    l(P, PROCESS_STOP, 1, "ProcessStop", STOP_V1),
    l(P, PROCESS_STOP, 2, "ProcessStop", STOP_V2),
    l(F, FILE_NAME_CREATE, 0, "NameCreate", NAME_V0),
    l(F, FILE_DELETE_PATH, 0, "DeletePath", PATH_V0),
    l(F, FILE_DELETE_PATH, 1, "DeletePath", PATH_V1),
    l(F, FILE_RENAME_PATH, 0, "RenamePath", PATH_V0),
    l(F, FILE_RENAME_PATH, 1, "RenamePath", PATH_V1),
    l(F, FILE_SET_LINK_PATH, 0, "SetLinkPath", PATH_V0),
    l(F, FILE_SET_LINK_PATH, 1, "SetLinkPath", PATH_V1),
    l(F, FILE_CREATE_NEW_FILE, 0, "CreateNewFile", NEW_FILE_V0),
    l(F, FILE_CREATE_NEW_FILE, 1, "CreateNewFile", NEW_FILE_V1),
    l(R, REG_CREATE_KEY, 0, "CreateKey", KEY_OPEN_V0),
    l(R, REG_OPEN_KEY, 0, "OpenKey", KEY_OPEN_V0),
    l(R, REG_DELETE_KEY, 0, "DeleteKey", KEY_V0),
    l(
        R,
        REG_DELETE_VALUE_KEY,
        0,
        "DeleteValueKey",
        VALUE_DELETE_V0,
    ),
    l(R, REG_CLOSE_KEY, 0, "CloseKey", KEY_V0),
];

/// The layout of an event, if it is one the decoder knows (the version gate).
#[must_use]
pub fn layout(provider: Guid, id: u16, version: u8) -> Option<&'static Layout> {
    LAYOUTS
        .iter()
        .find(|l| l.provider == provider && l.id == id && l.version == version)
}

/// Whether the reducer uses events of this provider and id, whatever their version: only an unknown
/// version of one of these counts in `unparsed` (DECISIONS, M5-CONTRACT review notes).
#[must_use]
pub fn is_used(provider: Guid, id: u16) -> bool {
    LAYOUTS.iter().any(|l| l.provider == provider && l.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_are_unique_and_named() {
        for (i, a) in LAYOUTS.iter().enumerate() {
            for b in &LAYOUTS[i + 1..] {
                assert!(
                    !(a.provider == b.provider && a.id == b.id && a.version == b.version),
                    "{} {} v{} twice",
                    a.name,
                    a.id,
                    a.version
                );
            }
            let mut names: Vec<_> = a.fields.iter().map(|f| f.name).collect();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), a.fields.len(), "{} v{}", a.name, a.version);
        }
        assert_eq!(
            KERNEL_PROCESS.to_string(),
            "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"
        );
        assert_eq!(
            KERNEL_FILE.to_string(),
            "edd08927-9cc4-4e65-b970-c2560fb5c289"
        );
        assert_eq!(
            KERNEL_REGISTRY.to_string(),
            "70eb4f03-c1de-4f73-a051-33d13d5413bd"
        );
        // Outside normal decoding: conditional NameDelete, plain Create, SetValueKey, QueryKey.
        assert!(!is_used(KERNEL_FILE, 11));
        assert!(!is_used(KERNEL_FILE, 12));
        assert!(!is_used(KERNEL_REGISTRY, 5));
        assert!(!is_used(KERNEL_REGISTRY, 4));
        assert!(is_used(KERNEL_PROCESS, PROCESS_START));
        assert!(layout(KERNEL_PROCESS, PROCESS_START, 5).is_none());
        // The keyword masks the plan names, less SetValueKey.
        assert_eq!(REGISTRY_KEYWORDS | 0x100, 0x7301);
    }
}
