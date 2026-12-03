//! Decoding one event's payload by its hand-written layout (`layouts.rs`), in bounds-checked safe Rust
//! (T7). The payload is untrusted: every read is checked against its length, a payload that does not
//! fill its layout exactly is refused, and nothing here can panic on any bytes.
//!
//! What "exactly" means: every field is read in order, a string ends at its NUL (outside file events, the last field may end
//! with the payload instead, as TDH allows), and no byte may be left over. A left-over byte means either
//! a layout that is not the one the kernel used, or a name with a NUL inside it (possible in the
//! registry through the native API); both would make the names read here wrong, so the event is not
//! decoded rather than read as another name (it counts in `unparsed`).
//!
//! Only the fields the reducer needs are kept. Value names, value data and file contents never leave
//! this module; the decoder has no field for value data at all (`SetValueKey` is not decoded).

use purge_model::FileTime;

use crate::layouts::{self, Layout, Ty};
use crate::raw::RawEvent;

/// A decoded event: only what the reducer uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Kernel-Process `ProcessStart`.
    ProcessStart {
        /// The new process.
        pid: u32,
        /// Its creation time, which with `pid` names it (a reused id is another process).
        create_time: FileTime,
        /// The process the new one names as its parent (not the logging process: with UAC the
        /// AppInfo service creates a process for its requester).
        parent_pid: u32,
        /// The image, as the kernel names it (`\Device\HarddiskVolume3\…`); `None` if the text is not
        /// valid UTF-16.
        image: Option<String>,
    },
    /// Kernel-Process `ProcessStop`.
    ProcessStop {
        /// The process that ended.
        pid: u32,
        /// Its creation time.
        create_time: FileTime,
    },
    /// Kernel-File `NameCreate`: a name the kernel's file name table now holds for `file_key`.
    FileName {
        /// The file's key (its control block).
        file_key: u64,
        /// The name (`\Device\…`).
        name: Option<String>,
    },
    /// Kernel-File `NameDelete`: invalidates a name or corroborates a cached rename source.
    FileNameDelete {
        /// The key being invalidated.
        file_key: u64,
        /// The name being removed.
        name: Option<String>,
    },
    /// Kernel-File `DeletePath`: a delete disposition was requested on a file or directory.
    FileDelete {
        /// The file's key.
        file_key: u64,
        /// `FileDispositionInformation` (13) or `FileDispositionInformationEx` (64).
        info_class: u32,
        /// The raw `ExtraInformation` field. On build 26100.1742 it was zero for every request,
        /// including those that removed the target.
        extra: u64,
        /// The thread that issued the request (v1); the logging thread should be the same.
        issuing_tid: Option<u32>,
        /// The path.
        path: Option<String>,
    },
    /// Kernel-File `RenamePath`: the file `file_key` is being renamed to `path`.
    FileRename {
        /// The file's key.
        file_key: u64,
        /// The file object used by the rename.
        file_object: u64,
        /// The issuing thread (v1).
        issuing_tid: Option<u32>,
        /// The destination name.
        path: Option<String>,
    },
    /// Kernel-File `SetLinkPath`: a hard link is being made at `path`.
    FileLink {
        /// The file's key.
        file_key: u64,
        /// The issuing thread (v1).
        issuing_tid: Option<u32>,
        /// The new link's name.
        path: Option<String>,
    },
    /// Kernel-File `CreateNewFile`: a file or directory that did not exist was created.
    FileCreateNew {
        /// The file object used by the creation.
        file_object: u64,
        /// The issuing thread (v1).
        issuing_tid: Option<u32>,
        /// The path.
        path: Option<String>,
    },
    /// Kernel-Registry `CreateKey` or `OpenKey`.
    KeyOpen {
        /// Whether it is a `CreateKey`.
        create: bool,
        /// The object of the key the name is relative to; zero if none.
        base_object: u64,
        /// The object of the opened key.
        key_object: u64,
        /// The NTSTATUS.
        status: u32,
        /// `REG_CREATED_NEW_KEY` (1) or `REG_OPENED_EXISTING_KEY` (2) for a create.
        disposition: u32,
        /// The base key's name, often empty.
        base_name: Option<String>,
        /// The name relative to the base (or absolute, `\REGISTRY\…`).
        relative_name: Option<String>,
    },
    /// Kernel-Registry `DeleteKey`.
    KeyDelete {
        /// The key's object.
        key_object: u64,
        /// The NTSTATUS.
        status: u32,
        /// The key's name if the kernel logged one (often empty).
        key_name: Option<String>,
    },
    /// Kernel-Registry `DeleteValueKey`: a value of the key was removed. The value's name is not kept.
    ValueDelete {
        /// The key's object.
        key_object: u64,
        /// The NTSTATUS.
        status: u32,
        /// The key's name if the kernel logged one.
        key_name: Option<String>,
    },
    /// Kernel-Registry `CloseKey`.
    KeyClose {
        /// The key's object.
        key_object: u64,
    },
}

/// A read field: a number, or the byte range of a string in the payload.
#[derive(Clone, Copy)]
enum Val {
    Num(u64),
    Utf16(usize, usize),
    Other,
}

pub(crate) enum FileEventKey {
    NotKeyed,
    Unreadable,
    Key(u64),
}

/// Reads only the file key to invalidate cached names and advance pending renames, including on
/// events from outside the tree. Unsubscribed FileIO events can also occur in replay streams.
pub(crate) fn file_event_key(raw: &RawEvent<'_>) -> FileEventKey {
    use layouts::{FILE_NAME_CREATE, FILE_NAME_DELETE, KERNEL_FILE};

    if raw.provider != KERNEL_FILE {
        return FileEventKey::NotKeyed;
    }
    let preceding_pointers = match (raw.id, raw.version) {
        (FILE_NAME_CREATE | FILE_NAME_DELETE, 0) => 0,
        (13..=23 | 25..=29, 0) => 3,
        (13..=23 | 25..=29 | 31..=34, 1) => 2,
        (FILE_NAME_CREATE | FILE_NAME_DELETE | 13..=23 | 25..=29 | 31..=34, _) => {
            return FileEventKey::Unreadable;
        }
        _ => return FileEventKey::NotKeyed,
    };
    // Read/Write have a fixed-width ByteOffset before the pointers.
    let byte_offset = if matches!(raw.id, 15..=16) { 8 } else { 0 };
    let mut pos = byte_offset + preceding_pointers * usize::from(raw.pointer_size);
    let key = match raw.pointer_size {
        4 => take(raw.payload, &mut pos).map(|bytes| u64::from(u32::from_le_bytes(bytes))),
        8 => take(raw.payload, &mut pos).map(u64::from_le_bytes),
        _ => None,
    };
    key.map_or(FileEventKey::Unreadable, FileEventKey::Key)
}

/// Whether a key-bearing file event cannot identify its key and would disable rename evidence.
#[must_use]
pub fn has_unreadable_file_key(raw: &RawEvent<'_>) -> bool {
    matches!(file_event_key(raw), FileEventKey::Unreadable)
}

/// Decodes an event the reducer uses, by its layout. `None` for an event of another provider or id,
/// an unknown version (the version gate), a pointer size other than 4 or 8, or a payload that does not
/// fill its layout exactly.
#[must_use]
pub fn decode(raw: &RawEvent<'_>) -> Option<Event> {
    let layout = layouts::layout(raw.provider, raw.id, raw.version)?;
    let vals = read_fields(layout, raw.payload, raw.pointer_size)?;
    let get = Fields {
        layout,
        vals: &vals,
        payload: raw.payload,
    };
    let event = match layout.name {
        "ProcessStart" => Event::ProcessStart {
            pid: get.u32("ProcessID")?,
            create_time: FileTime(get.num("CreateTime")?),
            parent_pid: get.u32("ParentProcessID")?,
            image: get.text("ImageName")?,
        },
        "ProcessStop" => Event::ProcessStop {
            pid: get.u32("ProcessID")?,
            create_time: FileTime(get.num("CreateTime")?),
        },
        "NameCreate" => Event::FileName {
            file_key: get.num("FileKey")?,
            name: Some(get.file_text("FileName")?),
        },
        "NameDelete" => Event::FileNameDelete {
            file_key: get.num("FileKey")?,
            name: Some(get.file_text("FileName")?),
        },
        "DeletePath" => Event::FileDelete {
            file_key: get.num("FileKey")?,
            info_class: get.u32("InfoClass")?,
            extra: get.num("ExtraInformation")?,
            issuing_tid: get.opt_u32("IssuingThreadId")?,
            path: Some(get.file_text("FilePath")?),
        },
        "RenamePath" => Event::FileRename {
            file_key: get.num("FileKey")?,
            file_object: get.num("FileObject")?,
            issuing_tid: get.opt_u32("IssuingThreadId")?,
            path: Some(get.file_text("FilePath")?),
        },
        "SetLinkPath" => Event::FileLink {
            file_key: get.num("FileKey")?,
            issuing_tid: get.opt_u32("IssuingThreadId")?,
            path: Some(get.file_text("FilePath")?),
        },
        "CreateNewFile" => Event::FileCreateNew {
            file_object: get.num("FileObject")?,
            issuing_tid: get.opt_u32("IssuingThreadId")?,
            path: Some(get.file_text("FileName")?),
        },
        name @ ("CreateKey" | "OpenKey") => Event::KeyOpen {
            create: name == "CreateKey",
            base_object: get.num("BaseObject")?,
            key_object: get.num("KeyObject")?,
            status: get.u32("Status")?,
            disposition: get.u32("Disposition")?,
            base_name: get.text("BaseName")?,
            relative_name: get.text("RelativeName")?,
        },
        "DeleteKey" => Event::KeyDelete {
            key_object: get.num("KeyObject")?,
            status: get.u32("Status")?,
            key_name: get.text("KeyName")?,
        },
        "DeleteValueKey" => Event::ValueDelete {
            key_object: get.num("KeyObject")?,
            status: get.u32("Status")?,
            key_name: get.text("KeyName")?,
        },
        "CloseKey" => Event::KeyClose {
            key_object: get.num("KeyObject")?,
        },
        _ => return None,
    };
    Some(event)
}

/// Named access to the read fields of one layout.
struct Fields<'a> {
    layout: &'static Layout,
    vals: &'a [Val],
    payload: &'a [u8],
}

impl Fields<'_> {
    fn file_text(&self, name: &str) -> Option<String> {
        self.text(name)?.filter(|name| !name.is_empty())
    }

    fn val(&self, name: &str) -> Option<Val> {
        self.vals.get(self.layout.index(name)?).copied()
    }

    fn num(&self, name: &str) -> Option<u64> {
        match self.val(name)? {
            Val::Num(n) => Some(n),
            _ => None,
        }
    }

    fn u32(&self, name: &str) -> Option<u32> {
        u32::try_from(self.num(name)?).ok()
    }

    /// A `u32` field that only some versions have: `Some(None)` when this layout has none.
    fn opt_u32(&self, name: &str) -> Option<Option<u32>> {
        match self.layout.index(name) {
            None => Some(None),
            Some(_) => self.u32(name).map(Some),
        }
    }

    /// The string field `name`: `Some(None)` when its text is not valid UTF-16 (the reducer counts
    /// such a name as unresolved), `None` when the layout has no such string field.
    fn text(&self, name: &str) -> Option<Option<String>> {
        match self.val(name)? {
            Val::Utf16(start, end) => {
                let bytes = self.payload.get(start..end)?;
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                Some(String::from_utf16(&units).ok())
            }
            _ => None,
        }
    }
}

/// Reads every field of `layout` from `payload`, or `None` if it does not fit exactly.
fn read_fields(layout: &Layout, payload: &[u8], pointer_size: u8) -> Option<Vec<Val>> {
    if pointer_size != 4 && pointer_size != 8 {
        return None;
    }
    let mut pos = 0usize;
    let mut vals = Vec::with_capacity(layout.fields.len());
    let last = layout.fields.len().checked_sub(1)?;
    for (i, field) in layout.fields.iter().enumerate() {
        let is_last = i == last;
        let val = match field.ty {
            Ty::U32 => Val::Num(u64::from(u32::from_le_bytes(take::<4>(payload, &mut pos)?))),
            Ty::U64 | Ty::FileTime => Val::Num(u64::from_le_bytes(take::<8>(payload, &mut pos)?)),
            Ty::Pointer if pointer_size == 4 => {
                Val::Num(u64::from(u32::from_le_bytes(take::<4>(payload, &mut pos)?)))
            }
            Ty::Pointer => Val::Num(u64::from_le_bytes(take::<8>(payload, &mut pos)?)),
            Ty::Sid => {
                skip_sid(payload, &mut pos)?;
                Val::Other
            }
            Ty::Utf16 => {
                // A file path truncated on a UTF-16 boundary could look like a valid prefix.
                let allow_unterminated = is_last && layout.provider != layouts::KERNEL_FILE;
                let (start, end) = utf16_range(payload, &mut pos, allow_unterminated)?;
                Val::Utf16(start, end)
            }
            Ty::Ansi => {
                ansi_skip(payload, &mut pos, is_last)?;
                Val::Other
            }
        };
        vals.push(val);
    }
    (pos == payload.len()).then_some(vals)
}

/// `N` bytes at `*pos`, moving past them.
fn take<const N: usize>(payload: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let end = pos.checked_add(N)?;
    let bytes: [u8; N] = payload.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(bytes)
}

/// A binary SID: revision 1, at most 15 sub-authorities, `8 + 4 * count` bytes.
fn skip_sid(payload: &[u8], pos: &mut usize) -> Option<()> {
    let head: [u8; 8] = take::<8>(payload, pos)?;
    let (revision, count) = (head[0], head[1]);
    if revision != 1 || count > 15 {
        return None;
    }
    let end = pos.checked_add(4 * usize::from(count))?;
    payload.get(*pos..end)?;
    *pos = end;
    Some(())
}

/// The byte range of a NUL-terminated UTF-16LE string at `*pos` (without its NUL), moving past the
/// NUL. Only the last field may run to the end of the payload without one.
fn utf16_range(payload: &[u8], pos: &mut usize, is_last: bool) -> Option<(usize, usize)> {
    let start = *pos;
    let rest = payload.get(start..)?;
    let mut i = 0usize;
    while let Some(unit) = rest.get(i..i + 2) {
        if unit == [0, 0] {
            *pos = start + i + 2;
            return Some((start, start + i));
        }
        i += 2;
    }
    if is_last && rest.len() % 2 == 0 {
        *pos = payload.len();
        return Some((start, payload.len()));
    }
    None
}

/// Moves past a NUL-terminated byte string at `*pos` (same rule for the last field).
fn ansi_skip(payload: &[u8], pos: &mut usize, is_last: bool) -> Option<()> {
    let rest = payload.get(*pos..)?;
    match rest.iter().position(|&b| b == 0) {
        Some(n) => {
            *pos += n + 1;
            Some(())
        }
        None if is_last => {
            *pos = payload.len();
            Some(())
        }
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{self, V};
    use crate::layouts::*;

    #[test]
    fn every_layout_decodes_what_the_fixture_wrote() {
        for layout in LAYOUTS {
            for ptr in [4u8, 8] {
                let payload = fixture::payload(layout, ptr, &fixture::sample_values(layout));
                let raw = fixture::raw(layout, 7, ptr, &payload);
                let event = decode(&raw);
                assert!(
                    event.is_some(),
                    "{} v{} ptr {ptr}",
                    layout.name,
                    layout.version
                );
            }
        }
    }

    #[test]
    fn process_start_v4_reads_its_fields() {
        let l = layout(KERNEL_PROCESS, PROCESS_START, 4).unwrap();
        let p = fixture::payload(
            l,
            8,
            &[
                ("ProcessID", V::N(4242)),
                ("CreateTime", V::N(133_000_000_000_000_000)),
                ("ParentProcessID", V::N(10)),
                ("ImageName", V::S(r"\Device\HarddiskVolume3\Temp\a.exe")),
            ],
        );
        assert_eq!(
            decode(&fixture::raw(l, 10, 8, &p)),
            Some(Event::ProcessStart {
                pid: 4242,
                create_time: FileTime(133_000_000_000_000_000),
                parent_pid: 10,
                image: Some(r"\Device\HarddiskVolume3\Temp\a.exe".into()),
            })
        );
    }

    #[test]
    fn a_left_over_byte_a_short_payload_or_a_bad_pointer_size_is_refused() {
        let l = layout(KERNEL_REGISTRY, REG_DELETE_KEY, 0).unwrap();
        let p = fixture::payload(l, 8, &[("KeyName", V::S(r"\REGISTRY\MACHINE\SOFTWARE\A"))]);
        assert!(decode(&fixture::raw(l, 1, 8, &p)).is_some());
        // Read with 4-byte pointers, the same bytes leave four over or read the name off by four.
        assert!(decode(&fixture::raw(l, 1, 4, &p)).is_none());
        for size in [0u8, 1, 2, 16] {
            assert!(decode(&fixture::raw(l, 1, size, &p)).is_none(), "{size}");
        }
        let mut extra = p.clone();
        extra.push(0);
        assert!(decode(&fixture::raw(l, 1, 8, &extra)).is_none());
        for cut in 0..12 {
            assert!(decode(&fixture::raw(l, 1, 8, &p[..cut])).is_none(), "{cut}");
        }
        // The last string may end with the payload (TDH's rule), not with an odd byte.
        let unterminated = &p[..p.len() - 2];
        assert!(matches!(
            decode(&fixture::raw(l, 1, 8, unterminated)),
            Some(Event::KeyDelete { key_name: Some(n), .. }) if n.ends_with(r"\A")
        ));
        assert!(decode(&fixture::raw(l, 1, 8, &p[..p.len() - 3])).is_none());
    }

    #[test]
    fn a_name_with_a_nul_inside_is_not_read_as_a_shorter_name() {
        let l = layout(KERNEL_REGISTRY, REG_DELETE_KEY, 0).unwrap();
        let p = fixture::payload(
            l,
            8,
            &[("KeyName", V::S("\\REGISTRY\\MACHINE\\SOFTWARE\u{0}Hidden"))],
        );
        assert_eq!(decode(&fixture::raw(l, 1, 8, &p)), None);
        let l = layout(KERNEL_REGISTRY, REG_CREATE_KEY, 0).unwrap();
        let p = fixture::payload(
            l,
            8,
            &[
                ("BaseName", V::S("")),
                ("RelativeName", V::S("\\REGISTRY\\MACHINE\\SOFTWARE\u{0}x")),
            ],
        );
        assert_eq!(decode(&fixture::raw(l, 1, 8, &p)), None);
    }

    #[test]
    fn invalid_utf16_does_not_parse_as_a_file_name() {
        let l = layout(KERNEL_FILE, FILE_CREATE_NEW_FILE, 1).unwrap();
        let mut p = fixture::payload(l, 8, &[("FileName", V::S(""))]);
        // Replace the empty name by a lone surrogate and its NUL.
        p.truncate(p.len() - 2);
        p.extend_from_slice(&[0x00, 0xD8, 0, 0]);
        assert!(decode(&fixture::raw(l, 1, 8, &p)).is_none());
    }

    #[test]
    fn a_sid_is_bounded_by_its_own_count() {
        let l = layout(KERNEL_PROCESS, PROCESS_START, 3).unwrap();
        let good = fixture::payload(l, 8, &fixture::sample_values(l));
        assert!(decode(&fixture::raw(l, 1, 8, &good)).is_some());
        // The SID sits after 4+8+8+4+8+4+4+4+4 = 48 bytes: a revision other than 1, or 16 or 255
        // sub-authorities, is refused.
        for (at, byte) in [(48usize, 2u8), (49, 16), (49, 255)] {
            let mut bad = good.clone();
            bad[at] = byte;
            assert!(
                decode(&fixture::raw(l, 1, 8, &bad)).is_none(),
                "{at} {byte}"
            );
        }
    }

    #[test]
    fn unknown_versions_and_other_events_are_not_decoded() {
        let l = layout(KERNEL_FILE, FILE_DELETE_PATH, 1).unwrap();
        let p = fixture::payload(l, 8, &fixture::sample_values(l));
        let mut raw = fixture::raw(l, 1, 8, &p);
        raw.version = 2;
        assert_eq!(decode(&raw), None);
        raw.version = 1;
        raw.id = 12;
        assert_eq!(decode(&raw), None);
        raw.id = FILE_DELETE_PATH;
        raw.provider = KERNEL_REGISTRY;
        assert_eq!(decode(&raw), None);
    }
}
