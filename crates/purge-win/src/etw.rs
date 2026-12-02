//! Real-time ETW sessions for watching an uninstaller (M5, docs/M5_PLAN.md §2.2 and §4 "M5-ETW"): the
//! only unsafe ETW code of the repository.
//!
//! Behind the `etw` feature, which only `purge-broker` asks for (`cargo xtask check-deps`, rule T10):
//! a session needs an administrator, so it only ever runs inside the elevated broker. The events are
//! handed on as raw bytes ([`RawEvent`]); decoding them is `purge-trace`'s, in safe Rust only (T7).
//!
//! - [`start`] creates a real-time session (`StartTraceW`), opens it for consuming (`OpenTraceW`) and
//!   only then enables the providers (`EnableTraceEx2`), so no event fires before a consumer exists.
//!   [`Session::run`] blocks in `ProcessTrace` and hands each event to a sink; [`Stopper`] stops the
//!   session from any thread (`ControlTraceW`), after which `ProcessTrace` delivers what is still
//!   buffered and returns. Dropping a [`Session`] stops it.
//! - The consumer handle is closed by `run` (or by `Drop` when `run` never ran). The one exception is
//!   a failed stop on another thread, which may close it only while a callback has shown that
//!   `ProcessTrace` is running and `run` has not yet left it (checked under the session's lock), so no
//!   handle is closed twice and `ProcessTrace` is never called on a closed one.
//! - The callbacks catch a panic (the sink's or this module's): the event callback then skips every
//!   later event, the buffer callback returns `FALSE` so `ProcessTrace` returns, and `run` stops the
//!   session and answers [`EtwError::SinkPanicked`]. No panic unwinds into ETW.
//! - Losses are never hidden (T9): [`Stats`] is read from the session's final properties when it is
//!   stopped (`EventsLost`, `RealTimeBuffersLost`, `LogBuffersLost`) and from the real-time loss notices
//!   ETW delivers to the consumer. When the final properties cannot be read, or the watch was cut short
//!   (a stop failed, `ProcessTrace` was cancelled by anything but this module), `run` fails instead of
//!   answering zero.
//! - Names: [`SESSION_PREFIX`] and 32 lower-case hex digits (128 random bits, [`new_session_name`]).
//!   [`start`] and [`stop_named`] refuse any other name, so this module can never stop a session that
//!   is not Purge's by name. The session GUID is the same 128 bits.
//! - [`sessions_named`] (`QueryAllTracesW`) and [`stop_named`] are for the broker's sweep of sessions a
//!   dead broker left (an ETW session belongs to the system, not to the process that started it).
//! - [`device_map`]: `\Device\HarddiskVolumeN` to drive letter (`QueryDosDeviceW`), for mapping kernel
//!   file names.
//!
//! The session is stopped by **name**, never by the handle `StartTraceW` returned: that handle is the
//! logger id, which Windows hands to the next session once ours is gone, while the name carries 128
//! random bits. The handle is used once, for `EnableTraceEx2`, right after the start.
//!
//! No privilege is enabled (M5_PLAN §2.2, T11): an administrator's token may run such a session as is.
//! Nothing here runs in a test unless it is `#[ignore]`d with its reason: the dev PC runs unelevated.
#![cfg(feature = "etw")]

use std::ffi::c_void;
use std::fmt;
use std::mem;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_CANCELLED, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA,
    ERROR_NO_SYSTEM_RESOURCES, ERROR_WMI_INSTANCE_NOT_FOUND,
};
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, QueryAllTracesW, StartTraceW,
    WNODE_FLAG_TRACED_GUID,
};
use windows_sys::core::GUID;

use crate::os::{Win32Error, random_u64, wide};

/// The fixed start of every session name this module starts or stops (M5_PLAN §2.2).
pub const SESSION_PREFIX: &str = "PurgeTrace-";

/// `TRACE_LEVEL_VERBOSE`: every level a provider writes.
pub const LEVEL_VERBOSE: u8 = 5;

/// Microsoft-Windows-Kernel-Process, keyword `WINEVENT_KEYWORD_PROCESS` (ProcessStart, ProcessStop).
/// GUID and mask as M5_PLAN §2.2 read them from the provider metadata (`wevtutil gp`).
pub const KERNEL_PROCESS: Provider = Provider {
    guid: Guid(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716),
    keywords: 0x10,
    level: LEVEL_VERBOSE,
};

/// Microsoft-Windows-Kernel-File, keywords file name, delete path, rename/set-link path and create new
/// file (`0x10 | 0x400 | 0x800 | 0x1000`). Not `0x80` (every open of every file) and no I/O keyword.
pub const KERNEL_FILE: Provider = Provider {
    guid: Guid(0xedd08927_9cc4_4e65_b970_c2560fb5c289),
    keywords: 0x1C10,
    level: LEVEL_VERBOSE,
};

/// Microsoft-Windows-Kernel-Registry, keywords create, open, delete key, delete value, close key
/// (`0x7201`). Not SetValueKey (`0x100`): its payload carries the value's data, which is never
/// collected (T2), and M5-PARSE does not decode it.
pub const KERNEL_REGISTRY: Provider = Provider {
    guid: Guid(0x70eb4f03_c1de_4f73_a051_33d13d5413bd),
    keywords: 0x7201,
    level: LEVEL_VERBOSE,
};

/// The MOF class `RT_LostEvent` (GUID `{6a399ae0-4bc6-4de9-870b-3657f8947e7e}`): the notices ETW
/// delivers to a real-time consumer when events, buffers or a log file were lost on the way to it.
/// Event types 32 `RTLostEvent`, 33 `RTLostBuffer`, 34 `RTLostFile`, carried in the opcode. Counted in
/// [`Stats`], never passed to the sink.
const RT_LOST_EVENT_CLASS: Guid = Guid(0x6a399ae0_4bc6_4de9_870b_3657f8947e7e);
/// `RT_LostEvent` event type 33, `RTLostBuffer`.
const RT_LOST_BUFFER_TYPE: u8 = 33;
/// `RT_LostEvent` event type 34, `RTLostFile` (counted as a lost buffer).
const RT_LOST_FILE_TYPE: u8 = 34;

/// `INVALID_PROCESSTRACE_HANDLE` on 64-bit Windows (`OpenTraceW`'s failure value).
const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;
/// Room for a session name in a properties buffer ETW fills, in UTF-16 units (Microsoft's samples use
/// 1024 for names and log file paths alike).
const NAME_ROOM: usize = 1024;
/// Room for a log file path in a properties buffer ETW fills, in UTF-16 units.
const FILE_ROOM: usize = 1024;
/// `QueryAllTracesW`'s documented array maximum.
const QUERY_SESSIONS: u32 = 64;
/// The most sessions a retried `QueryAllTracesW` asks for (later Windows may allow more than 64).
const QUERY_SESSIONS_MAX: u32 = 1024;
/// How long `EnableTraceEx2` may wait for each provider to be enabled (three providers stay inside
/// the broker's 500 ms start budget, M5_PLAN T1).
const ENABLE_TIMEOUT_MS: u32 = 100;
/// `Wnode.ClientContext` 1: query performance counter timestamps, which ETW converts to FILETIME for
/// the consumer (no `PROCESS_TRACE_MODE_RAW_TIMESTAMP`).
const CLOCK_QPC: u32 = 1;

/// A FILETIME as a tick count: 100 ns since 1601-01-01 UTC (the unit `fs` uses too). ETW converts the
/// session's clock to it for a consumer that does not ask for raw timestamps.
pub type FileTime = u64;

/// A GUID as one 128-bit number in its textual order: `Guid(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716)`
/// is `{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}`. Plain data, so `purge-trace` (which cannot depend on
/// this crate) can mirror it with a `u128`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Guid(pub u128);

impl Guid {
    fn to_win(self) -> GUID {
        GUID::from_u128(self.0)
    }

    fn from_win(g: &GUID) -> Guid {
        Guid(
            (u128::from(g.data1) << 96)
                | (u128::from(g.data2) << 80)
                | (u128::from(g.data3) << 64)
                | u128::from(u64::from_be_bytes(g.data4)),
        )
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        write!(
            f,
            "{{{:08x}-{:04x}-{:04x}-{:04x}-{:012x}}}",
            (v >> 96) as u32,
            (v >> 80) as u16,
            (v >> 64) as u16,
            (v >> 48) as u16,
            v & 0xffff_ffff_ffff
        )
    }
}

/// A manifest provider to enable, with the keywords any of which an event must carry and the highest
/// level to deliver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    /// The provider's GUID.
    pub guid: Guid,
    /// `MatchAnyKeyword`.
    pub keywords: u64,
    /// The highest level delivered (`TRACE_LEVEL_*`, 1 critical to 5 verbose).
    pub level: u8,
}

/// The session's buffers (M5_PLAN §2.2). Real-time sessions with kernel-mode providers use non-paged
/// memory, so the total is capped by [`Config::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Size of each buffer in KB (`BufferSize`).
    pub buffer_kb: u32,
    /// `MinimumBuffers`.
    pub min_buffers: u32,
    /// `MaximumBuffers`.
    pub max_buffers: u32,
    /// Seconds between forced flushes to the consumer (`FlushTimer`).
    pub flush_secs: u32,
}

impl Default for Config {
    /// 64 KB buffers, 64 to 256 of them (at most 16 MB), flushed every second (M5_PLAN §2.2).
    fn default() -> Self {
        Config {
            buffer_kb: 64,
            min_buffers: 64,
            max_buffers: 256,
            flush_secs: 1,
        }
    }
}

impl Config {
    /// The largest buffer ETW accepts, in KB.
    pub const MAX_BUFFER_KB: u32 = 1024;
    /// The most non-paged memory a session of ours may take, in KB (64 MB, four times the default).
    pub const MAX_TOTAL_KB: u64 = 64 * 1024;
    /// The longest flush interval, in seconds: the broker waits one flush before it stops (§2.2).
    pub const MAX_FLUSH_SECS: u32 = 60;

    /// Refuses a configuration ETW would refuse or that would take more than
    /// [`Config::MAX_TOTAL_KB`] of non-paged memory.
    pub fn validate(&self) -> Result<(), EtwError> {
        let fail = |why| Err(EtwError::InvalidConfig(why));
        if self.buffer_kb == 0 || self.buffer_kb > Self::MAX_BUFFER_KB {
            return fail("buffer_kb must be 1 to 1024");
        }
        if self.min_buffers == 0 || self.min_buffers > self.max_buffers {
            return fail("min_buffers must be at least 1 and at most max_buffers");
        }
        if u64::from(self.buffer_kb) * u64::from(self.max_buffers) > Self::MAX_TOTAL_KB {
            return fail("buffer_kb * max_buffers is over 64 MB");
        }
        if self.flush_secs == 0 || self.flush_secs > Self::MAX_FLUSH_SECS {
            return fail("flush_secs must be 1 to 60");
        }
        Ok(())
    }
}

/// One event as ETW delivered it, valid only for the sink call that receives it. Nothing here is
/// decoded: the payload is untrusted bytes for `purge-trace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawEvent<'a> {
    /// `EventHeader.ProviderId`.
    pub provider: Guid,
    /// `EventDescriptor.Id`.
    pub id: u16,
    /// `EventDescriptor.Version`.
    pub version: u8,
    /// `EventDescriptor.Opcode`.
    pub opcode: u8,
    /// `EventHeader.ProcessId`: the process the event was written in the context of.
    pub pid: u32,
    /// `EventHeader.ThreadId`.
    pub tid: u32,
    /// `EventHeader.TimeStamp`, as FILETIME ticks.
    pub time: FileTime,
    /// 8 or 4 from the header's 64-bit or 32-bit flag, the size of a pointer in the payload; 0 when the
    /// header has neither, so a layout with a pointer cannot be decoded.
    pub pointer_size: u8,
    /// `UserData`, `UserDataLength` bytes.
    pub payload: &'a [u8],
}

/// What Windows dropped (M5_PLAN §2.2, T9). Any non-zero field means the watch had gaps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Events the session could not buffer (`EventsLost`), or the count of real-time lost-event
    /// notices if that is higher. A notice may stand for any number of events, so a count taken from
    /// the notices is a lower bound.
    pub events_lost: u64,
    /// Buffers that never reached the consumer (`RealTimeBuffersLost` + `LogBuffersLost`), or the count
    /// of real-time lost-buffer and lost-file notices if that is higher.
    pub buffers_lost: u64,
}

/// Why a session call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EtwError {
    /// The name is not [`SESSION_PREFIX`] followed by 32 lower-case hex digits.
    #[error("{0:?} is not a Purge session name (PurgeTrace- and 32 lower-case hex digits)")]
    InvalidName(String),
    /// The configuration or the provider list cannot be used.
    #[error("invalid ETW session configuration: {0}")]
    InvalidConfig(&'static str),
    /// A session of that name exists already. It is left alone: it is not ours to take over.
    #[error("an ETW session named {0} exists already")]
    AlreadyExists(String),
    /// A Win32 call failed (`ERROR_ACCESS_DENIED` without elevation; see
    /// [`EtwError::is_too_many_sessions`]).
    #[error("{call} failed: {err}")]
    Win32 {
        /// The function that failed.
        call: &'static str,
        /// Its error.
        err: Win32Error,
    },
    /// The sink (or this module's callback) panicked; the session was stopped and the events after
    /// the panic were not delivered.
    #[error("the ETW event sink panicked; the session was stopped")]
    SinkPanicked,
    /// The session ended without this [`Session`] or its [`Stopper`] stopping it (another process
    /// stopped it), so the events after that and the losses are unknown.
    #[error("the ETW session was stopped by someone else; what was lost is unknown")]
    StoppedElsewhere,
    /// The session was stopped but its final counters could not be read, so the losses are unknown.
    #[error("the ETW session stopped but its loss counters could not be read: {0}")]
    StatsUnavailable(Win32Error),
    /// The watch ended early: a stop failed (the consumer was told to end, the session may have run
    /// on), `ProcessTrace` was cancelled by something other than this module, or there was no consumer
    /// to run. Events may be missing and the losses are unknown, even if a later stop counted them.
    #[error("the ETW watch was cut short; events may be missing and the losses are unknown")]
    CutShort,
    /// [`sessions_named`] could not list every session (more than one `QueryAllTracesW` call returns on
    /// this build); the names it did read, all starting with the prefix, are here.
    #[error("the ETW session list is incomplete ({} matching names read)", .0.len())]
    ListIncomplete(Vec<String>),
}

impl EtwError {
    /// `ERROR_NO_SYSTEM_RESOURCES` from `StartTraceW`: Windows runs as many sessions as it allows.
    pub fn is_too_many_sessions(&self) -> bool {
        matches!(self, EtwError::Win32 { call: "StartTraceW", err } if err.0 == ERROR_NO_SYSTEM_RESOURCES)
    }

    fn win32(call: &'static str, code: u32) -> EtwError {
        EtwError::Win32 {
            call,
            err: Win32Error(code),
        }
    }
}

// ---- names ----

/// The session name for `id`: [`SESSION_PREFIX`] and the id as 32 lower-case hex digits.
pub fn session_name(id: u128) -> String {
    format!("{SESSION_PREFIX}{id:032x}")
}

/// A fresh session name with 128 bits from the system's cryptographic random source.
pub fn new_session_name() -> Result<String, EtwError> {
    let random = || {
        random_u64().map_err(|err| EtwError::Win32 {
            call: "BCryptGenRandom",
            err,
        })
    };
    let id = (u128::from(random()?) << 64) | u128::from(random()?);
    Ok(session_name(id))
}

/// Whether `name` is [`SESSION_PREFIX`] followed by exactly 32 lower-case hex digits, the only names
/// [`start`] and [`stop_named`] accept.
pub fn is_session_name(name: &str) -> bool {
    session_id(name).is_some()
}

/// The 128 bits of a valid session name.
fn session_id(name: &str) -> Option<u128> {
    let hex = name.strip_prefix(SESSION_PREFIX)?;
    if hex.len() != 32
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u128::from_str_radix(hex, 16).ok()
}

// ---- the properties buffer ----

/// An `EVENT_TRACE_PROPERTIES` followed by room for the session name and then the log file name, in one
/// 8-byte-aligned zeroed allocation, as `StartTraceW`, `ControlTraceW` and `QueryAllTracesW` expect:
/// `Wnode.BufferSize` is the whole allocation, `LoggerNameOffset` points just past the structure and
/// `LogFileNameOffset` past the name room (0 when there is no file room).
struct PropsBuf {
    /// `u64`s for the alignment of the structure (8, for its `HANDLE` and `u64` members).
    buf: Vec<u64>,
}

/// Size of the fixed structure; the name room starts here.
const PROPS_HEAD: usize = mem::size_of::<EVENT_TRACE_PROPERTIES>();
const _: () = assert!(PROPS_HEAD == 120 && mem::align_of::<EVENT_TRACE_PROPERTIES>() <= 8);

impl PropsBuf {
    /// A zeroed buffer with `name_room` and `file_room` UTF-16 units after the structure.
    fn new(name_room: usize, file_room: usize) -> PropsBuf {
        let bytes = PROPS_HEAD + 2 * (name_room + file_room);
        let mut p = PropsBuf {
            buf: vec![0u64; bytes.div_ceil(8)],
        };
        let total = p.buf.len() * 8;
        let props = p.props_mut();
        props.Wnode.BufferSize = total as u32;
        props.LoggerNameOffset = PROPS_HEAD as u32;
        props.LogFileNameOffset = if file_room > 0 {
            (PROPS_HEAD + 2 * name_room) as u32
        } else {
            0
        };
        p
    }

    /// The buffer `StartTraceW` takes for a real-time session named `name` (no NUL) with GUID `guid`.
    fn for_start(name: &[u16], guid: Guid, config: &Config) -> PropsBuf {
        let mut p = PropsBuf::new(name.len() + 1, 0);
        let at = PROPS_HEAD / 2;
        p.units_mut()[at..at + name.len()].copy_from_slice(name);
        let props = p.props_mut();
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = CLOCK_QPC;
        props.Wnode.Guid = guid.to_win();
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.BufferSize = config.buffer_kb;
        props.MinimumBuffers = config.min_buffers;
        props.MaximumBuffers = config.max_buffers;
        props.FlushTimer = config.flush_secs;
        p
    }

    fn props(&self) -> &EVENT_TRACE_PROPERTIES {
        // SAFETY: `buf` is 8-byte aligned (`Vec<u64>`), at least `PROPS_HEAD` bytes long (`new`), and
        // every bit pattern is a valid EVENT_TRACE_PROPERTIES (integers, integer unions, a HANDLE).
        unsafe { &*(self.buf.as_ptr() as *const EVENT_TRACE_PROPERTIES) }
    }

    fn props_mut(&mut self) -> &mut EVENT_TRACE_PROPERTIES {
        // SAFETY: as in `props`; `&mut self` makes the borrow unique.
        unsafe { &mut *(self.buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) }
    }

    /// The pointer the Win32 calls take; ETW writes only within `Wnode.BufferSize`, the allocation.
    fn as_mut_ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        self.buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
    }

    /// The whole allocation as UTF-16 units.
    fn units(&self) -> &[u16] {
        // SAFETY: the `u64` buffer reinterpreted as four times as many `u16`s: alignment 8 >= 2, same
        // length in bytes, any bit pattern is a valid `u16`.
        unsafe { std::slice::from_raw_parts(self.buf.as_ptr() as *const u16, self.buf.len() * 4) }
    }

    fn units_mut(&mut self) -> &mut [u16] {
        // SAFETY: as in `units`; `&mut self` makes the borrow unique.
        unsafe {
            std::slice::from_raw_parts_mut(self.buf.as_mut_ptr() as *mut u16, self.buf.len() * 4)
        }
    }

    /// The session name ETW wrote at `LoggerNameOffset`, read only within the allocation: `None` when
    /// the offset is outside the name room's possible place, odd, or the name has no NUL before the end
    /// of the allocation, or is not valid UTF-16.
    fn logger_name(&self) -> Option<String> {
        let offset = self.props().LoggerNameOffset as usize;
        let units = self.units();
        if offset < PROPS_HEAD || offset % 2 != 0 || offset / 2 >= units.len() {
            return None;
        }
        let rest = &units[offset / 2..];
        let len = rest.iter().position(|&c| c == 0)?;
        String::from_utf16(&rest[..len]).ok()
    }

    /// The loss counters of the stopped or queried session.
    fn loss(&self) -> Loss {
        let p = self.props();
        Loss {
            events: u64::from(p.EventsLost),
            buffers: u64::from(p.RealTimeBuffersLost) + u64::from(p.LogBuffersLost),
        }
    }
}

/// The loss counters of the session's final properties.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Loss {
    events: u64,
    buffers: u64,
}

/// The real-time loss notices the consumer saw.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Notices {
    events: u64,
    buffers: u64,
}

/// The larger of the two counts on each side: the session's counters and the notices describe the
/// same losses seen from two ends, so adding them would count one loss twice, and taking only one
/// could hide the other.
fn combine(loss: Loss, notices: Notices) -> Stats {
    Stats {
        events_lost: loss.events.max(notices.events),
        buffers_lost: loss.buffers.max(notices.buffers),
    }
}

// ---- the session ----

/// How a stop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stopped {
    /// Stopped by this call; the final counters.
    Counted(Loss),
    /// Stopped by this call (`ERROR_MORE_DATA` is returned after the stop), counters unreadable.
    Uncounted(Win32Error),
    /// There was no session of the name any more: someone else stopped it.
    Gone,
}

/// Everything a session's callbacks, its [`Stopper`]s and the [`Session`] share. In an `Arc`, so the
/// callback context (`ctx`) keeps one address for as long as anyone holds the session, whatever moves.
struct Shared {
    /// The session name, NUL-terminated.
    name: Vec<u16>,
    /// What the callbacks reach through `Context` / `UserContext` (atomics only: the callbacks never
    /// take `state`'s lock).
    ctx: Ctx,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The consuming handle from `OpenTraceW`, until it is closed.
    consumer: Option<u64>,
    /// Set by the first stop that ended the session; later stops return it unchanged.
    stopped: Option<Stopped>,
    /// A stop failed at some point: whatever a later stop counts, the watch was cut short.
    cut_short: bool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stops the session by name once. A stop that fails otherwise (the session may still run) is not
    /// remembered as a stop, so a later one (the `Drop`) tries again; it marks the watch cut short,
    /// tells the buffer callback to end `ProcessTrace` (`abort`), and, when a callback has shown that
    /// `ProcessTrace` is running, closes the consumer so it returns even if no buffer comes.
    fn stop(&self) -> Result<Stopped, Win32Error> {
        let mut state = self.lock();
        if let Some(done) = state.stopped {
            return Ok(done);
        }
        let mut props = PropsBuf::new(NAME_ROOM, FILE_ROOM);
        // SAFETY: a null handle with a NUL-terminated name selects the session by name; `props` is a
        // zeroed properties buffer whose `Wnode.BufferSize` and offsets describe its own allocation.
        let rc = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                self.name.as_ptr(),
                props.as_mut_ptr(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        let done = match rc {
            0 => Stopped::Counted(props.loss()),
            ERROR_MORE_DATA => Stopped::Uncounted(Win32Error(rc)),
            ERROR_WMI_INSTANCE_NOT_FOUND => Stopped::Gone,
            _ => {
                state.cut_short = true;
                self.ctx.abort.store(true, Ordering::SeqCst);
                // `inside` is set by a callback (so `ProcessTrace` was entered) and cleared by `run`
                // under this lock after `ProcessTrace` returned; while it is set, `run` has not yet
                // taken the handle, so closing it here is the only close and cannot race a later
                // `ProcessTrace` on it.
                if self.ctx.inside.load(Ordering::SeqCst) {
                    if let Some(consumer) = state.consumer.take() {
                        self.ctx.cancel_asked.store(true, Ordering::Relaxed);
                        close_trace(consumer);
                    }
                }
                return Err(Win32Error(rc));
            }
        };
        state.stopped = Some(done);
        Ok(done)
    }
}

fn close_trace(consumer: u64) {
    // SAFETY: `consumer` came from `OpenTraceW` and is closed once (it was taken out of `State`).
    // `ERROR_CTX_CLOSE_PENDING` (a `ProcessTrace` still running returns after its buffered events) is
    // the expected answer from another thread and needs nothing more.
    unsafe { CloseTrace(PROCESSTRACE_HANDLE { Value: consumer }) };
}

/// The callbacks' view of the session. Atomics only, so it can be shared with the [`Stopper`]s and the
/// session can be started on one thread and run on another.
#[derive(Default)]
struct Ctx {
    /// During `ProcessTrace` only: points to `run`'s `&mut dyn FnMut(&RawEvent<'_>)`.
    sink: AtomicPtr<c_void>,
    /// Set by any callback: `ProcessTrace` is running. Cleared by `run` (under the lock) after it
    /// returned.
    inside: AtomicBool,
    /// A callback panicked: deliver nothing more and end `ProcessTrace` at the end of the buffer.
    panicked: AtomicBool,
    /// A stop failed: end `ProcessTrace` at the end of the buffer.
    abort: AtomicBool,
    /// This module asked `ProcessTrace` to end early (buffer callback `FALSE`, or the close of a failed
    /// stop), so `ERROR_CANCELLED` from it is expected.
    cancel_asked: AtomicBool,
    notices_events: AtomicU64,
    notices_buffers: AtomicU64,
}

/// The sink as `run` hands it to the callbacks.
type Sink<'s> = &'s mut dyn FnMut(&RawEvent<'_>);

impl Ctx {
    fn notices(&self) -> Notices {
        Notices {
            events: self.notices_events.load(Ordering::Relaxed),
            buffers: self.notices_buffers.load(Ordering::Relaxed),
        }
    }

    /// Hands one record to the sink, or counts it when it is a loss notice.
    fn deliver(&self, record: &EVENT_RECORD) {
        let header = &record.EventHeader;
        let provider = Guid::from_win(&header.ProviderId);
        let descriptor = &header.EventDescriptor;
        if provider == RT_LOST_EVENT_CLASS {
            let counter = match descriptor.Opcode {
                RT_LOST_BUFFER_TYPE | RT_LOST_FILE_TYPE => &self.notices_buffers,
                _ => &self.notices_events,
            };
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let sink = self.sink.load(Ordering::Acquire);
        if sink.is_null() {
            return;
        }
        let len = usize::from(record.UserDataLength);
        let payload: &[u8] = if record.UserData.is_null() || len == 0 {
            &[]
        } else {
            // SAFETY: ETW guarantees `UserDataLength` readable bytes at `UserData` for the duration of
            // this callback; the slice does not outlive it (`RawEvent<'_>` is borrowed by the sink call).
            unsafe { std::slice::from_raw_parts(record.UserData as *const u8, len) }
        };
        let event = RawEvent {
            provider,
            id: descriptor.Id,
            version: descriptor.Version,
            opcode: descriptor.Opcode,
            pid: header.ProcessId,
            tid: header.ThreadId,
            time: header.TimeStamp as u64,
            pointer_size: pointer_size(header.Flags),
            payload,
        };
        // SAFETY: `sink` is non-null only while `run` is inside `ProcessTrace` on this very thread, and
        // then points to `run`'s local `Sink`, which outlives that call; callbacks never run in parallel,
        // so this is the only reference to it for the call's duration.
        let sink = unsafe { &mut *(sink as *mut Sink<'_>) };
        sink(&event);
    }
}

fn pointer_size(flags: u16) -> u8 {
    let flags = u32::from(flags);
    if flags & EVENT_HEADER_FLAG_64_BIT_HEADER != 0 {
        8
    } else if flags & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
        4
    } else {
        0
    }
}

/// `EventRecordCallback`. Never unwinds: a panic is caught and recorded.
///
/// A record without a context cannot be delivered or counted; it cannot happen (every record carries
/// the `Context` given to `OpenTraceW`), and if it did, the buffer callback, which sees the same null
/// `Context`, ends `ProcessTrace` and `run` reports the watch cut short.
unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: ETW passes a record valid for the duration of this call.
    let record = unsafe { &*record };
    let ctx = record.UserContext as *const Ctx;
    if ctx.is_null() {
        return;
    }
    // SAFETY: `UserContext` is the `Context` given to `OpenTraceW`: the `Ctx` inside the session's
    // `Arc<Shared>`, which the `Session` holds until after the consumer is closed and `ProcessTrace`
    // has returned.
    let ctx = unsafe { &*ctx };
    ctx.inside.store(true, Ordering::SeqCst);
    if ctx.panicked.load(Ordering::Relaxed) || ctx.abort.load(Ordering::SeqCst) {
        return;
    }
    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| ctx.deliver(record))) {
        ctx.panicked.store(true, Ordering::Relaxed);
        // Not dropped: a payload whose own drop panics would unwind into ETW and abort the broker.
        // A few bytes, once per session.
        mem::forget(payload);
    }
}

/// `BufferCallback`: `TRUE` (go on) unless a callback panicked or a stop failed, then `FALSE`, which
/// makes `ProcessTrace` return (`ERROR_CANCELLED`). Without a logfile or a context nothing can be
/// delivered or counted, so it answers `FALSE` too, without marking the cancel as asked for: `run`
/// then reports the watch cut short.
unsafe extern "system" fn on_buffer(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if logfile.is_null() {
        return 0;
    }
    // SAFETY: ETW passes its copy of the logfile structure, valid for this call; `Context` is the
    // session's `Ctx` (see `on_event`).
    let ctx = unsafe { (*logfile).Context } as *const Ctx;
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: as in `on_event`.
    let ctx = unsafe { &*ctx };
    ctx.inside.store(true, Ordering::SeqCst);
    if ctx.panicked.load(Ordering::Relaxed) || ctx.abort.load(Ordering::SeqCst) {
        ctx.cancel_asked.store(true, Ordering::Relaxed);
        0
    } else {
        1
    }
}

/// A running real-time session. Dropping it stops the session and closes the consumer.
pub struct Session {
    shared: Arc<Shared>,
}

/// Stops a [`Session`] from any thread; cheap to clone. Stopping twice, or after the session ended, does
/// nothing more.
#[derive(Clone)]
pub struct Stopper {
    shared: Arc<Shared>,
}

impl fmt::Debug for Stopper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stopper").finish_non_exhaustive()
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl Stopper {
    /// Stops the session. `Ok` once the session no longer runs, whoever ended it. An error means it may
    /// still run; [`Session::run`] is told to end anyway and then answers [`EtwError::CutShort`].
    pub fn stop(&self) -> Result<(), EtwError> {
        self.shared
            .stop()
            .map(|_| ())
            .map_err(|err| EtwError::Win32 {
                call: "ControlTraceW",
                err,
            })
    }
}

/// Starts real-time session `name` with `providers` enabled. `name` must pass [`is_session_name`]; a
/// session of that name already running is [`EtwError::AlreadyExists`] and left alone. Needs an
/// administrator's token (`ERROR_ACCESS_DENIED` otherwise); enables no privilege.
///
/// On any failure after `StartTraceW` succeeded, the session is stopped again before this returns.
pub fn start(name: &str, providers: &[Provider], config: &Config) -> Result<Session, EtwError> {
    let id = session_id(name).ok_or_else(|| EtwError::InvalidName(name.to_owned()))?;
    config.validate()?;
    if providers.is_empty() {
        return Err(EtwError::InvalidConfig("no provider"));
    }
    let wide_name = wide(name);
    let mut props = PropsBuf::for_start(&wide_name[..wide_name.len() - 1], Guid(id), config);
    let mut control = CONTROLTRACE_HANDLE::default();
    // SAFETY: `control` is writable; the name is NUL-terminated; `props` is a properties buffer whose
    // `Wnode.BufferSize` is its allocation and whose name room holds the same name (`for_start`).
    let rc = unsafe { StartTraceW(&mut control, wide_name.as_ptr(), props.as_mut_ptr()) };
    match rc {
        0 => {}
        ERROR_ALREADY_EXISTS => return Err(EtwError::AlreadyExists(name.to_owned())),
        _ => return Err(EtwError::win32("StartTraceW", rc)),
    }
    // From here on, dropping `session` on an error path stops the session.
    let session = Session {
        shared: Arc::new(Shared {
            name: wide_name,
            ctx: Ctx::default(),
            state: Mutex::new(State::default()),
        }),
    };
    session.open_consumer()?;
    for provider in providers {
        let guid = provider.guid.to_win();
        // SAFETY: `control` is the handle `StartTraceW` just returned for this session; `guid` lives for
        // the call; no enable parameters. A wait, not 0 (asynchronous): the uninstaller starts right
        // after this returns, and an enable still pending then would miss its first events unseen.
        // `ERROR_TIMEOUT` is therefore a failure like any other.
        let rc = unsafe {
            EnableTraceEx2(
                control,
                &guid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                provider.level,
                provider.keywords,
                0,
                ENABLE_TIMEOUT_MS,
                ptr::null(),
            )
        };
        if rc != 0 {
            return Err(EtwError::win32("EnableTraceEx2", rc));
        }
    }
    Ok(session)
}

impl Session {
    /// Opens the real-time consumer, with the callbacks and the shared context.
    fn open_consumer(&self) -> Result<(), EtwError> {
        // SAFETY: all-zero is a valid EVENT_TRACE_LOGFILEW (pointers null, callbacks `None`).
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { mem::zeroed() };
        logfile.LoggerName = self.shared.name.as_ptr() as *mut u16;
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);
        logfile.BufferCallback = Some(on_buffer);
        logfile.Context = &self.shared.ctx as *const Ctx as *mut c_void;
        // SAFETY: `logfile` is fully initialised and lives for the call (`OpenTraceW` copies it into
        // the consumer it opens). The context it names is in `self.shared`, which outlives the consumer
        // (closed in `run` or `Drop`).
        let handle = unsafe { OpenTraceW(&mut logfile) };
        if handle.Value == INVALID_PROCESSTRACE_HANDLE {
            return Err(EtwError::Win32 {
                call: "OpenTraceW",
                err: Win32Error::last(),
            });
        }
        self.shared.lock().consumer = Some(handle.Value);
        Ok(())
    }

    /// A handle that stops this session from any thread.
    pub fn stopper(&self) -> Stopper {
        Stopper {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Delivers every event to `sink` until the session is stopped (by a [`Stopper`]), then stops it if
    /// it still runs and returns what Windows dropped. Blocks; call it on the session's own thread.
    ///
    /// Fails, after stopping the session, when the sink panicked ([`EtwError::SinkPanicked`]), the
    /// watch was cut short ([`EtwError::CutShort`]), `ProcessTrace` failed, another process stopped
    /// the session ([`EtwError::StoppedElsewhere`]) or the final counters could not be read
    /// ([`EtwError::StatsUnavailable`]): in each case the events delivered may be incomplete and the
    /// losses are not known.
    pub fn run(self, sink: &mut dyn FnMut(&RawEvent<'_>)) -> Result<Stats, EtwError> {
        let ctx = &self.shared.ctx;
        // Copied, not taken: only a failed stop on another thread may take it, and only while a
        // callback has shown `ProcessTrace` is running (see `Shared::stop`), so it is still open here.
        // A stop that already failed makes the watch cut short: skip `ProcessTrace` (which could wait
        // for a buffer that never comes) and answer `CutShort` at once.
        let consumer = {
            let state = self.shared.lock();
            if state.cut_short {
                None
            } else {
                state.consumer
            }
        };
        let ran = match consumer {
            Some(consumer) => {
                let mut sink: Sink<'_> = sink;
                ctx.sink
                    .store(&mut sink as *mut Sink<'_> as *mut c_void, Ordering::Release);
                let handle = PROCESSTRACE_HANDLE { Value: consumer };
                // SAFETY: one consuming handle from `OpenTraceW`, open (see above); no time bounds. The
                // callbacks run on this thread inside this call only, and reach `self.shared.ctx` and
                // the local `sink`, both of which outlive it.
                let rc = unsafe { ProcessTrace(&handle, 1, ptr::null(), ptr::null()) };
                ctx.sink.store(ptr::null_mut(), Ordering::Release);
                Some(rc)
            }
            None => None,
        };
        let taken = {
            let mut state = self.shared.lock();
            ctx.inside.store(false, Ordering::SeqCst);
            state.consumer.take()
        };
        if let Some(consumer) = taken {
            close_trace(consumer);
        }
        let stopped = self.shared.stop();
        let cut_short = self.shared.lock().cut_short;
        outcome(&Ending {
            panicked: ctx.panicked.load(Ordering::Relaxed),
            cut_short,
            ran,
            cancel_asked: ctx.cancel_asked.load(Ordering::Relaxed),
            stopped,
            notices: ctx.notices(),
        })
    }
}

/// What `run` knows when `ProcessTrace` is over and the session stopped.
#[derive(Debug, Clone, Copy)]
struct Ending {
    panicked: bool,
    cut_short: bool,
    /// `ProcessTrace`'s answer; `None` when there was no consumer to run.
    ran: Option<u32>,
    cancel_asked: bool,
    stopped: Result<Stopped, Win32Error>,
    notices: Notices,
}

/// `run`'s answer. `Ok` only for a watch that ran to a stop of ours with readable counters and was
/// never cut short.
fn outcome(end: &Ending) -> Result<Stats, EtwError> {
    if end.panicked {
        return Err(EtwError::SinkPanicked);
    }
    if end.cut_short {
        return Err(EtwError::CutShort);
    }
    match end.ran {
        None => return Err(EtwError::CutShort),
        Some(0) => {}
        Some(ERROR_CANCELLED) if end.cancel_asked => {}
        Some(ERROR_CANCELLED) => return Err(EtwError::CutShort),
        Some(rc) => return Err(EtwError::win32("ProcessTrace", rc)),
    }
    match end.stopped {
        Ok(Stopped::Counted(loss)) => Ok(combine(loss, end.notices)),
        Ok(Stopped::Uncounted(err)) => Err(EtwError::StatsUnavailable(err)),
        Ok(Stopped::Gone) => Err(EtwError::StoppedElsewhere),
        Err(err) => Err(EtwError::Win32 {
            call: "ControlTraceW",
            err,
        }),
    }
}

impl Drop for Session {
    /// Closes the consumer and stops the session if `run` did not. After `run`, both are no-ops; before
    /// it, no `ProcessTrace` is running (it runs only inside `run`, which owns the session), so no
    /// callback runs once the consumer is closed.
    fn drop(&mut self) {
        let taken = self.shared.lock().consumer.take();
        if let Some(consumer) = taken {
            close_trace(consumer);
        }
        let _ = self.shared.stop();
    }
}

// ---- the sweep ----

/// What one `QueryAllTracesW` answer means for the listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListStep {
    /// Every session was listed.
    Done,
    /// More sessions than the array held: ask again with this many.
    Retry(u32),
    /// The names read are not all there are, and asking again will not help.
    Incomplete,
    /// Nothing usable.
    Failed,
}

/// Reads `QueryAllTracesW`'s answer `rc` for an array of `count` that reported `found` sessions, on
/// attempt `attempt` (0-based) of [`QUERY_ATTEMPTS`], `had_partial` when an earlier attempt read names.
fn list_step(rc: u32, found: u32, count: u32, attempt: u32, had_partial: bool) -> ListStep {
    match rc {
        0 => ListStep::Done,
        ERROR_MORE_DATA
            if found > count && count < QUERY_SESSIONS_MAX && attempt + 1 < QUERY_ATTEMPTS =>
        {
            ListStep::Retry(found.min(QUERY_SESSIONS_MAX))
        }
        ERROR_MORE_DATA => ListStep::Incomplete,
        _ if had_partial => ListStep::Incomplete,
        _ => ListStep::Failed,
    }
}

/// How often [`sessions_named`] asks (a session may start between two calls).
const QUERY_ATTEMPTS: u32 = 3;

/// The names of the running sessions that start with `prefix` (exact, case-sensitive), as
/// `QueryAllTracesW` lists them. Read-only.
///
/// When not every session could be listed (more sessions than this Windows build lets one call return;
/// a larger array is refused with `ERROR_INVALID_PARAMETER` on builds capped at 64), the answer is
/// [`EtwError::ListIncomplete`] with the matching names that were read, never a short `Ok`.
///
/// The broker's sweep skips a listed name that [`stop_named`] refuses (a name with the prefix but not
/// the exact form is not one this module made). Because the list can be incomplete, M5-BROKER also
/// keeps the name of each session before starting it and calls [`stop_named`] on it at its next start
/// (DECISIONS 2026-12-02, M5-ETW review).
pub fn sessions_named(prefix: &str) -> Result<Vec<String>, EtwError> {
    let mut count = QUERY_SESSIONS;
    let mut partial: Option<Vec<String>> = None;
    for attempt in 0..QUERY_ATTEMPTS {
        let mut bufs: Vec<PropsBuf> = (0..count)
            .map(|_| PropsBuf::new(NAME_ROOM, FILE_ROOM))
            .collect();
        let mut ptrs: Vec<*mut EVENT_TRACE_PROPERTIES> =
            bufs.iter_mut().map(PropsBuf::as_mut_ptr).collect();
        let mut found = 0u32;
        // SAFETY: `ptrs` holds `count` pointers to distinct properties buffers, each sized and with its
        // offsets set by `PropsBuf::new`; `found` is writable. The buffers outlive the call.
        let rc = unsafe { QueryAllTracesW(ptrs.as_mut_ptr(), count, &mut found) };
        let filled = found.min(count) as usize;
        let names = || {
            bufs[..filled]
                .iter()
                .filter_map(PropsBuf::logger_name)
                .filter(|n| n.starts_with(prefix))
                .collect::<Vec<_>>()
        };
        match list_step(rc, found, count, attempt, partial.is_some()) {
            ListStep::Done => return Ok(names()),
            ListStep::Retry(next) => {
                partial = Some(names());
                count = next;
            }
            ListStep::Incomplete => {
                let names = if rc == ERROR_MORE_DATA {
                    names()
                } else {
                    partial.unwrap_or_default()
                };
                return Err(EtwError::ListIncomplete(names));
            }
            ListStep::Failed => return Err(EtwError::win32("QueryAllTracesW", rc)),
        }
    }
    Err(EtwError::ListIncomplete(partial.unwrap_or_default()))
}

/// Stops the session `name`, which must pass [`is_session_name`] (no other session can be named here).
/// `Ok` when it was stopped or did not exist (any more).
pub fn stop_named(name: &str) -> Result<(), EtwError> {
    if !is_session_name(name) {
        return Err(EtwError::InvalidName(name.to_owned()));
    }
    let wide_name = wide(name);
    let mut props = PropsBuf::new(NAME_ROOM, FILE_ROOM);
    // SAFETY: as in `Shared::stop`.
    let rc = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            wide_name.as_ptr(),
            props.as_mut_ptr(),
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    match rc {
        // `ERROR_MORE_DATA` comes after the session was stopped (ControlTraceW's documentation).
        0 | ERROR_MORE_DATA | ERROR_WMI_INSTANCE_NOT_FOUND => Ok(()),
        _ => Err(EtwError::win32("ControlTraceW", rc)),
    }
}

// ---- drive letters ----

/// Each drive letter whose device is a `\Device\…` name, as `(device, "X:")`, for example
/// `("\Device\HarddiskVolume3", "C:")`, in letter order. A letter whose target is anything else (a
/// `subst` path, `\??\…`) or cannot be read is left out. Read with the caller's DOS device map: the
/// global letters plus the caller's own logon session's.
///
/// A caller mapping a kernel path must match the device as a whole path component: the path is the
/// device exactly or the device followed by `\`. A bare prefix test would map
/// `\Device\HarddiskVolume10\x` through `\Device\HarddiskVolume1`.
pub fn device_map() -> Vec<(String, String)> {
    // SAFETY: no arguments; returns a bit mask.
    let drives = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u8 {
        if drives & (1 << i) == 0 {
            continue;
        }
        let letter = format!("{}:", char::from(b'A' + i));
        if let Some(device) = query_dos_device(&letter) {
            if device.starts_with(r"\Device\") {
                out.push((device, letter));
            }
        }
    }
    out
}

/// The first target of DOS device `name` (`QueryDosDeviceW`), growing the buffer up to 32,768 units.
fn query_dos_device(name: &str) -> Option<String> {
    let wide_name = wide(name);
    let mut cap = 1024usize;
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: NUL-terminated name; `buf` holds `cap` writable units.
        let n = unsafe { QueryDosDeviceW(wide_name.as_ptr(), buf.as_mut_ptr(), cap as u32) };
        if n == 0 {
            if Win32Error::last().0 == ERROR_INSUFFICIENT_BUFFER && cap < 32_768 {
                cap *= 4;
                continue;
            }
            return None;
        }
        let filled = &buf[..(n as usize).min(cap)];
        let end = filled.iter().position(|&c| c == 0).unwrap_or(filled.len());
        return String::from_utf16(&filled[..end])
            .ok()
            .filter(|s| !s.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Diagnostics::Etw::EVENT_HEADER_FLAG_CLASSIC_HEADER;

    const NAME: &str = "PurgeTrace-0123456789abcdef0123456789abcdef";

    fn bytes(p: &PropsBuf) -> Vec<u8> {
        p.buf.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// The structure is the 120 bytes of evntrace.h on x64, and the members ETW reads sit where the
    /// header puts them (checked through the raw bytes, not the Rust field names).
    #[test]
    fn etw_props_layout_matches_evntrace_h() {
        assert_eq!(PROPS_HEAD, 120);
        let config = Config::default();
        let name: Vec<u16> = NAME.encode_utf16().collect();
        let p = PropsBuf::for_start(&name, Guid(0x0123456789abcdef0123456789abcdef), &config);
        let b = bytes(&p);
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        // WNODE_HEADER: BufferSize @0, Guid @24, ClientContext @40, Flags @44.
        assert_eq!(u32_at(0) as usize, b.len());
        assert_eq!(&b[24..28], &0x01234567u32.to_le_bytes());
        assert_eq!(&b[28..30], &0x89abu16.to_le_bytes());
        assert_eq!(&b[30..32], &0xcdefu16.to_le_bytes());
        assert_eq!(&b[32..40], &0x0123456789abcdefu64.to_be_bytes());
        assert_eq!(u32_at(40), CLOCK_QPC);
        assert_eq!(u32_at(44), WNODE_FLAG_TRACED_GUID);
        // BufferSize @48, MinimumBuffers @52, MaximumBuffers @56, MaximumFileSize @60,
        // LogFileMode @64, FlushTimer @68, EnableFlags @72.
        assert_eq!(u32_at(48), 64);
        assert_eq!(u32_at(52), 64);
        assert_eq!(u32_at(56), 256);
        assert_eq!(u32_at(60), 0);
        assert_eq!(u32_at(64), EVENT_TRACE_REAL_TIME_MODE);
        assert_eq!(u32_at(68), 1);
        assert_eq!(
            u32_at(72),
            0,
            "EnableFlags is for the NT Kernel Logger only"
        );
        // LogFileNameOffset @112 (no log file), LoggerNameOffset @116.
        assert_eq!(u32_at(112), 0);
        assert_eq!(u32_at(116), 120);
        // The name, NUL-terminated, right after the structure, inside the buffer.
        let name_bytes: Vec<u8> = name
            .iter()
            .chain(std::iter::once(&0))
            .flat_map(|c| c.to_le_bytes())
            .collect();
        assert_eq!(&b[120..120 + name_bytes.len()], &name_bytes[..]);
        assert!(120 + name_bytes.len() <= b.len());
        assert_eq!(p.logger_name().as_deref(), Some(NAME));
        assert_eq!(p.buf.as_ptr() as usize % 8, 0);
    }

    /// A buffer for ETW to fill has the name room and then the file room, all inside `BufferSize`.
    #[test]
    fn etw_props_query_buffer_rooms() {
        let p = PropsBuf::new(NAME_ROOM, FILE_ROOM);
        let props = p.props();
        let total = props.Wnode.BufferSize as usize;
        assert_eq!(total, p.buf.len() * 8);
        assert_eq!(total, 120 + 2 * (NAME_ROOM + FILE_ROOM));
        assert_eq!(props.LoggerNameOffset as usize, 120);
        assert_eq!(props.LogFileNameOffset as usize, 120 + 2 * NAME_ROOM);
        assert_eq!(props.Wnode.Flags, 0);
        // Odd rooms round the allocation up to whole u64s, and BufferSize says so.
        let odd = PropsBuf::new(3, 0);
        assert_eq!(odd.props().Wnode.BufferSize as usize, odd.buf.len() * 8);
        assert!(odd.props().Wnode.BufferSize as usize >= 120 + 6);
        assert_eq!(odd.props().LogFileNameOffset, 0);
    }

    /// The name read back never leaves the allocation: a bad offset or a missing NUL is `None`.
    #[test]
    fn etw_props_logger_name_is_bounded() {
        let mut p = PropsBuf::new(4, 0);
        let at = PROPS_HEAD / 2;
        let len = p.units().len();
        // No NUL anywhere after the offset.
        for u in &mut p.units_mut()[at..len] {
            *u = u16::from(b'A');
        }
        assert_eq!(p.logger_name(), None);
        p.units_mut()[len - 1] = 0;
        assert_eq!(p.logger_name().map(|n| n.len()), Some(len - 1 - at));
        for bad in [0u32, 119, 121, (len * 2) as u32, u32::MAX] {
            p.props_mut().LoggerNameOffset = bad;
            assert_eq!(p.logger_name(), None, "offset {bad}");
        }
        // Invalid UTF-16 (a lone surrogate) is `None`, not a lossy name.
        p.props_mut().LoggerNameOffset = 120;
        p.units_mut()[at] = 0xD800;
        p.units_mut()[at + 1] = 0;
        assert_eq!(p.logger_name(), None);
    }

    #[test]
    fn etw_name_rules() {
        assert!(is_session_name(NAME));
        assert_eq!(session_id(NAME), Some(0x0123456789abcdef0123456789abcdef));
        assert_eq!(
            session_name(0),
            "PurgeTrace-00000000000000000000000000000000"
        );
        assert!(is_session_name(&session_name(u128::MAX)));
        assert_eq!(session_id(&session_name(42)), Some(42));
        for bad in [
            "",
            "PurgeTrace-",
            "PurgeTrace-0123456789abcdef0123456789abcde",
            "PurgeTrace-0123456789abcdef0123456789abcdef0",
            "PurgeTrace-0123456789ABCDEF0123456789abcdef",
            "PurgeTrace-0123456789abcdef0123456789abcdeg",
            "PurgeTrace-+123456789abcdef0123456789abcdef",
            "PurgeTrace-0123456789abcdef0123456789abcde\0",
            "purgetrace-0123456789abcdef0123456789abcdef",
            "Purge-0123456789abcdef0123456789abcdef",
            " PurgeTrace-0123456789abcdef0123456789abcdef",
            "PurgeTrace-0123456789abcdef0123456789abcdef ",
            "PurgeTrace-０123456789abcdef0123456789abcde",
            "NT Kernel Logger",
            "EventLog-System",
        ] {
            assert!(!is_session_name(bad), "{bad:?}");
            assert_eq!(
                stop_named(bad),
                Err(EtwError::InvalidName(bad.to_owned())),
                "{bad:?} must be refused before any Win32 call"
            );
            let refused = start(bad, &[KERNEL_FILE], &Config::default());
            assert!(matches!(refused, Err(EtwError::InvalidName(_))), "{bad:?}");
        }
    }

    #[test]
    fn etw_new_session_names_are_valid_and_fresh() {
        let a = new_session_name().unwrap();
        let b = new_session_name().unwrap();
        assert!(is_session_name(&a), "{a}");
        assert!(is_session_name(&b), "{b}");
        assert_ne!(a, b);
    }

    /// An invalid configuration is refused before any Win32 call (the name is valid, so only the
    /// configuration check stands between the test and `StartTraceW`).
    #[test]
    fn etw_config_rules() {
        assert_eq!(Config::default().validate(), Ok(()));
        let d = Config::default();
        for bad in [
            Config { buffer_kb: 0, ..d },
            Config {
                buffer_kb: 1025,
                ..d
            },
            Config {
                min_buffers: 0,
                ..d
            },
            Config {
                min_buffers: 257,
                ..d
            },
            Config {
                buffer_kb: 1024,
                max_buffers: 65,
                ..d
            },
            Config { flush_secs: 0, ..d },
            Config {
                flush_secs: 61,
                ..d
            },
        ] {
            assert!(
                matches!(bad.validate(), Err(EtwError::InvalidConfig(_))),
                "{bad:?}"
            );
            assert!(matches!(
                start(NAME, &[KERNEL_FILE], &bad),
                Err(EtwError::InvalidConfig(_))
            ));
        }
        assert!(matches!(
            start(NAME, &[], &d),
            Err(EtwError::InvalidConfig(_))
        ));
        let edge = Config {
            buffer_kb: 1024,
            min_buffers: 1,
            max_buffers: 64,
            flush_secs: 60,
        };
        assert_eq!(edge.validate(), Ok(()));
    }

    #[test]
    fn etw_guid_round_trip_and_text() {
        let g = KERNEL_FILE.guid;
        assert_eq!(g.to_string(), "{edd08927-9cc4-4e65-b970-c2560fb5c289}");
        assert_eq!(Guid::from_win(&g.to_win()), g);
        let w = KERNEL_PROCESS.guid.to_win();
        assert_eq!(
            (w.data1, w.data2, w.data3, w.data4),
            (
                0x22fb2cd6,
                0x0e7b,
                0x422b,
                [0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16]
            )
        );
        assert_eq!(
            KERNEL_REGISTRY.guid.to_string(),
            "{70eb4f03-c1de-4f73-a051-33d13d5413bd}"
        );
        assert_eq!(
            RT_LOST_EVENT_CLASS.to_string(),
            "{6a399ae0-4bc6-4de9-870b-3657f8947e7e}"
        );
    }

    /// The providers and masks of M5_PLAN §2.2.
    #[test]
    fn etw_plan_providers() {
        assert_eq!(KERNEL_PROCESS.keywords, 0x10);
        assert_eq!(KERNEL_FILE.keywords, 0x10 | 0x400 | 0x800 | 0x1000);
        assert_eq!(KERNEL_REGISTRY.keywords, 0x7201);
        assert_eq!(
            KERNEL_REGISTRY.keywords & 0x100,
            0,
            "SetValueKey carries value data (T2)"
        );
        for p in [KERNEL_PROCESS, KERNEL_FILE, KERNEL_REGISTRY] {
            assert_eq!(p.level, 5);
        }
    }

    #[test]
    fn etw_stats_take_the_larger_count_per_side() {
        let s = combine(
            Loss {
                events: 3,
                buffers: 0,
            },
            Notices {
                events: 1,
                buffers: 2,
            },
        );
        assert_eq!(
            s,
            Stats {
                events_lost: 3,
                buffers_lost: 2
            }
        );
        assert_eq!(
            combine(Loss::default(), Notices::default()),
            Stats::default()
        );
    }

    #[test]
    fn etw_props_loss_counters() {
        let mut p = PropsBuf::new(1, 0);
        let props = p.props_mut();
        props.EventsLost = 37;
        props.RealTimeBuffersLost = 2;
        props.LogBuffersLost = 1;
        // EventsLost @88, LogBuffersLost @96, RealTimeBuffersLost @100 (evntrace.h on x64).
        let b = bytes(&p);
        assert_eq!(&b[88..92], &37u32.to_le_bytes());
        assert_eq!(&b[96..100], &1u32.to_le_bytes());
        assert_eq!(&b[100..104], &2u32.to_le_bytes());
        assert_eq!(
            p.loss(),
            Loss {
                events: 37,
                buffers: 3
            }
        );
    }

    #[test]
    fn etw_too_many_sessions() {
        assert!(EtwError::win32("StartTraceW", ERROR_NO_SYSTEM_RESOURCES).is_too_many_sessions());
        assert!(!EtwError::win32("StartTraceW", 5).is_too_many_sessions());
        assert!(
            !EtwError::win32("EnableTraceEx2", ERROR_NO_SYSTEM_RESOURCES).is_too_many_sessions()
        );
    }

    // ---- the callbacks, driven without ETW ----

    /// A fake record as ETW would pass it, with `ctx` as `UserContext`.
    fn record(ctx: &Ctx, provider: Guid, opcode: u8, flags: u32, payload: &[u8]) -> EVENT_RECORD {
        let mut r = EVENT_RECORD::default();
        r.EventHeader.ProviderId = provider.to_win();
        r.EventHeader.EventDescriptor.Id = 30;
        r.EventHeader.EventDescriptor.Version = 2;
        r.EventHeader.EventDescriptor.Opcode = opcode;
        r.EventHeader.ProcessId = 4242;
        r.EventHeader.ThreadId = 7;
        r.EventHeader.TimeStamp = 133_000_000_000_000_000;
        r.EventHeader.Flags = flags as u16;
        r.UserData = payload.as_ptr() as *mut c_void;
        r.UserDataLength = payload.len() as u16;
        r.UserContext = ctx as *const Ctx as *mut c_void;
        r
    }

    /// Runs `f` with `sink` installed in `ctx` the way `run` installs it.
    fn with_sink(ctx: &Ctx, sink: &mut dyn FnMut(&RawEvent<'_>), f: impl FnOnce()) {
        let mut sink: Sink<'_> = sink;
        ctx.sink
            .store(&mut sink as *mut Sink<'_> as *mut c_void, Ordering::Release);
        f();
        ctx.sink.store(ptr::null_mut(), Ordering::Release);
    }

    fn buffer_callback(ctx: &Ctx) -> u32 {
        // SAFETY: all-zero is a valid EVENT_TRACE_LOGFILEW.
        let mut lf: EVENT_TRACE_LOGFILEW = unsafe { mem::zeroed() };
        lf.Context = ctx as *const Ctx as *mut c_void;
        // SAFETY: a valid logfile whose Context is a live Ctx.
        unsafe { on_buffer(&mut lf) }
    }

    #[test]
    fn etw_callback_hands_the_record_through() {
        let ctx = Ctx::default();
        let payload = [1u8, 2, 3, 4, 5];
        let mut seen = Vec::new();
        let mut sink = |e: &RawEvent<'_>| {
            seen.push((
                e.provider,
                e.id,
                e.version,
                e.opcode,
                e.pid,
                e.tid,
                e.time,
                e.pointer_size,
                e.payload.to_vec(),
            ))
        };
        let mut r64 = record(
            &ctx,
            KERNEL_FILE.guid,
            0,
            EVENT_HEADER_FLAG_64_BIT_HEADER,
            &payload,
        );
        let mut r32 = record(
            &ctx,
            KERNEL_FILE.guid,
            0,
            EVENT_HEADER_FLAG_32_BIT_HEADER,
            &[],
        );
        let mut r0 = record(
            &ctx,
            KERNEL_FILE.guid,
            0,
            EVENT_HEADER_FLAG_CLASSIC_HEADER,
            &[],
        );
        r0.UserData = ptr::null_mut();
        r0.UserDataLength = 9; // a null pointer with a length is still an empty payload
        with_sink(&ctx, &mut sink, || {
            // SAFETY: valid records whose UserContext is a live Ctx.
            unsafe {
                on_event(&mut r64);
                on_event(&mut r32);
                on_event(&mut r0);
                on_event(ptr::null_mut());
            }
        });
        assert_eq!(seen.len(), 3);
        assert_eq!(
            seen[0],
            (
                KERNEL_FILE.guid,
                30,
                2,
                0,
                4242,
                7,
                133_000_000_000_000_000,
                8,
                payload.to_vec()
            )
        );
        assert_eq!(seen[1].7, 4);
        assert_eq!(seen[2].7, 0);
        assert!(seen[2].8.is_empty());
        assert_eq!(buffer_callback(&ctx), 1);
    }

    /// Outside `run` (no sink installed) and without a context, events are dropped, not delivered.
    #[test]
    fn etw_callback_without_sink_or_context_drops() {
        let ctx = Ctx::default();
        let mut r = record(&ctx, KERNEL_FILE.guid, 0, 0, &[1]);
        // SAFETY: a valid record whose UserContext is a live Ctx, then one with none.
        unsafe {
            on_event(&mut r);
            r.UserContext = ptr::null_mut();
            on_event(&mut r);
        }
        assert_eq!(ctx.notices(), Notices::default());
        // SAFETY: a null logfile is answered without a dereference.
        assert_eq!(unsafe { on_buffer(ptr::null_mut()) }, 0);
        // A logfile without a context ends `ProcessTrace` without marking the cancel as asked for.
        // SAFETY: all-zero is a valid EVENT_TRACE_LOGFILEW; its null Context is never dereferenced.
        let mut lf: EVENT_TRACE_LOGFILEW = unsafe { mem::zeroed() };
        // SAFETY: as above.
        assert_eq!(unsafe { on_buffer(&mut lf) }, 0);
        assert!(!ctx.cancel_asked.load(Ordering::Relaxed));
    }

    /// A panic in the sink is caught: nothing after it is delivered, the buffer callback ends
    /// `ProcessTrace`, and the panic does not cross the callback.
    #[test]
    fn etw_callback_catches_a_panic_and_stops() {
        let ctx = Ctx::default();
        let mut calls = 0;
        let mut sink = |e: &RawEvent<'_>| {
            calls += 1;
            if e.payload == [0xFF] {
                panic!("hostile payload");
            }
        };
        let mut ok = record(&ctx, KERNEL_FILE.guid, 0, 0, &[1]);
        let mut bad = record(&ctx, KERNEL_FILE.guid, 0, 0, &[0xFF]);
        let mut after = record(&ctx, KERNEL_FILE.guid, 0, 0, &[2]);
        with_sink(&ctx, &mut sink, || {
            // SAFETY: valid records whose UserContext is a live Ctx.
            unsafe {
                on_event(&mut ok);
                assert_eq!(buffer_callback(&ctx), 1);
                on_event(&mut bad);
                on_event(&mut after);
                on_event(&mut ok);
            }
        });
        assert_eq!(calls, 2);
        assert!(ctx.panicked.load(Ordering::Relaxed));
        assert_eq!(buffer_callback(&ctx), 0);
    }

    /// Real-time loss notices are counted (buffer and file notices as buffers) and never reach the sink.
    #[test]
    fn etw_callback_counts_loss_notices() {
        let ctx = Ctx::default();
        let mut delivered = 0;
        let mut sink = |_: &RawEvent<'_>| delivered += 1;
        let mut lost_event = record(&ctx, RT_LOST_EVENT_CLASS, 32, 0, &[]);
        let mut lost_buffer = record(&ctx, RT_LOST_EVENT_CLASS, 33, 0, &[]);
        let mut lost_file = record(&ctx, RT_LOST_EVENT_CLASS, 34, 0, &[]);
        with_sink(&ctx, &mut sink, || {
            // SAFETY: valid records whose UserContext is a live Ctx.
            unsafe {
                on_event(&mut lost_event);
                on_event(&mut lost_event);
                on_event(&mut lost_buffer);
                on_event(&mut lost_file);
            }
        });
        assert_eq!(delivered, 0);
        assert_eq!(
            ctx.notices(),
            Notices {
                events: 2,
                buffers: 2
            }
        );
        assert_eq!(
            combine(Loss::default(), ctx.notices()),
            Stats {
                events_lost: 2,
                buffers_lost: 2
            }
        );
    }

    /// A failed stop's `abort` ends `ProcessTrace` at the next buffer, delivers nothing more, and marks
    /// the cancel as this module's; any callback marks `ProcessTrace` as entered.
    #[test]
    fn etw_callback_abort_ends_processing() {
        let ctx = Ctx::default();
        let mut delivered = 0;
        let mut sink = |_: &RawEvent<'_>| delivered += 1;
        let mut r = record(&ctx, KERNEL_FILE.guid, 0, 0, &[1]);
        assert!(!ctx.inside.load(Ordering::Relaxed));
        with_sink(&ctx, &mut sink, || {
            // SAFETY: a valid record whose UserContext is a live Ctx.
            unsafe { on_event(&mut r) };
            assert!(ctx.inside.load(Ordering::Relaxed));
            assert_eq!(buffer_callback(&ctx), 1);
            assert!(!ctx.cancel_asked.load(Ordering::Relaxed));
            ctx.abort.store(true, Ordering::Relaxed);
            // SAFETY: as above.
            unsafe { on_event(&mut r) };
            assert_eq!(buffer_callback(&ctx), 0);
        });
        assert_eq!(delivered, 1);
        assert!(ctx.cancel_asked.load(Ordering::Relaxed));
    }

    fn ending(stopped: Result<Stopped, Win32Error>) -> Ending {
        Ending {
            panicked: false,
            cut_short: false,
            ran: Some(0),
            cancel_asked: false,
            stopped,
            notices: Notices::default(),
        }
    }

    /// `run` answers `Ok` only for a watch that ran to a stop of ours with readable counters and was
    /// never cut short (review S1): a failed stop, a cancel this module did not ask for, or no
    /// consumer is `CutShort` even when a later stop counted zero losses.
    #[test]
    fn etw_run_outcome_never_hides_a_cut_short_watch() {
        let counted = Ok(Stopped::Counted(Loss {
            events: 0,
            buffers: 0,
        }));
        assert_eq!(outcome(&ending(counted)), Ok(Stats::default()));
        let lossy = Ok(Stopped::Counted(Loss {
            events: 5,
            buffers: 1,
        }));
        assert_eq!(
            outcome(&ending(lossy)),
            Ok(Stats {
                events_lost: 5,
                buffers_lost: 1
            })
        );
        let cases: [(Ending, EtwError); 9] = [
            (
                Ending {
                    cut_short: true,
                    ..ending(counted)
                },
                EtwError::CutShort,
            ),
            (
                Ending {
                    ran: None,
                    ..ending(counted)
                },
                EtwError::CutShort,
            ),
            (
                Ending {
                    ran: Some(ERROR_CANCELLED),
                    ..ending(counted)
                },
                EtwError::CutShort,
            ),
            (
                Ending {
                    ran: Some(ERROR_CANCELLED),
                    cancel_asked: true,
                    cut_short: true,
                    ..ending(counted)
                },
                EtwError::CutShort,
            ),
            (
                Ending {
                    panicked: true,
                    ran: Some(ERROR_CANCELLED),
                    cancel_asked: true,
                    ..ending(counted)
                },
                EtwError::SinkPanicked,
            ),
            (
                Ending {
                    ran: Some(5),
                    ..ending(counted)
                },
                EtwError::win32("ProcessTrace", 5),
            ),
            (ending(Ok(Stopped::Gone)), EtwError::StoppedElsewhere),
            (
                ending(Ok(Stopped::Uncounted(Win32Error(ERROR_MORE_DATA)))),
                EtwError::StatsUnavailable(Win32Error(ERROR_MORE_DATA)),
            ),
            (
                ending(Err(Win32Error(5))),
                EtwError::win32("ControlTraceW", 5),
            ),
        ];
        for (end, want) in cases {
            assert_eq!(outcome(&end), Err(want), "{end:?}");
        }
        // A cancel this module asked for, without a cut short or panic, is not itself an error (it
        // cannot happen alone today, since every reason to ask also sets one of them).
        assert_eq!(
            outcome(&Ending {
                ran: Some(ERROR_CANCELLED),
                cancel_asked: true,
                ..ending(counted)
            }),
            Ok(Stats::default())
        );
    }

    /// The listing never answers a short `Ok` (review S3).
    #[test]
    fn etw_list_steps() {
        assert_eq!(list_step(0, 3, 64, 0, false), ListStep::Done);
        assert_eq!(
            list_step(ERROR_MORE_DATA, 70, 64, 0, false),
            ListStep::Retry(70)
        );
        assert_eq!(
            list_step(ERROR_MORE_DATA, 5000, 64, 0, false),
            ListStep::Retry(QUERY_SESSIONS_MAX)
        );
        // The array was big enough but the answer still says more: retrying will not help.
        assert_eq!(
            list_step(ERROR_MORE_DATA, 64, 64, 0, false),
            ListStep::Incomplete
        );
        assert_eq!(
            list_step(ERROR_MORE_DATA, 80, 70, QUERY_ATTEMPTS - 1, true),
            ListStep::Incomplete
        );
        // A build capped at 64 refuses the larger array: incomplete, not `Ok`.
        assert_eq!(list_step(87, 0, 70, 1, true), ListStep::Incomplete);
        assert_eq!(list_step(5, 0, 64, 0, false), ListStep::Failed);
    }

    #[test]
    fn etw_stopper_is_send_and_clone_and_session_is_send() {
        fn send<T: Send>() {}
        fn sync<T: Sync>() {}
        fn clone<T: Clone>() {}
        send::<Stopper>();
        sync::<Stopper>();
        clone::<Stopper>();
        send::<Session>();
    }

    /// Read-only and unelevated: the system drive maps from a `\Device\` name.
    #[test]
    fn etw_device_map_has_the_system_drive() {
        let map = device_map();
        let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        let hit = map
            .iter()
            .find(|(_, letter)| letter.eq_ignore_ascii_case(&system));
        let (device, _) = hit.unwrap_or_else(|| panic!("{system} not in {map:?}"));
        assert!(device.starts_with(r"\Device\"), "{device}");
        assert!(
            map.iter()
                .all(|(d, l)| d.starts_with(r"\Device\") && l.len() == 2 && l.ends_with(':'))
        );
    }
}

/// Live tests: each starts a real ETW session, which needs an administrator's token. Never run on the
/// dev PC (Claude Code runs unelevated there, M5_PLAN §7); the one VM run after 1.0 runs them
/// elevated with `cargo test -p purge-win --features etw -- --ignored --test-threads=1`.
///
/// Checked by hand in the same VM run (no test can open a second consumer through this API): while
/// `etw_live_sees_own_file_create` runs, attach a second real-time consumer to the session (for
/// example `tracerpt -rt <name>`) and confirm ours still receives every event: a second consumer must
/// not take events away from ours.
#[cfg(test)]
mod live {
    use super::*;
    use std::time::Duration;

    fn name() -> String {
        new_session_name().unwrap()
    }

    /// The session sees this process create a new file, through the real-time consumer, and the stop
    /// from another thread ends `run` with readable counters.
    #[test]
    #[ignore = "starts a real ETW session: needs elevation; VM only (M5_PLAN §3)"]
    fn etw_live_sees_own_file_create() {
        let session = start(
            &name(),
            &[KERNEL_PROCESS, KERNEL_FILE, KERNEL_REGISTRY],
            &Config::default(),
        )
        .unwrap();
        let stopper = session.stopper();
        let me = std::process::id();
        let worker = std::thread::spawn(move || {
            let mut mine = 0u64;
            let mut file_create = 0u64;
            let stats = session.run(&mut |e| {
                if e.pid == me {
                    mine += 1;
                    if e.provider == KERNEL_FILE.guid && e.id == 30 {
                        file_create += 1;
                    }
                }
            });
            (stats, mine, file_create)
        });
        std::thread::sleep(Duration::from_millis(500));
        let dir = std::env::temp_dir().join(format!("purge-etw-live-{me}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("new.txt"), b"x").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        std::thread::sleep(Duration::from_secs(2));
        stopper.stop().unwrap();
        stopper.stop().unwrap();
        let (stats, mine, file_create) = worker.join().unwrap();
        let stats = stats.unwrap();
        eprintln!("stats {stats:?}, own events {mine}, CreateNewFile {file_create}");
        assert!(mine > 0);
        assert!(file_create > 0);
    }

    /// Dropping a session that never ran stops it; a second start of a running name is refused and
    /// leaves the first alone.
    #[test]
    #[ignore = "starts a real ETW session: needs elevation; VM only (M5_PLAN §3)"]
    fn etw_live_drop_stops_and_same_name_refused() {
        let n = name();
        let session = start(&n, &[KERNEL_PROCESS], &Config::default()).unwrap();
        assert_eq!(
            start(&n, &[KERNEL_PROCESS], &Config::default()).unwrap_err(),
            EtwError::AlreadyExists(n.clone())
        );
        assert!(sessions_named(SESSION_PREFIX).unwrap().contains(&n));
        drop(session);
        assert!(!sessions_named(SESSION_PREFIX).unwrap().contains(&n));
    }

    /// A session left behind (its `Session` forgotten, as when the broker dies) is listed by the sweep
    /// and stopped by name; stopping it again is `Ok`.
    #[test]
    #[ignore = "starts a real ETW session: needs elevation; VM only (M5_PLAN §3)"]
    fn etw_live_sweep_stops_a_stale_session() {
        let n = name();
        let session = start(&n, &[KERNEL_PROCESS], &Config::default()).unwrap();
        std::mem::forget(session);
        assert!(sessions_named(SESSION_PREFIX).unwrap().contains(&n));
        stop_named(&n).unwrap();
        stop_named(&n).unwrap();
        assert!(!sessions_named(SESSION_PREFIX).unwrap().contains(&n));
    }

    /// A panicking sink stops the session and `run` says so.
    #[test]
    #[ignore = "starts a real ETW session: needs elevation; VM only (M5_PLAN §3)"]
    fn etw_live_sink_panic_stops_the_session() {
        let n = name();
        let session = start(&n, &[KERNEL_PROCESS, KERNEL_FILE], &Config::default()).unwrap();
        let worker = std::thread::spawn(move || session.run(&mut |_| panic!("sink")));
        let dir = std::env::temp_dir().join(format!("purge-etw-panic-{}", std::process::id()));
        for _ in 0..20 {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("x.txt"), b"x").unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(worker.join().unwrap(), Err(EtwError::SinkPanicked));
        assert!(!sessions_named(SESSION_PREFIX).unwrap().contains(&n));
    }

    /// A session stopped before `run` is called still lets `run` return (promptly, with an answer
    /// either way), so the broker's join after a failed start cannot hang.
    #[test]
    #[ignore = "starts a real ETW session: needs elevation; VM only (M5_PLAN §3)"]
    fn etw_live_stop_before_run_returns() {
        let session = start(&name(), &[KERNEL_PROCESS], &Config::default()).unwrap();
        session.stopper().stop().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(session.run(&mut |_| {}));
        });
        let answer = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        eprintln!("run after stop: {answer:?}");
    }

    /// A session stopped by another hand (the sweep, here) ends `run` with `StoppedElsewhere`, never
    /// with zero losses.
    #[test]
    #[ignore = "starts a real ETW session: needs elevation; VM only (M5_PLAN §3)"]
    fn etw_live_stopped_elsewhere_is_not_zero_losses() {
        let n = name();
        let session = start(&n, &[KERNEL_PROCESS], &Config::default()).unwrap();
        let worker = std::thread::spawn(move || session.run(&mut |_| {}));
        std::thread::sleep(Duration::from_millis(500));
        stop_named(&n).unwrap();
        assert_eq!(worker.join().unwrap(), Err(EtwError::StoppedElsewhere));
    }
}
