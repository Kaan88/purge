//! The medium engine's `--stdio` server (M3_DESIGN.md §6.3, package M3-STDIO).
//!
//! The server answers the Read and UserRun methods of the method table over newline-delimited
//! JSON-RPC on stdin/stdout. It starts no scan and no harvest and writes nothing outside
//! `%LOCALAPPDATA%\Purge`; the only file it writes there is the stored program list that
//! `inventory.changes` compares against (with the programs `inventory.forget` named).
//!
//! # Cancellation
//!
//! [`serve`] reads lines on one thread and runs requests on the calling thread. A `$/cancel` reaches
//! the server while a cancellable request runs (the reader thread records it in [`Cancellation`]),
//! and the request's loops stop at the next batch. A cancel for a method the table marks
//! non-cancellable is refused: it changes nothing. [`serve_stdio`] is the same over the process's
//! stdin and stdout.
//!
//! # Extension points
//!
//! `programs.icons` ([`icons`], M3-ICONS) and `uninstall.route` / `uninstall.run_user`
//! ([`uninstall`], M3-RUNNER) are served here from the inventory the server already keeps;
//! `kb.list` ([`kb`], M4) from the knowledge packs compiled in. They can also be replaced or wrapped through [`Extension`]: a server built with one or more extensions
//! offers every decoded request to them first.

pub mod icons;
pub mod kb;
pub mod uninstall;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use purge_inventory::runner::{GraceControl, LiveHost, ProcessHost, RunOptions};
use purge_model::cap::cap_bytes;
use purge_model::exec::session::{SessionIndex, SessionSummary};
use purge_model::{InventoryDoc, InventoryEntry, ProgramId};
use purge_rpc::error::{ErrorData, ErrorObject, IdKind};
use purge_rpc::frame::{FrameError, FrameReader, FrameWriter, RequestId, Response};
use purge_rpc::methods::{
    HistoryIndex, IconsParams, InventoryChanges, MediumHello, ProgramDetails, ProgramParams,
    ProgramPatch, ProgramRef, ProgramRow, ProgramSize, ProgramsBatch, ProgramsParams,
    ProgramsPatch, RunUserParams, ServerNotification, SizeReady, Started, StdioCall,
    StopWaitResult, VolumeCap,
};
use purge_rpc::sets::{OUT_LIMIT, STDIO_IN_LIMIT, Transport};
use purge_rpc::table::{self, CallSet, Dispatcher, Notify, Routed};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::pipeline::{self, Settings, Sources};

/// How many raw ARP rows one `programs.batch` line carries.
const ROWS_PER_BATCH: usize = 50;
/// How many patches one `programs.patch` line carries.
const PATCHES_PER_BATCH: usize = 500;
/// How many sizes one `size.ready` line carries.
const SIZES_PER_BATCH: usize = 256;
/// Where the last program list is stored, under the local data directory.
const STORED_LIST_FILE: &str = "inventory.json";
/// The schema id of [`StoredList`].
const STORED_LIST_SCHEMA: &str = "purge.inventory-list/1";
/// The largest session index the medium server reads (`index.json` is 64 MiB for purge-exec too).
const MAX_INDEX_BYTES: u64 = 64 << 20;
/// The deepest folder walk `programs.sizes` makes under one install root.
const SIZE_WALK_DEPTH: usize = 32;

/// An optional handler for methods another package owns.
///
/// [`Server::call`] offers every decoded call to each extension in turn; the first `Some` is the
/// answer. An extension matches on [`StdioCall::method`] and returns `None` for methods it does not
/// handle. Notifications go through `notify`.
pub trait Extension: Send {
    /// Handles `call`, or returns `None`.
    fn call(
        &mut self,
        id: RequestId,
        call: &StdioCall,
        notify: &mut dyn Notify,
    ) -> Option<Result<Value, ErrorObject>>;
}

/// One program entry in [`StoredList`].
///
/// Extends [`ProgramRef`] with optional `publisher` and `upgrade_code` fields so `inventory.changes`
/// can tell an in-place update (new MSI ProductCode, same UpgradeCode or same publisher + display
/// name) from a removal outside Purge. Older stored lists without those fields still load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredProgram {
    program_id: ProgramId,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upgrade_code: Option<String>,
}

impl StoredProgram {
    fn from_entry(entry: &InventoryEntry) -> Self {
        Self {
            program_id: entry.program_id.clone(),
            name: entry.display_name.clone(),
            publisher: entry.publisher.clone(),
            upgrade_code: entry.upgrade_code.clone(),
        }
    }

    fn as_ref(&self) -> ProgramRef {
        ProgramRef {
            program_id: self.program_id.clone(),
            name: self.name.clone(),
        }
    }
}

/// The `programs.list` file `inventory.changes` compares against, under `%LOCALAPPDATA%\Purge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredList {
    /// Always [`STORED_LIST_SCHEMA`].
    schema: String,
    /// The programs as the last `programs.list` sent them.
    programs: Vec<StoredProgram>,
    /// Programs Purge has dealt with (`inventory.forget`): it uninstalled them, or the user checked or
    /// dismissed them. `inventory.changes` never lists them as gone. An id leaves the set when the
    /// program is installed again or the stored list no longer has it (see [`compare`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    handled: Vec<ProgramId>,
}

impl StoredList {
    fn empty() -> Self {
        Self {
            schema: STORED_LIST_SCHEMA.to_owned(),
            programs: Vec::new(),
            handled: Vec::new(),
        }
    }
}

const NIL_GUID: &str = "{00000000-0000-0000-0000-000000000000}";

/// Normalizes a braced `{8-4-4-4-12}` or unbraced `8-4-4-4-12` GUID to upper-case braced form.
fn canonical_guid(raw: &str) -> Option<String> {
    let s = raw.trim();
    let inner = match s.as_bytes() {
        [b'{', .., b'}'] => &s[1..s.len() - 1],
        _ => s,
    };
    let bytes = inner.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let dash_pos = [8, 13, 18, 23];
    if !dash_pos.iter().all(|&i| bytes[i] == b'-') {
        return None;
    }
    let hex_ranges = [(0..8), (9..13), (14..18), (19..23), (24..36)];
    if !hex_ranges
        .iter()
        .all(|r| bytes[r.clone()].iter().all(u8::is_ascii_hexdigit))
    {
        return None;
    }
    Some(format!("{{{}}}", inner.to_ascii_uppercase()))
}

/// Returns the canonical upper-case braced `{GUID}` when `code` is a valid non-nil GUID.
fn valid_upgrade_guid(code: Option<&str>) -> Option<String> {
    let guid = canonical_guid(code?)?;
    (guid != NIL_GUID).then_some(guid)
}

fn normalized_raw_upgrade_code(code: Option<&str>) -> Option<String> {
    let trimmed = code?.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(canonical_guid(trimmed).unwrap_or_else(|| trimmed.to_ascii_uppercase()))
}

fn normalized_publisher(publisher: Option<&str>) -> Option<String> {
    let trimmed = publisher?.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_lowercase())
}

fn same_scope(a: &ProgramId, b: &ProgramId) -> bool {
    if a.view() != b.view() {
        return false;
    }
    match (a.hive_sid(), b.hive_sid()) {
        (None, None) => true,
        (Some(sa), Some(sb)) => sa.eq_ignore_ascii_case(sb),
        _ => false,
    }
}

/// If `raw` is a 3+ part version token (e.g. `10.0.404`, `14.51.36247`, `21.0.13+9`, `v2.4.0`),
/// returns its major number (e.g. `"10"`, `"14"`, `"21"`, `"2"`).
///
/// Keeping the major number prevents cross-major pairing (e.g. `.NET 8.0.x` vs `10.0.x`) while
/// still allowing same-major minor bumps (e.g. Visual C++ `14.51.x` -> `14.52.x`) to pair on
/// legacy stored lists. Same-major 3-part side-by-side lines (e.g. `Python 3.12.1` vs `3.13.0`)
/// rely on their distinct MSI/Burn upgrade codes to block pairing in pass 2; 2-part tokens (e.g.
/// `Python 3.12` vs `3.13` or `USB 3.0` vs `2.0`) are left intact.
fn version_token_major(raw: &str) -> Option<&str> {
    let s = raw.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | ':'));
    let s = match s.as_bytes() {
        [b'v' | b'V', next, ..] if next.is_ascii_digit() => &s[1..],
        _ => s,
    };
    let mut parts = s.split('.');
    let first = parts.next()?;
    let second = parts.next()?;
    let third = parts.next()?;
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let valid_tail = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'))
    };
    if !second.as_bytes().first().is_some_and(u8::is_ascii_digit) || !valid_tail(second) {
        return None;
    }
    if !valid_tail(third) {
        return None;
    }
    if !parts.all(valid_tail) {
        return None;
    }
    Some(first)
}

fn is_separator_token(raw: &str) -> bool {
    matches!(raw, "-" | "–" | "—" | "/" | "|")
}

fn normalized_display_name(name: &str) -> Option<String> {
    let tokens: Vec<String> = name
        .split_whitespace()
        .filter(|tok| !is_separator_token(tok))
        .map(|tok| {
            if let Some(major) = version_token_major(tok) {
                major.to_owned()
            } else {
                tok.to_lowercase()
            }
        })
        .collect();
    (!tokens.is_empty()).then(|| tokens.join(" "))
}

struct PreparedCandidate<'a> {
    program: &'a StoredProgram,
    upgrade_guid: Option<String>,
    raw_upgrade_code: Option<String>,
    publisher: Option<String>,
    normalized_name: Option<String>,
}

impl<'a> PreparedCandidate<'a> {
    fn new(program: &'a StoredProgram) -> Self {
        Self {
            program,
            upgrade_guid: valid_upgrade_guid(program.upgrade_code.as_deref()),
            raw_upgrade_code: normalized_raw_upgrade_code(program.upgrade_code.as_deref()),
            publisher: normalized_publisher(program.publisher.as_deref()),
            normalized_name: normalized_display_name(&program.name),
        }
    }

    fn has_conflicting_upgrade_code(&self, other: &Self) -> bool {
        matches!(
            (&self.raw_upgrade_code, &other.raw_upgrade_code),
            (Some(a), Some(b)) if a != b
        )
    }
}

/// `inventory.changes` of `current` against `stored`, and the handled ids still worth keeping: those
/// the stored list still has and the inventory does not (a list stored later from rows read before the
/// uninstall ended still masks them; once a list without them is stored, or the program is back, the
/// id goes).
///
/// A stored entry that disappeared while a matching successor appeared in the same comparison is an
/// in-place update (for example a Visual Studio or MSI upgrade with a new ProductCode), not a
/// removal outside Purge, and is omitted from `disappeared`. Matching is deterministic and
/// one-to-one within the same hive/view scope:
/// 1. Same valid non-nil MSI/Burn `upgrade_code` GUID.
/// 2. Exact publisher match + same normalized display name (keeping major versions) with no
///    conflicting upgrade codes.
/// 3. Missing-publisher fallback (for legacy stored lists without `publisher`) + same normalized
///    display name with no conflicting upgrade codes.
fn compare(
    stored: Option<&StoredList>,
    current: &[StoredProgram],
) -> (InventoryChanges, Vec<ProgramId>) {
    let Some(list) = stored else {
        return (
            InventoryChanges {
                disappeared: Vec::new(),
                appeared: Vec::new(),
            },
            Vec::new(),
        );
    };
    let present = |id: &ProgramId| current.iter().any(|c| &c.program_id == id);
    let mut gone_candidates: Vec<PreparedCandidate<'_>> = list
        .programs
        .iter()
        .filter(|p| !present(&p.program_id) && !list.handled.contains(&p.program_id))
        .map(PreparedCandidate::new)
        .collect();
    let appeared_raw: Vec<&StoredProgram> = current
        .iter()
        .filter(|p| !list.programs.iter().any(|s| s.program_id == p.program_id))
        .collect();
    let mut appeared_candidates: Vec<PreparedCandidate<'_>> = appeared_raw
        .iter()
        .copied()
        .map(PreparedCandidate::new)
        .collect();

    // Sort deterministically by program_id so registry enumeration order cannot change pairing.
    gone_candidates.sort_by(|a, b| a.program.program_id.cmp(&b.program.program_id));
    appeared_candidates.sort_by(|a, b| a.program.program_id.cmp(&b.program.program_id));

    let mut matched_gone = vec![false; gone_candidates.len()];
    let mut matched_appeared = vec![false; appeared_candidates.len()];

    // Pass 1: same valid non-nil MSI/Burn UpgradeCode within the same scope.
    for (gi, gone) in gone_candidates.iter().enumerate() {
        let Some(gone_code) = gone.upgrade_guid.as_deref() else {
            continue;
        };
        if let Some(ai) = appeared_candidates
            .iter()
            .enumerate()
            .find_map(|(ai, app)| {
                (!matched_appeared[ai]
                    && same_scope(&gone.program.program_id, &app.program.program_id)
                    && app.upgrade_guid.as_deref() == Some(gone_code))
                .then_some(ai)
            })
        {
            matched_gone[gi] = true;
            matched_appeared[ai] = true;
        }
    }

    // Pass 2a: exact publisher match + same normalized display name (no conflicting upgrade codes).
    for (gi, gone) in gone_candidates.iter().enumerate() {
        if matched_gone[gi] {
            continue;
        }
        let (Some(gone_pub), Some(gone_name)) =
            (gone.publisher.as_deref(), gone.normalized_name.as_deref())
        else {
            continue;
        };
        if let Some(ai) = appeared_candidates
            .iter()
            .enumerate()
            .find_map(|(ai, app)| {
                (!matched_appeared[ai]
                    && same_scope(&gone.program.program_id, &app.program.program_id)
                    && !gone.has_conflicting_upgrade_code(app)
                    && app.publisher.as_deref() == Some(gone_pub)
                    && app.normalized_name.as_deref() == Some(gone_name))
                .then_some(ai)
            })
        {
            matched_gone[gi] = true;
            matched_appeared[ai] = true;
        }
    }

    // Pass 2b: missing-publisher fallback (legacy stored lists without publisher).
    for (gi, gone) in gone_candidates.iter().enumerate() {
        if matched_gone[gi] {
            continue;
        }
        let Some(gone_name) = gone.normalized_name.as_deref() else {
            continue;
        };
        if let Some(ai) = appeared_candidates
            .iter()
            .enumerate()
            .find_map(|(ai, app)| {
                (!matched_appeared[ai]
                    && same_scope(&gone.program.program_id, &app.program.program_id)
                    && !gone.has_conflicting_upgrade_code(app)
                    && (gone.publisher.is_none() || app.publisher.is_none())
                    && app.normalized_name.as_deref() == Some(gone_name))
                .then_some(ai)
            })
        {
            matched_gone[gi] = true;
            matched_appeared[ai] = true;
        }
    }

    let disappeared = gone_candidates
        .into_iter()
        .enumerate()
        .filter(|(gi, _)| !matched_gone[*gi])
        .map(|(_, c)| c.program.as_ref())
        .collect();
    let appeared = appeared_raw
        .into_iter()
        .map(StoredProgram::as_ref)
        .collect();
    let kept = list
        .handled
        .iter()
        .filter(|id| !present(id) && list.programs.iter().any(|p| &p.program_id == *id))
        .cloned()
        .collect();
    (
        InventoryChanges {
            disappeared,
            appeared,
        },
        kept,
    )
}

/// The state of one request's cancellation.
#[derive(Debug, Default)]
struct CancelState {
    /// Requests seen on the reader thread, and whether their method is cancellable.
    seen: HashMap<RequestId, bool>,
    /// A pending cancel of a request that has not begun yet.
    pending: HashSet<RequestId>,
    /// The request running now.
    active: Option<Active>,
}

/// The request running now.
#[derive(Debug)]
struct Active {
    /// Its id.
    id: RequestId,
    /// Whether the table lets `$/cancel` stop it.
    cancellable: bool,
    /// Whether a cancel arrived.
    cancelled: bool,
}

/// The cancellation state shared by the reader thread and the request thread.
#[derive(Debug, Clone, Default)]
struct Cancellation {
    state: Arc<Mutex<CancelState>>,
}

impl Cancellation {
    fn lock(&self) -> MutexGuard<'_, CancelState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The reader saw a request line.
    fn seen(&self, id: RequestId, cancellable: bool) {
        self.lock().seen.insert(id, cancellable);
    }

    /// `$/cancel {request}`: stop it if it is cancellable and still runs or waits to begin.
    fn cancel(&self, id: RequestId) {
        let mut state = self.lock();
        if let Some(active) = state.active.as_mut() {
            if active.id == id {
                if active.cancellable {
                    active.cancelled = true;
                }
                return;
            }
        }
        if state.seen.get(&id) == Some(&true) {
            state.pending.insert(id);
        }
    }

    /// A request begins.
    fn begin(&self, id: RequestId, cancellable: bool) {
        let mut state = self.lock();
        let cancelled = cancellable && state.pending.remove(&id);
        state.active = Some(Active {
            id,
            cancellable,
            cancelled,
        });
    }

    /// A request ended.
    fn end(&self, id: RequestId) {
        let mut state = self.lock();
        if state.active.as_ref().is_some_and(|a| a.id == id) {
            state.active = None;
        }
        state.seen.remove(&id);
        state.pending.remove(&id);
    }

    /// Whether the running request was cancelled.
    fn cancelled(&self) -> bool {
        self.lock().active.as_ref().is_some_and(|a| a.cancelled)
    }
}

/// A `programs.list` reply that is already on the wire and still owes its patches.
struct PendingList {
    /// The id of the request the patches belong to.
    id: RequestId,
    /// The programs the reply sent, stored for the next `inventory.changes`.
    programs: Vec<StoredProgram>,
}

/// A server over one machine's sources.
pub struct Server<'a> {
    sources: Sources<'a>,
    settings: Settings,
    /// `%LOCALAPPDATA%\Purge`, where the stored list lives.
    local_data: Option<PathBuf>,
    /// The inventory read for this server, once a request needed it.
    inventory: Option<InventoryDoc>,
    /// A background thread enumerating the inventory; the first request that needs it awaits this.
    warming: Option<Receiver<InventoryDoc>>,
    /// A `programs.list` reply sent without its patches yet.
    pending_list: Option<PendingList>,
    /// Whether a `programs.list` ran: a later one reads the registry again (after an uninstall, or
    /// Refresh list), so the list and the stored file follow the machine.
    listed: bool,
    /// The stored list, or an `inventory.forget`, could not be written, and no list was stored since:
    /// the next one that is says so (`programs.patch` `list_saved`).
    save_failed: bool,
    /// Programs of an `inventory.forget` that could not be written: the next write that works marks them
    /// handled too.
    unsaved_forgets: Vec<ProgramId>,
    /// The Job-object host of `uninstall.run_user` (M3-RUNNER).
    host: Box<dyn ProcessHost + Send>,
    /// How long `uninstall.run_user` waits for its command.
    run_options: RunOptions,
    /// Optional token-level override for tests (`None` reads live token facts).
    #[cfg(test)]
    test_level: Option<uninstall::Level>,
    extensions: Vec<Box<dyn Extension>>,
    cancellation: Cancellation,
    grace_control: Arc<GraceControl>,
}

impl<'a> Server<'a> {
    /// A server over `sources` with `settings`; the stored list is not written when `local_data` is
    /// `None`.
    pub fn new(sources: Sources<'a>, settings: Settings, local_data: Option<PathBuf>) -> Self {
        Self {
            sources,
            settings,
            local_data,
            inventory: None,
            warming: None,
            pending_list: None,
            listed: false,
            save_failed: false,
            unsaved_forgets: Vec::new(),
            host: Box::new(LiveHost::new()),
            run_options: RunOptions::default(),
            #[cfg(test)]
            test_level: None,
            extensions: Vec::new(),
            cancellation: Cancellation::default(),
            grace_control: Arc::new(GraceControl::default()),
        }
    }

    #[cfg(test)]
    fn with_test_runner(
        mut self,
        host: Box<dyn ProcessHost + Send>,
        run_options: RunOptions,
        level: uninstall::Level,
    ) -> Self {
        self.host = host;
        self.run_options = run_options;
        self.test_level = Some(level);
        self
    }

    /// A server of the running machine: the stored list goes to `%LOCALAPPDATA%\Purge`.
    pub fn live(sources: Sources<'a>, settings: Settings) -> Self {
        let local = purge_win::known_folders::known_folder(
            purge_win::known_folders::KnownFolder::LocalAppData,
        )
        .ok()
        .map(|dir| dir.join("Purge"));
        Self::new(sources, settings, local)
    }

    /// Adds a handler for methods another package owns.
    pub fn with_extension(mut self, extension: Box<dyn Extension>) -> Self {
        self.extensions.push(extension);
        self
    }

    /// Takes the inventory a background thread is enumerating, so the first `programs.list` starts
    /// from it without paying for the enumeration on its own thread. `--stdio` starts that thread
    /// before it reads the first request: `engine.hello` is answered while it runs, and the first
    /// batch is no later than it would have been had the enumeration run before the reader.
    fn warm_from(&mut self, inventory: Receiver<InventoryDoc>) {
        self.warming = Some(inventory);
    }

    /// Reads the inventory if this is the first request that needs it, awaiting the background
    /// enumeration when there is one.
    fn load_inventory(&mut self) {
        if self.inventory.is_some() {
            return;
        }
        let warmed = self
            .warming
            .take()
            .and_then(|inventory| inventory.recv().ok());
        self.inventory = Some(warmed.unwrap_or_else(|| pipeline::inventory(self.sources).doc));
    }

    /// The inventory of this machine, read once per server.
    fn inventory(&mut self) -> &InventoryDoc {
        self.load_inventory();
        self.inventory
            .as_ref()
            .expect("the inventory was just loaded")
    }

    fn list(&mut self, id: RequestId, notify: &mut dyn Notify) -> Result<Value, ErrorObject> {
        if std::mem::replace(&mut self.listed, true) {
            self.inventory = None;
        }
        let (rows, programs): (Vec<ProgramRow>, Vec<StoredProgram>) = self
            .inventory()
            .entries
            .iter()
            .map(|entry| (row_of(entry), StoredProgram::from_entry(entry)))
            .unzip();

        let mut sent = 0u32;
        for batch in rows.chunks(ROWS_PER_BATCH) {
            if self.cancellation.cancelled() {
                return serde_json::to_value(Started { count: sent })
                    .map_err(|e| ErrorObject::runtime(e.to_string()));
            }
            notify
                .notify(&ServerNotification::ProgramsBatch(ProgramsBatch {
                    request: id,
                    rows: batch.to_vec(),
                }))
                .map_err(notify_error)?;
            sent += u32::try_from(batch.len()).unwrap_or(u32::MAX);
        }

        // The reply leaves as soon as the raw rows are out: the UI paints its first frame from it, so
        // the patches (whose AppX package enumeration is slow) must not hold it back. [`after_reply`]
        // sends them right after the driver writes the reply.
        self.pending_list = Some(PendingList { id, programs });
        serde_json::to_value(Started { count: sent })
            .map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    /// Sends the patches owed by the `programs.list` reply just written, then stores its rows.
    ///
    /// The request stays active until here, so a `$/cancel` that arrives after the reply still stops
    /// the patches. Patches need the AppX package list, a WinRT enumeration of its own; the store runs
    /// after them, as it did when the reply came last. One more `programs.patch`, without patches, says
    /// when the store failed, or worked again after a failure.
    fn after_reply(&mut self, notify: &mut dyn Notify) -> Result<(), FrameError> {
        let Some(pending) = self.pending_list.take() else {
            return Ok(());
        };
        let patches: Vec<ProgramPatch> = {
            let packages = self.sources.sys.packages().unwrap_or_default();
            self.inventory()
                .entries
                .iter()
                .map(|entry| patch_of(entry, &packages))
                .collect()
        };
        for batch in patches.chunks(PATCHES_PER_BATCH) {
            if self.cancellation.cancelled() {
                break;
            }
            if let Err(error) = notify.notify(&ServerNotification::ProgramsPatch(ProgramsPatch {
                request: pending.id,
                patches: batch.to_vec(),
                list_saved: None,
            })) {
                self.cancellation.end(pending.id);
                return Err(error);
            }
        }
        let mut told = Ok(());
        if !self.cancellation.cancelled() {
            let saved = self.store_list(&pending.programs).is_ok();
            if !saved || self.save_failed {
                told = notify.notify(&ServerNotification::ProgramsPatch(ProgramsPatch {
                    request: pending.id,
                    patches: Vec::new(),
                    list_saved: Some(saved),
                }));
            }
            self.save_failed = !saved;
        }
        self.cancellation.end(pending.id);
        told
    }

    fn get(&mut self, params: ProgramParams) -> Result<Value, ErrorObject> {
        let entry = self.inventory().entry(&params.program_id).ok_or_else(|| {
            ErrorObject::server(ErrorData::Gone {
                id: IdKind::Program,
            })
        })?;
        serde_json::to_value(details_of(entry)).map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    fn sizes(
        &mut self,
        id: RequestId,
        params: ProgramsParams,
        notify: &mut dyn Notify,
    ) -> Result<Value, ErrorObject> {
        let ids = params.program_ids.as_slice();
        let mut sent = 0usize;
        for chunk in ids.chunks(SIZES_PER_BATCH) {
            if self.cancellation.cancelled() {
                break;
            }
            let mut sizes = Vec::with_capacity(chunk.len());
            for program_id in chunk {
                let base = self
                    .inventory()
                    .entry(program_id)
                    .and_then(|entry| entry.install_location.clone());
                let bytes = base
                    .as_deref()
                    .map(|base| dir_bytes(self.sources.fs, base, 0, &self.cancellation));
                sizes.push(ProgramSize {
                    program_id: program_id.clone(),
                    bytes,
                });
            }
            sent += sizes.len();
            notify
                .notify(&ServerNotification::SizeReady(SizeReady {
                    request: id,
                    sizes,
                }))
                .map_err(notify_error)?;
        }
        serde_json::to_value(Started {
            count: u32::try_from(sent).unwrap_or(u32::MAX),
        })
        .map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    fn changes(&mut self) -> Result<Value, ErrorObject> {
        let current: Vec<StoredProgram> = self
            .inventory()
            .entries
            .iter()
            .map(StoredProgram::from_entry)
            .collect();
        let stored = self.read_stored()?;
        let (changes, kept) = compare(stored.as_ref(), &current);
        if let Some(mut list) = stored {
            if list.handled != kept {
                list.handled = kept;
                let _ = self.write_stored(&list);
            }
        }
        serde_json::to_value(changes).map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    /// `inventory.forget`: the UI has dealt with these programs (Purge uninstalled them, or the user
    /// checked them for leftovers or dismissed them). They leave the stored list and join its handled
    /// set, so no later `inventory.changes` reports them as removed outside Purge, even when a list
    /// stored afterwards still has them. A stored file that cannot be read is started again. When the
    /// write fails, the programs are kept for the next one that works.
    fn forget(&mut self, params: &ProgramsParams) -> Result<Value, ErrorObject> {
        let mut list = self
            .read_stored()
            .ok()
            .flatten()
            .unwrap_or_else(StoredList::empty);
        for id in params.program_ids.as_slice() {
            if !self.unsaved_forgets.contains(id) {
                self.unsaved_forgets.push(id.clone());
            }
        }
        for id in &self.unsaved_forgets {
            list.programs.retain(|p| &p.program_id != id);
            if !list.handled.contains(id) {
                list.handled.push(id.clone());
            }
        }
        if let Err(error) = self.write_stored(&list) {
            self.save_failed = true;
            return Err(error);
        }
        self.unsaved_forgets.clear();
        serde_json::to_value(Started {
            count: u32::try_from(params.program_ids.as_slice().len()).unwrap_or(u32::MAX),
        })
        .map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    /// `programs.icons`: the `DisplayIcon` path of each program, or its uninstaller when the entry
    /// names no icon, sent as `icon.batch` lines through [`icons::handle`].
    fn icons(
        &mut self,
        id: RequestId,
        params: &IconsParams,
        notify: &mut dyn Notify,
    ) -> Result<Value, ErrorObject> {
        let env = self.sources.sys.env().unwrap_or_default();
        let programs = InventoryIcons {
            entries: &self.inventory().entries,
            env: &env,
        };
        let count = icons::handle(id, params, &programs, &icons::WindowsIcons, notify)
            .map_err(|e| ErrorObject::runtime(format!("cannot send icon.batch: {e}")))?;
        serde_json::to_value(Started {
            count: u32::try_from(count).unwrap_or(u32::MAX),
        })
        .map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    /// `uninstall.route`: where the uninstaller of `params.program_id` belongs and the commands it
    /// names, from the inventory this server keeps.
    fn route(&mut self, params: &ProgramParams) -> Result<Value, ErrorObject> {
        let sources = self.sources;
        let entry = self
            .inventory()
            .entry(&params.program_id)
            .ok_or_else(|| gone_program(&params.program_id))?;
        let info = uninstall::route_info(entry, sources)?;
        serde_json::to_value(info).map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    /// `uninstall.run_user`: runs a medium-route uninstaller at the engine's own level, if the token
    /// facts of this process and of the shell owner agree ([`uninstall::Level`]).
    fn run_user(
        &mut self,
        id: RequestId,
        params: &RunUserParams,
        notify: &mut dyn Notify,
    ) -> Result<Value, ErrorObject> {
        let sources = self.sources;
        self.load_inventory();
        let entry = self
            .inventory
            .as_ref()
            .and_then(|inventory| inventory.entry(&params.program_id))
            .ok_or_else(|| gone_program(&params.program_id))?;
        #[cfg(test)]
        let level = match &self.test_level {
            Some(level) => level.clone(),
            None => uninstall::Level::live()
                .map_err(|e| ErrorObject::runtime(format!("cannot read the token facts: {e}")))?,
        };
        #[cfg(not(test))]
        let level = uninstall::Level::live()
            .map_err(|e| ErrorObject::runtime(format!("cannot read the token facts: {e}")))?;
        let grace_guard = self.grace_control.begin_run();
        let result = uninstall::handle_run_user_entry_with(
            id,
            params,
            entry,
            sources,
            self.host.as_mut(),
            &level,
            &self.run_options,
            Some(&grace_guard),
            notify,
        )?;
        drop(grace_guard);
        serde_json::to_value(result).map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    fn stop_wait(&self) -> Result<Value, ErrorObject> {
        let stopped = self.grace_control.request_stop();
        serde_json::to_value(StopWaitResult { stopped })
            .map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    fn history(&self) -> Result<Value, ErrorObject> {
        let index = self.read_index()?;
        let mut sessions: Vec<SessionSummary> = index.sessions.clone();
        sessions.reverse();
        let mut volumes: BTreeMap<u64, VolumeCap> = BTreeMap::new();
        for session in &index.sessions {
            for usage in &session.usage {
                volumes.entry(usage.serial).or_insert_with(|| {
                    let root = if usage.root.is_empty() {
                        self.settings
                            .data_root
                            .as_ref()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    } else {
                        usage.root.clone()
                    };
                    let total = if root.is_empty() {
                        0
                    } else {
                        purge_win::fs::volume_total_bytes(Path::new(&root)).unwrap_or(0)
                    };
                    VolumeCap {
                        serial: usage.serial,
                        root,
                        used: index.bytes_on_volume(usage.serial),
                        cap: cap_bytes(total),
                    }
                });
            }
        }
        serde_json::to_value(HistoryIndex {
            sessions,
            volumes: volumes.into_values().collect(),
        })
        .map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    fn read_index(&self) -> Result<SessionIndex, ErrorObject> {
        let Some(root) = self.settings.data_root.as_deref() else {
            return Ok(SessionIndex::default());
        };
        let path = root.join("sessions").join("index.json");
        let text = match std::fs::metadata(&path) {
            Ok(meta) if meta.len() > MAX_INDEX_BYTES => {
                return Err(ErrorObject::runtime(format!(
                    "{} is over the {MAX_INDEX_BYTES}-byte limit",
                    path.display()
                )));
            }
            Ok(_) => std::fs::read_to_string(&path).map_err(|e| {
                ErrorObject::runtime(format!("cannot read {}: {e}", path.display()))
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SessionIndex::default());
            }
            Err(e) => {
                return Err(ErrorObject::runtime(format!(
                    "cannot read {}: {e}",
                    path.display()
                )));
            }
        };
        serde_json::from_str(&text).map_err(|e| {
            ErrorObject::runtime(format!("{} is not a session index: {e}", path.display()))
        })
    }

    fn stored_list_path(&self) -> Option<PathBuf> {
        self.local_data
            .as_ref()
            .map(|dir| dir.join(STORED_LIST_FILE))
    }

    fn read_stored(&self) -> Result<Option<StoredList>, ErrorObject> {
        let Some(path) = self.stored_list_path() else {
            return Ok(None);
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(ErrorObject::runtime(format!(
                    "cannot read {}: {e}",
                    path.display()
                )));
            }
        };
        let list: StoredList = serde_json::from_str(&text).map_err(|e| {
            ErrorObject::runtime(format!(
                "{} is not a stored program list: {e}",
                path.display()
            ))
        })?;
        if list.schema != STORED_LIST_SCHEMA {
            return Err(ErrorObject::runtime(format!(
                "{} has schema {:?}, not {STORED_LIST_SCHEMA:?}",
                path.display(),
                list.schema
            )));
        }
        Ok(Some(list))
    }

    /// Writes the list for the next `inventory.changes`, keeping the handled set and adding the forgets
    /// that could not be written before. A failure is not a
    /// list failure: the file is display-only state, and [`Server::after_reply`] tells the client.
    fn store_list(&mut self, programs: &[StoredProgram]) -> Result<(), ErrorObject> {
        let mut handled = self
            .read_stored()
            .ok()
            .flatten()
            .map(|list| list.handled)
            .unwrap_or_default();
        for id in &self.unsaved_forgets {
            if !handled.contains(id) {
                handled.push(id.clone());
            }
        }
        let list = StoredList {
            schema: STORED_LIST_SCHEMA.to_owned(),
            programs: programs.to_vec(),
            handled,
        };
        self.write_stored(&list)?;
        self.unsaved_forgets.clear();
        Ok(())
    }

    /// Writes `list` to the stored-list file; without a local data directory there is nothing to do.
    fn write_stored(&self, list: &StoredList) -> Result<(), ErrorObject> {
        let Some(path) = self.stored_list_path() else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| {
                ErrorObject::runtime(format!("cannot create {}: {e}", dir.display()))
            })?;
        }
        let text = serde_json::to_string(list).map_err(|e| ErrorObject::runtime(e.to_string()))?;
        crate::cli::output::write_atomic(&path, &text)
            .map_err(|e| ErrorObject::runtime(format!("cannot write {}: {e}", path.display())))
    }

    fn hello(&self) -> Result<Value, ErrorObject> {
        let mut warnings = Vec::new();
        let mut hello = pipeline::hello(self.sources, &self.settings, &mut warnings);
        let facts = purge_win::token::current_process_facts().ok();
        let shell = purge_win::token::shell_owner_facts().ok().flatten();
        if let Some(shell) = &shell {
            if shell.user_sid != hello.user_sid {
                hello.shell_sid = Some(shell.user_sid.clone());
            }
        }
        let elevation_type = facts
            .as_ref()
            .map(|f| elevation_type(f.elevation_type))
            .unwrap_or(purge_rpc::methods::ElevationType::Default);
        let shell_matches = match (&facts, &shell) {
            (Some(own), Some(shell)) => own.same_user_and_elevation(shell),
            _ => false,
        };
        serde_json::to_value(MediumHello {
            hello,
            elevation_type,
            shell_matches,
        })
        .map_err(|e| ErrorObject::runtime(e.to_string()))
    }

    fn call_extensions(
        &mut self,
        id: RequestId,
        call: &StdioCall,
        notify: &mut dyn Notify,
    ) -> Option<Result<Value, ErrorObject>> {
        for extension in &mut self.extensions {
            if let Some(result) = extension.call(id, call, notify) {
                return Some(result);
            }
        }
        None
    }
}

impl Dispatcher for Server<'_> {
    type Call = StdioCall;

    fn call(
        &mut self,
        id: RequestId,
        call: StdioCall,
        notify: &mut dyn Notify,
    ) -> Result<Value, ErrorObject> {
        let cancellable = call.method().spec().cancellable;
        self.cancellation.begin(id, cancellable);
        if self.cancellation.cancelled() {
            self.cancellation.end(id);
            return serde_json::to_value(Started { count: 0 })
                .map_err(|e| ErrorObject::runtime(e.to_string()));
        }
        if let Some(result) = self.call_extensions(id, &call, notify) {
            self.cancellation.end(id);
            return result;
        }
        let result = match call {
            StdioCall::EngineHello(_) => self.hello(),
            StdioCall::ProgramsList(_) => self.list(id, notify),
            StdioCall::ProgramsGet(params) => self.get(params),
            StdioCall::ProgramsSizes(params) => self.sizes(id, params, notify),
            StdioCall::InventoryChanges(_) => self.changes(),
            StdioCall::InventoryForget(params) => self.forget(&params),
            StdioCall::HistoryIndex(_) => self.history(),
            StdioCall::ProgramsIcons(params) => self.icons(id, &params, notify),
            StdioCall::UninstallRoute(params) => self.route(&params),
            StdioCall::UninstallRunUser(params) => self.run_user(id, &params, notify),
            StdioCall::UninstallStopWait(_) => self.stop_wait(),
            StdioCall::KbList(_) => kb::list(),
        };
        // A `programs.list` that sent its reply still owes its patches; it stays cancellable until
        // [`Server::after_reply`] sends them.
        if !self
            .pending_list
            .as_ref()
            .is_some_and(|pending| pending.id == id)
        {
            self.cancellation.end(id);
        }
        result
    }

    fn cancel(&mut self, request: RequestId) {
        self.cancellation.cancel(request);
    }
}

/// `program_id` is no longer in the inventory: the client asked about a program that is gone.
fn gone_program(_program_id: &ProgramId) -> ErrorObject {
    ErrorObject::server(ErrorData::Gone {
        id: IdKind::Program,
    })
}

/// [`icons::ProgramIcons`] over the inventory the server keeps: the entry's `DisplayIcon`, or the
/// executable of its uninstall command (interactive first, quiet second) when it has none.
struct InventoryIcons<'a> {
    entries: &'a [InventoryEntry],
    env: &'a BTreeMap<String, String>,
}

impl icons::ProgramIcons for InventoryIcons<'_> {
    fn display_icon(&self, program_id: &ProgramId) -> Option<String> {
        let entry = self
            .entries
            .iter()
            .find(|entry| &entry.program_id == program_id)?;
        let icon = entry
            .display_icon
            .as_deref()
            .map(str::trim)
            .filter(|icon| !icon.is_empty());
        if let Some(icon) = icon {
            return Some(icon.to_owned());
        }
        let commands = pipeline::uninstall_commands(entry, self.env);
        let exe = commands.command.as_ref().or(commands.quiet.as_ref())?;
        let exe = exe.exe.trim();
        (!exe.is_empty()).then(|| format!("\"{exe}\""))
    }
}

fn notify_error(error: FrameError) -> ErrorObject {
    ErrorObject::runtime(format!("cannot send a notification: {error}"))
}

fn elevation_type(kind: purge_win::token::ElevationType) -> purge_rpc::methods::ElevationType {
    use purge_rpc::methods::ElevationType as Wire;
    match kind {
        purge_win::token::ElevationType::Default => Wire::Default,
        purge_win::token::ElevationType::Full => Wire::Full,
        purge_win::token::ElevationType::Limited => Wire::Limited,
    }
}

fn row_of(entry: &InventoryEntry) -> ProgramRow {
    ProgramRow {
        program_id: entry.program_id.clone(),
        name: entry.display_name.clone(),
        publisher: entry.publisher.clone(),
        version: entry.version.clone(),
        scope: entry.scope,
        size_bytes: None,
        install_time: entry.install_time_evidence.iter().map(|e| e.time).min(),
    }
}

fn details_of(entry: &InventoryEntry) -> ProgramDetails {
    ProgramDetails {
        row: row_of(entry),
        installer: entry.installer_kind,
        writable_by: entry.writable_by,
        install_location: entry.install_location.clone(),
        uninstall_command: entry.uninstall_string.clone(),
        quiet_uninstall_command: entry.quiet_uninstall_string.clone(),
        product_code: entry.product_code.clone(),
    }
}

fn patch_of(entry: &InventoryEntry, packages: &[purge_source::types::PackageInfo]) -> ProgramPatch {
    let appx = entry
        .install_location
        .as_deref()
        .is_some_and(|location| is_appx_location(location, packages));
    ProgramPatch {
        program_id: entry.program_id.clone(),
        installer: Some(entry.installer_kind),
        product_code: entry.product_code.clone(),
        // A Burn bundle is the bundle its own row names; child packages have no ARP row of their own
        // in M3's inventory.
        bundle: (entry.installer_kind == purge_model::InstallerKind::Burn)
            .then(|| entry.program_id.clone()),
        appx: appx.then_some(true),
        system_component: entry.flags.system_component.then_some(true),
        unnamed: (!entry.flags.has_display_name).then_some(true),
        parent_key: entry.flags.parent_key.clone(),
    }
}

fn is_appx_location(location: &str, packages: &[purge_source::types::PackageInfo]) -> bool {
    let location = location.trim_end_matches('\\');
    if location.to_ascii_lowercase().contains("\\windowsapps\\") {
        return true;
    }
    packages.iter().any(|package| {
        package
            .install_location
            .as_deref()
            .is_some_and(|base| under(base.trim_end_matches('\\'), location))
            || package
                .external_location
                .as_deref()
                .is_some_and(|base| under(base.trim_end_matches('\\'), location))
    })
}

/// Whether `path` is `base` or below it, case-insensitively.
fn under(base: &str, path: &str) -> bool {
    if base.is_empty() {
        return false;
    }
    let base = base.to_ascii_lowercase();
    let path = path.to_ascii_lowercase();
    path == base
        || (path.len() > base.len()
            && path.starts_with(&base)
            && path.as_bytes().get(base.len()) == Some(&b'\\'))
}

/// Bytes of the regular files below `base`, never following a reparse point.
fn dir_bytes(
    fs: &dyn purge_source::filesystem::FileSystemSource,
    base: &str,
    depth: usize,
    cancellation: &Cancellation,
) -> u64 {
    if depth > SIZE_WALK_DEPTH || cancellation.cancelled() {
        return 0;
    }
    let Ok(entries) = fs.list_dir(base) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries {
        if cancellation.cancelled() {
            return total;
        }
        if entry.meta.is_dir() {
            if !entry.meta.is_reparse_point() {
                total = total.saturating_add(dir_bytes(
                    fs,
                    &join_path(base, &entry.name),
                    depth + 1,
                    cancellation,
                ));
            }
        } else {
            total = total.saturating_add(entry.meta.size);
        }
    }
    total
}

fn join_path(base: &str, name: &str) -> String {
    if base.ends_with('\\') || base.ends_with('/') {
        format!("{base}{name}")
    } else {
        format!("{base}\\{name}")
    }
}

/// One line the reader thread hands to the request thread.
enum Event {
    /// A decoded request.
    Call(RequestId, StdioCall),
    /// `uninstall.stop_wait`, already applied against the active run's generation on the reader
    /// thread so the reply carries the exact outcome even after the run ends.
    StopWait(RequestId, bool),
    /// A response that needs no handler (an envelope or params error).
    Reply(Response),
    /// The stream ended cleanly.
    Eof,
    /// The stream cannot go on.
    Failed(FrameError),
}

/// Reads lines and hands them to the request thread; `$/cancel` and `uninstall.stop_wait` act on
/// their flags at once while a request runs.
fn read_loop<R: BufRead>(
    reader: R,
    sender: &Sender<Event>,
    cancellation: &Cancellation,
    grace_control: &GraceControl,
) {
    let mut reader = FrameReader::new(reader, STDIO_IN_LIMIT);
    loop {
        match reader.read_line() {
            Ok(Some(line)) => match table::route::<StdioCall>(line) {
                Routed::Call {
                    id,
                    call: StdioCall::UninstallStopWait(_),
                } => {
                    let stopped = grace_control.request_stop();
                    if sender.send(Event::StopWait(id, stopped)).is_err() {
                        return;
                    }
                }
                Routed::Call { id, call } => {
                    cancellation.seen(id, call.method().spec().cancellable);
                    if sender.send(Event::Call(id, call)).is_err() {
                        return;
                    }
                }
                Routed::Cancel { request } => cancellation.cancel(request),
                Routed::Reply(response) => {
                    if sender.send(Event::Reply(response)).is_err() {
                        return;
                    }
                }
                Routed::Ignored => {}
            },
            Ok(None) => {
                let _ = sender.send(Event::Eof);
                return;
            }
            Err(error) => {
                let _ = sender.send(Event::Failed(error));
                return;
            }
        }
    }
}

struct WriterNotify<'a, W: Write> {
    writer: &'a mut FrameWriter<W>,
}

impl<W: Write> Notify for WriterNotify<'_, W> {
    fn notify(&mut self, notification: &ServerNotification) -> Result<(), FrameError> {
        table::write_notification(self.writer, Transport::Stdio, notification)
    }
}

fn drive<W: Write>(
    receiver: Receiver<Event>,
    writer: W,
    server: &mut Server<'_>,
) -> Result<(), FrameError> {
    let mut writer = FrameWriter::new(writer, OUT_LIMIT);
    while let Ok(event) = receiver.recv() {
        match event {
            Event::Call(id, call) => {
                let body = server.call(
                    id,
                    call,
                    &mut WriterNotify {
                        writer: &mut writer,
                    },
                );
                table::write_response(&mut writer, &Response { id: Some(id), body })?;
                // The list's patches follow its reply, never precede it.
                server.after_reply(&mut WriterNotify {
                    writer: &mut writer,
                })?;
            }
            Event::StopWait(id, stopped) => {
                let body = serde_json::to_value(StopWaitResult { stopped })
                    .map_err(|e| ErrorObject::runtime(e.to_string()));
                table::write_response(&mut writer, &Response { id: Some(id), body })?;
            }
            Event::Reply(response) => writer.send(&response)?,
            Event::Eof => return Ok(()),
            Event::Failed(error) => return Err(error),
        }
    }
    Ok(())
}

/// Serves `reader`/`writer` with `server` until the reader ends. The reader runs on another thread so
/// a `$/cancel` can reach a request that is running.
pub fn serve<R: BufRead + Send, W: Write>(
    reader: R,
    writer: W,
    server: &mut Server<'_>,
) -> Result<(), FrameError> {
    std::thread::scope(|scope| {
        let (sender, receiver) = std::sync::mpsc::channel();
        let cancellation = server.cancellation.clone();
        let grace_control = Arc::clone(&server.grace_control);
        scope.spawn(move || read_loop(reader, &sender, &cancellation, &grace_control));
        drive(receiver, writer, server)
    })
}

/// Serves the process's stdin and stdout (the `--stdio` mode), until stdin ends.
pub fn serve_stdio(
    sources: Sources<'_>,
    settings: Settings,
    stdout: &mut dyn Write,
) -> Result<(), FrameError> {
    let mut server = Server::live(sources, settings);
    std::thread::scope(|scope| {
        // The inventory enumeration is slow but independent of the request stream: run it on its own
        // thread now, so `engine.hello` is answered while it runs, and let the first `programs.list`
        // await it (the 50 ms rule is about the request, and its first batch is no later than if the
        // enumeration had run before the reader started).
        let (warm_sender, warm_receiver) = std::sync::mpsc::sync_channel(1);
        scope.spawn(move || {
            let _ = warm_sender.send(pipeline::inventory(sources).doc);
        });
        server.warm_from(warm_receiver);
        let (sender, receiver) = std::sync::mpsc::channel();
        let cancellation = server.cancellation.clone();
        let grace_control = Arc::clone(&server.grace_control);
        scope.spawn(move || {
            let stdin = std::io::stdin();
            read_loop(stdin.lock(), &sender, &cancellation, &grace_control);
        });
        drive(receiver, stdout, &mut server)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cancellable_request_stops_and_a_non_cancellable_one_does_not() {
        let cancel = Cancellation::default();
        cancel.seen(RequestId(1), true);
        cancel.cancel(RequestId(1));
        cancel.begin(RequestId(1), true);
        assert!(cancel.cancelled());
        cancel.end(RequestId(1));

        cancel.seen(RequestId(2), false);
        cancel.cancel(RequestId(2));
        cancel.begin(RequestId(2), false);
        assert!(!cancel.cancelled());
        cancel.end(RequestId(2));

        cancel.begin(RequestId(3), true);
        cancel.cancel(RequestId(3));
        assert!(cancel.cancelled());
        cancel.end(RequestId(3));
        assert!(!cancel.cancelled());
    }

    fn id(key: &str) -> ProgramId {
        ProgramId::machine(purge_model::View::K64, key).unwrap()
    }

    fn program(key: &str) -> StoredProgram {
        StoredProgram {
            program_id: id(key),
            name: key.to_owned(),
            publisher: None,
            upgrade_code: None,
        }
    }

    fn full_program(
        key: &str,
        name: &str,
        publisher: Option<&str>,
        upgrade_code: Option<&str>,
    ) -> StoredProgram {
        StoredProgram {
            program_id: id(key),
            name: name.to_owned(),
            publisher: publisher.map(str::to_owned),
            upgrade_code: upgrade_code.map(str::to_owned),
        }
    }

    fn stored_entries(programs: Vec<StoredProgram>, handled: &[&str]) -> StoredList {
        StoredList {
            schema: STORED_LIST_SCHEMA.to_owned(),
            programs,
            handled: handled.iter().map(|k| id(k)).collect(),
        }
    }

    fn stored(programs: &[&str], handled: &[&str]) -> StoredList {
        stored_entries(programs.iter().map(|k| program(k)).collect(), handled)
    }

    fn gone(changes: &InventoryChanges) -> Vec<String> {
        changes
            .disappeared
            .iter()
            .map(|p| p.program_id.to_string())
            .collect()
    }

    #[test]
    fn a_program_removed_outside_purge_is_listed() {
        let list = stored(&["Kept", "Outside"], &[]);
        let (changes, kept) = compare(Some(&list), &[program("Kept")]);
        assert_eq!(gone(&changes), [id("Outside").to_string()]);
        assert!(changes.appeared.is_empty());
        assert!(kept.is_empty());
    }

    #[test]
    fn a_program_purge_uninstalled_is_not_listed_even_when_a_stale_list_still_has_it() {
        // Purge uninstalled "Mine"; a list stored afterwards from rows read before the uninstall still
        // names it. "Outside" went without Purge and is still reported.
        let list = stored(&["Kept", "Mine", "Outside"], &["Mine"]);
        let (changes, kept) = compare(Some(&list), &[program("Kept")]);
        assert_eq!(gone(&changes), [id("Outside").to_string()]);
        // The mark stays while the stored list still has the program.
        assert_eq!(kept, [id("Mine")]);
    }

    #[test]
    fn an_acknowledged_program_is_gone_and_its_mark_ends_with_the_stored_entry() {
        // forget() took "Checked" out of the stored list and marked it handled.
        let list = stored(&["Kept"], &["Checked"]);
        let (changes, kept) = compare(Some(&list), &[program("Kept")]);
        assert!(gone(&changes).is_empty());
        assert!(kept.is_empty(), "nothing left to mask: the mark is dropped");
    }

    #[test]
    fn a_program_installed_again_loses_its_mark() {
        let list = stored(&["Back"], &["Back"]);
        let (changes, kept) = compare(Some(&list), &[program("Back")]);
        assert!(gone(&changes).is_empty());
        assert!(kept.is_empty());
        // A later removal outside Purge is reported again.
        let list = stored(&["Back"], &kept.iter().map(|_| "Back").collect::<Vec<_>>());
        let (changes, _) = compare(Some(&list), &[]);
        assert_eq!(gone(&changes), [id("Back").to_string()]);
    }

    #[test]
    fn no_stored_list_means_no_changes() {
        let (changes, kept) = compare(None, &[program("A")]);
        assert!(changes.disappeared.is_empty() && changes.appeared.is_empty());
        assert!(kept.is_empty());
    }

    #[test]
    fn an_older_stored_list_without_a_handled_set_still_reads() {
        let text = format!(
            r#"{{"schema":"{STORED_LIST_SCHEMA}","programs":[{{"program_id":"HKLM|64|A","name":"A"}}]}}"#
        );
        let list: StoredList = serde_json::from_str(&text).unwrap();
        assert!(list.handled.is_empty());
        assert!(list.programs[0].publisher.is_none());
        assert!(list.programs[0].upgrade_code.is_none());
        let serialized = serde_json::to_string(&list).unwrap();
        assert!(!serialized.contains("handled"));
        assert!(!serialized.contains("publisher"));
        assert!(!serialized.contains("upgrade_code"));
    }

    #[test]
    fn msi_upgrade_by_upgrade_code_is_not_listed_as_disappeared() {
        let old = full_program(
            "{11111111-1111-1111-1111-111111111111}",
            "Acme Widget 1.0",
            Some("Acme"),
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"),
        );
        let new = full_program(
            "{22222222-2222-2222-2222-222222222222}",
            "Acme Widget Pro 2.0",
            Some("Acme Corp"),
            Some("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"),
        );
        let list = stored_entries(vec![old], &[]);
        let (changes, kept) = compare(Some(&list), std::slice::from_ref(&new));
        assert!(
            gone(&changes).is_empty(),
            "upgrade should not be disappeared"
        );
        assert_eq!(changes.appeared.len(), 1);
        assert_eq!(changes.appeared[0].program_id, new.program_id);
        assert!(kept.is_empty());
    }

    #[test]
    fn visual_studio_updates_by_name_and_publisher_are_not_listed_as_disappeared() {
        let pub_ms = Some("Microsoft Corporation");
        let old = vec![
            full_program(
                "old-vc-debug",
                "Microsoft Visual C++ 2022 X64 Debug Runtime - 14.51.36247",
                pub_ms,
                None,
            ),
            full_program("old-vs-msi", "vs_communityx64msi", pub_ms, None),
            full_program(
                "old-dotnet-sdk",
                "Microsoft .NET SDK 10.0.404 (x64) from Visual Studio",
                pub_ms,
                None,
            ),
            full_program(
                "old-win-desktop",
                "Microsoft Windows Desktop Targeting Pack - 10.0.15 (x64)",
                pub_ms,
                None,
            ),
            full_program(
                "old-hostfxr",
                "Microsoft .NET Host FX Resolver - 10.0.15 (x64)",
                pub_ms,
                None,
            ),
        ];
        let new = vec![
            full_program(
                "new-vc-debug",
                "Microsoft Visual C++ 2022 X64 Debug Runtime - 14.52.37000",
                pub_ms,
                None,
            ),
            full_program("new-vs-msi", "vs_communityx64msi", pub_ms, None),
            full_program(
                "new-dotnet-sdk",
                "Microsoft .NET SDK 10.0.405 (x64) from Visual Studio",
                pub_ms,
                None,
            ),
            full_program(
                "new-win-desktop",
                "Microsoft Windows Desktop Targeting Pack - 10.0.16 (x64)",
                pub_ms,
                None,
            ),
            full_program(
                "new-hostfxr",
                "Microsoft .NET Host FX Resolver - 10.0.16 (x64)",
                pub_ms,
                None,
            ),
        ];
        let list = stored_entries(old, &[]);
        let (changes, _) = compare(Some(&list), &new);
        assert!(
            gone(&changes).is_empty(),
            "expected no removals, got {:?}",
            gone(&changes)
        );
        assert_eq!(changes.appeared.len(), 5);
    }

    #[test]
    fn real_removal_is_still_listed_alongside_updates() {
        let pub_ms = Some("Microsoft Corporation");
        let old = vec![
            full_program(
                "old-sdk",
                "Microsoft .NET SDK 10.0.404 (x64) from Visual Studio",
                pub_ms,
                None,
            ),
            full_program(
                "removed-app",
                "7-Zip 23.01 (x64)",
                Some("Igor Pavlov"),
                None,
            ),
        ];
        let new = vec![full_program(
            "new-sdk",
            "Microsoft .NET SDK 10.0.405 (x64) from Visual Studio",
            pub_ms,
            None,
        )];
        let list = stored_entries(old, &[]);
        let (changes, _) = compare(Some(&list), &new);
        assert_eq!(gone(&changes), [id("removed-app").to_string()]);
    }

    #[test]
    fn two_different_products_are_not_paired() {
        let pub_ms = Some("Microsoft Corporation");
        let old = vec![
            // Different publisher
            full_program("old-a", "Tool 1.0", Some("Acme"), None),
            // Different architecture
            full_program(
                "old-x64",
                "Microsoft .NET SDK 10.0.404 (x64) from Visual Studio",
                pub_ms,
                None,
            ),
            // Different product component
            full_program(
                "old-debug",
                "Microsoft Visual C++ 2022 X64 Debug Runtime - 14.51.36247",
                pub_ms,
                None,
            ),
            // One-to-one: two old copies, only one successor
            full_program("old-dup-1", "Foo 1.0.0", Some("FooCo"), None),
            full_program("old-dup-2", "Foo 1.0.1", Some("FooCo"), None),
        ];
        let new = vec![
            full_program("new-a", "Tool 2.0", Some("OtherCo"), None),
            full_program(
                "new-x86",
                "Microsoft .NET SDK 10.0.405 (x86) from Visual Studio",
                pub_ms,
                None,
            ),
            full_program(
                "new-min",
                "Microsoft Visual C++ 2022 X64 Minimum Runtime - 14.52.37000",
                pub_ms,
                None,
            ),
            full_program("new-dup", "Foo 1.0.2", Some("FooCo"), None),
        ];
        let list = stored_entries(old, &[]);
        let (changes, _) = compare(Some(&list), &new);
        assert_eq!(
            gone(&changes),
            [
                id("old-a").to_string(),
                id("old-debug").to_string(),
                id("old-dup-2").to_string(),
                id("old-x64").to_string(),
            ]
        );
    }

    #[test]
    fn old_stored_list_without_upgrade_codes_falls_back_to_name_rule() {
        let text = format!(
            r#"{{"schema":"{STORED_LIST_SCHEMA}","programs":[{{"program_id":"HKLM|64|old-sdk","name":"Microsoft .NET SDK 10.0.404 (x64) from Visual Studio"}}]}}"#
        );
        let list: StoredList = serde_json::from_str(&text).unwrap();
        let current = vec![full_program(
            "new-sdk",
            "Microsoft .NET SDK 10.0.405 (x64) from Visual Studio",
            Some("Microsoft Corporation"),
            Some("{11111111-2222-3333-4444-555555555555}"),
        )];
        let (changes, _) = compare(Some(&list), &current);
        assert!(gone(&changes).is_empty());
    }

    #[test]
    fn stored_list_schema_round_trip() {
        let list = stored_entries(
            vec![
                full_program(
                    "msi-app",
                    "Acme 1.0",
                    Some("Acme"),
                    Some("{11111111-2222-3333-4444-555555555555}"),
                ),
                program("plain-app"),
            ],
            &["handled-app"],
        );
        let json = serde_json::to_string(&list).unwrap();
        let back: StoredList = serde_json::from_str(&json).unwrap();
        assert_eq!(back, list);
    }

    #[test]
    fn dotnet_8_to_10_side_by_side_is_not_paired() {
        let pub_ms = Some("Microsoft Corporation");
        let old = vec![full_program(
            "dotnet-8",
            "Microsoft .NET Runtime - 8.0.15 (x64)",
            pub_ms,
            None,
        )];
        let new = vec![full_program(
            "dotnet-10",
            "Microsoft .NET Runtime - 10.0.1 (x64)",
            pub_ms,
            None,
        )];
        let list = stored_entries(old, &[]);
        let (changes, _) = compare(Some(&list), &new);
        assert_eq!(gone(&changes), [id("dotnet-8").to_string()]);
    }

    #[test]
    fn python_3_12_to_3_13_is_not_paired_by_name_or_with_distinct_codes() {
        let pub_py = Some("Python Software Foundation");
        // By name alone (2-part version line)
        let old_name = vec![full_program("py-312", "Python 3.12 (64-bit)", pub_py, None)];
        let new_name = vec![full_program("py-313", "Python 3.13 (64-bit)", pub_py, None)];
        let list = stored_entries(old_name, &[]);
        let (changes, _) = compare(Some(&list), &new_name);
        assert_eq!(gone(&changes), [id("py-312").to_string()]);

        // With distinct upgrade codes (even with 3-part versions)
        let old_code = vec![full_program(
            "py-312-1",
            "Python 3.12.1 (64-bit)",
            pub_py,
            Some("{11111111-1111-1111-1111-111111111111}"),
        )];
        let new_code = vec![full_program(
            "py-313-0",
            "Python 3.13.0 (64-bit)",
            pub_py,
            Some("{22222222-2222-2222-2222-222222222222}"),
        )];
        let list = stored_entries(old_code, &[]);
        let (changes, _) = compare(Some(&list), &new_code);
        assert_eq!(gone(&changes), [id("py-312-1").to_string()]);
    }

    #[test]
    fn conflicting_upgrade_codes_never_pair_in_pass_2() {
        let old = vec![full_program(
            "old-bundle",
            "Acme Suite 1.0.0",
            Some("Acme"),
            Some("{11111111-2222-3333-4444-555555555555}"),
        )];
        let new = vec![full_program(
            "new-bundle",
            "Acme Suite 1.0.1",
            Some("Acme"),
            Some("{66666666-7777-8888-9999-AAAAAAAAAAAA}"),
        )];
        let list = stored_entries(old, &[]);
        let (changes, _) = compare(Some(&list), &new);
        assert_eq!(gone(&changes), [id("old-bundle").to_string()]);
    }

    #[test]
    fn cross_hive_and_cross_view_entries_are_not_paired() {
        let machine_64 = StoredProgram {
            program_id: ProgramId::machine(purge_model::View::K64, "app-old").unwrap(),
            name: "Acme App 1.0.0".to_owned(),
            publisher: Some("Acme".to_owned()),
            upgrade_code: Some("{11111111-2222-3333-4444-555555555555}".to_owned()),
        };
        let user_64 = StoredProgram {
            program_id: ProgramId::user("S-1-5-21-1000", purge_model::View::K64, "app-new")
                .unwrap(),
            name: "Acme App 1.0.1".to_owned(),
            publisher: Some("Acme".to_owned()),
            upgrade_code: Some("{11111111-2222-3333-4444-555555555555}".to_owned()),
        };
        let machine_32 = StoredProgram {
            program_id: ProgramId::machine(purge_model::View::K32, "app-new-32").unwrap(),
            name: "Acme App 1.0.1".to_owned(),
            publisher: Some("Acme".to_owned()),
            upgrade_code: Some("{11111111-2222-3333-4444-555555555555}".to_owned()),
        };
        let list = stored_entries(vec![machine_64.clone()], &[]);
        let (changes, _) = compare(Some(&list), &[user_64, machine_32]);
        assert_eq!(gone(&changes), [machine_64.program_id.to_string()]);
    }

    #[test]
    fn two_to_one_tie_is_deterministic_regardless_of_input_order() {
        let a = full_program("app-a", "Foo 1.0.0", Some("FooCo"), None);
        let b = full_program("app-b", "Foo 1.0.1", Some("FooCo"), None);
        let new = full_program("app-new", "Foo 1.0.2", Some("FooCo"), None);

        let list1 = stored_entries(vec![a.clone(), b.clone()], &[]);
        let list2 = stored_entries(vec![b, a], &[]);
        let (c1, _) = compare(Some(&list1), std::slice::from_ref(&new));
        let (c2, _) = compare(Some(&list2), std::slice::from_ref(&new));
        assert_eq!(gone(&c1), [id("app-b").to_string()]);
        assert_eq!(gone(&c1), gone(&c2));
    }

    #[test]
    fn exact_publisher_match_wins_over_missing_publisher_fallback() {
        // "aaa-no-pub" sorts before "zzz-exact", but "zzz-exact" has an exact publisher match
        // with the appeared entry and must be paired first so it is not falsely reported gone.
        let no_pub = full_program("aaa-no-pub", "Widget 1.0.0", None, None);
        let exact = full_program("zzz-exact", "Widget 1.0.1", Some("Acme"), None);
        let new = full_program("new-widget", "Widget 1.0.2", Some("Acme"), None);

        let list = stored_entries(vec![no_pub, exact], &[]);
        let (changes, _) = compare(Some(&list), &[new]);
        assert_eq!(gone(&changes), [id("aaa-no-pub").to_string()]);
    }

    #[test]
    fn temurin_semver_plus_build_update_is_paired() {
        let old = full_program(
            "temurin-old",
            "Eclipse Temurin JDK with Hotspot 21.0.13+9 (x64)",
            Some("Eclipse Adoptium"),
            None,
        );
        let new = full_program(
            "temurin-new",
            "Eclipse Temurin JDK with Hotspot 21.0.14+7 (x64)",
            Some("Eclipse Adoptium"),
            None,
        );
        let list = stored_entries(vec![old], &[]);
        let (changes, _) = compare(Some(&list), &[new]);
        assert!(gone(&changes).is_empty());
    }

    #[test]
    fn braced_and_unbraced_upgrade_codes_are_treated_as_equal() {
        let old = full_program(
            "old-msi",
            "Acme Widget 1.0.0",
            Some("Acme"),
            Some("{11111111-2222-3333-4444-555555555555}"),
        );
        let new = full_program(
            "new-msi",
            "Acme Widget Renamed 2.0.0",
            Some("Acme"),
            Some("11111111-2222-3333-4444-555555555555"),
        );
        let list = stored_entries(vec![old], &[]);
        let (changes, _) = compare(Some(&list), &[new]);
        assert!(gone(&changes).is_empty());
    }

    #[test]
    fn python_3_part_same_major_tradeoff_is_pinned() {
        let pub_py = Some("Python Software Foundation");
        // Without upgrade codes, major-only normalization pairs 3.12.1 -> 3.13.0 (documented trade-off
        // so VC++ 14.51 -> 14.52 legacy rows still pair).
        let old_no_code = vec![full_program(
            "py-312-1",
            "Python 3.12.1 (64-bit)",
            pub_py,
            None,
        )];
        let new_no_code = vec![full_program(
            "py-313-0",
            "Python 3.13.0 (64-bit)",
            pub_py,
            None,
        )];
        let list = stored_entries(old_no_code, &[]);
        let (changes, _) = compare(Some(&list), &new_no_code);
        assert!(gone(&changes).is_empty());
    }

    #[test]
    fn nil_and_malformed_upgrade_codes_are_rejected_in_pass_1() {
        let old = vec![
            full_program("nil-old", "Alpha 1.0.0", Some("Acme"), Some(NIL_GUID)),
            full_program(
                "bad-old",
                "Gamma 1.0.0",
                Some("Acme"),
                Some("not-a-valid-guid"),
            ),
        ];
        let new = vec![
            full_program("nil-new", "Beta 1.0.0", Some("Acme"), Some(NIL_GUID)),
            full_program(
                "bad-new",
                "Delta 1.0.0",
                Some("Acme"),
                Some("not-a-valid-guid"),
            ),
        ];
        let list = stored_entries(old, &[]);
        let (changes, _) = compare(Some(&list), &new);
        assert_eq!(
            gone(&changes),
            [id("bad-old").to_string(), id("nil-old").to_string()]
        );
    }

    #[test]
    fn handled_entry_does_not_steal_successor_from_unhandled_entry() {
        let code = Some("{11111111-2222-3333-4444-555555555555}");
        let old_handled = full_program("aaa-handled", "Acme 1.0.0", Some("Acme"), code);
        let old_unhandled = full_program("zzz-unhandled", "Acme 1.0.1", Some("Acme"), code);
        let new = full_program("new-acme", "Acme 1.0.2", Some("Acme"), code);

        let list = stored_entries(vec![old_handled, old_unhandled], &["aaa-handled"]);
        let (changes, _) = compare(Some(&list), &[new]);
        assert!(gone(&changes).is_empty());
    }

    #[test]
    fn stored_list_deserializes_with_v1_1_0_program_ref_shape() {
        #[derive(Deserialize)]
        struct V110StoredList {
            schema: String,
            programs: Vec<ProgramRef>,
        }

        let list = stored_entries(
            vec![full_program(
                "msi-app",
                "Acme 1.0.0",
                Some("Acme"),
                Some("{11111111-2222-3333-4444-555555555555}"),
            )],
            &[],
        );
        let json = serde_json::to_string(&list).unwrap();
        let v110: V110StoredList = serde_json::from_str(&json).unwrap();
        assert_eq!(v110.schema, STORED_LIST_SCHEMA);
        assert_eq!(v110.programs.len(), 1);
        assert_eq!(v110.programs[0].program_id, id("msi-app"));
        assert_eq!(v110.programs[0].name, "Acme 1.0.0");
    }

    /// M4: concurrent `uninstall.stop_wait` over the stdio reader ends an active `uninstall.run_user`
    /// ARP grace wait early, while an early stop before grace leaves no stale flag behind.
    #[test]
    fn m4_stdio_stop_wait_ends_run_user_grace_early_and_ignores_pre_grace_stop() {
        use std::io::{self, BufRead, Read, Write};
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        use std::sync::mpsc;
        use std::time::Duration;

        use purge_inventory::runner::{JobId, ProcessHost, RunOptions, SpawnContext};
        use purge_model::{FileTime, ProcessSeen, ProgramId, View};
        use purge_source::fixture::Fixture;
        use purge_win::token::{self, TokenFacts};

        struct ChanBufRead {
            rx: mpsc::Receiver<Vec<u8>>,
            buf: Vec<u8>,
            pos: usize,
        }
        impl Read for ChanBufRead {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                let avail = self.fill_buf()?;
                let n = avail.len().min(out.len());
                out[..n].copy_from_slice(&avail[..n]);
                self.consume(n);
                Ok(n)
            }
        }
        impl BufRead for ChanBufRead {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                if self.pos >= self.buf.len() {
                    match self.rx.recv() {
                        Ok(chunk) => {
                            self.buf = chunk;
                            self.pos = 0;
                        }
                        Err(_) => {
                            self.buf.clear();
                            self.pos = 0;
                        }
                    }
                }
                Ok(&self.buf[self.pos..])
            }
            fn consume(&mut self, amt: usize) {
                self.pos = (self.pos + amt).min(self.buf.len());
            }
        }

        struct ChanLineWriter {
            tx: mpsc::Sender<String>,
            buf: Vec<u8>,
        }
        impl Write for ChanLineWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.buf.extend_from_slice(data);
                while let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = self.buf.drain(..=nl).collect();
                    let text = String::from_utf8_lossy(&line[..line.len() - 1]).into_owned();
                    let _ = self.tx.send(text);
                }
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct GatedHost {
            running: Arc<AtomicBool>,
            polls: Arc<AtomicU32>,
            t_ms: u64,
        }
        impl ProcessHost for GatedHost {
            fn spawn_in_job(&mut self, _: &str, _: SpawnContext<'_>) -> io::Result<JobId> {
                Ok(JobId(1))
            }
            fn job_active_pids(&mut self, _: JobId) -> io::Result<Vec<u32>> {
                self.polls.fetch_add(1, Ordering::SeqCst);
                if self.running.load(Ordering::SeqCst) {
                    Ok(vec![100])
                } else {
                    Ok(Vec::new())
                }
            }
            fn job_exit_code(&mut self, _: JobId) -> io::Result<Option<u32>> {
                Ok((!self.running.load(Ordering::SeqCst)).then_some(0))
            }
            fn process_info(&mut self, pid: u32) -> Option<ProcessSeen> {
                Some(ProcessSeen {
                    pid,
                    name: "unins000.exe".into(),
                    path: None,
                    start: None,
                })
            }
            fn running_processes(&mut self) -> io::Result<Vec<ProcessSeen>> {
                Ok(Vec::new())
            }
            fn mutex_exists(&mut self, _: &str) -> io::Result<bool> {
                Ok(false)
            }
            fn now(&self) -> FileTime {
                FileTime(134_000_000_000_000_000 + self.t_ms * 10_000)
            }
            fn sleep(&mut self, d: Duration) {
                std::thread::sleep(Duration::from_millis(15));
                self.t_ms += u64::try_from(d.as_millis()).unwrap_or(0);
            }
        }

        const SID: &str = "S-1-5-21-1-2-3-1001";
        const KEY: &str =
            r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Uninstall\UserApp";
        let fixture = Fixture::builder()
            .user_sid(SID)
            .dir(r"C:\Users\tester\AppData\Local\UserApp")
            .file(r"C:\Users\tester\AppData\Local\UserApp\unins000.exe", 4096)
            .sz(KEY, "DisplayName", "User App")
            .sz(
                KEY,
                "UninstallString",
                r#""C:\Users\tester\AppData\Local\UserApp\unins000.exe""#,
            )
            .build();
        let pid = ProgramId::user(SID, View::K64, "UserApp").unwrap();
        let facts = TokenFacts {
            user_sid: SID.into(),
            elevated: false,
            elevation_type: token::ElevationType::Limited,
            integrity_rid: token::INTEGRITY_MEDIUM,
        };
        let level = uninstall::Level {
            engine: facts.clone(),
            shell: Some(facts),
        };
        let running = Arc::new(AtomicBool::new(true));
        let polls = Arc::new(AtomicU32::new(0));
        let host = GatedHost {
            running: Arc::clone(&running),
            polls: Arc::clone(&polls),
            t_ms: 0,
        };
        let opts = RunOptions {
            arp_grace: Duration::from_secs(180),
            quiet_polls: 2,
            ..RunOptions::default()
        };

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
        let (out_tx, out_rx) = mpsc::channel::<String>();
        let send_json = |tx: &mpsc::Sender<Vec<u8>>, v: Value| {
            let mut bytes = serde_json::to_vec(&v).unwrap();
            bytes.push(b'\n');
            tx.send(bytes).unwrap();
        };
        let recv_json = || -> Value {
            let line = out_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("stdio server line");
            serde_json::from_str(&line).expect("json line")
        };

        std::thread::scope(|scope| {
            let sources = Sources::of(&fixture);
            let mut server = Server::new(sources, Settings::default(), None).with_test_runner(
                Box::new(host),
                opts,
                level,
            );
            let reader = ChanBufRead {
                rx: in_rx,
                buf: Vec::new(),
                pos: 0,
            };
            let writer = ChanLineWriter {
                tx: out_tx,
                buf: Vec::new(),
            };
            let handle = scope.spawn(move || serve(reader, writer, &mut server).unwrap());

            // 1. Idle stop_wait answers stopped: false.
            send_json(
                &in_tx,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "uninstall.stop_wait", "params": {}
                }),
            );
            let idle = recv_json();
            assert_eq!(idle["id"], 1);
            assert_eq!(idle["result"]["stopped"], false, "{idle}");

            // 2. Start uninstall.run_user (id 2) while the fake process is still running.
            send_json(
                &in_tx,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 2, "method": "uninstall.run_user",
                    "params": { "program_id": pid, "quiet": false }
                }),
            );
            let mut saw_running_line = false;
            for _ in 0..16 {
                let msg = recv_json();
                if msg["method"] == "uninstall.progress"
                    && msg["params"]["phase"]
                        == "uninstall: running the uninstaller and waiting for it"
                {
                    saw_running_line = true;
                    break;
                }
            }
            assert!(
                saw_running_line,
                "expected interactive running progress line"
            );

            // 3. Send stop_wait (id 3) BEFORE grace starts (process still active): must return
            //    stopped: false once flushed and must NOT set a stale stop flag.
            send_json(
                &in_tx,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 3, "method": "uninstall.stop_wait", "params": {}
                }),
            );
            std::thread::sleep(Duration::from_millis(60));

            // 4. Let the uninstaller exit; wait for grace_wait_secs == 180 to confirm grace
            //    started cleanly (proving id 3 did NOT leave a stale stop flag).
            running.store(false, Ordering::SeqCst);
            let mut saw_grace_start = false;
            for _ in 0..16 {
                let msg = recv_json();
                if msg["method"] == "uninstall.progress" && msg["params"]["grace_wait_secs"] == 180
                {
                    saw_grace_start = true;
                    break;
                }
            }
            assert!(saw_grace_start, "expected grace_wait_secs=180 after exit");

            // 5. Send stop_wait (id 4) while actively in grace -> ends wait early!
            send_json(
                &in_tx,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 4, "method": "uninstall.stop_wait", "params": {}
                }),
            );

            let mut run_reply = None;
            let mut pre_grace_reply = None;
            let mut in_grace_reply = None;
            let mut saw_stopped_progress = false;
            for _ in 0..32 {
                let msg = recv_json();
                if msg["id"] == 2 {
                    run_reply = Some(msg);
                } else if msg["id"] == 3 {
                    pre_grace_reply = Some(msg);
                } else if msg["id"] == 4 {
                    in_grace_reply = Some(msg);
                } else if msg["method"] == "uninstall.progress"
                    && msg["params"]["grace_wait_secs"] == 0
                    && msg["params"]["phase"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("Stopped waiting after"))
                {
                    saw_stopped_progress = true;
                }
                if run_reply.is_some() && pre_grace_reply.is_some() && in_grace_reply.is_some() {
                    break;
                }
            }
            drop(in_tx);
            handle.join().unwrap();

            assert!(saw_stopped_progress, "expected Stopped waiting progress");
            let run_reply = run_reply.expect("run_user reply");
            assert_eq!(run_reply["result"]["outcome"], "Success", "{run_reply}");
            assert_eq!(
                pre_grace_reply.expect("pre-grace stop_wait")["result"]["stopped"],
                false
            );
            assert_eq!(
                in_grace_reply.expect("in-grace stop_wait")["result"]["stopped"],
                true
            );
            let total_polls = polls.load(Ordering::SeqCst);
            assert!(
                total_polls < 60,
                "expected stop_wait to end 180 s grace early, ran {total_polls} polls"
            );
        });
    }
}
