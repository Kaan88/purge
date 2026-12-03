//! From the event stream to the trace document (docs/M5_PLAN.md §2.4): one [`Reducer::push`] per
//! event, [`Reducer::finish`] at the end.
//!
//! # What is recorded
//!
//! - `created`: a file or directory of a `CreateNewFile`, a key of a successful `CreateKey` with
//!   disposition "created new", the destination named by `SetLinkPath`, and a rename destination
//!   whose file identity was created during the watch and whose destination is confirmed by a
//!   same-key `NameCreate` from the renaming process and thread.
//! - `cleared`: the direct parent of each file, directory, key or value the tree removed, with how
//!   many distinct direct children went. Each `DeletePath` of class 13 or 64 is a request,
//!   regardless of `ExtraInformation`. A confirmed rename can remove a source from an earlier
//!   member `NameCreate` cached for its file key. A following `NameDelete` from the same process
//!   and thread must agree with the cache. A file, directory or key
//!   counts only if the end-of-watch probe proves it absent ([`Reducer::finish`]). A value counts
//!   when its `DeleteValueKey` succeeded. A target the tree created or moved into place does not
//!   contribute to `cleared` when it is removed later.
//! - Known coverage limit: delete-on-close and `cmd del` can remove files without a `DeletePath`
//!   event (VM build 26100.1742). Such removals are invisible to the watch.
//! - An unparsed file event, unresolved creation or move path, or tracking refusal disables rename
//!   evidence and subsequent file removals. A tracking refusal also disables registry removals.
//!   Only the key is examined on foreign file events.
//!
//! Nothing is taken out of `created` when a later event removes it: `X-TRACE` keeps an entry only
//! while its target exists.
//!
//! # What is counted
//!
//! - `unparsed`: an event of a (provider, id) the reducer uses whose version is unknown or whose
//!   payload does not fit its layout (T7). Events the reducer does not use are not counted.
//! - `unresolved`: a name that does not map to a canonical target (another device, an application
//!   hive, a key object never seen opened, text that is not UTF-16, a target the document would
//!   refuse), a file event issued by another thread than the one that logged it, a disposition of
//!   an unknown class. One odd name is dropped here,
//!   never written, so it cannot void the whole trace (DECISIONS, M5-CONTRACT F1).
//! - `omitted`: entries over [`MAX_TRACE_ENTRIES`] or over [`MAX_TRACE_BYTES`] by
//!   [`TraceDoc::json_len_bound`]. `cleared` is filled first, up to [`MAX_TRACE_BYTES`] less
//!   [`CREATED_RESERVE`], which is kept for `created`.
//! - Memory: everything stored is charged to one budget (`store.rs`); past it the reducer counts
//!   instead of storing and the trace is "watched with gaps". Rename source names and moved-in
//!   paths share a sub-limit. Source names can be discarded without marking a gap. If a moved-in
//!   path cannot be kept, subsequent file removals are skipped and counted as gaps.
//!
//! # What is never looked at (T2)
//!
//! For file events outside the tree, only the file key can be read, to invalidate cached names or
//! end a pending rename. Registry payloads outside the tree are skipped.
//! Process events are read for every process, since a child joins by its parent and an elevated
//! child is created by the AppInfo service on its requester's behalf; of a process outside the tree
//! nothing is kept (`tree.rs`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use purge_model::{
    FileAttributionStop, MAX_TRACE_BYTES, MAX_TRACE_ENTRIES, TraceCleared, TraceCreated,
    TraceDiagnostics, TraceDoc, TraceOmitted, TraceReason, TraceRoute, TraceSchema, TraceState,
    TraceTarget,
};

use crate::decode::{Event, FileEventKey, decode, file_event_key};
use crate::keys::KeyTable;
use crate::layouts::{
    FILE_CLEANUP, FILE_CLOSE, FILE_DELETE_PATH, FILE_NAME_CREATE, FILE_NAME_DELETE,
    FILE_RENAME_PATH, KERNEL_FILE, KERNEL_PROCESS, KERNEL_REGISTRY, is_used,
};
use crate::paths::{DeviceMap, map_key, parent};
use crate::raw::RawEvent;
use crate::store::{Chained, Index, Mem, eq_fold, is_key};
use crate::tree::{Root, Rules, Tree};

/// Most entries of each list kept while reducing (the document keeps at most
/// [`MAX_TRACE_ENTRIES`]); what comes after is counted in `omitted` at once.
pub const MAX_TRACKED: usize = 4 * MAX_TRACE_ENTRIES;
/// Most distinct removed paths and keys retained for end-of-watch existence probes.
pub const MAX_REMOVALS: usize = 4_096;
/// Most bytes of the shared budget that rename source names and moved-in paths may use.
pub const MAX_FILE_NAME_MEMORY: usize = 4 << 20;
/// Bytes of [`MAX_TRACE_BYTES`] that `cleared` may not take: kept for `created` (review S4).
pub const CREATED_RESERVE: usize = 1 << 20;
/// Most image names remembered per container to name the busiest; the count goes on past it.
pub const MAX_BY: usize = 16;

/// Image names and how many removals each made, in the order first seen.
type ByList = Vec<(Arc<str>, u32)>;

/// `REG_CREATED_NEW_KEY`.
const CREATED_NEW_KEY: u32 = 1;
/// `FileDispositionInformation`.
const DISPOSITION: u32 = 13;
/// `FileDispositionInformationEx`.
const DISPOSITION_EX: u32 = 64;

/// What the broker knows when the watch starts.
#[derive(Debug, Clone)]
pub struct Config {
    /// Who runs the uninstaller.
    pub route: TraceRoute,
    /// The root process, or how to find it.
    pub root: Root,
    /// The drive table read at session start (`purge_win::etw::device_map`).
    pub devices: Vec<(String, String)>,
    /// The fingerprint's validated roots and exes, and `%SystemRoot%` (tree rules a and c).
    pub rules: Rules,
}

#[derive(Debug)]
struct Created {
    target: TraceTarget,
    by: Arc<str>,
    next: u32,
}

#[derive(Debug)]
struct Container {
    target: TraceTarget,
    /// Values removed (they have a status, so they count at once).
    values: u32,
    /// Who removed them, at most [`MAX_BY`] names.
    value_by: ByList,
    next: u32,
}

#[derive(Debug)]
struct Removal {
    target: TraceTarget,
    container: u32,
    by: Arc<str>,
    next: u32,
}

/// A rename destination excluded from `cleared` and, for a created source, used by tree rule (b).
#[derive(Debug)]
struct MovedIn {
    target: TraceTarget,
    next: u32,
    admits_children: bool,
}

#[derive(Debug)]
struct FileCreation {
    file_object: u64,
    pid: u32,
    by: Arc<str>,
}

impl FileCreation {
    fn belongs_to(&self, pid: u32, by: &Arc<str>) -> bool {
        self.pid == pid && Arc::ptr_eq(&self.by, by)
    }
}

/// CreateNewFile names a FileObject, not a FileKey. Only the immediately following same-thread,
/// same-path NameCreate can bind that creation to a key.
#[derive(Debug)]
struct PendingFileCreation {
    created: u32,
    tid: u32,
    creation: FileCreation,
}

#[derive(Debug)]
struct CachedFile {
    target: TraceTarget,
    creation: Option<FileCreation>,
}

#[derive(Debug)]
struct RenameSource {
    target: TraceTarget,
    /// Both indexes are append-only, so their lengths capture the state at RenamePath.
    created_count: usize,
    moved_in_count: usize,
}

#[derive(Debug)]
struct PendingRename {
    destination: TraceTarget,
    pid: u32,
    tid: u32,
    by: Arc<str>,
    source: RenameSource,
    saw_name_delete: bool,
    creation: Option<FileCreation>,
}

impl PendingRename {
    fn cost(&self) -> usize {
        Mem::cost(self.destination.path()) + Mem::cost(self.source.target.path())
    }
}

macro_rules! chained {
    ($($t:ty),*) => {$(
        impl Chained for $t {
            fn target(&self) -> &TraceTarget {
                &self.target
            }
            fn next(&self) -> u32 {
                self.next
            }
        }
    )*};
}
chained!(Created, Container, Removal, MovedIn);

/// Reduces one watch's events to its [`TraceDoc`].
#[derive(Debug)]
pub struct Reducer {
    route: TraceRoute,
    tree: Tree,
    devices: DeviceMap,
    mem: Mem,
    keys: KeyTable,
    created: Vec<Created>,
    created_ix: Index,
    containers: Vec<Container>,
    containers_ix: Index,
    removals: Vec<Removal>,
    removals_ix: Index,
    /// Latest member `NameCreate` by kernel file key, charged to the shared budget.
    file_names: HashMap<u64, CachedFile>,
    pending_file_creation: Option<PendingFileCreation>,
    /// Renames waiting for confirmation on their file key.
    pending_renames: BTreeMap<u64, PendingRename>,
    diagnostics: TraceDiagnostics,
    registry_removals_stopped: bool,
    moved_in: Vec<MovedIn>,
    moved_in_ix: Index,
    /// Shared charge for the source names and moved-in paths.
    file_name_bytes: usize,
    unparsed: u64,
    unresolved: u64,
    over_created: u64,
    over_cleared: u64,
    over_removals: u64,
}

impl Reducer {
    /// A reducer for one watch.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            route: config.route,
            tree: Tree::new(config.root, config.rules),
            devices: DeviceMap::new(&config.devices),
            mem: Mem::default(),
            keys: KeyTable::default(),
            created: Vec::new(),
            created_ix: Index::default(),
            containers: Vec::new(),
            containers_ix: Index::default(),
            removals: Vec::new(),
            removals_ix: Index::default(),
            file_names: HashMap::new(),
            pending_file_creation: None,
            pending_renames: BTreeMap::new(),
            diagnostics: TraceDiagnostics::default(),
            registry_removals_stopped: false,
            moved_in: Vec::new(),
            moved_in_ix: Index::default(),
            file_name_bytes: 0,
            unparsed: 0,
            unresolved: 0,
            over_created: 0,
            over_cleared: 0,
            over_removals: 0,
        }
    }

    /// Whether the root is known (the medium route searches for it).
    #[must_use]
    pub fn root_found(&self) -> bool {
        self.tree.root_found()
    }

    /// How many processes of the tree are still running (the broker stops when none is).
    #[must_use]
    pub fn live_processes(&self) -> usize {
        self.tree.live()
    }

    /// The bytes the stored names take, by the budget's estimate (at most
    /// [`crate::store::MAX_MEMORY`]).
    #[must_use]
    pub fn memory_used(&self) -> usize {
        self.mem.used()
    }

    /// Takes one event. Never panics, whatever the payload holds (T7).
    pub fn push(&mut self, raw: &RawEvent<'_>) {
        let pending_creation = self.pending_file_creation.take();
        let process = raw.provider == KERNEL_PROCESS;
        if !process && raw.provider != KERNEL_FILE && raw.provider != KERNEL_REGISTRY {
            return;
        }
        let by = self.tree.member(raw.pid).cloned();
        // A file key is reusable. All name notifications invalidate the previous name, even if
        // the issuing process is foreign or the payload ends before the name can be decoded.
        let file_key = match file_event_key(raw) {
            FileEventKey::Key(key) => Some(key),
            FileEventKey::NotKeyed => None,
            FileEventKey::Unreadable => {
                self.diagnostics.unreadable_file_keys =
                    self.diagnostics.unreadable_file_keys.saturating_add(1);
                self.record_unparsed(raw);
                return;
            }
        };
        if let Some(key) = file_key {
            if matches!(raw.id, FILE_NAME_CREATE | FILE_NAME_DELETE)
                || (raw.id == FILE_RENAME_PATH && by.is_none())
            {
                self.take_file_name(key);
            } else if matches!(raw.id, FILE_DELETE_PATH | FILE_CLEANUP | FILE_CLOSE)
                && let Some(cached) = self.file_names.get_mut(&key)
            {
                // DeletePath, Cleanup or Close can end the created file's lifetime.
                cached.creation = None;
            }
        }
        // T2: foreign file and registry payloads get no full decoding.
        let event = if (by.is_some() || process) && is_used(raw.provider, raw.id) {
            let event = decode(raw);
            if event.is_none() {
                self.record_unparsed(raw);
            }
            event
        } else {
            None
        };
        let inherited = if let Some(key) = file_key
            && let Some(rename) = self.pending_renames.remove(&key)
        {
            self.follow_rename(key, rename, raw, by.as_ref(), event.as_ref())
        } else {
            None
        };
        let Some(event) = event else {
            return;
        };
        match (event, by) {
            (
                Event::ProcessStart {
                    pid,
                    create_time,
                    parent_pid,
                    image,
                },
                _,
            ) => {
                let (index, created) = (&self.created_ix, &self.created);
                let (moved_in_ix, moved_in) = (&self.moved_in_ix, &self.moved_in);
                let made = |dos: &str| made_by_tree(index, created, moved_in_ix, moved_in, dos);
                self.tree.on_start(
                    raw.pid,
                    pid,
                    create_time,
                    parent_pid,
                    image.as_deref(),
                    &self.devices,
                    &made,
                );
            }
            (Event::ProcessStop { pid, create_time }, _) => {
                self.tree.on_stop(pid, create_time);
            }
            (Event::FileName { file_key, name }, Some(by)) => {
                if self.diagnostics.file_attribution_stopped.is_none()
                    && file_key != 0
                    && let Some(target) = self.mapped_file(name.as_deref())
                {
                    if !self.charge_file_name(Mem::cost(target.path())) {
                        self.stop_file_attribution(FileAttributionStop::Cap);
                        return;
                    }
                    let creation = inherited.or_else(|| {
                        let pending = pending_creation?;
                        let created = self.created.get(pending.created as usize)?;
                        (raw.tid == pending.tid
                            && pending.creation.belongs_to(raw.pid, &by)
                            && eq_fold(created.target.path(), target.path()))
                        .then_some(pending.creation)
                    });
                    self.file_names
                        .insert(file_key, CachedFile { target, creation });
                }
            }
            (event, Some(by)) => self.apply(event, raw, by),
            (_, None) => {}
        }
    }

    fn record_unparsed(&mut self, raw: &RawEvent<'_>) {
        self.unparsed = self.unparsed.saturating_add(1);
        if raw.provider == KERNEL_FILE {
            // A file event we could not interpret may hide a move or a key reuse.
            self.stop_file_attribution(FileAttributionStop::Unparsed);
            self.diagnostics.unparsed_file_events =
                self.diagnostics.unparsed_file_events.saturating_add(1);
        }
    }

    fn stop_file_attribution(&mut self, reason: FileAttributionStop) {
        if reason == FileAttributionStop::Cap {
            // A refused creation can also hide that a registry key was made during the watch.
            self.registry_removals_stopped = true;
        }
        if self.diagnostics.file_attribution_stopped.is_none() {
            self.diagnostics.file_attribution_stopped = Some(reason);
            self.discard_rename_tracking();
            self.pending_file_creation = None;
        }
    }

    /// A file or registry event of a member.
    fn apply(&mut self, event: Event, raw: &RawEvent<'_>, by: Arc<str>) {
        let tid = raw.tid;
        match event {
            Event::FileCreateNew {
                file_object,
                issuing_tid,
                path,
            } => {
                if let Some(target) = self.creating_file_target(path.as_deref())
                    && self.issued_here(issuing_tid, tid)
                    && let Some(created) = self.add_created(target, Arc::clone(&by))
                    && file_object != 0
                    && self.diagnostics.file_attribution_stopped.is_none()
                {
                    self.pending_file_creation = Some(PendingFileCreation {
                        created,
                        tid,
                        creation: FileCreation {
                            file_object,
                            pid: raw.pid,
                            by,
                        },
                    });
                }
            }
            Event::FileLink {
                issuing_tid, path, ..
            } => {
                if let Some(target) = self.creating_file_target(path.as_deref())
                    && self.issued_here(issuing_tid, tid)
                {
                    self.add_created(target, by);
                }
            }
            Event::FileDelete {
                info_class,
                issuing_tid,
                path,
                ..
            } => {
                if !self.issued_here(issuing_tid, tid) {
                    return;
                }
                if !matches!(info_class, DISPOSITION | DISPOSITION_EX) {
                    self.unresolve();
                    return;
                }
                if let Some(target) = self.file_target(path.as_deref()) {
                    self.remove(target, by);
                }
            }
            Event::FileRename {
                file_key,
                file_object,
                issuing_tid,
                path,
            } => {
                let cached = self.take_file_name(file_key).map(|mut cached| {
                    cached.creation = cached.creation.filter(|creation| {
                        creation.file_object == file_object && creation.belongs_to(raw.pid, &by)
                    });
                    cached
                });
                if let Some(destination) = self.creating_file_target(path.as_deref())
                    && self.issued_here(issuing_tid, tid)
                {
                    self.begin_rename(raw, file_key, cached, destination, by);
                }
            }
            Event::KeyOpen {
                create,
                base_object,
                key_object,
                status,
                disposition,
                base_name,
                relative_name,
            } => {
                if !nt_success(status) {
                    return;
                }
                let new = create && disposition == CREATED_NEW_KEY;
                let name = match (base_name, relative_name) {
                    (Some(base), Some(rel)) => self.keys.resolve_open(base_object, &base, &rel),
                    _ => None,
                };
                let Some(name) = name else {
                    if new {
                        self.unresolve();
                    }
                    return;
                };
                if new {
                    if let Some(target) = self.key_target(&name) {
                        self.add_created(target, by);
                    }
                }
                if !self.keys.insert(key_object, name, &mut self.mem) {
                    self.stop_file_attribution(FileAttributionStop::Cap);
                }
            }
            Event::KeyDelete {
                key_object,
                status,
                key_name,
            } => {
                if !nt_success(status) {
                    return;
                }
                if let Some(target) = self.object_target(key_object, key_name.as_deref()) {
                    self.remove(target, by);
                }
            }
            Event::ValueDelete {
                key_object,
                status,
                key_name,
            } => {
                if !nt_success(status) {
                    return;
                }
                if self.registry_removals_stopped {
                    self.over_removals = self.over_removals.saturating_add(1);
                    return;
                }
                if let Some(key) = self.object_target(key_object, key_name.as_deref()) {
                    if self
                        .created_ix
                        .find(&self.created, true, key.path())
                        .is_none()
                    {
                        if let Some(c) = self.container(key) {
                            if let Some(c) = self.containers.get_mut(c as usize) {
                                c.values = c.values.saturating_add(1);
                                add_by(&mut c.value_by, &by, 1);
                            }
                        }
                    }
                }
            }
            Event::KeyClose { key_object } => self.keys.remove(key_object, &mut self.mem),
            Event::ProcessStart { .. }
            | Event::ProcessStop { .. }
            | Event::FileName { .. }
            | Event::FileNameDelete { .. } => {}
        }
    }

    fn unresolve(&mut self) {
        self.unresolved = self.unresolved.saturating_add(1);
    }

    /// Whether a v1 file event was issued by the thread that logged it (review S6); a v0 event
    /// does not say. Otherwise it is counted unresolved: its process is not known for sure.
    fn issued_here(&mut self, issuing: Option<u32>, tid: u32) -> bool {
        if issuing.is_some_and(|t| t != tid) {
            self.unresolve();
            return false;
        }
        true
    }

    fn begin_rename(
        &mut self,
        raw: &RawEvent<'_>,
        key: u64,
        cached: Option<CachedFile>,
        destination: TraceTarget,
        by: Arc<str>,
    ) {
        let moved_in_count = self.moved_in.len();
        if cached
            .as_ref()
            .is_some_and(|source| eq_fold(source.target.path(), destination.path()))
        {
            return;
        }
        let admits_children = cached
            .as_ref()
            .is_some_and(|source| source.creation.is_some());
        self.remember_moved_in(destination.clone(), admits_children);
        let Some(cached) = cached else {
            return;
        };
        if self.diagnostics.file_attribution_stopped.is_some() || key == 0 {
            return;
        }
        let rename = PendingRename {
            destination,
            pid: raw.pid,
            tid: raw.tid,
            by,
            source: RenameSource {
                target: cached.target,
                created_count: self.created.len(),
                moved_in_count,
            },
            saw_name_delete: false,
            creation: cached.creation,
        };
        if self.charge_file_name(rename.cost()) {
            self.pending_renames.insert(key, rename);
        } else {
            self.stop_file_attribution(FileAttributionStop::Cap);
        }
    }

    fn follow_rename(
        &mut self,
        key: u64,
        mut rename: PendingRename,
        raw: &RawEvent<'_>,
        member: Option<&Arc<str>>,
        event: Option<&Event>,
    ) -> Option<FileCreation> {
        let charge = rename.cost();
        // The image Arc is unique to the live member, including across PID reuse.
        let own_thread = raw.pid == rename.pid
            && raw.tid == rename.tid
            && member.is_some_and(|image| Arc::ptr_eq(image, &rename.by));
        if !own_thread {
            self.refund_file_names(charge);
            return None;
        }
        if !rename.saw_name_delete
            && let Some(Event::FileNameDelete { name, .. }) = event
            && let Some(deleted) = self.mapped_file(name.as_deref())
            && eq_fold(deleted.path(), rename.source.target.path())
        {
            rename.saw_name_delete = true;
            self.pending_renames.insert(key, rename);
            return None;
        }
        self.refund_file_names(charge);
        if let Some(Event::FileName { name, .. }) = event
            && let Some(target) = self.mapped_file(name.as_deref())
            && eq_fold(target.path(), rename.destination.path())
        {
            if let Some(creation) = rename.creation {
                self.add_created(rename.destination, rename.by);
                return Some(creation);
            }
            if !self.was_created(&rename.source.target, rename.source.created_count) {
                self.remove_existing(
                    rename.source.target,
                    rename.by,
                    rename.source.moved_in_count,
                );
            }
        }
        None
    }

    fn was_created(&self, target: &TraceTarget, created_count: usize) -> bool {
        if is_key(target) {
            self.created_ix
                .find(&self.created, true, target.path())
                .is_some_and(|ix| (ix as usize) < created_count)
        } else {
            self.created_ix
                .contains_path_or_ancestor(&self.created, target.path(), created_count)
        }
    }

    fn discard_rename_tracking(&mut self) {
        let cached = self
            .file_names
            .drain()
            .map(|(_, cached)| Mem::cost(cached.target.path()))
            .sum::<usize>();
        let pending = std::mem::take(&mut self.pending_renames)
            .into_values()
            .map(|rename| rename.cost())
            .sum::<usize>();
        self.refund_file_names(cached + pending);
    }

    fn take_file_name(&mut self, file_key: u64) -> Option<CachedFile> {
        let cached = self.file_names.remove(&file_key)?;
        self.refund_file_names(Mem::cost(cached.target.path()));
        Some(cached)
    }

    fn charge_file_name(&mut self, cost: usize) -> bool {
        if cost > MAX_FILE_NAME_MEMORY - self.file_name_bytes || !self.mem.try_charge(cost) {
            return false;
        }
        self.file_name_bytes += cost;
        true
    }

    fn refund_file_names(&mut self, cost: usize) {
        self.file_name_bytes -= cost;
        self.mem.refund(cost);
    }

    fn remember_moved_in(&mut self, target: TraceTarget, admits_children: bool) {
        if self.diagnostics.file_attribution_stopped.is_some()
            || self
                .created_ix
                .find(&self.created, false, target.path())
                .is_some()
        {
            return;
        }
        if let Some(ix) = self.moved_in_ix.find(&self.moved_in, false, target.path()) {
            if let Some(moved) = self.moved_in.get_mut(ix as usize) {
                moved.admits_children |= admits_children;
            }
            return;
        }
        let cost = Mem::cost(target.path());
        if !self.charge_file_name(cost) {
            // Dropping optional sources can miss evidence. Dropping a moved-in path could make
            // a later removal look like positive evidence, so give these paths priority.
            self.discard_rename_tracking();
            if !self.charge_file_name(cost) {
                self.stop_file_attribution(FileAttributionStop::Cap);
                return;
            }
        }
        let ix = self.moved_in.len() as u32;
        let next = self.moved_in_ix.insert(false, target.path(), ix);
        self.moved_in.push(MovedIn {
            target,
            next,
            admits_children,
        });
    }

    fn mapped_file(&self, name: Option<&str>) -> Option<TraceTarget> {
        name.and_then(|n| self.devices.map(n))
            .map(|path| TraceTarget::Path { path })
            .filter(TraceTarget::is_canonical)
    }

    /// The canonical path of a kernel file name, or `None` (counted unresolved).
    fn file_target(&mut self, name: Option<&str>) -> Option<TraceTarget> {
        let target = self.mapped_file(name);
        if target.is_none() {
            self.unresolve();
        }
        target
    }

    fn creating_file_target(&mut self, name: Option<&str>) -> Option<TraceTarget> {
        let target = self.file_target(name);
        if target.is_none() {
            self.stop_file_attribution(FileAttributionStop::Unresolved);
        }
        target
    }

    /// The canonical key of a kernel registry name, or `None` (counted unresolved).
    fn key_target(&mut self, kernel: &str) -> Option<TraceTarget> {
        let target = map_key(kernel)
            .map(|path| TraceTarget::RegKey { path })
            .filter(TraceTarget::is_canonical);
        if target.is_none() {
            self.unresolve();
        }
        target
    }

    /// The key a delete event names by its object (or absolute name), or `None` (counted).
    fn object_target(&mut self, object: u64, key_name: Option<&str>) -> Option<TraceTarget> {
        let Some(name) = self.keys.resolve(object, key_name.unwrap_or("")) else {
            self.unresolve();
            return None;
        };
        self.key_target(&name)
    }

    fn add_created(&mut self, target: TraceTarget, by: Arc<str>) -> Option<u32> {
        let key = is_key(&target);
        if self
            .created_ix
            .find(&self.created, key, target.path())
            .is_some()
        {
            return None;
        }
        if self.created.len() >= MAX_TRACKED || !self.mem.charge(Mem::cost(target.path())) {
            self.over_created = self.over_created.saturating_add(1);
            self.stop_file_attribution(FileAttributionStop::Cap);
            return None;
        }
        let ix = self.created.len() as u32;
        let next = self.created_ix.insert(key, target.path(), ix);
        self.created.push(Created { target, by, next });
        Some(ix)
    }

    /// The container record of `target`, made if new; `None` (counted) when it cannot be stored.
    fn container(&mut self, target: TraceTarget) -> Option<u32> {
        let key = is_key(&target);
        if let Some(ix) = self
            .containers_ix
            .find(&self.containers, key, target.path())
        {
            return Some(ix);
        }
        if self.containers.len() >= MAX_TRACKED || !self.mem.charge(Mem::cost(target.path())) {
            self.over_cleared = self.over_cleared.saturating_add(1);
            self.stop_file_attribution(FileAttributionStop::Cap);
            return None;
        }
        let ix = self.containers.len() as u32;
        let next = self.containers_ix.insert(key, target.path(), ix);
        self.containers.push(Container {
            target,
            values: 0,
            value_by: Vec::new(),
            next,
        });
        Some(ix)
    }

    /// `target` counts at the end if absent and the tree did not create or move it into place.
    fn remove(&mut self, target: TraceTarget, by: Arc<str>) {
        if !self.was_created(&target, self.created.len()) {
            self.remove_existing(target, by, self.moved_in.len());
        }
    }

    /// Queue a removal using the moved-in paths known when the removal was requested.
    fn remove_existing(&mut self, target: TraceTarget, by: Arc<str>, moved_in_count: usize) {
        let key = is_key(&target);
        if !key
            && self.moved_in_ix.contains_path_or_ancestor(
                &self.moved_in,
                target.path(),
                moved_in_count,
            )
        {
            return;
        }
        if self
            .removals_ix
            .find(&self.removals, key, target.path())
            .is_some()
        {
            return;
        }
        let stopped = if key {
            self.registry_removals_stopped
        } else {
            self.diagnostics.file_attribution_stopped.is_some()
        };
        if stopped {
            self.over_removals = self.over_removals.saturating_add(1);
            return;
        }
        if self.removals.len() >= MAX_REMOVALS {
            self.over_removals = self.over_removals.saturating_add(1);
            self.stop_file_attribution(FileAttributionStop::Cap);
            return;
        }
        let Some(container) = parent(&target).filter(TraceTarget::is_canonical) else {
            self.unresolve();
            return;
        };
        let Some(container) = self.container(container) else {
            return;
        };
        if !self.mem.charge(Mem::cost(target.path())) {
            self.stop_file_attribution(FileAttributionStop::Cap);
            return; // the budget records the gap
        }
        let ix = self.removals.len() as u32;
        let next = self.removals_ix.insert(key, target.path(), ix);
        self.removals.push(Removal {
            target,
            container,
            by,
            next,
        });
    }

    /// The document. `lost` is what Windows reported dropped (`EventsLost` + buffers lost);
    /// `exists` is false only for proven absence. The broker treats unreadable and uncertain
    /// targets as potentially present (review S3).
    #[must_use]
    pub fn finish(self, lost: u64, exists: &dyn Fn(&TraceTarget) -> bool) -> TraceDoc {
        if !self.tree.root_found() {
            return TraceDoc::not_watched(self.route, TraceReason::RootNotFound);
        }
        let mut doc = TraceDoc {
            schema: TraceSchema,
            state: TraceState::Watched,
            reason: None,
            route: self.route,
            lost,
            processes: self.tree.processes(),
            foreign_children: self.tree.foreign_children(),
            unparsed: self.unparsed,
            diagnostics: self.diagnostics,
            unresolved: self.unresolved.saturating_add(self.over_removals),
            created: Vec::new(),
            cleared: Vec::new(),
            omitted: TraceOmitted {
                created: self.over_created,
                cleared: self.over_cleared,
            },
        };
        let mut counts: Vec<(u32, ByList)> = self
            .containers
            .iter()
            .map(|c| (c.values, c.value_by.clone()))
            .collect();
        for r in &self.removals {
            if exists(&r.target) {
                continue;
            }
            if let Some((n, by)) = counts.get_mut(r.container as usize) {
                *n = n.saturating_add(1);
                add_by(by, &r.by, 1);
            }
        }
        let mut budget = Budget::new(&doc);
        for (c, (removed, by)) in self.containers.into_iter().zip(counts) {
            if removed == 0 {
                continue;
            }
            let entry = TraceCleared {
                target: c.target,
                removed,
                by: busiest(&by),
            };
            if entry.check().is_err() {
                doc.unresolved = doc.unresolved.saturating_add(1);
            } else if doc.cleared.len() >= MAX_TRACE_ENTRIES
                || !budget.fits_cleared(&entry, MAX_TRACE_BYTES - CREATED_RESERVE)
            {
                doc.omitted.cleared = doc.omitted.cleared.saturating_add(1);
            } else {
                doc.cleared.push(entry);
            }
        }
        for c in self.created {
            let entry = TraceCreated {
                target: c.target,
                by: c.by.to_string(),
            };
            if entry.check().is_err() {
                doc.unresolved = doc.unresolved.saturating_add(1);
            } else if doc.created.len() >= MAX_TRACE_ENTRIES
                || !budget.fits_created(&entry, MAX_TRACE_BYTES)
            {
                doc.omitted.created = doc.omitted.created.saturating_add(1);
            } else {
                doc.created.push(entry);
            }
        }
        if doc.lost > 0
            || doc.unparsed > 0
            || doc.omitted.cleared > 0
            || self.over_removals > 0
            || self.mem.starved()
            || doc.diagnostics.file_attribution_stopped.is_some()
        {
            doc.state = TraceState::WatchedWithGaps;
        }
        doc
    }
}

/// Reduces a whole stream (a recording, a test): [`Reducer::push`] for each, then
/// [`Reducer::finish`].
#[must_use]
pub fn reduce<'a>(
    config: Config,
    events: impl IntoIterator<Item = RawEvent<'a>>,
    lost: u64,
    exists: &dyn Fn(&TraceTarget) -> bool,
) -> TraceDoc {
    let mut reducer = Reducer::new(config);
    for raw in events {
        reducer.push(&raw);
    }
    reducer.finish(lost, exists)
}

/// Rule (b) uses both recorded creations and the destinations of renames of created files.
/// Admission starts at RenamePath and persists even if its creation credit never confirms.
fn made_by_tree(
    index: &Index,
    created: &[Created],
    moved_in_ix: &Index,
    moved_in: &[MovedIn],
    dos: &str,
) -> bool {
    let mut end = dos.len();
    loop {
        let Some(part) = dos.get(..end) else {
            return false;
        };
        if index.find(created, false, part).is_some()
            || moved_in_ix
                .find(moved_in, false, part)
                .and_then(|ix| moved_in.get(ix as usize))
                .is_some_and(|moved| moved.admits_children)
        {
            return true;
        }
        match part.rfind('\\') {
            Some(cut) if cut > 2 => end = cut,
            _ => return false,
        }
    }
}

/// `NT_SUCCESS`: a status from 0 to 0x7FFF_FFFF.
fn nt_success(status: u32) -> bool {
    status < 0x8000_0000
}

/// Adds `n` removals by `by`, remembering at most [`MAX_BY`] names.
fn add_by(list: &mut ByList, by: &Arc<str>, n: u32) {
    if let Some((_, c)) = list.iter_mut().find(|(name, _)| name == by) {
        *c = c.saturating_add(n);
    } else if list.len() < MAX_BY {
        list.push((by.clone(), n));
    }
}

/// The image that removed the most, the first seen among equals.
fn busiest(by: &[(Arc<str>, u32)]) -> String {
    let mut best: Option<&(Arc<str>, u32)> = None;
    for e in by {
        if best.is_none_or(|b| e.1 > b.1) {
            best = Some(e);
        }
    }
    best.map(|b| b.0.to_string()).unwrap_or_default()
}

/// The byte cap, held against [`TraceDoc::json_len_bound`] entry by entry: the bound is a sum over
/// the entries, so one entry's share is the bound of a document with it less the bound without.
struct Budget {
    probe: TraceDoc,
    used: usize,
}

impl Budget {
    fn new(doc: &TraceDoc) -> Self {
        let probe = TraceDoc::not_watched(doc.route, TraceReason::Failed);
        let used = probe.json_len_bound();
        Self { probe, used }
    }

    fn take(&mut self, share: usize, limit: usize) -> bool {
        match self.used.checked_add(share) {
            Some(total) if total <= limit => {
                self.used = total;
                true
            }
            _ => false,
        }
    }

    fn fits_created(&mut self, entry: &TraceCreated, limit: usize) -> bool {
        let empty = self.probe.json_len_bound();
        self.probe.created.push(entry.clone());
        let share = self.probe.json_len_bound().saturating_sub(empty);
        self.probe.created.clear();
        self.take(share, limit)
    }

    fn fits_cleared(&mut self, entry: &TraceCleared, limit: usize) -> bool {
        let empty = self.probe.json_len_bound();
        self.probe.cleared.push(entry.clone());
        let share = self.probe.json_len_bound().saturating_sub(empty);
        self.probe.cleared.clear();
        self.take(share, limit)
    }
}
