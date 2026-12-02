//! From the event stream to the trace document (docs/M5_PLAN.md §2.4): one [`Reducer::push`] per
//! event, [`Reducer::finish`] at the end.
//!
//! # What is recorded
//!
//! - `created`: a file or directory of a `CreateNewFile`, a key of a successful `CreateKey` with
//!   disposition "created new", the new name of a rename or hard link (its `NameCreate`).
//! - `cleared`: the direct parent of each file, directory, key or value the tree removed (a
//!   `DeletePath` that sets the delete disposition, a successful `DeleteKey` or `DeleteValueKey`, the
//!   old name of a rename), with how many distinct direct children went. A removal of something the
//!   tree itself created is not counted: it says nothing about a container that was there before.
//!
//! Nothing is taken back when a later event removes an entry's target: `DeletePath` carries no
//! status, so a delete that failed (a folder that was not empty, a file in use) looks like one that
//! worked, and a leftover would be lost. `X-TRACE` keeps an entry only while its target exists.
//!
//! # What is counted
//!
//! - `unparsed`: an event of a (provider, id) the reducer uses whose version is unknown or whose
//!   payload does not fit its layout (T7). Events the reducer does not use are not counted.
//! - `unresolved`: a name that does not map to a canonical target (another device, an application
//!   hive, a key object never seen opened, text that is not UTF-16, a target or image name the
//!   document would refuse, a rename whose new name never came). One odd name is dropped here, never
//!   written, so it cannot void the whole trace (DECISIONS, M5-CONTRACT F1).
//! - `omitted`: entries over [`MAX_TRACE_ENTRIES`] or over [`MAX_TRACE_BYTES`] by
//!   [`TraceDoc::json_len_bound`]. `cleared` is filled first: its entries are where the uplift is,
//!   and a left-out one is a gap (`has_gaps`).
//!
//! # What is never looked at (T2)
//!
//! A file or registry event of a process outside the tree is dropped before its payload is read.
//! Process events are read for every process, since a child joins by its parent and an elevated
//! child is created by the AppInfo service on its requester's behalf; of a process outside the tree
//! nothing is kept (`tree.rs`).

use std::collections::{HashMap, HashSet};

use purge_model::{
    MAX_TRACE_BYTES, MAX_TRACE_ENTRIES, TraceCleared, TraceCreated, TraceDoc, TraceOmitted,
    TraceReason, TraceRoute, TraceSchema, TraceState, TraceTarget,
};

use crate::decode::{Event, decode};
use crate::keys::KeyTable;
use crate::layouts::{KERNEL_FILE, KERNEL_PROCESS, KERNEL_REGISTRY, is_used};
use crate::paths::{DeviceMap, fold, map_key, parent, target_key};
use crate::raw::RawEvent;
use crate::tree::{Root, Rules, Tree};

/// Most entries of each list kept while reducing (the document keeps at most
/// [`MAX_TRACE_ENTRIES`]); what comes after is counted in `omitted` at once.
pub const MAX_TRACKED: usize = 4 * MAX_TRACE_ENTRIES;
/// Most removed targets remembered so a removal is counted once; past it a repeat counts again.
pub const MAX_REMOVED: usize = 200_000;
/// Most renames and links waiting for their new name.
pub const MAX_PENDING: usize = 10_000;

/// `REG_CREATED_NEW_KEY`.
const CREATED_NEW_KEY: u32 = 1;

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
    by: String,
}

#[derive(Debug)]
struct Cleared {
    target: TraceTarget,
    removed: u32,
    /// Image names and how many each removed, in the order first seen.
    by: Vec<(String, u32)>,
}

#[derive(Debug)]
struct Pending {
    by: String,
    /// The folded old name of a rename (a link keeps its old name).
    old: Option<String>,
}

/// Reduces one watch's events to its [`TraceDoc`].
#[derive(Debug)]
pub struct Reducer {
    route: TraceRoute,
    tree: Tree,
    devices: DeviceMap,
    keys: KeyTable,
    created: Vec<Created>,
    created_ix: HashMap<(bool, String), usize>,
    cleared: Vec<Cleared>,
    cleared_ix: HashMap<(bool, String), usize>,
    removed: HashSet<(bool, String)>,
    pending: HashMap<u64, Pending>,
    unparsed: u64,
    unresolved: u64,
    over_created: u64,
    over_cleared: u64,
}

impl Reducer {
    /// A reducer for one watch.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            route: config.route,
            tree: Tree::new(config.root, config.rules),
            devices: DeviceMap::new(&config.devices),
            keys: KeyTable::default(),
            created: Vec::new(),
            created_ix: HashMap::new(),
            cleared: Vec::new(),
            cleared_ix: HashMap::new(),
            removed: HashSet::new(),
            pending: HashMap::new(),
            unparsed: 0,
            unresolved: 0,
            over_created: 0,
            over_cleared: 0,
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

    /// Takes one event. Never panics, whatever the payload holds (T7).
    pub fn push(&mut self, raw: &RawEvent<'_>) {
        let process = raw.provider == KERNEL_PROCESS;
        if !process && raw.provider != KERNEL_FILE && raw.provider != KERNEL_REGISTRY {
            return;
        }
        if !is_used(raw.provider, raw.id) {
            return;
        }
        // T2: a file or registry event of a process outside the tree is not read at all.
        let by = match self.tree.member(raw.pid) {
            Some(image) => image.to_owned(),
            None if process => String::new(),
            None => return,
        };
        let Some(event) = decode(raw) else {
            self.unparsed = self.unparsed.saturating_add(1);
            return;
        };
        self.apply(event, by);
    }

    fn apply(&mut self, event: Event, by: String) {
        match event {
            Event::ProcessStart {
                pid,
                create_time,
                parent_pid,
                image,
            } => {
                let created = &self.created_ix;
                let made = |dos: &str| made_by_tree(created, dos);
                self.tree.on_start(
                    pid,
                    create_time,
                    parent_pid,
                    image.as_deref(),
                    &self.devices,
                    &made,
                );
            }
            Event::ProcessStop { pid, create_time } => self.tree.on_stop(pid, create_time),
            Event::FileCreateNew { path } => {
                if let Some(target) = self.file_target(path.as_deref()) {
                    self.add_created(target, by);
                }
            }
            Event::FileDelete { extra, path, .. } => {
                if extra == 0 {
                    return; // a delete taken back
                }
                if let Some(target) = self.file_target(path.as_deref()) {
                    self.remove(&target, &by);
                }
            }
            Event::FileRename { file_key, path } => {
                if let Some(target) = self.file_target(path.as_deref()) {
                    let old = fold(target.path());
                    self.remove(&target, &by);
                    self.wait_for_name(file_key, by, Some(old));
                }
            }
            Event::FileLink { file_key, .. } => self.wait_for_name(file_key, by, None),
            Event::FileName { file_key, name } => {
                let Some(p) = self.pending.get(&file_key) else {
                    return;
                };
                // A name event for the old name still says nothing about the new one.
                let mapped = name.as_deref().and_then(|n| self.devices.map(n));
                if mapped.is_some_and(|m| p.old.as_deref() == Some(fold(&m).as_str())) {
                    return;
                }
                if let Some(p) = self.pending.remove(&file_key) {
                    if let Some(target) = self.file_target(name.as_deref()) {
                        self.add_created(target, p.by);
                    }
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
                self.keys.insert(key_object, name);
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
                    self.remove(&target, &by);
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
                if let Some(key) = self.object_target(key_object, key_name.as_deref()) {
                    if !self.created_ix.contains_key(&target_key(&key)) {
                        self.count_removal(key, &by);
                    }
                }
            }
            Event::KeyClose { key_object } => self.keys.remove(key_object),
        }
    }

    fn unresolve(&mut self) {
        self.unresolved = self.unresolved.saturating_add(1);
    }

    /// The canonical path of a kernel file name, or `None` (counted unresolved).
    fn file_target(&mut self, name: Option<&str>) -> Option<TraceTarget> {
        let target = name
            .and_then(|n| self.devices.map(n))
            .map(|path| TraceTarget::Path { path })
            .filter(TraceTarget::is_canonical);
        if target.is_none() {
            self.unresolve();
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

    fn add_created(&mut self, target: TraceTarget, by: String) {
        let key = target_key(&target);
        if self.created_ix.contains_key(&key) {
            return;
        }
        if self.created.len() >= MAX_TRACKED {
            self.over_created = self.over_created.saturating_add(1);
            return;
        }
        self.created_ix.insert(key, self.created.len());
        self.created.push(Created { target, by });
    }

    /// `target` was removed: count it toward its direct parent, once, unless the tree made it.
    fn remove(&mut self, target: &TraceTarget, by: &str) {
        let key = target_key(target);
        if self.created_ix.contains_key(&key) {
            return;
        }
        if self.removed.contains(&key) {
            return;
        }
        if self.removed.len() < MAX_REMOVED {
            self.removed.insert(key);
        }
        match parent(target).filter(TraceTarget::is_canonical) {
            Some(container) => self.count_removal(container, by),
            None => self.unresolve(),
        }
    }

    /// One more direct child of `container` was removed by `by`.
    fn count_removal(&mut self, container: TraceTarget, by: &str) {
        let key = target_key(&container);
        let ix = match self.cleared_ix.get(&key) {
            Some(&ix) => ix,
            None if self.cleared.len() >= MAX_TRACKED => {
                self.over_cleared = self.over_cleared.saturating_add(1);
                return;
            }
            None => {
                self.cleared_ix.insert(key, self.cleared.len());
                self.cleared.push(Cleared {
                    target: container,
                    removed: 0,
                    by: Vec::new(),
                });
                self.cleared.len() - 1
            }
        };
        let Some(entry) = self.cleared.get_mut(ix) else {
            return;
        };
        entry.removed = entry.removed.saturating_add(1);
        match entry.by.iter_mut().find(|(name, _)| name == by) {
            Some((_, n)) => *n = n.saturating_add(1),
            None => entry.by.push((by.to_owned(), 1)),
        }
    }

    fn wait_for_name(&mut self, file_key: u64, by: String, old: Option<String>) {
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&file_key) {
            self.unresolve();
            return;
        }
        if let Some(_previous) = self.pending.insert(file_key, Pending { by, old }) {
            self.unresolve(); // the earlier rename's new name never came
        }
    }

    /// The document: `lost` is what Windows reported dropped (`EventsLost` + buffers lost).
    #[must_use]
    pub fn finish(self, lost: u64) -> TraceDoc {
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
            unresolved: self.unresolved.saturating_add(self.pending.len() as u64),
            created: Vec::new(),
            cleared: Vec::new(),
            omitted: TraceOmitted {
                created: self.over_created,
                cleared: self.over_cleared,
            },
        };
        let mut budget = Budget::new(&doc);
        for c in self.cleared {
            let by = busiest(&c.by);
            let entry = TraceCleared {
                target: c.target,
                removed: c.removed,
                by,
            };
            if entry.check().is_err() {
                doc.unresolved = doc.unresolved.saturating_add(1);
            } else if doc.cleared.len() >= MAX_TRACE_ENTRIES || !budget.fits_cleared(&entry) {
                doc.omitted.cleared = doc.omitted.cleared.saturating_add(1);
            } else {
                doc.cleared.push(entry);
            }
        }
        for c in self.created {
            let entry = TraceCreated {
                target: c.target,
                by: c.by,
            };
            if entry.check().is_err() {
                doc.unresolved = doc.unresolved.saturating_add(1);
            } else if doc.created.len() >= MAX_TRACE_ENTRIES || !budget.fits_created(&entry) {
                doc.omitted.created = doc.omitted.created.saturating_add(1);
            } else {
                doc.created.push(entry);
            }
        }
        if doc.lost > 0 || doc.unparsed > 0 || doc.omitted.cleared > 0 {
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
) -> TraceDoc {
    let mut reducer = Reducer::new(config);
    for raw in events {
        reducer.push(&raw);
    }
    reducer.finish(lost)
}

/// Whether the tree created `dos` or a directory it is in (tree rule b).
fn made_by_tree(created: &HashMap<(bool, String), usize>, dos: &str) -> bool {
    let folded = fold(dos);
    let mut at = folded.len();
    loop {
        if created.contains_key(&(false, folded[..at].to_owned())) {
            return true;
        }
        match folded[..at].rfind('\\') {
            Some(cut) if cut > 2 => at = cut,
            _ => return false,
        }
    }
}

/// `NT_SUCCESS`: a status from 0 to 0x7FFF_FFFF.
fn nt_success(status: u32) -> bool {
    status < 0x8000_0000
}

/// The image that removed the most, the first seen among equals.
fn busiest(by: &[(String, u32)]) -> String {
    let mut best: Option<&(String, u32)> = None;
    for e in by {
        if best.is_none_or(|b| e.1 > b.1) {
            best = Some(e);
        }
    }
    best.map(|b| b.0.clone()).unwrap_or_default()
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

    fn take(&mut self, share: usize) -> bool {
        match self.used.checked_add(share) {
            Some(total) if total <= MAX_TRACE_BYTES => {
                self.used = total;
                true
            }
            _ => false,
        }
    }

    fn fits_created(&mut self, entry: &TraceCreated) -> bool {
        let empty = self.probe.json_len_bound();
        self.probe.created.push(entry.clone());
        let share = self.probe.json_len_bound().saturating_sub(empty);
        self.probe.created.clear();
        self.take(share)
    }

    fn fits_cleared(&mut self, entry: &TraceCleared) -> bool {
        let empty = self.probe.json_len_bound();
        self.probe.cleared.push(entry.clone());
        let share = self.probe.json_len_bound().saturating_sub(empty);
        self.probe.cleared.clear();
        self.take(share)
    }
}
