//! `fingerprints.refresh` and `fingerprints.state` (docs/M4_PLAN.md §3.1, F3, package M4-PREHARVEST;
//! ENGINE_PLAN.md §6.2, the admin store): recording the programs of the broker's own inventory in
//! its admin-only store, so that a program removed outside Purge can be scanned from its record.
//!
//! # What is recorded
//!
//! The record **is** the harvest: the fingerprint `uninstall.prepare` writes, under the same name
//! (`fp-<SHA-256 of the program id>.json`), through the same [`Machine::write_fingerprint`] (the
//! checked `fp` handle, a temporary name, a rename over the old document). `leftovers.stored` and
//! `leftovers.scan {program_id}` read it back as they read a fingerprint of `prepare`, and the
//! external scan applies the policy's external-mode rule to its evidence at the trust it was recorded
//! with (no evidence kind of its own: the M4 plan's notes on ENGINE_PLAN §5.3).
//!
//! # Which programs, and what the client can say
//!
//! Every entry of the broker's own inventory in the machine scope or in the caller's hive. An entry
//! in another user's hive is never harvested for the caller. `program_ids` only narrows that list: an
//! id the broker does not list is reported as failed and nothing of it is read, and nothing else of
//! the request reaches the engine (I10).
//!
//! # One walk
//!
//! The programs are harvested by [`pipeline::harvest_many`]: one inventory, one baseline view, one
//! ownership index and one reference walk for all of them, on this request's thread in background
//! mode (lower CPU, I/O and memory priority; the walk's own threads keep normal priority).
//!
//! # The index
//!
//! `fp\index.json` beside the fingerprints holds per stored file its program, a gate hash
//! ([`gate`]: the caller's account, the Uninstall key's values and time, the modified time of the
//! install and uninstaller folders and the `unins*.dat` in them, its Windows Installer package, the
//! fingerprint schema and this broker's version), the record's size, when it was recorded, and since
//! when its program has been missing from the inventory. A program whose gate is unchanged, whose
//! record is younger than [`RECORD_MAX_AGE_DAYS`] and is still there (and passes the store's check)
//! is not harvested again. A program whose gate changes while it is harvested (uninstalled during the
//! run) keeps its old record and is recorded on the next run. The index is
//! advisory: a damaged or missing one makes every program look changed, never unchanged, and it is
//! rewritten whole (temporary name, rename) at the end of every run, a cancelled one included.
//!
//! # Limits and pruning
//!
//! A record over [`Limits::max_record_bytes`] is not written; once the store holds
//! [`Limits::max_records`] files or [`Limits::max_store_bytes`], a program without a record yet is
//! not recorded (failed: the store is full), while replacing an existing record stays allowed. A
//! record whose program has been missing from the inventory for [`PRUNE_AFTER_DAYS`] days is
//! removed; until then it is the proof an external scan needs. Presence is judged against the whole
//! inventory (every loaded hive), and a record of a program in another user's hive never starts its
//! absence in the caller's run: that user's own run judges it. Records the refresh did not write
//! (`prepare`'s) join the index on first sight, with their size read through the checked handle.
//!
//! # Whose record
//!
//! A record is per program, but what it holds is per user: the recording account's SID, hive and
//! profile leftovers, which the scan treats as the account the program is cleaned for. A client is
//! only ever given a record made for its own account ([`record_for`]): another account's is `gone`
//! to it. The caller's account is part of the gate, so a refresh by another account records the
//! program again, for itself.
//!
//! # The store
//!
//! Every file is reached through [`RecordStore`], whose live form ([`LiveRecords`]) opens the store's
//! checked `fp` ([`StorageRoots::fp_dir`]) and reads, replaces, lists and removes relative to that
//! handle ([`purge_exec::storage::DocDir`]): a store that is not admin-only, or a reparse point at
//! the data root or `fp`, is refused before anything is read (I10, I12). Nothing here opens a path.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use purge_engine::pipeline::{self, ManyStep, Settings, Sources};
use purge_exec::storage::{StorageError, StorageRoots};
use purge_identity::kbdata::Kb;
use purge_model::{FileTime, Fingerprint, FingerprintSchema, InventoryEntry, ProgramId};
use purge_rpc::error::{ErrorData, ErrorObject, NOT_AVAILABLE_YET};
use purge_rpc::methods::{
    FingerprintState, ProgramRef, Progress, RefreshFailure, RefreshParams, RefreshResult,
    ServerNotification, Warning,
};
use serde_json::{Value, json};

use crate::serve::Ctx;
use crate::uninstall::{Flow, FlowHandler, Machine};

/// A record whose program has been missing from the inventory this long is removed.
pub const PRUNE_AFTER_DAYS: u64 = 90;

/// A record this old is made again whatever its gate says: what the gate does not see (files moved
/// inside the same folder, a service or App Paths entry added later) reaches the record this late.
pub const RECORD_MAX_AGE_DAYS: u64 = 30;

/// The longest index the broker reads.
const MAX_INDEX_BYTES: u64 = 4 << 20;

/// The longest fingerprint whose size is read for the index (the most `leftovers.stored` reads).
const MAX_FP_BYTES: u64 = 64 << 20;

/// The index's file in `fp`.
pub const INDEX_NAME: &str = "index.json";

/// The schema of the index.
const INDEX_SCHEMA: &str = "purge.fpindex/0";

/// The code of a warning of the run as a whole (`RefreshResult::warnings`).
pub const REFRESH_WARNING: &str = "refresh_run";

/// The version of [`gate`]: a change of what it covers makes every record look changed once.
const GATE_VERSION: &str = "gate/2";

/// A temporary index file this much older than now belongs to no run in progress.
const INDEX_TEMP_STALE: Duration = Duration::from_secs(10 * 60);

/// The size and count limits of the store (module documentation, "Limits and pruning").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The largest record written.
    pub max_record_bytes: u64,
    /// The most bytes of records the store holds before no new program is recorded.
    pub max_store_bytes: u64,
    /// The most records the store holds before no new program is recorded.
    pub max_records: usize,
}

impl Limits {
    /// The broker's limits.
    pub const STORE: Limits = Limits {
        max_record_bytes: 16 << 20,
        max_store_bytes: 512 << 20,
        max_records: 4096,
    };
}

// ---------------------------------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------------------------------

/// The record files of the store besides the fingerprints themselves (which go through
/// [`Machine::read_fingerprint`] and [`Machine::write_fingerprint`]): the listing, the index and
/// removal. Names are only ever the store's own (`fp-<hash>.json`, [`INDEX_NAME`]), never a client's.
pub trait RecordStore: Send + Sync {
    /// The fingerprint files (`fp-<64 hex>.json`) with their last write times. An object that fails
    /// the store's check is not listed.
    ///
    /// # Errors
    ///
    /// When the store itself cannot be opened or fails its check.
    fn fingerprints(&self) -> Result<Vec<(String, SystemTime)>, ErrorObject>;

    /// The size of the record `name`, read through the store; `None` when there is none.
    ///
    /// # Errors
    ///
    /// When the object fails the store's check or cannot be read.
    fn size(&self, name: &str) -> Result<Option<u64>, ErrorObject>;

    /// The index's bytes; `None` when there is none.
    ///
    /// # Errors
    ///
    /// When it fails the store's check, is too large or cannot be read.
    fn read_index(&self) -> Result<Option<Vec<u8>>, ErrorObject>;

    /// Replaces the index with `bytes`, whole.
    ///
    /// # Errors
    ///
    /// When the store cannot be written.
    fn write_index(&self, bytes: &[u8]) -> Result<(), ErrorObject>;

    /// Removes the record `name`; `false` when there was none.
    ///
    /// # Errors
    ///
    /// When it fails the store's check (it is then set aside, not removed) or cannot be removed.
    fn remove(&self, name: &str) -> Result<bool, ErrorObject>;
}

/// The live store: the checked `fp` of the broker's data root, opened anew for every call.
#[derive(Debug, Clone)]
pub struct LiveRecords {
    store: StorageRoots,
}

impl LiveRecords {
    /// The store under `store`'s data root.
    pub fn new(store: StorageRoots) -> Self {
        LiveRecords { store }
    }
}

/// A store refusal as the client sees it, as `uninstall.rs` maps it: a failed integrity check (an
/// object renamed aside, a data root that is gone) is `store_integrity`, anything else a runtime
/// error.
fn store_error(error: StorageError) -> ErrorObject {
    match error {
        StorageError::Integrity { .. } | StorageError::NotInstalled(_) => {
            ErrorObject::server(ErrorData::StoreIntegrity {
                message: error.to_string(),
            })
        }
        other => ErrorObject::runtime(other.to_string()),
    }
}

/// Whether `name` is a temporary index file of [`LiveRecords::write_index`]:
/// `index.json.<pid>.tmp`, decimal.
fn is_index_temp(name: &str) -> bool {
    name.strip_prefix("index.json.")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|pid| {
            !pid.is_empty() && pid.len() <= 20 && pid.bytes().all(|b| b.is_ascii_digit())
        })
}

impl RecordStore for LiveRecords {
    fn fingerprints(&self) -> Result<Vec<(String, SystemTime)>, ErrorObject> {
        let fp = self.store.fp_dir().map_err(store_error)?;
        Ok(fp
            .list()
            .map_err(store_error)?
            .into_iter()
            .filter(|(name, _)| is_fingerprint_name(name))
            .collect())
    }

    fn size(&self, name: &str) -> Result<Option<u64>, ErrorObject> {
        let fp = self.store.fp_dir().map_err(store_error)?;
        Ok(fp
            .read(name, MAX_FP_BYTES)
            .map_err(store_error)?
            .map(|bytes| bytes.len() as u64))
    }

    fn read_index(&self) -> Result<Option<Vec<u8>>, ErrorObject> {
        let fp = self.store.fp_dir().map_err(store_error)?;
        fp.read(INDEX_NAME, MAX_INDEX_BYTES).map_err(store_error)
    }

    fn write_index(&self, bytes: &[u8]) -> Result<(), ErrorObject> {
        let fp = self.store.fp_dir().map_err(store_error)?;
        if let Some(stale) = SystemTime::now().checked_sub(INDEX_TEMP_STALE) {
            fp.sweep(is_index_temp, stale);
        }
        let temp = format!("{INDEX_NAME}.{}.tmp", std::process::id());
        fp.replace(INDEX_NAME, &temp, bytes).map_err(store_error)
    }

    fn remove(&self, name: &str) -> Result<bool, ErrorObject> {
        let fp = self.store.fp_dir().map_err(store_error)?;
        fp.remove(name).map_err(store_error)
    }
}

/// Whether `name` is a stored fingerprint's: `fp-<64 lower-case hex>.json`.
fn is_fingerprint_name(name: &str) -> bool {
    name.strip_prefix("fp-")
        .and_then(|rest| rest.strip_suffix(".json"))
        .is_some_and(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// The name a program's fingerprint is stored under, as `uninstall.rs` and purge-client name it (the
/// shared vector `crates/purge-client/fixtures/fingerprint-names.json` pins all three).
pub(crate) fn record_name(program: &ProgramId) -> String {
    let hash = purge_exec::journal::sha256_bytes(program.to_string().as_bytes());
    format!("fp-{hash}.json")
}

// ---------------------------------------------------------------------------------------------------
// The index
// ---------------------------------------------------------------------------------------------------

/// What the index says of one stored file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IndexEntry {
    /// Its program, when known (a record of `prepare` gets the program of its name, when the
    /// inventory lists it).
    pub program_id: Option<ProgramId>,
    /// The gate hash it was recorded at; `None`: unknown, so never unchanged.
    pub gate: Option<String>,
    /// Its size in bytes, when known.
    pub bytes: Option<u64>,
    /// When the refresh wrote it.
    pub recorded: Option<FileTime>,
    /// Since when its program has been missing from the inventory.
    pub absent_since: Option<FileTime>,
}

/// The index: per file name, what is known of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Index {
    pub files: BTreeMap<String, IndexEntry>,
}

impl Index {
    /// The index of `bytes`, or an empty one when they are not an index of this schema (a damaged
    /// index makes every program look changed, never unchanged). Entries with a name that is not a
    /// fingerprint's are dropped, and at most `max` are read.
    pub(crate) fn parse(bytes: &[u8], max: usize) -> Index {
        let Ok(doc) = serde_json::from_slice::<Value>(bytes) else {
            return Index::default();
        };
        if doc["schema"] != INDEX_SCHEMA {
            return Index::default();
        }
        let mut files = BTreeMap::new();
        for record in doc["records"].as_array().into_iter().flatten().take(max) {
            let Some(file) = record["file"].as_str().filter(|f| is_fingerprint_name(f)) else {
                continue;
            };
            let program_id = record["program_id"]
                .as_str()
                .and_then(|p| p.parse::<ProgramId>().ok())
                // A program id that does not hash to the file's name is not that file's program.
                .filter(|p| record_name(p) == file);
            let gate = record["gate"]
                .as_str()
                .filter(|g| g.len() == 64 && g.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_owned);
            files.insert(
                file.to_owned(),
                IndexEntry {
                    program_id,
                    gate,
                    bytes: record["bytes"].as_u64(),
                    recorded: record["recorded"].as_u64().map(FileTime),
                    absent_since: record["absent_since"].as_u64().map(FileTime),
                },
            );
        }
        Index { files }
    }

    /// The index as stored.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let records: Vec<Value> = self
            .files
            .iter()
            .map(|(file, e)| {
                json!({
                    "file": file,
                    "program_id": e.program_id.as_ref().map(ToString::to_string),
                    "gate": e.gate,
                    "bytes": e.bytes,
                    "recorded": e.recorded.map(|t| t.0),
                    "absent_since": e.absent_since.map(|t| t.0),
                })
            })
            .collect();
        serde_json::to_vec(&json!({ "schema": INDEX_SCHEMA, "records": records }))
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------------------------------

/// The gate hash of `entry` for the account `user_sid` (M4 plan, package 6): SHA-256 over the gate
/// version, the fingerprint schema, this broker's version, the account, the Uninstall key's last
/// write time and every value (name, type, data), the modified time of the uninstaller's folder and
/// the install location and the name, size and time of each `unins*.dat` in them (a folder of
/// Windows itself, `MsiExec.exe`'s, is left out: it changes with every update and holds no
/// `unins*.dat`), and the Windows Installer package's path, size and time. What cannot be read
/// hashes as such, so a key that turns readable or unreadable changes the gate.
pub(crate) fn gate(
    sources: Sources<'_>,
    entry: &InventoryEntry,
    env: &BTreeMap<String, String>,
    user_sid: &str,
) -> String {
    let mut text = String::new();
    let mut line = |s: &str| {
        text.push_str(s);
        text.push('\n');
    };
    line(GATE_VERSION);
    line(FingerprintSchema::ID);
    line(env!("CARGO_PKG_VERSION"));
    line(&entry.program_id.to_string());
    line(&format!("user {}", user_sid.to_ascii_uppercase()));
    match sources.reg.key_info(&entry.key_path) {
        Ok(info) => line(&format!("key {}", info.lwt.0)),
        Err(e) => line(&format!("key ! {e}")),
    }
    match sources.reg.values(&entry.key_path) {
        Ok(mut values) => {
            values.sort_by(|a, b| a.name.cmp(&b.name));
            for value in values {
                let hash = purge_exec::journal::sha256_bytes(&value.data.bytes);
                line(&format!(
                    "value {:?} {} {} {hash}",
                    value.name, value.data.ty, value.data.len
                ));
            }
        }
        Err(e) => line(&format!("values ! {e}")),
    }
    let commands = pipeline::uninstall_commands(entry, env);
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    for command in [commands.command.as_ref(), commands.quiet.as_ref()]
        .into_iter()
        .flatten()
    {
        if let Some(dir) = std::path::Path::new(&command.exe)
            .parent()
            .and_then(|p| p.to_str())
            .filter(|d| !d.is_empty())
        {
            dirs.insert(dir.to_ascii_lowercase());
        }
    }
    if let Some(location) = entry.install_location.as_deref().filter(|l| !l.is_empty()) {
        dirs.insert(location.trim_end_matches('\\').to_ascii_lowercase());
    }
    let windows = windows_dir(env);
    dirs.retain(|dir| {
        !(dir == &windows
            || dir
                .strip_prefix(windows.as_str())
                .is_some_and(|rest| rest.starts_with('\\')))
    });
    for dir in &dirs {
        match sources.fs.metadata(dir) {
            Ok(meta) => line(&format!("folder {dir} {:?}", meta.times.modified)),
            Err(e) => line(&format!("folder {dir} ! {e}")),
        }
        match sources.fs.list_dir(dir) {
            Ok(mut items) => {
                items.retain(|item| {
                    let name = item.name.to_ascii_lowercase();
                    name.starts_with("unins") && name.ends_with(".dat")
                });
                items.sort_by(|a, b| a.name.cmp(&b.name));
                for item in items {
                    line(&format!(
                        "dat {dir} {:?} {} {:?}",
                        item.name, item.meta.size, item.meta.times.modified
                    ));
                }
            }
            Err(e) => line(&format!("dir {dir} ! {e}")),
        }
    }
    if let Some(package) = entry.msi.as_ref().and_then(|m| m.local_package.as_deref()) {
        match sources.fs.metadata(package) {
            Ok(meta) => line(&format!(
                "package {package:?} {} {:?}",
                meta.size, meta.times.modified
            )),
            Err(e) => line(&format!("package {package:?} ! {e}")),
        }
    }
    purge_exec::journal::sha256_bytes(text.as_bytes()).to_string()
}

/// The Windows folder of `env` (`SystemRoot`, else `windir`, else `C:\Windows`), lower case and
/// without a trailing separator.
fn windows_dir(env: &BTreeMap<String, String>) -> String {
    let get = |name: &str| {
        env.iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(name) && !v.is_empty() && !v.contains('%'))
            .map(|(_, v)| v.clone())
    };
    get("SystemRoot")
        .or_else(|| get("windir"))
        .unwrap_or_else(|| r"C:\Windows".to_owned())
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// Whether a record made at `recorded` is still young enough at `now` to be kept when its gate is
/// unchanged ([`RECORD_MAX_AGE_DAYS`]); one from the future (a clock set back) is not.
fn young(recorded: Option<FileTime>, now: FileTime) -> bool {
    recorded.is_some_and(|t| t.0 <= now.0 && now.0 - t.0 < days(RECORD_MAX_AGE_DAYS))
}

// ---------------------------------------------------------------------------------------------------
// Whose record
// ---------------------------------------------------------------------------------------------------

/// Whether `fingerprint` was made for the account `user_sid`: the account the scan cleans it for
/// (its `user_sid`) is the client's. A record with no account, or another account's, is not.
pub(crate) fn is_record_of(fingerprint: &Fingerprint, user_sid: &str) -> bool {
    !fingerprint.user_sid.is_empty() && fingerprint.user_sid.eq_ignore_ascii_case(user_sid)
}

/// The stored record of `program` for the client `user_sid` (`leftovers.scan {program_id}`,
/// `leftovers.stored`): `None` when there is none, or when it was made for another account (its
/// hive and profile would be scanned as the client's own; F5, I7).
///
/// # Errors
///
/// When the store refuses the record.
pub(crate) fn record_for(
    machine: &dyn Machine,
    program: &ProgramId,
    user_sid: &str,
) -> Result<Option<Fingerprint>, ErrorObject> {
    Ok(machine
        .read_fingerprint(program)?
        .filter(|fingerprint| is_record_of(fingerprint, user_sid)))
}

// ---------------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------------

/// The programs a refresh may record for the account `user_sid`: the machine scope and that
/// account's hive, never another user's.
pub(crate) fn eligible<'d>(
    entries: &'d [InventoryEntry],
    user_sid: &str,
) -> Vec<&'d InventoryEntry> {
    entries
        .iter()
        .filter(|entry| {
            entry
                .hive_sid
                .as_deref()
                .is_none_or(|sid| sid.eq_ignore_ascii_case(user_sid))
        })
        .collect()
}

/// What a run is given besides the machine and the store.
pub(crate) struct Run<'a> {
    /// The checked account of the client.
    pub user_sid: &'a str,
    /// The engine settings of the broker.
    pub settings: &'a Settings,
    /// The store's limits.
    pub limits: Limits,
    /// Now.
    pub now: FileTime,
    /// Whether the request is to stop (a `$/cancel`, a lost client); asked before each program and
    /// before each write.
    pub cancelled: &'a dyn Fn() -> bool,
    /// One call per program started (the program, how many were started before it, how many will
    /// be harvested in all); `false` stops the run as a cancel does (the client is gone).
    pub progress: &'a mut dyn FnMut(&ProgramRef, u64, u64) -> bool,
}

/// `n` days in `FILETIME` ticks.
fn days(n: u64) -> u64 {
    n * 24 * 60 * 60 * 10_000_000
}

/// `fingerprints.refresh` over `machine` and `records`: see the module documentation.
///
/// # Errors
///
/// When the store cannot be opened or fails its check (nothing is harvested then), or when the
/// index cannot be written at the end (every record written before is whole; the next run records
/// them again).
pub(crate) fn run_refresh(
    machine: &dyn Machine,
    records: &dyn RecordStore,
    params: &RefreshParams,
    run: Run<'_>,
) -> Result<RefreshResult, ErrorObject> {
    let Run {
        user_sid,
        settings,
        limits,
        now,
        cancelled,
        progress,
    } = run;
    // The store first: a store that fails its check is refused before anything is read.
    let listing = records.fingerprints()?;
    let mut index = match records.read_index() {
        Ok(Some(bytes)) => Index::parse(&bytes, limits.max_records.saturating_mul(2)),
        // A damaged or refused index (set aside by the check) only costs a full run.
        Ok(None) | Err(_) => Index::default(),
    };

    let sources = machine.sources();
    let inventory = pipeline::inventory(sources);
    let env = sources.sys.env().unwrap_or_default();
    let machine_env = sources.sys.machine_env().unwrap_or_default();
    let eligible = eligible(&inventory.doc.entries, user_sid);
    // Presence is judged against the whole inventory: a program another user has is present.
    let by_name: BTreeMap<String, &InventoryEntry> = inventory
        .doc
        .entries
        .iter()
        .map(|entry| (record_name(&entry.program_id), entry))
        .collect();

    // The index follows the store: files that are gone leave it, files it does not know join it.
    let listed: BTreeSet<&str> = listing.iter().map(|(name, _)| name.as_str()).collect();
    index.files.retain(|name, _| listed.contains(name.as_str()));
    for (name, _) in &listing {
        if !index.files.contains_key(name) {
            let bytes = records.size(name).ok().flatten();
            index.files.insert(
                name.clone(),
                IndexEntry {
                    bytes,
                    ..IndexEntry::default()
                },
            );
        }
    }
    // Presence: a record of a listed program is present; any other starts (or keeps) its absence,
    // unless it is known to be of a program in another user's hive, whose hive may just not be
    // loaded now: that user's own run judges it.
    for (name, entry) in &mut index.files {
        match by_name.get(name) {
            Some(program) => {
                entry.program_id = Some(program.program_id.clone());
                entry.absent_since = None;
            }
            None => {
                let others = entry
                    .program_id
                    .as_ref()
                    .is_some_and(|p| !crate::session::program_hive_allowed(p, user_sid));
                if !others {
                    entry.absent_since.get_or_insert(now);
                }
            }
        }
    }

    // Pruning: records of programs missing for longer than the limit. A record that fails the
    // store's check is set aside by the store instead, and leaves the index too.
    let mut removed = 0u32;
    let cutoff = now.0.saturating_sub(days(PRUNE_AFTER_DAYS));
    let stale: Vec<String> = index
        .files
        .iter()
        .filter(|(_, e)| e.absent_since.is_some_and(|t| t.0 < cutoff))
        .map(|(name, _)| name.clone())
        .collect();
    for name in stale {
        let gone = records.remove(&name);
        index.files.remove(&name);
        if gone.is_ok() {
            removed += 1;
        }
    }

    // The programs of this run.
    let mut failed = Vec::new();
    let targets: Vec<&InventoryEntry> = match &params.program_ids {
        None => eligible.clone(),
        Some(ids) => {
            let mut out: Vec<&InventoryEntry> = Vec::new();
            for id in ids.as_slice() {
                match eligible.iter().find(|entry| entry.program_id == *id) {
                    Some(entry) => {
                        if !out.iter().any(|e| e.program_id == *id) {
                            out.push(*entry);
                        }
                    }
                    None => failed.push(RefreshFailure {
                        program: ProgramRef {
                            program_id: id.clone(),
                            name: id.to_string(),
                        },
                        reason: "Purge does not list this program for this account now.".into(),
                    }),
                }
            }
            out
        }
    };
    let mut unchanged = 0u32;
    let mut gates: BTreeMap<ProgramId, String> = BTreeMap::new();
    let mut to_harvest: Vec<ProgramId> = Vec::new();
    // A machine-scope entry is read with the machine environment only (as `prepare` resolves its
    // commands); a per-user one with the user's.
    let gate_of = |entry: &InventoryEntry| {
        let command_env = if entry.hive_sid.is_none() {
            &machine_env
        } else {
            &env
        };
        gate(sources, entry, command_env, user_sid)
    };
    for entry in &targets {
        let gate = gate_of(entry);
        let current = index
            .files
            .get(&record_name(&entry.program_id))
            .is_some_and(|e| e.gate.as_deref() == Some(gate.as_str()) && young(e.recorded, now));
        if current {
            unchanged += 1;
        } else {
            to_harvest.push(entry.program_id.clone());
        }
        gates.insert(entry.program_id.clone(), gate);
    }

    let entries: BTreeMap<&ProgramId, &InventoryEntry> =
        targets.iter().map(|e| (&e.program_id, *e)).collect();
    let names: BTreeMap<&ProgramId, &str> = targets
        .iter()
        .map(|e| (&e.program_id, e.display_name.as_str()))
        .collect();
    let program_ref = |program: &ProgramId| ProgramRef {
        program_id: program.clone(),
        name: names
            .get(program)
            .map_or_else(|| program.to_string(), |n| (*n).to_owned()),
    };
    let mut recorded = 0u32;
    let mut was_cancelled = false;
    let total = to_harvest.len() as u64;
    let many = {
        let _background = Background::enter();
        pipeline::harvest_many(
            sources,
            &inventory,
            &to_harvest,
            Kb::shipped(),
            settings,
            &mut |step| match step {
                ManyStep::Start {
                    program, index: i, ..
                } => {
                    if cancelled() || !progress(&program_ref(program), i as u64, total) {
                        was_cancelled = true;
                        return ControlFlow::Break(());
                    }
                    ControlFlow::Continue(())
                }
                ManyStep::Done { program, result } => {
                    if cancelled() {
                        // Nothing more is written after a cancel; what was written is whole.
                        was_cancelled = true;
                        return ControlFlow::Break(());
                    }
                    // A program that changed while it was harvested (uninstalled during the run)
                    // keeps the record it had: the harvest may have read it half gone.
                    let before = gates.get(program);
                    let after = entries.get(program).map(|entry| gate_of(entry));
                    if result.is_ok() && (before.is_none() || before != after.as_ref()) {
                        failed.push(RefreshFailure {
                            program: program_ref(program),
                            reason: "It changed while it was being recorded; it is recorded on \
                                     the next run."
                                .into(),
                        });
                        return ControlFlow::Continue(());
                    }
                    match result {
                        // A record no client of this account would be given (`record_for`) is
                        // not written over the one there is.
                        Ok(harvested) if !is_record_of(&harvested.report.fingerprint, user_sid) => {
                            failed.push(RefreshFailure {
                                program: program_ref(program),
                                reason: "It was read for another account than this one.".into(),
                            });
                        }
                        Ok(harvested) => match store_one(
                            machine,
                            &mut index,
                            limits,
                            now,
                            program,
                            &harvested.report.fingerprint,
                            gates.get(program).cloned(),
                        ) {
                            Ok(()) => recorded += 1,
                            Err(reason) => failed.push(RefreshFailure {
                                program: program_ref(program),
                                reason,
                            }),
                        },
                        Err(e) => failed.push(RefreshFailure {
                            program: program_ref(program),
                            reason: format!("It could not be read: {e}"),
                        }),
                    }
                    ControlFlow::Continue(())
                }
            },
        )
    };
    records.write_index(&index.to_bytes())?;
    // What the run as a whole met (the shared walk passing its cap, the inventory, the baseline).
    let warnings = many
        .warnings
        .into_iter()
        .map(|message| Warning {
            code: REFRESH_WARNING.to_owned(),
            message,
        })
        .collect();
    Ok(RefreshResult {
        recorded,
        unchanged,
        failed,
        removed,
        cancelled: was_cancelled,
        warnings,
    })
}

/// Writes one record within the limits and notes it in the index; the reason in words otherwise.
fn store_one(
    machine: &dyn Machine,
    index: &mut Index,
    limits: Limits,
    now: FileTime,
    program: &ProgramId,
    fingerprint: &Fingerprint,
    gate: Option<String>,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(fingerprint)
        .map_err(|e| format!("Its record could not be made: {e}"))?
        .len() as u64;
    if bytes > limits.max_record_bytes {
        return Err(format!(
            "Its record would be {bytes} bytes, more than the {} a record may have.",
            limits.max_record_bytes
        ));
    }
    let name = record_name(program);
    if !index.files.contains_key(&name) {
        let held: u64 = index.files.values().filter_map(|e| e.bytes).sum();
        if index.files.len() >= limits.max_records
            || held.saturating_add(bytes) > limits.max_store_bytes
        {
            return Err("Purge's record store is full.".into());
        }
    }
    machine
        .write_fingerprint(program, fingerprint)
        .map_err(|e| format!("Its record could not be stored: {}", e.message))?;
    index.files.insert(
        name,
        IndexEntry {
            program_id: Some(program.clone()),
            gate,
            bytes: Some(bytes),
            recorded: Some(now),
            absent_since: None,
        },
    );
    Ok(())
}

/// The calling thread in background mode while it lives (lower CPU, I/O and memory priority).
struct Background(bool);

impl Background {
    fn enter() -> Background {
        Background(purge_win::process::set_thread_background(true).is_ok())
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        if self.0 {
            let _ = purge_win::process::set_thread_background(false);
        }
    }
}

/// `fingerprints.state` over `machine` and `records`.
///
/// # Errors
///
/// When the store cannot be opened or fails its check.
pub(crate) fn run_state(
    machine: &dyn Machine,
    records: &dyn RecordStore,
    user_sid: &str,
) -> Result<FingerprintState, ErrorObject> {
    let listing = records.fingerprints()?;
    let inventory = pipeline::inventory(machine.sources());
    let eligible = eligible(&inventory.doc.entries, user_sid);
    let listed: BTreeSet<&str> = listing.iter().map(|(name, _)| name.as_str()).collect();
    let recorded = eligible
        .iter()
        .filter(|entry| listed.contains(record_name(&entry.program_id).as_str()))
        .count();
    let last = listing.iter().map(|(_, time)| *time).max().map(file_time);
    Ok(FingerprintState {
        programs: u32::try_from(eligible.len()).unwrap_or(u32::MAX),
        recorded: u32::try_from(recorded).unwrap_or(u32::MAX),
        last,
    })
}

/// `time` as a `FILETIME`.
fn file_time(time: SystemTime) -> FileTime {
    /// `FILETIME` of the Unix epoch.
    const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    let since = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() / 100);
    FileTime(UNIX_EPOCH_TICKS.saturating_add(u64::try_from(since).unwrap_or(u64::MAX)))
}

/// The store of `machine`, or the reason there is none.
fn records_of(machine: &dyn Machine) -> Result<Box<dyn RecordStore + '_>, ErrorObject> {
    machine.records().ok_or_else(|| {
        ErrorObject::runtime(format!(
            "recording is {NOT_AVAILABLE_YET} of this broker: it has no record store"
        ))
    })
}

/// `fingerprints.refresh` ⇢ `refresh.progress`.
pub(crate) fn refresh<H: FlowHandler>(
    flow: &Flow,
    ctx: &Ctx<'_, H>,
    params: &RefreshParams,
) -> Result<Value, ErrorObject> {
    let machine = flow.machine();
    let records = records_of(machine)?;
    let mut progress = |program: &ProgramRef, done: u64, total: u64| {
        let notification = ServerNotification::RefreshProgress(Progress {
            request: ctx.request(),
            program_id: Some(program.program_id.clone()),
            phase: format!("Recording {} of {total}: {}", done + 1, program.name),
            done,
            total: Some(total),
            grace_wait_secs: None,
        });
        ctx.notify(&notification).is_ok()
    };
    let result = run_refresh(
        machine,
        &*records,
        params,
        Run {
            user_sid: ctx.user_sid(),
            settings: ctx.settings(),
            limits: Limits::STORE,
            now: crate::purge::system_now(),
            cancelled: &|| ctx.cancelled(),
            progress: &mut progress,
        },
    )?;
    serde_json::to_value(result).map_err(|e| ErrorObject::runtime(e.to_string()))
}

/// `fingerprints.state`.
pub(crate) fn state<H: FlowHandler>(flow: &Flow, ctx: &Ctx<'_, H>) -> Result<Value, ErrorObject> {
    let machine = flow.machine();
    let records = records_of(machine)?;
    let state = run_state(machine, &*records, ctx.user_sid())?;
    serde_json::to_value(state).map_err(|e| ErrorObject::runtime(e.to_string()))
}

#[cfg(test)]
#[path = "refresh_tests.rs"]
mod tests;
