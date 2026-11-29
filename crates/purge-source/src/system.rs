//! The [`SystemSource`] trait: machine and session facts the pipeline needs besides the registry and the
//! filesystem (ENGINE_PLAN.md §3.2, §4.1 MSI, §5.2 fingerprint `os`/`user_sid`, APPX-MIN packages).
//!
//! Facts are about the **interactive user** (the one whose apps are being cleaned), not necessarily the
//! account the engine runs as: the environment map, the known folders and `user_sid` all describe that
//! user.

use std::collections::BTreeMap;

use crate::registry::RegistrySource;
use crate::sysobj::{MsiTables, TaskInfo};
use crate::types::{
    FileTime, KeyInfo, KnownFolder, MsiContextState, MsiProduct, OsInfo, PackageInfo, ProcessInfo,
    ProfileInfo, REG_LINK, RegData, RegValue, SourceError, SourceResult,
};

/// Read-only machine and session facts. Object safe; implementations are shared across threads.
pub trait SystemSource: Send + Sync {
    /// Windows edition, build and UBR (selects the `(edition, build)` baseline).
    fn os_info(&self) -> SourceResult<OsInfo>;

    /// The interactive user's SID.
    fn user_sid(&self) -> SourceResult<String>;

    /// Whether the engine runs with an elevated token.
    fn elevated(&self) -> bool;

    /// Every profile from `ProfileList`.
    fn profiles(&self) -> SourceResult<Vec<ProfileInfo>>;

    /// The known folders of the interactive user and the machine. A folder the source could not
    /// resolve is missing from the map.
    fn known_folders(&self) -> SourceResult<BTreeMap<KnownFolder, String>>;

    /// The interactive user's environment block (system + user + volatile), with variable **names
    /// upper-cased** and values expanded.
    fn env(&self) -> SourceResult<BTreeMap<String, String>>;

    /// The machine environment block only (values Windows derives plus
    /// `HKLM\...\Session Manager\Environment`), with variable **names upper-cased** and values
    /// expanded. It never contains a value from the interactive user's `HKCU\Environment`; an
    /// elevated command is expanded and started with this map (review M3-R2 B1/S4).
    fn machine_env(&self) -> SourceResult<BTreeMap<String, String>>;

    /// The running processes.
    fn processes(&self) -> SourceResult<Vec<ProcessInfo>>;

    /// Every installed MSI product in every context visible to the engine.
    fn msi_products(&self) -> SourceResult<Vec<MsiProduct>>;

    /// The state of one ProductCode (`{GUID}`, case-insensitive) in each installation context.
    fn msi_product_state_all(&self, code: &str) -> SourceResult<Vec<MsiContextState>>;

    /// The registered AppX/MSIX packages (APPX-MIN).
    fn packages(&self) -> SourceResult<Vec<PackageInfo>>;

    /// The tables of one cached MSI package, by its `LocalPackage` path (compared case-insensitively).
    /// Within the [`crate::sysobj`] limits: a cut or dropped row sets [`MsiTables::truncated`]. A package
    /// that does not exist is [`SourceError::NotFound`](crate::types::SourceError::NotFound); a source
    /// that holds no tables is `NotCaptured`.
    fn msi_tables(&self, local_package: &str) -> SourceResult<MsiTables>;

    /// Every scheduled task the source can see; more than [`MAX_TASKS`](crate::sysobj::MAX_TASKS) is an
    /// error. A task the scanning user cannot read keeps an empty action list.
    fn tasks(&self) -> SourceResult<Vec<TaskInfo>>;

    /// The current time.
    fn now(&self) -> FileTime;

    /// A read-only view of the hive of `profile`, another user's (M4-PROFILES, docs/M4_PLAN.md
    /// package 14): loaded under `HKU\<SID>` when that user is logged on, otherwise the hive file
    /// `<profile>\NTUSER.DAT` opened read-only and checked first (not a reparse point, one link, its
    /// final path the one asked for, owned by the profile's SID or [`HIVE_FILE_OWNERS`]), read into a
    /// [`HiveSnapshot`] and closed again. A hive is never loaded, never copied and no privilege is
    /// raised for it. [`SourceError::NotFound`]: the profile has no hive file. The default answers
    /// [`SourceError::NotCaptured`] (a source that knows nothing of other profiles).
    fn profile_hive(&self, profile: &ProfileInfo) -> SourceResult<ProfileHive<'_>> {
        let _ = profile;
        Err(SourceError::NotCaptured)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Another profile's hive (M4-PROFILES)
// ---------------------------------------------------------------------------------------------------------

/// How [`SystemSource::profile_hive`] reached a profile's hive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HiveAccess {
    /// The user is logged on: the hive is loaded under `HKU\<SID>` and is read there, live.
    Loaded,
    /// The user is not logged on: the hive file was opened read-only (`purge_win::offreg`), the parts
    /// of [`snapshot_hive`] were read into memory, and the file was closed again.
    Offline,
}

/// A read-only view of another profile's `HKU\<SID>` hive (docs/M4_PLAN.md package 14).
///
/// [`ProfileHive::reg`] answers keys under `HKU\<SID>` only, in the canonical spelling every source
/// uses, and refuses any other key with [`SourceError::InvalidPath`]: a reader cannot reach the
/// machine or another user through it. A [`HiveAccess::Loaded`] hive is read live and in full; a
/// [`HiveAccess::Offline`] one holds what [`snapshot_hive`] captured and answers
/// [`SourceError::NotCaptured`] for the rest.
pub struct ProfileHive<'a> {
    /// The profile's SID.
    pub sid: String,
    /// How the hive was reached.
    pub access: HiveAccess,
    /// The view.
    pub reg: Box<dyn RegistrySource + 'a>,
    /// An offline hive's snapshot stopped at its caps ([`SnapshotCaps`]): some keys or value data of
    /// the hive are not captured. Always `false` for a loaded hive.
    pub truncated: bool,
    /// The cut reached the per-user Uninstall capture ([`HiveSnapshot::uninstall_truncated`]): that
    /// user's programs may be missing. Implies `truncated`.
    pub uninstall_truncated: bool,
}

impl std::fmt::Debug for ProfileHive<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileHive")
            .field("sid", &self.sid)
            .field("access", &self.access)
            .finish_non_exhaustive()
    }
}

/// The owners besides the profile's own SID that a profile's offline hive file may have: SYSTEM and
/// the Administrators group. A file owned by anyone else is not opened.
pub const HIVE_FILE_OWNERS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// The hive file of a profile, below its `ProfileImagePath`.
pub const HIVE_FILE: &str = "NTUSER.DAT";

/// Whether `sid` is the SID of a user account whose profile can hold that user's own installs: a local
/// or domain account (`S-1-5-21-…`) or an Entra ID account (`S-1-12-1-…`), written with digits and
/// dashes only. Service accounts (`S-1-5-18/19/20`), `.DEFAULT`, `.bak` leftovers of a broken
/// profile and anything else are not.
pub fn is_profile_sid(sid: &str) -> bool {
    let well_formed = sid.get(2..).is_some_and(|rest| {
        !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '-')
    }) && !sid.ends_with('-')
        && !sid.contains("--");
    let prefix = |p: &str| {
        sid.len() > p.len()
            && sid
                .get(..p.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(p))
    };
    well_formed && (prefix("S-1-5-21-") || prefix("S-1-12-1-"))
}

/// `HKU\<sid>`.
fn hive_root(sid: &str) -> String {
    format!(r"HKU\{sid}")
}

/// The path of `key` inside `HKU\<sid>` (empty for the hive root), or `None` when `key` is not under
/// it. Compared without regard to case; separators doubled or trailing are tolerated as the sources
/// tolerate them.
fn inside_hive<'k>(key: &'k str, sid: &str) -> Option<&'k str> {
    let root = hive_root(sid);
    let head = key.get(..root.len())?;
    if !head.eq_ignore_ascii_case(&root) {
        return None;
    }
    let rest = &key[root.len()..];
    if rest.is_empty() {
        return Some("");
    }
    rest.strip_prefix('\\').map(|r| r.trim_matches('\\'))
}

fn outside(key: &str, sid: &str) -> SourceError {
    SourceError::InvalidPath(format!("{key} is not in the hive HKU\\{sid}"))
}

/// A registry source restricted to `HKU\<sid>`: every call for a key under it goes to the inner source,
/// every other key is [`SourceError::InvalidPath`]. The view of a loaded profile hive.
pub struct HiveScope<'a> {
    sid: String,
    inner: &'a dyn RegistrySource,
}

impl<'a> HiveScope<'a> {
    /// The view of `HKU\<sid>` in `inner`.
    pub fn new(sid: impl Into<String>, inner: &'a dyn RegistrySource) -> Self {
        Self {
            sid: sid.into(),
            inner,
        }
    }

    fn check(&self, key: &str) -> SourceResult<()> {
        inside_hive(key, &self.sid)
            .map(|_| ())
            .ok_or_else(|| outside(key, &self.sid))
    }
}

impl RegistrySource for HiveScope<'_> {
    fn key_info(&self, key: &str) -> SourceResult<KeyInfo> {
        self.check(key)?;
        self.inner.key_info(key)
    }

    fn subkeys(&self, key: &str) -> SourceResult<Vec<String>> {
        self.check(key)?;
        self.inner.subkeys(key)
    }

    fn values(&self, key: &str) -> SourceResult<Vec<RegValue>> {
        self.check(key)?;
        self.inner.values(key)
    }

    fn value(&self, key: &str, name: &str) -> SourceResult<RegData> {
        self.check(key)?;
        self.inner.value(key, name)
    }

    fn loaded_user_sids(&self) -> SourceResult<Vec<String>> {
        Ok(vec![self.sid.clone()])
    }

    fn current_control_set(&self) -> SourceResult<u32> {
        self.inner.current_control_set()
    }
}

/// One key as a [`HiveKeyReader`] reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawKey {
    /// The direct subkeys with their last-write times (FILETIME ticks; 0 when unknown).
    pub subkeys: Vec<(String, u64)>,
    /// Every subkey is in [`RawKey::subkeys`].
    pub subkeys_complete: bool,
    /// The values (data the reader left out is [`RegData::unknown`]).
    pub values: Vec<RegValue>,
    /// Every value is in [`RawKey::values`].
    pub values_complete: bool,
    /// The key is a registry link to this target (also recognised from a `SymbolicLinkValue` of type
    /// `REG_LINK` among the values).
    pub link: Option<String>,
}

/// Reads one key of a hive by its path relative to the hive root (`""` is the root). `Ok(None)`: the
/// key does not exist.
pub trait HiveKeyReader {
    /// The key at `path`, with at most `data_budget` bytes of value data in all: the data of a value
    /// that does not fit is left out ([`RegData::unknown`] with its length), its name and type kept.
    fn read(&self, path: &str, data_budget: usize) -> SourceResult<Option<RawKey>>;
}

/// A [`HiveKeyReader`] over the keys `HKU\<sid>\…` of a registry source (a fixture's offline hive, or
/// any source a test hands in).
pub struct SourceHiveReader<'a> {
    /// The source.
    pub reg: &'a dyn RegistrySource,
    /// The hive.
    pub sid: &'a str,
}

impl HiveKeyReader for SourceHiveReader<'_> {
    fn read(&self, path: &str, data_budget: usize) -> SourceResult<Option<RawKey>> {
        let key = if path.is_empty() {
            hive_root(self.sid)
        } else {
            format!(r"{}\{path}", hive_root(self.sid))
        };
        let info = match self.reg.key_info(&key) {
            Ok(info) => info,
            Err(SourceError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut subkeys = Vec::new();
        for name in self.reg.subkeys(&key)? {
            let lwt = self
                .reg
                .key_info(&format!(r"{key}\{name}"))
                .map_or(0, |info| info.lwt.0);
            subkeys.push((name, lwt));
        }
        let mut left = data_budget;
        let values = self
            .reg
            .values(&key)?
            .into_iter()
            .map(|v| {
                let len = v.data.bytes.len();
                if len <= left {
                    left -= len;
                    v
                } else {
                    RegValue {
                        data: RegData::unknown(v.data.ty, v.data.len),
                        name: v.name,
                    }
                }
            })
            .collect();
        Ok(Some(RawKey {
            subkeys,
            subkeys_complete: true,
            values,
            values_complete: true,
            link: info.is_link.then(|| info.link_target.unwrap_or_default()),
        }))
    }
}

/// Most keys one [`snapshot_hive`] holds; a hive with more leaves the rest uncaptured.
pub const SNAPSHOT_MAX_KEYS: usize = 20_000;

/// Most bytes of value data one [`snapshot_hive`] holds in all.
pub const SNAPSHOT_MAX_BYTES: usize = 16 * 1024 * 1024;

/// The caps of one [`snapshot_hive_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotCaps {
    /// Most keys held.
    pub max_keys: usize,
    /// Most bytes of value data held in all.
    pub max_bytes: usize,
}

impl Default for SnapshotCaps {
    fn default() -> Self {
        SnapshotCaps {
            max_keys: SNAPSHOT_MAX_KEYS,
            max_bytes: SNAPSHOT_MAX_BYTES,
        }
    }
}

/// Levels below `Software` that [`snapshot_hive`] reads (`Software\<Vendor>\<Product>\…`, four deep).
pub const SNAPSHOT_SOFTWARE_DEPTH: usize = 4;

/// The `Software` subkeys [`snapshot_hive`] leaves out, directly below `Software` and below
/// `Software\WOW6432Node`: Windows' own settings, the link to the classes hive, and policies.
pub const SNAPSHOT_SKIPPED: [&str; 3] = ["Microsoft", "Classes", "Policies"];

/// The per-user Uninstall key, relative to the hive root.
pub const HIVE_UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

/// One key of a [`HiveSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapKey {
    lwt: u64,
    /// `None`: the listing was not captured.
    subkeys: Option<Vec<String>>,
    /// `None`: the values were not captured (or not all of them).
    values: Option<Vec<RegValue>>,
    n_values: u32,
    n_subkeys: u32,
    link_target: Option<String>,
}

/// What [`snapshot_hive`] read of an offline profile hive: the root's listing, the `Software` tree to
/// [`SNAPSHOT_SOFTWARE_DEPTH`] levels without [`SNAPSHOT_SKIPPED`], and the per-user Uninstall key
/// with every entry's values. A [`RegistrySource`] of keys `HKU\<SID>\…`:
///
/// - a captured key answers as read;
/// - a key whose parent was listed in full and does not hold it is [`SourceError::NotFound`];
/// - a key below a link is [`SourceError::ReparsePoint`] (links are reported, never followed);
/// - anything else, and the values or listing of a key that was only passed through, is
///   [`SourceError::NotCaptured`]: unknown, never "gone".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiveSnapshot {
    sid: String,
    /// Keys by their folded path relative to the hive root.
    keys: BTreeMap<String, SnapKey>,
    /// A cap cut the capture somewhere (the report-only part or the Uninstall part).
    truncated: bool,
    /// A cap cut the per-user Uninstall capture itself: some programs, or some of their values, are
    /// missing, and what they protect is not known.
    uninstall_truncated: bool,
}

/// Case-folds a relative key path the way every source compares names.
fn fold_rel(path: &str) -> String {
    path.split('\\')
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join("\\")
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!(r"{parent}\{name}")
    }
}

/// The target of a registry link key: its `SymbolicLinkValue` of type `REG_LINK`.
fn link_target_of(values: &[RegValue]) -> Option<String> {
    values
        .iter()
        .find(|v| v.data.ty == REG_LINK && v.name.eq_ignore_ascii_case("SymbolicLinkValue"))
        .map(|v| v.data.link_target().unwrap_or_default())
}

impl HiveSnapshot {
    /// The SID of the hive.
    pub fn sid(&self) -> &str {
        &self.sid
    }

    /// How many keys were captured.
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Whether [`SNAPSHOT_MAX_KEYS`] cut the capture.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Whether the cut reached the per-user Uninstall capture (which protects files), not only the
    /// report-only part of the hive. Implies [`truncated`](Self::truncated).
    pub fn uninstall_truncated(&self) -> bool {
        self.uninstall_truncated
    }

    fn insert(
        &mut self,
        path: &str,
        lwt: u64,
        key: &RawKey,
        listing: bool,
        values: bool,
    ) -> Option<String> {
        let link_target = key.link.clone().or_else(|| link_target_of(&key.values));
        let snap = SnapKey {
            lwt,
            subkeys: (listing && key.subkeys_complete)
                .then(|| key.subkeys.iter().map(|(n, _)| n.clone()).collect()),
            values: (values && key.values_complete).then(|| key.values.clone()),
            n_values: u32::try_from(key.values.len()).unwrap_or(u32::MAX),
            n_subkeys: u32::try_from(key.subkeys.len()).unwrap_or(u32::MAX),
            link_target: link_target.clone(),
        };
        self.keys.insert(fold_rel(path), snap);
        link_target
    }

    /// The captured key at the relative path `rel`, or why there is none.
    fn find(&self, rel: &str) -> SourceResult<&SnapKey> {
        let folded = fold_rel(rel);
        // Below a captured link the real tree is elsewhere: never followed.
        let segments: Vec<&str> = folded.split('\\').filter(|s| !s.is_empty()).collect();
        for n in 0..segments.len() {
            let above = segments[..n].join("\\");
            if self
                .keys
                .get(&above)
                .is_some_and(|k| k.link_target.is_some())
            {
                return Err(SourceError::ReparsePoint);
            }
        }
        if let Some(key) = self.keys.get(&folded) {
            return Ok(key);
        }
        let (parent, leaf) = folded.rsplit_once('\\').unwrap_or(("", folded.as_str()));
        match self.keys.get(parent).and_then(|p| p.subkeys.as_ref()) {
            Some(listing) if !listing.iter().any(|n| n.to_lowercase() == leaf) => {
                Err(SourceError::NotFound)
            }
            _ => Err(SourceError::NotCaptured),
        }
    }

    fn rel<'k>(&self, key: &'k str) -> SourceResult<&'k str> {
        inside_hive(key, &self.sid).ok_or_else(|| outside(key, &self.sid))
    }
}

impl RegistrySource for HiveSnapshot {
    fn key_info(&self, key: &str) -> SourceResult<KeyInfo> {
        let k = self.find(self.rel(key)?)?;
        Ok(KeyInfo {
            lwt: FileTime(k.lwt),
            n_values: k.n_values,
            n_subkeys: k.n_subkeys,
            is_link: k.link_target.is_some(),
            link_target: k.link_target.clone(),
            ti_owned: None,
        })
    }

    fn subkeys(&self, key: &str) -> SourceResult<Vec<String>> {
        self.find(self.rel(key)?)?
            .subkeys
            .clone()
            .ok_or(SourceError::NotCaptured)
    }

    fn values(&self, key: &str) -> SourceResult<Vec<RegValue>> {
        self.find(self.rel(key)?)?
            .values
            .clone()
            .ok_or(SourceError::NotCaptured)
    }

    fn value(&self, key: &str, name: &str) -> SourceResult<RegData> {
        let values = self
            .find(self.rel(key)?)?
            .values
            .as_ref()
            .ok_or(SourceError::NotCaptured)?;
        values
            .iter()
            .find(|v| v.name.to_lowercase() == name.to_lowercase())
            .map(|v| v.data.clone())
            .ok_or(SourceError::NotFound)
    }

    fn loaded_user_sids(&self) -> SourceResult<Vec<String>> {
        // Not loaded: the view names its hive so that a caller enumerating "the user hives" of this
        // source finds it.
        Ok(vec![self.sid.clone()])
    }

    fn current_control_set(&self) -> SourceResult<u32> {
        Err(SourceError::NotCaptured)
    }
}

/// [`snapshot_hive_with`] at the default caps.
pub fn snapshot_hive(sid: &str, reader: &dyn HiveKeyReader) -> SourceResult<HiveSnapshot> {
    snapshot_hive_with(sid, reader, SnapshotCaps::default())
}

/// Reads the parts of a profile hive the M4-PROFILES readers need into memory (see [`HiveSnapshot`]),
/// within `caps`, in the order of what they protect: first the per-user Uninstall key with every
/// entry's values (the programs that protect their files), then `Software` breadth-first with values
/// (the report-only rows). The root's listing is kept, its values are not; the keys on the way to
/// Uninstall are passed through for the link check only. A cap that stops the capture sets
/// [`HiveSnapshot::truncated`], and so does a value whose data was left out for the byte cap.
/// Links are recorded and not descended into. A read error anywhere fails the whole snapshot: the
/// caller reports the hive as unreadable rather than act on a part of it. A hive without a root is
/// [`SourceError::NotFound`].
pub fn snapshot_hive_with(
    sid: &str,
    reader: &dyn HiveKeyReader,
    caps: SnapshotCaps,
) -> SourceResult<HiveSnapshot> {
    let mut snap = HiveSnapshot {
        sid: sid.to_owned(),
        keys: BTreeMap::new(),
        truncated: false,
        uninstall_truncated: false,
    };
    let mut bytes_left = caps.max_bytes;
    // Takes the value data of `key` off the budget; a value left out for it truncates the snapshot.
    // `uninstall`: the key is part of the Uninstall capture, so the cut also counts as that one.
    fn spend(key: &RawKey, snap: &mut HiveSnapshot, left: &mut usize, uninstall: bool) {
        for v in &key.values {
            if v.data.data_unknown && v.data.len > 0 {
                snap.truncated = true;
                snap.uninstall_truncated |= uninstall;
            }
            *left = left.saturating_sub(v.data.bytes.len());
        }
    }
    let time_of = |key: &RawKey, name: &str| {
        key.subkeys
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(n, t)| (n.clone(), *t))
    };
    let root = reader.read("", 0)?.ok_or(SourceError::NotFound)?;
    snap.insert("", 0, &root, true, false);
    let Some(software) = time_of(&root, "Software") else {
        return Ok(snap);
    };

    // 1. The per-user Uninstall key: its ancestors are passed through (link check only), then the
    // key and each entry with its values.
    let mut uninstall: Option<(String, RawKey)> = None;
    let mut parent = software.0.clone();
    let mut parent_key = reader.read(&parent, 0)?;
    for name in HIVE_UNINSTALL.split('\\').skip(1) {
        let Some(above) = parent_key.take() else {
            break;
        };
        if above.link.is_some() || link_target_of(&above.values).is_some() {
            break;
        }
        let Some((spelled, lwt)) = time_of(&above, name) else {
            break;
        };
        let path = join_rel(&parent, &spelled);
        let last = path.eq_ignore_ascii_case(HIVE_UNINSTALL);
        let key = reader.read(&path, if last { bytes_left } else { 0 })?;
        if last {
            if let Some(key) = key {
                spend(&key, &mut snap, &mut bytes_left, true);
                let link = snap.insert(&path, lwt, &key, true, true).is_some();
                if !link {
                    uninstall = Some((path, key));
                }
            }
            break;
        }
        parent = path;
        parent_key = key;
    }
    if let Some((path, key)) = &uninstall {
        for (name, lwt) in &key.subkeys {
            if snap.keys.len() >= caps.max_keys || bytes_left == 0 {
                snap.truncated = true;
                snap.uninstall_truncated = true;
                break;
            }
            let entry_path = join_rel(path, name);
            if let Some(entry) = reader.read(&entry_path, bytes_left)? {
                spend(&entry, &mut snap, &mut bytes_left, true);
                snap.insert(&entry_path, *lwt, &entry, true, true);
            }
        }
    }

    // 2. `Software`, breadth-first, without Windows' own subtrees.
    let mut queue: std::collections::VecDeque<(String, u64, usize)> =
        std::iter::once((software.0, software.1, 0)).collect();
    while let Some((path, lwt, depth)) = queue.pop_front() {
        if snap.keys.len() >= caps.max_keys || bytes_left == 0 {
            snap.truncated = true;
            break;
        }
        let Some(key) = reader.read(&path, bytes_left)? else {
            continue;
        };
        spend(&key, &mut snap, &mut bytes_left, false);
        let link = snap.insert(&path, lwt, &key, true, true).is_some();
        if link || depth >= SNAPSHOT_SOFTWARE_DEPTH {
            continue;
        }
        // Directly below `Software` or `Software\WOW6432Node`.
        let base = depth == 0
            || (depth == 1
                && path
                    .rsplit('\\')
                    .next()
                    .is_some_and(|leaf| leaf.eq_ignore_ascii_case("WOW6432Node")));
        for (name, time) in &key.subkeys {
            if base
                && SNAPSHOT_SKIPPED
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(name))
            {
                continue;
            }
            queue.push_back((join_rel(&path, name), *time, depth + 1));
        }
    }
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::Fixture;
    use crate::types::ExistsState;

    const BOB: &str = "S-1-5-21-1000000000-2000000000-3000000000-1002";
    const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

    fn bob(rel: &str) -> String {
        format!(r"HKU\{BOB}\{rel}")
    }

    /// Bob's hive as a fixture: an app with an Uninstall entry and a Software key, Windows' own
    /// subtree, a link and a deep key.
    fn bob_hive() -> Fixture {
        let mut hive = Fixture::new();
        let entry = bob(&format!(r"{UNINSTALL_KEY}\BobApp"));
        hive.set_value(&entry, "DisplayName", RegData::from_sz("Bob App"));
        hive.set_value(
            &entry,
            "InstallLocation",
            RegData::from_sz(r"C:\Users\bob\AppData\Local\Programs\BobApp"),
        );
        hive.add_key(&bob(&format!(r"{UNINSTALL_KEY}\BobApp\Sub")));
        hive.set_value(
            &bob(r"Software\Vendor\BobApp"),
            "Path",
            RegData::from_sz("x"),
        );
        hive.set_value(
            &bob(r"Software\Microsoft\Office"),
            "v",
            RegData::from_dword(1),
        );
        hive.add_key(&bob(r"Software\Classes\.bob"));
        hive.add_key(&bob(r"Software\A\B\C\D\E\F"));
        hive.add_key(&bob(r"Software\Linked\Inside"));
        hive.set_link(&bob(r"Software\Linked"), r"\Registry\Machine\SOFTWARE");
        hive.add_key(&bob("Environment"));
        hive
    }

    #[test]
    fn profile_sids() {
        for good in [BOB, "S-1-12-1-1-2-3-4"] {
            assert!(is_profile_sid(good), "{good}");
        }
        for bad in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            ".DEFAULT",
            "S-1-5-21-1-2-3-1001.bak",
            "S-1-5-21-1-2-3-1001_Classes",
            "S-1-5-21-",
            "S-1-5-21-1--2",
            r"S-1-5-21-1\x",
            "",
        ] {
            assert!(!is_profile_sid(bad), "{bad}");
        }
    }

    /// The scope answers its own hive and refuses every other key, also one that only starts with the
    /// SID's text.
    #[test]
    fn a_hive_scope_answers_its_own_hive_only() {
        let mut fx = Fixture::new();
        fx.set_value(&bob(r"Software\X"), "v", RegData::from_sz("1"));
        fx.set_value(r"HKLM\SOFTWARE\X", "v", RegData::from_sz("1"));
        fx.set_value(&format!(r"HKU\{BOB}_Classes\X"), "v", RegData::from_sz("1"));
        let scope = HiveScope::new(BOB, &fx);
        assert!(scope.values(&bob(r"Software\X")).is_ok());
        assert!(
            scope
                .key_info(&format!(r"hku\{}", BOB.to_lowercase()))
                .is_ok()
        );
        for other in [
            r"HKLM\SOFTWARE\X".to_owned(),
            format!(r"HKU\{BOB}_Classes\X"),
            format!(r"HKU\{BOB}0\X"),
            r"HKU\S-1-5-18".to_owned(),
        ] {
            assert!(
                matches!(scope.key_info(&other), Err(SourceError::InvalidPath(_))),
                "{other}"
            );
        }
        assert_eq!(scope.loaded_user_sids(), Ok(vec![BOB.to_owned()]));
    }

    /// The snapshot holds what the readers need and says "not captured" for the rest, never "gone".
    #[test]
    fn a_snapshot_holds_software_and_the_uninstall_entries() {
        let hive = bob_hive();
        let snap = snapshot_hive(
            BOB,
            &SourceHiveReader {
                reg: &hive,
                sid: BOB,
            },
        )
        .expect("snapshot");
        assert!(!snap.truncated());
        let entry = bob(&format!(r"{UNINSTALL_KEY}\BobApp"));
        assert_eq!(
            snap.value(&entry, "displayname")
                .unwrap()
                .string()
                .as_deref(),
            Some("Bob App")
        );
        assert_eq!(
            snap.subkeys(&bob(UNINSTALL_KEY)).unwrap(),
            vec!["BobApp".to_owned()]
        );
        assert_eq!(snap.subkeys(&entry).unwrap(), vec!["Sub".to_owned()]);
        // An entry's subkey is listed, not read.
        assert_eq!(
            snap.values(&format!(r"{entry}\Sub")),
            Err(SourceError::NotCaptured)
        );
        assert!(snap.values(&bob(r"Software\Vendor\BobApp")).is_ok());
        assert_eq!(
            snap.key_exists(&bob(r"Software\NoSuchVendor")),
            ExistsState::Absent
        );
        // Windows' own subtree is passed through on the way to Uninstall, never read.
        assert_eq!(
            snap.values(&bob(r"Software\Microsoft\Office")),
            Err(SourceError::NotCaptured)
        );
        assert_eq!(
            snap.subkeys(&bob(r"Software\Microsoft")),
            Err(SourceError::NotCaptured)
        );
        assert_eq!(
            snap.key_info(&bob(r"Software\Classes")).map(|_| ()),
            Err(SourceError::NotCaptured)
        );
        // Four levels below Software, not five.
        assert!(snap.key_info(&bob(r"Software\A\B\C\D")).is_ok());
        assert_eq!(
            snap.key_info(&bob(r"Software\A\B\C\D\E")).map(|_| ()),
            Err(SourceError::NotCaptured)
        );
        // A link is reported and never followed.
        let link = snap.key_info(&bob(r"Software\Linked")).unwrap();
        assert!(link.is_link);
        assert_eq!(
            snap.key_info(&bob(r"Software\Linked\Inside")).map(|_| ()),
            Err(SourceError::ReparsePoint)
        );
        // Outside Software: listed at the root, not read.
        assert_eq!(
            snap.values(&bob("Environment")),
            Err(SourceError::NotCaptured)
        );
        assert_eq!(snap.key_exists(&bob("NoSuchRootKey")), ExistsState::Absent);
        // Never another hive.
        assert!(matches!(
            snap.key_info(r"HKLM\SOFTWARE"),
            Err(SourceError::InvalidPath(_))
        ));
    }

    /// A fixture's profile hives: an offline one is a snapshot, a loaded one is the fixture's own
    /// `HKU\<SID>`, a failing one fails, a profile without a hive is `NotFound`, and a name that is
    /// no user SID is refused.
    #[test]
    fn a_fixtures_profile_hives() {
        const CAROL: &str = "S-1-5-21-1000000000-2000000000-3000000000-1003";
        const DAVE: &str = "S-1-5-21-1000000000-2000000000-3000000000-1004";
        const ERIN: &str = "S-1-5-21-1000000000-2000000000-3000000000-1005";
        let mut fx = Fixture::new();
        fx.set_offline_profile_hive(BOB, bob_hive());
        fx.set_value(
            &format!(r"HKU\{CAROL}\Software\Carol"),
            "v",
            RegData::from_sz("1"),
        );
        fx.set_profile_hive_error(DAVE, SourceError::ReparsePoint);
        let profile = |sid: &str| ProfileInfo {
            sid: sid.to_owned(),
            path: String::new(),
        };
        let offline = fx.profile_hive(&profile(BOB)).expect("bob");
        assert_eq!(offline.access, HiveAccess::Offline);
        assert!(offline.reg.values(&bob(r"Software\Vendor\BobApp")).is_ok());
        let loaded = fx.profile_hive(&profile(CAROL)).expect("carol");
        assert_eq!(loaded.access, HiveAccess::Loaded);
        assert!(
            loaded
                .reg
                .values(&format!(r"HKU\{CAROL}\Software\Carol"))
                .is_ok()
        );
        assert!(matches!(
            loaded.reg.values(r"HKLM\SOFTWARE"),
            Err(SourceError::InvalidPath(_))
        ));
        assert_eq!(
            fx.profile_hive(&profile(DAVE)).map(|_| ()),
            Err(SourceError::ReparsePoint)
        );
        assert_eq!(
            fx.profile_hive(&profile(ERIN)).map(|_| ()),
            Err(SourceError::NotFound)
        );
        assert!(matches!(
            fx.profile_hive(&profile("S-1-5-18")),
            Err(SourceError::InvalidPath(_))
        ));
    }

    /// F5: the Uninstall entries are captured before `Software`, so a cap keeps them and leaves the
    /// rest uncaptured (never "absent"), and the snapshot says it was cut; the byte cap leaves a
    /// value's data out and says so too.
    #[test]
    fn a_capped_snapshot_keeps_the_uninstall_entries_and_says_so() {
        let mut hive = bob_hive();
        for i in 0..50 {
            hive.add_key(&bob(&format!(r"Software\Vendor{i:02}\Product")));
        }
        let reader = SourceHiveReader {
            reg: &hive,
            sid: BOB,
        };
        let full = snapshot_hive(BOB, &reader).unwrap();
        assert!(!full.truncated());
        let cut = snapshot_hive_with(
            BOB,
            &reader,
            SnapshotCaps {
                max_keys: 8,
                max_bytes: SNAPSHOT_MAX_BYTES,
            },
        )
        .unwrap();
        assert!(cut.truncated());
        // N2: the Uninstall capture was whole, only report-only keys were cut.
        assert!(!cut.uninstall_truncated());
        let entry = bob(&format!(r"{UNINSTALL_KEY}\BobApp"));
        assert_eq!(
            cut.value(&entry, "DisplayName")
                .unwrap()
                .string()
                .as_deref(),
            Some("Bob App")
        );
        assert_eq!(
            cut.key_info(&bob(r"Software\Vendor49\Product")).map(|_| ()),
            Err(SourceError::NotCaptured)
        );
        // A byte cap of a few bytes: the entry is still there, its long value's data is not.
        let tiny = snapshot_hive_with(
            BOB,
            &reader,
            SnapshotCaps {
                max_keys: SNAPSHOT_MAX_KEYS,
                max_bytes: 4,
            },
        )
        .unwrap();
        assert!(tiny.truncated());
        // The byte cap hit the Uninstall entry's own values.
        assert!(tiny.uninstall_truncated());
        let data = tiny.value(&entry, "InstallLocation").unwrap();
        assert!(data.data_unknown, "{data:?}");
    }

    /// N3: a value left out for the byte cap truncates the snapshot by itself: here the budget is
    /// not used up (2 of 6 bytes are left) and no key cap is near, so only the left-out value says
    /// so; and in the Uninstall key it is the Uninstall capture that was cut. In `Software` it only
    /// cuts the report-only part.
    #[test]
    fn a_value_left_out_for_the_byte_cap_truncates_without_the_budget_running_out() {
        let long = RegData::from_sz("a value that does not fit");
        let caps = SnapshotCaps {
            max_keys: SNAPSHOT_MAX_KEYS,
            max_bytes: 6,
        };
        let mut in_uninstall = Fixture::new();
        let entry = bob(&format!(r"{UNINSTALL_KEY}\App"));
        in_uninstall.set_value(&entry, "A", RegData::from_sz("x"));
        in_uninstall.set_value(&entry, "Z", long.clone());
        let reader = SourceHiveReader {
            reg: &in_uninstall,
            sid: BOB,
        };
        let snap = snapshot_hive_with(BOB, &reader, caps).unwrap();
        assert!(snap.value(&entry, "Z").unwrap().data_unknown);
        assert!(snap.truncated() && snap.uninstall_truncated());

        let mut in_software = Fixture::new();
        in_software.add_key(&bob(&format!(r"{UNINSTALL_KEY}\App")));
        in_software.set_value(&bob(r"Software\Vendor"), "A", RegData::from_sz("x"));
        in_software.set_value(&bob(r"Software\Vendor"), "Z", long);
        let reader = SourceHiveReader {
            reg: &in_software,
            sid: BOB,
        };
        let snap = snapshot_hive_with(BOB, &reader, caps).unwrap();
        assert!(
            snap.value(&bob(r"Software\Vendor"), "Z")
                .unwrap()
                .data_unknown
        );
        assert!(snap.truncated() && !snap.uninstall_truncated());
    }

    /// N2: the key cap reached inside the Uninstall key cuts the Uninstall capture itself.
    #[test]
    fn the_key_cap_inside_the_uninstall_key_says_the_programs_were_cut() {
        let mut hive = Fixture::new();
        for i in 0..20 {
            hive.add_key(&bob(&format!(r"{UNINSTALL_KEY}\App{i:02}")));
        }
        let reader = SourceHiveReader {
            reg: &hive,
            sid: BOB,
        };
        let caps = SnapshotCaps {
            max_keys: 8,
            max_bytes: SNAPSHOT_MAX_BYTES,
        };
        let snap = snapshot_hive_with(BOB, &reader, caps).unwrap();
        assert!(snap.key_count() < 20, "{}", snap.key_count());
        assert!(snap.truncated() && snap.uninstall_truncated());
    }
}
