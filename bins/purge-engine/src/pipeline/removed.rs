//! "Look by name" (M4-EXT-NOFP, docs/M4_PLAN.md F3 and package 18): a scan for the leftovers of a
//! program removed outside Purge that Purge never recorded.
//!
//! Nothing Purge harvested stands behind such a program: what is known of it is a row of the medium
//! engine's stored list (`%LOCALAPPDATA%\Purge\inventory.json`), a file the user can write. So:
//!
//! - **Every root and every fact is `UserWritable`** (Rule T, §5.3). The row becomes a synthetic
//!   inventory entry in the served user's own hive ([`removed_id`]: `HKU:<sid>|<view>|purge-name:<key
//!   name>`), so the app's own trust ([`purge_scan::framework::app_trust`]) and that of every root
//!   the harvest resolves from it are `UserWritable`; the roots are set so once more after the harvest.
//!   Under Rule T no such evidence attributes a machine-scope target at Tier A.
//! - **The scan is `forced`**: nothing is Safe or preselected, whatever the evidence (I4).
//! - **Refused before anything is read** ([`check_removed`]): an id the inventory still lists or whose
//!   Uninstall key is still there (the program is not removed), a name an installed program also has
//!   (its files cannot be told apart), and an `install_location` that [`check_folder`] refuses, by the
//!   very same checks as a folder scan: another program's folder, a system or user-content folder, a
//!   junction, an 8.3 or otherwise non-canonical spelling. The one difference: a folder that is simply
//!   not there any more (the usual state after an uninstall) is left out, with a warning, instead of
//!   refusing the scan; what is not there cannot be a root.
//! - **Nothing is written** into the fingerprint store, and the synthetic id never matches a stored
//!   record or an Uninstall key (its key name starts with [`REMOVED_KEY_PREFIX`]; a real key of that
//!   name in the inventory refuses the scan).
//!
//! The strings themselves are bounded and checked twice: by the wire type
//! (`purge_rpc::methods::RemovedText`) and here ([`check_removed`] refuses an empty or overlong name).

use std::fmt;

use purge_identity::kbdata::Kb;
use purge_index::baseline_view::BaselineView;
use purge_model::{
    Fingerprint, InstallScope, InstallerKind, InventoryEntry, ProgramId, RawFlags, ScanMode,
    SourceTrust, WritableBy,
};
use purge_source::types::SourceError;

use super::{
    CheckedFolder, CountingCache, FolderRefusal, HarvestOpts, PipelineError, Progress, Scanned,
    Settings, Sources, check_folder, harvest_report_with, inventory, run_scan, table_cache,
};
use purge_guard::prefix;

/// The key-name prefix of a by-name scan's synthetic id ([`removed_id`]).
pub const REMOVED_KEY_PREFIX: &str = "purge-name:";

/// The longest name or publisher taken, in characters (as the wire type).
const MAX_TEXT_CHARS: usize = 256;

/// A program removed outside Purge, as the medium engine's stored list knew it. Every member is the
/// user's to write; none is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedRow {
    /// Its id in the stored list. Used to check that the program is really gone and to name the
    /// synthetic entry; never read as a path.
    pub program_id: ProgramId,
    /// Its display name.
    pub display_name: String,
    /// Its publisher.
    pub publisher: Option<String>,
    /// Its install folder, as the list has it.
    pub install_location: Option<String>,
}

/// Why a by-name scan was refused, before anything was scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemovedRefusal {
    /// The program is not removed: the inventory still lists its id, or its Uninstall key is there.
    Installed {
        /// Its display name, as the inventory has it (or the row's, for a key the inventory skips).
        name: String,
    },
    /// An installed program has the same display name: its files and settings could not be told
    /// apart from the removed one's.
    SameName {
        /// The installed program's display name.
        name: String,
    },
    /// The row cannot name a program: an empty or overlong name or publisher, or a key name that a
    /// real Uninstall key of the inventory has in the synthetic form.
    BadRow {
        /// What is wrong.
        why: String,
    },
    /// The `install_location` is refused by the checks of a folder scan ([`check_folder`]).
    Folder(FolderRefusal),
}

impl RemovedRefusal {
    /// The reason code of the wire (`purge_rpc::methods::PathRefusal`): `other_app` for a program
    /// that is installed or has the name of one, the folder's own code for a refused folder,
    /// `not_canonical` for a row that names no program.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Installed { .. } | Self::SameName { .. } => "other_app",
            Self::BadRow { .. } => "not_canonical",
            Self::Folder(why) => why.code(),
        }
    }

    /// The sentence for the user (the Programs page's bar).
    pub fn message(&self) -> String {
        match self {
            Self::Installed { name } => {
                format!(
                    "{name} is installed, so Purge does not look for it by name. Use Uninstall."
                )
            }
            Self::SameName { name } => format!(
                "A program named {name} is installed, so Purge cannot tell its files from the \
                 removed one's. Nothing was scanned."
            ),
            Self::BadRow { .. } => {
                "Purge's list does not name this program clearly enough to look for it by name. \
                 Nothing was scanned."
                    .into()
            }
            Self::Folder(why) => format!(
                "Nothing was scanned: the folder Purge's list gives for this program cannot be \
                 used. {}",
                why.message()
            ),
        }
    }
}

impl fmt::Display for RemovedRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Installed { name } => write!(f, "other_app (installed: {name})"),
            Self::SameName { name } => {
                write!(f, "other_app (an installed program is named {name})")
            }
            Self::BadRow { why } => write!(f, "not_canonical ({why})"),
            Self::Folder(why) => write!(f, "install_location: {why}"),
        }
    }
}

impl std::error::Error for RemovedRefusal {}

/// A row [`check_removed`] accepted: the synthetic id, the names, and the folder when it is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedRemoved {
    id: ProgramId,
    display_name: String,
    publisher: Option<String>,
    folder: Option<CheckedFolder>,
    warnings: Vec<String>,
}

impl CheckedRemoved {
    /// The synthetic id the scan runs under ([`removed_id`]).
    pub fn id(&self) -> &ProgramId {
        &self.id
    }

    /// The install folder, when the row gave one and it is there.
    pub fn folder(&self) -> Option<&str> {
        self.folder.as_ref().map(CheckedFolder::path)
    }
}

/// The synthetic id of a by-name scan of `program_id` for the user `sid`: a per-user id in that
/// user's hive (so that every fact built from it is `UserWritable`), in the same view, whose key name
/// is [`REMOVED_KEY_PREFIX`] and the row's key name.
///
/// # Errors
///
/// [`RemovedRefusal::BadRow`] when no id can be made (an empty or odd SID).
pub fn removed_id(program_id: &ProgramId, sid: &str) -> Result<ProgramId, RemovedRefusal> {
    ProgramId::user(
        sid.trim(),
        program_id.view(),
        format!("{REMOVED_KEY_PREFIX}{}", program_id.key_name()),
    )
    .map_err(|e| RemovedRefusal::BadRow {
        why: format!("no synthetic id: {e}"),
    })
}

/// Whether `id` is the synthetic id of a by-name scan ([`removed_id`]).
pub fn is_removed_id(id: &ProgramId) -> bool {
    let key = id.key_name();
    key.len() > REMOVED_KEY_PREFIX.len()
        && key
            .get(..REMOVED_KEY_PREFIX.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(REMOVED_KEY_PREFIX))
}

/// A display name as compared with the inventory's: trimmed, case ignored.
fn same_name(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    !a.is_empty() && a.to_lowercase() == b.to_lowercase()
}

/// Checks a text of the row: present, not overlong, no control character. The wire type checks more;
/// this keeps the engine's own entry points (tests, a future CLI) from taking what it would refuse.
fn check_text(what: &str, text: &str) -> Result<(), RemovedRefusal> {
    let bad = |why: &str| RemovedRefusal::BadRow {
        why: format!("{what}: {why}"),
    };
    if text.trim().is_empty() {
        return Err(bad("empty"));
    }
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err(bad("over 256 characters"));
    }
    if text.trim() != text || text.chars().any(char::is_control) {
        return Err(bad("white space at an end or a control character"));
    }
    Ok(())
}

/// Decides whether the row may be scanned by name, before anything of the program is read. Every
/// rule refuses; none can be overridden by the caller.
///
/// 1. **The texts**: a name of 1 to 256 characters with no control character and no white space at
///    its ends; the same for the publisher when there is one.
/// 2. **Not removed** (`other_app`): the inventory lists the row's id, or the Uninstall key it names
///    is there (an entry the inventory skips, such as one without a name, still counts).
/// 3. **Same name** (`other_app`): an entry of the inventory has the same display name, ignoring case
///    and white space at the ends.
/// 4. **The synthetic id** ([`removed_id`]) is made in the served user's hive; a real Uninstall key of
///    the inventory with that very key name refuses the row (`not_canonical`).
/// 5. **The folder**: `install_location`, when given, passes [`check_folder`] (spelling, protected
///    places, other programs including Windows Installer components, reparse points), or is refused
///    with its reason; only a folder that is not there is left out instead (a warning).
///
/// # Errors
///
/// The first [`RemovedRefusal`] that applies.
pub fn check_removed(
    sources: Sources<'_>,
    settings: &Settings,
    row: &RemovedRow,
) -> Result<CheckedRemoved, RemovedRefusal> {
    // 1. The texts.
    check_text("the name", &row.display_name)?;
    if let Some(publisher) = &row.publisher {
        check_text("the publisher", publisher)?;
    }
    if is_removed_id(&row.program_id) || row.program_id.is_folder() {
        return Err(RemovedRefusal::BadRow {
            why: "the id is one of Purge's own synthetic ids".into(),
        });
    }

    // 2. and 3. Not removed; the same name.
    let inv = inventory(sources);
    if let Some(entry) = inv
        .doc
        .entries
        .iter()
        .find(|e| e.program_id == row.program_id)
    {
        return Err(RemovedRefusal::Installed {
            name: entry.display_name.clone(),
        });
    }
    if sources.reg.key_info(&row.program_id.key_path()).is_ok() {
        return Err(RemovedRefusal::Installed {
            name: row.display_name.clone(),
        });
    }
    if let Some(entry) = inv
        .doc
        .entries
        .iter()
        .find(|e| same_name(&e.display_name, &row.display_name))
    {
        return Err(RemovedRefusal::SameName {
            name: entry.display_name.clone(),
        });
    }

    // 4. The synthetic id, in the served user's hive.
    let sid = sources.sys.user_sid().map_err(|e| RemovedRefusal::BadRow {
        why: format!("the served user is not known ({e})"),
    })?;
    let id = removed_id(&row.program_id, &sid)?;
    if inv
        .doc
        .entries
        .iter()
        .any(|e| prefix::eq_ci(e.program_id.key_name(), id.key_name()))
        || sources.reg.key_info(&id.key_path()).is_ok()
    {
        return Err(RemovedRefusal::BadRow {
            why: format!("an Uninstall key is named {}", id.key_name()),
        });
    }

    // 5. The folder, by the folder scan's own checks.
    let mut warnings = Vec::new();
    let folder = match row.install_location.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(location) => match check_folder(sources, settings, location) {
            Ok(folder) => Some(folder),
            Err(FolderRefusal::NotAFolder { why }) if is_absent(sources, location) => {
                warnings.push(format!(
                    "scan by name: the install folder {location} is not there ({why}); it is left \
                     out"
                ));
                None
            }
            Err(why) => return Err(RemovedRefusal::Folder(why)),
        },
    };
    Ok(CheckedRemoved {
        id,
        display_name: row.display_name.clone(),
        publisher: row.publisher.clone(),
        folder,
        warnings,
    })
}

/// Whether nothing is at `location`: the file system answers "not found" for it. A file, a link or
/// anything unreadable is not absent (those stay refused).
fn is_absent(sources: Sources<'_>, location: &str) -> bool {
    let path = match location.strip_suffix('\\') {
        Some(rest) if rest.len() > 2 => rest,
        _ => location,
    };
    matches!(sources.fs.metadata(path), Err(SourceError::NotFound))
}

/// A by-name scan: the fingerprint the broker's plan is bound to, and the scan.
#[derive(Debug, Clone)]
pub struct RemovedScan {
    /// The harvest of the synthetic entry. Never written to the fingerprint store.
    pub fingerprint: Fingerprint,
    /// The forced scan.
    pub scanned: Scanned,
}

/// The synthetic inventory entry of a by-name scan: in the served user's hive, written by the user,
/// with the row's name and publisher and the checked folder as `InstallLocation`; no uninstaller, no
/// icon, no version, no MSI data.
fn removed_entry(checked: &CheckedRemoved) -> InventoryEntry {
    let id = checked.id.clone();
    InventoryEntry {
        key_path: id.key_path(),
        hive_sid: id.hive_sid().map(str::to_owned),
        view: id.view(),
        program_id: id,
        display_name: checked.display_name.clone(),
        version: None,
        publisher: checked.publisher.clone(),
        flags: RawFlags {
            has_display_name: true,
            ..RawFlags::default()
        },
        installer_kind: InstallerKind::Unknown,
        scope: InstallScope::User,
        product_code: None,
        upgrade_code: None,
        inno_app_id: None,
        writable_by: WritableBy::User,
        install_location: checked.folder().map(str::to_owned),
        uninstall_string: None,
        quiet_uninstall_string: None,
        display_icon: None,
        install_time_evidence: Vec::new(),
        msi: None,
    }
}

/// Harvests the row [`check_removed`] accepted and scans it in `forced` mode (M4-EXT-NOFP): the row
/// becomes a synthetic per-user entry ([`removed_entry`]) that is harvested like any other, with no
/// baseline view; every root is `UserWritable`; and the scan runs with [`ScanMode::Forced`], so
/// nothing is Safe or preselected. The scan has no uninstall to verify: the install folder does not
/// wait for verify-gone (as a folder scan's), and every other blocker stays.
///
/// # Errors
///
/// [`PipelineError`] when the scan fails.
pub fn scan_removed(
    sources: Sources<'_>,
    checked: &CheckedRemoved,
    kb: &Kb,
    settings: &Settings,
    progress: Progress<'_>,
) -> Result<RemovedScan, PipelineError> {
    let mut warnings = checked.warnings.clone();
    progress("scan by name: reading what is known of the program");
    let entry = removed_entry(checked);
    let inv = inventory(sources);
    warnings.extend(inv.warnings.iter().map(|w| format!("inventory: {w}")));
    let (cache, cache_kind) = table_cache(sources, settings);
    let cache = CountingCache::new(cache.as_ref());
    let opts = HarvestOpts {
        table_cache: Some(&cache),
        shared: None,
    };
    let report = harvest_report_with(&entry, &inv.doc, sources, BaselineView::empty(), kb, &opts);
    cache.report(cache_kind, settings);
    let mut fp = report.fingerprint;
    // Rule T: everything here rests on a file the user can write.
    for root in &mut fp.roots {
        root.trust = SourceTrust::UserWritable;
    }
    if fp.app.program_id != checked.id || !is_removed_id(&fp.app.program_id) {
        return Err(PipelineError::Runtime(
            "a scan by name did not carry its synthetic id; it is not scanned".into(),
        ));
    }
    if let Some(folder) = checked.folder()
        && !fp.roots.iter().any(|r| prefix::is_same(&r.path, folder))
    {
        let why = report
            .rejected_roots
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        warnings.push(format!(
            "scan by name: the install folder {folder} did not become a root ({why})"
        ));
    }
    fp.warnings.push(
        "scan by name: a program removed outside Purge with no record; identity from the user's \
         own list, every fact user-writable, forced mode"
            .into(),
    );
    warnings.push(
        "scan by name: Purge has no record of this program, so it looks by name in forced mode: \
         nothing is Safe or preselected"
            .into(),
    );
    let app_id = checked.id.key_name().to_lowercase();
    let scanned = run_scan(
        sources,
        &fp,
        ScanMode::Forced,
        true,
        None,
        &app_id,
        settings,
        None,
        warnings,
        progress,
    )?;
    Ok(RemovedScan {
        fingerprint: fp,
        scanned,
    })
}
