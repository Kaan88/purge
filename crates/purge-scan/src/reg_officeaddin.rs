//! Scanner REG-OFFICEADDIN (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-REG2): the Office add-ins an app
//! registered, one key per add-in that tells an Office application what to load at start.
//!
//! # Where
//!
//! `<SOFTWARE>\Microsoft\Office\<application>\Addins\<ProgID>` for the applications of
//! [`OFFICE_APPS`], below the machine's `SOFTWARE` in both views and below each user's `Software`
//! (`reg_privacy::user_sids`). Each list is read with one `subkeys()`; each add-in looked at with one
//! `values()` and one `key_info()`, and a COM add-in's ProgID class with one `value()` per Classes root
//! (the machine's and the user's).
//!
//! # When an add-in is the app's
//!
//! An add-in key holds `Description`, `FriendlyName`, `LoadBehavior`, `CommandLineSafe` and, for a
//! VSTO add-in, `Manifest`. Any other value, a value not read in full or a subkey: not the shape of one
//! add-in, not offered.
//!
//! - **VSTO**: `Manifest` (`file:///C:/Program Files/App/AddIn.vsto|vstolocal`, or the plain path) names
//!   a `.vsto` or `.manifest` file. After `file:///` and the `|...` suffix are taken off and `/` read as
//!   `\`, it must be a plain full path (no `%`, `.`/`..` segment, device or short name) at or under an
//!   InstallRoot or of the app's files that did not outlive the uninstall unnamed by the installer's
//!   log: `ChainedRef` to the manifest, Tier A. A manifest anywhere else is not the app's.
//! - **COM**: without `Manifest`, the add-in is the app's when its ProgID's class
//!   (`Classes\<ProgID>\CLSID`, the machine's or the user's) is one of the fingerprint's CLSIDs (its
//!   server lay in the roots): `ChainedRef` to the CLSID, Tier B. When the class is gone (the
//!   uninstaller removed it), when the ProgID is one of the fingerprint's ProgIDs: `ChainedRef` to it,
//!   Tier B. A class with another CLSID, without one, or that cannot be read: not offered.
//!
//! Vendors share add-in ProgIDs between products and between Office applications. When any list holds
//! the same ProgID in a shape that is not shown to be the app's, the add-in is offered in no list.
//! Another app with the ProgID or the CLSID among its anchors blocks it (`ReferencedByOtherApp`); a
//! manifest in another app's root, one another app's records name, or another product's MSI component
//! on it does too.
//!
//! # What a candidate says
//!
//! `Target::RegKey`, `Action::DeleteKey`, `Category::Registration`, the evidence above and the common
//! blockers (an add-in of the clean Windows of this build is not offered at all). The lists are
//! structural (`purge_guard::containers::M4_VALUE_CONTAINERS`) and never candidates. The scanner is in
//! `UNVALIDATED_SCANNERS` (I5): at most Likely, never ticked, until the corpus gate.
//!
//! # Unknowns
//!
//! A list with more than `reg_activesetup::MAX_ENTRIES` entries is not looked at; a key that cannot be
//! read (anything but "not found") offers nothing; each adds one scan warning.

use std::collections::HashSet;

use purge_guard::prefix;
use purge_model::{Action, AnchorKind, Candidate, Category, RootKind, Target, Tier};
use purge_source::types::SourceError;

use crate::com_class::warn_unread;
use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::has_extension;
use crate::reg_activesetup::{entries, file_blockers, has_no_subkey, own_file, push, values};
use crate::reg_exekeyed::{MACHINE_SOFTWARE, is_guid, plain_path};
use crate::reg_privacy::user_sids;

/// The scanner's catalog id.
pub const ID: &str = "REG-OFFICEADDIN";

/// The Office applications whose add-in lists are read.
pub const OFFICE_APPS: [&str; 9] = [
    "Excel",
    "Word",
    "Outlook",
    "PowerPoint",
    "Access",
    "MS Project",
    "Visio",
    "OneNote",
    "Publisher",
];

/// The values an add-in key may hold.
pub const ADDIN_VALUES: [&str; 5] = [
    "Description",
    "FriendlyName",
    "LoadBehavior",
    "CommandLineSafe",
    MANIFEST,
];

/// The value of a VSTO add-in that names its deployment manifest.
pub const MANIFEST: &str = "Manifest";

/// What the scanner reads.
const ROOTS: &[RootSpec] = &[RootSpec::reg(
    r"*\SOFTWARE\Microsoft\Office\*\Addins",
    Some(1),
)];

/// The lists as the guard spells them (`purge_guard::containers::M4_VALUE_CONTAINERS`).
pub const VALUE_CONTAINERS: &[&str] = &[r"*\SOFTWARE\Microsoft\Office\*\Addins"];

/// The REG-OFFICEADDIN scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegOfficeAddin;

/// How an add-in is the app's.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Match {
    /// Its deployment manifest, this canonical path, is the app's.
    Manifest(String),
    /// Its ProgID's class is this CLSID of the fingerprint.
    Clsid(String),
    /// Its ProgID, gone from the Classes, is one of the fingerprint's.
    ProgId(String),
}

impl Scanner for RegOfficeAddin {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn value_containers(&self) -> &[&'static str] {
        VALUE_CONTAINERS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let fp = ctx.fp;
        let has_root = fp.roots.iter().any(|r| r.kind == RootKind::InstallRoot);
        if !has_root && fp.anchors.clsids.is_empty() && fp.anchors.progids.is_empty() {
            return Vec::new();
        }
        let sids = user_sids(ctx);
        let software: Vec<(String, Option<&str>)> = MACHINE_SOFTWARE
            .iter()
            .map(|s| ((*s).to_owned(), None))
            .chain(
                sids.iter()
                    .map(|sid| (format!(r"HKU\{sid}\Software"), Some(sid.as_str()))),
            )
            .collect();
        // Every add-in of every list: (ProgID as stored, key, how it is the app's if it is).
        let mut addins: Vec<(String, String, Option<Match>)> = Vec::new();
        for (base, sid) in &software {
            for app in OFFICE_APPS {
                let list = format!(r"{base}\Microsoft\Office\{app}\Addins");
                let Some(names) = entries(ctx, ID, &list) else {
                    continue;
                };
                for name in names {
                    let key = format!(r"{list}\{name}");
                    let how = addin_match(ctx, &key, &name, *sid);
                    addins.push((name, key, how));
                }
            }
        }
        // A ProgID with an add-in of anybody else in any list is shared: offered nowhere.
        let shared: Vec<String> = addins
            .iter()
            .filter(|(_, _, how)| how.is_none())
            .map(|(name, _, _)| prefix::fold(name))
            .collect();
        let mut out: Vec<Candidate> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for (name, key, how) in addins {
            let Some(how) = how else {
                continue;
            };
            if shared.contains(&prefix::fold(&name)) {
                continue;
            }
            let target = Target::RegKey { path: key };
            if ctx.in_baseline(&target) {
                continue;
            }
            let mut b = ctx.candidate(ID, target, Action::DeleteKey, Category::Registration);
            let added = match &how {
                Match::Manifest(path) => b.chained_ref(Tier::A, path),
                Match::Clsid(clsid) => b.chained_ref(Tier::B, clsid),
                Match::ProgId(progid) => b.chained_ref(Tier::B, progid),
            };
            if !added {
                continue;
            }
            if let Match::Manifest(path) = &how {
                for blocker in file_blockers(ctx, path) {
                    b.blocker(blocker);
                }
            }
            if let Match::Clsid(clsid) = &how
                && let Some(blocker) = ctx.other_apps.anchor_blocker(AnchorKind::Clsid, clsid)
            {
                b.blocker(blocker);
            }
            if let Some(blocker) = ctx.other_apps.anchor_blocker(AnchorKind::ProgId, &name) {
                b.blocker(blocker);
            }
            b.common_blockers();
            push(&mut out, &mut seen, b);
        }
        out
    }
}

/// How the add-in `key` (ProgID `name`, in the hive of `sid` or the machine's) is the app's; `None`
/// when it is not shown to be.
fn addin_match(ctx: &ScanCtx<'_>, key: &str, name: &str, sid: Option<&str>) -> Option<Match> {
    let values = values(ctx, ID, key)?;
    let mut manifest: Option<String> = None;
    for value in &values {
        if !ADDIN_VALUES.iter().any(|v| prefix::eq_ci(v, &value.name)) || !value.data.is_complete()
        {
            return None;
        }
        if prefix::eq_ci(&value.name, MANIFEST) {
            if value.data.has_text_after_nul() || manifest.is_some() {
                return None;
            }
            manifest = Some(value.data.string()?);
        }
    }
    let how = match manifest {
        Some(text) => {
            let path = manifest_path(ctx, &text)?;
            own_file(ctx, &path).then_some(Match::Manifest(path))?
        }
        None => com_match(ctx, name, sid)?,
    };
    has_no_subkey(ctx, ID, key).then_some(how)
}

/// The deployment manifest a VSTO `Manifest` value names, canonical, when it is a plain full path of a
/// `.vsto` or `.manifest` file; `None` otherwise.
pub fn manifest_path(ctx: &ScanCtx<'_>, text: &str) -> Option<String> {
    let text = text.trim();
    let text = text.split_once('|').map_or(text, |(path, _)| path).trim();
    let local = match text.get(..8) {
        Some(head) if head.eq_ignore_ascii_case("file:///") => text[8..].replace('/', r"\"),
        _ => text.to_owned(),
    };
    let path = plain_path(ctx, &local)?;
    let leaf = prefix::leaf(&path)?;
    has_extension(leaf, &["vsto", "manifest"]).then_some(path)
}

/// How a COM add-in's ProgID is the app's: its class's CLSID, or, with the class gone everywhere, the
/// ProgID itself.
fn com_match(ctx: &ScanCtx<'_>, name: &str, sid: Option<&str>) -> Option<Match> {
    let home = sid.unwrap_or(ctx.fp.user_sid.trim());
    let roots = [
        format!(r"HKU\{home}_Classes"),
        r"HKLM\SOFTWARE\Classes".to_owned(),
    ];
    let mut clsid: Option<String> = None;
    for root in &roots {
        let key = format!(r"{root}\{name}\CLSID");
        match ctx.reg.value(&key, "") {
            Ok(data) => {
                let text = data
                    .string()
                    .filter(|_| data.is_complete() && !data.has_text_after_nul())?;
                let text = text.trim().to_owned();
                if !is_guid(&text) || !text.starts_with('{') {
                    return None;
                }
                if clsid.as_ref().is_some_and(|c| !prefix::eq_ci(c, &text)) {
                    return None;
                }
                clsid = Some(text);
            }
            Err(SourceError::NotFound) => {
                // No such class here; the ProgID key itself may still be there without a CLSID.
                if class_exists(ctx, &format!(r"{root}\{name}"))? {
                    return None;
                }
            }
            Err(e) => {
                warn_unread(ctx, ID, &key, &e);
                return None;
            }
        }
    }
    let fp = ctx.fp;
    match clsid {
        Some(clsid) => fp
            .anchors
            .clsids
            .iter()
            .find(|c| prefix::eq_ci(c, &clsid))
            .map(|c| Match::Clsid(c.clone())),
        None => fp
            .anchors
            .progids
            .iter()
            .find(|p| prefix::eq_ci(p, name))
            .map(|p| Match::ProgId(p.clone())),
    }
}

/// Whether the ProgID key `key` exists; `None` (with a warning) when that cannot be told.
fn class_exists(ctx: &ScanCtx<'_>, key: &str) -> Option<bool> {
    match ctx.reg.key_info(key) {
        Ok(_) => Some(true),
        Err(SourceError::NotFound) => Some(false),
        Err(e) => {
            warn_unread(ctx, ID, key, &e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed_and_the_lists_are_guard_containers() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
        for container in VALUE_CONTAINERS {
            assert!(
                purge_guard::containers::M4_VALUE_CONTAINERS.contains(container),
                "{container}"
            );
            assert!(ROOTS.iter().any(|r| r.pattern == *container), "{container}");
        }
    }
}
