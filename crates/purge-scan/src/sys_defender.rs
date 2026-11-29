//! Scanner SYS-DEFENDER (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-X): Microsoft Defender exclusions
//! that name the removed app's folders or programs. **Report-only in M4** (M4_PLAN §7 question 3, I7):
//! removing an exclusion is a new executor operation (`MSFT_MpPreference`) without its VM round-trip
//! gate, and an exclusion is a security setting the user should see and decide on.
//!
//! # What is looked at
//!
//! The values of four lists, each read once (`values()`):
//!
//! - `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` and `...\Processes`: the user's own
//!   exclusions (Windows Security, `Add-MpPreference`);
//! - `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths` and `...\Processes`:
//!   exclusions **managed by policy** (Group Policy, Intune). Such a row says so: only the
//!   organisation that set it can take it away.
//!
//! An exclusion is the value's **name**. It is the app's when
//!
//! - it is a plain full path (environment references expanded; no wildcard, `.`/`..` segment, device
//!   name, short name or overlong text) at or under an InstallRoot of the app, or a file of its exe set
//!   (`PointsIntoInstallRoot`, Tier B in this shared list); an exclusion of a folder **above** the
//!   app's root (`C:\Program Files`) is not the app's;
//! - or, in a `Processes` list, it is a bare file name equal to an exe of the app that passes the
//!   unique-name rule (`fs_prefetch::unique_exes`; `ChainedRef` to the exe, Value scope, Tier B).
//!
//! Exclusions by extension or IP address are not looked at (nothing ties them to one app).
//!
//! # What a candidate says
//!
//! `Target::RegValue` (the list key, the exclusion), **`Action::ReportOnly`**, `Category::System`, the
//! common blockers, and in every piece of its evidence a `note` (where to remove it) and, for a
//! policy list, `managed = policy`. Never in a plan. The lists are structural
//! (`purge_guard::containers::M4_VALUE_CONTAINERS`) and never candidates.
//!
//! # Unknowns
//!
//! The lists can be read by administrators only: unread (anything but "not found"), or longer than
//! [`MAX_ENTRIES`], a list gives nothing and one scan warning.

use purge_guard::prefix;
use purge_model::{Action, Blocker, Candidate, Category, Target};
use purge_source::types::SourceError;

use crate::com_class::warn_unread;
use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::{emit, expand_env, has_extension};
use crate::fs_prefetch::{UniqueExe, name_evidence, plain_name, unique_exes};
use crate::reg_exekeyed::plain_path;

/// The scanner's catalog id.
pub const ID: &str = "SYS-DEFENDER";

/// The most exclusions of one list looked at; a longer list is not looked at at all.
pub const MAX_ENTRIES: usize = 4096;

/// The user's own exclusion lists.
pub const OWN_PATHS: &str = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths";
/// See [`OWN_PATHS`].
pub const OWN_PROCESSES: &str = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes";
/// The exclusion lists set by policy.
pub const POLICY_PATHS: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths";
/// See [`POLICY_PATHS`].
pub const POLICY_PROCESSES: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes";

/// The detail fact a policy-managed row carries.
pub const MANAGED_KEY: &str = "managed";
/// See [`MANAGED_KEY`].
pub const MANAGED_VALUE: &str = "policy";

/// The note of a row in the user's own lists.
pub const NOTE_OWN: &str = "A Microsoft Defender exclusion for the removed app: remove it in Windows \
                            Security > Virus & threat protection > Exclusions";
/// The note of a row in a policy list.
pub const NOTE_POLICY: &str = "A Microsoft Defender exclusion for the removed app, managed by policy: \
                               only your organisation's administrator can remove it";

/// The four lists: (key, holds processes, set by policy).
const LISTS: [(&str, bool, bool); 4] = [
    (OWN_PATHS, false, false),
    (OWN_PROCESSES, true, false),
    (POLICY_PATHS, false, true),
    (POLICY_PROCESSES, true, true),
];

/// What the scanner reads: the values of the four lists.
const ROOTS: &[RootSpec] = &[
    RootSpec::reg(
        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
        Some(0),
    ),
    RootSpec::reg(
        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",
        Some(0),
    ),
    RootSpec::reg(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
        Some(0),
    ),
    RootSpec::reg(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes",
        Some(0),
    ),
];

/// The lists as the guard spells them (`purge_guard::containers::M4_VALUE_CONTAINERS`).
pub const VALUE_CONTAINERS: &[&str] = &[
    r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
    r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes",
];

/// The SYS-DEFENDER scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SysDefender;

impl Scanner for SysDefender {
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
        if ctx.fp.roots.is_empty() && ctx.fp.exes.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut exes: Option<Vec<UniqueExe>> = None;
        for (list, processes, policy) in LISTS {
            let values = match ctx.reg.values(list) {
                Ok(values) => values,
                Err(SourceError::NotFound) => continue,
                Err(e) => {
                    warn_unread(ctx, ID, list, &e);
                    continue;
                }
            };
            if values.len() > MAX_ENTRIES {
                ctx.ext.warn(
                    ID,
                    format!(
                        "{list}: more than {MAX_ENTRIES} exclusions; none of them is looked at"
                    ),
                );
                continue;
            }
            for value in values {
                let name = value.name.as_str();
                let target = Target::RegValue {
                    path: list.to_owned(),
                    name: name.to_owned(),
                };
                let mut b = ctx.candidate(ID, target, Action::ReportOnly, Category::System);
                let path = if name.contains(['\\', ':', '%']) {
                    plain_path(ctx, &expand_env(name, ctx.env))
                } else {
                    None
                };
                let added = match &path {
                    Some(path) => b.points_into_install_root(path),
                    None if processes && plain_name(name) && has_extension(name, &["exe"]) => {
                        let exes = exes.get_or_insert_with(|| unique_exes(ctx, ID));
                        match exes.iter().find(|e| prefix::eq_ci(&e.name, name)) {
                            Some(exe) => {
                                b.evidence_also(name_evidence(ctx, exe, "defender", name));
                                b.cap_at_tier_b(
                                    "a process exclusion is the app's by its name only",
                                );
                                true
                            }
                            None => false,
                        }
                    }
                    None => false,
                };
                if !added {
                    continue;
                }
                if let Some(path) = &path {
                    for blocker in ctx.other_apps.path_blockers(path) {
                        if matches!(
                            blocker,
                            Blocker::InsideOtherApp { .. } | Blocker::ReferencedByOtherApp { .. }
                        ) {
                            b.blocker(blocker);
                        }
                    }
                }
                b.common_blockers();
                let mut notes = vec![("action", "report")];
                if policy {
                    notes.push(("note", NOTE_POLICY));
                    notes.push((MANAGED_KEY, MANAGED_VALUE));
                } else {
                    notes.push(("note", NOTE_OWN));
                }
                let mut sealed = Vec::new();
                emit(&mut sealed, b);
                for mut candidate in sealed {
                    note(&mut candidate, &notes);
                    out.push(candidate);
                }
            }
        }
        out
    }
}

/// Writes `notes` into the detail of every piece of `candidate`'s evidence: a candidate has no fact
/// list of its own, and the explanation reads the evidence's.
pub(crate) fn note(candidate: &mut Candidate, notes: &[(&str, &str)]) {
    for e in &mut candidate.evidence {
        for (k, v) in notes {
            e.detail.0.insert((*k).to_owned(), (*v).to_owned());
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
        for (list, _, _) in LISTS {
            assert!(VALUE_CONTAINERS.contains(&list), "{list}");
        }
    }
}
