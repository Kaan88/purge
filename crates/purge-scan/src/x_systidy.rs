//! Scanner X-SYSTIDY (ENGINE_PLAN.md §5.6, §5.7.1 step 3; M4 package M4-SCAN-X): empty skeleton keys
//! of the removed app that no proof can be had for, offered in the opt-in **Tidy-up** group, never
//! ticked.
//!
//! An uninstaller often deletes the values and leaves the keys they lived in. With the exact baseline
//! of this Windows the older scanners prove such a key the app's (`ProvenOwnedSkeleton`) and offer it.
//! Without that proof (no exact baseline, a key outside what baselines capture) nothing else would
//! list it; X-SYSTIDY lists it as a suggestion, so the user can tidy it up by hand. (CLS-ASSOC's
//! association skeletons without a baseline go out under this id too, from that scanner.)
//!
//! # Which keys
//!
//! Nothing is searched for: the keys are the fingerprint's own **subtree records** (the keys the
//! harvest read before the uninstall), each looked at once with one `key_info()`. A key is offered only
//! when **all** of these hold:
//!
//! - **the app's at harvest:** its record is fully attributed (every value and subkey of it was the
//!   app's with Tier A), no Inno record says it existed before the install, and the harvest did not
//!   find it older than the install (`Fingerprint::older_keys`);
//! - **empty now:** it exists, is not a registry link, and holds no value (not even a default) and no
//!   subkey;
//! - **not in the baseline:** Windows' own keys of this build (the view's presence, at any trust) are
//!   never offered;
//! - **not TrustedInstaller-owned,** now or at harvest; a source that cannot tell the owner is accepted
//!   only when it records no owners at all (a rig snapshot, a fixture) and the harvest found none;
//! - **not structural:** below `HKLM\SOFTWARE` or a user's `Software` or Classes hive, at least two
//!   levels down; not a value container of the guard; not denied by the deny list; not part of
//!   another product's COM registration;
//! - **nobody else's:** no blocker at all (another app's key, an MSI product's, an old key): a
//!   tidy-up row is either a plain suggestion or absent.
//!
//! # What a candidate says
//!
//! `Target::RegKey`, `Action::DeleteKey`, `Category::Registration`. Evidence: `ChainedRef` to the
//! subtree record, Key scope, **Tier B** (weight 5: Likely, never Safe), with `group = Tidy-up` in its
//! detail for the UI's group node. X-SYSTIDY is in `UNVALIDATED_SCANNERS` (I5) as well: at most Likely,
//! never ticked, in every mode.

use purge_guard::containers;
use purge_guard::deny::{DenyList, Exemptions};
use purge_guard::prefix;
use purge_model::{Action, Candidate, Category, Evidence, Facts, Scope, Target, Tier};
use purge_source::types::SourceError;

use crate::com_class::warn_unread;
use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner, app_trust};

/// The scanner's catalog id.
pub const ID: &str = "X-SYSTIDY";

/// The UI group of every row.
pub const GROUP: &str = "Tidy-up";
/// The evidence-detail key of the group.
pub const GROUP_KEY: &str = "group";

/// What the scanner reads: keys below the machine's and the users' `SOFTWARE` (one `key_info()`
/// each), and the users' Classes hives.
const ROOTS: &[RootSpec] = &[
    RootSpec::reg(r"*\SOFTWARE", None),
    RootSpec::reg(r"HKCR\*", None),
];

/// The X-SYSTIDY scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XSysTidy;

impl Scanner for XSysTidy {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let fp = ctx.fp;
        if fp.subtrees.is_empty() {
            return Vec::new();
        }
        let deny = DenyList::compile(ctx.guard);
        // Whether the source records key owners at all (as `skeleton`): `HKLM\SOFTWARE` exists on every
        // Windows, so a source that cannot tell its owner cannot tell any.
        let records_owners = ctx
            .reg
            .key_info(r"HKLM\SOFTWARE")
            .is_ok_and(|info| info.ti_owned.is_some());
        let mut out: Vec<Candidate> = Vec::new();
        for record in &fp.subtrees {
            let key = record.key.as_str();
            if !record.fully_attributed
                || record.ti_owned
                || !in_scope(key)
                || out.iter().any(
                    |c| matches!(&c.target, Target::RegKey { path } if ctx.same_key(path, key)),
                )
                || ctx.predates_install(key)
                || existed_before(ctx, key)
                || ctx.in_unowned_com_class(key)
            {
                continue;
            }
            let info = match ctx.reg.key_info(key) {
                Ok(info) => info,
                Err(SourceError::NotFound) => continue,
                Err(e) => {
                    warn_unread(ctx, ID, key, &e);
                    continue;
                }
            };
            let owner_ok = match info.ti_owned {
                Some(owned) => !owned,
                None => !records_owners,
            };
            if info.is_link || info.n_values != 0 || info.n_subkeys != 0 || !owner_ok {
                continue;
            }
            let target = Target::RegKey {
                path: key.to_owned(),
            };
            if ctx.in_baseline(&target)
                || containers::check(&target, ctx.guard).is_some()
                || deny.check(&target, &Exemptions::default()).is_some()
            {
                continue;
            }
            let mut b = ctx.candidate(ID, target, Action::DeleteKey, Category::Registration);
            let evidence =
                Evidence::chained(Tier::B, Scope::Key, app_trust(fp), format!("subtree:{key}"))
                    .map(|e| {
                        e.with_detail(
                            Facts::new()
                                .with("anchor", key)
                                .with("via", "subtree")
                                .with(GROUP_KEY, GROUP),
                        )
                    });
            b.evidence_also(evidence);
            b.common_blockers();
            let candidate = b.build();
            if candidate.blockers.is_empty() && !candidate.evidence.is_empty() {
                out.push(candidate);
            }
        }
        out
    }
}

/// Whether `key` lies where a tidy-up row may: at least two levels below `HKLM\SOFTWARE`, a user's
/// `Software`, or one level below a user's Classes hive (`HKU\<SID>_Classes\<name>`).
pub fn in_scope(key: &str) -> bool {
    // Split on the separator itself: an empty segment (a doubled or trailing separator) is refused, not skipped.
    let segments: Vec<&str> = key.split(prefix::SEP).collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || s.bytes().all(|b| b == b'.'))
    {
        return false;
    }
    match segments.as_slice() {
        [hklm, software, rest @ ..] if hklm.eq_ignore_ascii_case("HKLM") => {
            software.eq_ignore_ascii_case("SOFTWARE") && rest.len() >= 2
        }
        [hku, sid, second, rest @ ..] if hku.eq_ignore_ascii_case("HKU") => {
            let classes_hive = sid.len() > 8 && sid.to_ascii_lowercase().ends_with("_classes");
            // In a Classes hive any key below its root; the deny list keeps its structural roots.
            classes_hive || (second.eq_ignore_ascii_case("Software") && rest.len() >= 2)
        }
        _ => false,
    }
}

/// Whether the installer's log says `key` existed before the install.
fn existed_before(ctx: &ScanCtx<'_>, key: &str) -> bool {
    ctx.fp.inno.iter().any(|r| {
        r.existed_before && matches!(&r.target, Target::RegKey { path } if ctx.same_key(path, key))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
    }

    #[test]
    fn scope() {
        for ok in [
            r"HKLM\SOFTWARE\Vendor\App",
            r"HKLM\SOFTWARE\Classes\App.Document",
            r"HKU\S-1-5-21-1-2-3-1001\Software\Vendor\App",
            r"HKU\S-1-5-21-1-2-3-1001_Classes\App.Document",
        ] {
            assert!(in_scope(ok), "{ok}");
        }
        for bad in [
            r"HKLM\SOFTWARE",
            r"HKLM\SOFTWARE\Vendor",
            r"HKLM\SYSTEM\CurrentControlSet\Services\App",
            r"HKU\S-1-5-21-1-2-3-1001\Software\Vendor",
            r"HKU\S-1-5-21-1-2-3-1001\Environment\X\Y",
            r"HKU\S-1-5-21-1-2-3-1001_Classes",
            r"HKLM\SOFTWARE\Vendor\..",
            r"HKLM\SOFTWARE\Vendor\\App",
        ] {
            assert!(!in_scope(bad), "{bad}");
        }
    }
}
